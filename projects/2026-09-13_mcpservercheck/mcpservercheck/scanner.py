"""File-system scanner for mcpservercheck."""

import fnmatch
import os
import re
from dataclasses import replace
from typing import List, Sequence, Tuple

from .parse import load_json, load_jsonl, strip_bom
from .rules import run_rules
from .types import Finding, ScanResult


DEFAULT_GLOBS = ("*.json", "*.jsonl", "mcp.json", ".mcp.json")
DEFAULT_MAX_FILES = 1000
DEFAULT_MAX_BYTES = 1 * 1024 * 1024

# Test data and templates are broken on purpose, so a file that does not
# parse is an error only if it looks like a server config: it was named on
# the command line, its name contains "mcp", or its text holds one of
# these keys.
_RELEVANT_KEYS = ("mcpServers", "servers", "command", "args")
_RELEVANT_KEY_RE = re.compile('"(?:' + "|".join(_RELEVANT_KEYS) + r')"\s*:')


def _read_capped(path: str, max_bytes: int):
    """Return (text, oversize). At most max_bytes bytes are decoded."""
    with open(path, "rb") as f:
        raw = f.read(max_bytes + 1)
    oversize = len(raw) > max_bytes
    raw = raw[:max_bytes]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return strip_bom(text), oversize


def read_text(path: str, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    """Read a text file with size cap and encoding fallback."""
    return _read_capped(path, max_bytes)[0]


def _matches_any(name: str, globs: Sequence[str]) -> bool:
    lname = name.lower()
    for pat in globs:
        if fnmatch.fnmatchcase(lname, pat.lower()):
            return True
    return False


def discover_counted(root: str, globs: Sequence[str] = DEFAULT_GLOBS,
                     max_files: int = DEFAULT_MAX_FILES):
    """Return (files, matched): at most max_files files, and how many matched."""
    if not os.path.exists(root):
        return [], 0
    if os.path.isfile(root):
        if _matches_any(os.path.basename(root), globs):
            return [root], 1
        return [], 0
    hits: List[str] = []
    matched = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            if _matches_any(fn, globs):
                matched += 1
                if len(hits) < max_files:
                    hits.append(os.path.join(dirpath, fn))
    return hits, matched


def discover(root: str, globs: Sequence[str] = DEFAULT_GLOBS, max_files: int = DEFAULT_MAX_FILES) -> List[str]:
    """Discover files under `root` that match the file globs."""
    return discover_counted(root, globs=globs, max_files=max_files)[0]


def _bad_lines_message(bad_lines) -> str:
    """Name the JSONL lines that do not parse; at most ten of them."""
    shown = ", ".join(str(lineno) for lineno, _reason in bad_lines[:10])
    if len(bad_lines) > 10:
        shown += ", ... (" + str(len(bad_lines)) + " in total)"
    lineno, reason = bad_lines[0]
    return "invalid JSON on line " + shown + " (line " + str(lineno) + ": " + reason + ")"


def _scan(path: str, disabled, max_bytes: int):
    """Scan a single file. Returns (findings, error_or_None, text_or_None)."""
    try:
        text, oversize = _read_capped(path, max_bytes)
    except OSError as e:
        return [], "read-error: " + path + ": " + str(e), None
    if oversize:
        return [], (
            "read-error: " + path + ": larger than --max-bytes "
            + str(max_bytes) + "; not scanned"
        ), text
    if path.lower().endswith(".jsonl"):
        findings: List[Finding] = []
        records, bad_lines = load_jsonl(text)
        for lineno, obj in records:
            per = run_rules(obj, text, path, disabled=disabled)
            for f in per:
                findings.append(replace(f, line=lineno))
        if bad_lines:
            return findings, "parse-error: " + path + ": " + _bad_lines_message(bad_lines), text
        return findings, None, text
    parsed, err = load_json(text)
    if err is not None:
        return [], "parse-error: " + path + ": " + err, text
    # The rules get the original text, so their line numbers fit the file.
    return run_rules(parsed, text, path, disabled=disabled), None, text


def scan_file(path: str, disabled=frozenset(), max_bytes: int = DEFAULT_MAX_BYTES):
    """Scan a single file. Returns (findings, error_or_None)."""
    findings, err, _text = _scan(path, disabled, max_bytes)
    return findings, err


def _is_relevant(root: str, path: str, text) -> bool:
    """True if a file that could not be checked must count as an error."""
    if text is None or os.path.isfile(root):
        return True
    if "mcp" in os.path.basename(path).lower():
        return True
    return _RELEVANT_KEY_RE.search(text) is not None


def scan_path(root: str, globs: Sequence[str] = DEFAULT_GLOBS, disabled=frozenset(),
              max_files: int = DEFAULT_MAX_FILES, max_bytes: int = DEFAULT_MAX_BYTES) -> ScanResult:
    files, matched = discover_counted(root, globs=globs, max_files=max_files)
    all_findings: List[Finding] = []
    errors: List[str] = []
    unparsed: List[Tuple[str, str]] = []
    incomplete: List[str] = []
    for p in files:
        fs, err, text = _scan(p, disabled, max_bytes)
        all_findings.extend(fs)
        if err is None:
            continue
        if _is_relevant(root, p, text):
            errors.append(err)
        else:
            unparsed.append((p, err))
    if matched > len(files):
        incomplete.append(
            "inventory truncated: scanned " + str(len(files)) + " of "
            + str(matched) + " candidate files; raise --max-files"
        )
    all_findings.sort(key=lambda f: f.sort_key())
    return ScanResult(
        files_scanned=len(files),
        findings=tuple(all_findings),
        errors=tuple(errors),
        unparsed=tuple(unparsed),
        incomplete=tuple(incomplete),
        source=root,
    )
