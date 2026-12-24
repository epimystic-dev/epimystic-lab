"""File-system scanner for mcpservercheck."""

import fnmatch
import os
import re
from dataclasses import replace
from typing import List, Sequence, Tuple

from ._walk import walk
from .parse import is_too_deep, load_json, load_jsonl, strip_bom
from .rules import has_servers, run_rules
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
    """Return (text, oversize, bad_byte). At most max_bytes bytes are decoded.

    A file that is not valid UTF-8 is read as Latin-1, so that the rules
    still run; bad_byte is then the offset of the first byte that is not
    valid, otherwise None.
    """
    bad_byte = None
    with open(path, "rb") as f:
        raw = f.read(max_bytes + 1)
    oversize = len(raw) > max_bytes
    raw = raw[:max_bytes]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        bad_byte = e.start
        text = raw.decode("latin-1")
    return strip_bom(text), oversize, bad_byte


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
                     max_files: int = DEFAULT_MAX_FILES, onerror=None):
    """Return (files, matched): at most max_files files, and how many matched.

    onerror is called with the OSError of each folder that cannot be listed.
    """
    if not os.path.exists(root):
        return [], 0
    if os.path.isfile(root):
        if _matches_any(os.path.basename(root), globs):
            return [root], 1
        return [], 0
    hits: List[str] = []
    matched = 0
    for dirpath, dirnames, filenames in walk(root, onerror):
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


def _line_list(linenos) -> str:
    """Name at most ten line numbers."""
    shown = ", ".join(str(lineno) for lineno in linenos[:10])
    if len(linenos) > 10:
        shown += ", ... (" + str(len(linenos)) + " in total)"
    return shown


def _bad_lines_message(bad_lines) -> str:
    """Name the JSONL lines that do not parse; at most ten of them."""
    shown = _line_list([lineno for lineno, _reason in bad_lines])
    lineno, reason = bad_lines[0]
    return "invalid JSON on line " + shown + " (line " + str(lineno) + ": " + reason + ")"


def _scan(path: str, disabled, max_bytes: int, named: bool):
    """Scan a single file.

    Returns (findings, error_or_None, text_or_None, recognised). The text is
    there to judge whether an error matters. It is None if the error counts
    whatever the file holds. recognised is True if the file holds something
    that the rules judge. JSON that is not an object is an error if the file
    was named, because it cannot be a file of this kind; a folder may hold
    any JSON.
    """
    try:
        text, oversize, bad_byte = _read_capped(path, max_bytes)
    except OSError as e:
        return [], "read-error: " + path + ": " + str(e), None, False
    if oversize:
        return [], (
            "read-error: " + path + ": larger than --max-bytes "
            + str(max_bytes) + "; not scanned"
        ), text, False
    findings: List[Finding] = []
    problems: List[str] = []
    too_deep = False
    if bad_byte is not None:
        problems.append("not valid UTF-8 (byte " + str(bad_byte) + ")")
    if path.lower().endswith(".jsonl"):
        records, bad_lines = load_jsonl(text)
        recognised = any(has_servers(obj) for _lineno, obj in records)
        for lineno, obj in records:
            per = run_rules(obj, text, path, disabled=disabled)
            for f in per:
                findings.append(replace(f, line=lineno))
        if bad_lines:
            problems.append(_bad_lines_message(bad_lines))
            too_deep = any(is_too_deep(reason) for _lineno, reason in bad_lines)
        other = [lineno for lineno, obj in records if not isinstance(obj, dict)]
        if named and other:
            problems.append("not a JSON object on line " + _line_list(other))
    else:
        parsed, err = load_json(text)
        recognised = err is None and has_servers(parsed)
        if err is None:
            # The rules get the original text, so their line numbers fit the file.
            findings.extend(run_rules(parsed, text, path, disabled=disabled))
            if named and not isinstance(parsed, dict):
                problems.append("the JSON is not an object")
        else:
            problems.append(err)
            too_deep = is_too_deep(err)
    if problems:
        # The nesting limit refuses files that Python could read, and ordinary
        # test data is not nested that deep, so such a file is never "only
        # counted".
        if too_deep:
            text = None
        return findings, "parse-error: " + path + ": " + "; ".join(problems), text, recognised
    return findings, None, text, recognised


def scan_file(path: str, disabled=frozenset(), max_bytes: int = DEFAULT_MAX_BYTES):
    """Scan a single file. Returns (findings, error_or_None)."""
    findings, err, _text, _recognised = _scan(path, disabled, max_bytes, True)
    return findings, err


def _is_relevant(root: str, path: str, text) -> bool:
    """True if a file that could not be checked must count as an error."""
    if text is None or os.path.isfile(root):
        return True
    if "mcp" in os.path.basename(path).lower():
        return True
    # Text in UTF-16 has a NUL beside every ASCII character of a key.
    return _RELEVANT_KEY_RE.search(text.replace("\0", "")) is not None


def _reason(exc: Exception) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return type(exc).__name__ + ": " + text


def scan_path(root: str, globs: Sequence[str] = DEFAULT_GLOBS, disabled=frozenset(),
              max_files: int = DEFAULT_MAX_FILES, max_bytes: int = DEFAULT_MAX_BYTES) -> ScanResult:
    locked: List[OSError] = []
    files, matched = discover_counted(root, globs=globs, max_files=max_files,
                                      onerror=locked.append)
    all_findings: List[Finding] = []
    errors: List[str] = [
        "read-error: " + str(e.filename) + ": cannot list folder: " + str(e)
        for e in locked
    ]
    unparsed: List[Tuple[str, str]] = []
    incomplete: List[str] = []
    unrecognised = 0
    named = os.path.isfile(root)
    for p in files:
        try:
            fs, err, text, recognised = _scan(p, disabled, max_bytes, named)
        except Exception as e:
            # Whatever happens to one file, the others are still checked.
            err = "read-error: " + p + ": cannot check file: " + _reason(e)
            fs, text, recognised = [], None, False
        all_findings.extend(fs)
        if err is None:
            unrecognised += not recognised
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
        files_unrecognised=unrecognised,
    )
