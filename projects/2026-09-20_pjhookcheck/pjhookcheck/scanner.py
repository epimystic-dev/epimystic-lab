"""Scanner - discovery + per-file execution."""

from __future__ import annotations

import fnmatch
import os
import sys
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from ._walk import walk
from .parse import decode_checked, load_json, read_text_checked
from .rules import run_all
from .types import Finding, Options, ScanResult, Severity


DEFAULT_GLOBS: Tuple[str, ...] = (
    "package.json",
    "**/package.json",
)

# The path that stands for standard input, and its name in the report.
STDIN_PATH = "-"
STDIN_NAME = "<stdin>"

_NOT_AN_OBJECT = "the JSON is not an object"


def _matches_any(name: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        # match the tail (relative) name, not just the leaf, so
        # "packages/foo/package.json" also matches "**/package.json".
        if fnmatch.fnmatch(name, pat):
            return True
        # fallback: match the leaf
        if fnmatch.fnmatch(os.path.basename(name), pat):
            return True
    return False


def discover_counted(paths: Iterable[str], globs: Sequence[str], max_files: int,
                     onerror: Optional[Callable[[OSError], None]] = None,
                     ) -> Tuple[List[str], int]:
    """Expand a list of paths into a sorted, deduplicated list of files.

    A path that is a file is always kept. A path that is a directory is
    walked; each file inside is checked against DEFAULT_GLOBS and globs.
    The path "-" is standard input and is always kept. The result is
    bounded by max_files; the second value is the number of files that
    matched. onerror is called for each folder that cannot be listed.
    """
    out: List[str] = []
    seen = set()
    active_globs = DEFAULT_GLOBS + tuple(globs)
    for p in paths:
        if p == STDIN_PATH:
            if p not in seen:
                seen.add(p)
                out.append(p)
            continue
        if not os.path.exists(p):
            continue
        if os.path.isfile(p):
            ap = os.path.abspath(p)
            if ap not in seen:
                seen.add(ap)
                out.append(p)
            continue
        if os.path.isdir(p):
            for root, _dirs, files in walk(p, onerror):
                for f in files:
                    rel = os.path.join(root, f)
                    tail = os.path.relpath(rel, p).replace("\\", "/")
                    if _matches_any(tail, active_globs) or _matches_any(f, active_globs):
                        ap = os.path.abspath(rel)
                        if ap not in seen:
                            seen.add(ap)
                            out.append(rel)
    out.sort()
    return out[:max_files], len(out)


def discover(paths: Iterable[str], globs: Sequence[str], max_files: int) -> List[str]:
    """The file list of discover_counted() without the count."""
    return discover_counted(paths, globs, max_files)[0]


def scan_text(text: str, path: str, options: Options) -> Tuple[List[Finding], List[str]]:
    """Scan the text of one package.json. Returns (findings, errors).

    path is only the name used in the report; nothing is opened.
    """
    doc, err = load_json(text)
    if err is not None:
        return [], [f"{path}: {err}"]
    if not isinstance(doc, dict):
        return [], [f"{path}: {_NOT_AN_OBJECT}"]
    return run_all(doc, text, path, options)


def scan_file(path: str, options: Options) -> Tuple[List[Finding], List[str]]:
    """Scan one file, or standard input for "-". Returns (findings, errors)."""
    if path == STDIN_PATH:
        return _scan_stdin(options)
    try:
        if os.path.getsize(path) > options.max_bytes:
            return [], [_too_large(path, options)]
        text, bad_byte = read_text_checked(path, options.max_bytes)
    except OSError as exc:
        return [], [f"{path}: cannot read: {exc}"]
    return _scan_decoded(text, bad_byte, path, options)


def _scan_stdin(options: Options) -> Tuple[List[Finding], List[str]]:
    try:
        if sys.stdin is None:
            raise OSError("standard input is closed")
        raw = sys.stdin.buffer.read(options.max_bytes + 1)
    except OSError as exc:
        return [], [f"{STDIN_NAME}: cannot read: {exc}"]
    if len(raw) > options.max_bytes:
        return [], [_too_large(STDIN_NAME, options)]
    text, bad_byte = decode_checked(raw)
    return _scan_decoded(text, bad_byte, STDIN_NAME, options)


def _too_large(path: str, options: Options) -> str:
    return f"{path}: larger than --max-bytes {options.max_bytes}; not scanned"


def _scan_decoded(text: str, bad_byte: Optional[int], path: str,
                  options: Options) -> Tuple[List[Finding], List[str]]:
    findings, errors = scan_text(text, path, options)
    if bad_byte is not None:
        errors.insert(0, f"{path}: not valid UTF-8 (byte {bad_byte})")
    return findings, errors


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return type(exc).__name__ + ": " + text


def scan_paths(paths: Sequence[str], globs: Sequence[str], options: Options) -> ScanResult:
    locked: List[OSError] = []
    files, matched = discover_counted(paths, globs, options.max_files, locked.append)
    all_findings: List[Finding] = []
    all_errors: List[str] = [
        f"path does not exist: {p}" for p in paths
        if p != STDIN_PATH and not os.path.exists(p)
    ]
    all_errors.extend(f"{exc.filename}: cannot list folder: {exc}" for exc in locked)
    incomplete: List[str] = []
    if matched > len(files):
        incomplete.append(
            f"inventory truncated: scanned {len(files)} of {matched} "
            "candidate files; raise --max-files"
        )
    skipped = 0
    named = {os.path.abspath(p) for p in paths if os.path.isfile(p)}
    for f in files:
        try:
            fs, errs = scan_file(f, options)
        except Exception as exc:
            # Whatever happens to one file, the others are still checked.
            name = STDIN_NAME if f == STDIN_PATH else f
            fs, errs = [], [f"{name}: cannot check file: {_reason(exc)}"]
        if (errs == [f"{f}: {_NOT_AN_OBJECT}"]
                and os.path.basename(f).lower() != "package.json"
                and os.path.abspath(f) not in named):
            # Only --glob brought it in: other data, not a package.json.
            skipped += 1
            continue
        all_findings.extend(fs)
        all_errors.extend(errs)
    all_findings.sort(key=Finding.sort_key)
    return ScanResult(
        files_scanned=len(files) - skipped,
        findings=tuple(all_findings),
        errors=tuple(all_errors),
        incomplete=tuple(incomplete),
    )
