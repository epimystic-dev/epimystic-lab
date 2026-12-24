"""Scanner - discovery + per-file execution."""

from __future__ import annotations

import os
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from ._walk import walk
from .parse import load_json, read_text_checked
from .rules import has_approval_shape, run_all
from .types import Finding, Options, ScanResult


# Candidate file names for directory walks. Anything explicitly passed
# as a file path is also scanned.
DEFAULT_CANDIDATES: Tuple[str, ...] = (
    "settings.json",
    ".mcp.json",
    "mcp.json",
    "tools.json",
    "agent-tools.json",
    "permissions.json",
)


def discover_counted(
    paths: Iterable[str], max_files: int,
    candidates: Sequence[str] = DEFAULT_CANDIDATES,
    onerror: Optional[Callable[[OSError], None]] = None,
) -> Tuple[List[str], int]:
    """Expand paths into a sorted, deduplicated file list.

    A path that is a file is kept verbatim. A path that is a directory
    is walked; each file whose leaf name matches `candidates` is
    included. The result is bounded by max_files; the second value is
    the number of files that matched. onerror is called for each folder
    that cannot be listed.
    """
    out: List[str] = []
    seen = set()
    for p in paths:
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
                    if f in candidates:
                        rel = os.path.join(root, f)
                        ap = os.path.abspath(rel)
                        if ap not in seen:
                            seen.add(ap)
                            out.append(rel)
    out.sort()
    return out[:max_files], len(out)


def discover(paths: Iterable[str], max_files: int,
             candidates: Sequence[str] = DEFAULT_CANDIDATES) -> List[str]:
    """The file list of discover_counted() without the count."""
    return discover_counted(paths, max_files, candidates)[0]


def scan_file(path: str, options: Options) -> Tuple[List[Finding], List[str]]:
    """Scan one file. Returns (findings, errors)."""
    findings, errors, _recognised = _scan(path, options, True)
    return findings, errors


def _scan(path: str, options: Options,
          named: bool) -> Tuple[List[Finding], List[str], bool]:
    """Scan one file. Returns (findings, errors, recognised).

    recognised is True if the file holds something that the rules judge.
    JSON that is not an object is an error if the file was named, because
    it cannot be a file of this kind; a folder may hold any JSON.
    """
    findings: List[Finding] = []
    errors: List[str] = []
    try:
        if os.path.getsize(path) > options.max_bytes:
            return findings, [
                f"{path}: larger than --max-bytes {options.max_bytes}; not scanned"
            ], False
        text, bad_byte = read_text_checked(path, options.max_bytes)
    except OSError as exc:
        return findings, [f"{path}: cannot read: {exc}"], False

    if bad_byte is not None:
        errors.append(f"{path}: not valid UTF-8 (byte {bad_byte})")
    doc, err = load_json(text)
    if err is not None:
        errors.append(f"{path}: {err}")
        return findings, errors, False
    if named and not isinstance(doc, dict):
        errors.append(f"{path}: the JSON is not an object")

    findings, rule_errors = run_all(doc, text, path, options)
    return findings, errors + rule_errors, has_approval_shape(doc)


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return type(exc).__name__ + ": " + text


def scan_paths(paths: Sequence[str], options: Options) -> ScanResult:
    locked: List[OSError] = []
    files, matched = discover_counted(paths, options.max_files, onerror=locked.append)
    all_findings: List[Finding] = []
    all_errors: List[str] = [
        f"path does not exist: {p}" for p in paths if not os.path.exists(p)
    ]
    all_errors.extend(f"{exc.filename}: cannot list folder: {exc}" for exc in locked)
    incomplete: List[str] = []
    if matched > len(files):
        incomplete.append(
            f"inventory truncated: scanned {len(files)} of {matched} "
            "candidate files; raise --max-files"
        )
    unrecognised = 0
    named = {os.path.abspath(p) for p in paths if os.path.isfile(p)}
    for f in files:
        try:
            fs, errs, recognised = _scan(f, options, os.path.abspath(f) in named)
        except Exception as exc:
            # Whatever happens to one file, the others are still checked.
            fs, errs = [], [f"{f}: cannot check file: {_reason(exc)}"]
            recognised = False
        all_findings.extend(fs)
        all_errors.extend(errs)
        if not recognised and not errs:
            unrecognised += 1
    all_findings.sort(key=Finding.sort_key)
    return ScanResult(
        files_scanned=len(files),
        findings=tuple(all_findings),
        errors=tuple(all_errors),
        incomplete=tuple(incomplete),
        files_unrecognised=unrecognised,
    )
