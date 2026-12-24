"""Scanner: open file(s), parse, run rules, roll up verdict."""

from __future__ import annotations

import os
from typing import Iterable

from ._walk import walk
from .parse import holds_entries, load_text
from .rules import run_all
from .types import Finding, Options, ScanResult, Severity, Verdict
from .verdict import compute_verdict


_EXTENSIONS = (".json", ".jsonl", ".ndjson")


def scan_text(
    content: str, path: str, options: Options, named: bool = True
) -> ScanResult:
    """Scan one memory-store string. ``path`` is the display label.

    JSON that is neither an object nor a list is an error if the file was
    ``named``, because it cannot be a file of this kind. A folder may hold
    any JSON.
    """
    doc, store_meta, entries, err = load_text(content, path)
    hint = "file could not be read as JSON or JSONL"
    # doc is None for JSONL, whose lines are all objects.
    scalar = not isinstance(doc, (dict, list)) and not entries
    if err is None and named and scalar:
        err = "the JSON is neither an object nor a list"
        hint = "this cannot be a memory store"
    if err is not None:
        return ScanResult(
            findings=[Finding(
                rule_id="AMC-000",
                severity=Severity.HIGH,
                message=err,
                entry_id="",
                pointer="<root>",
                path=path,
                hint=hint,
            )],
            files_scanned=1,
            entries_scanned=0,
            verdict=Verdict.UNHEALTHY,
            error=err,
        )
    findings = run_all(doc, store_meta, content, path, options, entries)
    r = ScanResult(
        findings=findings,
        files_scanned=1,
        entries_scanned=len(entries),
        files_unrecognised=0 if holds_entries(doc, entries) else 1,
    )
    r.verdict = compute_verdict(
        findings, r.files_scanned, options, r.files_unrecognised
    )
    return r


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return type(exc).__name__ + ": " + text


def _not_checked(path: str, problem: str, reason: str) -> ScanResult:
    """The result for a file or a folder that could not be checked."""
    return ScanResult(
        findings=[Finding(
            rule_id="AMC-000",
            severity=Severity.HIGH,
            message=problem + ": " + reason,
            entry_id="",
            pointer="<root>",
            path=path,
            hint="",
        )],
        files_scanned=0,
        entries_scanned=0,
        verdict=Verdict.UNHEALTHY,
        error=reason,
    )


def scan_file(path: str, options: Options, named: bool = True) -> ScanResult:
    """Scan one file. Returns a ScanResult; IO errors become a single
    HIGH finding so the verdict rollup stays uniform.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        return scan_text(content, path, options, named)
    except (OSError, UnicodeDecodeError) as e:
        # A binary or non-UTF-8 file is unreadable input, reported as a finding like any other
        # unreadable file rather than as a traceback.
        return _not_checked(path, "cannot read file", str(e))
    except Exception as e:
        # Whatever happens to one file, the others are still checked.
        return _not_checked(path, "cannot check file", _reason(e))


def scan_paths(
    paths: Iterable[str], options: Options
) -> ScanResult:
    """Scan every path, merging into one ScanResult."""
    merged = ScanResult()

    def locked(e: OSError) -> None:
        # Without this, a folder that cannot be listed would be skipped in silence.
        merged.findings.extend(
            _not_checked(e.filename, "cannot list folder", str(e)).findings
        )

    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in walk(p, locked):
                for name in files:
                    if name.endswith(_EXTENSIONS):
                        r = scan_file(os.path.join(root, name), options, named=False)
                        merged.findings.extend(r.findings)
                        merged.files_scanned += r.files_scanned
                        merged.entries_scanned += r.entries_scanned
                        merged.files_unrecognised += r.files_unrecognised
        else:
            r = scan_file(p, options)
            merged.findings.extend(r.findings)
            merged.files_scanned += r.files_scanned
            merged.files_unrecognised += r.files_unrecognised
            merged.entries_scanned += r.entries_scanned
    merged.verdict = compute_verdict(
        merged.findings, merged.files_scanned, options,
        merged.files_unrecognised,
    )
    merged.findings.sort(key=lambda f: (f.path, f.pointer, f.rule_id))
    return merged


__all__ = ["scan_text", "scan_file", "scan_paths"]
