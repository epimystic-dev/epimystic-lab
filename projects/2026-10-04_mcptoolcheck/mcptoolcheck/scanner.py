"""Scanner: open file(s), parse, run rules, roll up verdict."""

from __future__ import annotations

import os
from typing import Iterable, List

from ._walk import walk
from .parse import extract_tools, holds_tools, load_json
from .rules import run_all
from .types import Finding, Options, ScanResult, Severity, Verdict
from .verdict import compute_verdict


def scan_text(
    content: str, path: str, options: Options, named: bool = True
) -> ScanResult:
    """Scan one JSON string. ``path`` is the display label.

    JSON that is neither an object nor a list is an error if the file was
    ``named``, because it cannot be a file of this kind. A folder may hold
    any JSON.
    """
    doc, err = load_json(content)
    hint = "file could not be read as JSON"
    if err is None and named and not isinstance(doc, (dict, list)):
        err = "the JSON is neither an object nor a list"
        hint = "this cannot be a tool-descriptor file"
    if err is not None:
        return ScanResult(
            findings=[Finding(
                rule_id="MTC-000",
                severity=Severity.HIGH,
                message=err,
                tool_name="",
                pointer="<root>",
                path=path,
                hint=hint,
            )],
            files_scanned=1,
            tools_scanned=0,
            verdict=Verdict.UNHEALTHY,
            error=err,
        )
    tools = extract_tools(doc)
    findings = run_all(doc, content, path, options, tools)
    r = ScanResult(
        findings=findings,
        files_scanned=1,
        tools_scanned=len(tools),
        files_unrecognised=0 if holds_tools(doc, tools) else 1,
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
            rule_id="MTC-000",
            severity=Severity.HIGH,
            message=problem + ": " + reason,
            tool_name="",
            pointer="<root>",
            path=path,
            hint="",
        )],
        files_scanned=0,
        tools_scanned=0,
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
    seen = 0

    def locked(e: OSError) -> None:
        # Without this, a folder that cannot be listed would be skipped in silence.
        merged.findings.extend(
            _not_checked(e.filename, "cannot list folder", str(e)).findings
        )

    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in walk(p, locked):
                for name in files:
                    if name.endswith(".json"):
                        r = scan_file(os.path.join(root, name), options, named=False)
                        merged.findings.extend(r.findings)
                        merged.files_scanned += r.files_scanned
                        merged.tools_scanned += r.tools_scanned
                        merged.files_unrecognised += r.files_unrecognised
                        seen += r.files_scanned
        else:
            r = scan_file(p, options)
            merged.findings.extend(r.findings)
            merged.files_scanned += r.files_scanned
            merged.files_unrecognised += r.files_unrecognised
            merged.tools_scanned += r.tools_scanned
            seen += r.files_scanned
    merged.verdict = compute_verdict(
        merged.findings, merged.files_scanned, options,
        merged.files_unrecognised,
    )
    merged.findings.sort(key=lambda f: (f.path, f.pointer, f.rule_id))
    return merged


__all__ = ["scan_text", "scan_file", "scan_paths"]
