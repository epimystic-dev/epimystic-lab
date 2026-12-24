"""Verdict rollup and exit code."""

from __future__ import annotations

from typing import Iterable

from .types import Finding, Options, ScanResult, Severity, Verdict


def _filtered(findings: Iterable[Finding], include_info: bool) -> Iterable[Finding]:
    for f in findings:
        if f.severity is Severity.INFO and not include_info:
            continue
        yield f


def nothing_checked(result: ScanResult) -> str:
    """Why no rule had anything to judge, or "" if there was something."""
    if result.files_scanned == 0:
        return "" if result.incomplete else "no file with a matching name was found"
    if result.files_unrecognised >= result.files_scanned:
        return "no file that was read holds permissions, approvals, tools or MCP servers that the rules judge"
    return ""


def compute_verdict(result: ScanResult, options: Options) -> Verdict:
    """Roll findings up to one verdict.

    - unknown  when no files were scanned, when none of them holds
               anything to judge, or when the scan was incomplete
               (unhealthy with --strict)
    - unhealthy on any HIGH, on any INFO under --strict, or on any error
    - needs-attention on any MEDIUM (or on INFO under --include-info)
    - healthy otherwise
    """
    if result.errors:
        return Verdict.UNHEALTHY
    if result.files_scanned == 0:
        return Verdict.UNHEALTHY if options.strict else Verdict.UNKNOWN

    has_high = False
    has_medium = False
    has_info = False
    for f in result.findings:
        if f.severity is Severity.HIGH:
            has_high = True
        elif f.severity is Severity.MEDIUM:
            has_medium = True
        elif f.severity is Severity.INFO:
            has_info = True

    if has_high:
        return Verdict.UNHEALTHY
    if options.strict and has_info:
        return Verdict.UNHEALTHY
    if has_medium:
        return Verdict.NEEDS_ATTENTION
    if result.incomplete or nothing_checked(result):
        return Verdict.UNHEALTHY if options.strict else Verdict.UNKNOWN
    if options.include_info and has_info:
        return Verdict.NEEDS_ATTENTION
    return Verdict.HEALTHY


def exit_code(verdict: Verdict) -> int:
    return {
        Verdict.HEALTHY: 0,
        Verdict.NEEDS_ATTENTION: 1,
        Verdict.UNHEALTHY: 2,
        Verdict.UNKNOWN: 1,
    }[verdict]
