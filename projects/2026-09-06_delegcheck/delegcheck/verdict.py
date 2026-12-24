"""Verdict rollup and exit-code mapping."""

from typing import Tuple

from .types import Finding, ScanResult, Severity, Verdict


def effective_errors(result: ScanResult, strict: bool = False) -> Tuple[str, ...]:
    """The errors of a run; under --strict unparsed files are errors too."""
    errors = tuple(result.errors)
    if strict:
        errors += tuple(message for _path, message in result.unparsed)
    return errors


def nothing_checked(result: ScanResult) -> str:
    """Why no rule had anything to judge, or "" if there was something."""
    if result.files_scanned <= 0:
        return "no file with a matching name was found"
    if result.files_unparsed >= result.files_scanned:
        return "no file could be read as JSON"
    if result.files_unparsed + result.files_unrecognised >= result.files_scanned:
        return "no file that could be read holds a delegation block that the rules judge"
    return ""


def compute_verdict(result: ScanResult, strict: bool = False) -> Verdict:
    """Roll up findings into a single verdict.

    - Any error                 -> UNHEALTHY
    - No files scanned          -> UNKNOWN
    - Any HIGH                  -> UNHEALTHY
    - Any MEDIUM (no HIGH)      -> NEEDS_ATTENTION
    - Scan incomplete, or no
      file that was parsed
      holds a delegation block  -> UNKNOWN
    - Only INFO (no HIGH/MED)   -> HEALTHY (default), NEEDS_ATTENTION (strict)
    - No findings + files > 0   -> HEALTHY
    """
    if effective_errors(result, strict):
        return Verdict.UNHEALTHY
    if result.files_scanned <= 0:
        return Verdict.UNKNOWN
    has_high = any(f.severity == Severity.HIGH for f in result.findings)
    has_medium = any(f.severity == Severity.MEDIUM for f in result.findings)
    has_info = any(f.severity == Severity.INFO for f in result.findings)
    if has_high:
        return Verdict.UNHEALTHY
    if has_medium:
        return Verdict.NEEDS_ATTENTION
    if result.incomplete or nothing_checked(result):
        return Verdict.UNKNOWN
    if has_info:
        return Verdict.NEEDS_ATTENTION if strict else Verdict.HEALTHY
    return Verdict.HEALTHY


def exit_code_for(verdict: Verdict, strict: bool = False) -> int:
    if verdict == Verdict.HEALTHY:
        return 0
    if verdict == Verdict.NEEDS_ATTENTION:
        return 1
    if verdict == Verdict.UNHEALTHY:
        return 2
    if verdict == Verdict.UNKNOWN:
        return 2 if strict else 1
    return 1


def counts(result: ScanResult) -> Tuple[int, int, int]:
    high = sum(1 for f in result.findings if f.severity == Severity.HIGH)
    medium = sum(1 for f in result.findings if f.severity == Severity.MEDIUM)
    info = sum(1 for f in result.findings if f.severity == Severity.INFO)
    return high, medium, info
