"""Scanner: discover Renovate config files, parse, run rules, roll up."""

from __future__ import annotations

import os
from typing import Callable, Iterable, List, Optional

from ._walk import walk
from .parse import load_text
from .rules import run_all
from .types import Finding, Options, ScanResult, Severity, Verdict
from .verdict import compute_verdict


_RENOVATE_BASENAMES = (
    "renovate.json",
    "renovate.json5",
    ".renovaterc",
    ".renovaterc.json",
    ".renovaterc.json5",
    # package.json carries renovate config under a top-level
    # "renovate" key when developers chose not to split it out.
    "package.json",
)


def _looks_like_target(name: str) -> bool:
    low = name.lower()
    if low in _RENOVATE_BASENAMES:
        return True
    return False


def discover_paths(
    path: str, onerror: Optional[Callable[[OSError], None]] = None,
) -> List[str]:
    """Return the list of concrete renovate config files reachable
    from ``path``.

    If ``path`` is a file, it is returned verbatim (so an explicit
    non-standard filename still gets scanned). If ``path`` is a
    directory, we walk it looking for standard names, and ``onerror``
    is called for each folder that cannot be listed.
    """
    if os.path.isfile(path):
        return [path]
    if not os.path.isdir(path):
        return []
    out: List[str] = []
    for root, _dirs, files in walk(path, onerror):
        for name in files:
            if _looks_like_target(name):
                out.append(os.path.join(root, name))
    out.sort()
    return out


def scan_text(
    content: str, path: str, options: Options, named: bool = True
) -> ScanResult:
    """Scan one renovate config string. ``path`` is the display label.

    JSON that is not an object is an error, except in a package.json that a
    folder scan found and nobody ``named``: like one without a renovate key,
    it is not a scan target.
    """
    doc, err = load_text(content, path)
    hint = "file could not be read as JSON / JSONC"
    if err is None and not isinstance(doc, dict):
        if not named and os.path.basename(path).lower() == "package.json":
            return ScanResult(files_scanned=0, verdict=Verdict.UNKNOWN)
        err = "the JSON is not an object"
        hint = "this cannot be a Renovate configuration"
    if err is not None:
        # A package.json without a renovate key is not a renovatelint
        # scan target. We treat it as a non-scannable sibling and
        # return UNKNOWN with 0 files_scanned so the caller can skip
        # it without emitting a parse-error diagnostic.
        if "no top-level 'renovate' object" in err:
            return ScanResult(files_scanned=0, verdict=Verdict.UNKNOWN)
        return ScanResult(
            findings=[Finding(
                rule_id="RNV-000",
                severity=Severity.HIGH,
                message=err,
                pointer="<root>",
                path=path,
                hint=hint,
            )],
            files_scanned=1,
            verdict=Verdict.UNHEALTHY,
            error=err,
        )
    findings = run_all(doc, path, options)
    r = ScanResult(findings=findings, files_scanned=1)
    r.verdict = compute_verdict(findings, r.files_scanned, options)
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
            rule_id="RNV-000",
            severity=Severity.HIGH,
            message=problem + ": " + reason,
            pointer="<root>",
            path=path,
            hint="",
        )],
        files_scanned=0,
        verdict=Verdict.UNHEALTHY,
        error=reason,
    )


def scan_file(path: str, options: Options, named: bool = True) -> ScanResult:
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


def scan_paths(paths: Iterable[str], options: Options) -> ScanResult:
    merged = ScanResult()
    collected = []

    def locked(e: OSError) -> None:
        # Without this, a folder that cannot be listed would be skipped in silence.
        merged.findings.extend(
            _not_checked(e.filename, "cannot list folder", str(e)).findings
        )

    for p in paths:
        collected.append(p)
        if not os.path.exists(p):
            merged.findings.append(Finding(
                rule_id="RNV-000",
                severity=Severity.HIGH,
                message="path does not exist",
                pointer="<root>",
                path=p,
                hint="check the spelling, or whether the file was moved",
            ))
            continue
        targets = discover_paths(p, locked)
        for t in targets:
            r = scan_file(t, options, named=os.path.isfile(p))
            merged.findings.extend(r.findings)
            merged.files_scanned += r.files_scanned
    merged.verdict = compute_verdict(
        merged.findings, merged.files_scanned, options
    )
    merged.findings.sort(key=lambda f: (f.path, f.pointer, f.rule_id))
    merged.source = ",".join(collected)
    return merged


__all__ = ["discover_paths", "scan_text", "scan_file", "scan_paths"]
