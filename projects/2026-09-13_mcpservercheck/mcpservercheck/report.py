"""Text and JSON reporters for mcpservercheck scan results."""

import json
from typing import List

from . import __version__
from .types import Finding, ScanResult, Severity, Verdict
from .verdict import (
    compute_verdict,
    counts,
    effective_errors,
    exit_code_for,
    nothing_checked,
)


def _visible_findings(result: ScanResult, include_info: bool) -> List[Finding]:
    if include_info:
        return list(result.findings)
    return [f for f in result.findings if f.severity != Severity.INFO]


def _visible(text: str) -> str:
    """Render text so that every character is printable ASCII.

    Any character outside printable ASCII is written as <U+XXXX>. There are
    two reasons, and both matter for this tool in particular:

    * A report must never crash on a console that cannot encode what it is
      reporting. A Windows console using code page 1252 cannot encode a
      zero-width space or a Cyrillic letter, and the paths and the server
      names, env keys and commands this tool echoes from an MCP config may
      contain exactly those characters. Echoing them raw crashed the
      reporter mid-write, so such inputs produced a traceback and no
      finding at all.
    * A hidden character must be made visible in the report, not echoed raw
      and so concealed a second time in the very output meant to expose it.
    """
    out = []
    for ch in text:
        cp = ord(ch)
        if 32 <= cp < 127:
            out.append(ch)
        else:
            out.append("<U+%04X>" % cp)
    return "".join(out)


def format_text(result: ScanResult, strict: bool = False, include_info: bool = False) -> str:
    verdict = compute_verdict(result, strict=strict)
    high, medium, info = counts(result)
    visible = _visible_findings(result, include_info or strict)
    lines = [
        "verdict: " + verdict.value,
        (
            "files_scanned=" + str(result.files_scanned) +
            " findings_total=" + str(len(result.findings)) +
            " high=" + str(high) +
            " medium=" + str(medium) +
            " info=" + str(info) +
            " files_unparsed=" + str(result.files_unparsed)
        ),
        (
            "findings_visible=" + str(len(visible)) +
            " findings_hidden=" + str(len(result.findings) - len(visible))
        ),
    ]
    for f in visible:
        lines.append(
            "  " + f.severity.value + " " + f.rule_id + " " +
            f.path + ":" + str(f.line) + ":" + str(f.column) + " " + f.message
        )
    for e in effective_errors(result, strict):
        lines.append("  ERROR " + e)
    for note in result.incomplete:
        lines.append("  INCOMPLETE " + note)
    if verdict == Verdict.UNKNOWN and nothing_checked(result):
        lines.append("  UNKNOWN nothing was checked: " + nothing_checked(result))
    # Each line is one record; a newline inside a scanned path or a name
    # from the config is rendered as <U+000A> rather than forging a line.
    return "\n".join(_visible(line) for line in lines) + "\n"


def format_json(result: ScanResult, strict: bool = False, include_info: bool = False) -> str:
    """Machine-readable JSON report.

    Top-level shape follows docs/CONVENTIONS.md as the convergence target
    for severity-based linters: `tool` and `version` identify the producer
    so a log aggregator receiving JSON from several lab tools can tell
    them apart without out-of-band knowledge; `source` carries the scanned
    path the findings were derived from; `summary` carries the dict rollup
    (`total_findings`, `files_scanned`, `by_severity`) in the shape used
    by the other converged tools. Pre-0.3.0 keys (`verdict`, `exit_code`,
    `files_scanned`, `counts`, `findings`, `errors`) are retained
    unchanged so existing consumers continue to work. Added 2026-10-20 as
    the seventh additive-only case in the campaign (after licensechain
    2026-10-10, aicontribcheck 2026-10-13, skillcheck 2026-10-14,
    delegcheck 2026-10-15, oraclecheck 2026-10-16, elevatescan 2026-10-17).
    """
    verdict = compute_verdict(result, strict=strict)
    high, medium, info = counts(result)
    visible = _visible_findings(result, include_info or strict)
    # summary is authoritative over the full finding set regardless of
    # include_info, matching the convention used by the predecessor
    # converged tools: a CI consumer checking summary.total_findings
    # sees the ground truth of what the tool found, not what the
    # current filter chose to echo on the wire.
    payload = {
        "tool": "mcpservercheck",
        "version": __version__,
        "source": result.source,
        "verdict": verdict.value,
        "exit_code": exit_code_for(verdict, strict=strict),
        "files_scanned": result.files_scanned,
        "counts": {
            "high": high,
            "medium": medium,
            "info": info,
            "total": len(result.findings),
        },
        "summary": {
            "total_findings": len(result.findings),
            "files_scanned": result.files_scanned,
            "by_severity": {
                "HIGH": high,
                "MEDIUM": medium,
                "INFO": info,
            },
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "path": f.path,
                "line": f.line,
                "column": f.column,
                "message": f.message,
                "snippet": f.snippet,
            }
            for f in visible
        ],
        "errors": list(effective_errors(result, strict)),
        "files_unparsed": result.files_unparsed,
        "unparsed": [path for path, _message in result.unparsed],
        "incomplete": list(result.incomplete),
        "files_unrecognised": result.files_unrecognised,
    }
    return json.dumps(payload, sort_keys=True, indent=2) + "\n"
