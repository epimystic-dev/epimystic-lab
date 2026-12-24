"""jwtcheck CLI.

Usage:
    jwtcheck [options] <path>...

Exit codes:
    0  no findings (or only info)
    1  warnings but no errors
    2  errors found (or unrecoverable I/O, or an internal error)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import List, Sequence

from jwtcheck import __version__
from jwtcheck.audit import Finding, audit_file

_EXIT_OK = 0
_EXIT_WARN = 1
_EXIT_ERROR = 2


def _regex_arg(value: str) -> str:
    """argparse type= for --extra-secret-key: rejects invalid regexes with a
    clean error instead of letting `re.PatternError` traceback out of the CLI."""
    try:
        re.compile(value)
    except re.error as exc:
        raise argparse.ArgumentTypeError(
            f"invalid regex {value!r}: {exc}"
        )
    return value


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jwtcheck",
        description=(
            "JWT / auth-secret hygiene linter for .env files. "
            "Reports weak defaults, empty secrets, placeholder patterns, "
            "low-entropy values, alg=none, and HMAC-key-too-short."
        ),
    )
    p.add_argument(
        "paths",
        nargs="+",
        help=".env file(s) to audit",
    )
    p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help=(
            "shortcut for --format json. Preferred flag; --format json is "
            "retained for compatibility."
        ),
    )
    p.add_argument(
        "--extra-secret-key",
        action="append",
        default=[],
        metavar="REGEX",
        type=_regex_arg,
        help=(
            "additional regex pattern for keys that should be treated as JWT "
            "secrets; may be given multiple times"
        ),
    )
    p.add_argument(
        "--severity",
        choices=("error", "warn"),
        default="warn",
        help="minimum severity to report (default: warn)",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"jwtcheck {__version__}",
    )
    return p


def _filter(findings: Sequence[Finding], min_severity: str) -> List[Finding]:
    if min_severity == "warn":
        return list(findings)
    # min_severity == "error"
    return [f for f in findings if f.severity == "error"]


def _visible(text: str) -> str:
    """Render text so that every character is printable ASCII.

    Any character outside printable ASCII is written as <U+XXXX>. There are
    two reasons, and both matter for this tool in particular:

    * A report must never crash on a console that cannot encode what it is
      reporting. A Windows console using code page 1252 cannot encode a
      zero-width space or a Cyrillic letter, and the findings this tool
      prints echo file paths and key names that may hold exactly those
      characters. Echoing them raw crashed the reporter mid-write, so such
      inputs produced a traceback and no finding at all.
    * A hidden character must be made visible in the report, not echoed
      raw and so concealed a second time in the very output meant to expose
      it (a secret key whose name only looks Latin is a finding of its own).
    """
    out = []
    for ch in text:
        cp = ord(ch)
        if 32 <= cp < 127:
            out.append(ch)
        else:
            out.append("<U+%04X>" % cp)
    return "".join(out)


def _emit_text(findings: Sequence[Finding], stream) -> None:
    for f in findings:
        src = f.source or "-"
        # One line per finding; a newline inside echoed input is rendered as
        # <U+000A> rather than starting a forged line of its own.
        line = f"{src}:{f.line}:{f.col}: {f.severity}: {f.rule}: {f.message}"
        stream.write(_visible(line) + "\n")


def _emit_json(
    findings: Sequence[Finding],
    stream,
    *,
    paths: Sequence[str],
    files_scanned: int,
) -> None:
    # Top-level wrapping shape documented in docs/CONVENTIONS.md Structured
    # output: `{tool, version, source, findings, summary}`. Pre-0.2.0 jwtcheck
    # emitted the bare `findings` array; the wrapping is the breaking change
    # the version bump marks. `by_severity` keys match the Finding.severity
    # values the per-finding records already carry (`error`, `warn`), so a
    # consumer that reads `summary.by_severity.error` sees the same term it
    # would see on each record under `severity`.
    findings_payload = [
        {
            "rule": f.rule,
            "severity": f.severity,
            "message": f.message,
            "key": f.key,
            "line": f.line,
            "col": f.col,
            "source": f.source,
        }
        for f in findings
    ]
    by_severity = {"error": 0, "warn": 0}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    payload = {
        "tool": "jwtcheck",
        "version": __version__,
        "source": ",".join(paths),
        "findings": findings_payload,
        "summary": {
            "total_findings": len(findings_payload),
            "files_scanned": files_scanned,
            "by_severity": by_severity,
        },
    }
    json.dump(payload, stream, indent=2)
    stream.write("\n")


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return "%s: %s" % (type(exc).__name__, text)


def run(argv: Sequence[str], stdout=None, stderr=None) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr

    ns = _build_parser().parse_args(argv)
    if ns.json:
        ns.format = "json"

    all_findings: List[Finding] = []
    files_scanned = 0
    io_error = False

    for raw in ns.paths:
        p = Path(raw)
        # Whatever happens to one file, the others are still audited.
        try:
            # Path.exists() would answer False for a file in a closed folder.
            if stat.S_ISDIR(os.stat(raw).st_mode):
                problem = "is a directory (pass a file path)"
            else:
                problem = None
                findings = audit_file(p, extra_secret_keys=ns.extra_secret_key)
        except (FileNotFoundError, NotADirectoryError):
            problem = "no such file"
        except OSError as exc:
            problem = str(exc)
        except Exception as exc:
            problem = f"cannot be audited: {_reason(exc)}"
        if problem is not None:
            stderr.write(f"jwtcheck: {p}: {problem}\n")
            io_error = True
            continue
        files_scanned += 1
        all_findings.extend(findings)

    filtered = _filter(all_findings, ns.severity)

    if ns.format == "text":
        _emit_text(filtered, stdout)
    else:
        _emit_json(
            filtered,
            stdout,
            paths=list(ns.paths),
            files_scanned=files_scanned,
        )

    if io_error:
        return _EXIT_ERROR
    if any(f.severity == "error" for f in all_findings):
        return _EXIT_ERROR
    if any(f.severity == "warn" for f in all_findings):
        return _EXIT_WARN
    return _EXIT_OK


def main() -> None:
    """Run the command. A crash exits with 2, because 1 means "warnings only"."""
    try:
        code = run(sys.argv[1:])
    except Exception as exc:
        try:
            sys.stderr.write("jwtcheck: internal error: %s\n" % _reason(exc))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            sys.stderr = None
        code = _EXIT_ERROR
    sys.exit(code)


if __name__ == "__main__":
    main()
