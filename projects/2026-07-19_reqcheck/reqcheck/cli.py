"""Command-line interface for reqcheck."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Iterable, List, Optional, Sequence, Set, TextIO, Tuple

from . import __version__
from .model import Finding, ParsedFile
from .parser import parse_text
from .rules import audit_file, audit_parsed


EXIT_CLEAN = 0
EXIT_WARN = 1
EXIT_ERROR = 2


def _severity_of(findings: Iterable[Finding]) -> int:
    worst = EXIT_CLEAN
    for f in findings:
        if f.severity == "error":
            return EXIT_ERROR
        if f.severity in ("warn", "info"):
            worst = max(worst, EXIT_WARN)
    return worst


CLEAN_TEXT_SUMMARY = "no findings\n"


def _visible(text: str) -> str:
    """Render text so that every character is printable ASCII.

    Any character outside printable ASCII is written as <U+XXXX>. There are
    two reasons, and both matter for this tool in particular:

    * A report must never crash on a console that cannot encode what it is
      reporting. A Windows console using code page 1252 cannot encode a
      zero-width space or a Cyrillic letter, and the package names REQ-A007
      exists to flag are made of exactly those characters (as can be the
      path of the requirements file). Echoing them raw crashed the reporter
      mid-write, so the most dangerous inputs produced a traceback and no
      finding at all.
    * A concealed character must be made visible in the report, not echoed
      raw and so concealed a second time in the very output meant to expose
      it.
    """
    out = []
    for ch in text:
        cp = ord(ch)
        if 32 <= cp < 127:
            out.append(ch)
        else:
            out.append("<U+%04X>" % cp)
    return "".join(out)


def _format_text(findings: Sequence[Finding]) -> str:
    # The clean-run "no findings" summary is emitted by the caller to
    # stderr per docs/CONVENTIONS.md Stdout / stderr discipline; keeping
    # it out of this formatter is what lets a silent rc=0 text-mode run
    # produce a 0-byte stdout that `jq` / `test -s` consumers can rely on.
    if not findings:
        return ""
    lines = []
    for f in findings:
        lines.append(
            f"{f.file}:{f.location.line}: {f.severity.upper()} {f.rule}: {f.message}"
        )
        if f.suggestion:
            lines.append(f"    suggestion: {f.suggestion}")
    # Each line is one record; a newline inside a path, name or message is
    # rendered as <U+000A> rather than starting a forged line of its own.
    return "\n".join(_visible(line) for line in lines) + "\n"


def _format_json(
    findings: Sequence[Finding],
    *,
    source: str,
    files_scanned: int,
) -> str:
    # Top-level wrapping shape documented in docs/CONVENTIONS.md Structured
    # output: `{tool, version, source, findings, summary}`. Pre-0.3.0 reqcheck
    # emitted a bare `findings` array; the wrapping is the breaking change the
    # version bump marks. `by_severity` keys match the Finding.severity values
    # the per-finding records already carry (`error` / `warn` / `info`), so a
    # consumer reading `summary.by_severity.error` sees the same term it would
    # see on each record under `severity`.
    by_severity = {"error": 0, "warn": 0, "info": 0}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    payload = {
        "tool": "reqcheck",
        "version": __version__,
        "source": source,
        "findings": [f.to_dict() for f in findings],
        "summary": {
            "total_findings": len(findings),
            "files_scanned": files_scanned,
            "by_severity": by_severity,
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _apply_strict(findings: List[Finding]) -> List[Finding]:
    upgraded = []
    for f in findings:
        if f.severity == "warn":
            upgraded.append(
                Finding(
                    rule=f.rule,
                    severity="error",
                    message=f.message,
                    location=f.location,
                    file=f.file,
                    name=f.name,
                    suggestion=f.suggestion,
                )
            )
        else:
            upgraded.append(f)
    return upgraded


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return "%s: %s" % (type(exc).__name__, text)


def _audit_stdin(include_info: bool) -> Tuple[ParsedFile, List[Finding]]:
    pf = parse_text(sys.stdin.read(), path="<stdin>")
    return pf, audit_parsed(pf, include_info=include_info)


# A path to check, and the "file:line" of the -r line that includes it.
_Pending = Tuple[str, Optional[str]]


def _follow_includes(pf: ParsedFile, follow: bool, stderr: TextIO) -> List[_Pending]:
    """The files that ``pf`` includes with -r, relative to its own folder."""
    included: List[_Pending] = []
    for line in pf.lines:
        if line.kind != "include" or line.error is not None:
            continue
        origin = f"{pf.path}:{line.location.line}"
        value = line.option_value or ""
        if line.option in ("-c", "--constraint"):
            stderr.write(
                _visible(f"reqcheck: {origin}: constraint file not checked: {value}")
                + "\n"
            )
        elif follow:
            path = os.path.normpath(os.path.join(os.path.dirname(pf.path), value))
            included.append((path, origin))
    return included


def _main(argv: Sequence[str] | None = None,
          stdout: TextIO | None = None,
          stderr: TextIO | None = None) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr

    parser = argparse.ArgumentParser(
        prog="reqcheck",
        description=(
            "Offline hygiene linter for pip-style requirements files. "
            "Reports supply-chain and reproducibility risks."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"reqcheck {__version__}",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="requirements file paths, or '-' for stdin",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "Shortcut for --format json. Preferred flag; --format json is "
            "retained for compatibility."
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="treat warnings as errors (exit 2 on any warning)",
    )
    parser.add_argument(
        "--include-info",
        action="store_true",
        help="include informational findings (REQ-A009)",
    )
    parser.add_argument(
        "--no-follow",
        action="store_true",
        help="do not check the files that are included with -r",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.json:
        args.format = "json"

    all_findings: List[Finding] = []
    sources: List[str] = []
    files_scanned = 0
    exit_code = EXIT_CLEAN
    checked: Set[str] = set()  # each file is checked once
    # A stack: the files that a file includes come right after it.
    pending: List[_Pending] = [(path, None) for path in reversed(args.paths)]

    def fail(problem: str, path: str, origin: Optional[str], detail: str = "") -> None:
        nonlocal exit_code
        if origin is not None:
            # Both come from the content of a file, so make them printable.
            path, detail = _visible(path), f"{detail} (included at {_visible(origin)})"
        stderr.write(f"reqcheck: {problem}: {path}{detail}\n")
        exit_code = max(exit_code, EXIT_ERROR)

    while pending:
        path, origin = pending.pop()
        try:
            if path == "-" and origin is None:
                pf, findings = _audit_stdin(args.include_info)
            else:
                key = os.path.normcase(os.path.realpath(path))
                if key in checked:
                    if origin is None:
                        sources.append(path)
                    continue
                # os.path.isdir short-circuit: on Windows, open() of a
                # directory raises PermissionError (not IsADirectoryError), so
                # a POSIX-only IsADirectoryError catch would leak a traceback
                # on Windows.
                if os.path.isdir(path):
                    fail("is a directory", path, origin)
                    continue
                # A -r line must not make the check read an endless device.
                if origin is not None and os.path.exists(path) and not os.path.isfile(path):
                    fail("not a regular file", path, origin)
                    continue
                pf, findings = audit_file(path, include_info=args.include_info)
                checked.add(key)
            if args.strict:
                findings = _apply_strict(findings)
            included = _follow_includes(pf, not args.no_follow, stderr)
        except FileNotFoundError:
            fail("no such file", path, origin)
            continue
        except IsADirectoryError:
            fail("is a directory", path, origin)
            continue
        except PermissionError:
            fail("permission denied", path, origin)
            continue
        except UnicodeDecodeError as e:
            fail(
                f"not valid {e.encoding.upper()}", path, origin,
                f" (byte {e.start}: {e.reason})",
            )
            continue
        except Exception as e:
            # Whatever happens to one file, the others are still checked. A -r
            # line can hold any text, also one that is no possible path.
            fail("cannot read", path, origin, f" ({_reason(e)})")
            continue
        all_findings.extend(findings)
        if origin is None:
            sources.append(pf.path)
        files_scanned += 1
        pending.extend(reversed(included))

    source_str = ",".join(sources)
    if args.format == "json":
        stdout.write(
            _format_json(
                all_findings,
                source=source_str,
                files_scanned=files_scanned,
            )
        )
    elif all_findings:
        stdout.write(_format_text(all_findings))
    elif exit_code == EXIT_CLEAN:
        stderr.write(CLEAN_TEXT_SUMMARY)

    exit_code = max(exit_code, _severity_of(all_findings))
    return exit_code


def main(argv: Sequence[str] | None = None,
         stdout: TextIO | None = None,
         stderr: TextIO | None = None) -> int:
    """Run the command. A crash exits with 2, because 1 means "warnings only"."""
    try:
        return _main(argv, stdout, stderr)
    except Exception as exc:
        err = stderr if stderr is not None else sys.stderr
        try:
            err.write("reqcheck: internal error: %s\n" % _reason(exc))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            if err is sys.stderr:
                sys.stderr = None
        return 2
