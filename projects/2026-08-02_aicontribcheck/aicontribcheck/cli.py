"""Command-line entry point for aicontribcheck."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional, Sequence, Tuple

from . import __version__, patterns
from .rules import run_rules, rollup
from .report import format_json, format_text, exit_code
from .scanner import discover_policy_files, read_policy_file
from .types import FileScan, RepoReport


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aicontribcheck",
        description=(
            "Offline AI-contribution-policy detector for open-source "
            "repositories."
        ),
    )
    p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Repository root (or a single policy file). Defaults to '.'.",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of human text.",
    )
    p.add_argument(
        "--strict",
        action="store_true",
        help="Treat 'unknown' verdict as failure (exit 2).",
    )
    p.add_argument(
        "--include-info",
        action="store_true",
        help="Include INFO-severity findings in text output.",
    )
    p.add_argument(
        "--extra-tool-name",
        action="append",
        default=[],
        metavar="NAME",
        dest="extra_tool_names",
        help=(
            "Also recognise NAME as an assistant/product name (repeatable). "
            "The shipped patterns are vendor-neutral and match generic markers "
            "('ai', 'llm', 'ai-generated', 'coding agent', ...); use this to add "
            "the specific product names your policies mention."
        ),
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"aicontribcheck {__version__}",
    )
    return p


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return "%s: %s" % (type(exc).__name__, text)


def scan_repo(root: str) -> RepoReport:
    report = RepoReport(root=os.path.abspath(root))
    locked: List[Tuple[str, str]] = []
    for kind, path in discover_policy_files(root, locked):
        fs = FileScan(path=path, kind=kind)
        # Whatever happens to one file, the others are still judged. Findings
        # made before a failure stay: a ban is a ban.
        try:
            text, err = read_policy_file(path)
            if err is not None:
                fs.read_error = err
            else:
                assert text is not None
                run_rules(fs, text)
        except Exception as exc:
            fs.read_error = f"not judged: {_reason(exc)}"
        report.files_scanned.append(fs)
    for path, err in locked:
        report.files_scanned.append(
            FileScan(path=path, kind="folder", read_error=err)
        )
    rollup(report)
    return report


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    target = args.path
    if not os.path.exists(target):
        print(f"aicontribcheck: no such path: {target}", file=sys.stderr)
        return 2

    # Names supplied here extend both the AI marker used by the ban/allow/disclosure
    # rules and the named-tool evidence rule; the shipped defaults name no vendor.
    if args.extra_tool_names:
        patterns.register_tool_names(args.extra_tool_names)

    report = scan_repo(target)
    code = exit_code(report, strict=args.strict)

    if args.json:
        print(format_json(report))
        return code

    text_output = format_text(report)
    if not args.include_info:
        # Filter INFO lines from human output for less noise.
        filtered: List[str] = []
        skip_next_evidence = False
        for line in text_output.splitlines():
            if skip_next_evidence:
                skip_next_evidence = False
                if line.startswith("          evidence:"):
                    continue
            if "[INFO ]" in line:
                skip_next_evidence = True
                continue
            filtered.append(line)
        text_output = "\n".join(filtered)

    # docs/CONVENTIONS.md Stdout / stderr discipline: a silent rc=0
    # text-mode run must produce zero bytes on stdout, so downstream
    # `jq` / `test -s` / `| head` consumers can rely on empty stdout
    # meaning "nothing to look at". The verdict-and-counts report is
    # diagnostic prose in the rc=0 (ALLOWED) case and belongs on
    # stderr; on non-zero rc the same block frames actionable
    # findings and stays on stdout. `format_text()` is unchanged and
    # remains the public formatter API; the routing decision lives in
    # the CLI so a caller that imports `format_text` directly still
    # gets a self-contained report string. JSON output is unchanged:
    # it always goes to stdout so consumers of `--json` see the same
    # bytes regardless of verdict.
    if code == 0:
        print(text_output, file=sys.stderr)
    else:
        print(text_output)
    return code


def main(*args, **kwargs):
    """Run the command. A crash exits with 2, because 1 means "unknown or conditional"."""
    try:
        return _main(*args, **kwargs)
    except Exception as exc:
        try:
            sys.stderr.write("aicontribcheck: internal error: %s\n" % _reason(exc))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            sys.stderr = None
        return 2


if __name__ == "__main__":
    sys.exit(main())
