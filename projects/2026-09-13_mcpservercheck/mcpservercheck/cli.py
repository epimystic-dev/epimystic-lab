"""Command-line interface for mcpservercheck."""

import argparse
import os
import sys
from typing import Optional, Sequence

from . import __version__
from .rules import ALL_RULES
from .report import format_json, format_text
from .scanner import (
    DEFAULT_GLOBS,
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_FILES,
    scan_path,
)
from .verdict import compute_verdict, exit_code_for


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcpservercheck",
        description=(
            "Offline static linter for MCP-server registration config files "
            "(.mcp.json, mcp.json, and the mcpServers / servers blocks that MCP clients read on install)."
        ),
    )
    p.add_argument("path", nargs="?", default=".", help="Directory or file (default: current directory).")
    p.add_argument("--version", action="version", version="mcpservercheck " + __version__)
    p.add_argument("--json", action="store_true", help="Emit findings as deterministic JSON.")
    p.add_argument("--strict", action="store_true",
                   help="Show INFO findings and escalate them to needs-attention; "
                        "unparsed files are errors; an unknown verdict exits 2.")
    p.add_argument("--include-info", action="store_true",
                   help="Include INFO findings in text/JSON output (always counted).")
    p.add_argument("--disable", action="append", default=[], metavar="RULE_ID",
                   help="Disable a rule (repeatable). Example: --disable MSC-010")
    p.add_argument("--glob", action="append", default=[], metavar="PATTERN",
                   help="Extend the default file-glob set (repeatable).")
    p.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES,
                   help="Cap files scanned per run (default " + str(DEFAULT_MAX_FILES) + ").")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                   help="Cap bytes read per file (default " + str(DEFAULT_MAX_BYTES) + ").")
    p.add_argument("--list-rules", action="store_true",
                   help="Print the rule registry and exit.")
    return p


def _print_rules(stream) -> None:
    for r in ALL_RULES:
        stream.write(r.id + " " + r.severity.value + " " + r.description + "\n")


def _main(argv: Optional[Sequence[str]] = None,
          stdout=None, stderr=None) -> int:
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.list_rules:
        _print_rules(stdout)
        return 0

    if args.max_files <= 0:
        stderr.write("mcpservercheck: --max-files must be > 0\n")
        return 2
    if args.max_bytes <= 0:
        stderr.write("mcpservercheck: --max-bytes must be > 0\n")
        return 2

    if not os.path.exists(args.path):
        stderr.write("mcpservercheck: path does not exist: " + args.path + "\n")
        return 2

    known = [r.id for r in ALL_RULES]
    unknown = [d for d in args.disable if d not in known]
    if unknown:
        stderr.write("mcpservercheck: unknown rule id(s): " + ", ".join(sorted(unknown)) + "\n")
        stderr.write("mcpservercheck: known: " + ", ".join(known) + "\n")
        return 2

    globs = list(DEFAULT_GLOBS) + list(args.glob)
    disabled = frozenset(args.disable)

    result = scan_path(
        args.path,
        globs=globs,
        disabled=disabled,
        max_files=args.max_files,
        max_bytes=args.max_bytes,
    )

    verdict = compute_verdict(result, strict=args.strict)
    rc = exit_code_for(verdict, strict=args.strict)

    if args.json:
        stdout.write(format_json(result, strict=args.strict, include_info=args.include_info))
    else:
        # docs/CONVENTIONS.md Stdout / stderr discipline: a silent rc=0
        # text-mode run must produce zero bytes on stdout so downstream
        # jq / test -s / | head CI wrappers piping the tool's stdout can
        # rely on empty stdout meaning "nothing to look at".
        # mcpservercheck follows Convention B (severity-tiered), so rc=0
        # means verdict healthy with no HIGH / MEDIUM finding (and no
        # --strict escalation); the three-line verdict / counts /
        # visibility summary is diagnostic prose in that case and routes
        # to stderr. On non-zero rc the same block frames actionable
        # findings and stays on stdout so consumers that already scrape
        # stdout for MSC-* rule codes are unchanged. format_text() is
        # deliberately untouched so a caller that imports it as a
        # library still gets the same self-contained report string; the
        # routing decision lives in the CLI.
        text_output = format_text(result, strict=args.strict, include_info=args.include_info)
        if rc == 0:
            stderr.write(text_output)
        else:
            stdout.write(text_output)

    return rc


def main(argv: Optional[Sequence[str]] = None,
         stdout=None, stderr=None) -> int:
    """Run the command. A crash exits with 2, because 1 means "warnings only"."""
    try:
        return _main(argv, stdout, stderr)
    except Exception as exc:
        try:
            text = ascii(str(exc))[1:-1]
        except Exception:
            text = "(no message)"
        err = stderr if stderr is not None else sys.stderr
        try:
            err.write("mcpservercheck: internal error: %s: %s\n" % (type(exc).__name__, text))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            if err is sys.stderr:
                sys.stderr = None
        return 2
