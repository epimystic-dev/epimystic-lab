"""Command-line entry for renovatelint.

Invokable as ``python -m renovatelint`` (via __main__.py). argparse
owns ``--help`` and unknown-flag handling, keeping the exit-code
contract documented in CONVENTIONS.md intact.
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .report import write_json, write_text
from .rules import REGISTRY
from .scanner import scan_paths
from .types import DEFAULT_MIN_QUARANTINE_DAYS, Options
from .verdict import exit_code


def _parse_argv(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="renovatelint",
        description=(
            "Static linter for Renovate bot config files. Flags "
            "twelve shape defects enabling supply-chain, "
            "unguarded-automerge, and credential-leak attacks "
            "against Renovate-managed dependency updates."
        ),
    )
    p.add_argument(
        "--version", action="version",
        version="renovatelint " + __version__,
    )
    p.add_argument(
        "paths", nargs="+",
        help=(
            "renovate.json / .renovaterc / package.json file(s) or "
            "directory(ies) to scan"
        ),
    )
    p.add_argument(
        "--json", action="store_true",
        help="emit machine-readable JSON instead of text",
    )
    p.add_argument(
        "--strict", action="store_true",
        help=(
            "surface INFO rules and treat INFO-only outcomes as "
            "needs-attention"
        ),
    )
    p.add_argument(
        "--include-info", action="store_true",
        help="surface INFO rules in output (without upgrading verdict)",
    )
    p.add_argument(
        "--disable", action="append", default=[],
        metavar="RULE_ID",
        help="disable a rule (repeatable)",
    )
    p.add_argument(
        "--only", action="append", default=[],
        metavar="RULE_ID",
        help="run only the given rule (repeatable)",
    )
    p.add_argument(
        "--min-quarantine-days", type=int,
        default=DEFAULT_MIN_QUARANTINE_DAYS,
        metavar="N",
        help=(
            "RNV-010 quarantine floor in days (default: "
            + str(DEFAULT_MIN_QUARANTINE_DAYS) + ")"
        ),
    )
    return p.parse_args(list(argv))


def _main(
    argv: Optional[Sequence[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    args = _parse_argv(argv if argv is not None else sys.argv[1:])
    known = [r.id for r in REGISTRY]
    unknown = [r for r in args.disable + args.only if r not in known]
    if unknown:
        stderr.write("renovatelint: unknown rule id(s): " + ", ".join(sorted(unknown)) + "\n")
        stderr.write("renovatelint: known: " + ", ".join(known) + "\n")
        return 2
    options = Options(
        strict=args.strict,
        include_info=args.include_info,
        disabled=tuple(args.disable),
        only=tuple(args.only),
        min_quarantine_days=args.min_quarantine_days,
    )
    result = scan_paths(args.paths, options)
    rc = exit_code(result.verdict, options)
    if args.json:
        write_json(result, stdout)
    else:
        if rc == 0:
            write_text(result, stderr)
        else:
            write_text(result, stdout)
    return rc


def main(
    argv: Optional[Sequence[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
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
            err.write("renovatelint: internal error: %s: %s\n" % (type(exc).__name__, text))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            if err is sys.stderr:
                sys.stderr = None
        return 2


__all__ = ["main"]
