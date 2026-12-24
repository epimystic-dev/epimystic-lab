"""Command-line interface for ``jsonldiff``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Iterable, Optional, Sequence

from . import __version__
from .core import Change, diff_streams


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jsonldiff",
        description=(
            "Semantic diff between two JSONL streams. Records are compared "
            "structurally, with per-path added / removed / changed events, "
            "so ordering and whitespace inside a JSON object no longer "
            "obscures real differences."
        ),
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"jsonldiff {__version__}",
    )
    p.add_argument("baseline", help="Baseline JSONL file.")
    p.add_argument("candidate", help="Candidate JSONL file.")
    p.add_argument(
        "--key",
        default=None,
        metavar="PATH",
        help=(
            "Dotted path used to align records by value instead of by line "
            "position (e.g. 'id' or 'meta.run_id')."
        ),
    )
    p.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Dotted path to ignore. Repeatable. Matches the exact path OR any "
            "sub-path underneath it."
        ),
    )
    p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    p.add_argument(
        "--max-diffs",
        type=_at_least_one,
        default=None,
        metavar="N",
        help="Stop after N differences, 1 or more (default: report all).",
    )
    p.add_argument(
        "--exit-code",
        action="store_true",
        help="Exit 1 if any differences were found (default: always exit 0).",
    )
    p.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress the trailing summary line.",
    )
    return p


def _at_least_one(text: str) -> int:
    """A limit of 0 would report "no differences" for files that differ."""
    try:
        number = int(text)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError("must be a whole number, 1 or more")
    return number


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        baseline_f = open(args.baseline, "rb")
    except OSError as exc:
        print(f"jsonldiff: cannot read baseline {args.baseline}: {exc}", file=sys.stderr)
        return 2
    try:
        candidate_f = open(args.candidate, "rb")
    except OSError as exc:
        baseline_f.close()
        print(
            f"jsonldiff: cannot read candidate {args.candidate}: {exc}",
            file=sys.stderr,
        )
        return 2

    diffs = 0
    parse_errors = 0
    try:
        for change in diff_streams(
            baseline_f,
            candidate_f,
            key=args.key,
            ignore=args.ignore,
            max_diffs=args.max_diffs,
        ):
            diffs += 1
            if change.kind.startswith("parse_error"):
                parse_errors += 1
            if args.format == "json":
                # Default ASCII escaping: lossless once parsed, and it cannot
                # crash a console that cannot encode a non-ASCII value.
                print(json.dumps(change.to_json()))
            else:
                # One line per change; a newline inside a key name is
                # rendered as <U+000A> rather than starting a forged line.
                print(_visible(_format_text(change)))
    finally:
        baseline_f.close()
        candidate_f.close()

    if not args.quiet and args.format == "text":
        _print_summary(diffs, parse_errors)

    if parse_errors:
        return 2
    if args.exit_code and diffs:
        return 1
    return 0


def main(*args, **kwargs) -> int:
    """Run the command. A crash exits with 2, because 1 means "differences found"."""
    try:
        return _main(*args, **kwargs)
    except Exception as exc:
        try:
            text = ascii(str(exc))[1:-1]
        except Exception:
            text = "(no message)"
        try:
            sys.stderr.write("jsonldiff: internal error: %s: %s\n" % (type(exc).__name__, text))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            sys.stderr = None
        return 2


def _visible(text: str) -> str:
    """Render text so that every character is printable ASCII.

    Any character outside printable ASCII is written as <U+XXXX>. There are
    two reasons, and both matter for this tool in particular:

    * A report must never crash on a console that cannot encode what it is
      reporting. A Windows console using code page 1252 cannot encode a
      zero-width space or a Cyrillic letter, and the change lines this tool
      prints echo record values and key names that may hold exactly those
      characters. Echoing them raw crashed the reporter mid-write, so such
      inputs produced a traceback and no difference at all.
    * A hidden character must be made visible in the report, not echoed
      raw and so concealed a second time in the very output meant to expose
      it (two values that differ only by an invisible character would
      otherwise print as identical).
    """
    out = []
    for ch in text:
        cp = ord(ch)
        if 32 <= cp < 127:
            out.append(ch)
        else:
            out.append("<U+%04X>" % cp)
    return "".join(out)


def _format_text(c: Change) -> str:
    header = f"line {c.position}"
    if c.key is not None:
        header += f" key={_pretty(c.key)}"
    if c.kind == "changed":
        return f"  {header}  {c.path}: {_pretty(c.baseline)} -> {_pretty(c.candidate)}"
    if c.kind == "added":
        return f"  {header}  + {c.path}: {_pretty(c.candidate)}"
    if c.kind == "removed":
        return f"  {header}  - {c.path}: {_pretty(c.baseline)}"
    if c.kind == "missing_in_baseline":
        return f"  {header}  MISSING in baseline (candidate: {_pretty(c.candidate)})"
    if c.kind == "missing_in_candidate":
        return f"  {header}  MISSING in candidate (baseline: {_pretty(c.baseline)})"
    if c.kind == "parse_error_baseline":
        return f"  {header}  PARSE ERROR (baseline): {c.baseline}"
    if c.kind == "parse_error_candidate":
        return f"  {header}  PARSE ERROR (candidate): {c.candidate}"
    return f"  {header}  {c.kind}: {c.path}"


def _pretty(value) -> str:
    try:
        s = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        s = repr(value)
    if len(s) > 200:
        s = s[:197] + "..."
    return s


def _print_summary(diffs: int, parse_errors: int) -> None:
    if diffs == 0:
        print("jsonldiff: no differences", file=sys.stderr)
        return
    msg = f"jsonldiff: {diffs} difference(s)"
    if parse_errors:
        msg += f", {parse_errors} parse error(s)"
    print(msg, file=sys.stderr)
