"""Command-line entry point for licensechain."""

from __future__ import annotations
import argparse
import sys
from typing import List, Optional

from . import __version__
from .loader import load_manifest, LoadError
from .rules import check_chain, Severity
from .report import format_text, format_json, compute_exit_code


# docs/CONVENTIONS.md Stdout / stderr discipline: a silent rc=0 text-mode
# run must produce zero bytes on stdout, so downstream `jq` / `test -s`
# / `| head` consumers can rely on empty stdout meaning "nothing to look
# at". The "no findings" summary is diagnostic prose and belongs on
# stderr. `format_text()` is unchanged and remains the public formatter
# API; the routing decision lives in the CLI so a caller that imports
# `format_text` directly still gets a self-contained report string.
CLEAN_TEXT_SUMMARY = "no findings\n"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="licensechain",
        description=(
            "Offline license-chain hygiene linter for AI supply chains "
            "(dataset -> model -> application). Reads a JSON manifest and "
            "reports missing licenses, incompatible combinations, dropped "
            "copyleft obligations, and share-alike violations."
        ),
    )
    p.add_argument(
        "manifest",
        nargs="?",
        default="-",
        help="path to a manifest JSON file (or '-' to read from stdin)",
    )
    p.add_argument(
        "--json", action="store_true",
        help="emit findings as JSON instead of human-readable text",
    )
    p.add_argument(
        "--strict", action="store_true",
        help="promote warnings to errors for exit-code purposes",
    )
    p.add_argument(
        "--include-info", action="store_true",
        help="include severity=INFO findings (e.g. orphan components)",
    )
    p.add_argument(
        "--version", action="version",
        version=f"licensechain {__version__}",
    )
    return p


def _read_source(path: str) -> tuple[str, str]:
    """Return (text, label). label is used in the report header."""
    if path == "-":
        return sys.stdin.read(), "<stdin>"
    return path, path


def _main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    source, label = _read_source(args.manifest)
    try:
        chain = load_manifest(source)
    except LoadError as e:
        # Structural manifest failures go to stderr and exit 2 (matches
        # convention: 2 = something the user must fix before results
        # are trustworthy).
        print(f"licensechain: manifest load error: {e}", file=sys.stderr)
        return 2
    except RecursionError:
        # Reachable via a hostile JSON payload nested past the interpreter's
        # recursion limit (json's C decoder falls back to Python at depth).
        print(
            "licensechain: manifest is too deeply nested to parse safely",
            file=sys.stderr,
        )
        return 2

    try:
        findings = check_chain(chain)
    except RecursionError:
        # Reachable via a pathologically-deep SPDX expression on a
        # component's `license` field (many chained AND/OR, or hundreds of
        # nested parentheses).
        print(
            "licensechain: analysis exceeded recursion depth "
            "(a license expression is pathologically nested)",
            file=sys.stderr,
        )
        return 2

    if not args.include_info:
        findings = [f for f in findings if f.severity != Severity.INFO]

    if args.json:
        sys.stdout.write(format_json(findings, source_label=label))
    elif findings:
        sys.stdout.write(format_text(findings, source_label=label))
    else:
        sys.stderr.write(CLEAN_TEXT_SUMMARY)

    return compute_exit_code(findings, strict=args.strict)


def main(*args, **kwargs):
    """Run the command. A crash exits with 2, because 1 means "warnings only"."""
    try:
        return _main(*args, **kwargs)
    except Exception as exc:
        try:
            text = ascii(str(exc))[1:-1]
        except Exception:
            text = "(no message)"
        try:
            sys.stderr.write("licensechain: internal error: %s: %s\n" % (type(exc).__name__, text))
        except Exception:
            # stderr is closed or full; the exit code still counts. Python would
            # flush sys.stderr again at exit and end with 120.
            sys.stderr = None
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
