"""Command-line interface for ``envcheck``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .core import CheckOptions, Diagnostic, check, parse


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="envcheck",
        description=(
            "Drift and secret checks for dotenv files. Compares a template "
            "(e.g. .env.example) against an actual .env, flags key drift, "
            "syntax issues, and probable credentials pasted into either."
        ),
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"envcheck {__version__}",
    )
    p.add_argument(
        "template",
        nargs="?",
        default=".env.example",
        help="Template path (default: .env.example).",
    )
    p.add_argument(
        "env",
        nargs="?",
        default=None,
        help="Actual env path (default: .env if it exists, else drift skipped).",
    )
    p.add_argument(
        "--no-drift",
        action="store_true",
        help="Skip the template<->env drift comparison.",
    )
    p.add_argument(
        "--no-secrets",
        action="store_true",
        help="Skip the credential-pattern check.",
    )
    p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help=(
            "Shortcut for --format json. Preferred flag; --format json is "
            "retained for compatibility."
        ),
    )
    p.add_argument(
        "--max-issues",
        type=int,
        default=None,
        help="Stop after N issues (default: report all).",
    )
    p.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress the final summary line.",
    )
    return p


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.json:
        args.format = "json"

    template_path = Path(args.template)
    if not template_path.exists():
        print(f"envcheck: template not found: {template_path}", file=sys.stderr)
        return 2

    env_path: Optional[Path]
    if args.env is not None:
        env_path = Path(args.env)
        if not env_path.exists():
            print(f"envcheck: env not found: {env_path}", file=sys.stderr)
            return 2
    else:
        default_env = Path(".env")
        env_path = default_env if default_env.exists() else None

    try:
        template = parse(template_path)
    except OSError as exc:
        print(f"envcheck: cannot read template {template_path}: {exc}", file=sys.stderr)
        return 2

    env_parse = None
    if env_path is not None:
        try:
            env_parse = parse(env_path)
        except OSError as exc:
            print(f"envcheck: cannot read env {env_path}: {exc}", file=sys.stderr)
            return 2

    opts = CheckOptions(
        drift=not args.no_drift,
        secrets=not args.no_secrets,
        max_issues=args.max_issues,
    )
    diags = check(template, env_parse, opts)

    if args.format == "json":
        files_scanned = 1 + (1 if env_path is not None else 0)
        _emit_json(
            diags,
            str(template_path),
            str(env_path) if env_path else None,
            files_scanned=files_scanned,
        )
    else:
        _emit_text(diags, str(template_path), str(env_path) if env_path else None)

    if not args.quiet and args.format == "text":
        _summary(diags)

    return 0 if not diags else 1


def main(*args, **kwargs):
    """Run the command. A crash exits with 2, because 1 means "findings"."""
    try:
        return _main(*args, **kwargs)
    except Exception as exc:
        text = ascii(str(exc))[1:-1]
        sys.stderr.write("envcheck: internal error: %s: %s\n" % (type(exc).__name__, text))
        return 2


def _file_for(d: Diagnostic, tpath: str, epath: Optional[str]) -> str:
    if d.source == "env" and epath is not None:
        return epath
    return tpath


def _emit_json(
    diags: List[Diagnostic],
    tpath: str,
    epath: Optional[str],
    *,
    files_scanned: int,
) -> None:
    findings: List[dict] = []
    by_code: dict = {}
    for d in diags:
        record = {
            "code": d.code,
            "line": d.line,
            "column": d.column,
            "message": d.message,
            "file": _file_for(d, tpath, epath),
        }
        if d.key is not None:
            record["key"] = d.key
        findings.append(record)
        by_code[d.code] = by_code.get(d.code, 0) + 1

    # The paths the user actually named; comma-joined when both are present.
    # Mirrors the multi-path source convention jwtcheck locked 2026-10-22 and
    # keeps per-finding `file` attribution authoritative for per-file joins.
    source = tpath if epath is None else f"{tpath},{epath}"

    payload = {
        "tool": "envcheck",
        "version": __version__,
        "source": source,
        "findings": findings,
        "summary": {
            "total_findings": len(findings),
            "files_scanned": files_scanned,
            "by_code": by_code,
        },
    }
    # Default ASCII escaping: lossless once parsed, and it cannot crash a
    # console that cannot encode a non-ASCII key or path.
    print(json.dumps(payload))


def _visible(text: str) -> str:
    """Render text so that every character is printable ASCII.

    Any character outside printable ASCII is written as <U+XXXX>. There are
    two reasons, and both matter for this tool in particular:

    * A report must never crash on a console that cannot encode what it is
      reporting. A Windows console using code page 1252 cannot encode a
      zero-width space or a Cyrillic letter, and the diagnostics this tool
      prints echo file paths and key names that may hold exactly those
      characters. Echoing them raw crashed the reporter mid-write, so such
      inputs produced a traceback and no diagnostic at all.
    * A hidden character must be made visible in the report, not echoed
      raw and so concealed a second time in the very output meant to expose
      it (a key that looks Latin but is not is a drift bug of its own).
    """
    out = []
    for ch in text:
        cp = ord(ch)
        if 32 <= cp < 127:
            out.append(ch)
        else:
            out.append("<U+%04X>" % cp)
    return "".join(out)


def _emit_text(diags: List[Diagnostic], tpath: str, epath: Optional[str]) -> None:
    for d in diags:
        # One line per diagnostic; a newline inside echoed input is rendered
        # as <U+000A> rather than starting a forged line of its own.
        print(_visible(d.format(_file_for(d, tpath, epath))))


def _summary(diags: List[Diagnostic]) -> None:
    by_code: dict[str, int] = {}
    for d in diags:
        by_code[d.code] = by_code.get(d.code, 0) + 1
    total = len(diags)
    if total == 0:
        print("envcheck: no issues", file=sys.stderr)
        return
    parts = ", ".join(f"{k}: {v}" for k, v in sorted(by_code.items()))
    print(f"envcheck: {total} issue(s) ({parts})", file=sys.stderr)
