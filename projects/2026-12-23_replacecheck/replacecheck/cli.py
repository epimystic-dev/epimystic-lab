"""Command line for replacecheck."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional, Sequence, TextIO, Tuple

from . import __version__
from .model import Options
from .names import NameProblem, parse_names
from .places import Pair
from .record import OUTSIDE, RecordError, check_date, check_pair, parse
from .report import TOOL, visible, write_json, write_text
from .rules import ALL_RULES
from .scanner import Job, ScanResult, exit_code, scan
from .tree import ScopeProblem, Text, decode, from_list, from_paths

BOMS = (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")


class Stop(Exception):
    """The run cannot give an answer."""


class _Once(argparse.Action):
    """An option with one value.  A second one is refused, not taken in place of the first."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("argument " + str(option_string) + ": may be given only once")
        setattr(namespace, self.dest, values)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):
        super().error(visible(message))


def _parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog=TOOL,
        usage="%(prog)s [options] OLD NEW [PATH ...]\n       %(prog)s [options] --record FILE [PATH ...]",
        description="Has OLD really been replaced by NEW? Reads a source tree offline and asks for two proofs: that nothing here "
                    "uses the old name any more, and that something here uses the new one. A name may have several forms, "
                    "separated by commas: Old-Lib,oldlib.",
        epilog="Paths in the report and in a record start at PATH when it is one folder, else at the current folder. Exit "
               "codes: 0 replaced and nothing left to do; 1 something needs a look; 2 not replaced, or no answer is possible.")
    p.add_argument("words", nargs="*", metavar="OLD NEW [PATH ...]", help=argparse.SUPPRESS)
    p.add_argument("--version", action="version", version=TOOL + " " + __version__)
    p.add_argument("--record", action=_Once, metavar="FILE", help="check every replacement listed in this JSON record")
    p.add_argument("--skip", action="append", default=[], metavar="GLOB", help="leave files or folders out; the report lists them (repeatable)")
    p.add_argument("--files-from", action=_Once, metavar="FILE",
                   help="read the list of files to check from FILE, or from standard input when FILE is -")
    p.add_argument("--outside", action="append", default=[], choices=OUTSIDE,
                   help="say what lives outside this tree: what provides OLD, what provides NEW, or the callers (repeatable)")
    p.add_argument("--package", action="store_true",
                   help="both names are packages or modules: in Python and JavaScript files a variable, function or "
                        "class that is called the same does not count, and in YAML files a key only in a list of packages")
    p.add_argument("--gone", action="store_true", help="the old name is expected to have left no trace")
    p.add_argument("--exact", action="store_true", help="do not look for the old name in other spellings")
    p.add_argument("--today", action=_Once, metavar="YYYY-MM-DD", help="the date to check end dates against")
    p.add_argument("--json", action="store_true", help="print one JSON document")
    p.add_argument("--strict", action="store_true", help="INFO findings need attention too")
    p.add_argument("--include-info", action="store_true", help="show INFO findings")
    p.add_argument("--disable", action="append", default=[], metavar="RULE_ID",
                   help="hide the findings of one rule (repeatable); the state still decides the exit code")
    p.add_argument("--list-rules", action="store_true", help="print the rules and exit")
    return p


def _arguments(argv: Optional[Sequence[str]]) -> argparse.Namespace:
    """Options may stand anywhere; after -- there are only names and paths."""
    argv = list(sys.argv[1:] if argv is None else argv)
    cut = argv.index("--") if "--" in argv else len(argv)
    args = _parser().parse_intermixed_args(argv[:cut])
    args.words = list(args.words or []) + argv[cut + 1:]
    return args


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None, stdin: Optional[TextIO] = None) -> int:
    """Run the command.  Whatever goes wrong exits with 2, because 1 means "warnings only"."""
    out, err = stdout or sys.stdout, stderr or sys.stderr
    try:
        try:
            code = _main(argv, out, err, stdin or sys.stdin)
        except SystemExit as stop:               # --help, --version or a wrong call
            code = stop.code
            out, err = sys.stdout, sys.stderr    # the parser writes there
        for stream in (out, err):
            if stream is not None:
                stream.flush()
        return code
    except Exception as e:
        try:
            err.write(TOOL + ": " + visible("internal error: " + type(e).__name__ + ": " + str(e)) + "\n")
        except Exception:
            pass                                 # nobody reads the message, but the exit code is still 2
        for stream in (out, err):
            _give_up_on(stream)
        return 2


def _give_up_on(stream: Optional[TextIO]) -> None:
    """If a stream is broken, send its rest nowhere: a failure at exit would change the exit code."""
    try:
        if stream is not None:
            stream.flush()
    except Exception:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
        except Exception:
            pass


def _main(argv: Optional[Sequence[str]], out: TextIO, err: TextIO, stdin: TextIO) -> int:
    args = _arguments(argv)
    try:
        _check_rule_ids(args.disable)
        if args.list_rules:
            for r in ALL_RULES:
                out.write(r.id + " " + r.severity.value + " " + r.title + "\n")
            return 0
        res, options = _run(args, stdin)
    except (Stop, NameProblem, RecordError, ScopeProblem) as e:
        return _no_answer(args, str(e), "error: " + str(e), out, err)
    except Exception as e:
        problem = "internal error: " + type(e).__name__ + ": " + str(e)
        return _no_answer(args, problem, problem, out, err)
    rc = exit_code(res.verdict)
    if args.json:
        write_json(res, out)
    else:
        write_text(res, options, out if rc else err)
    return rc


def _no_answer(args: argparse.Namespace, problem: str, line: str, out: TextIO, err: TextIO) -> int:
    err.write(TOOL + ": " + visible(line) + "\n")
    if args.json:
        write_json(ScanResult(_source(args), errors=[problem]), out)
    return 2


def _paths(args: argparse.Namespace) -> List[str]:
    return args.words[2:] if args.record is None else args.words


def _source(args: argparse.Namespace) -> str:
    """What the report calls the thing that was read."""
    return "files listed in " + args.files_from if args.files_from is not None else ",".join(_paths(args) or ["."])


def _bytes_of(name: str, what: str) -> bytes:
    try:
        with open(name, "rb") as fh:
            return fh.read()
    except (OSError, ValueError) as e:
        raise Stop("cannot read " + what + " " + name + ": " + (getattr(e, "strerror", None) or str(e)))


def _text_of(data: bytes, what: str) -> str:
    got = decode(data)
    if not isinstance(got, Text) or not got.clean:
        raise Stop(what + " is not UTF-8 text")
    return got.text


def _list_of(name: str, stdin: TextIO) -> List[str]:
    data = stdin.buffer.read() if name == "-" else _bytes_of(name, "the file list")
    if b"\x00" in data and not data.startswith(BOMS):       # git ls-files -z
        try:
            items = data.decode("utf-8").split("\x00")
        except UnicodeDecodeError:
            raise Stop("the file list is not UTF-8 text")
    else:
        items = _text_of(data, "the file list").split("\n")
    items = [x for x in items if x]
    if not items:
        raise Stop("the file list is empty")
    return items


def _jobs(args: argparse.Namespace) -> List[Job]:
    """The replacements to judge: the one on the command line, or those of the record."""
    if args.record is None:
        if len(args.words) < 2:
            raise Stop("give the old name and the new name, or --record FILE")
        old, new = parse_names(args.words[0], "OLD"), parse_names(args.words[1], "NEW")
        check_pair(old, new, "OLD and NEW")
        return [Job(Pair(old, new, args.exact, args.package), None, frozenset(args.outside), args.gone)]
    if args.gone or args.outside or args.exact or args.package:
        raise Stop("with --record, write gone, outside, exact and package into the record")
    text = _text_of(_bytes_of(args.record, "the record"), "the record " + args.record)
    try:
        entries = parse(text)
    except RecordError as e:
        raise Stop("record " + args.record + ": " + str(e))
    return [Job(Pair(e.old, e.new, e.exact, e.package), e, e.outside, bool(e.gone)) for e in entries]


def _check_rule_ids(given: Sequence[str]) -> None:
    known = {r.id for r in ALL_RULES}
    bad = [d for d in given if d not in known]
    if bad:
        raise Stop("unknown rule id: " + ", ".join(bad) + " (see --list-rules)")
    if "RPL-000" in given:
        raise Stop("RPL-000 cannot be disabled: it reports what was not judged")


def _run(args: argparse.Namespace, stdin: TextIO) -> Tuple[ScanResult, Options]:
    today = "" if args.today is None else check_date(args.today, "--today")
    jobs = _jobs(args)
    paths, source = _paths(args), _source(args)
    own = [] if args.record is None else [args.record]
    if args.files_from is None:
        scope = from_paths(paths or ["."], args.skip, own)
    elif paths:
        raise Stop("give paths or --files-from, not both")
    else:
        scope = from_list(_list_of(args.files_from, stdin), args.skip, own)
    options = Options(args.strict, args.include_info, tuple(args.disable), today)
    res = scan(jobs, scope, options, source)
    if not res.files_scanned:
        why = "; ".join(n.path + ": " + n.why for n in res.unread[:3]) + ("; ..." if len(res.unread) > 3 else "")
        raise Stop("no file could be read under " + source + (" (" + why + ")" if why else ""))
    if len(paths) == 1 and os.path.isdir(paths[0]) and os.path.normpath(paths[0]) != ".":
        res.base = paths[0]
    return res, options
