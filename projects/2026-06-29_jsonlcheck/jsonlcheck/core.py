"""Streaming JSONL validation core.

Reads a line-delimited JSON stream one line at a time, yielding structured
Issue records. The reader never accumulates lines in memory beyond the line
currently being parsed.

Checks performed (all on by default; all but the first two can be disabled
via Options):

    parse           per-line JSON parse (line:column on failure)
    nesting depth   reject arrays and objects nested deeper than 256 levels
    bom             reject byte-order marks at the start of file or a line
    blank_lines     reject blank or whitespace-only lines
    nan_inf         reject NaN / Infinity / -Infinity numeric literals
                    (RFC 8259 forbids them; stdlib accepts them by default)
    duplicate_keys  reject duplicate keys in any object on a line
    control_chars   reject U+0000..U+001F inside JSON string values
                    (RFC 8259 forbids unescaped control chars; some
                    producers emit them literally)
    homogeneous     all non-empty lines must share the same JSON top-level
                    type (object/array/string/number/bool/null)
    required_keys   if the top-level is an object, require these keys
    final_newline   the file must end with a single trailing newline

The reader does not enforce a schema beyond these structural rules; pair
with a JSON Schema validator if field-level checks are needed.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import zlib
from dataclasses import dataclass, field
from enum import Enum
from typing import IO, BinaryIO, Iterable, Iterator, List, Optional, Sequence, Union

from ._jsonguard import MAX_DEPTH, check_depth

PathLike = Union[str, "os.PathLike[str]"]

_UTF8_BOM = "\uFEFF"
_TOO_DEEP = f"nesting deeper than {MAX_DEPTH} levels"
_TOP_LEVEL_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "number": (int, float),
    "bool": bool,
    "null": type(None),
}


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class Issue:
    """A single validation finding for one line of a JSONL stream."""

    line: int           # 1-based line number
    column: Optional[int]  # 1-based column, or None if not applicable
    code: str           # short stable identifier, e.g. "parse-error"
    message: str        # human-readable detail
    severity: Severity = Severity.ERROR

    def format(self, path: str = "<stdin>") -> str:
        col = f":{self.column}" if self.column is not None else ""
        return f"{path}:{self.line}{col}: {self.severity.value}: [{self.code}] {self.message}"


@dataclass
class Options:
    """Per-run validation options. All checks default to enabled."""

    bom: bool = True
    blank_lines: bool = True
    nan_inf: bool = True
    duplicate_keys: bool = True
    control_chars: bool = True
    homogeneous: bool = False  # opt-in: not all files are homogeneous
    required_keys: Sequence[str] = field(default_factory=tuple)
    final_newline: bool = True
    max_issues: Optional[int] = None  # stop yielding after N (None = no cap)


# ---------- duplicate-key-rejecting JSON decoder ----------

class _DuplicateKey(ValueError):
    pass


def _no_dup_object_pairs(pairs: List[tuple]) -> dict:
    """object_pairs_hook for json.loads that rejects duplicate keys."""
    seen: dict = {}
    for k, v in pairs:
        if k in seen:
            raise _DuplicateKey(f"duplicate object key: {k!r}")
        seen[k] = v
    return seen


# ---------- control-char detector ----------

# RFC 8259 section 7: unescaped characters U+0000..U+001F are forbidden inside a
# JSON string. The json module accepts them when strict=False (its default
# is True, but the error message is generic). We pre-scan the raw bytes for
# control chars inside string contexts and surface a clearer error.
def _find_unescaped_control(raw: str) -> Optional[int]:
    """Return the 0-based offset of a forbidden control char inside a string,
    or None if none found. Scans top to bottom respecting backslash escapes
    and the in-string flag. Returns the first offset found."""
    in_str = False
    escape = False
    for i, ch in enumerate(raw):
        if escape:
            escape = False
            continue
        if ch == "\\" and in_str:
            escape = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            o = ord(ch)
            if o < 0x20:
                return i
    return None


# ---------- line iterator ----------

def _open_binary(path: PathLike) -> BinaryIO:
    """Open a path for reading lines of bytes, auto-detecting gzip."""
    p = os.fspath(path)
    if p.endswith(".gz"):
        return gzip.open(p, "rb")
    return open(p, "rb")


class _ReadError(Exception):
    """Internal sentinel: a stream read failed after ``lineno`` lines were
    successfully read. Callers convert this into a structured Issue."""

    def __init__(self, lineno: int, code: str, message: str) -> None:
        super().__init__(message)
        self.lineno = lineno
        self.code = code


def iter_lines(stream: Union[IO[str], IO[bytes]]) -> Iterator[tuple]:
    """Yield (lineno, raw_line_without_terminator, ended_with_newline) tuples.
    The line is bytes if the stream is binary. A final line with no terminator
    is yielded with ended_with_newline=False. In a binary stream only LF and
    CRLF end a line; a text stream splits lines as it was opened to do.

    Raises ``_ReadError`` if the underlying stream fails (truncated gzip, I/O
    error, invalid UTF-8 in a text stream). The lineno on the exception is the
    number of the line after the last one yielded."""
    lineno = 0
    while True:
        try:
            raw = stream.readline()
        except UnicodeDecodeError as exc:
            # Only a text stream of the caller gets here. It decodes a block
            # of many lines at once, so the line of the bad byte is unknown.
            raise _ReadError(
                lineno + 1,
                "encoding-error",
                f"invalid UTF-8: {exc.reason} (byte 0x{exc.object[exc.start]:02x}) "
                "in this line or a later one; nothing from here on was checked",
            ) from exc
        except EOFError as exc:
            # gzip raises this when the stream ends before the end-of-stream
            # marker; treat as truncated input rather than a crash.
            raise _ReadError(lineno + 1, "read-error", f"truncated input: {exc}") from exc
        except (OSError, zlib.error) as exc:
            # BadGzipFile (subclass of OSError) or zlib.error surfaces
            # mid-stream when the gzip data is corrupt past the header;
            # also covers general I/O.
            raise _ReadError(lineno + 1, "read-error", f"read failed: {exc}") from exc
        if not raw:
            return
        lineno += 1
        lf, crlf = (b"\n", b"\r\n") if isinstance(raw, bytes) else ("\n", "\r\n")
        ended = raw.endswith(lf)
        # strip exactly one trailing newline (LF or CRLF) but no other ws
        if raw.endswith(crlf):
            body = raw[:-2]
        elif ended:
            body = raw[:-1]
        else:
            body = raw
        yield lineno, body, ended


# ---------- main check loop ----------

def check_stream(
    stream: Union[IO[str], IO[bytes]], *, options: Optional[Options] = None
) -> Iterator[Issue]:
    """Yield Issue records for a single JSONL stream.

    Open the stream in binary mode: each line is then decoded as UTF-8 by
    itself, and a bad byte is an error of its line only. A text stream works
    too, but the check ends at the first byte that the stream cannot decode."""
    opts = options or Options()
    issued = 0
    seen_top_level: Optional[str] = None
    last_ended_with_newline = True
    saw_any_line = False

    def emit(issue: Issue) -> Iterator[Issue]:
        nonlocal issued
        issued += 1
        yield issue

    line_iter = iter_lines(stream)
    while True:
        try:
            lineno, body, ended = next(line_iter)
        except StopIteration:
            break
        except _ReadError as exc:
            yield Issue(
                line=exc.lineno,
                column=None,
                code=exc.code,
                message=str(exc),
            )
            return
        saw_any_line = True
        last_ended_with_newline = ended

        if isinstance(body, bytes):
            try:
                body = body.decode("utf-8")
            except UnicodeDecodeError as exc:
                # Columns count characters, without a BOM, as for the other codes.
                before = body[:exc.start].decode("utf-8").lstrip(_UTF8_BOM)
                yield from emit(Issue(
                    line=lineno,
                    column=len(before) + 1,
                    code="encoding-error",
                    message=f"invalid UTF-8: {exc.reason} (byte 0x{body[exc.start]:02x})",
                ))
                if opts.max_issues and issued >= opts.max_issues:
                    return
                continue

        # BOM: always strip (so subsequent parse can succeed); only flag it
        # if the check is enabled. Stripping silently when bom=False matches
        # the user's stated intent: don't tell me about BOMs, just handle them.
        if body.startswith(_UTF8_BOM):
            if opts.bom:
                yield from emit(Issue(
                    line=lineno,
                    column=1,
                    code="bom",
                    message="line begins with a UTF-8 byte-order mark (U+FEFF); strip it",
                ))
                if opts.max_issues and issued >= opts.max_issues:
                    return
            body = body.lstrip(_UTF8_BOM)

        # blank line
        if not body or body.strip() == "":
            if opts.blank_lines:
                yield from emit(Issue(
                    line=lineno,
                    column=None,
                    code="blank-line",
                    message="line is blank or whitespace-only",
                ))
                if opts.max_issues and issued >= opts.max_issues:
                    return
            continue

        # control chars inside strings (pre-scan)
        if opts.control_chars:
            off = _find_unescaped_control(body)
            if off is not None:
                yield from emit(Issue(
                    line=lineno,
                    column=off + 1,
                    code="control-char",
                    message=(
                        f"unescaped control character U+{ord(body[off]):04X} "
                        f"in JSON string"
                    ),
                ))
                if opts.max_issues and issued >= opts.max_issues:
                    return
                # continue with parse anyway to surface other issues

        # primary parse with chosen options
        parse_kwargs: dict = {}
        if opts.duplicate_keys:
            parse_kwargs["object_pairs_hook"] = _no_dup_object_pairs
        # If the user opted out of control-char checking, tell the stdlib
        # parser to also tolerate literal control chars inside strings.
        if not opts.control_chars:
            parse_kwargs["strict"] = False
        try:
            # How deep json.loads can go depends on the Python version.
            # check_depth sets one limit; RecursionError is the net below it.
            check_depth(body)
            value = json.loads(body, **parse_kwargs)
        except RecursionError:
            yield from emit(Issue(
                line=lineno,
                column=None,
                code="nesting-depth",
                message=_TOO_DEEP,
            ))
            if opts.max_issues and issued >= opts.max_issues:
                return
            continue
        except json.JSONDecodeError as e:
            yield from emit(Issue(
                line=lineno,
                column=e.colno,
                code="nesting-depth" if e.msg == _TOO_DEEP else "parse-error",
                message=f"{e.msg}",
            ))
            if opts.max_issues and issued >= opts.max_issues:
                return
            continue
        except ValueError as e:
            # From the hook, or a number with more digits than Python converts.
            yield from emit(Issue(
                line=lineno,
                column=None,
                code="duplicate-key" if isinstance(e, _DuplicateKey) else "parse-error",
                message=str(e),
            ))
            if opts.max_issues and issued >= opts.max_issues:
                return
            continue

        # NaN / Infinity check (the stdlib json accepts them with
        # allow_nan=True by default; we reject them as non-RFC.)
        if opts.nan_inf:
            bad = _find_nan_or_inf(value)
            if bad is not None:
                yield from emit(Issue(
                    line=lineno,
                    column=None,
                    code="nan-inf",
                    message=f"value contains non-RFC numeric literal: {bad}",
                ))
                if opts.max_issues and issued >= opts.max_issues:
                    return

        # required keys (only meaningful for top-level objects)
        if opts.required_keys and isinstance(value, dict):
            missing = [k for k in opts.required_keys if k not in value]
            if missing:
                yield from emit(Issue(
                    line=lineno,
                    column=None,
                    code="missing-keys",
                    message=f"missing required object key(s): {', '.join(missing)}",
                ))
                if opts.max_issues and issued >= opts.max_issues:
                    return

        # homogeneous top-level type
        if opts.homogeneous:
            tl = _top_level_kind(value)
            if seen_top_level is None:
                seen_top_level = tl
            elif tl != seen_top_level:
                yield from emit(Issue(
                    line=lineno,
                    column=None,
                    code="heterogeneous",
                    message=(
                        f"top-level type {tl!r} differs from earlier {seen_top_level!r}"
                    ),
                ))
                if opts.max_issues and issued >= opts.max_issues:
                    return

    # end-of-file checks
    if saw_any_line and opts.final_newline and not last_ended_with_newline:
        yield Issue(
            line=lineno,  # last lineno seen
            column=None,
            code="no-final-newline",
            message="file does not end with a newline",
            severity=Severity.WARNING,
        )


def check_path(path: PathLike, *, options: Optional[Options] = None) -> Iterator[Issue]:
    """Open a path (auto-detecting .gz) and yield Issue records.

    Open-time failures (missing file, directory-as-path, permission denied,
    non-gzip payload with a ``.gz`` suffix) are surfaced as a single
    ``read-error`` Issue at line 0 rather than propagating as a traceback -
    consumers of a linter expect diagnostics, not stack traces."""
    try:
        fh = _open_binary(path)
    except OSError as exc:
        # OSError covers FileNotFoundError, IsADirectoryError,
        # PermissionError, and gzip.BadGzipFile (raised at open when the
        # ``.gz`` magic bytes are absent).
        yield Issue(
            line=0,
            column=None,
            code="read-error",
            message=f"cannot open {os.fspath(path)}: {exc}",
        )
        return
    with fh:
        yield from check_stream(fh, options=options)


# ---------- helpers ----------

def _top_level_kind(v: object) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return type(v).__name__


def _find_nan_or_inf(v: object) -> Optional[str]:
    """Walk the parsed value; return a description of the first NaN/Inf found,
    or None. Uses an explicit stack to avoid deep recursion."""
    stack = [v]
    while stack:
        node = stack.pop()
        if isinstance(node, float):
            if node != node:  # NaN
                return "NaN"
            if node == float("inf"):
                return "Infinity"
            if node == float("-inf"):
                return "-Infinity"
        elif isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return None
