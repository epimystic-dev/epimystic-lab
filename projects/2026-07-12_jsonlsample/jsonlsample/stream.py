"""Streaming JSONL I/O and dotted-path resolution.

Blank lines are skipped silently (a common convenience when files are
concatenated with `cat`); everything else is either a JSON record or a
parse error yielded as a `ParseErrorRecord`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Optional, Tuple, Union

from jsonlsample import _jsonguard


@dataclass(frozen=True)
class ParseErrorRecord:
    """Represents a line that could not be parsed as JSON."""

    line_number: int
    message: str
    raw: str


def iter_jsonl(source: Iterable[Union[str, bytes]]) -> Iterator[tuple[int, Any]]:
    """Yield (line_number, record | ParseErrorRecord) for each non-blank line.

    Blank / whitespace-only lines are skipped. Line numbers are 1-based in
    the raw input (they count skipped blanks so error messages align with
    the source file). A line of bytes is decoded as UTF-8 here, so that one
    bad byte is an error of its line only.
    """
    for line_number, raw in enumerate(source, start=1):
        if isinstance(raw, (bytes, bytearray)):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                bad = exc.object[exc.start]
                yield (
                    line_number,
                    ParseErrorRecord(
                        line_number=line_number,
                        message=f"invalid UTF-8 at line {line_number} (byte 0x{bad:02X})",
                        raw=raw.decode("utf-8", "backslashreplace").strip(),
                    ),
                )
                continue
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            record = _jsonguard.loads(stripped)
        except RecursionError:
            message = f"nesting deeper than {_jsonguard.MAX_DEPTH} levels"
        except ValueError as exc:  # also a number with thousands of digits
            message = str(exc)
        else:
            yield (line_number, record)
            continue
        yield (
            line_number,
            ParseErrorRecord(
                line_number=line_number,
                message=message,
                raw=stripped,
            ),
        )


def _split_path(path: str) -> list[str]:
    """Split a dotted path into segments.

    Empty string means "the record itself". Dots inside a segment can be
    escaped with a backslash: `metrics\\.p50` -> `metrics.p50` as a single
    segment.
    """
    if not path:
        return []
    parts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(path)
    while i < n:
        ch = path[i]
        if ch == "\\" and i + 1 < n:
            buf.append(path[i + 1])
            i += 2
            continue
        if ch == ".":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


_MISSING = object()


def resolve_path(record: Any, path: str) -> Any:
    """Return the value at `path` inside `record`, or the sentinel `MISSING`.

    Segments navigate dict keys; list indices are supported when a segment
    is an integer literal. Missing segments return the module-private
    `_MISSING` sentinel; callers should compare with `is _MISSING`.
    """
    if not path:
        return record
    cur: Any = record
    for seg in _split_path(path):
        if isinstance(cur, dict):
            if seg not in cur:
                return _MISSING
            cur = cur[seg]
        elif isinstance(cur, list):
            try:
                idx = int(seg)
            except ValueError:
                return _MISSING
            if idx < 0 or idx >= len(cur):
                return _MISSING
            cur = cur[idx]
        else:
            return _MISSING
    return cur


def path_missing(value: Any) -> bool:
    """Return True if `value` was returned by `resolve_path` as missing."""
    return value is _MISSING


# Expose the missing sentinel for tests that need identity comparison.
MISSING = _MISSING


def _norm(value: Any) -> Any:
    """Numbers in one form: ``1.0`` and ``-0.0`` become ``1`` and ``0``."""
    if isinstance(value, float):
        return int(value) if value.is_integer() else value
    if isinstance(value, list):
        return [_norm(v) for v in value]
    if isinstance(value, dict):
        return {k: _norm(v) for k, v in value.items()}
    return value


def canonical_key(value: Any) -> Tuple[str, ...]:
    """Hashable identity by JSON type: ``true``, ``1`` and ``"1"`` differ; ``1``
    and ``1.0`` are equal, and so are two NaN.
    """

    if value is None:
        return ("null",)
    if isinstance(value, bool):
        return ("bool", str(value))
    if isinstance(value, (int, float)):
        # As text, because NaN differs from itself.
        return ("num", json.dumps(_norm(value)))
    if isinstance(value, str):
        return ("str", value)
    return ("json", json.dumps(_norm(value), sort_keys=True))
