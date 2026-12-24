"""Text and JSON parsing helpers.

The primary anchor for a finding is a JSON property path. As a
convenience we also report a line and column, computed by locating the
value's textual position in the raw file text. When the position cannot
be resolved with confidence the line/column fall back to (1, 1) so the
finding remains emittable and deterministic.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from . import _jsonguard

# Encoded as a Python escape so the source file itself is plain ASCII.
BOM = "\ufeff"


def read_text_checked(path: str, max_bytes: int) -> Tuple[str, Optional[int]]:
    """Read a file as text. Returns (text, bad_byte).

    UTF-8 is tried first with the BOM stripped. Latin-1 is the final
    fallback so a random byte sequence never raises; bad_byte is then the
    offset of the first byte that is not valid UTF-8, otherwise None.
    Bytes past max_bytes are truncated; the caller is expected to warn.
    """
    bad_byte = None
    with open(path, "rb") as f:
        raw = f.read(max_bytes + 1)
    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        bad_byte = exc.start
        text = raw.decode("latin-1")
    if text.startswith(BOM):
        text = text[len(BOM):]
    return text, bad_byte


def read_text(path: str, max_bytes: int) -> str:
    """The text of read_text_checked() without the offset."""
    return read_text_checked(path, max_bytes)[0]


def load_bytes(path: str, max_bytes: int) -> Tuple[str, Optional[str]]:
    """Read a file and return (text, error). Error is None on success."""
    try:
        return read_text(path, max_bytes), None
    except OSError as exc:
        return "", f"cannot read: {exc}"


def strip_jsonc(text: str) -> str:
    """Return ``text`` with JSONC comments and trailing commas removed.

    - Line comments ``// ...`` (to the next newline) are removed.
    - Block comments ``/* ... */`` are removed.
    - Trailing commas before ``]`` or ``}`` are removed.
    - String literals (``"..."``) are preserved verbatim, including
      escaped quotes.
    """
    out = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            # Line comment. Replace with a single newline so line
            # numbers in a downstream json.JSONDecodeError still line
            # up with the pre-strip source.
            j = text.find("\n", i)
            if j < 0:
                i = n
            else:
                out.append("\n")
                i = j + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            if j < 0:
                # Unclosed. Keep it, so that json.loads() rejects the text
                # instead of accepting what stands before the comment.
                out.append(text[i:])
                i = n
            else:
                # Preserve any newlines inside the block comment so
                # line numbers downstream still align.
                for k in range(i, j + 2):
                    if text[k] == "\n":
                        out.append("\n")
                i = j + 2
            continue
        out.append(ch)
        i += 1
    stripped = "".join(out)
    return _strip_trailing_commas(stripped)


def _strip_trailing_commas(text: str) -> str:
    """Remove ``,`` tokens immediately before ``]`` or ``}``.

    Walks the string once, tracking in-string state so a comma inside a
    JSON string literal is not touched.
    """
    out = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "]}":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


# json.loads() can run out of stack below the limit too, when its caller has
# used most of it.
_TOO_DEEP = (
    f"nesting deeper than {_jsonguard.MAX_DEPTH} levels, "
    "or than this Python can read"
)


def _parse_json(text: str) -> Tuple[Optional[Any], Optional[str]]:
    """json.loads() that reports bad input as (None, error)."""
    try:
        _jsonguard.check_depth(text)
    except json.JSONDecodeError as e:
        return None, f"{e.msg} at line {e.lineno} column {e.colno}"
    try:
        return json.loads(text), None
    except json.JSONDecodeError as e:
        return None, f"json decode error: {e.msg} at line {e.lineno} col {e.colno}"
    except RecursionError:
        return None, _TOO_DEEP
    except ValueError as e:
        # For example an integer with more digits than Python converts.
        return None, f"json decode error: {e}"


def load_json(text: str) -> Tuple[Optional[Any], Optional[str]]:
    """Return (doc, err). doc is None on failure.

    Comments and trailing commas are accepted, because editors accept them
    in the settings.json and mcp.json files that a folder scan collects.
    """
    return _parse_json(strip_jsonc(text))


def offset_to_line_col(text: str, offset: int) -> Tuple[int, int]:
    """Convert a byte offset into a 1-based (line, column).

    An offset outside the text collapses to the last line/column.
    Line separators are counted as LF; CR is ignored so a CRLF file
    still reports the same line numbers a text editor shows.
    """
    if offset < 0:
        return (1, 1)
    if offset > len(text):
        offset = len(text)
    line = 1
    col_start = 0
    for i, ch in enumerate(text[:offset]):
        if ch == "\n":
            line += 1
            col_start = i + 1
    col = offset - col_start + 1
    if col < 1:
        col = 1
    return (line, col)


def find_key(text: str, key: str, from_offset: int = 0) -> int:
    """Return the offset of the first `"key"` occurrence at or after
    from_offset, or -1 if not found. This is a shape-only search - it
    does not try to be a full JSON tokenizer, and is only used to give
    a finding a rough textual anchor after the rule has already run
    against the parsed object.
    """
    needle = '"' + key + '"'
    idx = text.find(needle, max(0, from_offset))
    return idx


def find_string_value(text: str, value: str, from_offset: int = 0) -> int:
    """Return the offset of the first exact string literal occurrence
    of value at or after from_offset, or -1 if not found. Handles only
    escape-free strings; a caller with an escape-heavy value should
    fall back to key location.
    """
    if not value:
        return -1
    idx = text.find('"' + value + '"', max(0, from_offset))
    return idx


def truncate_snippet(text: str, limit: int = 160) -> str:
    """Truncate a snippet for display; newlines become spaces."""
    if len(text) > limit:
        text = text[:limit] + "..."
    return text.replace("\n", " ").replace("\r", " ")


def snippet(text: str, offset: int, limit: int = 120) -> str:
    """Return up to `limit` characters around offset, newlines flattened."""
    if offset < 0:
        offset = 0
    if offset > len(text):
        offset = len(text)
    start = max(0, offset - limit // 2)
    end = min(len(text), start + limit)
    return text[start:end].replace("\n", " ").replace("\r", " ")


def is_object(x: Any) -> bool:
    return isinstance(x, dict)


def get_object(doc: Any, key: str) -> Dict[str, Any]:
    v = doc.get(key) if is_object(doc) else None
    return v if is_object(v) else {}


def get_list(doc: Any, key: str) -> List[Any]:
    v = doc.get(key) if is_object(doc) else None
    return v if isinstance(v, list) else []
