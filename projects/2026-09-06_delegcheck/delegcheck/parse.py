"""Text-position helpers used by rules to attach line and column to findings.

Rules operate on parsed JSON structures for structural correctness, and use
the helpers here to attach a source line and column so the finding is
navigable in an editor.
"""

import json
import re
from typing import Tuple

from . import _jsonguard


BOM = "\ufeff"


def offset_to_line_col(text: str, offset: int) -> Tuple[int, int]:
    """Convert a byte offset into a 1-indexed (line, column)."""
    if offset < 0:
        offset = 0
    if offset > len(text):
        offset = len(text)
    prefix = text[:offset]
    line = prefix.count("\n") + 1
    if line == 1:
        col = offset + 1
    else:
        col = offset - prefix.rfind("\n")
    return line, col


def find_key_line_col(text: str, key, from_offset: int = 0) -> Tuple[int, int]:
    """Locate the first occurrence of a JSON key `"<key>"` after `from_offset`.

    Falls back to (1, 1) if the key is not found or is not a string, as a
    name taken from the config may be a number, a list or null. Used to
    attach line info to findings that come from a structural walk of
    parsed JSON.
    """
    if not isinstance(key, str):
        return 1, 1
    needle = '"' + key + '"'
    idx = text.find(needle, from_offset)
    if idx < 0:
        return 1, 1
    return offset_to_line_col(text, idx)


def find_value_line_col(text: str, value_repr: str, from_offset: int = 0) -> Tuple[int, int]:
    """Locate the first occurrence of a string value literal in the text."""
    idx = text.find(value_repr, from_offset)
    if idx < 0:
        return 1, 1
    return offset_to_line_col(text, idx)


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


def is_too_deep(reason: str) -> bool:
    """True if load_json() or load_jsonl() gave the nesting as the reason."""
    return reason.startswith("nesting deeper than ")


def _check_text(text):
    """Raise json.JSONDecodeError for text that is not handed to json.loads().

    JSON cannot hold a NUL. It is looked for first, because in text that is
    really UTF-16 some of the brackets are halves of other characters.
    """
    nul = text.find("\0")
    if nul >= 0:
        raise json.JSONDecodeError("invalid JSON (NUL character)", text, nul)
    _jsonguard.check_depth(text)


def _parse_json(text):
    """json.loads() that reports bad input as (None, error)."""
    try:
        _check_text(text)
    except json.JSONDecodeError as e:
        return None, f"{e.msg} at line {e.lineno} column {e.colno}"
    try:
        return json.loads(text), None
    except json.JSONDecodeError as e:
        return None, f"invalid JSON at line {e.lineno} column {e.colno}: {e.msg}"
    except RecursionError:
        return None, _TOO_DEEP
    except ValueError as e:
        # For example an integer with more digits than Python converts.
        return None, f"invalid JSON: {e}"


def load_json(text: str):
    """Parse JSON text that may carry comments and trailing commas.

    Returns (document, error). Editors accept both in these files, so a
    comment must not switch the rules off. error is None on success.
    """
    return _parse_json(strip_jsonc(strip_bom(text)))


def load_json_or_none(text: str):
    """Parse JSON text; return None on failure. Never raises."""
    return load_json(text)[0]


def load_jsonl(text: str):
    """Parse JSONL text into (records, bad_lines).

    records holds (line number, value) pairs and bad_lines holds (line
    number, reason) pairs. Lines end at a newline only: a JSON string may
    contain U+2028, at which str.splitlines() would cut the record in two.
    """
    records = []
    bad_lines = []
    for lineno, raw in enumerate(strip_bom(text).split("\n"), start=1):
        s = raw.strip()
        if not s:
            continue
        try:
            _check_text(s)
            records.append((lineno, json.loads(s)))
        except json.JSONDecodeError as e:
            bad_lines.append((lineno, e.msg + " at column " + str(e.colno)))
        except RecursionError:
            bad_lines.append((lineno, _TOO_DEEP))
        except (ValueError, TypeError) as e:
            bad_lines.append((lineno, str(e)))
    return records, bad_lines


def iter_jsonl(text: str):
    """Iterate parsed JSON values for each line of JSONL text that parses."""
    return iter(load_jsonl(text)[0])


def strip_bom(text: str) -> str:
    if text.startswith(BOM):
        return text[1:]
    return text


_SHORT_LIMIT = 120


def short(s, limit: int = _SHORT_LIMIT) -> str:
    """Compact single-line summary of a value for finding.snippet."""
    if s is None:
        return ""
    s = str(s)
    s = re.sub(r"[\r\n\t]+", " ", s)
    if len(s) <= limit:
        return s
    return s[: limit - 3] + "..."
