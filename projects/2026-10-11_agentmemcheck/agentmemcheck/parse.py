"""File-shape parser for agentmemcheck.

Three memory-store file shapes are supported, matching what shows up
in the wild for agent long-term memory and session memory records:

  (a) A JSON array of entries:
        [{"id": "...", "content": "...", "source": "...", ...}, ...]

  (b) A JSON object wrapping entries under a known key:
        {"memories": [...], "schema_version": "1.0"}
      Known wrapper keys: ``memories``, ``records``, ``entries``,
      ``facts``, ``history``, ``items``.

  (c) JSONL: one entry per line.

Each entry is a dict with any subset of these fields: ``id``,
``content`` / ``text`` / ``value``, ``source`` / ``origin`` / ``author``
/ ``provenance``, ``role`` / ``scope`` / ``type``, ``timestamp`` /
``created_at`` / ``ts``, ``ttl`` / ``expires_at`` / ``expires``,
``reasoning`` / ``rationale`` / ``why``, ``metadata`` / ``meta``.

Load returns the enclosing document (or ``None`` for JSONL), a
``store_meta`` dict of document-level attributes, and a per-entry list
of ``(pointer, entry_dict)`` pairs.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from . import _jsonguard


BOM = "\ufeff"

WRAPPER_KEYS = ("memories", "records", "entries", "facts", "history", "items")

CONTENT_KEYS = ("content", "text", "value", "body", "message")
SOURCE_KEYS = ("source", "origin", "author", "provenance", "from", "producer")
ROLE_KEYS = ("role", "scope", "type", "kind", "category", "privilege")
TIMESTAMP_KEYS = (
    "timestamp", "created_at", "ts", "time", "when", "written_at",
    "recorded_at",
)
TTL_KEYS = ("ttl", "expires_at", "expires", "expiry", "valid_until",
            "retention")
REASONING_KEYS = ("reasoning", "rationale", "why", "chain_of_thought",
                  "thought", "trace")
ID_KEYS = ("id", "memory_id", "record_id", "key", "uid", "uuid")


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
        return None, f"invalid JSON at line {e.lineno} column {e.colno}: {e.msg}"
    except RecursionError:
        return None, _TOO_DEEP
    except ValueError as e:
        # For example an integer with more digits than Python converts.
        return None, f"invalid JSON: {e}"


def load_text(content: str, path: str) -> Tuple[
    Optional[Any], Dict[str, Any], List[Tuple[str, dict]], Optional[str]
]:
    """Parse memory-store text.

    Returns (doc, store_meta, entries, error). On error ``entries`` is
    empty; on success ``error`` is None. One leading byte-order mark is
    dropped, as RFC 8259 allows.
    """
    if content.startswith(BOM):
        content = content[len(BOM):]
    # JSONL detection: multiple lines where each non-blank line parses
    # as a JSON object. A single-object input parses as JSON directly;
    # a multi-line array also parses as JSON directly. We only treat as
    # JSONL when the entire content fails whole-JSON parsing AND each
    # non-blank line parses as a JSON object.
    doc, whole_err = _parse_json(content)
    if whole_err is None:
        store_meta = _store_meta(doc)
        entries = _extract_entries(doc)
        return doc, store_meta, entries, None

    jsonl_entries, jsonl_err = _try_load_jsonl(content)
    if jsonl_err is None:
        return None, {}, jsonl_entries, None

    return None, {}, [], whole_err


def _try_load_jsonl(content: str) -> Tuple[
    List[Tuple[str, dict]], Optional[str]
]:
    out: List[Tuple[str, dict]] = []
    any_line = False
    # Lines end at a newline only: a JSON string may contain U+2028, at
    # which str.splitlines() would cut the record in two.
    for i, raw in enumerate(content.split("\n")):
        line = raw.strip()
        if not line:
            continue
        any_line = True
        obj, err = _parse_json(line)
        if err is not None:
            return [], "line " + str(i + 1) + ": " + err
        if not isinstance(obj, dict):
            return [], (
                "line " + str(i + 1) + " is not a JSON object"
            )
        out.append(("line[" + str(i + 1) + "]", obj))
    if not any_line:
        return [], "empty input"
    return out, None


def _store_meta(doc: Any) -> Dict[str, Any]:
    """Document-level attributes a shape check can read. Only present
    when the document is a dict (wrapper form); a bare array has no
    document-level surface, so this returns an empty dict there.
    """
    if not isinstance(doc, dict):
        return {}
    out: Dict[str, Any] = {}
    for key in ("schema_version", "schemaVersion", "version", "revision"):
        if key in doc:
            out[key] = doc[key]
    return out


def _extract_entries(doc: Any) -> List[Tuple[str, dict]]:
    if isinstance(doc, list):
        return _extract_from_list(doc, "")

    if not isinstance(doc, dict):
        return []

    for key in WRAPPER_KEYS:
        value = doc.get(key)
        if isinstance(value, list):
            return _extract_from_list(value, key)

    # A bare single entry object (no wrapper, no array) with
    # memory-entry-shaped fields.
    if _looks_like_entry(doc):
        return [("<root>", doc)]

    return []


def holds_entries(doc: Any, entries: List[Tuple[str, dict]]) -> bool:
    """True if the file holds a memory entry, or only empty lists for
    them. ``doc`` and ``entries`` are what load_text() returned.
    """
    if entries or doc == []:
        return True
    if not isinstance(doc, dict):
        return False
    lists = [doc[key] for key in WRAPPER_KEYS if key in doc]
    return bool(lists) and all(value == [] for value in lists)


def _extract_from_list(items: list, wrapper: str) -> List[Tuple[str, dict]]:
    out: List[Tuple[str, dict]] = []
    prefix = wrapper + "[" if wrapper else "["
    suffix = "]"
    for i, item in enumerate(items):
        if isinstance(item, dict):
            out.append((prefix + str(i) + suffix, item))
    return out


def _looks_like_entry(d: dict) -> bool:
    if not isinstance(d, dict):
        return False
    has_content = any(k in d for k in CONTENT_KEYS)
    has_identity = any(k in d for k in ID_KEYS + SOURCE_KEYS + ROLE_KEYS)
    return has_content and has_identity


def entry_content(entry: dict) -> str:
    """Return the entry's content string (first non-empty match on
    CONTENT_KEYS), or empty string.
    """
    for key in CONTENT_KEYS:
        v = entry.get(key)
        if isinstance(v, str):
            return v
    return ""


def entry_source(entry: dict) -> Optional[str]:
    for key in SOURCE_KEYS:
        v = entry.get(key)
        if isinstance(v, str) and v.strip():
            return v
    # Also look inside metadata / meta.
    for meta_key in ("metadata", "meta"):
        meta = entry.get(meta_key)
        if isinstance(meta, dict):
            for key in SOURCE_KEYS:
                v = meta.get(key)
                if isinstance(v, str) and v.strip():
                    return v
    return None


def entry_role(entry: dict) -> Optional[str]:
    for key in ROLE_KEYS:
        v = entry.get(key)
        if isinstance(v, str) and v.strip():
            return v
    return None


def entry_id(entry: dict, fallback: str) -> str:
    for key in ID_KEYS:
        v = entry.get(key)
        if isinstance(v, (str, int)) and str(v).strip():
            return str(v)
    return fallback


def entry_timestamp(entry: dict) -> Optional[Any]:
    for key in TIMESTAMP_KEYS:
        v = entry.get(key)
        if v is not None:
            return v
    return None


def entry_ttl(entry: dict) -> Optional[Any]:
    for key in TTL_KEYS:
        v = entry.get(key)
        if v is not None:
            return v
    return None


def entry_reasoning(entry: dict) -> Optional[str]:
    for key in REASONING_KEYS:
        v = entry.get(key)
        if isinstance(v, str):
            return v
        if isinstance(v, list):
            parts = [p for p in v if isinstance(p, str)]
            if parts:
                return "\n".join(parts)
    return None


__all__ = [
    "WRAPPER_KEYS",
    "CONTENT_KEYS",
    "SOURCE_KEYS",
    "ROLE_KEYS",
    "TIMESTAMP_KEYS",
    "TTL_KEYS",
    "REASONING_KEYS",
    "ID_KEYS",
    "load_text",
    "holds_entries",
    "entry_content",
    "entry_source",
    "entry_role",
    "entry_id",
    "entry_timestamp",
    "entry_ttl",
    "entry_reasoning",
]
