"""The optional record: which replacements were made, and what is claimed about each."""

from __future__ import annotations

import re
from datetime import date
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from . import _jsonguard
from .names import NameProblem, parse_names, with_identifiers

FORMAT = "replacecheck/1"
BOTH_RUNNING = "both-running"
CLAIMS = ("replaced", BOTH_RUNNING)
OUTSIDE = ("old", "new", "callers")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")


class RecordError(Exception):
    """The record, or a value like one of its values, cannot be used."""


class Allow(NamedTuple):
    path: str
    why: str
    uses: Optional[int]


class Entry(NamedTuple):
    old: Tuple[str, ...]
    new: Tuple[str, ...]
    claim: str
    until: str
    why: str
    allow: Tuple[Allow, ...]
    outside: frozenset
    gone: str
    exact: bool
    package: bool


def check_date(text: Any, what: str) -> str:
    if not isinstance(text, str) or not _DATE.match(text):
        raise RecordError(what + " must be a date written YYYY-MM-DD")
    try:
        date(*(int(x) for x in text.split("-")))
    except ValueError:
        raise RecordError(what + " is not a day in the calendar: " + text)
    return text


def _no_repeats(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in items:
        if k in out:
            raise RecordError("the key " + repr(k) + " appears twice in one object")
        out[k] = v
    return out


def _no_constant(name: str) -> None:
    raise RecordError(name + " is not a JSON number")


def loads(text: str) -> Any:
    """Strict JSON: no repeated key, no NaN or Infinity, no hostile nesting."""
    try:
        return _jsonguard.loads(text, object_pairs_hook=_no_repeats, parse_constant=_no_constant)
    except ValueError as e:
        raise RecordError("not valid JSON: " + str(e))


def is_record(text: str) -> bool:
    """Is this JSON document a record, and not only one that quotes the format somewhere?"""
    if FORMAT not in text:
        return False
    try:
        doc = loads(text)
    except RecordError:
        return False
    return isinstance(doc, dict) and set(doc) == {"format", "replacements"} and doc["format"] == FORMAT


def _keys(obj: Any, where: str, need: Tuple[str, ...], may: Tuple[str, ...]) -> Dict[str, Any]:
    if not isinstance(obj, dict):
        raise RecordError(where + " must be an object")
    for k in obj:
        if k not in need and k not in may:
            raise RecordError(where + " has an unknown key " + repr(k) + "; allowed: " + ", ".join(need + may))
    for k in need:
        if k not in obj:
            raise RecordError(where + " needs the key " + repr(k))
    return obj


def _text(v: Any, where: str) -> str:
    if not isinstance(v, str) or not v.strip():
        raise RecordError(where + " must be a sentence, not empty")
    return v.strip()


def _names(v: Any, where: str) -> Tuple[str, ...]:
    items = v if isinstance(v, list) else [v]
    if not items or not all(isinstance(x, str) for x in items):
        raise RecordError(where + " must be a name or a list of names")
    try:
        return tuple(parse_names(",".join(items), where))
    except NameProblem as e:
        raise RecordError(str(e))


def parse(text: str) -> List[Entry]:
    doc = _keys(loads(text), "the record", ("format", "replacements"), ())
    if doc["format"] != FORMAT:
        raise RecordError("format must be exactly " + repr(FORMAT))
    if not isinstance(doc["replacements"], list) or not doc["replacements"]:
        raise RecordError("replacements must be a list with at least one entry")
    out: List[Entry] = []
    seen = set()
    for n, item in enumerate(doc["replacements"]):
        where = "replacements[" + str(n) + "]"
        e = _entry(item, where)
        if (e.old, e.new) in seen:
            raise RecordError(where + " repeats an earlier entry")
        seen.add((e.old, e.new))
        out.append(e)
    return out


def _entry(item: Any, w: str) -> Entry:
    d = _keys(item, w, ("old", "new", "claim", "why"), ("until", "allow", "outside", "gone", "exact", "package"))
    claim = d["claim"]
    if claim not in CLAIMS:
        raise RecordError(w + ".claim must be exactly one of: " + ", ".join(CLAIMS))
    allow, outside = d.get("allow", []), d.get("outside", [])
    if not isinstance(allow, list):
        raise RecordError(w + ".allow must be a list")
    if not isinstance(outside, list) or any(o not in OUTSIDE for o in outside):
        raise RecordError(w + ".outside must be a list drawn from: " + ", ".join(OUTSIDE))
    for k in ("exact", "package"):
        if not isinstance(d.get(k, False), bool):
            raise RecordError(w + "." + k + " must be true or false")
    e = Entry(_names(d["old"], w + ".old"), _names(d["new"], w + ".new"), claim, _until(d, w),
              _text(d["why"], w + ".why"),
              tuple(_allow(a, w + ".allow[" + str(k) + "]") for k, a in enumerate(allow)),
              frozenset(outside), _text(d["gone"], w + ".gone") if "gone" in d else "",
              d.get("exact", False), d.get("package", False))
    check_pair(e.old, e.new, w)
    return e


def _until(d: Dict[str, Any], w: str) -> str:
    if d["claim"] != BOTH_RUNNING:
        if "until" in d:
            raise RecordError(w + ".until only belongs to a both-running entry")
        return ""
    if "until" not in d:
        raise RecordError(w + " says both-running, so it needs \"until\": a date, or \"open\"")
    return "open" if d["until"] == "open" else check_date(d["until"], w + ".until")


def _allow(item: Any, w: str) -> Allow:
    a = _keys(item, w, ("path", "why"), ("uses",))
    uses = a.get("uses")
    if "uses" in a and (isinstance(uses, bool) or not isinstance(uses, int) or uses < 1):
        raise RecordError(w + ".uses must be a whole number, 1 or more")
    path = _text(a["path"], w + ".path").replace("\\", "/")
    if not re.search(r"[^*?./]", re.sub(r"\[[^]]*\]", "", path)):       # nothing but wildcards
        raise RecordError(w + ".path must name a place, not everything")
    return Allow(path, _text(a["why"], w + ".why"), uses)


def check_pair(old: Sequence[str], new: Sequence[str], where: str) -> None:
    """Refuse two equal names.  old-lib and old_lib are equal: code can only write the second."""
    both = set(with_identifiers(old)) & set(with_identifiers(new))
    if both:
        raise RecordError(where + ": the old and the new name are the same: " + ", ".join(sorted(both)))
