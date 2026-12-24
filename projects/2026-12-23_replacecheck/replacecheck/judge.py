"""From mentions to evidence, and from evidence to one state."""

from __future__ import annotations

import os
from typing import Dict, FrozenSet, List, Sequence, Tuple, Union

from . import filetypes as F
from .places import Mention, Pair, Target, Unread, mentions, reader_for
from .record import is_record
from .source import Reader, Source
from .tree import Binary, Entry, Note, Scope, Text, read, times_in_binary

REPLACED = "replaced"
BOTH = "both-running"
UNCHANGED = "unchanged"
GAP = "gap"
UNPROVEN = "unproven"

# Does the tree show a use?  MAYBE forbids the answer "replaced", and every other answer that would need a yes or a no.
NO, MAYBE, YES = 0, 1, 2

# What a role is worth.  In doubt the old name counts as used and the new one does not.
IN_DOUBT = frozenset(["unclear", "directive"])
OLD_IN_USE = IN_DOUBT | frozenset(["use", "module", "import", "started"])
OLD_LEFT = frozenset(["defined"])
OLD_OFFERED = frozenset(["declared", "offered", "forward"])
IN_WORDS = frozenset(["text", "history", "locked"])
NEW_IN_USE = frozenset(["use", "module", "started"])
NEW_PROVIDED = frozenset(["defined", "declared", "started", "alias"])


class Evidence:
    """Everything found about one replacement, before the record excuses anything."""

    def __init__(self, pair: Pair):
        self.pair = pair
        self.old: List[Mention] = []
        self.new: List[Mention] = []
        self.old_paths: List[str] = []       # files and folders that carry the old name
        self.new_paths: List[str] = []
        self.longer: Dict[str, int] = {}     # longer names with the old one inside
        self.notes: List[Tuple[str, int]] = []
        self.unread: List[Note] = []
        self.opaque: List[Note] = []
        self.guides: List[Tuple[str, Tuple[int, ...]]] = []

    def _old(self, roles: FrozenSet[str], exact: bool = True) -> List[Mention]:
        return [m for m in self.old if m.exact is exact and m.role in roles and m.inside != "own"]

    def settle(self) -> "Evidence":
        self.live = self._old(OLD_IN_USE)
        self.left = self._old(OLD_LEFT)
        self.offered = self._old(OLD_OFFERED)
        self.words = [m for m in self.old if m.exact and m.role in IN_WORDS]
        self.other = self._old(OLD_IN_USE | OLD_LEFT | OLD_OFFERED, exact=False)
        used = [m for m in self.new if m.role in NEW_IN_USE]
        through_old = bool(self.live)         # the old one is called and hands over to the new one
        self.used = [m for m in used if not m.test and (m.inside == "" or (m.inside == "old" and through_old))]
        self.tried = [m for m in used if m.test and m.inside == ""]
        self.unsure = [m for m in self.new if m.role in IN_DOUBT and not m.test and m.inside == ""]
        self.provided = [m for m in self.new if m.role in NEW_PROVIDED and not m.test]
        if self.tried and self.provided and all(m.dev for m in self.provided) and not (self.used or self.new_paths):
            self.used, self.tried = self.tried, []       # a test library is in use when tests use it
        self.trace = bool(self.old_paths or self.opaque or [m for m in self.old if m.exact and m.role != "aside"])
        # The rest decides nothing, but the report shows it: no mention may vanish.
        self.aside = [m for m in self.old if m.exact and m.role == "aside"]
        self.itself = [m for m in self.old if m.exact and m.inside == "own" and m.role not in IN_WORDS and m.role != "aside"]
        counted = {id(m) for m in self.used + self.tried + self.provided}
        self.uncounted = [m for m in self.new if id(m) not in counted]
        return self


def _carries(entry: Entry, forms: Sequence[str]) -> str:
    """The file or folder at or above this one whose own name is one of the forms, or "".

    Only what was asked for is looked at.  A name of several parts may begin above it.
    """
    parts = entry.place.split("/")
    before = entry.rel.split("/")[:-len(parts)]
    above = _full(entry).split("/")[:-len(parts)]
    for k, part in enumerate(parts):
        names = {part}
        if k == len(parts) - 1:
            names |= {part.split(".", 1)[0], part.rsplit(".", 1)[0]}
        bare = "/".join(above + parts[:k] + [part.split(".", 1)[0]]) if any("/" in f or "." in f for f in forms) else ""
        for f in forms:
            if f in names or ("/" in f and ("/" + bare).endswith("/" + f)) or ("." in f and ("." + bare.replace("/", ".")).endswith("." + f)):
                return "/".join(before + parts[:k + 1])
    return ""


def _full(entry: Entry) -> str:
    return os.path.abspath(entry.full).replace(os.sep, "/")


def gather(pairs: Sequence[Pair], scope: Scope) -> Tuple[List[Evidence], int, List[Note], List[Note]]:
    """Read every file once.  The answer: the evidence, the number of files read, what was not read, what was left out."""
    evs = [Evidence(p) for p in pairs]
    count, unread, left_out = 0, list(scope.unread), list(scope.left_out)
    for entry in scope.files:
        got = read(entry)
        if isinstance(got, str):
            unread.append(Note(entry.rel, got))
            continue
        if isinstance(got, Text):
            if entry.rel.endswith(".json") and is_record(got.text):
                left_out.append(Note(entry.rel, "a record of this tool"))
                continue
            if got.link:
                left_out.append(Note(entry.rel, "a link: its target was read as a name, not followed"))
        count += 1
        kind = F.UNKNOWN if isinstance(got, Text) and got.link else F.file_type(entry.place, got.text[:200] if isinstance(got, Text) else "")
        letters = got.text if isinstance(got, Text) and kind != "sql" else got.text.lower() if isinstance(got, Text) else ""
        src = reader = None                    # taken apart once, whatever the number of replacements
        for ev in evs:
            if _look(ev, entry, got, kind, letters):
                if src is None:
                    src = Source(entry.rel, got.text, kind, entry.place, _full(entry))
                    reader = Target(got.text, "") if got.link else (
                        reader_for(src) if got.clean else Unread(got.text, "this text is not valid UTF-8", True))
                _sort(ev, entry, src, reader)
    places = {entry.rel: entry.place for entry in scope.files}
    for ev in evs:
        ev.unread = unread
        ev.guides.sort()
        ev.notes.sort(key=lambda t: (not F.is_history_path(places[t[0]]), t))
        ev.settle()
    return evs, count, unread, left_out


def _own_names(ev: Evidence, entry: Entry, kind: str) -> Tuple[str, str]:
    """The file or folder at or above this one that carries the old name, and the one with the new name."""
    if kind == "doc" or F.is_lock_file(entry.rel):
        return "", ""
    return _carries(entry, ev.pair.old), _carries(entry, ev.pair.new) if not F.is_test_path(entry.place) else ""


def _look(ev: Evidence, entry: Entry, got: Union[Text, Binary], kind: str, letters: str) -> bool:
    """Note what the name of a file shows, and what a file that is not text holds.  Is there more to look for?"""
    for path, paths in zip(_own_names(ev, entry, kind), (ev.old_paths, ev.new_paths)):
        if path and path not in paths:
            paths.append(path)
    if isinstance(got, Binary):
        n = sum(times_in_binary(got.data, f) for f in ev.pair.old)
        if n:
            ev.opaque.append(Note(entry.rel, "not text, and the letters of the old name stand in it "
                                  + str(n) + (" time" if n == 1 else " times")))
        return False
    # In a dependency file Old.Name and old-name are one project.
    return F.is_python_dependency_file(entry.rel) or any((n.lower() if kind == "sql" else n) in letters for n in ev.pair.needles())


def _sort(ev: Evidence, entry: Entry, src: Source, reader: Reader) -> None:
    """Add to the evidence what the text of a file shows."""
    rel, place = entry.rel, entry.place
    own = dict(zip(("old", "new"), _own_names(ev, entry, src.kind)))
    found, longer, note = mentions(src, ev.pair, F.is_python_dependency_file(place), reader)
    for m in found:
        other = "new" if m.side == "old" else "old"
        if not (reader.starts or m.why):       # it starts what it is named after, or it may do anything
            # old_name.py with "import old_name" loads another module, a folder old_name imports itself
            loads = m.role == "module" and own[m.side] == rel
            if own[m.side] and m.role not in OLD_LEFT and not loads:
                m = m._replace(inside="own")
            elif own[other] and not m.inside:
                m = m._replace(inside=other)
        (ev.old if m.side == "old" else ev.new).append(m)
    for w, n in longer.items():
        ev.longer[w] = ev.longer.get(w, 0) + n
    if note:
        ev.notes.append((rel, note))
    if src.kind == "doc" and not F.is_history_path(place) and not any(m.side == "new" for m in found):
        lines = {m.line for m in found if m.exact and m.role == "text"}
        if lines:
            ev.guides.append((rel, tuple(sorted(lines))))


def state_of(old: int, old_here: int, new: int, new_here: int, *, trace: bool, unread: bool, outside: FrozenSet[str] = frozenset()) -> str:
    """The whole decision.

    old, new: is the name in use, NO, MAYBE or YES?  old_here, new_here: does something here provide it?
    """
    if old == YES and new == YES:
        return BOTH
    if unread or MAYBE in (old, new):
        return UNPROVEN                        # every other state rests on an absence
    if old:                                    # the new name is not in use
        crossed = new_here and not old_here and "old" not in outside
        return GAP if crossed else UNCHANGED   # crossed: provided as new, asked for as old
    if new:                                    # the old name is not in use
        if old_here and not new_here and "new" not in outside:
            return GAP                         # crossed: provided as old, asked for as new
        return REPLACED if trace else UNPROVEN
    if not trace:
        return UNPROVEN
    return UNCHANGED if old_here and not new_here else GAP
