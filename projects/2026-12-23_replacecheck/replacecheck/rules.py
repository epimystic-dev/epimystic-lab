"""The rules.  Each reads one Case and returns findings; none reads a clock or a file."""

from __future__ import annotations

import fnmatch
from typing import Callable, Dict, FrozenSet, List, NamedTuple, Optional, Sequence, Tuple

from .filetypes import file_type
from .judge import BOTH, GAP, IN_DOUBT, IN_WORDS, MAYBE, NO, REPLACED, UNCHANGED, YES, Evidence, state_of
from .model import Finding, Severity
from .names import is_plain_word
from .places import Mention
from .record import BOTH_RUNNING, Allow, Entry
from .tree import Note

H, M, I = Severity.HIGH, Severity.MEDIUM, Severity.INFO


class Case:
    """One replacement: its evidence, what the record excuses, and the state that results."""

    def __init__(self, ev: Evidence, entry: Optional[Entry] = None, outside: FrozenSet[str] = frozenset(), gone: bool = False, today: str = ""):
        self.ev, self.entry, self.outside, self.gone, self.today = ev, entry, outside, gone, today
        self.old, self.new = ev.pair.old_given[0], ev.pair.new_given[0]
        self.live, self.left, self.offered = list(ev.live), list(ev.left), list(ev.offered)
        self.other, self.guides, self.old_paths = list(ev.other), list(ev.guides), list(ev.old_paths)
        self.excused: List[Tuple[Allow, int]] = []
        self.covered: List[Callable[[str], bool]] = []      # is this path named by an allowance in use?
        self.stale: List[Tuple[Allow, str]] = []
        self.allowed: Dict[str, int] = {}       # path -> uses the record allows, where more were found
        self.both_claimed = entry is not None and entry.claim == BOTH_RUNNING
        self.expired = self.both_claimed and entry.until != "open" and today > entry.until
        self.unchecked = self.both_claimed and entry.until != "open" and not today
        self.library = "callers" in outside     # what it provides can be called from outside
        self.found_state = self._state()        # what the tree says
        for a in (entry.allow if entry else ()):
            self._excuse(a)
        self.state = self.found_state if self.both_claimed else self._state()
        self.crossed = self._crossed()

    def _state(self) -> str:
        ev = self.ev                            # what the record excuses is still provided here
        old_here = len([m for m in ev.left + ev.offered if not m.test]) + len(ev.old_paths)
        return state_of(self.old_in_use, old_here, self.new_in_use, len(ev.provided) + len(ev.new_paths),
                        trace=ev.trace or self.gone, unread=bool(ev.unread or ev.opaque), outside=self.outside)

    @property
    def for_callers(self) -> List[Mention]:
        """Where a library still offers the old name to callers outside this tree."""
        return _callable(self.left + self.offered) if self.library else []

    @property
    def uses_left(self) -> int:
        """Live places of the old name that no allowance names."""
        return len(self.live) + len(self.for_callers) + (len(self.old_paths) if self.library else 0)

    @property
    def old_in_use(self) -> int:
        """Whoever records that both are running says so of the doubtful places too."""
        if not self.uses_left:
            return NO
        sure = self.both_claimed or self.uses_left > sum(m.role in IN_DOUBT for m in self.live)
        return YES if sure else MAYBE

    @property
    def new_in_use(self) -> int:
        ev = self.ev
        if ev.used or (self.library and (_callable(ev.provided) or ev.new_paths)):
            return YES
        return MAYBE if ev.unsure else NO

    def _crossed(self) -> str:
        """Which half carries which name, when a gap is there because the halves do not meet?"""
        if self.state != GAP:
            return ""
        return "new provided" if self.live else "old provided" if self.ev.used else ""

    @property
    def in_doubt(self) -> bool:
        return MAYBE in (self.old_in_use, self.new_in_use)

    def _excuse(self, a: Allow) -> None:
        p = a.path.rstrip("/")

        def at(path: str) -> bool:
            return _below(path, p) or fnmatch.fnmatchcase(path, p)

        live = [m for m in self.live if at(m.path)]
        rest = [m for m in self.left + self.offered + self.other if at(m.path)]
        more = [g for g in self.guides if at(g[0])] + [q for q in self.old_paths if at(q)]
        if not (live or rest or more):
            ev = self.ev
            seen = sorted({m.path for m in ev.live + ev.left + ev.offered + ev.other} | set(ev.old_paths))
            named = [q for q in seen if q.endswith("/" + p)]
            self.stale.append((a, "matches nothing in this tree any more" if not named else
                               "matches nothing, but " + named[0] + " is here: write paths as this report does"))
            return
        self.covered.append(at)
        too_many = bool(live) and (a.uses is None or len(live) > a.uses)
        if too_many:
            self.allowed.update({m.path: a.uses or 0 for m in live})
        else:
            self.live = [m for m in self.live if not at(m.path)]
            if a.uses is not None and len(live) < a.uses:
                self.stale.append((a, "allows " + count(a.uses, "use") + " and " + str(len(live)) + " are left"))
        self.left, self.offered, self.other = ([m for m in ms if not at(m.path)] for ms in (self.left, self.offered, self.other))
        self.guides = [g for g in self.guides if not at(g[0])]
        self.old_paths = [q for q in self.old_paths if not at(q)]
        self.excused.append((a, (0 if too_many else len(live)) + len(rest) + len(more)))


def _below(path: str, top: str) -> bool:
    return path == top or path.startswith(top + "/")


def _callable(ms: Sequence[Mention]) -> List[Mention]:
    return [m for m in ms if m.role != "declared"]


def _say(c: Case, what: str) -> str:
    """The same advice in the words of the command line or of the record."""
    key, _, side = what.partition(" ")
    value = '["' + side + '"]' if side else '"the reason"' if key == "gone" else "true"
    return 'write "' + key + '": ' + value + " in the record" if c.entry else "say --" + what


def count(n: int, one: str) -> str:
    return str(n) + " " + one + ("" if n == 1 else "s")


def _by_path(ms: Sequence[Mention]) -> List[Tuple[str, List[Mention]]]:
    d: Dict[str, List[Mention]] = {}
    for m in ms:
        d.setdefault(m.path, []).append(m)
    return sorted(d.items())


def _lines(ms: Sequence[Mention]) -> Tuple[int, ...]:
    return tuple(sorted({m.line for m in ms}))


def _where(ms: Sequence[Mention]) -> str:
    m = min(ms, key=lambda x: (x.path, x.line))
    return m.path + " L" + str(m.line)


_LIBRARY_HINT = "Remove it once they have moved. Until then this is a transition: record it as both-running."


def old_in_use(c: Case):
    live = [m for m in c.live if m.inside != "new"] + c.for_callers
    for path, ms in _by_path(live):
        doubt = all(m.role in IN_DOUBT for m in ms)
        why = next((m.why for m in ms if m.why), "")
        offer = all(m.role in ("defined", "forward", "offered") for m in ms)
        msg = c.old + (" is still offered to outside callers here: " if offer else
                       " may be in use here, because " + why + ": " if why else
                       " stands here where it may be in use: " if doubt else " is still in use here: ") \
            + count(len(ms), "place") + (" (a test or an example)" if ms[0].test else "")
        yield msg, path, _lines(ms), _use_hint(c, path, ms, offer)
    for p in (c.old_paths if c.library else []):
        if not any(_below(m.path, p) for m in live):
            yield c.old + " is still offered to outside callers here", p, (), _LIBRARY_HINT


def _was_a_package(c: Case) -> bool:
    """Is there a sign that the old name is a package, and not only a word in the code?"""
    ev = c.ev
    return bool(ev.old_paths) or any(m.role in ("module", "declared", "locked") for m in ev.old if m.exact)


def _use_hint(c: Case, path: str, ms: Sequence[Mention], offer: bool) -> str:
    if path in c.allowed:
        n = c.allowed[path]
        return ("The record allows " + count(n, "use") + " here." if n else
                "The record names this place but not how many uses it covers: add \"uses\": " + str(len(ms)) + ".")
    if c.both_claimed:
        return "The record does not name this place. Move it, or add it under allow with a reason."
    if offer:
        return _LIBRARY_HINT
    if ms[0].why:
        return "Look at the place. If it is no use, name it in a record, or leave the file out with --skip."
    move = "Move this to " + c.new + "."
    if is_plain_word(c.old) and not c.ev.pair.package and _was_a_package(c) and file_type(path, "") in ("python", "script") \
            and not any(m.quoted or m.role in ("module", "import") for m in ms):
        return move + " If " + c.old + " is a package and this is only a variable, " + _say(c, "package") + "."
    return move


def new_not_in_use(c: Case):
    ev = c.ev
    if c.new_in_use == YES or c.crossed == "new provided":
        return
    if ev.unsure:
        m = min(ev.unsure, key=lambda m: (not m.why, m.path, m.line))
        if m.why:
            yield (c.new + " stands here, but " + m.why + ", so nothing shows that it is in use", m.path, (m.line,),
                   "Only a use in a file type that the README lists as understood counts.")
        else:
            yield (c.new + " stands here, but not in a place that shows it in use", m.path, (m.line,), "The README lists the places that do.")
        return
    connect = "Connect it. If its callers live outside this tree, " + _say(c, "outside callers") + "."
    if ev.provided or ev.new_paths:
        path, lines = (ev.provided[0].path, (ev.provided[0].line,)) if ev.provided else (ev.new_paths[0], ())
        yield (c.new + " is provided, but " + ("only tests or examples use it" if ev.tried else "nothing here uses it"), path, lines, connect)
        return
    for roles, words, hint in (
            (("use", "module", "started"), "only tests or examples use " + c.new, connect),
            (("import", "offered"), c.new + " is imported or passed on here and used nowhere", connect),
            (("defined", "declared", "alias"), "only tests or examples provide " + c.new, connect),
            (IN_WORDS | IN_DOUBT | {"aside"}, c.new + " exists only in words", "A plan or a note is not the thing itself.")):
        ms = [m for m in ev.new if m.role in roles]
        if ms:
            yield words, ms[0].path, (ms[0].line,), hint
            return
    yield c.new + " was not found in this tree", "", (), "Check the spelling and the path."


def halves_do_not_meet(c: Case):
    ev = c.ev
    if c.crossed == "old provided":
        msg = "this still provides " + c.old + ", but " + _where(ev.used) + " already asks for " + c.new
        hint = "Rename it here. If " + c.new + " comes from outside this tree, remove this entry and " + _say(c, "outside new") + "."
        places, paths = ev.left + ev.offered, ev.old_paths
    elif c.crossed == "new provided":
        msg = ("this already provides " + c.new + " and nothing uses it, while " + _where(c.live)
               + " still asks for " + c.old + ", which nothing here provides")
        hint = "Move the callers. If " + c.old + " comes from outside this tree, " + _say(c, "outside old") + "."
        places, paths = ev.provided, ev.new_paths
    else:
        return
    for path, ms in _by_path(places):
        yield msg, path, _lines(ms), hint
    for p in paths:
        yield msg, p, (), hint


def new_stands_on_old(c: Case):
    for path, ms in _by_path([m for m in c.live if m.inside == "new"]):
        yield (c.new + " still runs on " + c.old + ": the old name is used inside the new one", path, _lines(ms),
               "A second name or a wrapper does not end the old one. Move the work over.")


def not_judged(c: Case):
    """The old name inside files that are not text.  Files that were not read: see unread_files."""
    for n in c.ev.opaque:
        yield n.why, n.path, (), "Rebuild or remove it, or leave it out by name with --skip."


def unread_files(notes: Sequence[Note]):
    """RPL-000 for the whole run: one finding a file, whatever the number of replacements."""
    for n in notes:
        yield ("not read (" + n.why + "), so nothing in this tree can be shown to have ended", n.path, (),
               "If it does not matter here, leave it out by name with --skip.")


def claim_contradicted(c: Case):
    e = c.entry
    if not e:
        return
    if (c.both_claimed and c.found_state in (UNCHANGED, GAP)) or (not c.both_claimed and c.state in (BOTH, UNCHANGED, GAP)):
        yield ("the record says " + e.claim + "; this tree says " + c.state, "", (), "Finish the work, or correct the claim.")
    elif c.expired and c.found_state == BOTH:
        yield ("the record gave " + c.old + " until " + e.until + "; it is " + c.today + " and it is still in use", "", (),
               "Move the last places, or set a later date and say why.")


def left_behind(c: Case):
    if c.live or c.both_claimed or c.crossed or c.library:
        return
    hint = "Remove it, or name it in a record with a reason."
    for p in c.old_paths:
        yield c.old + " is left behind: this is still here and nothing outside it uses it", p, (), hint
    for path, ms in _by_path(c.left):
        if not any(_below(path, p) for p in c.old_paths):
            yield (c.old + " is left behind: still defined or set here, and nothing uses it", path, _lines(ms), hint)


def still_on_offer(c: Case):
    if c.live or c.both_claimed or c.library or c.crossed:
        return
    for path, ms in _by_path(c.offered):
        if all(m.role == "declared" for m in ms):
            yield (c.old + " is still declared as a dependency, and nothing here uses it", path, _lines(ms), "Drop the entry.")
        else:
            yield (c.old + " is still offered to outside callers, and nothing here uses it", path, _lines(ms),
                   "Remove it once they have moved, or name it in a record with a reason.")


def other_spelling(c: Case):
    for path, ms in _by_path(c.other):
        yield ("the same words are still live in another spelling: " + ", ".join(sorted({m.form for m in ms})),
               path, _lines(ms), "If this is something else, " + _say(c, "exact")
               + (", or name the place under allow." if c.entry else ", or name the place in a record."))


def no_trace(c: Case):
    if not c.ev.trace and not c.gone:
        yield ("no trace of " + c.old + ", not even in a comment or a changelog, so nothing shows it was ever here"
               if not c.ev.aside else
               c.old + " stands only where it may be an everyday word (" + _where(c.ev.aside)
               + "), so nothing shows it was ever a name here",
               "", (), "Check the spelling. If it is right, " + _say(c, "gone") + ".")


def guide_names_only_old(c: Case):
    if c.state == REPLACED and not c.both_claimed:
        for path, lines in c.guides:
            yield ("this document tells readers about " + c.old + " and never mentions " + c.new, path, lines,
                   "Update it, or say in it what replaced the old name.")


def record_behind(c: Case):
    e = c.entry
    if not e:
        return
    for a, why in c.stale:
        yield ("the allowance for " + a.path + " " + why, "", (), "Lower or remove it, so that a new use cannot hide behind it.")
    if c.both_claimed:
        if c.found_state == REPLACED:
            yield ("the record says both-running, but " + c.old + " is no longer in use", "", (), "Set the claim to replaced.")
        elif c.unchecked:
            yield "the end date " + e.until + " was not checked", "", (), "Pass the date with --today YYYY-MM-DD."


def only_mentioned(c: Case):
    guides = {g[0] for g in c.guides} if c.state == REPLACED else set()
    for path, ms in _by_path([m for m in c.ev.words if m.role in ("text", "locked")]):
        if path not in guides and not any(named(path) for named in c.covered):
            words = " is still pinned in a lock file" if ms[0].role == "locked" else " is still mentioned in words"
            yield c.old + words, path, _lines(ms), ""


class Rule(NamedTuple):
    id: str
    severity: Severity
    title: str
    look: Callable

    def check(self, c: Case) -> List[Finding]:
        return self.findings(self.look(c), c.ev.pair.label)

    def findings(self, rows, replacement: str = "") -> List[Finding]:
        return [Finding(self.id, self.severity, msg, path, tuple(lines), hint, replacement) for msg, path, lines, hint in rows]


ALL_RULES: Tuple[Rule, ...] = (
    Rule("RPL-000", H, "part of the tree could not be judged", not_judged),
    Rule("RPL-001", H, "the old name is still in use", old_in_use),
    Rule("RPL-002", H, "the new name is not in use", new_not_in_use),
    Rule("RPL-003", H, "what is provided and what is used carry different names", halves_do_not_meet),
    Rule("RPL-004", H, "the new name still runs on the old one", new_stands_on_old),
    Rule("RPL-005", H, "the record claims what the tree contradicts", claim_contradicted),
    Rule("RPL-006", M, "the old one is left behind, unused", left_behind),
    Rule("RPL-007", M, "the old one is still on offer, unused", still_on_offer),
    Rule("RPL-008", M, "the old name lives on in another spelling", other_spelling),
    Rule("RPL-009", M, "no trace of the old name", no_trace),
    Rule("RPL-010", M, "a guide names only the old name", guide_names_only_old),
    Rule("RPL-011", M, "the record is behind the tree", record_behind),
    Rule("RPL-012", I, "the old name is still mentioned", only_mentioned),
)
