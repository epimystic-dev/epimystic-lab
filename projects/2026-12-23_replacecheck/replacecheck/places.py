"""Find every mention of both names in one file and say what it does where it stands.

A reader for the kind of file gives the answer; there is one for each kind that is understood.  In every other
file, and in one that its reader cannot follow, each mention is unclear.  Unclear always counts against the claim
that the work is done: the old name may be in use, and the new one is not shown to be.
"""

from __future__ import annotations

import posixpath
import re
from bisect import bisect_right
from heapq import heappop, heappush
from typing import Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

from .names import find_name, other_spellings, with_identifiers
from .read_config import Config
from .read_python import Python
from .read_script import Script
from .read_shell import Docker, Shell
from .read_sql import Sql
from .read_words import Document, Requirements
from .source import BOUND, DEFAULT, DOUBT, HELD, LOAD, PASSED, RENAMED, WEAK, WORDS, Look, NotFollowed, Reader, Source

READERS = {
    "python": Python, "script": Script, "shell": Shell, "docker": Docker, "sql": Sql, "json": Config, "yaml": Config,
    "toml": Config, "ini": Config, "env": Config, "requirements": Requirements, "doc": Document,
}
NOTICE_RE = re.compile(
    r"(?i)\b(?:deprecat\w*|replac\w*|renam\w*|mov(?:ed|es)|supersed\w*|remov\w*|instead|migrat\w*|"
    r"switch\w*|obsolete|legacy|no longer|formerly|previously|now called)\b|->|=>")
# What the answers of a reader are worth for the old name and for the new one.
_WORTH = {WEAK: ("use", "unclear"), PASSED: ("use", "unclear"), LOAD: ("module", "unclear"), HELD: ("use", "defined"), DEFAULT: ("unclear", "defined")}
NOT_PRECISE = "this file type is not read precisely"
Found = Tuple[int, int, str]                            # start, end, the form that is meant


class Mention(NamedTuple):
    side: str        # old or new
    form: str        # the letters as found
    exact: bool      # False when it is another spelling of the old name
    role: str
    path: str
    line: int
    col: int
    test: bool
    inside: str      # "", own, old or new: whose definition the mention stands in
    why: str = ""        # set when the file as a whole is not understood
    quoted: bool = False
    dev: bool = False    # a dependency that only the work on the program needs


class Span(NamedTuple):
    pos: int
    end: int
    side: str
    form: str
    exact: bool
    doubt: bool = False      # node:18 in node:18-alpine, or get_user in total-get_user


class Pair:
    """One replacement: the forms of both names and the other spellings of the old one."""

    def __init__(self, old: Sequence[str], new: Sequence[str], exact: bool = False, package: bool = False):
        self.old_given, self.new_given = list(old), list(new)
        self.old, self.new = with_identifiers(self.old_given), with_identifiers(self.new_given)
        self.package = package
        taken = set(self.old) | set(self.new)
        for n in self.new:
            taken.update(other_spellings(n))
        other = [] if exact else [s for o in self.old for s in other_spellings(o) if s not in taken]
        self.old_other = list(dict.fromkeys(other))

    @property
    def label(self) -> str:
        return ",".join(self.old_given) + " -> " + ",".join(self.new_given)

    def needles(self) -> List[str]:
        """Letters without which a file cannot mention the pair: a cheap first look."""
        names = self.old + self.new
        return names + self.old_other + [n.rsplit(".", 1)[-1] for n in names if "." in n] + [
            escaped(n) for n in names if "/" in n] + [n.rsplit("/", 1)[-1] for n in names if "/" in n]

    def searched(self) -> List[Tuple[str, str, bool]]:
        """side, form, and whether it is the name itself and not another spelling of it."""
        return [("old", f, True) for f in self.old] + [("new", f, True) for f in self.new] + [("old", f, False) for f in self.old_other]


def escaped(name: str) -> str:
    """Some programs write JSON with every slash as \\/, and a pattern needs it."""
    return name.replace("/", "\\/")


class Unread(Reader):
    """A file that is not understood.  Every mention may be anything, and so may every hyphen.

    letters: not even the letters beside a name can be trusted, because the encoding is not known.
    """

    def __init__(self, text: str, why: str, letters: bool = False):
        self.text, self.why, self.letters = text, why, letters

    def look(self, pos: int, end: int, form: str) -> Look:
        return Look("unclear")

    def hyphen(self, pos: int) -> str:
        return DOUBT

    def indirect(self, forms: Sequence[str]) -> Iterator[Found]:
        """In quotes or behind a slash the last part of a path is enough, and app.name may be written in parts."""
        for f in forms:
            last = re.sub(r"\.\w+\Z", "", f.rsplit("/", 1)[-1]) if "/" in f else ""
            if self.letters and "." in f:
                yield from ((m.start(), m.end(), f) for m in re.finditer(re.escape(f.rsplit(".", 1)[-1]), self.text))
            for m in re.finditer(r"(?<=[\"'/])" + re.escape(last) + r"(?![\w-])", self.text) if last else ():
                yield m.start(), m.end(), f


class Target(Unread):
    """What a link points to.  A link to the old name is a use of it, one to the new name proves nothing."""

    def look(self, pos: int, end: int, form: str) -> Look:
        return Look(WEAK)


def reader_for(src: Source) -> Reader:
    make = Document if src.lock else READERS.get(src.kind)
    try:
        return make(src) if make else Unread(src.text, NOT_PRECISE)
    except NotFollowed as e:
        return Unread(src.text, str(e))


_NEARBY = re.compile(r"(?<![\w./])\.\.?/[^\s\"'`()<>,;:]{1,300}")


def files_nearby(src: Source, forms: Sequence[str]) -> Iterator[Found]:
    """"./Button" in parts/Bar.js is a mention of parts/Button."""
    paths = [f for f in forms if "/" in f]
    folder = posixpath.dirname(src.full)
    for m in _NEARBY.finditer(src.text) if paths else ():
        for part in re.finditer(r"[^/]+", m.group()):
            if not part.group().strip("."):
                continue
            stem = re.sub(r"(?<=[^.])\.\w+\Z", "", part.group())
            full = "/" + posixpath.normpath(folder + "/" + m.group()[:part.start()] + stem)
            for f in paths:
                if full.endswith("/" + f) or full.endswith("/" + re.sub(r"\.\w+\Z", "", f)):
                    yield m.start() + part.start(), m.start() + part.start() + len(stem), f


def project_names(text: str, forms: Sequence[str]) -> List[Found]:
    """Python project names are equal when they differ only in case and in runs of - _ and ."""
    def norm(name: str) -> str:
        return re.sub(r"[-_.]+", "-", name).lower()
    wanted = {norm(f): f for f in forms if re.match(r"[A-Za-z0-9._-]+\Z", f)}
    names = [(m.start(), m.group().rstrip("._-")) for m in re.finditer(r"[A-Za-z0-9][A-Za-z0-9._-]*", text)]
    return [(at, at + len(n), wanted[norm(n)]) for at, n in names if norm(n) in wanted]


# --- where the names stand ---------------------------------------------------------------

def _spans(src: Source, reader: Reader, pair: Pair, python_projects: bool) -> Tuple[List[Span], Dict[str, int]]:
    """Places where a form stands as a whole name, and the longer names with the old one inside."""
    text = src.text
    found: List[Span] = []
    longer: Dict[str, int] = {}
    known = {f for _, f, _ in pair.searched()}
    for side, form, exact in pair.searched():
        for letters in (form, escaped(form)) if "/" in form else (form,):
            for at in find_name(text, letters, reader.hyphen):
                a, b = at.wide
                tagged = ":" in form and a == at.start and text[at.end:at.end + 1] == "-"
                whole = (a, b) == (at.start, at.end)
                if whole or tagged or (at.doubt and exact) or getattr(reader, "letters", False):
                    found.append(Span(at.start, at.end, side, form, exact, at.doubt or tagged))
                if not whole and side == "old" and exact and len(form) >= 4 and b - a <= 80 and text[a:b] not in known:
                    longer[text[a:b]] = longer.get(text[a:b], 0) + 1
    for side, forms in (("old", pair.old), ("new", pair.new)):
        found += [Span(i, j, side, f, True) for i, j, f in [*reader.indirect(forms), *files_nearby(src, forms)]]
        if python_projects:
            found += [Span(i, j, side, f, True) for i, j, f in project_names(text, forms)]
    out: List[Span] = []
    for s in sorted(found, key=lambda s: (s.pos, -s.end, not s.exact)):      # at one place the longer name wins
        if not out or s.pos >= out[-1].end:
            out.append(s)
    return out, longer


# --- what each of them does --------------------------------------------------------------

def mentions(src: Source, pair: Pair, python_projects: bool = False,
             reader: Optional[Reader] = None) -> Tuple[List[Mention], Dict[str, int], int]:
    """All mentions of the pair in one file, the longer names nearby, and the line of the linking note."""
    reader = reader or reader_for(src)
    spans, longer = _spans(src, reader, pair, python_projects)
    looks: List[Look] = []
    for s in spans:
        look = reader.look(s.pos, s.end, s.form)
        if s.doubt and look.role not in ("text", "directive", "history", "aside", "locked"):
            look = Look("unclear")
        if pair.package and look.role not in ("text", "history", "locked") and reader.set_aside(s.pos, look.role):
            look = Look("aside")
        looks.append(look)
    bodies = [(*look.body, s.side) for s, look in zip(spans, looks) if look.body]
    bodies += [(*look.block, "own") for s, look in zip(spans, looks) if look.block and s.side == "old"]
    # What a definition holds: does the old one hand over to the new one, is the new one a second name?
    places = {side: [s.pos for s, look in zip(spans, looks) if s.side == side and look.role not in ("text", "aside", "defined", BOUND)]
              for side in ("old", "new")}
    out: List[Mention] = []
    for s, look, inside in zip(spans, looks, _owners(spans, bodies)):
        role = _role(s, look, places["new" if s.side == "old" else "old"])
        if look.body or (role == "module" and inside == "own"):
            inside = ""                                     # const x = require("x") does load x
        if look.role == PASSED and s.side == "new" and inside == "old":
            role = "use"                                    # old = new: whoever calls the old one runs the new one
        line = src.line_of(s.pos)
        out.append(Mention(s.side, s.form, s.exact, role, src.rel, line, s.pos - src.starts[line - 1] + 1, src.test, inside,
                           getattr(reader, "why", ""), look.role in (WEAK, "unclear"),
                           role == "declared" and reader.for_development(s.pos)))
    return out, longer, _linking_note(src, reader, spans)


def _role(s: Span, look: Look, others: List[int]) -> str:
    role = look.role
    if role in _WORTH:
        role = _WORTH[role][s.side == "new"]
    if look.body:
        k = bisect_right(others, look.body[0] - 1)
        holds = k < len(others) and others[k] < look.body[1]
        if holds and s.side == "old" and role != "unclear":
            return "forward"                                # old = new, or old() { return new() }
        if role in (BOUND, RENAMED, "offered"):
            return "alias" if holds else {BOUND: "defined", RENAMED: "import"}.get(role, role)
    return role


def _owners(spans: Sequence[Span], bodies: Sequence[Tuple[int, int, str]]) -> List[str]:
    """For each mention: does it stand in a definition of the other name, of its own, or in none?  A body: from, to, whose.

    The old name is in its own only between the braces of a block, the new one anywhere in the statement.
    """
    waiting = sorted(bodies, reverse=True)
    active: List[Tuple[int, str]] = []                  # end, whose
    count = {"old": 0, "new": 0, "own": 0}
    out: List[str] = []
    for s in spans:
        while waiting and waiting[-1][0] <= s.pos:
            _, end, side = waiting.pop()
            heappush(active, (end, side))
            count[side] += 1
        while active and active[0][0] <= s.pos:
            count[heappop(active)[1]] -= 1
        other, own = ("new", "own") if s.side == "old" else ("old", "new")
        out.append(other if count[other] else "own" if count[own] else "")
    return out


def _linking_note(src: Source, reader: Reader, spans: Sequence[Span]) -> int:
    """The line of a note that names both and says that one gives way to the other, or 0."""
    old_places = {src.line_of(s.pos): s.pos for s in spans if s.side == "old" and s.exact}
    new_lines = sorted({src.line_of(s.pos) for s in spans if s.side == "new"})
    if not new_lines:
        return 0

    def filled(line: int) -> bool:
        start = src.starts[line - 1]
        return bool(src.text[start:min(src.line_end(line), start + 300)].strip())

    for line, pos in sorted(old_places.items()):
        if reader.hyphen(pos) != WORDS:
            continue
        first = last = line                             # the paragraph, at most six lines to either side
        while first > 1 and line - first < 6 and filled(first - 1):
            first -= 1
        while last < len(src.starts) and last - line < 6 and filled(last + 1):
            last += 1
        k = bisect_right(new_lines, last) - 1
        if k >= 0 and new_lines[k] >= first:
            start = src.starts[first - 1]
            if NOTICE_RE.search(src.text[start:min(src.line_end(last), start + 4000)]):
                return line
    return 0
