"""One decoded file, and the small vocabulary in which the readers answer.

There is one reader for each kind of file that is understood.  A reader says for a place in the text which role
the name has there (look), and what a hyphen beside the name would mean (hyphen).  If it cannot follow the
file to its end it raises NotFollowed, and the file is treated like one of an unknown type.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Dict, Iterator, NamedTuple, Optional, Sequence, Tuple

from . import filetypes as F

WINDOW = 300                            # no rule looks further along a line

# Answers of a reader that weigh differently for the two names; places.py turns them into the roles of the report.
WEAK = "weak"                           # a string, an argument: in use for the old name, no proof for the new one
PASSED = "passed"                       # a value that is only handed on: the same, but old = new lets the old one run on it
LOAD = "load"                           # an import without a name that could be used afterwards: the same
HELD = "held"                           # a key in a file that starts things: in use, but for the new name only provided
DEFAULT = "default"                     # export default function name() { }: whoever loads it may call it anything
BOUND = "bound"                         # name = value: defined, or a second name when the value is the other one
RENAMED = "renamed"                     # import x as name

# What a hyphen beside a name does.  WORDS: it joins, and the place is a comment or a document.
MINUS, JOINS, DOUBT, WORDS = "minus", "joins", "doubt", "words"


class NotFollowed(Exception):
    """The reader lost its way; the text says why, as a part of a sentence."""


class Look(NamedTuple):
    role: str
    body: Optional[Tuple[int, int]] = None      # for a definition: from where to where it reaches
    block: Optional[Tuple[int, int]] = None     # its braces: only there the old name stands inside itself


class Source:
    """rel is the path as reported.  place starts below what was asked for, full at the root of the disk."""

    def __init__(self, rel: str, text: str, kind: str, place: str = "", full: str = ""):
        self.rel, self.text, self.kind = rel, text, kind
        self.place, self.full = place or rel, full or rel
        self.base = rel.rsplit("/", 1)[-1].lower()
        self.test, self.lock = F.is_test_path(self.place), F.is_lock_file(rel)
        self.history = F.is_history_path(self.place)
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self._spaced: Dict[int, bool] = {}

    def line_of(self, pos: int) -> int:
        return bisect_right(self.starts, pos)

    def line_end(self, line: int) -> int:
        """Where a line ends, without its line break."""
        return self.starts[line] - 1 if line < len(self.starts) else len(self.text)

    def line_span(self, pos: int) -> Tuple[int, int]:
        line = self.line_of(pos)
        return self.starts[line - 1], self.line_end(line)

    def string_look(self, a: int, b: int) -> Look:
        """A string that is the name, a path or an address may be a use; a text of several words may be anything."""
        if a not in self._spaced:                           # once, however often the name stands in it
            self._spaced[a] = bool(re.search(r"\s", self.text[a:b].strip(" \t\n\"'$")))
        return Look("unclear" if self._spaced[a] else WEAK)

    def string_hyphen(self, a: int, b: int) -> str:
        return DOUBT if self.string_look(a, b).role == "unclear" else JOINS


class Reader:
    """What all readers have in common."""

    starts = False                      # does the file start what it is named after?

    def hyphen(self, pos: int) -> str:
        return JOINS

    def indirect(self, forms: Sequence[str]) -> Iterator[Tuple[int, int, str]]:
        """Names that the file writes in parts: start, end, the form that is meant."""
        return iter(())

    def for_development(self, pos: int) -> bool:
        """Is this entry of a dependency list only needed to work on the program, as a test library is?"""
        return False

    def set_aside(self, pos: int, role: str) -> bool:
        """With --package: is this no place for a package?"""
        return False


# Comments that a tool obeys.  They are not only words.
_OBEYED = re.compile(
    r"[\s/*#;<!-]*(?:=\s*[a-z]|type:|noqa\b|pylint:|mypy:|pyright:|ruff:|flake8:|isort:|eslint|@ts-|@jsx|"
    r"@(?:vitest|jest)-environment\b|@import\b|reference\b|webpack\w+:|shellcheck\b|syntax\s*=|escape\s*=)")
_GLOBALS = re.compile(r"/\*\s*(?:globals?|exported)\s")
_REMARK = re.compile(r"\s(?:#|--(?=\s)|//|\()")         # behind what the tool reads there may be a word to the reader
_LABEL = re.compile(r"[\s/*#;<!-]*[a-z][\w.-]*:(?!//)\s*[\"']?(?:[^\s:]*/)?\Z")     # rule: name, at the start of the comment
_SETTING = re.compile(r"[\w$][:=](?!//)")                # key=name, with no blank in between
_TYPE_LOAD = re.compile(r"\bimport\(\s*[\"'][^\"'\n]*\Z")


def comment_role(src: Source, start: int, pos: int) -> str:
    """text, or directive in a comment that a tool obeys or a template engine fills in."""
    a = max(start, src.line_span(pos)[0])
    lead = src.text[max(a, pos - WINDOW):pos]
    if (start == 0 and src.text.startswith("#!") and a == 0) or _GLOBALS.match(src.text, start) \
            or _TYPE_LOAD.search(lead) or _LABEL.match(lead) or _SETTING.search(re.split(r"[\s`]", lead)[-1]) \
            or lead.rfind("{{") > lead.rfind("}}") or lead.rfind("{%") > lead.rfind("%}"):
        return "directive"
    m = _OBEYED.match(src.text, a, min(a + WINDOW, len(src.text)))
    if not m:
        return "text"
    between = src.text[max(m.end(), pos - WINDOW):pos]
    remark = _REMARK.search(between)                    # but "# type: (int) -> name" goes on behind a bracket
    obeyed = not remark or (m.group().endswith("type:") and "(" in remark.group() and "#" not in between)
    return "directive" if obeyed else "text"
