"""Documents, and lists of requirements."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Dict, List

from .names import is_plain_word
from .source import JOINS, WEAK, WINDOW, WORDS, Look, Reader, Source, comment_role


class Document(Reader):
    """All of it is words.  The question is only whether an everyday word is meant as a name."""

    def __init__(self, src: Source):
        self.src = src
        self.fences: List[int] = []                         # the lines on which a code block opens or closes
        mark = ""
        for line, s in enumerate(src.starts, 1):
            if src.text[s:s + 40].lstrip(" \t>")[:3] not in ("```", "~~~"):
                continue
            row = src.text[s:src.line_end(line)].strip(" \t\r\n>")
            run = row[:len(row) - len(row.lstrip(row[0]))]
            if mark:
                if row == run and run.startswith(mark):
                    mark = ""
                    self.fences.append(s)
            elif run[0] == "~" or "`" not in row[len(run):]:        # else it is code within a line
                mark = run
                self.fences.append(s)

    def look(self, pos: int, end: int, form: str) -> Look:
        if self.src.lock:                                   # it repeats what was installed
            return Look("locked")
        if self.src.history:
            return Look("history")
        return Look("aside" if is_plain_word(form) and not self._set_as_code(pos, end, form) else "text")

    def _set_as_code(self, pos: int, end: int, form: str) -> bool:
        """In a code block, in back quotes, called with a bracket, or the whole heading."""
        a, b = self.src.line_span(pos)
        before, after = self.src.text[max(a, pos - WINDOW):pos], self.src.text[end:end + 1]
        return (b - a <= WINDOW and self.src.text[a:b].strip(" \t\r#*") == form) \
            or bisect_right(self.fences, pos) % 2 == 1 \
            or before.count("`") % 2 == 1 or after[:1] == "(" or before[:1] == "\t" \
            or self.src.text.startswith("    ", a)

    def hyphen(self, pos: int) -> str:
        return JOINS if self.src.lock else WORDS


class Requirements(Reader):
    """One requirement a line, and options that name files."""

    def __init__(self, src: Source):
        self.src = src
        self.notes: Dict[int, int] = {}                     # line -> where its comment starts

    def _note(self, pos: int) -> int:
        line = self.src.line_of(pos)
        if line not in self.notes:
            m = re.compile(r"(?:(?<=\s)|^)#", re.M).search(self.src.text, self.src.starts[line - 1], self.src.line_end(line))
            self.notes[line] = m.start() if m else len(self.src.text)
        return self.notes[line] if self.notes[line] <= pos else -1

    def look(self, pos: int, end: int, form: str) -> Look:
        note = self._note(pos)
        if note >= 0:
            return Look(comment_role(self.src, note, pos))
        lead = self.src.text[max(self.src.line_span(pos)[0], pos - WINDOW):pos]
        return Look(WEAK if lead.strip() or len(lead) == WINDOW else "declared")

    def hyphen(self, pos: int) -> str:
        return WORDS if self._note(pos) >= 0 else JOINS

    def for_development(self, pos: int) -> bool:
        return bool(re.search(r"dev|test", self.src.base))
