"""Shell scripts and container files: what is a comment, an expansion, a command, and what is only an argument."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Dict, List, Tuple

from .source import (BOUND, DOUBT, JOINS, MINUS, WEAK, WINDOW, WORDS, Look, NotFollowed, Reader, Source, comment_role)

_CODE = re.compile(r"\\.|'|\"|`|\$'|\$?\(\(|\$\(|\$\{|=\(|[()]|<<<|<<-?|#|\n|(?<![^\s;&|()])[{}](?![^\s;&|()])", re.S)
_DOUBLE = re.compile(r"\\.|\"|`|\$\(\(|\$\(|\$\{", re.S)
_BRACE = re.compile(r"\\.|\"|`|\$\(\(|\$\(|\$\{|\}", re.S)
_SUM = re.compile(r"\\.|\"|`|\$\(\(|\$\(|\$\{|\(|\)", re.S)
_ESCAPED = re.compile(r"(?:[^'\\]|\\.)*'", re.S)
_HERE = re.compile(r"[ \t]*(\\?)(['\"]?)([\w.!-]+)\2")
_EXPANDS = re.compile(r"(?:\$|\$\{[#!]?)\Z")
_FOLLOWED = re.compile(r"(?:\.\w+)?(?=[\s;&|)`]|\Z)")
_PARTIAL = re.compile(r"[^\s;&|()<>`\"'=]*\Z")
_SETS = re.compile(r"(?:\A|\s)(?:export|readonly|local|declare|typeset|alias)(?:\s+-\w+)*(?:\s+\w+(?:=\S*)?)*\s+\Z")
_VALUE = re.compile(r"=(?:\"[^\"\n]*\"|'[^'\n]*'|\$\([^()\n]*\)|[^\s;&|])*")
_BLOCK = re.compile(r"\s*(?:\(\s*\))?\s*\{(?=\s)")
# Words behind which the next one is a command, and programs that run the file or module named next.
_BEFORE = frozenset("then do else elif if while until ! exec sudo nohup time env command source . {".split())
_RUNS = re.compile(r"(?:\S*/)?(?:python[0-9.]*|node|bash|sh|zsh|ksh|dash)\Z")


def _at_command(lead: str) -> bool:
    """Does a command begin behind this part of a line?"""
    runs = False
    if lead[-1:] == "=":
        return False                                        # MODE=name only sets something
    for w in re.split(r"[;&|()`]", lead)[-1].split():
        if w in _BEFORE or re.match(r"\w+=", w):
            continue
        if _RUNS.match(w):
            runs = True
        elif not (runs and w[0] == "-" and w != "-c"):
            return False
    return True


class Shell(Reader):
    """The text as a row of stretches, each with a mode.

    code; sub, code in brackets; list, the words of name=(...); single, double, brace ${...}, sum $((...)); here and
    raw, a text behind <<, filled in or not; comment.
    """

    def __init__(self, src: Source):
        self.src, self.text = src, src.text
        self.marks: List[int] = [0]
        self.modes: List[str] = ["code"]
        self.blocks: Dict[int, int] = {}                    # { -> }
        self._opened: List[int] = []
        self._scan()

    def _mark(self, pos: int, mode: str) -> None:
        self.marks.append(pos)
        self.modes.append(mode)

    def _scan(self) -> None:
        text, n = self.text, len(self.text)
        open_: List[str] = ["code"]
        braces: List[int] = []
        waiting: List[Tuple[str, bool]] = []
        pos = escaped = 0
        while pos < n:
            mode = open_[-1]
            pattern = {"double": _DOUBLE, "brace": _BRACE, "sum": _SUM, "inner": _SUM}.get(mode, _CODE)
            m = pattern.search(text, pos)
            if not m:
                break
            t, i, pos = m.group(), m.start(), m.end()
            if t[0] == "\\":
                escaped = pos
                continue
            if t == '"' or t == "`":
                name = "double" if t == '"' else "sub"
                if mode == name and (t == '"' or text[self._opened[-1]] == "`"):
                    open_.pop()
                    self._opened.pop()
                    self._mark(pos, open_[-1])
                else:
                    self._open(open_, name, i)
            elif t in ("'", "$'"):
                end = _ESCAPED.match(text, pos).end() if t == "$'" and _ESCAPED.match(text, pos) else (text.find("'", pos) + 1 if t == "'" else 0)
                if not end:
                    raise NotFollowed("a quote in this file does not close")
                self._mark(i, "single")
                self._mark(end, mode)
                pos = end
            elif t in ("((", "$((", "$(", "${", "=(", "("):
                name = {"$(": "sub", "${": "brace", "=(": "list"}.get(t, "sum" if t[-2:] == "((" else "sub")
                self._open(open_, "inner" if t == "(" and mode in ("sum", "inner") else name, i)
            elif t == ")" or t == "}" and mode == "brace":
                if mode == "sum" and text[pos:pos + 1] == ")":
                    pos += 1
                elif mode == "sum":
                    raise NotFollowed("the brackets in this file do not match")
                elif t == ")" and (mode == "code" or text[self._opened[-1]] == "`"):
                    continue                                # a pattern of case
                open_.pop()
                self._opened.pop()
                self._mark(pos, open_[-1])
            elif t == "#":
                if i == 0 or (text[i - 1] in " \t\n;&|()" and i != escaped):
                    pos = text.find("\n", i)
                    pos = n if pos < 0 else pos
                    self._mark(i, "comment")
                    self._mark(pos, mode)
            elif t in ("<<", "<<-"):
                h = _HERE.match(text, pos)
                if not h:
                    raise NotFollowed("a << in this file has no end mark")
                waiting.append((h.group(3), bool(h.group(1) or h.group(2))))
                pos = h.end()
            elif t == "{":
                braces.append(i)
            elif t == "}" and braces:
                self.blocks[braces.pop()] = pos
            elif t == "\n" and waiting:
                for word, raw in waiting:
                    end = re.compile(r"^\t*" + re.escape(word) + r"[ \t]*(?=\n|\Z)", re.M).search(text, pos)
                    if not end:
                        raise NotFollowed("a text behind << in this file does not end")
                    self._mark(pos, "raw" if raw else "here")
                    pos = end.end()
                self._mark(pos, mode)
                waiting = []
        if len(open_) > 1 or waiting:
            raise NotFollowed("the quotes or brackets in this file do not close as expected")

    def _open(self, open_: List[str], mode: str, at: int) -> None:
        open_.append(mode)
        self._opened.append(at)
        self._mark(at, mode)

    # --- the answers ---------------------------------------------------------------------

    def _stretch(self, pos: int) -> int:
        return bisect_right(self.marks, pos) - 1

    def _piece(self, k: int) -> Tuple[int, int]:
        return self.marks[k], self.marks[k + 1] if k + 1 < len(self.marks) else len(self.text)

    def _lead(self, pos: int) -> str:
        """The line up to a place, with the lines before it that a backslash continues."""
        line = self.src.line_of(pos)
        for _ in range(20):
            start = self.src.starts[line - 1]
            if line == 1 or self.text[max(0, start - 2):start] != "\\\n" or pos - start > WINDOW:
                break
            line -= 1
        start = self.src.starts[line - 1]
        cut = "cut " if pos - start > WINDOW else ""
        return cut + self.text[max(start, pos - WINDOW):pos].replace("\\\n", "  ")

    def look(self, pos: int, end: int, form: str) -> Look:
        k = self._stretch(pos)
        mode = self.modes[k]
        if mode == "comment":
            return Look(comment_role(self.src, self.marks[k], pos))
        if mode not in ("single", "raw") and _EXPANDS.search(self.text, max(0, pos - 4), pos):
            return Look("use")                              # $name, ${name}
        if mode == "sum" or mode == "inner":
            return Look("use")
        if mode in ("single", "double", "raw", "here", "brace"):
            return self.src.string_look(*self._piece(k))
        return self._in_code(pos, end) if mode != "list" else Look(WEAK)

    def _in_code(self, pos: int, end: int) -> Look:
        lead, text = self._lead(pos), self.text
        partial = _PARTIAL.search(lead)
        before = lead[:partial.start()]
        starts = _at_command(before)
        if text[end:end + 1] == "=" or text[end:end + 2] == "+=":
            if not partial.group() and text[end] == "=" and (starts or _SETS.search(before)):
                return Look(BOUND, (pos, _VALUE.match(text, end).end()))
            return Look("unclear" if text[end] == "+" else WEAK)
        named = re.search(r"(?:\A|[\s;])function\s+\Z", before)
        if not partial.group() and (named or (starts and re.compile(r"[ \t]*\([ \t]*\)").match(text, end))):
            block = _BLOCK.match(text, end, end + WINDOW)
            close = self.blocks.get(block.end() - 1) if block else None
            return Look("defined", (pos, close), (block.end(), close)) if close else Look("unclear")
        path = partial.group() == "" or partial.group().endswith("/")
        follows = _FOLLOWED.match(text, end)
        if starts and path and follows and not (text[follows.end():follows.end() + 1] == ")" and self.modes[self._stretch(pos)] == "code"):
            return Look("use")
        return Look(WEAK)

    def hyphen(self, pos: int) -> str:
        k = self._stretch(pos)
        mode = self.modes[k]
        if mode == "comment":
            return WORDS
        if mode in ("sum", "inner") or (mode not in ("single", "raw") and _EXPANDS.search(self.text, max(0, pos - 4), pos)):
            return MINUS                                    # no variable has a hyphen in its name
        if mode in ("code", "sub", "list"):
            return MINUS if re.match(r"\s*let\s", self._lead(pos)) else JOINS
        if mode == "single" and re.search(r"\bawk\b[^|;\n]*\Z", self._lead(self.marks[k])):
            return MINUS
        return self.src.string_hyphen(*self._piece(k))


_INSTRUCTION = re.compile(r"[ \t]*(?:ONBUILD[ \t]+)?([A-Za-z]+)[ \t]+(?:--(?!from)[\w-]+=\S*[ \t]+)*")
_SETTINGS = re.compile(r"(?:\s*[\w.-]+=(?:\"[^\"]*\"|\S*))*\s*\Z")


class Docker(Reader):
    """A container file: a list of instructions, each on a line that a backslash may continue."""

    def __init__(self, src: Source):
        self.src = src
        self.first: List[int] = []                          # for each line the place where its instruction starts
        goes_on = False
        for n, start in enumerate(src.starts, 1):
            line = src.text[start:src.line_end(n)].strip()
            if "<<" in line and line[0] != "#":
                raise NotFollowed("a text behind << in this file is not followed")
            self.first.append(self.first[-1] if goes_on else start)
            goes_on = line.endswith("\\") or (goes_on and (not line or line[0] == "#"))

    def _is_note(self, pos: int) -> bool:
        start = self.src.line_span(pos)[0]
        return self.src.text[start:start + WINDOW].lstrip()[:1] == "#"

    def look(self, pos: int, end: int, form: str) -> Look:
        text = self.src.text
        if self._is_note(pos):
            return Look(comment_role(self.src, self.src.line_span(pos)[0], pos))
        m = _INSTRUCTION.match(text, self.first[self.src.line_of(pos) - 1])
        word = m.group(1).upper() if m and m.end() <= pos else ""
        lead = text[max(m.end(), pos - WINDOW):pos].replace("\\\n", "  ") if word else ""
        if not word or pos - m.end() > WINDOW or lead.count("'") % 2:
            return Look("unclear")
        if _EXPANDS.search(lead):
            return Look("use")
        if word == "FROM":
            return Look("defined", (pos, end)) if re.search(r"(?i)\sas\s+\Z", lead) else Look("use")
        if word in ("ENV", "ARG") and _SETTINGS.match(lead) and text[end:end + 1] in ("=", " ", "\n", ""):
            return Look("defined", (pos, end))
        partial = _PARTIAL.search(lead)
        starts = not lead.count('"') % 2 and _at_command(lead[:partial.start()]) and partial.group()[-1:] in ("", "/")
        listed = word != "RUN" and re.match(r"\[\s*\"(?:[^\s\"]*/)?\Z", lead)     # CMD ["name", ...]
        if (word in ("RUN", "CMD", "ENTRYPOINT") and (starts or listed) and re.match(r"(?:\.\w+)?(?:[\s;&|)\"]|\Z)", text[end:end + 20])) \
                or (word in ("COPY", "ADD") and re.search(r"--from=\S*\Z", lead)):
            return Look("use")
        return Look(WEAK)

    def hyphen(self, pos: int) -> str:
        if self._is_note(pos):
            return WORDS
        return MINUS if _EXPANDS.search(self.src.text, max(0, pos - 4), pos) else JOINS
