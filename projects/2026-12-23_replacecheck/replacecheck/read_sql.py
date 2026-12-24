"""SQL: a name is in use only in a statement that reads or changes rows, or right behind CALL or EXEC."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Iterator, List, NamedTuple, Sequence, Tuple

from .source import DOUBT, JOINS, MINUS, WINDOW, WORDS, Look, NotFollowed, Reader, Source, comment_role

_TOKEN = re.compile(r"--[^\n]*|/\*|'(?:[^']|'')*'|\"[^\"]*\"|`[^`]*`|\$\w*\$|[\w$]+|\S")
# With one of these the text is not plain SQL: a template, another way to write quotes, data, another language.
_OTHER = re.compile(r"\{\{|\{%|\{#|\\'|(?:\A|\n)\\\.|(?i:\blanguage\s+'?(?!sql\b|plpgsql\b)\w)")
_CREATES = re.compile(
    r"(?i)\bcreate\s+(?:(?:or\s+replace|temp(?:orary)?|materialized|unique|external|global|local|unlogged|virtual|"
    r"foreign|clustered|nonclustered|recursive)\s+)*(table|view|index|function|procedure|"
    r"type|sequence|trigger|schema)\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?"
    r"(?:[\"`\[]?\w+[\"`\]]?\.)?[\"`\[]?\Z")
_READS = frozenset("select insert update delete merge with".split())
_CALLS = frozenset(["call", "exec", "execute"])
# Not everybody ends a statement with a semicolon.  Behind one of these words nothing is read any more.
_CHANGES = frozenset("create alter drop truncate grant revoke deny".split())
_STARTS = _READS - {"with"} | _CALLS | _CHANGES
# A line that starts with one of _STARTS starts a statement, unless it follows one of these words.
_GOES_ON = frozenset(", as union all distinct except intersect minus then do instead also for or of on before after grant revoke deny".split())
_PROGRAMS = frozenset(["trigger", "function", "procedure", "rule"])         # they may hold statements of their own
# Behind these words, or behind a sign, stands a name that is meant.  Behind any other word it is a second name.
_BEFORE = _READS - {"with"} | _CALLS | frozenset(
    "from join into on where and or not by set having when then else case in between like is distinct all "
    "using values returning limit offset any some exists union except intersect "
    "only lateral over filter".split())


class Token(NamedTuple):
    start: int
    end: int
    kind: str           # note, string, name, sign
    word: str           # in small letters, without quotes
    lead: str           # the word that says what the statement does; "shut" in what a program is made of
    statement: int      # the number of the statement


class Sql(Reader):
    def __init__(self, src: Source):
        self.src = src
        text = src.text
        if _OTHER.search(text):
            raise NotFollowed("this SQL file has parts that are not plain SQL")
        self.tokens: List[Token] = []
        self.ends: List[int] = []                           # where each statement ends
        lead, dollar, before, pos = "", "", "", 0
        depth, waits, fresh = 0, "", False                  # waits: what is created has a query that is still to come
        while True:
            m = _TOKEN.search(text, pos)
            if not m:
                break
            fresh = fresh or "\n" in text[pos:m.start()]
            t, i, pos = m.group(), m.start(), m.end()
            kind = "sign"
            if t == "/*":
                pos = text.find("*/", i) + 2
                if pos < 2 or "/*" in text[i + 2:pos]:
                    raise NotFollowed("a comment in this file does not close as expected")
                kind = "note"
            elif t[:2] == "--":
                if len(t) > 2 and not t[2].isspace() and t[2] != "-" and i and not text[i - 1].isspace():
                    raise NotFollowed("a -- in this file can mean two things")
                kind = "note"
            elif t in "'\"`":
                raise NotFollowed("a quote in this file does not close")
            elif t[0] == "'":
                kind = "string"
            elif t[0] == "$" == t[-1] and len(t) > 1:       # the body of a function
                dollar = "" if t == dollar else dollar or t
                lead = "create" if lead == "shut" else lead
            elif t == ";" and not dollar:
                lead, depth, waits = lead if lead == "shut" else "", 0, ""
                self.ends.append(i)
            elif t in "()" and not dollar:
                depth = max(0, depth + (1 if t == "(" else -1))
            elif t[0] in "\"`" or t[0] == "_" or t[0].isalnum():
                kind = "name"
            word = t.strip("\"`").lower()
            if kind == "name" and not dollar and (word in ("go", "create") or (
                    fresh and t.lower() in _STARTS and not (depth or waits or before in _GOES_ON or lead == "shut"))):
                lead, depth, waits = lead if word == "create" else "", 0, ""
                self.ends.append(i)
            if kind == "name" and not (dollar or depth) and lead in ("create", "alter") and waits != "always":
                waits = "always" if word in _PROGRAMS else "as" if word == "as" else "" if word in _STARTS else waits
            self.tokens.append(Token(i, pos, kind, word, lead if not dollar else "", len(self.ends)))
            if kind == "name" and not dollar and lead != "shut" and word != "go":
                if not lead or word in _CHANGES or word in _CALLS and lead in _READS:
                    lead = word
                elif lead in ("create", "alter") and word in ("begin", "procedure", "proc") and before not in _CALLS:
                    lead = "shut"                           # its body has semicolons of its own; only GO ends it
            before, fresh = (word, False) if kind != "note" else (before, fresh)
        self.ends.append(len(text))
        self.starts_at = [t.start for t in self.tokens]

    def _index(self, pos: int) -> int:
        return bisect_right(self.starts_at, pos) - 1

    def _word(self, k: int) -> str:
        while 0 <= k < len(self.tokens) and self.tokens[k].kind == "note":
            k -= 1
        return self.tokens[k].word if 0 <= k < len(self.tokens) else ""

    def look(self, pos: int, end: int, form: str) -> Look:
        k = self._index(pos + form.rfind(".") + 1)
        t = self.tokens[k]
        text = self.src.text
        if t.kind == "note":
            obeyed = text[t.start:t.start + 3] in ("/*!", "/*+")
            return Look("directive" if obeyed else comment_role(self.src, t.start, pos))
        if t.kind == "string":
            return self.src.string_look(t.start, t.end)
        created = _CREATES.search(text, max(0, pos - WINDOW), pos)
        if created:                                         # only a view or a function can mention itself
            calls = created.group(1).lower() in ("view", "function", "procedure")
            return Look("defined", (pos, self.ends[t.statement] if calls else end))
        before, after = self._word(self._index(pos) - 1), self._word(k + 1)
        named = before in _BEFORE or before in (".", "(", ",", "<", ">", "=", "+", "-", "*", "/", "|", "%")
        first = before in ("with", "recursive") or (after == "as" and self._word(k + 2) in ("(", "materialized", "not")) or (
            before == "into" and self._word(self._index(pos) - 2) not in ("insert", "merge", "replace", "ignore"))
        i = self._index(pos)
        while self._word(i - 1) == ".":                     # call app.name
            i -= 2
        if named and not first and (t.lead in _READS or t.lead in _CALLS and self._word(i - 1) in _CALLS):
            return Look("use")
        return Look("unclear")                              # a table that is created, renamed, granted or dropped

    def indirect(self, forms: Sequence[str]) -> Iterator[Tuple[int, int, str]]:
        """Capital and small letters are the same in SQL."""
        small = {f.lower(): f for f in forms}
        return ((t.start, t.end, small[t.word]) for t in self.tokens if t.kind == "name" and t.word in small)

    def hyphen(self, pos: int) -> str:
        t = self.tokens[self._index(pos)]
        if t.kind == "note":
            return WORDS
        if t.kind == "string":
            return self.src.string_hyphen(t.start, t.end)
        return JOINS if self.src.text[t.start] in "\"`" else MINUS
