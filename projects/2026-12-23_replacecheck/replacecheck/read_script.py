"""JavaScript and TypeScript, taken apart by one small scanner.

What counts as a use is a short list, see _token_look.  A name that is assigned, returned, exported or listed in an object
is only handed on, and whatever is not known is unclear.  A file that the scanner cannot follow counts as not understood.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Dict, List, Optional, Set, Tuple

from .source import (BOUND, DEFAULT, DOUBT, JOINS, LOAD, MINUS, PASSED, RENAMED, WEAK, WORDS, Look, NotFollowed, Reader, Source, comment_role)

_TOKEN = re.compile(
    r"(?P<blank>[^\S\n]+)|(?P<line>\n)|(?P<note>//[^\n]*|/\*)|(?P<S>\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')|"
    r"(?P<D>\.?[0-9](?:[eE][+-]|[\w.])*)|(?P<N>[^\W0-9][\w$]*|\$[\w$]*)|"
    r"(?P<P>=>|\?\.(?![0-9])|\.\.\.|[=!]==?|<<=?|<=|>=|\+\+|--|&&=?|\|\|=?|\?\?=?|\*\*=?|[-+*%&|^]=|.)", re.S)
_REGEX = re.compile(r"/(?:[^/\\\[\n]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*\])+/[A-Za-z]*")
_CHUNK = re.compile(r"(?:[^`\\$]+|\\.|\$(?!\{))*", re.S)
_TAG = re.compile(r"\s+|//[^\n]*|(?P<note>/\*)|(?P<A>[A-Za-z_$][\w$.:-]*)|(?P<S>\"[^\"]*\"|'[^']*')|(?P<P>/>|[={>])")
_ELEMENT = re.compile(r"<(?:([A-Za-z_$][\w$-]*(?:[.:][\w$-]+)*)|(?=>))")
_LIVE = re.compile(r"[<{]")
_CLOSING = re.compile(r"</\s*([\w$.:-]*)\s*>")
_GENERIC = re.compile(r"<\s*(?:const\s+)?[\w$]+\s*(?:,|=|extends\b)")
_PART = re.compile(r"[\w$]+(?:\s*\.\s*[\w$]+){1,10}\s*=(?![=>])")
_IDENTIFIER = re.compile(r"[\w.$]+\Z")

# Behind one of these words an expression or a type begins.
_VALUE_AFTER = frozenset(
    "return typeof case in of delete void throw new else do yield await instanceof extends implements as is "
    "keyof satisfies default".split())
_DEFINES = frozenset("function class interface enum namespace module type".split())
_BINDS = frozenset(["const", "let", "var", "using"])
_MODIFIERS = frozenset("get set async static readonly public private protected abstract override declare accessor".split())
_BINARY = frozenset("? + - * / % & | ^ && || ?? == === != !== < > <= >= << ** in instanceof".split())
_BEFORE_PARAMETER = _MODIFIERS | frozenset(["(", ",", "...", "]", ")"])
# A name behind one of these, or before one of _BINARY, takes part in an expression that reads it.
_READS = _BINARY | frozenset("=> : ! ~ ${ {$ return typeof case of delete throw await yield extends implements as is keyof satisfies".split())
# A line that starts with one of these words, or with a decorator, starts a statement.  Only a sign or word that needs more stops it.
_STATEMENTS = _DEFINES | frozenset("@ import export const let var declare abstract return if for while switch try throw".split())
_NEEDS_MORE = frozenset("= => ? : && || ?? typeof in instanceof new delete throw await else do extends implements default".split())
_GOES_ON = frozenset("in instanceof as satisfies extends implements".split())
_CALLS = frozenset(["(", ".", "?.", "[", "`"])
_TESTS = frozenset(["if", "while", "for", "switch", "with"])
_HAND_ON = frozenset("assign freeze seal define defineProperty defineProperties __export".split())      # these calls use nothing
_OBJECT_AFTER = frozenset("( [ , = : ? && || ?? ... | & < ! ${ {$ &&= ||= ??=".split()) | _VALUE_AFTER - {"else", "do"}
_IN_TYPES = frozenset(", | & . => ? : < >".split())
_PAIRS = {")": "(", "]": "[", "}": "{"}
_FAR = 300                                                  # tokens; no search for an end goes further


class Script(Reader):
    """self.kind, self.start, self.end, self.word and self.around (the open bracket) describe the tokens.

    Kinds: N name, J name of a JSX element, A its attribute, S string, T text of a template, X text in JSX, D number,
    R regular expression, P punctuation.  "<$", "</$" and "{$" are the signs of JSX, "$>" ends an element.
    """

    def __init__(self, src: Source):
        self.src = src
        self.kind: List[str] = []
        self.start: List[int] = []
        self.end: List[int] = []
        self.word: List[str] = []
        self.around: List[int] = []
        self.close: Dict[int, int] = {}                     # opening bracket -> closing one, and back
        self.opener: Dict[int, int] = {}
        self.notes: List[Tuple[int, int]] = []
        typescript = self.typescript = src.base.endswith((".ts", ".mts", ".cts", ".tsx"))
        self._scan(src.text, not src.base.endswith((".ts", ".mts", ".cts")))
        self.where: Dict[str, List[int]] = {}
        for i, kind in enumerate(self.kind):
            if kind in "NJ":
                self.where.setdefault(self.word[i], []).append(i)
        self.holds: Dict[int, str] = {}                     # what a { is: class, interface, enum, object, block, hole
        self.inside: List[int] = []                         # for each token the block it stands in
        self._angles(typescript)
        self.aliased: Set[int] = set()                      # the types behind type name =
        for i in [i for i in self.where.get("type", ()) if self._word(i + 2) in ("=", "<") and self.kind[i + 1] == "N"]:
            first = self.ends.get(i + 2, i + 1) + 2
            if self._word(first - 1) == "=":
                self.aliased.update(range(first, self._value_end(first) + 1))
        self._brackets(typescript)
        self.special: Dict[int, Look] = {}
        self.loaded: Dict[str, bool] = {}
        self.passed: List[Tuple[int, int, int]] = []        # values that are only exported, and the block they stand in
        self._modules()

    # --- the scanner ---------------------------------------------------------------------

    def _add(self, kind: str, start: int, end: int, word: str = "") -> int:
        self.kind.append(kind)
        self.start.append(start)
        self.end.append(end)
        self.word.append(word or "<" + kind + ">")
        self.around.append(self.open[-1][1] if self.open else -1)
        return len(self.kind) - 1

    def _push(self, mode: str, start: int, end: int, word: str) -> None:
        self.open.append((mode, self._add("P", start, end, word)))

    def _pop(self, start: int, end: int, word: str) -> None:
        opener = self.open.pop()[1]
        self.close[opener] = closer = self._add("P", start, end, word)
        self.opener[closer] = opener

    def _scan(self, text: str, jsx: bool) -> None:
        self.open: List[Tuple[str, int]] = []               # `, ( [ { and, in JSX, tag and kids
        i, n = 0, len(text)
        if text.startswith("#!"):
            i = self.src.line_end(1)
            self.notes.append((0, i))
        while i < n:
            mode = self.open[-1][0] if self.open else ""
            if mode == "`":
                j = _CHUNK.match(text, i).end()
                if j > i:
                    self._add("T", i, j)
                if text[j:j + 1] == "`":
                    self._pop(j, j + 1, "`end")
                elif text[j:j + 2] == "${":
                    self._push("{", j, j + 2, "${")
                else:
                    break
                i = self.end[-1]
            elif mode == "kids":
                m = _LIVE.search(text, i)
                j = m.start() if m else n
                if j > i and text[i:j].strip():
                    self._add("X", i, j)
                if text[j:j + 1] == "{":
                    self._push("{", j, j + 1, "{$")
                    i = j + 1
                elif text[j:j + 2] == "</":
                    m = _CLOSING.match(text, j)
                    if not m:
                        break
                    self._add("P", j, j + 2, "</$")
                    self._names(m.start(1), m.group(1))
                    self._pop(m.end() - 1, m.end(), "$>")
                    i = m.end()
                else:
                    i = self._element(text, j)
            elif mode == "tag":
                m = _TAG.match(text, i)
                if not m:
                    break
                i = m.end()
                if m.lastgroup == "note":
                    i = self._note(text, m.start())
                elif m.lastgroup in ("A", "S"):
                    self._add(m.lastgroup, m.start(), i, m.group() if m.lastgroup == "A" else "")
                elif m.group() == "{":
                    self._push("{", i - 1, i, "{$")
                elif m.group() == "/>":
                    self._pop(i - 2, i, "$>")
                elif m.group() == ">":
                    self.open[-1] = ("kids", self.open[-1][1])
            else:
                i = self._plain(text, i, jsx)
        if self.open or i < n:
            raise NotFollowed("the quotes or brackets in this file do not close as expected")

    def _note(self, text: str, i: int) -> int:
        end = text.find("*/", i + 2) + 2
        if end < 2:
            raise NotFollowed("a comment in this file does not close")
        self.notes.append((i, end))
        return end

    def _names(self, at: int, name: str) -> None:
        for m in re.finditer(r"[^.:]+", name):
            self._add("J", at + m.start(), at + m.end(), m.group())

    def _element(self, text: str, i: int) -> int:
        m = _ELEMENT.match(text, i)
        if not m:
            raise NotFollowed("a tag in this file does not close as expected")
        self._push("tag", i, i + 1, "<$")
        self._names(i + 1, m.group(1) or "")
        return m.end()

    def _plain(self, text: str, i: int, jsx: bool) -> int:
        """One token of ordinary code."""
        m = _TOKEN.match(text, i)
        kind, word, end = m.lastgroup, m.group(), m.end()
        if kind in ("blank", "line"):
            return end
        if kind == "note":
            if word == "/*":
                return self._note(text, i)
            self.notes.append((i, end))
        elif kind in "SDN":
            self._add(kind, i, end, word if kind == "N" else "")
        elif word == "/" and not self._after_value():
            m = _REGEX.match(text, i)
            if not m:
                raise NotFollowed("a regular expression in this file does not close")
            self._add("R", i, m.end())
            return m.end()
        elif word == "<" and jsx and not self._after_value() and self._last() != ">" and _ELEMENT.match(text, i) and not _GENERIC.match(text, i):
            return self._element(text, i)
        elif word == "`":
            self._push("`", i, end, "`")
        elif word in "([{":
            self._push(word, i, end, word)
        elif word in ")]}":
            if not self.open or self.open[-1][0] != _PAIRS[word]:
                raise NotFollowed("the brackets in this file do not match")
            self._pop(i, end, word)
        elif word in "\"'\\" or text.startswith("<!--", i):
            raise NotFollowed("a quote in this file does not close")
        elif word == ">=" and self._ends_types(i):          # let a: List<b>= c
            self._add("P", i, i + 1, ">")
            return i + 1
        elif word != "#":                                   # of #private
            self._add("P", i, end, word)
        return end

    def _last(self) -> str:
        return self.word[-1] if self.word else ""

    def _after_value(self) -> bool:
        """Did a value just end, so that a slash divides and a < compares?"""
        if not self.kind:
            return False
        kind, word = self.kind[-1], self.word[-1]
        if kind == "N":
            return word not in _VALUE_AFTER or self._word(len(self.kind) - 2) in (".", "?.")
        if word == ")":                                     # behind if (...) a statement begins
            return self._word(self.opener[len(self.kind) - 1] - 1) not in _TESTS - {"switch"}
        if word == "}":
            raise NotFollowed("a slash or < behind } in this file can mean two things")
        return kind != "P" or word in ("]", "`end", "$>", "++", "--")

    def _word(self, i: int) -> str:
        return self.word[i] if 0 <= i < len(self.word) else ""

    # --- the shape of the file -----------------------------------------------------------

    def _brackets(self, typescript: bool) -> None:
        """Outer brackets come before inner ones, so one pass is enough."""
        heads: Dict[int, str] = {}                          # a class, interface or enum whose { is still to come
        for i, word in enumerate(self.word):
            k = self.around[i]
            self.inside.append(-1 if k < 0 else k if self.holds.get(k) == "block" else self.inside[k])
            if self.kind[i] == "N" and word in ("class", "interface", "enum") and self._word(i - 1) not in (".", "?.") \
                    and self._word(i + 1) not in (":", ",", ")", "=", "("):
                heads[k] = word
            elif word == ";":
                heads.pop(k, None)
            elif i in self.close:
                before = self._word(i - 1)
                if word == "{" and k in heads and before not in (":", "|", "&", "<", ",", "(", "=", "=>"):
                    self.holds[i] = heads.pop(k)
                elif word in ("{$", "${"):
                    self.holds[i] = "hole"
                elif word == "{" and typescript and (before in _OBJECT_AFTER or before == "=>") and self._typed(i):
                    self.holds[i] = "interface"
                elif word == "{":
                    self.holds[i] = "object" if before in _OBJECT_AFTER else "block"

    def _ends_types(self, at: int) -> bool:
        """Does a > at this place, right behind a word, close a < that stands right behind a word too?"""
        i, inner = len(self.word) - 1, 0
        if not self.typescript or i < 0 or self.end[i] != at:
            return False
        for i in range(i, max(0, i - _FAR), -1):
            if self.word[i] == "<" and not inner:
                return self.kind[i - 1] == "N" and self.end[i - 1] == self.start[i]
            inner += (self.word[i] == ">") - (self.word[i] == "<")
            if self.kind[i] == "P" and self.word[i] not in _IN_TYPES | {"(", ")", "[", "]", "{", "}"}:
                return False
        return False

    def _angles(self, typescript: bool) -> None:
        """Pair each < with its > where nothing but parts of types stands between them."""
        self.within: List[int] = []                         # for each token the last < that is still open
        self.ends: Dict[int, int] = {}
        open_ = [-1]
        for i, word in enumerate(self.word):
            k = self.around[i]
            stop = self.opener.get(i, k if self.kind[i] == "P" and word not in _IN_TYPES and i not in self.close and not (
                word == "=" and self._word(open_[-1] - 2) in _DEFINES) else i)              # type name<a = b>
            while open_[-1] > stop:
                open_.pop()
            self.within.append(open_[-1])
            if word == "<" and typescript:
                open_.append(i)
            elif word == ">" and open_[-1] > k:
                self.ends[open_.pop()] = i
        self.shut = {end: start for start, end in self.ends.items()}

    def _takes_parameters(self, k: int) -> bool:
        """Is this ( the list of parameters of a function?"""
        j = self.shut.get(k - 1, k) - 1                     # of name<a, b>( the name
        before, after = self._sign(j), self._word(self.close[k] + 1)
        if before in ("catch", "constructor", "function") or before in _TESTS:
            return before not in _TESTS
        holder = self.holds.get(self.around[k])
        if self._word(j - 1) == "function" or (after == ";" and holder == "class" and self._starts_member(j, self._word(j - 1))):
            return True
        named = j >= 0 and (self.kind[j] in "NS" or before in (">", "*", "]"))
        if after == ":":
            return holder in ("class", "interface") or before in ("=", "(", ",", "async", "return", "=>", "default")
        return after == "=>" or (after == "{" and named)

    def _new_line(self, i: int) -> bool:
        return i == 0 or self.src.line_of(self.start[i]) > self.src.line_of(self.end[i - 1] - 1)

    def _stops(self, i: int, head: bool = False) -> bool:
        """Does a new line at i end the statement before it?  If in doubt it does.  head: before the block of a definition."""
        before, word = self._word(i - 1), self.word[i]
        if not self._new_line(i) or (before in _NEEDS_MORE and self._word(i - 2) not in (".", "?.")):
            return False
        ended = self.kind[i - 1] != "P" or i - 1 in self.opener or before in ("++", "--", ">") or (
            before == "!" and self.end[i - 2] == self.start[i - 1])                         # name!
        return word in _STATEMENTS or (ended and word not in _GOES_ON and (
            self.kind[i] in "NSD" or word in ("@", "{", "!", "~", "++", "--") or (head and word in ("[", "*"))))

    def _value_end(self, i: int) -> int:
        """The last token of the expression or type that starts at i."""
        first = i
        while i < len(self.word) and i - first < _FAR:
            if self.word[i] in (";", ",") or i in self.opener or (i > first and self._stops(i)):
                break
            i = self.close.get(i, self.ends.get(i, i)) + 1
        return max(first, i - 1)

    def _block(self, i: int, arrow: bool = False, lists: bool = False) -> Optional[Tuple[int, int]]:
        """The braces of the function, method or class whose head starts at i.  lists: class name implements a, b {"""
        j = i + 1
        while j < len(self.word) and j - i < _FAR:
            word, before = self.word[j], self.word[j - 1]
            if word == "{" and (before == "=>" and self.holds[j] == "block" if arrow else
                                before not in (":", "|", "&", "<", ",", "=", "=>", "is", "extends")):      # else it is a type
                return self.start[j], self.end[self.close[j]]
            if word == ";" or j in self.opener or (word == "," and not lists) or self._stops(j, True):
                break
            j = self.close.get(j, self.ends.get(j, j)) + 1
        return None

    # --- imports and exports -------------------------------------------------------------

    def _modules(self) -> None:
        found: List[Tuple[int, List[str], str]] = []        # the string of a module, what it brings in, else
        for i, word in enumerate(self.word):
            member = self._word(i - 1) in (".", "?.") and word not in _HAND_ON
            if word == "exports" and self.kind[i] == "N" and (not member or self._word(i - 2) == "module"):
                self._exports(i)
            if self.kind[i] != "N" or member:
                continue
            after = self._word(i + 1)
            if word in _HAND_ON and after == "(":           # even a function in it may only hand the name on
                self.passed.append((i + 1, self.close[i + 1], -2))
            if word == "import" and after not in ("(", ".", ":", ",", ")", "=", "}"):
                found += self._import(i)
            elif word == "export" and after not in (":", ",", ")", ".", "}"):
                self._export(i)
            elif word in ("require", "import") and after == "(" and self._word(i + 2) == "<S>" and self._word(i + 3) == ")":
                found.append(self._required(i))
        self.passed.sort()
        for i, names, alone in found:
            used = any(self._is_loaded(name) for name in names)
            self.special[i] = Look("module" if used else "import" if names else alone)
        for i, look in list(self.special.items()):
            if look.role.startswith("as "):                 # import { name as other }
                self.special[i] = Look("use" if self._is_loaded(look.role[3:]) else "import")

    def _is_loaded(self, name: str) -> bool:
        if name not in self.loaded:
            self.loaded[name] = any(i not in self.special and self._token_look(i).role == "use" for i in self.where.get(name, ()))
        return self.loaded[name]

    def _import(self, i: int) -> List[Tuple[int, List[str], str]]:
        """import "x"; import a, { b as c } from "x"; import * as d from "x"."""
        names: List[str] = []
        first, i = i, i + 1
        while i < len(self.word) and i - first < _FAR and self.word[i] not in (";", "=") and not (      # with "=" it is a require
                self.word[i] in _STATEMENTS and self.around[i] == self.around[first] and i > first and self._stops(i)):
            word = self.word[i]
            if self.kind[i] == "S":
                return [(i, names, LOAD)]
            if self.kind[i] == "N" and word not in ("from", "as") and not (word == "type" and self._word(i + 1) not in (",", "}", "from")):
                if self._word(i + 1) == "as":
                    self.special[i] = Look("as " + self._word(i + 2))
                else:
                    renamed = self._word(i - 1) == "as"
                    self.special[i] = Look(RENAMED, (self.start[i - 2], self.end[i])) if renamed else Look("import")
                    names.append(word)
            i += 1
        return []

    def _required(self, i: int) -> Tuple[int, List[str], str]:
        """const a = require("x"), const { b: c } = await import("x")"""
        names: List[str] = []
        k = i - 1 if self._word(i - 1) != "await" else i - 2
        first = self.opener.get(k - 1, k - 1)
        if self._word(k) == "=" and self._word(first - 1) in _BINDS | {"import"}:
            for j in [j for j in range(first, k) if self.kind[j] == "N"]:
                renamed = first < k - 1 and self._word(j + 1) == ":" and self._word(j + 2)
                names += [] if renamed else [self.word[j]]
                if first < k - 1:
                    self.special[j] = Look("as " + renamed if renamed else "import")
        # require("x").config() on a line of its own loads and calls.  Everything else may only pass the module on.
        runs = self.word[i] == "require" and self._new_line(i) and self._word(i + 4) in (".", "(")
        return i + 2, names, "module" if runs else LOAD

    def _export(self, i: int) -> None:
        i += 1
        i += self._word(i) == "type" and self._word(i + 1) in ("{", "*")
        if self._word(i) == "{":
            end = self.close[i]
            for j in range(i + 1, end):
                if self.kind[j] == "N" and self.word[j] != "as":
                    other = self._word(j + 1) == "as"
                    self.special[j] = Look("unclear") if other else Look(
                        "offered", (self.start[j - 2], self.end[j]) if self._word(j - 1) == "as" else None)
            i = end
        elif self._word(i) == "*":
            i += 2 * (self._word(i + 1) == "as")
            if self._word(i - 1) == "as":
                self.special[i] = Look("offered")
        elif self._word(i) in ("default", "="):
            self._passes(i + 1)
        elif self._word(i) in _BINDS and "=" in self.word[i + 2:self._value_end(i + 1)]:
            self._passes(self.word.index("=", i + 2) + 1)
        if self._word(i + 1) == "from" and self._word(i + 2) == "<S>":
            self.special[i + 2] = Look("import")

    def _exports(self, i: int) -> None:
        """module.exports = ..., exports.name = ..., exports["name"] = ..."""
        behind = self.close.get(i + 1, i) + 1
        if self._word(i + 1) == "." and self._word(i + 3) == "=":
            self.special[i + 2] = Look("offered")
            self._passes(i + 4)
        elif self._word(behind) == "=":
            self._passes(behind + 1)

    def _passes(self, i: int) -> None:
        """All of a value is only passed on, but not what a function does when it is called."""
        behind = self.close.get(i, i) + 1
        if i < len(self.word) and self.word[i] not in ("function", "class", "async") and self._word(behind) not in ("=>", ":"):
            self.passed.append((i, self._value_end(i), self.inside[i]))

    # --- the answers ---------------------------------------------------------------------

    def _token_look(self, i: int) -> Look:
        """What a name does.  The order matters: first everything that is no use, then the list of uses."""
        if i in self.special:
            return self.special[i]
        if self.kind[i] == "J":
            return Look("use")
        before, after, k = self._sign(i - 1), self._sign(i + 1), self.around[i]
        defined = self._definition(i, before, after)
        if defined:
            return defined
        called = after in _CALLS or before in ("new", "@") or (after == "!" and self.end[i] == self.start[i + 1] and self._word(i + 2) in _CALLS)
        n = bisect_right(self.passed, (i, len(self.word))) - 1
        held = [p for p in self.passed[max(0, n - 3):n + 1] if i <= p[1] and p[2] in (-2, self.inside[i])]
        if held and not called and not self._typed(i):
            # Under its own name it is on offer.  Under another one, default for example, nobody has to write it to use it.
            start = held[0][0]
            own = before == "=" and self._word(i - 4) == "exports" and self._word(i - 2) == self.word[i]
            whole = self._word(start - 1) == "default" or self._word(start - 2) == "exports"
            return Look("offered" if own or (whole and k == start and before in ("{", ",") and after in (",", "}")) else "unclear")
        listed = self.within[i] > k and self._list(i) == "types"            # Map<a, name> is no member and no parameter
        # In "const a: name = 1" it is a type, but in "case 1: name = 2" the name is set.
        if ((after == "=" and before not in ("|", "&") and not self._typed(i)) or after in ("=>", "++", "--") or before in ("++", "--")
                or (len(after) > 1 and after[-1] == "=" and after not in _BINARY)
                or (before in ("<", ",", "const", "in", "out") and self._list(i) == "names")
                or before == "infer" or (before == "[" and after in ("in", ":"))
                or (not listed and before in _BEFORE_PARAMETER and (before not in _MODIFIERS or self._word(i - 2) in _BEFORE_PARAMETER)
                    and self._word(k) == "(" and self._takes_parameters(k))
                or (not listed and self._is_member(i, before, after, self.holds.get(k, ""))) or self._sets_a_part(i, before)):
            return Look("unclear")
        if called:
            return Look("use")
        first = i                                           # a.b(c).name is handed on as a whole
        while self._word(first - 1) in (".", "?.") and i - first < _FAR:
            first -= 2
            while first in self.opener:
                first = self.opener[first] - self._follows_value(self.opener[first])
        before, k = self._sign(first - 1), self.around[first]
        if self._typed(first):
            return Look("use")
        if after not in _BINARY and (self._is_listed(first, before, k) or (before in ("=", "=>", "return") and first == i)):
            return Look(PASSED)
        argument = before in ("(", "[", ",", "...") and (self._word(k) == "{$" or self._follows_value(k))
        tested = self._word(k) == "(" and self._word(k - 1) in _TESTS and before in ("(", ";")
        if first < i or argument or tested or before in _READS or after in _BINARY:
            return Look("use")
        return Look(PASSED if before == "(" or before[-1:] == "=" else "unclear")

    def _sign(self, i: int) -> str:
        """The word at i, but nothing for a > that ends a list of types, or for a word that is no keyword there:
        a.const, b as const.  What stands on the next line does not belong to it."""
        word, before = self._word(i), self._word(i - 1)
        idle = i in self.shut or (before in (".", "?.") and self.kind[i] == "N") or (before == "as" and word in _BINDS | _DEFINES)
        return "" if idle else word

    def _follows_value(self, k: int) -> bool:
        """Is this bracket behind something that it calls or takes a part of?"""
        return k > 0 and self.word[k] in ("(", "[") and (k - 1 in self.shut or self.word[k - 1] in (")", "]", "?.", "!") or (
            self.kind[k - 1] == "N" and (self.word[k - 1] not in _VALUE_AFTER | _TESTS | _BINDS or self._word(k - 2) == ".")))

    def _is_listed(self, i: int, before: str, k: int) -> bool:
        """An entry of an array or an object: [name], { name }, { key: name }."""
        if self._word(k) == "[":
            return before in ("[", ",", "...") and not self._follows_value(k)
        key = self.opener.get(i - 2, i - 2) if before == ":" else i
        return self._word(k) == "{" and self._word(key - 1) in ("{", ",", "...")

    def _typed(self, i: int) -> bool:
        """Does a type stand here: in a type alias, behind the colon of a name, behind as, between < and >?"""
        for _ in range(_FAR):                               # from name in (a: b) => name to the first bracket
            if self._word(i - 1) == "=>" and self._word(self.opener.get(i - 2, -1)) == "(":
                i = self.opener[i - 2]
            elif self._word(i - 1) == "(" and not self._follows_value(i - 1) and not self._takes_parameters(i - 1):
                i -= 1
            else:
                break
        before, k = self._word(i - 1), self.around[i]
        name = self.opener.get(i - 2, i - 2 - (self._word(i - 2) in ("?", "!")))            # [a: b]: name, a?: name
        return i in self.aliased or before in ("as", "satisfies") or self._list(i) == "types" or before == ":" and (
            self._word(i - 3) in _BINDS or self.holds.get(k) == "interface"
            or (self.holds.get(k) == "class" and self._starts_member(name, self._word(name - 1)))
            or (self._word(k) == "(" and self._takes_parameters(k))
            or (self._word(i - 2) == ")" and self._takes_parameters(self.opener[i - 2])))

    def _list(self, i: int) -> str:
        """types in Map<a, name> and call<name>(), names in class A<name>, nothing elsewhere."""
        a = self.within[i]
        b = self.ends.get(a, len(self.word)) + 1            # a < b, name, c > d compares
        if b > len(self.word) or (a and self.kind[a - 1] == "N" and self._word(b) and self.kind[b] in "NDS"
                                  and self.word[b] not in _VALUE_AFTER and not self._new_line(b)):
            return ""
        declares = a == 0 or self.kind[a - 1] != "N" or self.word[a - 1] in _VALUE_AFTER or self._word(a - 2) in _DEFINES or (
            self.holds.get(self.around[a]) in ("class", "interface", "object") and self._starts_member(a - 1, self._word(a - 2)))
        return "names" if declares else "types"

    def _definition(self, i: int, before: str, after: str) -> Optional[Look]:
        if before in _BINDS:
            if after in ("of", "in"):
                return Look("unclear")
            end = self._value_end(i)                        # const name = (a) => { }, but in name = f(() => { }) nothing is its own
            k = next((j for j in range(i, end) if self.word[j] == "=" and self.around[j] == self.around[i]), end)
            k += self._word(k + 1) == "async"
            block = self._block(k, self._word(k + 1) not in ("function", "class")) if k < end else None
            return Look(BOUND, (self.start[i], self.end[end]), block)
        word = "function" if before == "*" and self._word(i - 2) == "function" else before
        if word in _DEFINES:
            if word == "type":
                return Look("defined", (self.start[i], self.end[self._value_end(i)])) if after in ("=", "<") else None
            if word in ("module", "namespace") and after not in ("{", "."):
                return None
            k = i - 1
            while self._word(k) in ("*", "function", "async", "class", "abstract", "interface"):
                k -= 1
            block = self._block(i, lists=before in ("class", "interface")) if (before, self._word(k)) != ("function", "declare") else None
            role = DEFAULT if self._word(k) == "default" else "defined"
            return Look(role, (self.start[i], block[1]), block) if block else Look("unclear")
        if self.holds.get(self.around[i]) in ("class", "object") and after in ("(", "<") and self._starts_member(i, before):
            j = next((j for j in range(i + 1, min(i + _FAR, len(self.word))) if self.word[j] in ("(", ";", "{")), i)
            behind = self._word(self.close[j] + 1) if self._word(j) == "(" else ""
            block = self._block(i) if behind in ("{", ":") and before != "abstract" else None       # name(a) { } in a class or an object
            return Look("defined", (self.start[i], block[1]), block) if block else None
        return None

    def _starts_member(self, i: int, before: str) -> bool:
        return i - 1 == self.around[i] or before in (",", ";", "}") or before in _MODIFIERS or before == "*" or (
            self.holds.get(self.around[i]) in ("class", "interface") and self._stops(i))

    def _is_member(self, i: int, before: str, after: str, holder: str) -> bool:
        """The name of a field, a key, an entry of an enum."""
        if holder not in ("class", "interface", "enum", "object") or not self._starts_member(i, before):
            return False
        return holder != "object" or after in (":", "?", "=", ";") or (after == "}" and before == ";")

    def _sets_a_part(self, i: int, before: str) -> bool:
        """Button.propTypes = ... at the start of a statement is a part of making Button."""
        return (before in ("", ";", "}", "{") or self._new_line(i)) and bool(_PART.match(self.src.text, self.start[i]))

    def _token_at(self, pos: int) -> int:
        i = bisect_right(self.start, pos) - 1
        return i if i >= 0 and pos < self.end[i] else -1

    def _note_at(self, pos: int) -> int:
        k = bisect_right(self.notes, (pos, len(self.src.text) + 1)) - 1
        return self.notes[k][0] if k >= 0 and pos < self.notes[k][1] else -1

    def look(self, pos: int, end: int, form: str) -> Look:
        i = self._token_at(pos)
        if i < 0:
            note = self._note_at(pos)
            return Look("unclear" if note < 0 else comment_role(self.src, note, pos))
        kind = self.kind[i]
        if kind == "A":
            return Look(WEAK)
        if kind in "NJ":
            i = self._token_at(pos + form.rfind(".") + 1)
            whole = _IDENTIFIER.match(form) or (kind == "J" and form == self.word[i])
            return self._token_look(i) if whole and self.kind[i] in "NJ" else Look("unclear")
        if i in self.special:
            return self.special[i]
        return Look("unclear") if kind in "XDP" else self.src.string_look(self.start[i], self.end[i])

    def hyphen(self, pos: int) -> str:
        i = self._token_at(pos)
        if i < 0:
            return WORDS if self._note_at(pos) >= 0 else DOUBT
        kind = self.kind[i]
        return MINUS if kind in "NDP" else JOINS if kind in "XAJ" else self.src.string_hyphen(self.start[i], self.end[i])

    def set_aside(self, pos: int, role: str) -> bool:
        i = self._token_at(pos)
        return i >= 0 and self.kind[i] in "NJA"             # a package is named in strings only
