"""Names: what may be searched for, and where a name starts and ends in a text."""

from __future__ import annotations

import re
from typing import Callable, Iterator, List, NamedTuple, Sequence, Tuple

from .source import DOUBT, JOINS, MINUS

NAME_RE = re.compile(r"[A-Za-z0-9_@$][A-Za-z0-9_@$./:+-]*\Z")
PLAIN_RE = re.compile(r"[A-Z]?[a-z]+\Z")
_JOINERS_RE = re.compile(r"[./:@$+]")
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_ESCAPE_RE = re.compile(r"x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|[0-7]{1,3}|[A-Za-z0-9]")
_PERCENT_RE = re.compile(r"(?:25)*[0-9A-Fa-f]{2}|[0-9.]*(?:hh?|ll?|z)?[diouxXeEfgGcs]")      # %2F, %s
_COLOUR_RE = re.compile(r"(?:\\(?:x1[bB]|0?33|u001[bB]|[eE])|\x1b)\[[0-9;]*[A-Za-z]\Z")
_OPTION_RE = re.compile(r"(?:\A|[\s\"'=(,;\[])-[A-Za-z]\Z")
_COMPOUND_RE = re.compile(r"[A-Za-z0-9]_[A-Za-z0-9]|[a-z0-9][A-Z]")
MAX_FORMS = 8


class NameProblem(ValueError):
    """The text cannot be used as a name to look for."""


def parse_names(text: str, label: str) -> List[str]:
    """Split "Old-Lib,oldlib" into its forms and refuse what cannot be searched."""
    out: List[str] = []
    for raw in text.split(","):
        name = raw.strip().lstrip("-")
        if not NAME_RE.match(name) or not re.search(r"[A-Za-z_]", name):
            raise NameProblem(label + ": " + repr(raw) + " is not a name to search for; use ASCII " "letters, digits and _ - . / : @ $ +")
        if not 2 <= len(name) <= 200:
            raise NameProblem(label + ": " + repr(name) + " must have 2 to 200 characters")
        if name not in out:
            out.append(name)
    if len(out) > MAX_FORMS:
        raise NameProblem(label + ": more than " + str(MAX_FORMS) + " forms")
    return out


def with_identifiers(names: Sequence[str]) -> List[str]:
    """old-name can only be written old_name where a hyphen means minus, so both are the name."""
    return list(dict.fromkeys(form for n in names for form in (n, n if _JOINERS_RE.search(n) else n.replace("-", "_"))))


def other_spellings(name: str) -> List[str]:
    """The same words as another language or file type writes them.  One word has none."""
    if _JOINERS_RE.search(name):
        return []
    ws = [w.lower() for part in re.split(r"[_-]+", name) for w in _WORD_RE.findall(part)]
    if len(ws) < 2:
        return []
    cap = [w[:1].upper() + w[1:] for w in ws]
    forms = ["_".join(ws), "_".join(ws).upper(), "-".join(ws), ws[0] + "".join(cap[1:]), "".join(cap), "-".join(cap)]
    return [f for i, f in enumerate(forms) if f != name and f not in forms[:i]]


def is_plain_word(name: str) -> bool:
    """One ordinary word, such as paint, that prose uses too."""
    return bool(PLAIN_RE.match(name))


def is_compound(name: str) -> bool:
    """get_user or getUser: an identifier of several words.  Whoever writes this uses no hyphen inside a name."""
    return name.replace("_", "a").isalnum() and bool(_COMPOUND_RE.search(name))


def _part(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def _spaced(ch: str) -> bool:
    """The same in running text.  Scripts that set no spaces between words cannot make a name longer."""
    return _part(ch) and (ch < "\u0e00" or "\u1e00" <= ch < "\u2000")


def _behind_escape(text: str, a: int, i: int) -> int:
    """Letters from a to i touch a name at i.  Those of an escape are not part of it.

    Such are \\n, \\033, %2F, %s and the end of a terminal colour.
    """
    if _COLOUR_RE.search(text, max(0, i - 24), i):
        return i
    back = a
    while back > 0 and text[back - 1] == "\\":
        back -= 1
    escape = _ESCAPE_RE if (a - back) % 2 else _PERCENT_RE if text[a - 1:a] == "%" else None
    m = escape.match(text, a, i) if escape else None
    return m.end() if m else a


class Found(NamedTuple):
    start: int
    end: int
    wide: Tuple[int, int]       # the longer name of which the letters are a part, or the same place
    doubt: bool                 # they are a name of their own only if a hyphen subtracts, or behind an option letter


def find_name(text: str, form: str, hyphen: Callable[[int], str]) -> Iterator[Found]:
    """Each place where the letters stand.

    hyphen(pos) says what a hyphen does there: it subtracts in code, joins in data and prose, or that is not
    certain.  Whoever writes get_user uses no hyphen inside a name, so x-get_user is not certain in data either.
    The search goes on behind the longer name, so the whole walk is linear.
    """
    n = len(text)
    left_edge = 0
    i = text.find(form)
    while i >= 0:
        j = i + len(form)
        a, b = i, j
        joins = hyphen(i)
        part = _part if joins == MINUS else _spaced
        if _part(form[0]):
            while a > left_edge and part(text[a - 1]):
                a -= 1
            if a < i:
                a = _behind_escape(text, a, i)
        if _part(form[-1]):
            while b < n and part(text[b]):
                b += 1
        option = i - a == 1 and _OPTION_RE.search(text, max(0, a - 2), i)       # -DNAME=1, -eNAME=1
        whole = b == j and (a == i or bool(option))
        c, d = a, b
        if joins != MINUS and not option:
            if _part(form[0]):
                while c - 1 > left_edge and text[c - 1] == "-" and part(text[c - 2]):
                    c -= 1
                    while c > left_edge and part(text[c - 1]):
                        c -= 1
            if _part(form[-1]):
                while d + 1 < n and text[d] == "-" and part(text[d + 1]):
                    d += 1
                    while d < n and part(text[d]):
                        d += 1
        if not whole or (c, d) == (a, b):
            yield Found(i, j, (i, j) if whole else (c, d), whole and bool(option))
        else:
            yield Found(i, j, (c, d), "-" not in form and (joins == DOUBT or (joins == JOINS and is_compound(form))))
        left_edge = d
        i = text.find(form, d)
