"""JSON, YAML, TOML, INI and .env: a key supplies, a value uses, an entry in a dependency list declares."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

from . import filetypes as F
from .read_shell import Shell
from .source import (DEFAULT, DOUBT, HELD, JOINS, MINUS, WEAK, WINDOW, WORDS, Look, NotFollowed, Reader, Source, comment_role)

# A value under one of these keys, or below one of these tables, is a command.
_RUN_KEYS = frozenset("run script command commands cmd args entrypoint before_script after_script shell bash pwsh powershell inlinescript".split())
_TASKS = re.compile(r"(?:\A|[^a-z])(?:scripts?|tasks?|commands?|cmds?|entry[-_]?points?|aliases|hooks)\Z")
_CONDITIONS = frozenset("if when unless until changed_when failed_when".split())
# Keys that exist for people.  Only below one of these a value can be mere words.
PROSE_KEYS = frozenset("description summary title comment comments note notes message help label".split())
# One word below these is no proof of a use.
_TALK = PROSE_KEYS | frozenset("keywords tags topics classifiers author authors contributors maintainers".split())
_NO_PROSE = re.compile(r"[$={}<>|&*\\\[\]]|(?:\A|\s)(?:--?\w|[/.!:]\S)|;\s*\S|%[(A-Za-z]|@\w")
_AFTER_KEY = re.compile(r"[:=]\s*[\"']*\Z")
_PROPERTIES = re.compile(r"(?:[&!][^\s,\[\]{}]*(?:[ \t]+|(?=\n|\Z)))+")
_TEMPLATE = re.compile(r"\{\{-|-\}\}|\{\{\s*/\*|\{%|\{#|(?<!['\"])\{\{\s*[.$]|(?m:^[ \t]*\{\{)|:[ \t]+\{\{")
_DEPENDENCY_VALUE = re.compile(r"\s*(?:\[[^\[\]]*\]\s*)?(?:[<>=!~;@]|\Z)")
_WORKLOADS = frozenset("Deployment StatefulSet DaemonSet Job CronJob Pod ReplicaSet Service Ingress".split())
_NAMED_TABLES = frozenset(["", "project", "package", "metadata", "tool.poetry", "lib", "bin"])

_JSON = re.compile(r"(?P<S>\"(?:[^\"\\\n]|\\.)*\")|(?P<note>//[^\n]*|/\*)|(?P<P>[\[\]{}:,])|(?P<blank>\s+)|" r"(?P<V>[^\s\[\]{}:,\"'/]+)")
_FLOW = re.compile(r"(?P<S>\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*')|(?P<blank>\s+)|(?P<note>(?<=\s)#[^\n]*)|"
                   r"(?P<P>[\[\]{},]|:(?=[\s,\[\]{}\"']))|(?P<V>(?:[^\s,\[\]{}:]|:(?![\s,\[\]{}\"'])|[ \t]+(?![\s,\[\]{}:#]))+)")
_TOML = re.compile(r"(?P<S>\"\"\"(?:[^\\]|\\.)*?\"\"\"|'''.*?'''|\"(?!\"\")(?:[^\"\\\n]|\\.)*\"|'(?!'')[^'\n]*')|(?P<note>\#[^\n]*)|"
                   r"(?P<line>\n)|(?P<blank>[^\S\n]+)|(?P<P>[\[\]{},=])|(?P<V>[^\s\[\]{},=\"'\#]+)", re.S)
_QUOTED = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'", re.S)
_COLON = re.compile(r":(?=\s|\Z)|(?<=\s)#")
_BLOCK = re.compile(r"[|>][-+0-9]*[ \t]*(?:#[^\n]*)?(?=\n|\Z)")
_REST = re.compile(r"[ \t]*(?:[ \t]#[^\n]*)?(?=\n|\Z)")


class Item(NamedTuple):
    start: int
    end: int
    kind: str           # key, value, note
    key: str            # the key that a value belongs to, or the key itself, in small letters
    owner: str          # what that key stands below: a key, a table, "-" for an item of a list, "" for nothing
    path: str           # a key with everything above it, joined with dots
    tagged: bool = False
    folded: bool = False        # several lines that are read as one


class Config(Reader):
    def __init__(self, src: Source):
        self.src, self.text = src, src.text
        self.items: List[Item] = []
        getattr(self, "_" + src.kind)()
        self.items.sort(key=lambda i: i.start)
        self.starts_at = [i.start for i in self.items]
        self.shells: Dict[int, Optional[Shell]] = {}
        self.prose: Dict[int, bool] = {}
        self.deployed = src.kind == "yaml" and bool(re.search(r"(?m)^apiVersion:", src.text) and re.search(r"(?m)^kind:", src.text))
        self.starts = self.deployed or F.is_start_file(src.full)

    def _item(self, *what) -> None:
        self.items.append(Item(*what))

    # --- the formats ---------------------------------------------------------------------

    def _tree(self, pos: int, pattern: "re.Pattern", colon: str, key: str, owner: str, path: str, one_line: bool = False) -> int:
        """Brackets inside brackets.  Goes on to the end of the text, or to the end of the value that starts at pos."""
        text = self.text
        frames: List[List[str]] = []                        # bracket, key it belongs to, its owner, its path, current key
        last = -1                                           # the item that may turn out to be a key
        top = colon == ":" and pattern is _JSON
        while pos < len(text):
            m = pattern.match(text, pos)
            if not m:
                raise NotFollowed("this file is not written as its type asks for")
            kind, word, i, pos = m.lastgroup, m.group(), m.start(), m.end()
            if kind == "line" and one_line and not frames:
                return i
            if kind in ("blank", "line"):
                continue
            if kind == "note":
                if word == "/*":
                    pos = text.find("*/", i + 2) + 2
                    if pos < 2:
                        raise NotFollowed("a comment in this file does not close")
                self._item(i, pos, "note", "", "", "")
                continue
            bracket, k, o, p, now = frames[-1] if frames else ("", key, owner, path, "")
            if kind in "SV":
                size = 0 if kind == "V" else 3 if word[:3] in ('"""', "'''") else 1
                in_object = bracket == "{"
                tags = _PROPERTIES.match(word) if kind == "V" and pattern is _FLOW else None
                last = len(self.items)
                self._item(i + size, pos - size, "value", now if in_object else k, k if in_object else o, p, bool(tags) and "!" in tags.group())
            elif word in "[{":
                name = now if bracket == "{" else "-" if bracket == "[" else k
                above = k if bracket == "{" else o
                frames.append([word, name, above, p[-WINDOW:] + "." + now if bracket == "{" else p, ""])
            elif word in "]}":
                if not frames or bracket != {"]": "[", "}": "{"}[word]:
                    raise NotFollowed("the brackets in this file do not match")
                frames.pop()
                last = -1
                if not frames and not top and not one_line:
                    return pos
            elif word == colon:
                if last >= 0 and frames:
                    it = self.items[last]
                    name = text[it.start:it.end].lower()
                    frames[-1][4] = name
                    self.items[last] = it._replace(kind="key", key=name, owner=k, path=p + "." + text[it.start:it.end])
                last = -1
            else:
                last = -1
                if frames and bracket == "{":
                    frames[-1][4] = ""
        if frames:
            raise NotFollowed("the brackets in this file do not close")
        return pos

    def _json(self) -> None:
        self._tree(0, _JSON, ":", "", "", "")

    def _toml(self) -> None:
        text, pos, table = self.text, 0, ""
        line = re.compile(r"\s*(?:(#[^\n]*)|\[+([^\]\n]+)\]+|([^=\n#]+)=)")
        while True:
            m = line.match(text, pos)
            if not m and text[pos:].strip():
                raise NotFollowed("this file is not written as its type asks for")
            if not m:
                return
            pos = m.end()
            if m.group(1):
                self._item(m.start(1), pos, "note", "", "", "")
            elif m.group(2):
                name = m.group(2).strip(" \t\"'")
                table = name.replace('"', "").lower()
                a = m.start(2) + m.group(2).index(name)
                self._item(a, a + len(name), "key", table, "", "." + name)
            else:
                key = m.group(3).strip().strip("\"'")
                a = m.start(3) + m.group(3).index(key)
                self._item(a, a + len(key), "key", key.lower(), table, ("." + table if table else "") + "." + key)
                pos = self._tree(pos, _TOML, "=", key.lower(), table, ("." + table if table else "") + "." + key, True)

    def _ini(self) -> None:
        env = self.src.kind == "env"
        table, key = "env" if env else "", ""
        line = re.compile(r"(?:export[ \t]+)?([^=\n]+)=" if env else r"([^=:\n]+)[=:]")
        for n, s in enumerate(self.src.starts, 1):
            stop = self.src.line_end(n)
            row = self.text[s:stop]
            a = s + len(row) - len(row.lstrip())
            if a == stop:
                continue
            if self.text[a] == "#" or (self.text[a] == ";" and not env):
                self._item(a, stop, "note", "", "", "")
                continue
            head = None if env else re.match(r"\[([^\]\n]+)\]", self.text[a:stop])
            m = line.match(self.text, a, stop) if env or a == s or not key else None
            if head and a == s:
                table, key = head.group(1).strip().lower(), ""
                self._item(a + 1, a + head.end() - 1, "key", table, "", "." + head.group(1))
            elif m:
                name = m.group(1).strip(" \t\"'")
                key, a = name.lower(), m.start(1) + m.group(1).index(name)
                self._item(a, a + len(name), "key", key, table, ("." + table if table and not env else "") + "." + name)
                a = m.end()
            if not head:
                a += len(self.text[a:stop]) - len(self.text[a:stop].lstrip())
                b = a + len(self.text[a:stop].rstrip())
                quote = self.text[a:a + 1]
                if quote and quote in "\"'" and env and self.text.find(quote, a + 1, stop) < 0:
                    raise NotFollowed("a value in this file goes on over several lines")
                if quote and quote in "\"'" and b - a > 1 and self.text[b - 1] == quote:
                    a, b = a + 1, b - 1
                if b > a and key:                           # a word alone on a line is neither a key nor a value
                    self._item(a, b, "value", key, table, "")

    _env = _ini

    def _yaml(self) -> None:
        src, text = self.src, self.text
        self.plain = -1                                     # the last item, when the next line may go on with it
        if _TEMPLATE.search(text):
            raise NotFollowed("this YAML file is a template that is filled in first")
        # Everything that is open: column, "-" or the key, the key and the owner for values below it, the path.
        stack: List[Tuple[int, str, str, str, str]] = []
        n = 0
        while n < len(src.starts):
            start, stop = src.starts[n], src.line_end(n + 1)
            n += 1
            p = start
            while p < stop and text[p] == " ":
                p += 1
            if p == stop or not text[p:stop].strip():
                continue
            if text[p] == "\t":
                raise NotFollowed("a tab in this YAML file stands where blanks are asked for")
            if p == start and text[p] == "%":
                continue
            base = p - start - 1                            # a text block has to start further to the right
            if p == start and text[p:p + 3] in ("---", "...") and text[p + 3:p + 4] in ("", " ", "\n"):
                stack, base = [], -1
                p = self._blanks(p + 3, stop)
            while text[p:p + 1] == "-" and text[p + 1:p + 2] in ("", " ", "\t", "\n"):
                col = p - start
                while stack and (stack[-1][0] > col or stack[-1][:2] == (col, "-")):
                    stack.pop()
                above = stack[-1] if stack else (0, "", "", "", "")
                stack.append((col, "-", above[2], above[3], above[4]))
                base = col
                p = self._blanks(p + 1, stop)
            if p >= stop:
                continue
            if text[p] == "?" and text[p + 1:p + 2] in (" ", "\n", ""):
                continue                                    # a key of several parts: no item, so unclear
            props = _PROPERTIES.match(text, p, stop)
            q = props.end() if props else p
            a = b = after = -1
            quoted = _QUOTED.match(text, q) if text[q:q + 1] in ("'", '"') else None
            if quoted:
                colon = re.compile(r"[ \t]*:(?=\s|\Z)").match(text, quoted.end())
                if colon and quoted.end() <= stop:
                    a, b, after = q + 1, quoted.end() - 1, colon.end()
            elif text[q:q + 1] not in ("[", "{", "#", ""):
                colon = _COLON.search(text, q, stop)
                if colon and colon.group() == ":":
                    a, b, after = q, q + len(text[q:colon.start()].rstrip()), colon.end()
            col = p - start
            if after >= 0:
                while stack and stack[-1][0] >= col:
                    stack.pop()
                above = stack[-1] if stack else (0, "", "", "", "")
                name, path = text[a:b].lower(), above[4][-WINDOW:] + "." + text[a:b]
                self._item(a, b, "key", name, above[1], path)
                stack.append((col, name, name, above[1], path))
                key, owner, base = name, above[1], col
                p = self._blanks(after, stop)
            else:
                path = stack[-1][4] if stack else ""
                key, owner = stack[-1][2:4] if stack else ("", "")
                if base == p - start - 1 and self.plain == len(self.items) - 1 >= 0 and text[p] != "#":
                    it = self.items.pop()                   # no key and no hyphen: the value of the line before goes on
                    self.items.append(it._replace(end=p + len(text[p:stop].rstrip()), folded=True))
                    continue
            if p < stop:
                n = src.line_of(self._yaml_value(p, stop, base, key, owner, path))

    def _blanks(self, p: int, stop: int) -> int:
        while p < stop and self.text[p] in " \t":
            p += 1
        return p

    def _yaml_value(self, p: int, stop: int, base: int, key: str, owner: str, path: str) -> int:
        """One value that starts at p.  The answer is a place on its last line."""
        text = self.text
        if text[p] == "#":
            self._item(p, stop, "note", "", "", "")
            return p
        props = _PROPERTIES.match(text, p, stop)
        q = props.end() if props else p
        tagged = bool(props) and "!" in props.group()
        if q >= stop:
            self._item(p, stop, "value", key, owner, path, tagged)
            return p
        if _BLOCK.match(text, q):
            line = self.src.line_of(p) + 1
            first = line
            while line <= len(self.src.starts):
                row = text[self.src.starts[line - 1]:self.src.line_end(line)]
                if row.strip() and len(row) - len(row.lstrip(" ")) <= base:
                    break
                line += 1
            if line > first:
                self._item(self.src.starts[first - 1], self.src.line_end(line - 1), "value", key, owner, path, tagged, text[q] == ">")
            return self.src.starts[line - 2] if line > first else p
        if props and text[q] in "[{\"'":
            self._item(p, q, "value", key, owner, path, tagged)
        if text[q] in "[{":
            end = self._tree(q, _FLOW, ":", key, owner, path)
        elif text[q] in "\"'":
            m = _QUOTED.match(text, q)
            if not m:
                raise NotFollowed("a quote in this file does not close")
            end = m.end()
            self._item(q + 1, end - 1, "value", key, owner, path, tagged, "\n" in m.group())
        else:
            m = re.compile(r"[ \t]#").search(text, q, stop)
            end = m.start() if m else stop
            self._item(p, p + len(text[p:end].rstrip()), "value", key, owner, path, tagged)
            self.plain = len(self.items) - 1
        rest = _REST.match(text, end)
        if not rest:
            raise NotFollowed("this file is not written as its type asks for")
        if "#" in rest.group():
            self._item(rest.start() + rest.group().index("#"), rest.end(), "note", "", "", "")
        return end

    # --- the answers ---------------------------------------------------------------------

    def _at(self, pos: int) -> Optional[Tuple[int, Item]]:
        k = bisect_right(self.starts_at, pos) - 1
        return (k, self.items[k]) if k >= 0 and pos < self.items[k].end else None

    def _lead(self, item: Item, pos: int) -> str:
        return self.text[max(item.start, pos - WINDOW):pos]

    def _is_filled_in(self, item: Item, pos: int) -> bool:
        """{{ name }}, ${{ name }}, ${name}, $name or $(name)"""
        lead = self._lead(item, pos)
        return lead[-1:] == "$" or any(lead.rfind(a) > lead.rfind(b) for a, b in (("{{", "}}"), ("${", "}"), ("$(", ")")))

    def _runs(self, item: Item) -> bool:
        return item.key in _RUN_KEYS or bool(_TASKS.search(item.owner))

    def _shell(self, k: int, item: Item) -> Optional[Shell]:
        if k not in self.shells:
            try:
                self.shells[k] = Shell(Source(self.src.rel, self.text[item.start:item.end], "shell"))
            except NotFollowed:
                self.shells[k] = None
        return self.shells[k]

    def look(self, pos: int, end: int, form: str) -> Look:
        found = self._at(pos)
        if not found:
            return Look("unclear")
        k, item = found
        if item.kind == "note":
            return Look(comment_role(self.src, item.start, pos))
        if self._is_declared(item, pos, end):
            return Look("declared")
        return self._key(item, pos, end) if item.kind == "key" else self._value(k, item, pos, end, form)

    def _key(self, item: Item, pos: int, end: int) -> Look:
        if end != item.end or (pos > item.start and self.text[pos - 1] != "."):
            return Look("unclear")
        above = item.path[:-(item.end - item.start) - 1]
        if self.starts:
            started = above in (".services", ".jobs") and not self.deployed or (
                above == "" and self.src.base == ".gitlab-ci.yml" and self.src.kind == "yaml")
            return Look("started" if started else HELD)
        if item.owner == "-":
            return Look(DEFAULT)                            # a key of an item in a list: set here, or a task that is called?
        return Look("defined", (pos, end))

    def _value(self, k: int, item: Item, pos: int, end: int, form: str) -> Look:
        lead = self._lead(item, pos)
        value = self.text[item.start:item.end] if item.end - item.start < WINDOW else ""
        if self.src.kind == "yaml" and value[:1] in ("!", "&"):
            value = _PROPERTIES.sub("", value, 1)
        single = bool(value) and not re.search(r"\s", value)
        if self._is_filled_in(item, pos):
            quoted = lead[max(lead.rfind("{"), lead.rfind("(")) + 1:]
            return Look(WEAK if quoted.count("'") % 2 or quoted.count('"') % 2 else "use")
        if self.src.kind == "yaml" and lead[-1:] == "&":
            return Look("unclear")                          # &name gives a name, *name uses it
        if item.key in ("name", "id") and value == form and not item.tagged:
            if self.deployed and item.key == "name" and item.path == ".metadata.name":
                return Look("started" if self._deployed_kind(pos) in _WORKLOADS else HELD)
            if item.owner in (_NAMED_TABLES if self.src.kind in ("toml", "ini") else ("",)):
                return Look(HELD if self.starts else "defined", (pos, end))     # the name of the whole file
            if item.owner == "-":
                return Look("unclear")                      # an item of a list: described here, or picked?
        if item.key.endswith(("env", "environment")) and lead == "" and self.text[end:end + 1] == "=" and item.start == pos:
            return Look(HELD if self.starts else "defined", (pos, end))     # - NAME=value
        if single:
            return Look("unclear" if item.key in _TALK and not item.tagged and not self._runs(item) else "use")
        if item.key in _CONDITIONS:
            return Look(WEAK if lead.count("'") % 2 or lead.count('"') % 2 else "use")
        if self._runs(item):
            shell = None if item.folded else self._shell(k, item)
            look = shell.look(pos - item.start, end - item.start, form) if shell else Look(WEAK)
            return Look("unclear") if look.role == "text" else look     # who knows which shell reads it?
        if item.tagged or (self.src.kind == "yaml" and lead[-1:] == "*"):
            return Look(WEAK)
        beside = self.text[max(item.start, pos - 1):pos] + self.text[end:min(item.end, end + 1)]
        if not beside.strip("`'\"(),.:;!? ") and self._is_prose(k, item):
            return Look("text")
        return Look("unclear")

    def _is_prose(self, k: int, item: Item) -> bool:
        """One line right behind a key for people, four words or more, and no sign of a command or a reference."""
        if k not in self.prose:
            value = self.text[item.start:item.end] if item.key in PROSE_KEYS and not item.tagged else ""
            alone = _AFTER_KEY.search(self.text, max(0, item.start - WINDOW), item.start) and not (
                [i for i in self.items[k + 1:k + 2] if i.kind == "value"])                  # an INI value goes on there
            self.prose[k] = bool(alone) and len(value.split()) >= 4 and "\n" not in value and not _NO_PROSE.search(value)
        return self.prose[k]

    def _deployed_kind(self, pos: int) -> str:
        start = self.text.rfind("\n---", 0, pos) + 1
        stop = self.text.find("\n---", pos)
        m = re.compile(r"(?m)^kind:[ \t]*(\w+)").search(self.text, start, stop if stop >= 0 else len(self.text))
        return m.group(1) if m else ""

    def _is_declared(self, item: Item, pos: int, end: int) -> bool:
        """Is this an entry in a list of dependencies?"""
        base, kind = self.src.base, self.src.kind
        if pos != item.start:
            return False
        if base in ("pyproject.toml", "setup.cfg", "pipfile", "cargo.toml"):
            listed = "dependenc" in item.owner or item.owner in ("packages", "dev-packages", "options.extras_require")
            if item.kind == "key":
                return listed and end == item.end
            listed = listed and base == "setup.cfg" or "dependenc" in item.owner + item.key or "require" in item.key
        elif base == "package.json":
            return item.kind == "key" and end == item.end and item.owner.endswith("dependencies")
        elif base.startswith("environment.") and kind == "yaml":
            listed = item.kind == "value" and item.key in ("dependencies", "pip")
        else:
            return False
        return listed and bool(_DEPENDENCY_VALUE.match(self.text, end, item.end))

    def for_development(self, pos: int) -> bool:
        """Is this entry of a dependency list only needed to work on the program, as a test library is?"""
        item = self._at(pos)[1]
        return bool(re.search(r"dev|test", item.owner if item.kind == "key" else item.owner + " " + item.key))

    def hyphen(self, pos: int) -> str:
        found = self._at(pos)
        if not found:
            return DOUBT
        k, item = found
        if item.kind == "note":
            return WORDS
        if item.kind == "key":
            return JOINS
        if self._is_filled_in(item, pos):
            return MINUS
        shell = self._shell(k, item) if self._runs(item) and not item.folded else None
        if shell:
            return shell.hyphen(pos - item.start)
        return JOINS if self._is_prose(k, item) else self.src.string_hyphen(item.start, item.end)

    def set_aside(self, pos: int, role: str) -> bool:
        """requests: below resources: is no package."""
        found = self._at(pos)
        return self.src.kind == "yaml" and found is not None and found[1].kind == "key" and role != "declared" \
            and not re.search(r"dependenc|package|require|librar|plugin|module|\bpip\b", found[1].path.rpartition(".")[0].lower())

    def indirect(self, forms: Sequence[str]) -> Iterator[Tuple[int, int, str]]:
        """A key below other keys is a mention of the dotted name."""
        dotted = [f for f in forms if "." in f and "/" not in f]
        for item in self.items if dotted else ():
            if item.kind == "key":
                yield from ((item.start, item.end, f) for f in dotted if item.path.endswith("." + f))
