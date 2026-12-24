"""Python, read with the syntax tree and the tokens of the standard library."""

from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings
from bisect import bisect_right
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

from .source import (BOUND, DOUBT, JOINS, LOAD, MINUS, PASSED, RENAMED, WEAK, WORDS, Look, NotFollowed, Reader, Source, comment_role)

_FILLED = tuple(getattr(ast, n) for n in ("JoinedStr", "TemplateStr") if hasattr(ast, n))      # f"...", t"..."
_LITERALS = (ast.List, ast.Tuple, ast.Set, ast.Dict)
_DEFINED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_QUOTE = re.compile(r"[A-Za-z]*(\"\"\"|'''|\"|')")
_REQUIREMENT = re.compile(r"\s*(?:\[[^\[\]]*\]\s*)?(?:[<>=!~;@]|\Z)")
_BLOCK_STARTS = re.compile(r"(?m)^# /// script[ \t]*\n")
_BLOCK_ENDS = re.compile(r"(?m)^# ///[ \t]*(?=\n|\Z)")
_IDENTIFIER = re.compile(r"[\w.]+\Z")

Span = Tuple[int, int]
_LONGEST = 3000


def _check_length(tokens: Iterable[tokenize.TokenInfo]) -> None:
    """a + b + c and so on is a deep tree, and on a very deep one some versions of Python end without a word."""
    counts = [0]
    for t in tokens:
        if t.type == tokenize.OP and t.string in ("(", "[", "{"):
            counts[-1] += 1
            counts.append(0)
        elif t.type == tokenize.OP and t.string in (")", "]", "}") and len(counts) > 1:
            counts.pop()
        elif t.type == tokenize.NEWLINE or t.string in (",", ";"):
            counts[-1] = 0
        elif t.type == tokenize.OP:
            counts[-1] += 1
        if counts[-1] > _LONGEST:
            raise ValueError("an expression without end")


class Text(NamedTuple):
    start: int
    end: int
    kind: str           # comment, doc, string, filled
    inner: Span         # without the quotes
    held: Set[str]      # the names that a filled string loads


class Texts:
    """Places in order, none inside another."""

    def __init__(self) -> None:
        self.all: List[Text] = []
        self.starts: List[int] = []

    def add(self, t: Text) -> None:
        self.all.append(t)
        self.starts.append(t.start)

    def at(self, pos: int) -> Optional[Text]:
        k = bisect_right(self.starts, pos) - 1
        return self.all[k] if k >= 0 and pos < self.all[k].end else None


class Python(Reader):
    def __init__(self, src: Source):
        self.src = src
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")             # an odd escape in the tree is none of our business
                tokens = list(tokenize.generate_tokens(io.StringIO(src.text).readline))
                _check_length(tokens)
                self._read(ast.parse(src.text), tokens)
        except (SyntaxError, ValueError, LookupError, RecursionError, MemoryError, tokenize.TokenError):
            raise NotFollowed("this Python file cannot be parsed here")

    def _read(self, tree: ast.AST, tokens: Iterable[tokenize.TokenInfo]) -> None:
        src = self.src
        self.columns: Dict[int, List[int]] = {}             # for lines that are not ASCII: byte -> character
        self.tokens: List[Tuple[int, int, str]] = []        # names and operators
        strings: List[Span] = []
        self.comments, self.texts = Texts(), Texts()
        for t in tokens:
            if t.type in (tokenize.NAME, tokenize.OP, tokenize.STRING, tokenize.COMMENT):
                a, b = src.starts[t.start[0] - 1] + t.start[1], src.starts[t.end[0] - 1] + t.end[1]
                if t.type == tokenize.COMMENT:
                    self.comments.add(Text(a, b, "comment", (a + 1, b), set()))
                elif t.type == tokenize.STRING:
                    strings.append((a, b))
                else:
                    self.tokens.append((a, b, t.string))
        self.at = {a: k for k, (a, _, _) in enumerate(self.tokens)}
        self.roles: Dict[int, Look] = {}
        self.modules: Dict[int, str] = {}                   # what from x import name means when name is a module
        self.loaded: Set[str] = set()
        self.exported: List[Span] = []                      # __all__ = [...]
        self.docs: List[Span] = []
        self.filled: List[Tuple[Span, Set[str]]] = []
        self.imports: List[ast.AST] = []
        self._walk(tree)
        for node in self.imports:
            self._import(node)
        self._sort_strings(strings)
        first = _BLOCK_STARTS.search(src.text)              # the dependencies of a script, written as a comment
        last = _BLOCK_ENDS.search(src.text, first.end()) if first else None
        self.block = (first.end(), last.start()) if last else (0, 0)

    # --- the tree ------------------------------------------------------------------------

    def _place(self, line: int, col: int) -> int:
        """The tree counts bytes."""
        start = self.src.starts[line - 1]
        if line not in self.columns:
            text = self.src.text[start:self.src.line_end(line)]
            self.columns[line] = [] if text.isascii() else [
                k for k, ch in enumerate(text) for _ in ch.encode("utf-8", "surrogatepass")] + [len(text)]
        known = self.columns[line]
        return start + (known[col] if known else col)

    def _span(self, node: ast.AST) -> Span:
        return self._place(node.lineno, node.col_offset), self._place(node.end_lineno, node.end_col_offset)

    def _walk(self, tree: ast.AST) -> None:
        todo = [(tree, True)]                               # a node, and whether it runs when the module is loaded
        while todo:
            node, top = todo.pop()
            if isinstance(node, _FILLED):                   # older versions give no exact places inside
                held = [n for n in ast.walk(node) if isinstance(getattr(n, "ctx", None), ast.Load)]
                names = {n.id for n in held if isinstance(n, ast.Name)}
                self.loaded |= names
                self.filled.append((self._span(node), names | {n.attr for n in held if isinstance(n, ast.Attribute)}))
                continue
            if top and isinstance(node, (ast.List, ast.Set, ast.Dict)):
                self._hands_on(node)
            self._note(node)
            later = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            top = top and not isinstance(node, (ast.Lambda, ast.Subscript))         # Callable[[name], int] is a type
            todo.extend((n, top and not (later and isinstance(n, ast.stmt))) for n in ast.iter_child_nodes(node))

    def _hands_on(self, value: Optional[ast.AST]) -> None:
        """A bare name that is assigned, returned or listed in a literal is only handed on.  Nothing has used it yet."""
        todo = [value]
        while todo:
            node = todo.pop()
            if isinstance(node, _LITERALS + (ast.Starred,)):
                todo.extend(ast.iter_child_nodes(node))
            if not isinstance(getattr(node, "ctx", None), ast.Load):
                continue
            if isinstance(node, ast.Name):
                self.roles.setdefault(self._span(node)[0], Look(PASSED))
            elif isinstance(node, ast.Attribute) and node is not value:             # [m.name], but not x = m.name
                self.roles.setdefault(self._span(node)[1] - len(node.attr), Look(PASSED))

    def _note(self, node: ast.AST) -> None:
        """Parents come first and may have said already what a name below them is."""
        if isinstance(node, ast.Name):
            look = self.roles.setdefault(self._span(node)[0], Look("use" if isinstance(node.ctx, ast.Load) else "unclear"))
            if look.role == "use":
                self.loaded.add(node.id)
        elif isinstance(node, ast.Attribute):
            loads = isinstance(node.ctx, ast.Load)
            self.roles.setdefault(self._span(node)[1] - len(node.attr), Look("use" if loads else "unclear"))
        elif isinstance(node, _DEFINED):
            start, end = self._span(node)
            k = self.at[start]
            while self.tokens[k][2] not in ("def", "class"):
                k += 1
            decorators = [self._span(d)[0] for d in node.decorator_list]
            for at, d in zip(decorators, node.decorator_list):
                if isinstance(d, ast.Attribute) and d.attr in ("setter", "getter", "deleter") and at in self.at \
                        and self.tokens[self.at[at]][2] == node.name:
                    self.roles[at] = Look("defined")        # @name.setter is a part of making name
            first = [self._span(n)[0] for n in [node.body[0]] + getattr(node.body[0], "decorator_list", [])]
            self.roles[self.tokens[k + 1][0]] = Look("defined", (min([start] + decorators), end), (min(first), end))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
            self._exports(targets, node)
            while targets:
                self._target(targets.pop(), node, targets)
            self._hands_on(node.value)
        elif isinstance(node, (ast.Return, ast.Lambda)):
            self._hands_on(node.value if isinstance(node, ast.Return) else node.body)
        elif isinstance(node, (ast.AugAssign, ast.NamedExpr)):
            self._exports([node.target], node)
            self._hands_on(node.value)
        elif isinstance(node, ast.arguments):
            for value in node.defaults + node.kw_defaults:
                self._hands_on(value)
        elif isinstance(node, ast.keyword) and node.arg:
            self.roles[self._span(node)[0]] = Look(WEAK)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            self.imports.append(node)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            self.docs.append(self._span(node))

    def _exports(self, targets: Sequence[ast.AST], statement: ast.AST) -> None:
        if any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            self.exported.append(self._span(statement))

    def _target(self, t: ast.AST, statement: ast.AST, more: List[ast.AST]) -> None:
        if isinstance(t, (ast.Tuple, ast.List)):
            more.extend(t.elts)
        elif isinstance(t, ast.Starred):
            more.append(t.value)
        elif isinstance(t, ast.Name):
            self.roles[self._span(t)[0]] = Look(BOUND, self._span(statement))
        elif isinstance(t, ast.Attribute):
            owner = t.value
            while isinstance(owner, ast.Attribute):
                owner = owner.value
            if isinstance(t.value, ast.Name) and t.value.id in ("self", "cls"):
                self.roles[self._span(t)[1] - len(t.attr)] = Look(BOUND, self._span(statement))
            elif isinstance(owner, ast.Name):               # name.cache = {} is a part of making name
                self.roles[self._span(owner)[0]] = Look("unclear")

    def _import(self, node: ast.AST) -> None:
        """An import is a use when a name that it brings in is loaded somewhere in the file."""
        start, end = self._span(node)
        k = self.at[start]
        names: List[Tuple[int, int, str]] = []
        while k < len(self.tokens) and self.tokens[k][0] < end:
            names.append(self.tokens[k])
            k += 1
        cut = next(k for k, t in enumerate(names) if t[2] == "import")
        items: List[List[Tuple[int, int, str]]] = [[]]
        for t in names[cut + 1:]:
            if t[2] == ",":
                items.append([])
            elif t[2] not in "()":
                items[-1].append(t)
        items = [i for i in items if i]
        used = [(i[-1] if len(i) > 1 and i[-2][2] == "as" else i[0])[2] in self.loaded for i in items]
        passes_on = self.src.base == "__init__.py"
        for item, is_used in zip(items, used):
            renamed = len(item) > 1 and item[-2][2] == "as"
            if renamed:
                self.roles[item[-1][0]] = Look(RENAMED, (item[0][0], item[-1][1]))
            if isinstance(node, ast.Import):
                for t in item[:-2] if renamed else item:
                    self.roles[t[0]] = Look("module" if is_used else LOAD)
            else:
                self.modules[item[0][0]] = "module" if is_used else "import"
                self.roles[item[0][0]] = Look("use" if renamed and is_used else "offered" if passes_on and not renamed else "import")
        if isinstance(node, ast.ImportFrom):
            role = "module" if any(used) else LOAD if items[0][0][2] == "*" else "import"
            for t in names[1:cut]:
                self.roles[t[0]] = Look(role)

    def _sort_strings(self, strings: Sequence[Span]) -> None:
        whole = sorted([(s, "doc", set()) for s in self.docs] + [(s, "filled", held) for s, held in self.filled], key=lambda t: t[0])
        found = [Text(a, b, kind, (a, b), held) for (a, b), kind, held in whole]
        k = 0
        for a, b in strings:
            while k < len(whole) and whole[k][0][1] <= a:
                k += 1
            if k == len(whole) or a < whole[k][0][0]:
                quote = _QUOTE.match(self.src.text, a)
                found.append(Text(a, b, "string", (quote.end(), b - len(quote.group(1))), set()))
        for t in sorted(found, key=lambda t: t.start):
            self.texts.add(t)
        self.exported.sort()

    # --- the answers ---------------------------------------------------------------------

    def _text_at(self, pos: int) -> Optional[Text]:
        return self.comments.at(pos) or self.texts.at(pos)  # a comment may stand between the parts of a long string

    def look(self, pos: int, end: int, form: str) -> Look:
        t = self._text_at(pos)
        if t is None:
            last = pos + form.rfind(".") + 1
            if not _IDENTIFIER.match(form):
                return Look("unclear")
            if "." in form and end - pos != len(form):      # app.name, of which only name stands here
                return Look(self.modules.get(pos, self.roles.get(pos, Look("unclear")).role))
            return self.roles.get(last, Look("unclear"))
        if t.kind == "comment":
            in_block = self.block[0] <= pos < self.block[1]
            return Look("declared" if in_block else comment_role(self.src, t.start, pos))
        if t.kind == "doc":
            return Look("text")
        if t.kind == "filled" and form.rsplit(".", 1)[-1] in t.held:
            return Look("use")
        a, b = t.inner
        if (a, b) == (pos, end):
            k = bisect_right(self.exported, (pos, end)) - 1
            if k >= 0 and pos < self.exported[k][1]:
                return Look("offered")
        if self.src.base == "setup.py" and a == pos and _REQUIREMENT.match(self.src.text, end, b):
            return Look("declared")
        return self.src.string_look(a, b)

    def hyphen(self, pos: int) -> str:
        t = self._text_at(pos)
        if t is None:
            return MINUS
        return WORDS if t.kind in ("comment", "doc") else DOUBT if t.kind == "filled" else self.src.string_hyphen(*t.inner)

    def set_aside(self, pos: int, role: str) -> bool:
        """paint in "paint = newpaint.Brush()" is a variable, not the package paint."""
        return self._text_at(pos) is None and role not in ("module", "import", LOAD)

    def indirect(self, forms: Sequence[str]) -> Iterator[Tuple[int, int, str]]:
        """In Python, "from app import legacy" is a mention of app.legacy, and so is "from .legacy import x"."""
        dotted = [f for f in forms if "." in f and "/" not in f]
        here = self.src.full.rsplit(".", 1)[0].split("/")
        for t in self.texts.all if dotted else ():          # import_module(".legacy", "app")
            a, b = t.inner
            if t.kind == "string" and self.src.text[a:a + 1] == "." and b - a < 200:
                name = self.src.text[a:b].lstrip(".")
                yield from ((b - len(name), b, f) for f in dotted if name and f.endswith("." + name))
        for node in self.imports if dotted else ():
            if not isinstance(node, ast.ImportFrom):
                continue
            above = here[:max(0, len(here) - node.level)] if node.level else []
            k = self.at[self._span(node)[0]] + 1
            parts = list(above)
            while self.tokens[k][2] != "import":
                if self.tokens[k][2].strip("."):
                    parts.append(self.tokens[k][2])
                    if node.level:
                        yield from self._meant(parts, self.tokens[k], dotted)
                k += 1
            end = self._span(node)[1]
            fresh = True
            while k + 1 < len(self.tokens) and self.tokens[k + 1][0] < end:
                k += 1
                if fresh and self.tokens[k][2].isidentifier():
                    yield from self._meant(parts + [self.tokens[k][2]], self.tokens[k], dotted)
                fresh = self.tokens[k][2] in "(,"

    @staticmethod
    def _meant(parts: Sequence[str], token: Tuple[int, int, str], dotted: Sequence[str]) -> Iterator[Tuple[int, int, str]]:
        full = "." + ".".join(parts[-20:])
        return ((token[0], token[1], f) for f in dotted if full.endswith("." + f))
