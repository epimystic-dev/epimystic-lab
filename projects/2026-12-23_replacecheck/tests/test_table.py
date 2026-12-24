"""Every row of table.py, and what the rows add up to in the report."""

from __future__ import annotations

import re
import unittest
from unittest import mock

from replacecheck import Job, Options, judge, scan
from replacecheck.filetypes import file_type
from replacecheck.places import Pair, mentions
from replacecheck.report import document
from replacecheck.source import Source
from replacecheck.tree import Entry, Scope, Text
from tests.support import NEW, NEW_LISTS, OLD_LISTS, USES_NEW, TreeCase
from tests.table import ROWS


def roles(path, text, side, pair):
    found = mentions(Source(path, text, file_type(path, text[:200])), pair)[0]
    return " ".join(m.role + ("/" + m.inside if m.inside else "") + ("!" if m.why else "") for m in found if m.side == side)


# Both names in one text, O and N: the roles of the old one, the roles of the new one.
PAIRS = [
    ("a.py", "O = N\n", "forward", "use/old"), ("a.py", "def O():\n    return N()\n", "forward", "use/old"),
    ("a.py", "from m import N as O\n", "forward", "import/old"), ("a.py", "N = O\n", "use/new", "alias"),
    ("a.py", "from m import O as N\n", "import/new", "alias"), ("a.py", "def N():\n    return O()\n", "use/new", "defined"),
    ("a.py", "warn('O is deprecated, use N instead')\n", "unclear", "unclear"),
    ("a.py", "def O():\n    warn('O is deprecated, use N')\n    return N()\n", "forward unclear/own", "unclear/old use/old"),
    ("a.py", "print(f'{O(1)} -> {N(1)}')\n", "use", "use"), ("a.js", "const O = N;\n", "forward", "use/old"),
    ("a.js", "export { N as O };\n", "forward", "unclear/old"), ("a.js", "export { O as N };\n", "unclear/new", "alias"),
    ("a.js", "import { O as N } from './m';\n", "import/new", "alias"), ("a.js", "const N = (a) => O(a);\n", "use/new", "alias"),
    ("a.js", "function O(id): { a: number } {\n  return N(id);\n}\n", "forward", "use/old"),
    ("a.sh", "O() {\n  N \"$@\"\n}\n", "forward", "use/old"), ("a.sh", "alias O=N\n", "forward", "unclear/old"),
    ("a.sql", "create view O as select * from N;\n", "forward", "unclear/old"),
    ("a.js", "const O = { N };\n", "forward", "use/old"), ("a.js", "exports.O = N;\n", "offered", "unclear"),
    ("a.sql", "alter table O rename to N;\n", "unclear", "unclear"),
    ("a.yml", "O: N\n", "defined", "use"), ("README.md", "O was replaced by N\n", "text", "text"),
]
# With --package only an import, a load or a run by name counts in Python and JavaScript.
PACKAGES = [
    ("a.js", "const ~ = require('other');\n~.x();\n", "aside aside"), ("a.js", "import ~ from 'other';\n", "aside"),
    ("a.js", "const y = require('~');\ny();\n", "module"), ("a.js", "const t = `${~.b} x`; log('~ restart at');\n", "aside unclear"),
    ("a.js", "execSync('~ dist');\n", "unclear"), ("a.py", "for ~ in x:\n    ~()\n", "aside aside"),
    ("a.py", "import ~\n~.get()\n", "module aside"), ("a.py", "importlib.import_module('~')\n", "use"),
    ("requirements.txt", "~\n", "declared"), ("c.yml", "x: ~\n", "use"), ("c.yml", "resources:\n  ~: 1\n", "aside"),
    ("c.yml", "dependencies:\n  ~: 1\n", "defined"), ("a.js", "// eslint-disable-line ~\n", "directive"), ("a.go", "~()\n", "unclear!"),
]
# A name that is an everyday word.  In a document it counts only where it is set as code or is the whole heading.
WORDS = [
    ("a.py", "raise E('too many paint buckets')\n", "unclear"), ("c.yml", "x: too much paint here\n", "unclear"),
    ("README.md", "We paint walls.\n", "aside"), ("README.md", "Call `paint` now.\n", "text"),
    ("README.md", "a\n\n```\nx paint\n```\n\nx paint\n", "text aside"), ("README.md", "~~~\n```\n~~~\nx paint\n", "aside"),
    ("README.md", "````\n```\nx paint\n````\nx paint\n", "text aside"), ("README.md", "```x```\nx paint\n", "aside"),
    ("README.md", "> ```sh\n> x paint\n> ```\n> x paint\n", "text aside"), ("README.md", "# paint\n\nWe paint.\n", "text aside"),
    ("README.md", "    paint x\n", "text"), ("README.md", "paint(x)\n", "text"), ("CHANGELOG.md", "- dropped paint\n", "history"),
    ("poetry.lock", 'name = "paint"\n', "locked"),
    # A hyphen subtracts in code, belongs to the name in data, and in a text of several words nobody can tell.
    ("a.py", "x = total-paint\n", "use"), ("a.py", "x = 'total-paint'\n", ""), ("a.py", "x = 'a total-paint b'\n", "unclear"),
    ("a.py", "print(f'{total-paint}')\n", "unclear"), ("a.js", "const w = `${total-paint}px`;\n", "use"), ("a.sh", "echo $((sum-paint))\n", "use"),
    ("a.sh", "let x=sum-paint\n", "use"), ("a.sh", "docker stop order-paint\n", ""), ("a.sh", "awk '{print $1-paint}' x\n", "unclear"),
    ("a.sh", "x-$paint-y\n", "use"), ("a.yml", "x: order-paint\n", ""), ("a.yml", "x: '{{ total-paint }}'\n", "use"),
    ("a.yml", "run: echo $((sum-paint))\n", "use"), ("a.yml", "x: stop order-paint now\n", "unclear"),
    ("a.yml", "description: Shows the order-paint of each customer\n", ""), ("a.sql", "select a-paint from t;\n", "use"),
    ("README.md", "the order-paint field\n", ""), ("a.go", "x = total-paint\n", "unclear!"), ("a.css", ".order-paint { }\n", "unclear!"),
]
# None of these is taken apart: every mention of either name is unclear, in a comment too.
OTHER_TYPES = [
    ("a.c", "// ~\nint x = ~();\n"), ("a.h", "typedef struct {\n  int a;\n} ~;\n"), ("A.java", "class ~ { }\n"), ("a.go", "func ~() { }\n"),
    ("a.rs", "/* ~ */\n"), ("a.rb", "alias_method :~, :y\n"), ("a.php", "<?php ~();\n"), ("a.swift", "typealias ~ = Int\n"),
    ("a.hs", "data ~ = A | B\n"), ("a.jl", "~(a) = a + 1\n"), ("a.m", "- (void)~:(int)a {\n}\n"), ("a.pl", "our $~ = 1;\n"),
    ("a.ps1", "param([string]$~)\n"), ("Makefile", ".PHONY: ~\n"), ("a.tcl", "proc ::a::~\n"), ("a.gradle", "task ~ {\n}\n"),
    ("a.css", ".~ { }\n"), ("a.scss", "// ~\n"), ("a.html", "<!-- ~ -->\n<p>~</p>\n"), ("a.vue", "<template><~ /></template>\n"),
    ("a.cshtml", "@* call @Html.~(1) here *@\n"), ("a.blade.php", "{{-- {{ ~(1) }} --}}\n"), ("a.j2", "{# ~ #}\n"),
    ("a.liquid", "{% comment %}{{ ~ }}{% endcomment %}\n"), ("templates/_h.tpl", '{{- define "~" -}}\n'), ("a.tf", 'variable "~" { }\n'),
    ("a.xml", "<a>~</a>\n"), ("a.properties", "# ~\n"), ("x.service", "ExecStart=/opt/~\n"), ("nginx.conf", "upstream ~ { }\n"),
    ("a.ipynb", '{"cells": [{"cell_type": "markdown", "source": ["~"]}]}\n'), ("a.mdx", "<~/>\n"), ("guide.rst", "Call ~ first.\n"),
    ("jobs.txt", "~\n"), (".gitignore", "~/\n"), ("tool", "#!/usr/bin/perl\n# ~\n"), ("a.sql", "{# {{ ~ }} #}\nselect 1;\n"),
    ("a.yaml", "{{- /*\n~\n*/ -}}\nx: 1\n"), ("a.py", "print ~\n"), ("a.js", "x = <~\n"),
]


class Table(unittest.TestCase):
    def check(self, rows, pair, side="old", column=2):
        for row in rows:
            with self.subTest(path=row[0], text=row[1], side=side):
                self.assertEqual(roles(row[0], row[1].replace("~", "some_name"), side, pair), row[column])

    def test_every_row_as_the_old_name_and_as_the_new_one(self):
        old, new = Pair(["some_name"], ["other_name"]), Pair(["other_name"], ["some_name"])
        for path, groups in ROWS.items():
            for want, texts in groups.items():
                want_old, _, want_new = want.partition(" | ")
                for text in texts:
                    text = text.replace("~U", "SOME_NAME").replace("~", "some_name")
                    with self.subTest(path=path, text=text):
                        self.assertEqual(roles(path, text, "old", old), want_old)
                        self.assertEqual(roles(path, text, "new", new), want_new or want_old)

    def test_both_names(self):
        rows = [(path, text.replace("O", "old_name").replace("N", "new_name")) + rest for path, text, *rest in map(tuple, PAIRS)
                for rest in [tuple(rest)]]
        pair = Pair(["old_name"], ["new_name"])
        self.check(rows, pair)
        self.check(rows, pair, "new", 3)

    def test_packages(self):
        self.check(PACKAGES, Pair(["some_name"], ["other_name"], package=True))

    def test_everyday_words_and_hyphens(self):
        for path, text, want in WORDS:
            with self.subTest(path=path, text=text):
                self.assertEqual(roles(path, text, "old", Pair(["paint"], ["brush"])), want)

    def test_other_types_are_never_clear(self):
        for path, text in OTHER_TYPES:
            for side, pair in (("old", Pair(["some_name"], ["x1"])), ("new", Pair(["x1"], ["some_name"]))):
                with self.subTest(path=path, text=text, side=side):
                    got = roles(path, text.replace("~", "some_name"), side, pair).split()
                    self.assertEqual(set(got), {"unclear!"})
                    self.assertEqual(len(got), text.count("~"))

    @unittest.skipUnless(hasattr(__import__("ast"), "Match"), "match is new in Python 3.10")
    def test_patterns_of_match(self):
        self.check([("a.py", "match x:\n    case ~(): pass\n", "use"), ("a.py", "match x:\n    case ~: pass\n", "unclear")],
                   Pair(["some_name"], ["other_name"]))


class Names(unittest.TestCase):
    PAIR = Pair(["old_name"], ["new_name"])

    def test_longer_names_are_listed(self):
        for path, text, want, role in (
                ("a.py", "get_old_name(); old_names; xold_name\n", {"get_old_name": 1, "old_names": 1, "xold_name": 1}, ""),
                ("a.yml", "x: a-old_name\n", {"a-old_name": 1}, "unclear"), ("a.sh", "echo 'a-old_name b'\n", {"a-old_name": 1}, "unclear")):
            found, longer, _ = mentions(Source(path, text, file_type(path, "")), self.PAIR)
            self.assertEqual((longer, " ".join(m.role for m in found)), (want, role))

    def test_old_inside_new_is_not_old(self):
        pair = Pair(["cache"], ["cache.v2"])
        self.assertEqual(roles("a.py", "import cache.v2\ncache.v2.x\n", "old", pair), "")
        self.assertEqual(roles("a.py", "import cache.v2\ncache.v2.x\n", "new", pair), "module use")

    def test_hyphenated_names(self):
        pair = Pair(["old-lib"], ["new-lib"])
        self.assertEqual(roles("a.py", "import old_lib\n", "old", pair), "module")
        self.assertEqual(roles("a.yml", "x: old-lib-2\n", "old", pair), "")
        self.assertEqual(roles("a.yml", "x: stop old-lib-2 now\n", "old", pair), "")

    def test_letters_that_touch_a_name_and_are_no_part_of_it(self):
        for path, text in (("a.py", 'run("set -e\\nold_name --all")\n'), ("a.json", '{"x": "a\\u0020old_name b"}\n'),
                           ("a.py", 'go("https://h/?next=%2Fold_name")\n'), ("a.py", 'go("https://h/?next=%252Fold_name")\n'),
                           ("a.sh", 'echo -e "\\033[1mold_name\\033[0m sync"\n'), ("a.sh", 'printf "%sold_name" x\n'),
                           ("a.js", "x.match(/\\bold_name\\b/)\n"), ("a.py", 'print("\u4f7f\u7528old_name")\n'),
                           ("a.sh", "docker run -eold_name=1 x\n"), ("Dockerfile", "FROM a\nRUN cc -Dold_name=1 x\n"),
                           (".gitlab-ci.yml", "a:\n  script:\n    - cc -lold_name\n"), ("a.go", 'x := "-eold_name=1"\n')):
            with self.subTest(path=path, text=text):
                self.assertTrue(roles(path, text, "old", self.PAIR))

    def test_a_variant_of_a_tag(self):
        pair = Pair(["node:18"], ["node:22"])
        self.assertEqual(roles("Dockerfile", "FROM node:18-alpine\n", "old", pair), "unclear")
        self.assertEqual(roles("Dockerfile", "FROM node:18\n", "old", pair), "use")

    def test_dotted_modules(self):
        pair = Pair(["app.old"], ["app.new"])
        for path, text, want in (
                ("a.py", "from app import x, old\n", "import"), ("a.py", "from app import old\nold.x()\n", "module"),
                ("a.py", "import app.old\n", "module"), ("app/b.py", "from . import old\n", "import"),
                ("app/b.py", "from .old import x\nx()\n", "module"), ("app/b.py", "from .old.sub import x\n", "import"),
                ("app/x/b.py", "from ..old import x\n", "import"), ("a.py", "from app.old import y\n", "import"),
                ("a.py", "from app import \\\n    old\n", "import"), ("a.py", "def f(): from app import old; old.load()\n", "module"),
                ("app/b.py", "importlib.import_module('.old', 'app')\n", "use"), ("a.py", "from app import x as old\n", ""),
                ("a.py", "from other import old\n", ""), ("a.py", "import old\n", ""), ("a.yml", "app:\n  x: 1\n  old: 2\n", "defined"),
                ("a.toml", "[app]\nold = 2\n", "defined"), ("a.json", '{"app": {"y": {"z": 2}, "old": 3}}\n', "defined"),
                ("a.ini", "[app]\nold=3\n", "defined"), ("a.yml", "web:\n  old: 2\n", "")):
            with self.subTest(path=path, text=text):
                self.assertEqual(roles(path, text, "old", pair), want)

    def test_files_that_load_each_other_by_a_relative_path(self):
        pair = Pair(["parts/Button"], ["ui/Button"])
        for path, text in (("parts/Bar.js", "import { Button } from './Button';\n"), ("parts/index.ts", "export * from './Button.js';\n"),
                           ("x/Bar.js", "const b = require('../parts/Button');\n"), ("parts/run.sh", "source ./Button.sh\n"),
                           ("parts/a.json", '{"extends": "./Button.json"}\n'), ("parts/bar.rb", 'require_relative "Button"\n'),
                           ("parts/bar.scss", '@use "./Button";\n'), ("parts/bar.c", '#include "Button.h"\n')):
            with self.subTest(path=path, text=text):
                self.assertTrue(roles(path, text, "old", pair))
        self.assertEqual(roles("ui/Bar.js", "import { Button } from './Button';\n", "old", pair), "")


class Report(TreeCase):
    """No shortcut on the way from the tree to the report may lose a mention, and none may pass as proof."""
    WORTH = {"use": "new_in_use", "module": "new_in_use", "started": "new_in_use", "defined": "new_provided", "declared": "new_provided"}

    def test_every_mention_is_in_the_report(self):
        rows = [(path, text, want) for path, groups in ROWS.items() for want, texts in groups.items() for text in texts]
        rows += [(path, text, "") for path, text in OTHER_TYPES]
        files = {"r%03d/%s" % (i, path): text.replace("~U", "SOME_NAME").replace("~", "some_name") for i, (path, text, _) in enumerate(rows)}
        # So many files take long to write, so only their reading is replaced here.
        scope = Scope()
        scope.files = [Entry(path, "/x/" + path, path) for path in sorted(files)]
        for side, names, lists in (("old", ("some_name", "other_name"), OLD_LISTS), ("new", ("other_name", "some_name"), NEW_LISTS)):
            with mock.patch.object(judge, "read", lambda entry: Text(files[entry.rel], True, False)):
                result = scan([Job(Pair(*[[n] for n in names]))], scope, Options(), "x")
            case = document(result)["summary"]["replacements"][0]
            listed = {(m["path"], m["line"]) for key in lists for m in case[key]}
            found = {(path, i) for path, text in files.items() for i, line in enumerate(text.split("\n"), 1)
                     if re.search(r"(?i)(?<![A-Za-z0-9_])some_name(?![A-Za-z0-9_])", line)}
            self.assertEqual(found - listed, set(), side)
            if side == "new":
                used = {m["path"] for m in case["new_in_use"]}
                for i, (path, _, want) in enumerate(rows):
                    want = [w for w in want.rpartition(" | ")[2].split() if self.WORTH.get(w) == "new_in_use"]
                    self.assertEqual("r%03d/%s" % (i, path) in used, bool(want), rows[i])

    def test_none_of_these_passes_beside_a_finished_replacement(self):
        """Code that a wrong idea of comments and quotes would hide."""
        self.write({"m.py": NEW, "a.py": USES_NEW})
        for path, text in (
                ("b.js", 'const a = "//"; old_name(1);\n'), ("b.js", "const a = /[/*]/; old_name(1); /* */\n"),
                ("b.js", "const a = b / 2; old_name(1); // c / d\n"), ("b.jsx", "x = <p>it's {old_name(1)} isn't</p>;\n"),
                ("b.jsx", "x = <a href='//h/'>{old_name(1)}</a>;\n"), ("b.js", "x = `// ${old_name(1)}`;\n"),
                ("b.js", "x = '\\\\'; old_name(1); y = '//';\n"), ("b.py", "x = '#'; old_name(1)\n"), ("b.py", "x = '''\n# '''; old_name()\n"),
                ("b.sh", "a='\\'; old_name # '\n"), ("b.sh", "echo \"$(echo '#') \" ; old_name\n"), ("b.sh", "echo ${#x} ${x#y}; old_name\n"),
                ("b.sh", "cat <<A\n'\nA\nold_name # '\n"), ("b.sql", "select '--', a from old_name;\n"), ("b.sql", "select '/*', a from old_name; -- */\n"),
                ("b.yml", "a: 'x # y'\nb: old_name\n"), ("b.yml", "a: \"b\n  # c\"\nd: old_name\n"), ("b.toml", "a = '''\n# '''\nb = 'old_name'\n"),
                ("b.toml", "a = 'C:\\'\nb = 'old_name' # '\n"), ("b.json", '{"a": "//", "b": "old_name"}\n'), ("b.ini", "a = ;\nb = old_name\n"),
                ("Dockerfile", "FROM a\nRUN x '#' && old_name\n"), ("b.swift", 'func f() { let p = #"C:\\"#; let u = "//"; old_name(1) }\n')):
            with self.subTest(path=path, text=text):
                r = self.run_on({path: text})
                self.assertEqual((r.code, r.states[0] != "replaced"), (2, True), r.doc["findings"])
                self.remove(path)


if __name__ == "__main__":
    unittest.main()
