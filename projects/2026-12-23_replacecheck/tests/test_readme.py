"""The README, DERIVATION.md and the project files say what the tool does.

A change of the tables, examples, commands or options in the README without the matching change in the code fails here,
and the other way round.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import unittest

import replacecheck
from replacecheck import ALL_RULES
from replacecheck.filetypes import EXT, UNKNOWN, file_type
from replacecheck.places import Pair, mentions
from replacecheck.read_config import PROSE_KEYS
from replacecheck.source import Source
from tests.support import ROOT, call_in

REPO = os.path.dirname(os.path.dirname(ROOT))
# Spelled in two parts, so that this file is not one of the files that hold the name.
AUTHOR = "Devaraj" + " S"


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


README = read(ROOT, "README.md")


def cells(line):
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]


def tables(text):
    """Every table: a list of rows, the head first."""
    found, now = [], []
    for line in text.split("\n") + [""]:
        if line.startswith("|"):
            if not re.match(r"\|[ :|-]+\Z", line):
                now.append(cells(line))
        elif now:
            found.append(now)
            now = []
    return found


def table(*head):
    hits = [t for t in tables(README) if tuple(t[0][:len(head)]) == head]
    assert len(hits) == 1, (head, len(hits))
    return hits[0][1:]


def blocks(text, *kinds):
    """The contents of the fenced blocks of these kinds."""
    return [body for kind, body in re.findall(r"^```([a-z]*)\n(.*?)^```$", text, re.M | re.S) if kind in kinds]


def code_spans(text):
    return re.findall(r"`([^`\n]+)`", re.sub(r"^```.*?^```$", "", text, flags=re.M | re.S))


def headings(level):
    return re.findall(r"^%s (.+)$" % ("#" * level), README, re.M)


def ours(args):
    """The arguments after `python -m replacecheck`, or None for another command."""
    return args[3:] if args[:3] == ["python", "-m", "replacecheck"] else None


class Shown(unittest.TestCase):
    """Every command that is shown with its output is run."""
    maxDiff = None

    def shown(self):
        for body in blocks(README, "text"):
            for part in re.split(r"^\$ ", body, flags=re.M)[1:]:
                command, _, output = part.partition("\n")
                yield command, output

    def test_commands_with_output(self):
        ran = 0
        for command, output in self.shown():
            with self.subTest(command):
                want = re.search(r"^exit ([0-2])\b[^\n]*\n?\Z", output, re.M)
                self.assertTrue(want, "no line with the exit code")
                args = ours(shlex.split(command))
                self.assertIsNotNone(args)
                code, out, err = call_in(ROOT, args)
                self.assertEqual(code, int(want.group(1)))
                text = output[:want.start()]
                if text.strip():
                    self.assertEqual(out + err, text)
                    ran += 1
        self.assertGreaterEqual(ran, 3)

    def test_other_commands_are_accepted(self):
        """Commands without output: in a shell block or in a sentence.  Placeholders and pipes are left to other tests."""
        lines = [x for body in blocks(README, "sh") for x in body.split("\n")] + code_spans(README)
        ran = 0
        for line in lines:
            if not line.startswith("python -m replacecheck ") or re.search(r"\b(?:OLD|NEW)\b|\$\(|--old-flag", line):
                continue
            with self.subTest(line):
                code, out, err = call_in(ROOT, ours(shlex.split(line)))
                self.assertIn("replacecheck: " if "--list-rules" not in line else "RPL-000", out + err)
                self.assertNotIn("replacecheck: error", err)
                ran += 1
        self.assertGreaterEqual(ran, 2)

    def test_the_finished_example_is_silent(self):
        self.assertIn("`python -m replacecheck get_user fetch_user examples/healthy_tree`", README)
        code, out, err = call_in(ROOT, ("get_user", "fetch_user", "examples/healthy_tree"))
        self.assertEqual((code, out), (0, ""))
        self.assertIn("REPLACED", err)

    def test_leading_hyphens_after_two_hyphens(self):
        self.assertIn("python -m replacecheck -- --old-flag --new-flag", README)
        code, out, err = call_in(os.path.join(ROOT, "examples", "healthy_tree"), ("--", "--old-flag", "--new-flag"))
        self.assertIn("old-flag -> new-flag", out + err)

    def test_the_dates_of_the_record(self):
        rows = table("Date given", "Exit code")
        self.assertEqual(len(rows), 3)
        for given, code, why in rows:
            args = ["--record", "examples/healthy_record.json", "examples/healthy_tree"]
            args += shlex.split(given.strip("`")) if given != "none" else []
            got, out, err = call_in(ROOT, args)
            self.assertEqual(got, int(code), given)
            for rule in re.findall(r"RPL-[0-9]{3}", why):
                self.assertIn(rule, out)

    def test_the_record_that_is_shown(self):
        shown = [json.loads(b) for b in blocks(README, "json")]
        self.assertIn(json.loads(read(ROOT, "examples", "healthy_record.json")), shown)

    def test_the_json_that_is_shown(self):
        shown = [d for d in (json.loads(b) for b in blocks(README, "json")) if "tool" in d]
        self.assertEqual(len(shown), 1)
        code, out, err = call_in(ROOT, ("--json", "session_timeout", "idle_timeout", "examples/weak_tree"))
        self.part_of(shown[0], json.loads(out), "")

    def part_of(self, shown, real, at):
        """The README may leave keys out, but may not show one that is not there or has another value."""
        if isinstance(shown, dict):
            for key, value in shown.items():
                self.assertIn(key, real, at)
                self.part_of(value, real[key], at + "/" + key)
        elif isinstance(shown, list):
            self.assertEqual(len(shown), len(real), at)
            for a, b in zip(shown, real):
                self.part_of(a, b, at + "[]")
        else:
            self.assertEqual(shown, real, at)


class Tables(unittest.TestCase):
    def test_rules(self):
        """Id, severity and title as `--list-rules` prints them, in the same order."""
        code, out, err = call_in(ROOT, ("--list-rules",))
        self.assertEqual((code, err), (0, ""))
        listed = [re.split(r"\s+", line.strip(), maxsplit=2) for line in out.splitlines() if line.startswith("RPL-")]
        rows = table("Rule", "Severity")
        self.assertEqual([r[0] for r in rows], [r.id for r in ALL_RULES])
        self.assertEqual([r[:3] for r in rows], listed)
        self.assertEqual({r[1] for r in rows}, {"HIGH", "MEDIUM", "INFO"})
        self.assertTrue(all(all(r) and len(r) == 5 for r in rows))

    def test_severities_are_the_ones_of_the_design(self):
        rows = table("Rule", "Severity")
        want = ["HIGH"] * 6 + ["MEDIUM"] * 6 + ["INFO"]
        self.assertEqual([r[1] for r in rows], want)

    def test_every_rule_id_in_the_text_exists(self):
        ids = {r.id for r in ALL_RULES}
        for name in ("README.md", "DERIVATION.md"):
            self.assertEqual(set(re.findall(r"RPL-[0-9]+", read(ROOT, name))) - ids, set(), name)

    def test_exit_codes(self):
        rows = table("Exit code", "Verdict")
        self.assertEqual([(r[0], r[1].strip("`")) for r in rows],
                         [("0", "healthy"), ("1", "needs-attention"), ("2", "unhealthy"), ("2", "unknown")])

    def test_states(self):
        rows = [r[0] for r in table("Answer")]
        self.assertEqual(rows, ["replaced", "both running", "unchanged", "gap", "unproven"])
        line = next(x for x in README.split("\n") if x.startswith("`state` is one of"))
        self.assertEqual(code_spans(line)[1:], [r.replace(" ", "-") for r in rows])

    def test_roles(self):
        """The roles of the design, each once."""
        named = [x for r in table("Role") for x in code_spans(r[0])]
        want = ["use", "module", "import", "started", "unclear", "directive", "defined", "declared", "offered", "forward", "alias",
                "text", "history", "locked", "aside"]
        self.assertEqual(sorted(named), sorted(want))

    # The start of a row, a file and a text that shows it, with ~ for the name.
    SHOWN = [
        ("Python, JavaScript, TypeScript: a call", "a.ts", "~(1);\n"), ("Python, JavaScript, TypeScript: a call", "a.py", "x = m.~\n"),
        ("Python, JavaScript, TypeScript: a call", "a.py", "\x40~\ndef f(): pass\n"), ("Python, JavaScript, TypeScript: a call", "a.jsx", "x = <~ />;\n"),
        ("Python, JavaScript, TypeScript: a call", "a.ts", "let x: ~;\n"), ("There, an import of a module when", "a.py", "from ~ import x\nx()\n"),
        ("There, an import of a module when", "a.js", "import x from '~';\nx();\n"), ("Any other import", "a.py", "from m import ~\n"),
        ("Any other import", "a.js", "import x from '~';\n"), ("An import that brings in no name", "a.js", "import '~';\n"),
        ("An import that brings in no name", "a.py", "from ~ import *\n"), ("An import that brings in no name", "a.py", "import ~\n"),
        ("Passed on under", "a.py", "__all__ = ['~']\n"), ("Passed on under", "a.js", "export { ~ };\n"),
        ("Passed on under", "a.js", "module.exports = { ~ };\n"), ("Passed on under", "p/__init__.py", "from .m import ~\n"),
        ("Exported as the default", "a.js", "export default ~;\n"), ("Exported as the default", "a.js", "exports.a = ~;\n"),
        ("A definition, an assignment", "a.py", "def ~(): pass\n"), ("A definition, an assignment", "a.sh", "~=1\n"),
        ("A definition, an assignment", "a.toml", "~ = 1\n"), ("A parameter, a field", "a.py", "def f(~): pass\n"),
        ("A parameter, a field", "a.js", "f({ ~: 1 });\n"), ("A parameter, a field", "a.py", "thing.~ = 3\n"),
        ("A string in code that is exactly", "a.py", "f('~')\n"), ("A string in code that is exactly", "a.js", "f('a/~/b');\n"),
        ("A string in code that is exactly", "a.py", "f(~=1)\n"), ("Any other string", "a.py", "db('select a from ~')\n"),
        ("Shell: a command", "a.sh", "~ -x\n"), ("Shell: a command", "a.sh", "echo $~\n"), ("Shell: a command", "Dockerfile", "FROM ~\n"),
        ("Shell: a command", "Dockerfile", "FROM a\nCOPY --from=~ /a /b\n"), ("There, any other word", "a.sh", "docker stop ~\n"),
        ("SQL: a statement that reads", "a.sql", "select a from ~;\n"), ("SQL: a statement that reads", "a.sql", "call ~(1);\n"),
        ("SQL: every other place", "a.sql", "drop table ~;\n"),
        ("SQL: every other place", "a.sql", "grant select on ~ to x;\n"), ("SQL: every other place", "a.sql", "comment on table ~ is 'x';\n"),
        ("SQL: every other place", "a.sql", "create index i on ~ (a);\n"), ("SQL: every other place", "a.sql", "create view v as select * from ~;\n"), ("SQL: every other place", "a.sql", "alter table ~ rename to x;\n"),
        ("JSON, YAML, TOML", "a.yml", "x: ~\n"), ("JSON, YAML, TOML", "a.json", '{"x": ["~"]}\n'), ("JSON, YAML, TOML", "a.yml", "x: !Ref ~\n"),
        ("JSON, YAML, TOML", ".env", "X=${~}\n"), ("JSON, YAML, TOML", "a.yml", "x: 'a {{ ~ }} b'\n"),
        ("There, one line of four", "a.yml", "description: runs ~ twice a day\n"), ("There, any other value", "a.yml", "x: runs ~ twice\n"),
        ("There, any other value", "a.yml", "- name: ~\n"), ("There, any other value", "a.yml", "x: Runs ~ twice a day.\n"),
        ("There, any other value", "a.yml", "description: |\n  Runs ~\n  twice a day.\n"), ("There, any other value", "a.yml", "help: [Runs ~ twice a day]\n"),
        ("There, a name that is only handed on", "a.js", "x = ~;\n"), ("There, a name that is only handed on", "a.js", "x = { ~ };\n"),
        ("There, a name that is only handed on", "a.js", "x = { a: ~ };\n"), ("There, a name that is only handed on", "a.js", "x = [~];\n"),
        ("There, a name that is only handed on", "a.py", "x = {'a': ~}\n"), ("There, a name that is only handed on", "a.py", "def f():\n    return ~\n"),
        ("There, a name that is only handed on", "a.ts", "class A { get a() { return ~ } }\n"), ("There, a name that is only handed on", "a.ts", "x = () => ~\n"), ("Exported as the default", "a.js", "export const a = [~];\n"),
        ("Exported as the default", "a.js", "Object.freeze(~);\n"), ("A file that starts things", "compose.yml", "services:\n  ~:\n    image: x\n"),
        ("A file that starts things", "k.yml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ~\n"),
        ("The same: any other key", "compose.yml", "volumes:\n  ~:\n"), ("An entry in a dependency list", "requirements.txt", "~==1\n"),
        ("An entry in a dependency list", "a.py", "# /// script\n# dependencies = ['~']\n# ///\n"), ("A lock file", "yarn.lock", "~:\n"),
        ("Comments, docstrings", "a.sql", "-- ~\n"), ("Comments, docstrings", "a.py", "def f():\n    'like ~'\n"),
        ("Comments, docstrings", "CHANGELOG.md", "- ~\n"), ("Comments that a tool may read", "a.py", "x = 1  # noqa: ~\n"),
        ("Comments that a tool may read", "a.py", "# rule: ~\n"), ("Comments that a tool may read", "a.yml", "# a key=~\n"),
        ("Comments that a tool may read", "a.js", "//= require ~\n"),
        ("A variant of a tag", "a.sh", "cc -D~=1\n"), ("A file that is not understood", "a.go", "// ~\n"),
    ]
    OLD = {"use": "in use", "module": "in use", "import": "in use", "started": "in use", "unclear": "in doubt", "directive": "in doubt", "defined": "left behind",
           "declared": "on offer", "offered": "on offer", "text": "in words", "history": "in words", "locked": "in words"}
    NEW = {"use": "in use", "module": "in use", "import": "not counted", "started": "in use and provided", "unclear": "in doubt",
           "directive": "in doubt", "defined": "provided", "declared": "provided", "offered": "not counted", "text": "not counted", "history": "not counted",
           "locked": "not counted"}

    def test_what_counts_as_what(self):
        rows = {r[0]: r[1:] for r in table("Where the name stands")}
        pairs = Pair(["some_name"], ["x1"]), Pair(["x1"], ["some_name"])
        for start, path, text in self.SHOWN:
            with self.subTest(start, text=text):
                want = [v for k, v in rows.items() if k.startswith(start)]
                self.assertEqual(len(want), 1)
                text = text.replace("~", "some_name")
                found = [mentions(Source(path, text, file_type(path, "")), pair)[0][-1].role for pair in pairs]
                self.assertEqual((self.OLD[found[0]], self.NEW[found[1]]), (want[0][0], want[0][1].split(":")[0]))
        shown = {k for k in rows for start, _, _ in self.SHOWN if k.startswith(start)}
        # These are shown in test_table.py (both names), test_states.py and test_tree.py.
        self.assertEqual([k.split(",")[0] for k in rows if k not in shown], [
            "`old = new`", "`new = old`", "There", "A binary file in which the letters stand"])

    def test_the_keys_for_people(self):
        part = README.split("#### Keys for people\n")[1].split(" and only if")[0]
        self.assertEqual(set(code_spans(part)), PROSE_KEYS)
        for key in PROSE_KEYS:
            text = key + ": Runs some_name twice a day\n"
            self.assertEqual(mentions(Source("a.yml", text, "yaml"), Pair(["some_name"], ["x1"]))[0][0].role, "text", key)

    def test_the_files_that_are_understood(self):
        named = " ".join(r[1] for r in table("Kind", "Files"))
        self.assertEqual(set(re.findall(r"`\.([a-z]+)`", named)), set(EXT) - {"containerfile"} | {"txt", "rst"})
        for path in ("Dockerfile", "Containerfile", "Pipfile", "requirements-dev.txt", "constraints.txt", "docs/a.txt", "README.rst", "LICENSE"):
            self.assertNotEqual(file_type(path, ""), UNKNOWN, path)


class Options(unittest.TestCase):
    def test_the_readme_names_every_option_and_no_other(self):
        code, out, err = call_in(ROOT, ("--help",))
        self.assertEqual((code, err), (0, ""))
        known = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", out))
        described = {x for t in tables(README) if t[0][0] == "Option" for r in t[1:]
                     for x in re.findall(r"(?<![\w-])--[a-z][a-z-]*", r[0])}
        self.assertEqual(described, known)
        # In every other place too: a word that looks like an option is one, or stands in the example of `--`.
        text = re.sub(r"--(?:old|new)-flag|--from=name", "", README)
        self.assertEqual(set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", text)) - known, set())

    def test_the_options_of_the_design(self):
        code, out, err = call_in(ROOT, ("--help",))
        for option in ("--version", "--record", "--skip", "--files-from", "--outside", "--package", "--gone", "--exact",
                       "--today", "--json", "--strict", "--include-info", "--disable", "--list-rules"):
            self.assertIn(option, out)
        self.assertTrue(out.isascii())


class Derivation(unittest.TestCase):
    TEXT = read(ROOT, "DERIVATION.md")

    def quotations(self):
        rows = [t for t in tables(self.TEXT) if t[0][:3] == ["Layer", "Section", "Quotation"]]
        self.assertEqual(len(rows), 1)
        return rows[0][1:]

    def test_quotations_are_few_short_and_located(self):
        rows = self.quotations()
        self.assertTrue(1 <= len(rows) <= 12)
        for layer, section, words, beside in rows:
            self.assertRegex(layer, r"\A[A-Z]{1,2}[0-9]+\Z")
            self.assertRegex(section, r"\A%s\.[0-9]+\Z" % re.sub("[A-Z]", "", layer))
            self.assertRegex(words, r'\A"[^"]+"\Z')
            self.assertLessEqual(len(words.split()), 30)
            self.assertTrue(beside)

    def test_quotations_stand_nowhere_else(self):
        sentences = [s for row in self.quotations() for s in re.findall(r"[^.]+\.", row[2].strip('"'))]
        self.assertGreaterEqual(len(sentences), 12)
        for path in project_files():
            flat = re.sub(r"\s+", " ", read(path))
            for s in sentences:
                self.assertEqual(flat.count(s.strip()), 1 if path.endswith("DERIVATION.md") else 0, (path, s))

    def test_every_rule_has_an_origin(self):
        rows = [t for t in tables(self.TEXT) if t[0][0] == "Rule"]
        self.assertEqual([r[0] for r in rows[0][1:]], [r.id for r in ALL_RULES])

    def test_the_author_is_named_where_agreed(self):
        """In DERIVATION.md, once in the README, and in no other file."""
        self.assertIn(AUTHOR, self.TEXT)
        self.assertEqual(re.sub(r"\s+", " ", README).count(AUTHOR), 1)
        for path in project_files():
            if os.path.basename(path) not in ("README.md", "DERIVATION.md"):
                self.assertNotIn(AUTHOR, re.sub(r"\s+", " ", read(path)), path)

    def test_the_readme_has_no_layer_codes(self):
        self.assertEqual(re.findall(r"\b(?:X|NE|M)[0-9]{2}\b", README), [])


def project_files():
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", "build", "dist") and not d.endswith(".egg-info"))
        for name in sorted(names):
            if name.endswith((".py", ".md", ".json", ".toml", ".txt")) or name == "LICENSE":
                yield os.path.join(folder, name)


class ProjectFiles(unittest.TestCase):
    def test_pyproject(self):
        text = read(ROOT, "pyproject.toml")
        for line in ('name = "replacecheck"', 'version = "%s"' % replacecheck.__version__, 'license = "MIT"',
                     'license-files = ["LICENSE"]', 'requires-python = ">=3.9"', "dependencies = []",
                     'replacecheck = "replacecheck.cli:main"'):
            self.assertIn("\n" + line + "\n", text)
        self.assertNotIn("License ::", text)
        self.assertGreaterEqual(int(re.search(r'"setuptools>=([0-9]+)', text).group(1)), 77)

    def test_project_json(self):
        doc = json.loads(read(ROOT, "project.json"))
        self.assertEqual((doc["name"], doc["slug"], doc["kind"], doc["license"], doc["deps"], doc["test_cmd"]),
                         ("replacecheck", "2026-12-23_replacecheck", "linter", "MIT", [], "python -m unittest discover -s tests"))

    def test_license(self):
        self.assertTrue(read(ROOT, "LICENSE").startswith("MIT License"))

    @unittest.skipUnless(os.path.isfile(os.path.join(REPO, "docs", "CONVENTIONS.md")), "not inside the lab")
    def test_the_lab_lists_this_project(self):
        rows = [x for x in read(REPO, "README.md").split("\n") if x.startswith("| [`replacecheck`](")]
        self.assertEqual(len(rows), 1)
        self.assertIn("](projects/%s/)" % os.path.basename(ROOT), rows[0])
        page = read(REPO, "docs", "CONVENTIONS.md")
        row = [cells(x) for x in page.split("\n") if x.startswith("| replacecheck")]
        text = " ".join(" ".join(r) for r in row)
        for part in ("examples/healthy_tree", "examples/weak_tree", "`RPL-001` on stdout", "`--json`"):
            self.assertIn(part, text)


if __name__ == "__main__":
    unittest.main()
