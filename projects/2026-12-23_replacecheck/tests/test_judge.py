"""What the evidence adds up to: whose file is it, whose definition, which side of the tree."""

from __future__ import annotations

import unittest

from replacecheck import Job, Options, ScanResult, Verdict, scan
from replacecheck.places import Pair
from replacecheck.tree import Scope
from tests.support import DONE, NEW, NOTE, OLD, USES_NEW, USES_OLD, TreeCase, entry


class Evidence(TreeCase):
    def test_a_folder_does_not_keep_itself_alive(self):
        r = self.run_on({"old_name/a.py": "from old_name.b import q\n", "old_name/b.py": "q = 1\n",
                         "new_name.py": "x = 1\n", "a.py": "import new_name\nnew_name.x\n"})
        self.assertEqual((r.code, r.states, r.of("RPL-006")[0]["path"]), (1, ["replaced"], "old_name"))
        self.assertEqual(r.doc["summary"]["replacements"][0]["old_paths"], ["old_name"])

    def test_a_folder_that_somebody_still_imports(self):
        r = self.run_on({"old_name/b.py": "q = 1\n", "new_name.py": "x = 1\n",
                         "a.py": "import new_name\nfrom old_name.b import q\n"})
        self.assertEqual((r.code, r.of("RPL-001")[0]["path"]), (2, "a.py"))

    def test_a_new_file_that_leans_on_the_old_one(self):
        r = self.run_on({"old_name.py": "x = 1\n", "new_name.py": "from old_name import x\n", "a.py": "import new_name\nnew_name.x\n"})
        self.assertEqual((r.code, r.ids), (2, ["RPL-004"]))

    def test_an_old_file_that_hands_over_is_no_use_of_the_new_one(self):
        r = self.run_on({"old_name.py": "from new_name import x\n", "new_name.py": "x = 1\n"})
        self.assertEqual((r.code, r.states), (2, ["gap"]))

    def test_a_new_name_in_the_tests_folder_is_not_provided(self):
        r = self.run_on({"c.yml": "old_name: 3\n", "a.py": "cfg.new_name\n", "tests/new_name/x.py": "y = 1\n"})
        self.assertEqual(r.ids, ["RPL-003"])

    def test_an_old_name_that_only_a_test_defines_is_a_leftover_not_a_provider(self):
        r = self.run_on({"a.py": "lib.new_name()\n", "tests/fake.py": OLD})
        self.assertEqual((r.code, r.states, r.ids), (1, ["replaced"], ["RPL-006"]))

    def test_dotted_and_slashed_names_as_paths(self):
        r = self.run_on({"app/old.py": "x = 1\n", "app/new.py": "x = 1\n", "a.py": "from app import new\nnew.x\n"},
                        "app.old", "app.new")
        self.assertEqual((r.code, r.ids, r.of("RPL-006")[0]["path"]), (1, ["RPL-006"], "app/old.py"))
        self.fresh()
        r = self.run_on({"acts/old/run.sh": "x\n", "ci.yml": "uses: ./acts/new\n"}, "acts/old", "acts/new")
        self.assertEqual((r.ids, r.of("RPL-003")[0]["path"]), (["RPL-003"], "acts/old"))

    def test_a_document_that_is_called_like_the_old_name_is_no_leftover(self):
        r = self.run_on(dict(DONE, **{"docs/old_name.md": "old_name is new_name now\n"}))
        self.assertEqual((r.code, r.ids), (0, ["RPL-012"]))

    def test_another_spelling_in_a_comment_is_not_reported(self):
        self.assertEqual(self.run_on(dict(DONE, **{"b.py": "# OLD_NAME\n"})).ids, [])

    def test_only_tests_use_the_new_name(self):
        r = self.run_on({"m.py": NEW, "tests/test_m.py": USES_NEW, "CHANGELOG.md": NOTE})
        self.assertEqual(r.states, ["gap"])
        self.assertEqual([m["path"] for m in r.doc["summary"]["replacements"][0]["new_in_tests"]], ["tests/test_m.py"])
        self.assertIn("only tests or examples use it", r.of("RPL-002")[0]["message"])

    def test_a_library_that_only_tests_need(self):
        test = {"tests/test_a.py": "import new_name\nnew_name.go()\n", "CHANGELOG.md": NOTE}
        for path, text in (("package.json", '{"devDependencies": {"new_name": "1"}}\n'), ("requirements-dev.txt", "new_name\n"),
                           ("pyproject.toml", '[dependency-groups]\ntest = ["new_name"]\n')):
            self.fresh()
            self.assertEqual(self.run_on(dict(test, **{path: text})).code, 0, path)
        for path, text in (("package.json", '{"dependencies": {"new_name": "1"}}\n'), ("requirements.txt", "new_name\n"),
                           ("pyproject.toml", '[project]\ndependencies = ["new_name"]\n')):
            self.fresh()
            self.assertEqual(self.run_on(dict(test, **{path: text})).ids, ["RPL-002"], path)

    def test_a_helper_that_only_tests_need(self):
        """As the README says: ask for the folder of the tests alone, as a library."""
        self.write({"tests/h.py": NEW, "tests/test_a.py": USES_NEW})
        self.assertEqual(self.run_on({}, "old_name", "new_name", "--gone").ids, ["RPL-002"])
        self.assertEqual(self.run_on({}, "old_name", "new_name", "tests", "--outside", "callers", "--gone").code, 0)

    def test_a_file_that_is_not_text_carries_a_name_too(self):
        picture = b"\x89PNG\r\n\x1a\n\x00\xff"
        page = {"index.json": '{"picture": "new_name.png"}\n', "CHANGELOG.md": NOTE, "old_name.png": picture}
        r = self.run_on(page)
        self.assertEqual((r.code, r.ids, r.of("RPL-003")[0]["path"]), (2, ["RPL-003"], "old_name.png"))
        r = self.run_on({"new_name.png": picture})
        self.assertEqual((r.code, r.ids, r.cases[0]["new_paths"]), (1, ["RPL-006"], ["new_name.png"]))

    def test_keys_below_keys(self):
        user = {"c.env": "LIMIT=${app.new-limit}\n", "CHANGELOG.md": "- app.old-limit: now app.new-limit\n"}
        for path, text in (("a.yml", "spring:\n  app:\n    x: 1\n    old-limit: 30\n"), ("a.toml", "[app]\nold-limit = 30\n"),
                           ("a.json", '{"x": 1, "app": {"y": {"z": 2}, "old-limit": 30}}\n'), ("a.ini", "[app]\nold-limit=30\n")):
            self.fresh()
            r = self.run_on(dict(user, **{path: text}), "app.old-limit", "app.new-limit")
            self.assertEqual((r.code, r.ids, [f["path"] for f in r.of("RPL-003")]), (2, ["RPL-003"], [path]), text)
            r = self.run_on({path: text.replace("old-limit", "new-limit")}, "app.old-limit", "app.new-limit")
            self.assertEqual(r.code, 0, text)
            r = self.run_on({path: text.replace("app", "web")}, "app.old-limit", "app.new-limit")
            self.assertEqual(r.cases[0]["old_left_behind"], [], text)

    def test_text_in_another_encoding_does_not_weaken_the_check(self):
        files = {"s.js": 'const f = require("acme/new-lib");\nf();\n', "CHANGELOG.md": "acme/old-lib replaced by acme/new-lib\n"}
        for tail in (b"\xe9", b"e"):
            r = self.run_on(dict(files, **{"l.json": b'{"a": "acme\\/old-lib", "b": "' + tail + b'"}\n'}), "acme/old-lib", "acme/new-lib")
            self.assertEqual((r.code, r.ids), (2, ["RPL-001"]), tail)
        self.fresh()
        r = self.run_on(dict(DONE, **{"x.py": b"# caf\xe9\nOLD_NAME = 1\n"}))
        self.assertEqual((r.code, r.ids), (1, ["RPL-008"]))

    def test_a_live_forwarder_shows_the_new_name_in_use(self):
        r = self.run_on({"m.py": NEW + "def old_name():\n    return new_name()\n", "a.py": USES_OLD})
        self.assertEqual((r.states, r.ids), (["both-running"], ["RPL-001"]))

    def test_the_note_that_names_both(self):
        r = self.run_on(dict(DONE, **{"b.py": "# old_name was replaced by new_name\n"}))
        self.assertEqual(r.doc["summary"]["replacements"][0]["notes"],
                         [{"path": "CHANGELOG.md", "line": 1}, {"path": "b.py", "line": 1}])
        for text, line in (("old_name\n\nreplaced by new_name\n", 0), ("old_name\nand new_name\n", 0),
                           ("The old_name\nwas\nreplaced by new_name\n", 1), ("# new_name\n\nx\nnew_name instead of\nold_name\n", 5)):
            r = self.run_on(dict(DONE, **{"CHANGELOG.md": text, "b.py": "x = 1\n"}))
            self.assertEqual([n["line"] for n in r.doc["summary"]["replacements"][0]["notes"]], [line] if line else [], text)

    def test_an_offer_that_does_not_meet_the_use(self):
        r = self.run_on({"pkg/__init__.py": "from vendor import old_name\n", "a.py": "new_name()\n"})
        self.assertEqual((r.code, r.states, r.ids, r.doc["errors"]), (2, ["gap"], ["RPL-003"], []))
        self.assertEqual(r.of("RPL-003")[0]["path"], "pkg/__init__.py")

    def test_an_excused_definition_still_provides_the_name(self):
        files = {"lib.py": OLD, "n.py": NEW, "u.py": "old_name()\n"}
        self.assertEqual(self.run_on(files).states, ["unchanged"])
        r = self.run_on({}, record=[entry(allow=[{"path": "lib.py", "why": "kept"}])])
        self.assertEqual((r.states, r.of("RPL-003")), (["unchanged"], []))

    def test_history_may_name_only_the_old_one(self):
        for path in ("CHANGELOG.md", "docs/adr/0003-names.md", "HISTORY.rst"):
            r = self.run_on({"m.py": NEW, "a.py": USES_NEW, path: "old_name removed\n"})
            self.assertEqual((r.code, r.ids), (0, []), path)

    def test_a_guide_with_another_spelling_is_no_guide_to_the_old_one(self):
        self.assertEqual(self.run_on(dict(DONE, **{"README.md": "Set OLD_NAME.\n"})).of("RPL-010"), [])

    def test_words_that_the_new_name_exists(self):
        for text, words in (("# TODO new_name\n", "exists only in words"), ("def f(new_name): pass\n", "not in a place"),
                            ("x = 1\n", "was not found")):
            r = self.run_on({"m.py": OLD, "a.py": USES_OLD, "p.py": text})
            self.assertIn(words, r.of("RPL-002")[0]["message"])

    def test_library_mode_counts_what_is_offered(self):
        lib = ("old_name", "new_name", "--outside", "callers")
        r = self.run_on({"m.py": NEW + OLD}, *lib)
        self.assertEqual((r.code, r.states, r.of("RPL-001")[0]["path"]), (2, ["both-running"], "m.py"))
        self.assertIn("still offered to outside callers here: 1 place", r.of("RPL-001")[0]["message"])
        record = [entry("both-running", until="open", outside=["callers"], allow=[{"path": "m.py", "why": "until 5.0"}])]
        self.assertEqual(self.run_on({}, record=record).code, 0)
        r = self.run_on({"m.py": "x = 1\n", "requirements.txt": "new_name\n# old_name\n"}, *lib)
        self.assertEqual((r.code, r.states), (2, ["gap"]))

    def test_a_project_name_written_another_way(self):
        files = {"requirements.txt": "Old.Name==1\nNEW_NAME==1\n", "a.py": "import new_name\nnew_name.x\n", "CHANGELOG.md": "old-name\n"}
        r = self.run_on(files, "old-name", "new-name")
        self.assertEqual((r.code, r.ids, r.of("RPL-007")[0]["lines"]), (1, ["RPL-007"], [1]))

    def test_package_mode(self):
        files = {"requirements.txt": "brush==1\n", "a.py": "import brush\nbrush.go()\n",
                 "q.py": "paint = 3\nprint(paint)\n", "CHANGELOG.md": "- `paint` was replaced by brush\n"}
        self.assertEqual(self.run_on(files, "paint", "brush").code, 2)
        self.assertEqual(self.run_on({}, "paint", "brush", "--package").code, 0)

    def test_package_mode_and_a_key_of_a_manifest(self):
        files = {"a.py": "import httpx\nhttpx.get()\n", "CHANGELOG.md": "- requests was replaced by httpx\n", "p.yaml":
                 "apiVersion: v1\nkind: Pod\nresources:\n  requests:\n    cpu: 1\n"}
        r = self.run_on(files, "requests", "httpx", "--package")
        self.assertEqual((r.code, [m["path"] for m in r.cases[0]["old_set_aside"]]), (0, ["p.yaml"]))
        r = self.run_on({"q.yaml": "dependencies:\n  requests: 1\n"}, "requests", "httpx", "--package")
        self.assertEqual([m["path"] for m in r.cases[0]["old_left_behind"]], ["q.yaml"])

    def test_package_mode_and_a_variable_that_kept_the_old_name(self):
        files = {"package.json": '{"dependencies": {"brush": "1"}}\n', "a.js": "const paint = require('brush');\npaint.go();\n",
                 "b.js": "const brush = require('brush');\nbrush.go();\n", "CHANGELOG.md": "- brush instead of paint\n"}
        self.assertEqual(self.run_on(files, "paint", "brush").code, 2)
        r = self.run_on({}, "paint", "brush", "--package")
        self.assertEqual((r.code, [m["path"] for m in r.doc["summary"]["replacements"][0]["new_in_use"]]),
                         (0, ["a.js", "b.js"]))


class Floors(TreeCase):
    """Hiding a rule never makes a failing state pass."""

    def test_disabled_rules(self):
        both = dict(DONE, **{"b.py": USES_OLD})
        claimed = [entry("both-running", until="open")]
        cases = (
            (both, None, "RPL-001"), ({"m.py": NEW, "CHANGELOG.md": NOTE}, None, "RPL-002"),
            ({"c.yml": "old_name: 3\n", "a.py": "cfg.new_name\n"}, None, "RPL-003"), (both, claimed, "RPL-001"),
            ({"m.py": OLD, "a.py": USES_OLD}, claimed, "RPL-001 RPL-002 RPL-005"))
        for files, record, hidden in cases:
            with self.subTest(hidden):
                self.fresh()
                args = [] if record else ["old_name", "new_name"]
                for rule in hidden.split():
                    args += ["--disable", rule]
                r = self.run_on(files, *args, record=record)
                self.assertEqual((r.code, r.ids, r.doc["verdict"]), (2, [], "unhealthy"))
                self.assertEqual(len(r.doc["errors"]), 1)

    def test_no_errors_in_an_ordinary_run(self):
        self.assertEqual(self.run_on(DONE).doc["errors"], [])
        self.assertEqual(self.run_on(dict(DONE, **{"b.py": USES_OLD})).doc["errors"], [])

    def test_strict_accepts_history(self):
        self.assertEqual(self.run_on(DONE, "old_name", "new_name", "--strict").code, 0)

    def test_nothing_read_is_unknown(self):
        pair = Pair(["old_name"], ["new_name"])
        self.assertIs(scan([Job(pair)], Scope(), Options(), "x").verdict, Verdict.UNKNOWN)
        empty = scan([], Scope(), Options(), "x")
        self.assertIsInstance(empty, ScanResult)
        self.assertIs(empty.verdict, Verdict.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
