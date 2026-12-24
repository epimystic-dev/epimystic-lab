"""One tree per rule that fires it, and the nearest tree that does not."""

from __future__ import annotations

import unittest

from replacecheck.rules import ALL_RULES
from tests.support import DONE, NEW, NOTE, OLD, USES_NEW, USES_OLD, TreeCase, entry


def also(**files):
    return dict(DONE, **{k.replace("__", "/").replace("_dot_", "."): v for k, v in files.items()})


class EachRule(TreeCase):
    def check(self, files, rule_id, code, state, *args, record=None):
        r = self.run_on(files, *args, record=record)
        self.assertEqual((r.code, r.states[0]), (code, state), r.doc["findings"])
        self.assertTrue(r.of(rule_id), rule_id + " missing: " + repr(r.ids))
        return r

    def quiet(self, files, *args, record=None):
        r = self.run_on(files, *args, record=record)
        self.assertEqual((r.code, r.ids), (0, []), r.doc["findings"])
        return r

    def test_nothing_to_report(self):
        self.assertEqual(self.quiet(DONE).states, ["replaced"])

    def test_000_not_read(self):
        r = self.check(also(lib_dot_jar=b"PK\x03\x04rest"), "RPL-000", 2, "unproven")
        self.assertEqual(r.doc["summary"]["not_read"][0]["path"], "lib.jar")

    def test_000_not_read_but_left_out_by_name(self):
        r = self.quiet(also(lib_dot_jar=b"PK\x03\x04rest"), "old_name", "new_name", "--skip", "*.jar")
        self.assertIn("lib.jar", [n["path"] for n in r.doc["summary"]["left_out"]])

    def test_000_old_name_in_a_binary_file(self):
        self.check(also(x_dot_db=b"\x00\x01old_name\x00"), "RPL-000", 2, "unproven")

    def test_000_binary_file_without_the_name(self):
        self.quiet(also(x_dot_db=b"\x00\x01old_nam_e\x00"))

    def test_000_binary_file_that_glues_its_fields_together(self):
        r = self.check(also(x_dot_db=b"\x00\x01nightlyold_nameops\x00"), "RPL-000", 2, "unproven")
        self.assertIn("stand in it 1 time", r.of("RPL-000")[0]["message"])

    def test_001_old_in_use(self):
        r = self.check(also(b_dot_py=USES_OLD), "RPL-001", 2, "both-running")
        self.assertEqual((r.of("RPL-001")[0]["path"], r.of("RPL-001")[0]["lines"]), ("b.py", [1, 2]))

    def test_001_only_a_comment(self):
        self.assertEqual(self.run_on(also(b_dot_py="# old_name was here\n")).ids, ["RPL-012"])

    def test_002_new_not_in_use(self):
        r = self.check({"m.py": NEW, "CHANGELOG.md": NOTE}, "RPL-002", 2, "gap")
        self.assertIn("nothing here uses it", r.of("RPL-002")[0]["message"])

    def test_002_says_what_was_found(self):
        old = {"m.py": OLD, "a.py": USES_OLD}
        for files, words, path in (
                ({}, "was not found in this tree", ""),
                ({"README.md": "new_name comes\n"}, "exists only in words", "README.md"),
                ({"b.py": "from m import new_name\n"}, "imported or passed on here and used nowhere", "b.py"),
                ({"b/__init__.py": "__all__ = ['new_name']\n"}, "imported or passed on here and used nowhere", "b/__init__.py"),
                ({"tests/b.py": NEW}, "only tests or examples provide new_name", "tests/b.py"),
                ({"tests/requirements.txt": "new_name\n"}, "only tests or examples provide new_name", "tests/requirements.txt"),
                ({"tests/b.py": "m.new_name()\n"}, "only tests or examples use new_name", "tests/b.py"),
                ({"b.py": "def f(new_name): pass\n"}, "not in a place that shows it in use", "b.py"),
                ({"b.py": NEW}, "is provided, but nothing here uses it", "b.py"),
                ({"b.py": NEW, "tests/b.py": "m.new_name()\n"}, "is provided, but only tests or examples use it", "b.py")):
            self.fresh()
            found = self.run_on(dict(old, **files)).of("RPL-002")
            self.assertEqual([f["path"] for f in found], [path], files)
            self.assertIn(words, found[0]["message"])

    def test_002_library(self):
        self.quiet({"m.py": NEW, "CHANGELOG.md": NOTE}, "old_name", "new_name", "--outside", "callers")

    def test_003_provided_as_old_used_as_new(self):
        r = self.check({"c.yml": "old_name: 3\n", "a.py": "cfg.new_name\n"}, "RPL-003", 2, "gap")
        self.assertEqual(r.of("RPL-003")[0]["path"], "c.yml")

    def test_003_provided_as_new_used_as_old(self):
        r = self.check({"m.py": NEW, "a.py": USES_OLD}, "RPL-003", 2, "gap")
        self.assertEqual(r.of("RPL-003")[0]["path"], "m.py")
        self.assertEqual(r.of("RPL-002"), [])

    def test_003_both_sides_renamed(self):
        self.quiet({"c.yml": "new_name: 3\n", "a.py": "cfg.new_name\n", "CHANGELOG.md": NOTE})

    def test_004_second_name(self):
        r = self.check({"m.py": OLD + "new_name = old_name\n", "a.py": USES_NEW}, "RPL-004", 2, "both-running")
        self.assertEqual(r.of("RPL-001"), [])

    def test_004_wrapper(self):
        self.check({"m.py": OLD + "def new_name():\n    return old_name()\n", "a.py": USES_NEW},
                   "RPL-004", 2, "both-running")

    def test_004_other_direction_is_a_leftover(self):
        r = self.check({"m.py": NEW + "old_name = new_name\n", "a.py": USES_NEW}, "RPL-007", 1, "replaced")
        self.assertEqual(r.of("RPL-004"), [])

    def test_005_claimed_replaced(self):
        self.check(also(b_dot_py=USES_OLD), "RPL-005", 2, "both-running", record=[entry()])

    def test_005_claimed_both_but_new_unused(self):
        self.check({"m.py": OLD, "a.py": USES_OLD}, "RPL-005", 2, "unchanged",
                   record=[entry("both-running", until="open")])

    def test_005_end_date_passed(self):
        rec = [entry("both-running", until="2027-01-01", allow=[{"path": "b.py", "uses": 2, "why": "later"}])]
        files = also(b_dot_py=USES_OLD)
        self.check(files, "RPL-005", 2, "both-running", "--today", "2027-01-02", record=rec)
        self.quiet(files, "--today", "2027-01-01", record=rec)

    def test_005_claim_holds(self):
        self.quiet(DONE, record=[entry()])

    def test_006_left_behind(self):
        r = self.check({"m.py": NEW + OLD, "a.py": USES_NEW}, "RPL-006", 1, "replaced")
        self.assertEqual(r.of("RPL-006")[0]["path"], "m.py")

    def test_006_file_left_behind(self):
        r = self.check({"old_name.py": "x = 1\n", "new_name.py": "x = 1\n", "a.py": "import new_name\nnew_name.x\n"},
                       "RPL-006", 1, "replaced")
        self.assertEqual(r.of("RPL-006")[0]["path"], "old_name.py")

    def test_006_excused_by_the_record(self):
        r = self.quiet({"m.py": NEW + OLD, "a.py": USES_NEW},
                       record=[entry(allow=[{"path": "m.py", "why": "plugins"}])])
        self.assertEqual(r.doc["summary"]["replacements"][0]["excused"][0]["places"], 1)

    def test_007_declared(self):
        files = also(b_dot_py="import new_name\nnew_name.x\n", requirements_dot_txt="new_name==1\nold_name==1\n")
        r = self.check(files, "RPL-007", 1, "replaced")
        self.assertEqual(r.of("RPL-007")[0]["lines"], [2])

    def test_007_not_declared(self):
        self.quiet(also(b_dot_py="import new_name\nnew_name.x\n", requirements_dot_txt="new_name==1\n"))

    def test_008_other_spelling(self):
        r = self.check(also(x_dot_js="oldName();\n"), "RPL-008", 1, "replaced")
        self.assertIn("oldName", r.of("RPL-008")[0]["message"])

    def test_008_exact(self):
        self.quiet(also(x_dot_js="oldName();\n"), "old_name", "new_name", "--exact")

    def test_009_no_trace(self):
        self.check({"m.py": NEW, "a.py": USES_NEW}, "RPL-009", 1, "unproven")

    def test_009_only_an_everyday_word(self):
        r = self.run_on({"README.md": "We had nginx here.\n", "a.sh": "caddy run\n"}, "nginx", "caddy")
        self.assertEqual((r.code, r.of("RPL-009")[0]["message"]), (
            1, "nginx stands only where it may be an everyday word (README.md L1), so nothing shows it was ever a name here"))

    def test_009_gone(self):
        self.quiet({"m.py": NEW, "a.py": USES_NEW}, "old_name", "new_name", "--gone")
        self.quiet({}, record=[entry(gone="removed with its changelog")])

    def test_010_guide(self):
        r = self.check(also(README_dot_md="Call old_name first.\n"), "RPL-010", 1, "replaced")
        self.assertEqual(r.of("RPL-010")[0]["path"], "README.md")

    def test_010_guide_names_both(self):
        self.assertEqual(self.run_on(also(README_dot_md="old_name is now new_name.\n")).ids, ["RPL-012"])

    def test_011_stale_allowance(self):
        rec = [entry("both-running", until="open", allow=[{"path": "b.py", "uses": 3, "why": "later"}])]
        self.check(also(b_dot_py=USES_OLD), "RPL-011", 1, "both-running", record=rec)
        rec[0]["allow"][0]["uses"] = 2
        self.quiet({}, record=rec)

    def test_011_date_not_checked(self):
        rec = [entry("both-running", until="2027-01-01", allow=[{"path": "b.py", "uses": 2, "why": "later"}])]
        self.check(also(b_dot_py=USES_OLD), "RPL-011", 1, "both-running", record=rec)

    def test_011_finished_in_the_meantime(self):
        self.check(DONE, "RPL-011", 1, "replaced", record=[entry("both-running", until="open")])

    def test_012_mentioned(self):
        r = self.run_on(also(b_dot_py="# old_name\n"))
        self.assertEqual((r.code, r.ids), (0, ["RPL-012"]))
        self.assertEqual(self.run_on({}, "old_name", "new_name", "--strict").code, 1)

    def test_every_rule_has_a_test_here(self):
        names = " ".join(n for n in dir(self) if n.startswith("test_"))
        for rule in ALL_RULES:
            self.assertIn("test_" + rule.id[4:], names)

    def test_every_rule_is_needed(self):
        """Without rule X, the finding that shows X is gone and nothing else says it."""
        trees = {
            "RPL-001": (also(b_dot_py=USES_OLD), None), "RPL-002": ({"m.py": NEW, "CHANGELOG.md": NOTE}, None),
            "RPL-003": ({"c.yml": "old_name: 3\n", "a.py": "cfg.new_name\n"}, None),
            "RPL-004": ({"m.py": OLD + "new_name = old_name\n", "a.py": USES_NEW}, None),
            "RPL-006": ({"m.py": NEW + OLD, "a.py": USES_NEW}, None),
            "RPL-007": ({"m.py": NEW + "old_name = new_name\n", "a.py": USES_NEW}, None),
            "RPL-008": (also(x_dot_js="oldName();\n"), None), "RPL-009": ({"m.py": NEW, "a.py": USES_NEW}, None),
            "RPL-010": (also(README_dot_md="Call old_name first.\n"), None),
            "RPL-012": (also(b_dot_py="# old_name\n"), None),
        }
        for rule_id, (files, record) in trees.items():
            with self.subTest(rule_id):
                self.fresh()
                self.assertEqual(self.run_on(files).ids, [rule_id])
                self.assertEqual(self.run_on(files, "old_name", "new_name", "--disable", rule_id).ids, [])


if __name__ == "__main__":
    unittest.main()
