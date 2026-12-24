"""Every message of every rule, word for word, with its severity, place and exit code.

Each case has a near miss: the same tree with one small change, on which this rule is silent.  All of it was
written from the rule table of the design.
"""

from __future__ import annotations

import unittest

from tests.support import DONE, NEW, NOTE, OLD, USES_NEW, USES_OLD, TreeCase, entry

LIB = ("old_name", "new_name", "--outside", "callers")
PLAIN = ("old_name", "new_name")
CROSSED = {"c.yml": "old_name: 3\n", "a.py": "\ncfg.new_name\n"}
B2 = {"path": "b.py", "uses": 2, "why": "later"}


def done(**more):
    return dict(DONE, **{k.replace("_dot_", "."): v for k, v in more.items()})


def both(until="open", *allow, **more):
    return [entry("both-running", until=until, allow=list(allow), **more)]


# rule, severity, exit code, path, lines, message, hint, tree, arguments or record, change for the near miss
CASES = [
    ("RPL-000", "HIGH", 2, "x.db", None, "not text, and the letters of the old name stand in it 2 times",
     "Rebuild or remove it, or leave it out by name with --skip.",
     done(x_dot_db=b"\x00old_name\x00\x01old_name\x00"), PLAIN, {"x.db": b"\x00old_nam\x00\x01"}),
    ("RPL-001", "HIGH", 2, "b.py", [1, 2], "old_name is still in use here: 2 places", "Move this to new_name.",
     done(b_dot_py=USES_OLD), PLAIN, {"b.py": "# from m import old_name\n"}),
    ("RPL-001", "HIGH", 2, "b.py", [1], "old_name stands here where it may be in use: 1 place", "Move this to new_name.",
     done(b_dot_py="def f(old_name):\n    pass\n"), PLAIN, {"b.py": "def f(old_names):\n    pass\n"}),
    ("RPL-001", "HIGH", 2, "b.go", [1, 2], "old_name may be in use here, because this file type is not read precisely: 2 places",
     "Look at the place. If it is no use, name it in a record, or leave the file out with --skip.",
     done(b_dot_go="// old_name\nold_name()\n"), PLAIN, {"b.go": "old_names()\n"}),
    ("RPL-001", "HIGH", 2, "tests/b.py", [1], "old_name is still in use here: 1 place (a test or an example)",
     "Move this to new_name.", dict(DONE, **{"tests/b.py": "m.old_name()\n"}), PLAIN, {"tests/b.py": "m.new_name()\n"}),
    ("RPL-001", "HIGH", 2, "o.py", [1], "old_name is still offered to outside callers here: 1 place",
     "Remove it once they have moved. Until then this is a transition: record it as both-running.",
     done(o_dot_py=OLD), LIB, {"o.py": "x = 1\n"}),
    ("RPL-002", "HIGH", 2, "m.py", [1], "new_name is provided, but nothing here uses it",
     "Connect it. If its callers live outside this tree, say --outside callers.",
     {"m.py": NEW, "CHANGELOG.md": NOTE}, PLAIN, {"a.py": USES_NEW}),
    ("RPL-002", "HIGH", 2, "m.py", [1], "new_name is provided, but only tests or examples use it",
     None, {"m.py": NEW, "tests/a.py": "m.new_name()\n", "CHANGELOG.md": NOTE}, PLAIN, {"a.py": "m.new_name()\n"}),
    ("RPL-002", "HIGH", 2, "tests/a.py", [1], "only tests or examples use new_name",
     None, {"tests/a.py": "m.new_name()\n", "CHANGELOG.md": NOTE}, PLAIN, {"a.py": "m.new_name()\n"}),
    ("RPL-002", "HIGH", 2, "tests/a.py", [1], "only tests or examples provide new_name",
     None, {"tests/a.py": NEW, "CHANGELOG.md": NOTE}, PLAIN, {"a.py": NEW + "x = new_name()\n"}),
    ("RPL-002", "HIGH", 2, "b.py", [1], "new_name is imported or passed on here and used nowhere",
     None, {"b.py": "from m import new_name\n", "CHANGELOG.md": NOTE}, PLAIN, {"b.py": USES_NEW}),
    ("RPL-002", "HIGH", 2, "b.py", [1], "new_name stands here, but not in a place that shows it in use",
     "The README lists the places that do.",
     {"b.py": "def f(new_name):\n    pass\n", "CHANGELOG.md": NOTE}, PLAIN, {"b.py": "f(new_name)\n"}),
    ("RPL-002", "HIGH", 2, "b.go", [2], "new_name stands here, but this file type is not read precisely, so nothing shows that it is in use",
     "Only a use in a file type that the README lists as understood counts.",
     {"b.go": "\nnew_name()\n", "m.py": NEW, "CHANGELOG.md": NOTE}, PLAIN, {"a.py": USES_NEW}),
    ("RPL-002", "HIGH", 2, "plan.md", [1], "new_name exists only in words", "A plan or a note is not the thing itself.",
     {"plan.md": "new_name is coming.\n", "CHANGELOG.md": "- old_name was dropped\n"}, PLAIN, {"a.py": "m.new_name()\n"}),
    ("RPL-002", "HIGH", 2, "", None, "new_name was not found in this tree", "Check the spelling and the path.",
     {"m.py": OLD, "a.py": USES_OLD}, PLAIN, {"b.py": "m.new_name()\n"}),
    ("RPL-003", "HIGH", 2, "c.yml", [1], "this still provides old_name, but a.py L2 already asks for new_name",
     "Rename it here. If new_name comes from outside this tree, remove this entry and say --outside new.",
     CROSSED, PLAIN, {"c.yml": "new_name: 3 # old_name\n"}),
    ("RPL-003", "HIGH", 2, "m.py", [1],
     "this already provides new_name and nothing uses it, while a.py L1 still asks for old_name, which nothing here provides",
     "Move the callers. If old_name comes from outside this tree, say --outside old.",
     {"m.py": NEW, "a.py": "m.old_name()\n"}, PLAIN, {"o.py": OLD}),
    ("RPL-004", "HIGH", 2, "m.py", None, "new_name still runs on old_name: the old name is used inside the new one",
     "A second name or a wrapper does not end the old one. Move the work over.",
     {"m.py": OLD + "\n\ndef new_name():\n    return old_name()\n", "a.py": USES_NEW}, PLAIN,
     {"m.py": OLD + "\n\ndef new_name():\n    return 2\n"}),
    ("RPL-005", "HIGH", 2, None, None, "the record says replaced; this tree says both-running",
     "Finish the work, or correct the claim.", done(b_dot_py=USES_OLD), [entry()], {"b.py": "x = 1\n"}),
    ("RPL-005", "HIGH", 2, None, None, "the record says both-running; this tree says unchanged",
     "Finish the work, or correct the claim.", {"m.py": OLD, "b.py": USES_OLD}, both("open", B2),
     {"m.py": OLD + NEW, "a.py": USES_NEW}),
    ("RPL-005", "HIGH", 2, None, None, "the record says replaced; this tree says gap",
     "Finish the work, or correct the claim.", {"m.py": NEW, "CHANGELOG.md": NOTE}, [entry()], {"a.py": USES_NEW}),
    ("RPL-006", "MEDIUM", 1, "o.py", [1], "old_name is left behind: still defined or set here, and nothing uses it",
     "Remove it, or name it in a record with a reason.", done(o_dot_py=OLD), PLAIN, {"o.py": "x = 1\n"}),
    ("RPL-006", "MEDIUM", 1, "old_name.py", None,
     "old_name is left behind: this is still here and nothing outside it uses it",
     "Remove it, or name it in a record with a reason.", done(old_name_dot_py="x = 1\n"), PLAIN, None),
    ("RPL-007", "MEDIUM", 1, "requirements.txt", [2], "old_name is still declared as a dependency, and nothing here uses it",
     "Drop the entry.", done(requirements_dot_txt="new_name==1\nold_name==1\n"), PLAIN, {"requirements.txt": "new_name==1\n"}),
    ("RPL-007", "MEDIUM", 1, "o.py", [1], "old_name is still offered to outside callers, and nothing here uses it",
     "Remove it once they have moved, or name it in a record with a reason.",
     done(o_dot_py="from m import new_name as old_name\n"), PLAIN, {"o.py": "from m import new_name as other\n"}),
    ("RPL-008", "MEDIUM", 1, "x.js", [1], "the same words are still live in another spelling: oldName",
     "If this is something else, say --exact, or name the place in a record.",
     done(x_dot_js="oldName();\n"), PLAIN, {"x.js": "// oldName();\n"}),
    ("RPL-009", "MEDIUM", 1, "", None,
     "no trace of old_name, not even in a comment or a changelog, so nothing shows it was ever here",
     "Check the spelling. If it is right, say --gone.", {"m.py": NEW, "a.py": USES_NEW}, PLAIN, {"CHANGELOG.md": "- old_name\n"}),
    ("RPL-010", "MEDIUM", 1, "guide.md", [1], "this document tells readers about old_name and never mentions new_name",
     "Update it, or say in it what replaced the old name.", done(guide_dot_md="Call old_name first.\n"), PLAIN,
     {"guide.md": "Call old_name first.\n\nToday it is called new_name.\n"}),
    ("RPL-011", "MEDIUM", 1, None, None, "the allowance for gone.py matches nothing in this tree any more",
     "Lower or remove it, so that a new use cannot hide behind it.", done(b_dot_py=USES_OLD),
     both("open", B2, {"path": "gone.py", "why": "later"}), {"gone.py": "oldName()\n"}),
    ("RPL-011", "MEDIUM", 1, None, None, "the allowance for b.py allows 2 uses and 1 are left",
     "Lower or remove it, so that a new use cannot hide behind it.", done(b_dot_py="m.old_name()\n"),
     both("open", B2), {"b.py": USES_OLD}),
    ("RPL-011", "MEDIUM", 1, None, None, "the record says both-running, but old_name is no longer in use",
     "Set the claim to replaced.", DONE, both(), {"b.py": USES_OLD}),
    ("RPL-011", "MEDIUM", 1, None, None, "the end date 2027-01-31 was not checked", "Pass the date with --today YYYY-MM-DD.",
     done(b_dot_py=USES_OLD), both("2027-01-31", B2), None),
    ("RPL-012", "INFO", 0, "b.py", [1], "old_name is still mentioned in words", "",
     done(b_dot_py="# old_name\n"), PLAIN, {"b.py": "# something\n"}),
    ("RPL-012", "INFO", 0, "poetry.lock", [2], "old_name is still pinned in a lock file", "",
     done(poetry_dot_lock='[[package]]\nname = "old_name"\n'), PLAIN, {"poetry.lock": '[[package]]\nname = "new_name"\n'}),
]


class Messages(TreeCase):
    def go(self, files, how):
        return self.run_on(files, *how) if isinstance(how, tuple) else self.run_on(files, record=how)

    def test_every_message(self):
        for rule, severity, code, path, lines, message, hint, files, how, _ in CASES:
            with self.subTest(rule, message=message):
                self.fresh()
                r = self.go(files, how)
                found = [f for f in r.of(rule) if f["message"] == message]
                self.assertEqual(len(found), 1, r.doc["findings"])
                f = found[0]
                self.assertEqual((f["severity"], r.code), (severity, code), r.doc["findings"])
                self.assertEqual(f["replacement"], "old_name -> new_name")
                if path is not None:
                    self.assertEqual(f["path"], path)
                if lines is not None:
                    self.assertEqual((f["line"], f["lines"]), (lines[0], lines))
                if hint is not None:
                    self.assertEqual(f["hint"], hint)

    def test_the_near_miss_is_silent(self):
        for rule, _, _, _, _, message, _, files, how, change in CASES:
            if change is None:
                continue
            with self.subTest(rule, message=message):
                self.fresh()
                r = self.go(dict(files, **change), how)
                self.assertEqual([f for f in r.of(rule) if f["message"] == message], [])

    def test_the_other_near_misses(self):
        self.assertEqual(self.run_on(DONE).of("RPL-006"), [])
        self.fresh()
        self.write(dict(DONE, **{"b.py": USES_OLD}))
        r = self.run_on({}, "--today", "2027-01-31", record=both("2027-01-31", B2))
        self.assertEqual((r.code, r.ids), (0, []))

    def test_every_rule_is_covered(self):
        from replacecheck import ALL_RULES
        self.assertEqual(sorted({c[0] for c in CASES}), sorted(r.id for r in ALL_RULES))

    def test_the_end_date(self):
        self.write(dict(DONE, **{"b.py": USES_OLD}))
        r = self.run_on({}, "--today", "2027-02-01", record=both("2027-01-31", B2))
        self.assertEqual((r.code, r.ids), (2, ["RPL-005"]))
        self.assertEqual(r.of("RPL-005")[0]["message"],
                         "the record gave old_name until 2027-01-31; it is 2027-02-01 and it is still in use")
        self.assertEqual(r.of("RPL-005")[0]["hint"], "Move the last places, or set a later date and say why.")

    def test_not_read(self):
        r = self.run_on(dict(DONE, **{"x.zip": b"PK\x03\x04"}))
        self.assertRegex(r.of("RPL-000")[0]["message"],
                         r"\Anot read \(.+\), so nothing in this tree can be shown to have ended\Z")
        self.assertEqual(r.of("RPL-000")[0]["hint"], "If it does not matter here, leave it out by name with --skip.")

    def test_a_record_that_leaves_a_place_out(self):
        self.write(dict(DONE, **{"b.py": USES_OLD, "c.py": "m.old_name()\n"}))
        found = self.run_on({}, record=both("open", {"path": "b.py", "uses": 1, "why": "later"})).of("RPL-001")
        self.assertEqual([(f["path"], f["message"]) for f in found],
                         [("b.py", "old_name is still in use here: 2 places"), ("c.py", "old_name is still in use here: 1 place")])


class Silence(TreeCase):
    """Rules that give way to another one, as the notes below the rule table say."""

    def test_003_speaks_instead_of_002_and_006(self):
        self.assertEqual(self.run_on(CROSSED).ids, ["RPL-003"])

    def test_outside_new_ends_the_crossed_case(self):
        r = self.run_on(CROSSED, "old_name", "new_name", "--outside", "new")
        self.assertEqual((r.code, r.states, r.ids), (1, ["replaced"], ["RPL-006"]))

    def test_006_and_007_are_silent_while_both_may_run(self):
        files = dict(DONE, **{"b.py": USES_OLD, "o.py": OLD, "requirements.txt": "new_name\nold_name\n"})
        self.assertEqual((self.run_on(files, record=both("open", B2)).code, self.run_on({}, record=both("open", B2)).ids), (0, []))

    def test_008_not_when_the_new_name_has_that_spelling_too(self):
        files = {"m.js": "export function getUser() { }\ngetUser();\n", "CHANGELOG.md": "- get_user is called getUser now\n"}
        r = self.run_on(files, "get_user", "getUser")
        self.assertEqual((r.code, r.ids), (0, []))

    def test_008_lists_every_form(self):
        files = dict(DONE, **{"a.js": "oldName();\nOldName();\n", "c.yml": "x: old-name\ny: OLD_NAME\nz: Old-Name\n"})
        said = " ".join(f["message"] for f in self.run_on(files).of("RPL-008"))
        for form in ("oldName", "OldName", "old-name", "OLD_NAME", "Old-Name"):
            self.assertIn(form, said)

    def test_010_only_when_replaced(self):
        files = {"m.py": NEW, "a.py": USES_NEW, "b.py": USES_OLD, "guide.md": "Call old_name first.\n"}
        self.assertEqual(self.run_on(files).ids, ["RPL-001", "RPL-012"])

    def test_012_never_for_history(self):
        files = dict(DONE, **{"HISTORY.md": "old_name\n"})
        self.assertEqual((self.run_on(files).ids, self.run_on(files, "old_name", "new_name", "--strict").code), ([], 0))


if __name__ == "__main__":
    unittest.main()
