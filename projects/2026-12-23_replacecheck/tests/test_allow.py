"""What a record excuses, place by place, and how the hints change."""

from __future__ import annotations

import unittest

from tests.support import DONE, OLD, USES_OLD, TreeCase, entry


def both(*allow):
    return [entry("both-running", until="open", allow=list(allow))]


def at(path, uses=None, why="later"):
    a = {"path": path, "why": why}
    if uses is not None:
        a["uses"] = uses
    return a


class Allow(TreeCase):
    def setUp(self):
        super().setUp()
        self.write(dict(DONE, **{"jobs/b.py": USES_OLD, "jobs/c.py": USES_OLD, "web/d.py": "old_name()\n"}))

    def result(self, *allow):
        r = self.run_on({}, record=both(*allow))
        return r.code, r.ids, sorted(f["path"] for f in r.of("RPL-001"))

    def test_a_file_a_folder_a_pattern(self):
        self.assertEqual(self.result(at("jobs/b.py", 2), at("jobs/c.py", 2), at("web/d.py", 1)), (0, [], []))
        self.assertEqual(self.result(at("jobs", 4), at("web/", 1)), (0, [], []))
        self.assertEqual(self.result(at("*.py", 5)), (0, [], []))

    def test_a_place_that_is_not_named(self):
        self.assertEqual(self.result(at("jobs", 4)), (2, ["RPL-001"], ["web/d.py"]))
        self.assertEqual(self.result(at("job", 4), at("web", 1)), (2, ["RPL-001", "RPL-011"], ["jobs/b.py", "jobs/c.py"]))

    def test_the_same_total_in_another_place(self):
        """Five uses before, five after, one of them somewhere new."""
        self.assertEqual(self.result(at("jobs/b.py", 2), at("jobs/c.py", 3)), (2, ["RPL-001", "RPL-011"], ["web/d.py"]))

    def test_too_many_and_no_number(self):
        r = self.run_on({}, record=both(at("jobs", 3), at("web")))
        hints = {f["path"]: f["hint"] for f in r.of("RPL-001")}
        self.assertEqual(hints["jobs/b.py"], "The record allows 3 uses here.")
        self.assertIn('add "uses": 1', hints["web/d.py"])
        self.assertEqual([e["places"] for e in r.doc["summary"]["replacements"][0]["excused"]], [0, 0])

    def test_hint_for_a_place_the_record_does_not_name(self):
        self.assertIn("does not name this place", self.run_on({}, record=both()).of("RPL-001")[0]["hint"])

    def test_messages_of_an_allowance_that_is_behind(self):
        r = self.run_on({}, record=both(at("jobs", 9), at("web", 1), at("gone.py", 1)))
        self.assertEqual([f["message"] for f in r.of("RPL-011")],
                         ["the allowance for jobs allows 9 uses and 4 are left",
                          "the allowance for gone.py matches nothing in this tree any more"])


class Leftovers(TreeCase):
    def check(self, files, rule_id, path):
        self.fresh()
        r = self.run_on(files, record=[entry()])
        self.assertEqual((r.code, r.ids), (1, [rule_id]))
        r = self.run_on({}, record=[entry(allow=[at(path)])])
        self.assertEqual((r.code, r.ids, r.doc["summary"]["replacements"][0]["excused"][0]["why"]), (0, [], "later"))

    def test_each_kind_can_be_excused(self):
        self.check(dict(DONE, **{"o.py": OLD}), "RPL-006", "o.py")
        self.check(dict(DONE, **{"old_name/x.py": "y = 1\n", "new_name.py": "y = 1\n"}), "RPL-006", "old_name")
        self.check(dict(DONE, **{"o.py": "from m import new_name as old_name\n"}), "RPL-007", "o.py")
        self.check(dict(DONE, **{"requirements.txt": "new_name\nold_name\n"}), "RPL-007", "requirements.txt")
        self.check(dict(DONE, **{"x.js": "oldName();\n"}), "RPL-008", "x.js")
        self.check(dict(DONE, **{"docs/use.md": "Call old_name.\n"}), "RPL-010", "docs")

    def test_an_allowance_that_was_written_for_another_folder(self):
        self.write(dict(DONE, **{"x/jobs/b.py": USES_OLD}))
        r = self.run_on({}, record=both(at("jobs/b.py", 2)))
        self.assertEqual(r.of("RPL-011")[0]["message"], "the allowance for jobs/b.py matches nothing, but x/jobs/b.py is here: "
                                                       "write paths as this report does")

    def test_a_ban_in_a_lint_rule(self):
        self.write(dict(DONE, **{".flake8": "[flake8]\nbanned = old_name\n"}))
        self.assertEqual(self.run_on({}, record=[entry()]).code, 2)
        self.assertEqual(self.run_on({}, record=[entry(allow=[at(".flake8", 1, "the rule that bans it")])]).code, 0)

    def test_a_definition_inside_the_old_folder_is_not_listed_twice(self):
        r = self.run_on(dict(DONE, **{"old_name/x.py": "def old_name():\n    pass\n", "old_name.d/y.py": OLD}))
        self.assertEqual([f["path"] for f in r.of("RPL-006")], ["old_name", "old_name.d/y.py"])


class Words(TreeCase):
    def test_labels(self):
        r = self.run_on(dict(DONE, **{"tests/t.py": "old_name()\n", "p.py": "def f(old_name): pass\n"}))
        said = {f["path"]: f["message"] for f in r.of("RPL-001")}
        self.assertEqual(said["tests/t.py"], "old_name is still in use here: 1 place (a test or an example)")
        self.assertEqual(said["p.py"], "old_name stands here where it may be in use: 1 place")

    def test_no_package_hint_without_a_package(self):
        r = self.run_on({"draw.py": "def draw(x):\n    return x\n", "a.py": "from draw import draw\ndraw(1)\n",
                         "b.py": "import shapes\nshapes.paint(1)\n", "CHANGELOG.md": "`paint` replaced by draw\n"}, "paint", "draw")
        self.assertEqual((r.code, r.of("RPL-001")[0]["hint"]), (2, "Move this to draw."))

    def test_package_hint_only_where_it_helps(self):
        files = {"a.py": "import brush\n", "q.py": "print(paint)\n", "r.py": "import paint\n", "s.py": "x['paint']\n"}
        hints = {f["path"]: f["hint"] for f in self.run_on(files, "paint", "brush").of("RPL-001")}
        self.assertIn("--package", hints["q.py"])
        self.assertNotIn("--package", hints["r.py"] + hints["s.py"])

    def test_lock_file(self):
        r = self.run_on(dict(DONE, **{"poetry.lock": 'name = "old_name"\n'}))
        self.assertEqual((r.code, r.of("RPL-012")[0]["message"]), (0, "old_name is still pinned in a lock file"))

    def test_library_that_keeps_the_old_file(self):
        r = self.run_on({"old_name.py": "x = 1\n", "new_name.py": "x = 1\n"}, "old_name", "new_name", "--outside", "callers")
        self.assertEqual((r.code, r.states, r.of("RPL-001")[0]["path"]), (2, ["both-running"], "old_name.py"))

    def test_crossed_paths(self):
        r = self.run_on({"old_name/x.py": "y = 1\n", "a.py": "import new_name\nnew_name.x\n"})
        self.assertEqual((r.states, r.ids, r.of("RPL-003")[0]["path"]), (["gap"], ["RPL-003"], "old_name"))
        self.fresh()
        r = self.run_on({"new_name/x.py": "y = 1\n", "a.py": "import old_name\n"})
        self.assertEqual((r.states, r.ids, r.of("RPL-003")[0]["path"]), (["gap"], ["RPL-001", "RPL-003"], "new_name"))
        r = self.run_on({}, "old_name", "new_name", "--outside", "old")
        self.assertEqual((r.states, r.ids), (["unchanged"], ["RPL-001", "RPL-002"]))


if __name__ == "__main__":
    unittest.main()
