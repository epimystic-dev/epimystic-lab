"""The examples of the project, compared with the exact output."""

from __future__ import annotations

import json
import unittest

import replacecheck
from tests.support import NEW_LISTS, OLD_LISTS, ROOT, call_in

TEXT = {
    ("get_user", "fetch_user", "examples/weak_tree"): (2, """\
get_user -> fetch_user
  BOTH RUNNING - the old name and the new one are both in use
  old  in use       2 places, first jobs/nightly.py L3
       in words     3 places, first CHANGELOG.md L5 (2 files)
  new  provided     1 place, first app/users.py L8
       in use       1 place, first app/web.py L8
       not counted  2 places, first CHANGELOG.md L5 (2 files)
  note naming both  CHANGELOG.md L5
HIGH RPL-001 jobs/nightly.py L3,L8: get_user is still in use here: 2 places
    Move this to fetch_user.
scope: 8 read, 0 not read, 0 left out; paths start at examples/weak_tree
replacecheck: unhealthy; findings=1, INFO hidden=1
"""),
    ("session_timeout", "idle_timeout", "examples/weak_tree"): (2, """\
session_timeout -> idle_timeout
  GAP - in this tree neither name is both provided and in use
  old  in use       -
       left behind  1 place, first config.json L2
       in words     1 place, first CHANGELOG.md L6
  new  provided     not in this tree
       in use       1 place, first app/web.py L4
       not counted  1 place, first CHANGELOG.md L6
  note naming both  CHANGELOG.md L6
HIGH RPL-003 config.json L2: this still provides session_timeout, but app/web.py L4 already asks for idle_timeout
    Rename it here. If idle_timeout comes from outside this tree, remove this entry and say --outside new.
scope: 8 read, 0 not read, 0 left out; paths start at examples/weak_tree
replacecheck: unhealthy; findings=1
"""),
    ("oldhttp", "newhttp", "examples/weak_tree", "--package"): (1, """\
oldhttp -> newhttp
  REPLACED - the old name is no longer in use, the new one is
  old  in use       -
       on offer     1 place, first requirements.txt L2
       in words     1 place, first CHANGELOG.md L7
  new  provided     1 place, first requirements.txt L1
       in use       1 place, first app/users.py L3
       not counted  2 places, first CHANGELOG.md L7 (2 files)
  note naming both  CHANGELOG.md L7
MEDIUM RPL-007 requirements.txt L2: oldhttp is still declared as a dependency, and nothing here uses it
    Drop the entry.
scope: 8 read, 0 not read, 0 left out; paths start at examples/weak_tree
replacecheck: needs-attention; findings=1
"""),
}


def place(path, line, col, role):
    return {"path": path, "line": line, "col": col, "role": role, "test": False}


class Examples(unittest.TestCase):
    maxDiff = None

    def json(self, *args):
        code, out, err = call_in(ROOT, ("--json",) + args)
        return code, json.loads(out)

    def test_text(self):
        for args, want in TEXT.items():
            with self.subTest(args):
                self.assertEqual(call_in(ROOT, args), want + ("",))

    def test_json(self):
        code, doc = self.json("session_timeout", "idle_timeout", "examples/weak_tree")
        case = {key: [] for key in OLD_LISTS + NEW_LISTS + ("old_paths", "new_paths", "excused")}
        case.update({
            "old": ["session_timeout"], "new": ["idle_timeout"], "state": "gap", "claim": None,
            "old_left_behind": [place("config.json", 2, 4, "defined")], "old_in_words": [place("CHANGELOG.md", 6, 16, "history")],
            "new_in_use": [place("app/web.py", 4, 26, "use")], "new_not_counted": [place("CHANGELOG.md", 6, 48, "history")],
            "notes": [{"path": "CHANGELOG.md", "line": 6}], "longer_names": {}})
        self.assertEqual((code, doc), (2, {
            "tool": "replacecheck", "version": replacecheck.__version__, "source": "examples/weak_tree", "verdict": "unhealthy",
            "findings": [{
                "rule_id": "RPL-003", "severity": "HIGH", "path": "config.json", "line": 2, "lines": [2],
                "message": "this still provides session_timeout, but app/web.py L4 already asks for idle_timeout",
                "hint": "Rename it here. If idle_timeout comes from outside this tree, remove this entry and say --outside new.",
                "replacement": "session_timeout -> idle_timeout"}],
            "summary": {"total_findings": 1, "files_scanned": 8, "by_severity": {"HIGH": 1, "MEDIUM": 0, "INFO": 0},
                        "not_read": [], "left_out": [], "replacements": [case]},
            "errors": []}))

    def test_the_weak_record_adds_a_line_for_each_false_claim(self):
        code, doc = self.json("--record", "examples/weak_record.json", "examples/weak_tree")
        self.assertEqual(code, 2)
        self.assertEqual([c["state"] for c in doc["summary"]["replacements"]], ["both-running", "gap", "replaced"])
        self.assertEqual([(f["replacement"].split(" ")[0], f["message"]) for f in doc["findings"] if f["rule_id"] == "RPL-005"],
                         [("get_user", "the record says replaced; this tree says both-running"),
                          ("session_timeout", "the record says replaced; this tree says gap")])

    def test_the_healthy_record_and_its_date(self):
        run = ("--record", "examples/healthy_record.json", "examples/healthy_tree")
        for day, code, messages in (
                ("2026-12-23", 0, []), ("2027-03-31", 0, []), (None, 1, ["the end date 2027-03-31 was not checked"]),
                ("2027-04-01", 2, ["the record gave oldhttp until 2027-03-31; it is 2027-04-01 and it is still in use"])):
            got, doc = self.json(*run, *(("--today", day) if day else ()))
            self.assertEqual((got, [f["message"] for f in doc["findings"] if f["severity"] != "INFO"]), (code, messages), day)
            self.assertEqual([c["state"] for c in doc["summary"]["replacements"]], ["replaced", "both-running"])
            self.assertEqual([c["claim"] for c in doc["summary"]["replacements"]], ["replaced", "both-running"])


if __name__ == "__main__":
    unittest.main()
