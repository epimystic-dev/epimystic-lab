"""What is printed, where, and in which order."""

from __future__ import annotations

import json
import time
import unittest

from replacecheck.report import visible
from tests.support import DONE, NEW, NOTE, USES_OLD, TreeCase, entry

# The family's shared list of characters.
VISIBLE = [["a", "a"], ["\uff53", "<U+FF53>"], ["e\u0301", "e<U+0301>"], ["\u00e9", "<U+00E9>"],
           ["\u202e", "<U+202E>"], ["\u200b", "<U+200B>"], ["\ufeff", "<U+FEFF>"], ["\U0001f600", "<U+1F600>"],
           ["\u0000", "<U+0000>"], ["\u001b", "<U+001B>"], ["\u007f", "<U+007F>"], ["\u009b", "<U+009B>"],
           ["a\nb", "a<U+000A>b"], ["a\tb", "a<U+0009>b"], ["a\rb", "a<U+000D>b"]]


class Report(TreeCase):
    def test_visible(self):
        for raw, want in VISIBLE:
            self.assertEqual(visible(raw), want)

    def test_clean_report_goes_to_stderr(self):
        self.write(DONE)
        code, out, err = self.call("old_name", "new_name")
        self.assertEqual((code, out), (0, ""))
        self.assertIn("REPLACED", err)
        self.assertTrue(err.endswith("replacecheck: healthy; findings=0\n"), err)

    def test_findings_go_to_stdout(self):
        self.write(dict(DONE, **{"b.py": USES_OLD}))
        code, out, err = self.call("old_name", "new_name")
        self.assertEqual((code, err), (2, ""))
        self.assertIn("HIGH RPL-001 b.py L1,L2: old_name is still in use here: 2 places\n", out)

    def test_info_is_counted_when_hidden_and_shown_on_request(self):
        self.write(dict(DONE, **{"b.py": "# old_name\n"}))
        self.assertIn("INFO hidden=1", self.call("old_name", "new_name")[2])
        self.assertIn("INFO RPL-012 b.py L1", self.call("old_name", "new_name", "--include-info")[2])

    def test_each_replacement_is_followed_by_its_own_findings(self):
        self.write(dict(DONE, **{"b.py": USES_OLD, "c.py": "first_name()\nlast_name()\n"}))
        record = {"format": "replacecheck/1", "replacements": [
            entry(), {"old": "first_name", "new": "last_name", "claim": "replaced", "why": "a test"}]}
        self.write({"r.json": json.dumps(record)})
        lines = self.call("--record", "r.json")[1].splitlines()
        heads = [i for i, x in enumerate(lines) if " -> " in x and not x.startswith(" ")]
        self.assertEqual([lines[i] for i in heads], ["old_name -> new_name", "first_name -> last_name"])
        self.assertTrue(any("RPL-001 b.py" in x for x in lines[heads[0]:heads[1]]))
        self.assertTrue(any("RPL-001 c.py" in x for x in lines[heads[1]:]))

    def test_an_unread_file_is_reported_once(self):
        self.write(dict(DONE, **{"x.zip": b"PK\x03\x04", "r.json": json.dumps({"format": "replacecheck/1", "replacements": [
            entry(), entry(old="other_name")]})}))
        doc = json.loads(self.call("--json", "--record", "r.json")[1])
        self.assertEqual(len([f for f in doc["findings"] if f["rule_id"] == "RPL-000"]), 1)
        self.assertEqual({c["state"] for c in doc["summary"]["replacements"]}, {"unproven"})

    def test_a_hint_is_printed_once_below_the_findings_that_share_it(self):
        self.write(dict(DONE, **{"b%d.py" % k: USES_OLD for k in range(5)}))
        out = self.call("old_name", "new_name")[1]
        self.assertEqual((out.count("HIGH RPL-001"), out.count("Move this to new_name.")), (5, 1))
        self.assertLess(out.index("b4.py L1,L2"), out.index("Move this to new_name."))

    def test_only_rows_with_something_to_say(self):
        self.write(DONE)
        err = self.call("old_name", "new_name")[2]
        for row in ("  old  in use       -\n", "  new  provided     1 place", "       in use       1 place", "  note naming both"):
            self.assertIn(row, err)
        for row in ("left behind", "on offer", "in tests"):
            self.assertNotIn(row, err)

    def test_headlines_that_say_what_was_found(self):
        self.write({"m.py": NEW, "a.py": "from m import new_name\nnew_name()\n"})
        self.assertIn("UNPROVEN - nothing here uses the old name and the new one is in use, but the old one was never seen",
                      self.call("old_name", "new_name")[1])
        self.fresh()
        self.write({"lib.py": NEW + "def old_name():\n    return new_name()\n"})
        self.assertIn("BOTH RUNNING - both names are in use or offered to the callers outside this tree",
                      self.call("old_name", "new_name", "--outside", "callers")[1])

    def test_where_the_paths_start(self):
        self.write({"x/m.py": "old_name()\nnew_name()\n"})
        self.assertIn("0 left out; paths start at x\n", self.call("old_name", "new_name", "x")[1])
        self.assertIn("0 left out\n", self.call("old_name", "new_name")[1])

    def test_time_in_step_with_the_entries_of_a_record(self):
        self.write({"a.py": "x = 1\n"})
        def cost(n):
            self.write({"r.json": json.dumps({"format": "replacecheck/1", "replacements": [
                entry(old="old_%d" % k, new="new_%d" % k) for k in range(n)]})})
            start = time.process_time()
            self.call("--record", "r.json", "a.py")
            return time.process_time() - start
        self.assertTrue(any(cost(800) < 8 * cost(200) + 0.1 for _ in range(3)))

    def test_a_skip_that_matches_nothing_is_mentioned(self):
        self.write(DONE)
        self.assertIn("--skip *.jar matched nothing", self.call("old_name", "new_name", "--skip", "*.jar")[2])

    def test_hints_speak_the_language_of_the_record(self):
        self.write({"m.py": NEW, "CHANGELOG.md": NOTE, "r.json": json.dumps(
            {"format": "replacecheck/1", "replacements": [entry()]})})
        self.assertIn("say --outside callers", self.call("old_name", "new_name")[1])
        self.assertIn('write "outside": ["callers"] in the record', self.call("--record", "r.json")[1])


if __name__ == "__main__":
    unittest.main()
