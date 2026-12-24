"""A run in which no rule had anything to judge is not healthy."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from delegcheck.cli import main


NAME = "delegation.json"
# Nothing in these is judged by a rule; the first is a mistyped key.
NOTHING = (
    '{"delegation": [{"from": "a", "to": "b"}]}',
    '{}',
    '{"editor.tabSize": 2}',
    '{"tools": ["a"]}',
    '{"tools": [], "delegations": ["a"]}',
    '{"authorization": {"mod": "llm"}}',
)
# Nothing can be wrong in these.
EMPTY = (
    '{"delegations": []}',
    '{"tools": [], "credentials": []}',
    '{"authorization": {}}',
    '{"authorization": {"mode": "external"}}',
)
# JSON that cannot be a file of this kind.
OTHER = (
    '[]',
    '"x"',
    'null',
    '5',
)
WEAK = '{"delegations": [{"from": "a", "to": "b"}]}'
# The value is no secret: it only has the length and the variety of one.
ONLY_INFO = '{"credentials": [{"name": "c", "type": "bearer", "scope": "read", "ttl": 60, "value": "%s"}]}'
ONLY_INFO %= "abcdefghijkl" * 3


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(list(args))
    return rc, out.getvalue(), err.getvalue()


def run_json(*args):
    rc, out, _err = run("--json", *args)
    return rc, json.loads(out)


class TreeTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="delegcheck-nothing-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path


class NothingToJudgeTests(TreeTestCase):
    def test_the_verdict_is_unknown_and_the_report_says_why(self):
        for text in NOTHING:
            with self.subTest(text=text):
                path = self.write(NAME, text)
                for target in (path, self.dir):
                    rc, doc = run_json(target)
                    self.assertEqual((rc, doc["verdict"], doc["findings"]), (1, "unknown", []))
                    self.assertEqual((doc["files_scanned"], doc["files_unrecognised"]), (1, 1))
                    self.assertEqual(run("--strict", target)[0], 2)
                    reason = "".join(run(target)[1:])
                    self.assertIn("nothing was checked: no file that could be read holds ", reason)
                    # Some of these files do hold such a block, but none that is judged.
                    self.assertIn(" that the rules judge\n", reason)

    def test_an_empty_block_is_healthy(self):
        for text in EMPTY:
            with self.subTest(text=text):
                rc, doc = run_json("--strict", self.write(NAME, text))
                self.assertEqual((rc, doc["verdict"], doc["files_unrecognised"]), (0, "healthy", 0))

    def test_one_file_that_was_judged_is_enough(self):
        self.write("a/" + NAME, NOTHING[0])
        self.write("b/" + NAME, EMPTY[0])
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_unrecognised"]), (0, "healthy", 1))

    def test_a_finding_goes_before_unknown(self):
        self.write("a/" + NAME, NOTHING[0])
        self.write("b/" + NAME, WEAK)
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertNotIn("nothing was checked", "".join(run(self.dir)[1:]))

    def test_a_folder_without_a_file_says_so(self):
        rc, out, err = run(self.dir)
        self.assertEqual(rc, 1)
        self.assertIn("nothing was checked: no file with a matching name", out + err)


class OtherJsonTests(TreeTestCase):
    def test_it_is_an_error_in_a_named_file_only(self):
        for text in OTHER:
            with self.subTest(text=text):
                path = self.write(NAME, text)
                rc, doc = run_json(path)
                self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                self.assertIn("the JSON is not an object", json.dumps(doc))
                rc, doc = run_json(self.dir)
                self.assertEqual((rc, doc["verdict"]), (1, "unknown"))

    def test_a_line_that_is_not_an_object_is_named(self):
        path = self.write("a.jsonl", EMPTY[0] + "\n[1]\n{}\n\"x\"\n")
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertIn("not a JSON object on line 2, 4", doc["errors"][0])
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"]), (0, "healthy"))

    def test_lines_without_a_block_are_unknown(self):
        for text in ("", "{}\n", '{"a": 1}\n{"b": 2}\n'):
            with self.subTest(text=text):
                rc, doc = run_json(self.write("a.jsonl", text))
                self.assertEqual((rc, doc["verdict"]), (1, "unknown"))

    def test_files_that_do_not_parse_do_not_count_as_judged(self):
        self.write("a.json", "{}")
        self.write("b.json", "{cut")
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_unparsed"]), (1, "unknown", 1))


class StrictTests(TreeTestCase):
    def test_the_finding_that_decides_the_verdict_is_shown(self):
        path = self.write(NAME, ONLY_INFO)
        rc, doc = run_json("--strict", path)
        self.assertEqual((rc, doc["verdict"]), (1, "needs-attention"))
        self.assertEqual([f["rule_id"] for f in doc["findings"]], ["DEL-010"])
        self.assertIn("DEL-010", run("--strict", path)[1])

    def test_it_stays_hidden_without_strict(self):
        path = self.write(NAME, ONLY_INFO)
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"], doc["findings"]), (0, "healthy", []))


if __name__ == "__main__":
    unittest.main()
