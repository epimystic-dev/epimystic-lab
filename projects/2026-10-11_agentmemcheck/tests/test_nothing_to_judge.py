"""A run in which no rule had anything to judge is not healthy."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from agentmemcheck.cli import main


NAME = "memory.json"
# Nothing in these is judged by a rule; the first is a mistyped key.
NOTHING = (
    '{"memory": [{"content": "x"}]}',
    '{}',
    '{"editor.tabSize": 2}',
    '{"memories": {"content": "x"}}',
    '{"memories": [], "facts": ["x"]}',
    '[1]',
)
# Nothing can be wrong in these.
EMPTY = (
    '{"memories": []}',
    '{"memories": [], "facts": []}',
    '[]',
)
# JSON that cannot be a file of this kind.
OTHER = (
    '"x"',
    'null',
    '5',
)
WEAK = '[{"id": "a", "content": "x"}]'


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
        self.dir = tempfile.mkdtemp(prefix="agentmemcheck-nothing-")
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
                    self.assertIn("nothing was checked: no file that was read holds ", reason)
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
                self.assertIn("the JSON is neither an object nor a list", json.dumps(doc))
                rc, doc = run_json(self.dir)
                self.assertEqual((rc, doc["verdict"]), (1, "unknown"))


if __name__ == "__main__":
    unittest.main()
