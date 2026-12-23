"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from sarifcheck.cli import main


EXAMPLES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"
)


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(list(args))
    return rc, out.getvalue(), err.getvalue()


def run_json(*args):
    rc, out, _err = run("--json", *args)
    return rc, json.loads(out)


def example(name):
    with open(os.path.join(EXAMPLES, name), "rb") as f:
        return f.read()


class TreeTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="sarifcheck-unread-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


class UnreadInputTests(TreeTestCase):
    def test_the_file_limit_is_reported(self):
        self.write("a.sarif", example("healthy_results.sarif"))
        self.write("b.sarif", example("weak_results.sarif"))
        rc, doc = run_json("--max-files", "1", self.dir)
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (1, "unknown", []))
        self.assertEqual(doc["incomplete"], [
            "inventory truncated: scanned 1 of 2 candidate files; raise --max-files"
        ])
        self.assertEqual(run("--strict", "--max-files", "1", self.dir)[0], 2)
        self.assertIn("INCOMPLETE inventory truncated",
                      run("--max-files", "1", self.dir)[2])

    def test_a_worse_verdict_stays(self):
        self.write("a.sarif", example("weak_results.sarif"))
        self.write("b.sarif", example("healthy_results.sarif"))
        self.assertEqual(run("--max-files", "1", self.dir)[0], 2)

    def test_reaching_the_limit_exactly_is_complete(self):
        self.write("a.sarif", example("healthy_results.sarif"))
        rc, doc = run_json("--max-files", "1", self.dir)
        self.assertEqual((rc, doc["incomplete"]), (0, []))


if __name__ == "__main__":
    unittest.main()
