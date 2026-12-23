"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from oraclecheck.cli import main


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
        self.dir = tempfile.mkdtemp(prefix="oraclecheck-unread-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


class UnreadInputTests(TreeTestCase):
    def test_a_syntax_error_beside_a_clean_file(self):
        self.write("test_a.py", example("healthy_test.py"))
        self.write("test_b.py", "def test_x(:\n")
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_errored"]), (1, "unknown", 1))
        self.assertEqual(run("--strict", self.dir)[0], 2)

    def test_a_file_that_cannot_be_opened_beside_a_clean_file(self):
        self.write("test_a.py", example("healthy_test.py"))
        self.write("test_b.py", example("healthy_test.py"))
        real_open = open

        def fake_open(path, *args, **kwargs):
            if str(path).endswith("test_b.py"):
                raise PermissionError("denied")
            return real_open(path, *args, **kwargs)

        with mock.patch("oraclecheck.scanner.open", fake_open, create=True):
            rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))

    def test_a_worse_verdict_stays(self):
        self.write("test_a.py", example("unhealthy_test.py"))
        self.write("test_b.py", "def test_x(:\n")
        self.assertEqual(run(self.dir)[0], 2)

    def test_a_file_above_max_bytes_is_an_error_and_not_cut(self):
        path = self.write("test_a.py", b"# plain line\n" * 10 + example("unhealthy_test.py"))
        rc, doc = run_json("--max-bytes", "130", path)
        self.assertEqual((rc, doc["verdict"], doc["findings"]), (1, "unknown", []))
        self.assertEqual(doc["errors"][0]["error"],
                         "larger than --max-bytes 130; not scanned")

    def test_the_file_limit_is_reported(self):
        self.write("test_a.py", example("healthy_test.py"))
        self.write("test_b.py", example("unhealthy_test.py"))
        rc, doc = run_json("--max-files", "1", self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))
        self.assertEqual(doc["incomplete"], [
            "inventory truncated: scanned 1 of 2 candidate files; raise --max-files"
        ])
        self.assertEqual(run("--strict", "--max-files", "1", self.dir)[0], 2)
        self.assertIn("INCOMPLETE inventory truncated",
                      run("--max-files", "1", self.dir)[1])


class UnknownRuleTests(unittest.TestCase):
    def test_an_unknown_rule_id_is_a_usage_error(self):
        rc, _out, err = run("--disable", "ORACLE-999", os.path.join(EXAMPLES, "healthy_test.py"))
        self.assertEqual(rc, 2)
        self.assertIn("unknown rule id(s): ORACLE-999", err)


if __name__ == "__main__":
    unittest.main()
