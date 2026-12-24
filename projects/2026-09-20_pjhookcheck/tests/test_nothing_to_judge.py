"""JSON that is not an object is an error, and unknown says why."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from pjhookcheck.cli import main


NAME = "package.json"
# JSON that cannot be a file of this kind.
OTHER = (
    '[]',
    '[1]',
    '"x"',
    'null',
    '5',
)
PLAIN = (
    '{}',
    '{"name": "x", "version": "1.0.0"}',
)
ONLY_INFO = '{"name": "x"}'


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
        self.dir = tempfile.mkdtemp(prefix="pjhookcheck-nothing-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path


class NotAnObjectTests(TreeTestCase):
    def test_it_is_an_error(self):
        for text in OTHER:
            with self.subTest(text=text):
                path = self.write(NAME, text)
                for target in (path, self.dir):
                    rc, doc = run_json(target)
                    self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                    self.assertIn("the JSON is not an object", json.dumps(doc))

    def test_an_object_without_settings_is_healthy(self):
        for text in PLAIN:
            with self.subTest(text=text):
                rc, doc = run_json(self.write(NAME, text))
                self.assertEqual((rc, doc["verdict"], doc["findings"]), (0, "healthy", []))

    def test_a_folder_without_a_file_says_so(self):
        rc, out, err = run(self.dir)
        self.assertEqual(rc, 1)
        self.assertIn("nothing was checked: no package.json was found", out + err)
        self.assertEqual(run("--strict", self.dir)[0], 2)

    def test_standard_input(self):
        stdin = io.TextIOWrapper(io.BytesIO(b"[]"))
        with mock.patch("sys.stdin", stdin):
            rc, doc = run_json("-")
        self.assertEqual((rc, doc["errors"]), (2, ["<stdin>: the JSON is not an object"]))

    def test_other_data_that_a_pattern_brings_in_is_not_counted(self):
        path = self.write("data.json", "[1]")
        rc, doc = run_json("--glob", "*.json", self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (1, "unknown", 0))
        self.assertEqual(run_json("--glob", "*.json", path)[0], 2)
        self.write(NAME, "{}")
        rc, doc = run_json("--glob", "*.json", self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (0, "healthy", 1))

    def test_a_pattern_does_not_hide_the_package_json(self):
        weak = self.write(NAME, '{"scripts": {"install": "npm i -g x"}}')
        clean = self.write("other.json", '{"packageManager": "npm@10.0.0"}')
        for targets in ((self.dir,), (weak,), (weak, clean)):
            with self.subTest(targets=len(targets)):
                rc, doc = run_json("--glob", "other.json", *targets)
                self.assertEqual((rc, doc["verdict"]), (1, "needs-attention"))

    def test_the_name_counts_in_upper_case_too(self):
        # On Windows the default pattern finds this name; elsewhere only --glob does.
        self.write("PACKAGE.JSON", "[]")
        rc, doc = run_json("--glob", "*.JSON", self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (2, "unhealthy", 1))
        self.assertIn("the JSON is not an object", json.dumps(doc))


class StrictTests(TreeTestCase):
    def test_the_finding_that_decides_the_verdict_is_shown(self):
        path = self.write(NAME, ONLY_INFO)
        rc, doc = run_json("--strict", path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertEqual([f["rule"] for f in doc["findings"]], ["PJH-012"])
        self.assertIn("PJH-012", run("--strict", path)[1])

    def test_it_stays_hidden_without_strict(self):
        path = self.write(NAME, ONLY_INFO)
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"], doc["findings"]), (0, "healthy", []))


if __name__ == "__main__":
    unittest.main()
