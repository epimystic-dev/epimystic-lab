"""JSON that is not an object is an error, and unknown says why."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from devcontainercheck.cli import main


NAME = "devcontainer.json"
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
    '{"name": "x"}',
)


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
        self.dir = tempfile.mkdtemp(prefix="devcontainercheck-nothing-")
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
        self.assertIn("nothing was checked: no devcontainer.json was found", out + err)
        self.assertEqual(run("--strict", self.dir)[0], 2)


if __name__ == "__main__":
    unittest.main()
