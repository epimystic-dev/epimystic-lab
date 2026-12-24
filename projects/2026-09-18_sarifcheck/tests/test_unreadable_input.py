"""Hostile or damaged files are errors with exit code 2, never a traceback."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from sarifcheck.limits import LimitError, load_limits_file
from sarifcheck.parse import load_json_document

from tests.support import example


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def arrays(levels):
    return "[" * levels + "]" * levels


def objects(levels):
    return '{"a":' * levels + "1" + "}" * levels


class NestingDepth(unittest.TestCase):
    def test_256_levels_are_read_and_257_are_refused(self):
        for shape, column in ((arrays, 257), (objects, 256 * 5 + 1)):
            doc, error, _ = load_json_document(shape(256))
            self.assertIsNotNone(doc)
            self.assertIsNone(error)
            doc, error, _ = load_json_document("\n" + shape(257))
            self.assertIsNone(doc)
            self.assertEqual(
                error, "nesting deeper than 256 levels at line 2 column " + str(column)
            )

    def test_brackets_inside_strings_do_not_count(self):
        text = '{"a": "' + "[{" * 300 + '\\"[["}'
        self.assertIsNone(load_json_document(text)[1])

    def test_a_recursion_error_gives_the_same_message(self):
        with mock.patch("sarifcheck.parse.json.loads", side_effect=RecursionError):
            doc, error, _ = load_json_document("{}")
        self.assertIsNone(doc)
        self.assertEqual(error, "nesting deeper than 256 levels")


class Files(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="sarifcheck_unreadable_")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_a_hostile_file_beside_a_weak_one(self):
        with open(example("weak_results.sarif"), "rb") as f:
            self.write("weak.sarif", f.read())
        cases = {
            "deep.sarif": (objects(20000).encode("ascii"), "nesting deeper than 256 levels"),
            "latin1.sarif": (b'{"runs": [], "x": "caf\xe9"}', "not valid UTF-8"),
        }
        for name, (data, message) in cases.items():
            path = self.write(name, data)
            p = subprocess.run(
                [sys.executable, "-m", "sarifcheck", "--json", self.dir],
                capture_output=True, text=True, timeout=60,
                env=dict(os.environ, PYTHONPATH=PROJECT_ROOT),
            )
            os.remove(path)
            self.assertNotIn("Traceback", p.stdout + p.stderr)
            self.assertEqual(p.returncode, 2, name)
            doc = json.loads(p.stdout)
            self.assertEqual({os.path.basename(f["path"]) for f in doc["findings"]}, {"weak.sarif"})
            (error,) = doc["errors"]
            self.assertIn(name, error)
            self.assertIn(message, error)

    def test_a_deeply_nested_limits_file_is_a_limit_error(self):
        path = self.write("limits.json", objects(20000).encode("ascii"))
        with self.assertRaisesRegex(LimitError, "nesting deeper than 256 levels"):
            load_limits_file(path)
        path = self.write("limits.json", b"{}")
        with mock.patch("json.loads", side_effect=RecursionError("too deep")):
            self.assertRaises(LimitError, load_limits_file, path)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
