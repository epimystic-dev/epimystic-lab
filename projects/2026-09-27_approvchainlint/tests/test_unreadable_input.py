"""Damaged or hostile input is reported with exit code 2, never as a traceback."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from approvchainlint.cli import main


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(PROJECT_ROOT, "examples")
NAME = "settings.json"
# One finding of rule AC-001. The word in the note takes the byte under test.
WEAK = '{"note": "caf\u00e9", "permissions": {"allow": ["Bash(*)"]}}'
TOO_DEEP = "nesting deeper than 256 levels"


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(list(args))
    return rc, out.getvalue(), err.getvalue()


def run_json(*args):
    rc, out, _err = run("--json", *args)
    return rc, json.loads(out)


def arrays(levels):
    return "[" * levels + "]" * levels


def objects(levels):
    return '{"a":' * levels + "1" + "}" * levels


class TreeTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="approvchainlint-unreadable-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def assert_unreadable(self, path, message):
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"], doc["findings"]), (2, "unhealthy", []))
        self.assertIn(message, " ".join(doc["errors"]))


class NestingTests(TreeTestCase):
    def test_256_levels_are_read(self):
        for text in (arrays(256), objects(256)):
            with self.subTest(text=text[:6]):
                rc, doc = run_json(self.write(NAME, text))
                self.assertEqual((rc, doc["verdict"]), (0, "healthy"))

    def test_257_levels_are_refused(self):
        self.assert_unreadable(self.write(NAME, arrays(257)),
                               TOO_DEEP + " at line 1 column 257")
        self.assert_unreadable(self.write(NAME, "\n" + objects(257)),
                               TOO_DEEP + " at line 2 column 1281")

    def test_brackets_that_are_text_do_not_count(self):
        for text in ('{"a": "' + "[" * 300 + '"}',
                     '{"a": "\\"' + "{" * 300 + '"}',
                     "// " + "[" * 300 + "\n{}",
                     "/* " + "[" * 300 + " */ {}"):
            with self.subTest(text=text[:12]):
                self.assertEqual(run(self.write(NAME, text))[0], 0)

    def test_a_parser_that_runs_out_of_stack(self):
        path = self.write(NAME, "{}")
        with mock.patch("json.loads", side_effect=RecursionError("x")):
            rc, out, err = run(path)
        self.assertEqual(rc, 2)
        self.assertIn(TOO_DEEP, out + err)

    def test_a_value_that_python_refuses_to_convert(self):
        # An integer with thousands of digits, on a Python that limits them.
        path = self.write(NAME, "{}")
        with mock.patch("json.loads", side_effect=ValueError("too many digits")):
            rc, out, err = run(path)
        self.assertEqual(rc, 2)
        self.assertIn("too many digits", out + err)


class EncodingTests(TreeTestCase):
    def test_a_byte_that_is_not_utf_8_is_an_error_and_the_rules_still_run(self):
        path = self.write(NAME, WEAK.encode("latin-1"))
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"], len(doc["errors"])), (2, "unhealthy", 1))
        self.assertIn("not valid UTF-8 (byte %d)" % WEAK.index("\u00e9"), doc["errors"][0])
        self.assertIn("AC-001", [f["rule"] for f in doc["findings"]])

    def test_utf_16(self):
        path = self.write(NAME, WEAK.encode("utf-16"))
        self.assert_unreadable(path, "not valid UTF-8 (byte 0)")

    def test_one_byte_in_a_clean_file(self):
        path = self.write(NAME, b'{"note": "caf\xe9"}')
        self.assert_unreadable(path, "not valid UTF-8 (byte 13)")

    def test_the_other_files_of_a_folder_are_still_read(self):
        bad = self.write("a/" + NAME, WEAK.encode("latin-1"))
        weak = self.write("b/" + NAME, WEAK)
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, len(doc["errors"])), (2, 1))
        self.assertIn(bad, doc["errors"][0])
        self.assertIn((weak, "AC-001"),
                      [(f["path"], f["rule"]) for f in doc["findings"]])

    def test_a_byte_order_mark_is_dropped(self):
        with open(os.path.join(EXAMPLES, "healthy_config.json"), "rb") as f:
            path = self.write(NAME, b"\xef\xbb\xbf" + f.read())
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (0, "healthy", []))


class CommandLineTests(TreeTestCase):
    def test_no_traceback(self):
        env = dict(os.environ, PYTHONPATH=PROJECT_ROOT)
        cases = {
            "latin-1": WEAK.encode("latin-1"),
            "utf-16": WEAK.encode("utf-16"),
            "deep": arrays(20000).encode("ascii"),
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                p = subprocess.run([sys.executable, "-m", "approvchainlint", self.write(NAME, data)],
                                   capture_output=True, text=True, env=env, timeout=60)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn("Traceback", p.stdout + p.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
