"""Damaged or hostile input is reported with exit code 2, never as a traceback."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from agentmemcheck import scanner
from agentmemcheck.cli import main


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(PROJECT_ROOT, "examples")
NAME = "store.json"
# One finding of rule AMC-002. The word in the note takes the byte under test.
WEAK = '{"memories": [{"id": "a", "content": "one caf\u00e9"}]}'
TOO_DEEP = "nesting deeper than 256 levels"
# A file of this kind in which there is nothing to find.
EMPTY = '{"memories": []}'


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
        self.dir = tempfile.mkdtemp(prefix="agentmemcheck-unreadable-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def assert_unreadable(self, path, message):
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertEqual([(f["rule_id"], f["severity"]) for f in doc["findings"]],
                         [("AMC-000", "HIGH")])
        self.assertIn(message, doc["findings"][0]["message"])


class NestingTests(TreeTestCase):
    def test_256_levels_are_read(self):
        for value in (arrays(255), objects(255)):
            text = '{"memories": [], "a": ' + value + "}"
            with self.subTest(value=value[:6]):
                rc, doc = run_json(self.write(NAME, text))
                self.assertEqual((rc, doc["verdict"]), (0, "healthy"))

    def test_257_levels_are_refused(self):
        self.assert_unreadable(self.write(NAME, arrays(257)),
                               TOO_DEEP + " at line 1 column 257")
        self.assert_unreadable(self.write(NAME, "\n" + objects(257)),
                               TOO_DEEP + " at line 2 column 1281")

    def test_brackets_that_are_text_do_not_count(self):
        for text in ('{"memories": [], "a": "' + "[" * 300 + '"}',
                     '{"memories": [], "a": "\\"' + "{" * 300 + '"}'):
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
    def test_a_byte_that_is_not_utf_8(self):
        path = self.write(NAME, WEAK.encode("latin-1"))
        self.assert_unreadable(path, "cannot read file: 'utf-8' codec can't decode byte 0xe9")

    def test_utf_16(self):
        path = self.write(NAME, WEAK.encode("utf-16"))
        self.assert_unreadable(path, "cannot read file: ")

    def test_the_other_files_of_a_folder_are_still_read(self):
        self.write("a/" + NAME, WEAK.encode("latin-1"))
        self.write("b/" + NAME, WEAK)
        rc, doc = run_json(self.dir)
        self.assertEqual(rc, 2)
        found = {(os.path.basename(os.path.dirname(f["path"])), f["rule_id"])
                 for f in doc["findings"]}
        self.assertIn(("a", "AMC-000"), found)
        self.assertIn(("b", "AMC-002"), found)


class ByteOrderMarkTests(TreeTestCase):
    def test_one_byte_order_mark_is_dropped(self):
        with open(os.path.join(EXAMPLES, "healthy_memstore.json"), "rb") as f:
            data = f.read()
        path = self.write(NAME, b"\xef\xbb\xbf" + data)
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"], doc["findings"]), (0, "healthy", []))
        self.assert_unreadable(self.write(NAME, b"\xef\xbb\xbf" * 2 + data), "invalid JSON")

    def test_the_mark_inside_a_value_is_still_a_hidden_character(self):
        path = self.write(NAME, "\uFEFF" + WEAK.replace("caf\u00e9", "caf\uFEFFe"))
        _rc, doc = run_json(path)
        self.assertIn("AMC-001", [f["rule_id"] for f in doc["findings"]])


class JsonLinesTests(TreeTestCase):
    def test_a_line_that_is_nested_too_deeply(self):
        path = self.write("a.jsonl", objects(256) + "\n" + objects(257) + "\n")
        self.assert_unreadable(path, TOO_DEEP + " at line 2 column 1281")

    def test_one_byte_order_mark_is_dropped(self):
        path = self.write("a.jsonl", "\uFEFF" + objects(1) + "\n" + objects(1) + "\n")
        _rc, doc = run_json(path)
        self.assertEqual(doc["entries_scanned"], 2)
        self.assertNotIn("AMC-000", [f["rule_id"] for f in doc["findings"]])


def refusing(folder, real):
    """os.scandir() or os.listdir() that is not allowed to list one folder."""
    def listing(path="."):
        if os.path.abspath(path) == os.path.abspath(folder):
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return real(path)
    return listing


class LockedFolderTests(TreeTestCase):
    # Permissions work differently on Windows and are ignored for root.
    def run_locked(self, folder, *args):
        with mock.patch("os.scandir", refusing(folder, os.scandir)), \
                mock.patch("os.listdir", refusing(folder, os.listdir)):
            return run_json(*args)

    def assert_reported(self, folder, doc):
        found = [(f["path"], f["rule_id"], f["severity"]) for f in doc["findings"]]
        self.assertEqual(found, [(folder, "AMC-000", "HIGH")])
        message = doc["findings"][0]["message"]
        self.assertTrue(message.startswith("cannot list folder: "), message)
        self.assertIn("Permission denied", message)

    def test_a_folder_below_the_named_one(self):
        self.write("a/" + NAME, EMPTY)
        self.write("locked/" + NAME, EMPTY)
        locked = os.path.join(self.dir, "locked")
        self.assertEqual(run_json(self.dir)[0], 0)
        rc, doc = self.run_locked(locked, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (2, "unhealthy", 1))
        self.assert_reported(locked, doc)

    def test_the_named_folder(self):
        self.write(NAME, "{}")
        rc, doc = self.run_locked(self.dir, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (2, "unhealthy", 0))
        self.assert_reported(self.dir, doc)


class Unprintable(Exception):
    def __str__(self):
        raise RuntimeError("no text")


class OneFileTests(TreeTestCase):
    def run_with(self, bad, error):
        """Scan the folder; judging the file bad raises error."""
        real = scanner.run_all

        def judge(*args, **kwargs):
            if bad in args:
                raise error
            return real(*args, **kwargs)

        with mock.patch.object(scanner, "run_all", judge):
            return run_json(self.dir)

    def test_the_other_files_are_still_judged(self):
        bad, good = self.write("a/" + NAME, WEAK), self.write("b/" + NAME, WEAK)
        for error, reason in ((RecursionError("too deep"), "RecursionError: too deep"),
                              (ValueError("x\ny"), "ValueError: x\\ny"),
                              (Unprintable(), "Unprintable: (no message)")):
            with self.subTest(error=reason):
                rc, doc = self.run_with(bad, error)
                self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                self.assertEqual([(f["path"], f["message"]) for f in doc["findings"]
                                  if f["rule_id"] == "AMC-000"],
                                 [(bad, "cannot check file: " + reason)])
                self.assertIn((good, "AMC-002"),
                              [(f["path"], f["rule_id"]) for f in doc["findings"]])

    def test_an_interrupt_ends_the_run(self):
        bad = self.write(NAME, WEAK)
        for error in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    self.run_with(bad, error)


class SurrogateTests(TreeTestCase):
    def test_half_a_surrogate_pair_is_counted_as_three_bytes(self):
        path = self.write(NAME, '{"memories": [{"id": "a", "content": "\\ud83d"}]}')
        for option in ("--strict", "--include-info"):
            for cap, oversized in (("3", True), ("4", False)):
                with self.subTest(option=option, cap=cap):
                    _rc, doc = run_json(option, "--oversize-cap", cap, path)
                    rules = [f["rule_id"] for f in doc["findings"]]
                    self.assertNotIn("AMC-000", rules)
                    self.assertEqual("AMC-011" in rules, oversized)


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
                p = subprocess.run([sys.executable, "-m", "agentmemcheck", self.write(NAME, data)],
                                   capture_output=True, text=True, env=env, timeout=60)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn("Traceback", p.stdout + p.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
