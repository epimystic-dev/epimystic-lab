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

from delegcheck import scanner
from delegcheck.cli import main


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(PROJECT_ROOT, "examples")
NAME = "agent.json"
# One finding of rule DEL-001. The word in the note takes the byte under test.
WEAK = '{"note": "caf\u00e9", "credentials": [{"name": "root", "type": "bearer", "scope": "*"}]}'
TOO_DEEP = "nesting deeper than 256 levels"
# A file of this kind in which there is nothing to find.
EMPTY = '{"delegations": []}'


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
        self.dir = tempfile.mkdtemp(prefix="delegcheck-unreadable-")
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
        for value in (arrays(255), objects(255)):
            text = '{"delegations": [], "a": ' + value + "}"
            with self.subTest(value=value[:6]):
                rc, doc = run_json(self.write(NAME, text))
                self.assertEqual((rc, doc["verdict"]), (0, "healthy"))

    def test_257_levels_are_refused(self):
        self.assert_unreadable(self.write(NAME, arrays(257)),
                               TOO_DEEP + " at line 1 column 257")
        self.assert_unreadable(self.write(NAME, "\n" + objects(257)),
                               TOO_DEEP + " at line 2 column 1281")

    def test_brackets_that_are_text_do_not_count(self):
        for text in ('{"delegations": [], "a": "' + "[" * 300 + '"}',
                     '{"delegations": [], "a": "\\"' + "{" * 300 + '"}',
                     "// " + "[" * 300 + "\n" + EMPTY,
                     "/* " + "[" * 300 + " */ " + EMPTY):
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
        self.assertIn("DEL-001", [f["rule_id"] for f in doc["findings"]])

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
        self.assertIn((weak, "DEL-001"),
                      [(f["path"], f["rule_id"]) for f in doc["findings"]])

    def test_a_byte_order_mark_is_dropped(self):
        with open(os.path.join(EXAMPLES, "healthy_delegation.json"), "rb") as f:
            path = self.write(NAME, b"\xef\xbb\xbf" + f.read())
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (0, "healthy", []))


class FolderTests(TreeTestCase):
    def test_an_unrelated_file_that_is_not_utf_8_is_counted(self):
        self.write("a.json", EMPTY)
        path = self.write("tsconfig.json", b'{"note": "caf\xe9"}')
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (0, "healthy", []))
        self.assertEqual(doc["unparsed"], [path])
        self.assertEqual(run("--strict", self.dir)[0], 2)

    def test_a_relevant_key_is_seen_in_utf_16(self):
        self.write("a.json", EMPTY)
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                self.write("other.json", WEAK.encode(encoding))
                rc, doc = run_json(self.dir)
                self.assertEqual((rc, doc["verdict"], len(doc["errors"])), (2, "unhealthy", 1))


    def test_a_file_that_is_nested_too_deeply_is_always_an_error(self):
        # The keys of this config are not among those that mark a broken file
        # as relevant, and the last text has none at all.
        self.write("a.json", EMPTY)
        weak = '{"credential": {"name": "root", "type": "bearer", "scope": "*"}, "x": '
        cases = {
            "agent.json": weak + arrays(256) + "}",
            "latin-1.json": (weak + arrays(256) + "}").encode("latin-1") + b" // caf\xe9",
            "lines.jsonl": "{}\n" + weak + arrays(256) + "}\n",
            "plain.json": arrays(257),
            "comment.json": "/* \0 */" + arrays(257),
        }
        for name, data in cases.items():
            with self.subTest(name=name):
                path = self.write("sub/" + name, data)
                rc, doc = run_json(self.dir)
                self.assertEqual((rc, doc["verdict"], doc["unparsed"]), (2, "unhealthy", []))
                self.assertEqual(len(doc["errors"]), 1)
                self.assertIn(TOO_DEEP, doc["errors"][0])
                os.remove(path)

    def test_brackets_in_unrelated_utf_16_are_not_nesting(self):
        # Read byte by byte, U+5C0F ends in a backslash and U+5B89 in "[".
        self.write("a.json", EMPTY)
        text = '{"a": "\u5c0f", "b": "' + "\u5b89" * 300 + '"}'
        for name in ("strings.json", "strings.jsonl"):
            with self.subTest(name=name):
                path = self.write(name, text.encode("utf-16"))
                rc, doc = run_json(self.dir)
                self.assertEqual((rc, doc["errors"], doc["unparsed"]), (0, [], [path]))
                self.assertIn("NUL character", run("--strict", self.dir)[1])
                os.remove(path)


class JsonLinesTests(TreeTestCase):
    def test_a_line_that_is_nested_too_deeply_is_named(self):
        path = self.write("a.jsonl", arrays(256) + "\n" + arrays(257) + "\n")
        self.assert_unreadable(
            path, "invalid JSON on line 2 (line 2: " + TOO_DEEP + " at column 257)")

    def test_a_parser_that_runs_out_of_stack(self):
        path = self.write("a.jsonl", "{}\n")
        with mock.patch("json.loads", side_effect=RecursionError("x")):
            rc, out, _err = run(path)
        self.assertEqual(rc, 2)
        self.assertIn(TOO_DEEP, out)

    def test_a_byte_that_is_not_utf_8(self):
        path = self.write("a.jsonl", b'{"a": 1}\n' + WEAK.encode("latin-1") + b"\nnot json\n")
        rc, doc = run_json(path)
        self.assertEqual((rc, len(doc["errors"])), (2, 1))
        self.assertRegex(doc["errors"][0], r"not valid UTF-8 \(byte \d+\); invalid JSON on line 3 ")
        self.assertIn(("DEL-001", 2), [(f["rule_id"], f["line"]) for f in doc["findings"]])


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
        self.assertEqual(len(doc["errors"]), 1)
        self.assertTrue(doc["errors"][0].startswith(
            "read-error: " + folder + ": cannot list folder: "), doc["errors"])
        self.assertIn("Permission denied", doc["errors"][0])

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
        real = scanner.run_rules

        def judge(*args, **kwargs):
            if bad in args:
                raise error
            return real(*args, **kwargs)

        with mock.patch.object(scanner, "run_rules", judge):
            return run_json(self.dir)

    def test_the_other_files_are_still_judged(self):
        bad, good = self.write("a/" + NAME, WEAK), self.write("b/" + NAME, WEAK)
        for error, reason in ((RecursionError("too deep"), "RecursionError: too deep"),
                              (ValueError("x\ny"), "ValueError: x\\ny"),
                              (Unprintable(), "Unprintable: (no message)")):
            with self.subTest(error=reason):
                rc, doc = self.run_with(bad, error)
                self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                self.assertEqual(doc["errors"],
                                 ["read-error: " + bad + ": cannot check file: " + reason])
                self.assertIn((good, "DEL-001"),
                              [(f["path"], f["rule_id"]) for f in doc["findings"]])

    def test_an_interrupt_ends_the_run(self):
        bad = self.write(NAME, WEAK)
        for error in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    self.run_with(bad, error)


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
                p = subprocess.run([sys.executable, "-m", "delegcheck", self.write(NAME, data)],
                                   capture_output=True, text=True, env=env, timeout=60)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn("Traceback", p.stdout + p.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
