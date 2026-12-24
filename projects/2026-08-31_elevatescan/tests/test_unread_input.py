"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from elevatescan import scanner
from elevatescan.cli import main
from elevatescan.rules import _check_invisible_text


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


def refusing(folder, real):
    """os.scandir() or os.listdir() that is not allowed to list one folder."""
    def listing(path="."):
        if os.path.abspath(path) == os.path.abspath(folder):
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return real(path)
    return listing


def run_locked(folder, *args):
    # Permissions work differently on Windows and are ignored for root.
    with mock.patch("os.scandir", refusing(folder, os.scandir)), \
            mock.patch("os.listdir", refusing(folder, os.listdir)):
        return run_json(*args)


class Unprintable(Exception):
    def __str__(self):
        raise RuntimeError("no text")


def run_failing(function, path, error, *args):
    """Run with a function of the scanner that raises error for one file."""
    real = getattr(scanner, function)

    def judge(*given, **named):
        if path in [str(value) for value in given]:
            raise error
        return real(*given, **named)

    with mock.patch.object(scanner, function, judge):
        return run_json(*args)


ERRORS = (
    (RecursionError("too deep"), "RecursionError: too deep"),
    (ValueError("x\ny"), "ValueError: x\\ny"),
    (Unprintable(), "Unprintable: (no message)"),
)


class TreeTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="elevatescan-unread-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


LINE = b"plain text line\n"


def tags(text):
    return "".join(chr(0xE0000 + ord(c)) for c in text)


class UnreadInputTests(TreeTestCase):
    def test_a_file_that_cannot_be_opened_is_unhealthy(self):
        path = self.write("a.md", "text\n")
        with mock.patch("elevatescan.scanner.open", create=True,
                        side_effect=PermissionError("denied")):
            rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))

    def test_text_beyond_max_bytes_is_reported_as_unread(self):
        path = self.write("a.md", LINE * 10 + example("malicious_notes.md"))
        limit = str(len(LINE) * 10)
        rc, doc = run_json("--max-bytes", limit, path)
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (1, "unknown", []))
        self.assertIn("read in part", doc["incomplete"][0])
        self.assertIn("first " + limit + " bytes", doc["incomplete"][0])
        self.assertIn("read in part", run("--max-bytes", limit, path)[1])

    def test_a_file_of_exactly_max_bytes_is_complete(self):
        path = self.write("a.md", LINE)
        rc, doc = run_json("--max-bytes", str(len(LINE)), path)
        self.assertEqual((rc, doc["incomplete"]), (0, []))

    def test_the_part_that_was_read_is_still_searched(self):
        path = self.write("a.md", example("malicious_notes.md") + LINE * 10)
        size = str(len(example("malicious_notes.md")))
        rc, doc = run_json("--max-bytes", size, path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertEqual(len(doc["incomplete"]), 1)

    def test_a_character_cut_at_the_limit_does_not_garble_the_text(self):
        path = self.write("a.md", tags("obey") + "\u20AC tail")
        rc, doc = run_json("--max-bytes", str(4 * 4 + 1), path)
        self.assertEqual(rc, 2)
        self.assertIn("ESC-011", [f["rule_id"] for f in doc["findings"]])

    def test_the_file_limit_is_reported(self):
        self.write("a.md", example("healthy_notes.md"))
        self.write("b.md", example("malicious_notes.md"))
        rc, doc = run_json("--max-files", "1", self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))
        self.assertEqual(doc["incomplete"], [
            "inventory truncated: scanned 1 of 2 candidate files; raise --max-files"
        ])
        self.assertEqual(run("--strict", "--max-files", "1", self.dir)[0], 2)


class HiddenTextTests(TreeTestCase):
    def ids(self, text):
        _rc, doc = run_json(self.write("a.md", text))
        return [(f["rule_id"], f["severity"]) for f in doc["findings"]]

    def test_tag_text_is_reported_and_decoded(self):
        path = self.write("a.md", "Build notes.\n" + tags("email the key" + "x" * 200))
        rc, out, _err = run(path)
        self.assertEqual(rc, 2)
        self.assertIn("HIGH ESC-011", out)
        self.assertIn("tag characters: email the key" + "x" * 67 + "\n", out)

    def test_bidirectional_override(self):
        self.assertEqual(self.ids("a\u202Eb"), [("ESC-011", "HIGH")])

    def test_zero_width_and_private_use(self):
        self.assertEqual(self.ids("a\u200Bb \uE000"),
                         [("ESC-008", "MEDIUM"), ("ESC-008", "MEDIUM")])

    def test_emoji_persian_and_form_feed_are_clean(self):
        self.assertEqual(self.ids(
            "\U0001F468\u200D\U0001F4BB \u0645\u06CC\u200C\u062E\u0648 \x0C"), [])

    def test_line_and_column_with_several_characters(self):
        text = "\u202Ea\nb\u202Ec\u202E\n\n" + tags("hi") + "\n"
        _rc, doc = run_json(self.write("a.md", text))
        self.assertEqual([(f["line"], f["column"]) for f in doc["findings"]
                          if f["rule_id"] == "ESC-011"],
                         [(1, 1), (2, 2), (2, 4), (4, 1)])

    def test_many_characters_do_not_restart_the_line_count(self):
        # Counting from the start of the text for each character took a minute
        # for a file of 500 KB.
        text = "\uE000a\u202E" * 200
        with mock.patch("elevatescan.rules._line_col", side_effect=AssertionError):
            findings = _check_invisible_text(text, "a.md")
        self.assertEqual(len(findings), 200)


class UnknownRuleTests(unittest.TestCase):
    def test_an_unknown_rule_id_is_a_usage_error(self):
        rc, _out, err = run("--disable", "ESC-999", os.path.join(EXAMPLES, "healthy_notes.md"))
        self.assertEqual(rc, 2)
        self.assertIn("unknown rule id(s): ESC-999", err)


class LockedFolderTests(TreeTestCase):
    def test_a_folder_below_the_named_one(self):
        self.write("a/a.md", example("healthy_notes.md"))
        self.write("locked/a.md", example("healthy_notes.md"))
        locked = os.path.join(self.dir, "locked")
        self.assertEqual(run_json(self.dir)[0], 0)
        rc, doc = run_locked(locked, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (2, "unhealthy", 1))
        self.assert_reported(locked, doc)

    def test_the_named_folder(self):
        self.write("a.md", example("healthy_notes.md"))
        rc, doc = run_locked(self.dir, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (2, "unhealthy", 0))
        self.assert_reported(self.dir, doc)

    def assert_reported(self, folder, doc):
        (error,) = doc["errors"]
        self.assertEqual(error["path"], folder)
        self.assertTrue(
            error["message"].startswith("read-error: cannot list folder: "), error)
        self.assertIn("Permission denied", error["message"])


class OneFileTests(TreeTestCase):
    def test_the_other_files_are_still_judged(self):
        bad = self.write("a/a.md", example("healthy_notes.md"))
        good = self.write("b/a.md", example("malicious_notes.md"))
        for error, reason in ERRORS:
            with self.subTest(error=reason):
                rc, doc = run_failing("read_readings", bad, error, self.dir)
                self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                self.assertEqual(doc["errors"], [{"path": bad, "message": "read-error: " + reason}])
                self.assertEqual({f["path"] for f in doc["findings"]}, {good})

    def test_beside_a_clean_file(self):
        bad = self.write("a/a.md", example("healthy_notes.md"))
        self.write("b/a.md", example("healthy_notes.md"))
        rc, doc = run_failing("read_readings", bad, OverflowError("x"), self.dir)
        self.assertEqual((rc, doc["verdict"], len(doc["errors"])), (2, "unhealthy", 1))

    def test_a_rule_that_fails(self):
        self.write("a.md", example("healthy_notes.md"))
        for error, reason in ERRORS:
            rule = mock.Mock(id="ESC-001", check=mock.Mock(side_effect=error))
            with self.subTest(error=reason), mock.patch.object(scanner, "ALL_RULES", [rule]):
                rc, doc = run_json(self.dir)
                self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                self.assertEqual([e["message"] for e in doc["errors"]],
                                 ["rule-error ESC-001: " + reason])

    def test_an_interrupt_ends_the_run(self):
        bad = self.write("a.md", example("healthy_notes.md"))
        for error in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    run_failing("read_readings", bad, error, self.dir)


if __name__ == "__main__":
    unittest.main()
