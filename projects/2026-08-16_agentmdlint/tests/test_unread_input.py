"""Input that was not read, or only in part, never leads to a clean verdict."""

import contextlib
import errno
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from agentmdlint import scanner
from agentmdlint.cli import main


EXAMPLES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"
)


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(["--today", "2026-08-16"] + list(args))
    return rc, out.getvalue()


def run_json(*args):
    rc, out = run("--json", *args)
    return rc, json.loads(out)


def example(name):
    with open(os.path.join(EXAMPLES, name), "rb") as f:
        return f.read()


HEALTHY = example("healthy_AGENTS.md")
WEAK = example("unhealthy_AGENTS.md")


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
        self.dir = tempfile.mkdtemp(prefix="agentmdlint-unread-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def not_read(self, doc):
        return {f["path"]: f["read_error"] for f in doc["files"] if f["read_error"] is not None}


class LockedFolderTests(TreeTestCase):
    def test_a_folder_below_the_named_one(self):
        self.write("AGENTS.md", HEALTHY)
        self.write(".github/other.md", HEALTHY)
        self.assertEqual(run_json(self.dir)[0], 0)
        locked = os.path.join(self.dir, ".github")
        rc, doc = run_locked(locked, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["summary"]["files_scanned"]), (2, "unhealthy", 1))
        (path, reason), = self.not_read(doc).items()
        self.assertEqual(path, locked)
        self.assertTrue(reason.startswith("list_failed: "), reason)
        self.assertIn("Permission denied", reason)

    def test_the_named_folder(self):
        # A file with the usual spelling is found without the list of names.
        self.write("AGENTS.md", HEALTHY)
        rc, doc = run_locked(self.dir, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["summary"]["files_scanned"]), (2, "unhealthy", 1))
        self.assertEqual(list(self.not_read(doc)), [self.dir])

    def test_a_folder_that_does_not_exist_is_no_error(self):
        self.write("AGENTS.md", HEALTHY)
        for files in ("AGENTS.md,no/such/X.md", "AGENTS.md,AGENTS.md/X.md"):
            rc, doc = run_json("--files", files, self.dir)
            self.assertEqual((rc, self.not_read(doc)), (0, {}))


class UnreadFileTests(TreeTestCase):
    def refuse(self, path, function, *args, error=(PermissionError, errno.EACCES, "Permission denied")):
        real = getattr(os, function)

        def refused(given, *more, **named):
            if given == path:
                raise error[0](*error[1:], given)
            return real(given, *more, **named)

        with mock.patch.object(os, function, refused):
            return run_json(*args)

    def test_a_file_that_cannot_be_opened(self):
        self.write("AGENTS.md", HEALTHY)
        path = self.write("CLAUDE.md", HEALTHY)

        def fake_open(given, *args, **kwargs):
            if given == path:
                raise PermissionError(errno.EACCES, "Permission denied", given)
            return open(given, *args, **kwargs)

        with mock.patch.object(scanner, "open", fake_open, create=True):
            rc, doc = run_json(self.dir)
            text = run(self.dir)[1]
        self.assertEqual((rc, doc["verdict"], doc["summary"]["files_scanned"]), (2, "unhealthy", 1))
        self.assertTrue(self.not_read(doc)[path].startswith("read_failed: "))
        self.assertIn("\nnot read: " + path + ": read_failed: ", text)

    def test_a_file_that_the_system_does_not_show(self):
        self.write("AGENTS.md", HEALTHY)
        path = self.write("CLAUDE.md", HEALTHY)
        rc, doc = self.refuse(path, "stat", self.dir)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertTrue(self.not_read(doc)[path].startswith("stat_failed: "))

    def test_a_file_that_is_listed_but_not_found(self):
        # So Windows answers for a path that is too long. A link to nowhere holds nothing.
        self.write("AGENTS.md", HEALTHY)
        path = self.write("CLAUDE.md", WEAK)
        gone = (FileNotFoundError, errno.ENOENT, "No such file or directory")
        is_file = os.path.isfile
        with mock.patch("os.path.isfile", lambda given: given != path and is_file(given)):
            rc, doc = self.refuse(path, "stat", self.dir, error=gone)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertTrue(self.not_read(doc)[path].startswith("stat_failed: "))
        with mock.patch("os.path.isfile", lambda given: given != path and is_file(given)), \
                mock.patch("os.path.islink", lambda given: given == path):
            rc, doc = self.refuse(path, "stat", self.dir, error=gone)
        self.assertEqual((rc, self.not_read(doc)), (0, {}))

    def test_a_file_whose_check_fails(self):
        bad, good = self.write("AGENTS.md", HEALTHY), self.write("CLAUDE.md", WEAK)
        for error, reason in ERRORS:
            with self.subTest(error=reason):
                rc, doc = run_failing("parse_document", bad, error, self.dir)
                self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                self.assertEqual(self.not_read(doc), {bad: "check_failed: " + reason})
                self.assertEqual({f["path"] for f in doc["findings"]}, {good})
        self.write("CLAUDE.md", HEALTHY)
        rc, doc = run_failing("parse_document", bad, OverflowError("x"), self.dir)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        for error in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    run_failing("parse_document", bad, error, self.dir)


class PartOfTheInputTests(TreeTestCase):
    def test_a_file_longer_than_max_bytes(self):
        path = self.write("AGENTS.md", HEALTHY)
        size = str(len(HEALTHY))
        rc, doc = run_json("--max-bytes", size, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["incomplete"]), (0, "healthy", []))
        self.write("AGENTS.md", HEALTHY + b"\n")
        rc, doc = run_json("--max-bytes", size, self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))
        self.assertEqual(doc["incomplete"], [
            path + ": read in part: only the first " + size
            + " bytes were linted; raise --max-bytes"
        ])
        self.assertEqual(run("--strict", "--max-bytes", size, self.dir)[0], 2)
        self.assertIn("\nincomplete: " + path + ": read in part",
                      run("--max-bytes", size, self.dir)[1])

    def test_files_beyond_max_files(self):
        self.write("AGENTS.md", HEALTHY)
        self.write("CLAUDE.md", WEAK)
        rc, doc = run_json("--max-files", "1", self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))
        self.assertEqual(doc["incomplete"], [
            "inventory truncated: scanned 1 of 2 candidate files; raise --max-files"
        ])
        self.assertEqual(run_json("--max-files", "2", self.dir)[1]["incomplete"], [])

    def test_a_worse_verdict_stays(self):
        self.write("AGENTS.md", WEAK)
        self.write("CLAUDE.md", HEALTHY)
        self.assertEqual(run("--max-files", "1", self.dir)[0], 2)


if __name__ == "__main__":
    unittest.main()
