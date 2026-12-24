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

from sarifcheck import scanner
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


class LockedFolderTests(TreeTestCase):
    def test_a_folder_below_the_named_one(self):
        self.write("a/a.sarif", example("healthy_results.sarif"))
        self.write("locked/a.sarif", example("healthy_results.sarif"))
        locked = os.path.join(self.dir, "locked")
        self.assertEqual(run_json(self.dir)[0], 0)
        rc, doc = run_locked(locked, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (2, "unknown", 1))
        self.assert_reported(locked, doc)

    def test_the_named_folder(self):
        self.write("a.sarif", example("healthy_results.sarif"))
        rc, doc = run_locked(self.dir, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (2, "unknown", 0))
        self.assert_reported(self.dir, doc)

    def assert_reported(self, folder, doc):
        (error,) = doc["errors"]
        self.assertTrue(error.startswith(
            "read-error: " + folder + ": cannot list folder: "), error)
        self.assertIn("Permission denied", error)


class OneFileTests(TreeTestCase):
    def test_the_other_files_are_still_judged(self):
        bad = self.write("a/a.sarif", example("healthy_results.sarif"))
        good = self.write("b/a.sarif", example("weak_results.sarif"))
        for error, reason in ERRORS:
            with self.subTest(error=reason):
                rc, doc = run_failing("scan_file", bad, error, self.dir)
                self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                self.assertEqual(doc["errors"], ["read-error: " + bad + ": cannot check file: " + reason])
                self.assertEqual({f["path"] for f in doc["findings"]}, {good})

    def test_beside_a_clean_file(self):
        bad = self.write("a/a.sarif", example("healthy_results.sarif"))
        self.write("b/a.sarif", example("healthy_results.sarif"))
        rc, doc = run_failing("scan_file", bad, OverflowError("x"), self.dir)
        self.assertEqual((rc, doc["verdict"], len(doc["errors"])), (2, "unknown", 1))

    def test_an_interrupt_ends_the_run(self):
        bad = self.write("a.sarif", example("healthy_results.sarif"))
        for error in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    run_failing("scan_file", bad, error, self.dir)


if __name__ == "__main__":
    unittest.main()
