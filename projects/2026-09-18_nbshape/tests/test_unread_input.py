"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import ast
import contextlib
import errno
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from nbshape import scanner
from nbshape.cli import main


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
        self.dir = tempfile.mkdtemp(prefix="nbshape-unread-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


class UnreadInputTests(TreeTestCase):
    def test_a_merge_marker_beside_a_clean_notebook(self):
        self.write("a.ipynb", example("healthy_notebook.ipynb"))
        lines = example("weak_notebook.ipynb").split(b"\n")
        lines.insert(19, b"<<<<<<< HEAD")
        self.write("b.ipynb", b"\n".join(lines))
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_unknown"]), (1, "unknown", 1))
        self.assertEqual(run("--strict", self.dir)[0], 2)

    def test_the_file_limit_is_reported(self):
        self.write("a.ipynb", example("healthy_notebook.ipynb"))
        self.write("b.ipynb", example("weak_notebook.ipynb"))
        rc, doc = run_json("--max-files", "1", self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))
        self.assertEqual(doc["incomplete"], [
            "inventory truncated: scanned 1 of 2 candidate files; raise --max-files"
        ])
        self.assertEqual(run("--strict", "--max-files", "1", self.dir)[0], 2)
        self.assertIn("incomplete: inventory truncated",
                      run("--max-files", "1", self.dir)[2])

    def test_a_worse_verdict_stays(self):
        self.write("a.ipynb", example("weak_notebook.ipynb"))
        self.write("b.ipynb", example("healthy_notebook.ipynb"))
        self.assertEqual(run("--max-files", "1", self.dir)[0], 2)


class LockedFolderTests(TreeTestCase):
    def test_a_folder_below_the_named_one(self):
        self.write("a/a.ipynb", example("healthy_notebook.ipynb"))
        self.write("locked/a.ipynb", example("healthy_notebook.ipynb"))
        locked = os.path.join(self.dir, "locked")
        self.assertEqual(run_json(self.dir)[0], 0)
        rc, doc = run_locked(locked, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (1, "unknown", 1))
        self.assert_reported(locked, doc)

    def test_the_named_folder(self):
        self.write("a.ipynb", example("healthy_notebook.ipynb"))
        rc, doc = run_locked(self.dir, self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (1, "unknown", 0))
        self.assert_reported(self.dir, doc)

    def assert_reported(self, folder, doc):
        (error,) = doc["errors"]
        self.assertTrue(error.startswith(
            "read-error: " + folder + ": cannot list folder: "), error)
        self.assertIn("Permission denied", error)


class OneFileTests(TreeTestCase):
    def test_the_other_files_are_still_judged(self):
        bad = self.write("a/a.ipynb", example("healthy_notebook.ipynb"))
        good = self.write("b/a.ipynb", example("weak_notebook.ipynb"))
        for error, reason in ERRORS:
            with self.subTest(error=reason):
                rc, doc = run_failing("scan_file", bad, error, self.dir)
                self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
                self.assertEqual(doc["errors"], ["read-error: " + bad + ": cannot check file: " + reason])
                self.assertEqual({f["path"] for f in doc["findings"]}, {good})

    def test_beside_a_clean_file(self):
        bad = self.write("a/a.ipynb", example("healthy_notebook.ipynb"))
        self.write("b/a.ipynb", example("healthy_notebook.ipynb"))
        rc, doc = run_failing("scan_file", bad, OverflowError("x"), self.dir)
        self.assertEqual((rc, doc["verdict"], len(doc["errors"])), (1, "unknown", 1))

    def test_a_rule_that_gives_up_on_nesting(self):
        # Before, the rule was left out and the notebook was healthy.
        path = self.write("a.ipynb", example("healthy_notebook.ipynb"))
        with mock.patch("nbshape.rules._deleted_names", side_effect=RecursionError("too deep")):
            rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"], doc["files_unknown"]), (1, "unknown", 1))
        self.assertEqual(doc["errors"], [
            "read-error: " + path + ": cannot check file: RecursionError: too deep"
        ])

    def test_a_cell_that_the_parser_gives_up_on(self):
        # How deep the parser can go depends on the Python version.
        book = json.loads(example("healthy_notebook.ipynb"))
        code = [i for i, cell in enumerate(book["cells"]) if cell["cell_type"] == "code"][-1]
        book["cells"][code]["source"] = "deep = 1"
        path = self.write("a.ipynb", json.dumps(book))
        self.assertEqual(run_json(path)[0], 0)
        real = ast.parse
        for error, rc, verdict in ((RecursionError("x"), 1, "unknown"),
                                   (MemoryError("x"), 1, "unknown"),
                                   (SyntaxError("x"), 0, "healthy")):
            def parse(source, *args, **kwargs):
                if source == "deep = 1":
                    raise error
                return real(source, *args, **kwargs)

            with self.subTest(error=type(error).__name__), mock.patch("ast.parse", parse):
                found, doc = run_json(path)
                self.assertEqual((found, doc["verdict"], doc["files_scored"]), (rc, verdict, 1))
                self.assertEqual(len(doc["incomplete"]), rc)
                for note in doc["incomplete"]:
                    self.assertTrue(note.startswith(path + ": cell %d checked in part: " % code), note)
                    self.assertIn(type(error).__name__ + ": x", note)

    def test_a_limit_that_python_reports_as_a_syntax_error(self):
        cells = {
            "nested parentheses": "x = " + "[" * 250 + "]" * 250,
            "nested parentheses in an f-string": 'x = f"{' + "(" * 250 + "1" + ")" * 250 + '}"',
            "levels of indentation": "".join(
                " " * i + "if 1:\n" for i in range(120)) + " " * 120 + "pass",
            "levels of an f-string": 'x = f"{1:{2:{3:{4}}}}"',
        }
        # Pythons without this limit read the cell in full.
        if hasattr(sys, "set_int_max_str_digits"):
            self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
            sys.set_int_max_str_digits(4300)
            cells["digits"] = "x = " + "9" * 5000
        book = json.loads(example("healthy_notebook.ipynb"))
        code = [i for i, cell in enumerate(book["cells"]) if cell["cell_type"] == "code"][-1]
        for name, source in cells.items():
            with self.subTest(name):
                book["cells"][code]["source"] = source
                path = self.write("a.ipynb", json.dumps(book))
                rc, doc = run_json(path)
                self.assertEqual((rc, doc["verdict"], doc["files_scored"]), (1, "unknown", 1))
                (note,) = doc["incomplete"]
                self.assertTrue(note.startswith(path + ": cell %d checked in part: " % code), note)
                self.assertIn("SyntaxError: ", note)
                self.assertEqual(run("--strict", path)[0], 2)

    def test_an_interrupt_ends_the_run(self):
        bad = self.write("a.ipynb", example("healthy_notebook.ipynb"))
        for error in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    run_failing("scan_file", bad, error, self.dir)


if __name__ == "__main__":
    unittest.main()
