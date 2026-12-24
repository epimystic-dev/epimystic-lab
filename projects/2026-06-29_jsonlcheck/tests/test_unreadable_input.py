"""Hostile or damaged input is an issue of its line or file, never a traceback."""

from __future__ import annotations

import contextlib
import gzip
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from jsonlcheck import Issue, __main__ as command, check_stream


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def arrays(levels):
    return "[" * levels + "]" * levels


def objects(levels):
    return '{"a":' * levels + "1" + "}" * levels


def issues(text):
    return [(i.line, i.column, i.code) for i in check_stream(io.StringIO(text))]


class NestingDepth(unittest.TestCase):
    def test_256_levels_are_read_and_257_are_reported(self):
        for shape in (arrays, objects):
            self.assertEqual(issues(shape(256) + "\n"), [])
            column = shape(257).index("[" * 257 if shape is arrays else "1")
            column = 257 if shape is arrays else column - len('"a":')
            self.assertEqual(
                issues("1\n" + shape(257) + "\n2\n"), [(2, column, "nesting-depth")]
            )

    def test_the_message_names_the_limit(self):
        (issue,) = check_stream(io.StringIO(arrays(257) + "\n"))
        self.assertEqual(issue.message, "nesting deeper than 256 levels")

    def test_the_lines_after_a_deep_one_are_still_checked(self):
        self.assertEqual(
            issues(arrays(20000) + "\nnope\n"),
            [(1, 257, "nesting-depth"), (2, 1, "parse-error")],
        )

    def test_brackets_inside_strings_do_not_count(self):
        self.assertEqual(issues('{"a": "' + "[{" * 300 + '\\"[["}\n'), [])

    def test_closed_brackets_do_not_count(self):
        self.assertEqual(issues("[" + ",".join(["[]"] * 300) + "]\n"), [])

    def test_a_recursion_error_gives_the_same_message(self):
        with mock.patch("jsonlcheck.core.json.loads", side_effect=RecursionError):
            (issue,) = check_stream(io.StringIO("{}\n"))
        self.assertEqual(
            (issue.code, issue.message),
            ("nesting-depth", "nesting deeper than 256 levels"),
        )


class LongNumber(unittest.TestCase):
    def test_a_number_that_python_refuses_is_a_parse_error(self):
        text = '{"a": %s, "b": 1}\n{"a": 1, "a": 2}\n' % ("9" * 5000)
        codes = [i.code for i in check_stream(io.StringIO(text))]
        if codes[0] == "duplicate-key":  # this Python has no limit for digits
            self.assertEqual(codes, ["duplicate-key"])
        else:
            self.assertEqual(codes, ["parse-error", "duplicate-key"])


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="jsonlcheck_unreadable_")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def check_beside_a_bad_file(self, path, code):
        """The damaged file is reported, and the file after it is still read."""
        other = self.write("other.jsonl", b"nope\n")
        p = subprocess.run(
            [sys.executable, "-m", "jsonlcheck", path, other],
            capture_output=True, text=True, timeout=60,
            env=dict(os.environ, PYTHONPATH=PROJECT_ROOT),
        )
        self.assertNotIn("Traceback", p.stdout + p.stderr)
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn(code, p.stderr)
        self.assertIn("other.jsonl:1:1: error: [parse-error]", p.stderr)

    def test_deep_nesting(self):
        path = self.write("deep.jsonl", objects(20000).encode("ascii") + b"\n")
        self.check_beside_a_bad_file(path, "[nesting-depth]")

    def test_gzip_data_that_is_damaged_in_the_middle(self):
        rows = b"".join(b'{"id": %d}\n' % i for i in range(5000))
        data = bytearray(gzip.compress(rows, mtime=0))
        # A deflate block of the reserved type 3 right after the header.
        data[10] = 0xFF
        path = self.write("damaged.jsonl.gz", bytes(data))
        self.check_beside_a_bad_file(path, "[read-error]")


class OneFile(unittest.TestCase):
    def run_failing(self, error):
        """Check two files; the check of the first one raises error."""
        def check(path, *, options=None):
            if path == "first.jsonl":
                raise error
            yield Issue(line=7, column=None, code="blank-line", message="x")

        err = io.StringIO()
        with mock.patch.object(command, "check_path", check), contextlib.redirect_stderr(err):
            rc = command.main(["first.jsonl", "second.jsonl"])
        return rc, err.getvalue().splitlines()

    def test_the_other_files_are_still_checked(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        for error, reason in ((RecursionError("too deep"), "RecursionError: too deep"),
                              (ValueError("x\ny"), "ValueError: x\\ny"),
                              (Unprintable(), "Unprintable: (no message)")):
            with self.subTest(error=reason):
                self.assertEqual(self.run_failing(error), (1, [
                    "first.jsonl:0: error: [read-error] cannot check file: " + reason,
                    "second.jsonl:7: error: [blank-line] x",
                ]))

    def test_an_interrupt_ends_the_run(self):
        for error in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    self.run_failing(error)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
