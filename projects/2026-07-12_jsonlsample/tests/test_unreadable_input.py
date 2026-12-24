"""Hostile or damaged lines are parse errors with exit code 2, never a traceback."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from jsonlsample import ParseErrorRecord, iter_jsonl
from jsonlsample.__main__ import run


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def arrays(levels):
    return "[" * levels + "]" * levels


def objects(levels):
    return '{"a":' * levels + "1" + "}" * levels


class NestingDepth(unittest.TestCase):
    def test_256_levels_are_read_and_257_are_an_error_of_that_line(self):
        for shape in (arrays, objects):
            items = list(iter_jsonl([shape(256), shape(257), "3"]))
            self.assertEqual([n for n, _ in items], [1, 2, 3])
            self.assertNotIsInstance(items[0][1], ParseErrorRecord)
            self.assertIsInstance(items[1][1], ParseErrorRecord)
            self.assertIn("nesting deeper than 256 levels", items[1][1].message)
            self.assertEqual(items[2][1], 3)

    def test_brackets_inside_strings_do_not_count(self):
        line = '{"a": "' + "[{" * 300 + '\\"[["}'
        ((_, item),) = iter_jsonl([line])
        self.assertIsInstance(item, dict)

    def test_a_recursion_error_gives_the_same_message(self):
        with mock.patch("json.loads", side_effect=RecursionError):
            ((_, item),) = iter_jsonl(["{}"])
        self.assertEqual(item.message, "nesting deeper than 256 levels")


class UndecodableLines(unittest.TestCase):
    def test_only_the_bad_line_is_an_error(self):
        items = list(iter_jsonl([b"1\n", b'"caf\xe9"\n', "\"caf\u00e9\"\n".encode("utf-8")]))
        self.assertEqual(items[0], (1, 1))
        self.assertEqual(
            items[1][1],
            ParseErrorRecord(2, "invalid UTF-8 at line 2 (byte 0xE9)", '"caf\\xe9"'),
        )
        self.assertEqual(items[2], (3, "caf\u00e9"))

    def test_a_number_that_json_refuses(self):
        # Python limits the digits of an integer; the exact limit varies.
        with mock.patch("json.loads", side_effect=ValueError("too many digits")):
            ((_, item),) = iter_jsonl(["1"])
        self.assertEqual(item, ParseErrorRecord(1, "too many digits", "1"))


class CommandLine(unittest.TestCase):
    CASES = {
        "latin1.jsonl": (b'{"t": "caf\xe9"}\n{"id": 2}\n', "invalid UTF-8 at line 1 (byte 0xE9)"),
        "deep.jsonl": (objects(20000).encode("ascii") + b'\n{"id": 2}\n', "nesting deeper than 256 levels"),
    }

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="jsonlsample_unreadable_")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def cli(self, *args, **options):
        p = subprocess.run(
            [sys.executable, "-m", "jsonlsample", *args],
            capture_output=True, timeout=60,
            env=dict(os.environ, PYTHONPATH=PROJECT_ROOT), **options,
        )
        err = p.stderr.decode("ascii", "backslashreplace")
        self.assertNotIn("Traceback", err)
        return p.returncode, p.stdout.split(), err

    def test_a_bad_line_exits_2_and_the_others_are_sampled(self):
        for name, (data, message) in self.CASES.items():
            path = self.write(name, data)
            for mode in (("-n", "5"), ("--fraction", "1"), ("--stratify", "id")):
                rc, out, err = self.cli(*mode, path)
                self.assertEqual((rc, out), (2, [b'{"id":', b"2}"]), name)
                self.assertIn("parse error at line 1: " + message, err)

    def test_skip_parse_errors_applies(self):
        for name, (data, _) in self.CASES.items():
            rc, out, err = self.cli("-n", "5", "--skip-parse-errors", self.write(name, data))
            self.assertEqual((rc, out, err), (0, [b'{"id":', b"2}"], ""), name)

    def test_stdin_is_read_as_utf8_whatever_the_console_uses(self):
        env = dict(os.environ, PYTHONPATH=PROJECT_ROOT, PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
        p = subprocess.run(
            [sys.executable, "-m", "jsonlsample", "-n", "5", "-"],
            input='"\u00e9"\n'.encode("utf-8") + b'"\xe9"\n',
            capture_output=True, timeout=60, env=env,
        )
        self.assertEqual(p.stdout.split(), [b'"\\u00e9"'])
        self.assertIn(b"invalid UTF-8 at line 2 (byte 0xE9)", p.stderr)
        self.assertEqual(p.returncode, 2)

    def test_a_text_stream_in_place_of_stdin_still_works(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("1\n2\n")):
            rc = run(["-n", "5", "-"], stdout=out, stderr=err)
            self.assertFalse(sys.stdin.closed)
        self.assertEqual((rc, out.getvalue(), err.getvalue()), (0, "1\n2\n", ""))

    def test_only_a_line_feed_ends_a_line(self):
        path = self.write("cr.jsonl", b'{"id":\r1}\r\n2\n')
        rc, out, err = self.cli("-n", "5", path)
        self.assertEqual((rc, out, err), (0, [b'{"id":', b"1}", b"2"], ""))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
