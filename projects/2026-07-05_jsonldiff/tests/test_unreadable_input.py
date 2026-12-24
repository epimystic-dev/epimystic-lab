"""Hostile or damaged lines are parse errors with exit code 2, never a traceback."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from jsonldiff import diff_files, diff_streams


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def arrays(levels, leaf=""):
    return "[" * levels + leaf + "]" * levels


def objects(levels, leaf="1"):
    return '{"a":' * levels + leaf + "}" * levels


def diff(baseline, candidate, **options):
    return [
        (c.kind, c.position, c.baseline, c.candidate)
        for c in diff_streams(baseline, candidate, **options)
    ]


class NestingDepth(unittest.TestCase):
    def test_256_levels_are_compared(self):
        for shape in (arrays, objects):
            a, b = [shape(256, "1")], [shape(256, "2")]
            self.assertEqual(diff(a, a), [])
            self.assertEqual(diff(a, b), [("changed", 1, 1, 2)])

    def test_257_levels_are_a_parse_error_of_that_line(self):
        for shape in (arrays, objects):
            found = diff([shape(257, "1"), "1"], ["0", "2"])
            self.assertEqual([c[:2] for c in found], [("parse_error_baseline", 1), ("changed", 2)])
            self.assertIn("nesting deeper than 256 levels", found[0][2])

    def test_brackets_inside_strings_do_not_count(self):
        line = '{"a": "' + "[{" * 300 + '\\"[["}'
        self.assertEqual(diff([line], [line]), [])

    def test_a_recursion_error_gives_the_same_message(self):
        with mock.patch("json.loads", side_effect=RecursionError):
            found = diff(["{}"], [])
        self.assertEqual(found[0][0], "parse_error_baseline")
        self.assertEqual(found[0][2], "nesting deeper than 256 levels")


class UndecodableLines(unittest.TestCase):
    BAD = b'{"id": 2, "t": "caf\xe9"}\n'

    def test_only_the_bad_line_is_an_error(self):
        a = [b'{"id": 1}\n', self.BAD, b'{"id": 3}\n']
        b = [b'{"id": 1}\n', b'{"id": 2}\n', b'{"id": 4}\n']
        self.assertEqual(
            diff(a, b),
            [
                ("parse_error_baseline", 2, "invalid UTF-8 at line 2 (byte 0xE9)", None),
                ("changed", 3, 3, 4),
            ],
        )

    def test_key_mode(self):
        a = [b'{"id": 1}\n', b'{"id": 3, "v": 1}\n']
        b = [self.BAD, b'{"id": 3, "v": 2}\n', b'{"id": 1}\n']
        self.assertEqual(
            diff(a, b, key="id"),
            [
                ("parse_error_candidate", 1, None, "invalid UTF-8 at line 1 (byte 0xE9)"),
                ("changed", 2, 1, 2),
            ],
        )

    def test_text_and_bytes_give_the_same_records(self):
        text = '{"t": "\u00e9\u2028\U0001f600"}\r\n'
        self.assertEqual(diff([text], [text.encode("utf-8")]), [])

    def test_a_number_that_json_refuses(self):
        # Python limits the digits of an integer; the exact limit varies.
        with mock.patch("json.loads", side_effect=ValueError("too many digits")):
            found = diff(["1"], ["1"])
        self.assertEqual(
            [c[0] for c in found], ["parse_error_baseline", "parse_error_candidate"]
        )
        self.assertIn("too many digits", found[0][2])


class Files(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="jsonldiff_unreadable_")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def cli(self, *args):
        p = subprocess.run(
            [sys.executable, "-m", "jsonldiff", *args],
            capture_output=True, text=True, timeout=60,
            env=dict(os.environ, PYTHONPATH=PROJECT_ROOT),
        )
        self.assertNotIn("Traceback", p.stdout + p.stderr)
        return p.returncode, p.stdout

    def test_hostile_files_exit_2(self):
        cases = {
            "latin1.jsonl": (b'{"t": "caf\xe9"}\n', "invalid UTF-8 at line 1 (byte 0xE9)"),
            "deep.jsonl": (objects(20000).encode("ascii") + b"\n", "nesting deeper than 256 levels"),
            "binary.jsonl": (bytes(range(256)) * 4, "invalid UTF-8"),
        }
        for name, (data, message) in cases.items():
            bad = self.write(name, data + b"\n1\n")
            good = self.write("good.jsonl", data.count(b"\n") * b"0\n" + b"2\n")
            for args in ((bad, good), (good, bad)):
                rc, out = self.cli("--exit-code", *args)
                self.assertEqual(rc, 2, name)
                self.assertIn(message, out, name)

    def test_the_lines_after_a_bad_one_are_compared(self):
        a = self.write("a.jsonl", b'{"t": "caf\xe9"}\n{"id": 1}\n')
        b = self.write("b.jsonl", b'{"t": "cafe"}\n{"id": 2}\n')
        rc, out = self.cli("--format", "json", a, b)
        self.assertEqual(rc, 2)
        kinds = [json.loads(line)["kind"] for line in out.splitlines()]
        self.assertEqual(kinds, ["parse_error_baseline", "changed"])
        self.assertEqual([c.kind for c in diff_files(a, b)], kinds)

    def test_only_a_line_feed_ends_a_line(self):
        a = self.write("crlf.jsonl", b'{"id": 1}\r\n{"id":\r2}\r\n')
        b = self.write("lf.jsonl", b'{"id": 1}\n{"id": 2}\n')
        self.assertEqual(diff_files(a, b), [])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
