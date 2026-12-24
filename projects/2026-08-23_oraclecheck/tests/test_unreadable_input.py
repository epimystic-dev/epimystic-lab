"""A file that is too deep or damaged is an error of that file, never a crash."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from oraclecheck import scanner
from oraclecheck.config import Config
from oraclecheck.parse import parse_source


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOO_DEEP = "expression nested too deeply to analyse"
WEAK = "def test_b():\n    assert f(1) == f(1)\n"


def chain(terms):
    return "def test_a():\n    assert " + "+".join(["1"] * terms) + " == 0\n"


class TreeTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="oraclecheck-unreadable-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.write("test_a.py", "def test_a():\n    pass\n")
        self.write("test_b.py", WEAK)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def scan(self):
        """{file name: (error, rule ids)}"""
        return {
            os.path.basename(r.path): (r.error, [f.rule_id for f in r.findings])
            for r in scanner.scan_path(self.dir, Config())
        }


class LongExpressions(TreeTestCase):
    def test_long_chains_do_not_stop_the_scan(self):
        # Where Python gives up depends on its version: 1,000 terms are too
        # many for the rules, 5,000 for some parsers, and 50,000 ended the
        # interpreter itself on Python 3.10. Hence the subprocess.
        for terms in (1000, 5000, 50000):
            self.write("test_a.py", chain(terms))
            p = subprocess.run(
                [sys.executable, "-m", "oraclecheck", "--json", self.dir],
                capture_output=True, text=True, timeout=120,
                env=dict(os.environ, PYTHONPATH=PROJECT_ROOT),
            )
            self.assertNotIn("Traceback", p.stdout + p.stderr, terms)
            self.assertEqual(p.returncode, 2, terms)
            doc = json.loads(p.stdout)
            self.assertEqual([f["rule_id"] for f in doc["findings"]], ["ORACLE-001"])
            for entry in doc["errors"]:
                self.assertEqual(os.path.basename(entry["path"]), "test_a.py")
                self.assertEqual(entry["error"], TOO_DEEP)

    def give_up_on_the_first_file(self, name, error):
        """Scan with oraclecheck.scanner.<name> failing for test_a.py."""
        original = getattr(scanner, name)

        def patched(*args):
            if any(str(a).endswith("test_a.py") for a in args):
                raise error
            return original(*args)

        with mock.patch.object(scanner, name, patched):
            return self.scan()

    def test_giving_up_is_an_error_of_that_file(self):
        for name in ("parse_source", "evaluate_module"):
            for error in (RecursionError("too deep"), MemoryError()):
                self.assertEqual(
                    self.give_up_on_the_first_file(name, error),
                    {"test_a.py": (TOO_DEEP, []), "test_b.py": (None, ["ORACLE-001"])},
                )


class ParserStack(unittest.TestCase):
    """ast.parse() of a long source runs in a thread with a larger stack."""

    def parse(self, source):
        """Return (result, thread that parsed, stack sizes set)."""
        seen, sizes = [], []
        real_parse, real_size = ast.parse, threading.stack_size

        def record(*args, **kwargs):
            seen.append(threading.current_thread())
            return real_parse(*args, **kwargs)

        def stack_size(*args):
            sizes.extend(args)
            return real_size(*args)

        with mock.patch("ast.parse", record), mock.patch("threading.stack_size", stack_size):
            tree = parse_source(source)
        return tree, seen[0], sizes

    def test_a_long_source(self):
        before = threading.stack_size()
        tree, thread, sizes = self.parse("x = 1\n" * 5000)
        self.assertEqual(len(tree.body), 5000)
        self.assertIsNot(thread, threading.current_thread())
        self.assertEqual(sizes, [64 * 1024 * 1024, before])
        self.assertEqual(threading.stack_size(), before)

    def test_a_short_source_needs_no_thread(self):
        tree, thread, sizes = self.parse("x = 1\n")
        self.assertIs(thread, threading.current_thread())
        self.assertEqual((len(tree.body), sizes), (1, []))

    def test_errors_of_the_parser_reach_the_caller(self):
        long_source = "x = 1\n" * 5000
        self.assertIsNone(parse_source(long_source + "x = = 1\n"))
        for error in (RecursionError, MemoryError):
            with mock.patch("ast.parse", side_effect=error):
                self.assertRaises(error, parse_source, long_source)


class DamagedFiles(TreeTestCase):
    def test_a_null_byte_is_a_syntax_error(self):
        # ast.parse() raises ValueError for it on Python 3.10.
        for data in (b"x = 1\x00\n", "x = 1\n".encode("utf-16")):
            self.write("test_a.py", data)
            self.assertEqual(
                self.scan(),
                {"test_a.py": ("syntax error", []), "test_b.py": (None, ["ORACLE-001"])},
            )
        with mock.patch("ast.parse", side_effect=ValueError("null bytes")):
            self.assertIsNone(parse_source("x = 1\n"))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
