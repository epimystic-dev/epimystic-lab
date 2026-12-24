"""A very long expression in a cell never ends the interpreter."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import threading
import unittest
from unittest import mock

from nbshape.parse import load_json_text, parse_python

from tests import nbfactory as F


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class LongExpressions(unittest.TestCase):
    def test_a_long_chain_does_not_stop_the_scan(self):
        # 50,000 terms ended the interpreter itself on Python 3.10, hence the
        # subprocess. Other versions parse the chain or report NBK-015.
        long_cell = "x = " + "+".join(["1"] * 50000)
        with F.TempTree() as t:
            t.write("a.ipynb", F.nb([F.code(long_cell, ec=1)]))
            t.write("b.ipynb", F.nb([F.code("x = 1", ec=2), F.code("y = 1", ec=2)]))
            p = subprocess.run(
                [sys.executable, "-m", "nbshape", "--json", t.dir],
                capture_output=True, text=True, timeout=120,
                env=dict(os.environ, PYTHONPATH=PROJECT_ROOT),
            )
        self.assertNotIn("Traceback", p.stdout + p.stderr)
        self.assertEqual(p.returncode, 2)
        doc = json.loads(p.stdout)
        self.assertEqual((doc["files_scored"], doc["files_unknown"]), (2, 0))
        high = {os.path.basename(f["path"]) for f in doc["findings"] if f["severity"] == "HIGH"}
        self.assertEqual(high, {"b.ipynb"})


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
            result = parse_python(source)
        return result, seen[0], sizes

    def test_a_long_source(self):
        before = threading.stack_size()
        (tree, err), thread, sizes = self.parse("x = 1\n" * 5000)
        self.assertEqual((len(tree.body), err), (5000, None))
        self.assertIsNot(thread, threading.current_thread())
        self.assertEqual(sizes, [64 * 1024 * 1024, before])
        self.assertEqual(threading.stack_size(), before)

    def test_a_short_source_needs_no_thread(self):
        (tree, err), thread, sizes = self.parse("x = 1\n")
        self.assertIs(thread, threading.current_thread())
        self.assertEqual((len(tree.body), err, sizes), (1, None, []))

    def test_errors_of_the_parser_are_reported(self):
        long_source = "x = 1\n" * 5000
        tree, err = parse_python(long_source + "x = = 1\n")
        self.assertIsNone(tree)
        self.assertIn("SyntaxError", err)
        for error in (RecursionError, MemoryError, ValueError):
            with mock.patch("ast.parse", side_effect=error("too deep")):
                tree, err = parse_python(long_source)
            self.assertEqual((tree, err), (None, error.__name__ + ": too deep"))


class NestingLimit(unittest.TestCase):
    """The same on every Python version."""

    def test_256_levels_are_read_and_257_are_not(self):
        obj, err = load_json_text("[" * 256 + "]" * 256)
        self.assertEqual((type(obj), err), (list, None))
        obj, err = load_json_text("[" * 257 + "]" * 257)
        self.assertIsNone(obj)
        self.assertIn("nesting deeper than 256 levels", err)

    def test_a_notebook_beyond_the_limit_is_unknown(self):
        book = F.nb([F.code("x = 1", ec=1)])
        book["metadata"]["deep"] = "HERE"
        for levels, code in ((200, 0), (1500, 1)):
            deep = "[" * levels + "]" * levels
            with F.TempTree() as t:
                raw = json.dumps(book).replace('"HERE"', deep)
                p = subprocess.run([sys.executable, "-m", "nbshape", t.write_raw("a.ipynb", raw)],
                                   cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60)
            with self.subTest(levels=levels):
                self.assertEqual((p.returncode, "Traceback" in p.stderr), (code, False), p.stdout + p.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
