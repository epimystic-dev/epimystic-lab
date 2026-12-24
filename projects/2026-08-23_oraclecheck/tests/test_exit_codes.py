"""A check that did not run must never look like a pass or a mild warning."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import unittest
from unittest import mock

from oraclecheck import cli


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args):
    return subprocess.run(
        [sys.executable, *args],
        capture_output=True, text=True, timeout=60,
        env=dict(os.environ, PYTHONPATH=PROJECT_ROOT),
    )


class Crash(unittest.TestCase):
    def test_a_crash_exits_with_2_and_one_line(self):
        p = run("-c", """
import sys
from oraclecheck import cli as m

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny \\u202e")

m._main = boom
sys.exit(m.main())
""")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(p.stdout, "")
        self.assertEqual(p.stderr, "oraclecheck: internal error: RuntimeError: x\\ny \\u202e\n")

    def test_exit_code_of_a_process_that_cannot_write_to_stderr(self):
        # Python flushes its own stderr again at exit. A failure there would
        # replace the exit code with 120.
        code = ("import sys\nfrom oraclecheck import cli as m\n"
                "def broken(*args, **kwargs):\n    raise RuntimeError('x')\n"
                "m._main = broken\nsys.exit(m.main())\n")
        with open(__file__, "rb") as read_only:
            r = subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, timeout=60,
                               stdout=subprocess.DEVNULL, stderr=read_only)
        self.assertEqual(r.returncode, 2)

    def test_crash_whose_message_cannot_be_read(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        err = io.StringIO()
        with mock.patch.object(cli, "_main", side_effect=Unprintable), \
                contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(), 2)
        self.assertEqual(err.getvalue(), "oraclecheck: internal error: Unprintable: (no message)\n")


class UnknownRuleIds(unittest.TestCase):
    CLEAN = os.path.join(PROJECT_ROOT, "examples", "healthy_test.py")

    def test_an_unknown_id_is_a_usage_error_that_names_it(self):
        for rule_id in ("NOPE-999", "oracle-010"):
            p = run("-m", "oraclecheck", "--disable", rule_id, self.CLEAN)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn(rule_id, p.stderr)

    def test_a_valid_id_is_accepted(self):
        p = run("-m", "oraclecheck", "--disable", "ORACLE-010", self.CLEAN)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
