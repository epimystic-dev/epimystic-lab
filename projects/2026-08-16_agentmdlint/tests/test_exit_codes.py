"""A check that did not run must never look like a pass or a mild warning."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest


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
from agentmdlint import cli as m

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny \\u202e")

m._main = boom
sys.exit(m.main())
""")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(p.stdout, "")
        self.assertEqual(p.stderr, "agentmdlint: internal error: RuntimeError: x\\ny \\u202e\n")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
