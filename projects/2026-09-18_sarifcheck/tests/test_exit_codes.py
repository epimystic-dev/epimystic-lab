"""A check that did not run must never look like a pass or a mild warning."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from sarifcheck import cli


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
from sarifcheck import cli as m

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny \\u202e")

m._main = boom
sys.exit(m.main())
""")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(p.stdout, "")
        self.assertEqual(p.stderr, "sarifcheck: internal error: RuntimeError: x\\ny \\u202e\n")

    def test_exit_code_of_a_process_that_cannot_write_to_stderr(self):
        # Python flushes its own stderr again at exit. A failure there would
        # replace the exit code with 120.
        project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys\nfrom sarifcheck import cli\n"
                "def broken(*args, **kwargs):\n    raise RuntimeError('x')\n"
                "cli._main = broken\nsys.exit(cli.main([]))\n")
        with open(__file__, "rb") as read_only:
            r = subprocess.run([sys.executable, "-c", code], cwd=project, timeout=60,
                               stdout=subprocess.DEVNULL, stderr=read_only)
        self.assertEqual(r.returncode, 2)

    def test_crash_whose_message_cannot_be_read(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        err = io.StringIO()
        with mock.patch.object(cli, "_main", side_effect=Unprintable):
            self.assertEqual(cli.main([], stderr=err), 2)
        self.assertEqual(err.getvalue(), "sarifcheck: internal error: Unprintable: (no message)\n")


class HostileFiles(unittest.TestCase):
    def test_deep_nesting_and_bytes_that_are_not_utf8(self):
        directory = tempfile.mkdtemp(prefix="sarifcheck_exit_")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        path = os.path.join(directory, "hostile.sarif")
        for data in (b"[" * 20000 + b"]" * 20000 + b"\n", b'{"a": "caf\xe9"}\n'):
            with open(path, "wb") as f:
                f.write(data)
            p = run("-m", "sarifcheck", path)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertNotIn("Traceback", p.stdout + p.stderr)


class UnknownRuleIds(unittest.TestCase):
    CLEAN = os.path.join(PROJECT_ROOT, "examples", "healthy_results.sarif")

    def test_an_unknown_id_is_a_usage_error_that_names_it(self):
        for rule_id in ("NOPE-999", "srf-018"):
            p = run("-m", "sarifcheck", "--disable", rule_id, self.CLEAN)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn(rule_id, p.stderr)

    def test_a_valid_id_is_accepted(self):
        p = run("-m", "sarifcheck", "--disable", "SRF-018", self.CLEAN)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
