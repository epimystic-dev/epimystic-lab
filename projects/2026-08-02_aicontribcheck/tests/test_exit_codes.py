"""A run that did not finish must never look like a pass or a mild warning.

Exit code 1 means "unknown or conditional" in aicontribcheck. A crash used to end with a
traceback and that same code, so a CI job that tolerates it accepted a check
that never finished. A crash now ends with 2 and one line on stderr.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

from aicontribcheck import cli


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _python(*args):
    env = os.environ.copy()
    env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "utf-8"
    r = subprocess.run(
        [sys.executable, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=60,
    )
    return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8")


# Runs the command line with one function replaced by one that raises.
CRASH = """
import sys
from aicontribcheck import cli

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny")

cli._main = boom
sys.argv = ["aicontribcheck", "any-file"]
sys.exit(cli.main())
"""


class Crash(unittest.TestCase):
    def test_crash_exits_two_with_one_line(self):
        rc, out, err = _python("-c", CRASH)
        self.assertEqual(rc, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(
            err.splitlines(),
            ["aicontribcheck: internal error: RuntimeError: x\\ny"],
        )

    def test_interrupt_is_not_reported_as_a_crash(self):
        with mock.patch.object(cli, "_main", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.main()

    def test_help_and_usage_errors_keep_their_codes(self):
        self.assertEqual(_python("-m", "aicontribcheck", "--help")[0], 0)
        self.assertEqual(_python("-m", "aicontribcheck", "--nope")[0], 2)

    def test_exit_code_of_a_process_that_cannot_write_to_stderr(self):
        # Python flushes its own stderr again at exit. A failure there would
        # replace the exit code with 120.
        with open(__file__, "rb") as read_only:
            r = subprocess.run([sys.executable, "-c", CRASH], cwd=PKG_DIR, timeout=60,
                               stdout=subprocess.DEVNULL, stderr=read_only)
        self.assertEqual(r.returncode, 2)

    def test_crash_whose_message_cannot_be_read(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        err = io.StringIO()
        with mock.patch.object(cli, "_main", side_effect=Unprintable):
            with redirect_stderr(err):
                self.assertEqual(cli.main([]), 2)
        self.assertEqual(err.getvalue(), "aicontribcheck: internal error: Unprintable: (no message)\n")

    def test_crash_without_stderr(self):
        with mock.patch.object(cli, "_main", side_effect=RuntimeError("x")):
            with mock.patch.object(sys, "stderr", None):
                self.assertEqual(cli.main([]), 2)


class HostileFile(unittest.TestCase):
    def _run_on(self, name, data, *args):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, name)
            with open(path, "wb") as fh:
                fh.write(data)
            rc, out, err = _python("-m", "aicontribcheck", *args, path)
        self.assertNotIn("Traceback", out + err)
        return rc, out, err

    def test_byte_that_is_not_utf8_is_read(self):
        rc, out, err = self._run_on(
            "CONTRIBUTING.md", b"Caf\xe9 rules: AI-generated contributions are not accepted.\n"
        )
        self.assertEqual(rc, 2, err)
        self.assertIn("AICONTRIB-001", out)


if __name__ == "__main__":
    unittest.main()
