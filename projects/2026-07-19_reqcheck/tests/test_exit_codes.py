"""A run that did not finish must never look like a pass or a mild warning.

Exit code 1 means "warnings only" in reqcheck. A crash used to end with a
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

from reqcheck import cli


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
from reqcheck import cli

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny")

cli._main = boom
sys.argv = ["reqcheck", "any-file"]
sys.exit(cli.main())
"""


class Crash(unittest.TestCase):
    def test_crash_exits_two_with_one_line(self):
        rc, out, err = _python("-c", CRASH)
        self.assertEqual(rc, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(
            err.splitlines(),
            ["reqcheck: internal error: RuntimeError: x\\ny"],
        )

    def test_interrupt_is_not_reported_as_a_crash(self):
        with mock.patch.object(cli, "_main", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.main()

    def test_help_and_usage_errors_keep_their_codes(self):
        self.assertEqual(_python("-m", "reqcheck", "--help")[0], 0)
        self.assertEqual(_python("-m", "reqcheck", "--nope")[0], 2)


class HostileFile(unittest.TestCase):
    def _run_on(self, name, data, *args):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, name)
            with open(path, "wb") as fh:
                fh.write(data)
            rc, out, err = _python("-m", "reqcheck", *args, path)
        self.assertNotIn("Traceback", out + err)
        return rc, out, err

    def test_byte_that_is_not_utf8_cannot_be_read(self):
        rc, out, err = self._run_on("r.txt", b"caf\xe9==1.0\n")
        self.assertEqual(rc, 2, err)
        self.assertIn("not valid UTF-8", err)

    def test_path_that_the_system_refuses(self):
        # For example a name that is too long, or "a?b" on Windows.
        err = io.StringIO()
        refused = OSError(22, "Invalid argument")
        with mock.patch.object(cli, "audit_file", side_effect=refused):
            with redirect_stderr(err):
                rc = cli.main(["r.txt"])
        self.assertEqual(rc, 2)
        self.assertEqual(
            err.getvalue(),
            "reqcheck: internal error: OSError: [Errno 22] Invalid argument\n",
        )


if __name__ == "__main__":
    unittest.main()
