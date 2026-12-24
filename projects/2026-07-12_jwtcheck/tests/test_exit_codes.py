"""A run that did not finish must never look like a pass or a mild warning.

Exit code 1 means "warnings only" in jwtcheck. A crash used to end with a
traceback and that same code, so a CI job that tolerates it accepted a check
that never finished. A crash now ends with 2 and one line on stderr.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from jwtcheck import __main__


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
from jwtcheck import __main__

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny")

__main__.run = boom
sys.argv = ["jwtcheck", "any-file"]
sys.exit(__main__.main())
"""


class Crash(unittest.TestCase):
    def test_crash_exits_two_with_one_line(self):
        rc, out, err = _python("-c", CRASH)
        self.assertEqual(rc, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(
            err.splitlines(),
            ["jwtcheck: internal error: RuntimeError: x\\ny"],
        )

    def test_interrupt_is_not_reported_as_a_crash(self):
        with mock.patch.object(__main__, "run", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                __main__.main()

    def test_help_and_usage_errors_keep_their_codes(self):
        self.assertEqual(_python("-m", "jwtcheck", "--help")[0], 0)
        self.assertEqual(_python("-m", "jwtcheck", "--nope")[0], 2)


class HostileFile(unittest.TestCase):
    def _run_on(self, name, data, *args):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, name)
            with open(path, "wb") as fh:
                fh.write(data)
            rc, out, err = _python("-m", "jwtcheck", *args, path)
        self.assertNotIn("Traceback", out + err)
        return rc, out, err

    def test_byte_that_is_not_utf8_is_an_error(self):
        rc, out, err = self._run_on("a.env", b"JWT_SECRET=caf\xe9\n")
        self.assertEqual(rc, 2, err)
        self.assertIn("JWT-P002", out)


if __name__ == "__main__":
    unittest.main()
