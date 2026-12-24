"""A run that did not finish must never look like a pass or a mild warning.

Exit code 1 means "warnings only" in jwtcheck. A crash used to end with a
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
from pathlib import Path
from unittest import mock

from jwtcheck import __main__
from jwtcheck.audit import audit_file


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
        with mock.patch.object(__main__, "run", side_effect=Unprintable):
            with redirect_stderr(err):
                with self.assertRaises(SystemExit) as caught:
                    __main__.main()
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(err.getvalue(), "jwtcheck: internal error: Unprintable: (no message)\n")

    def test_crash_without_stderr(self):
        with mock.patch.object(__main__, "run", side_effect=RuntimeError("x")):
            with mock.patch.object(sys, "stderr", None):
                with self.assertRaises(SystemExit) as caught:
                    __main__.main()
        self.assertEqual(caught.exception.code, 2)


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


class OneFileOfMany(unittest.TestCase):
    """A file that cannot be audited is named, and the others are audited."""

    def _run(self, target, name, replacement):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, n) for n in ("a.env", "b.env", "c.env")]
            for path in paths:
                with open(path, "wb") as fh:
                    fh.write(b"JWT_SECRET=\n")
            with mock.patch.object(target, name, replacement):
                rc = __main__.run(paths, stdout=out, stderr=err)
        self.assertEqual(rc, 2, err.getvalue())
        for path in (paths[0], paths[2]):
            self.assertIn(path + ":1:", out.getvalue())
        self.assertNotIn(paths[1], out.getvalue())
        return paths[1], err.getvalue()

    def test_file_that_cannot_be_audited(self):
        def audit(path, **kwargs):
            if path.name == "b.env":
                raise RecursionError("too\ndeep")
            return audit_file(path, **kwargs)

        path, err = self._run(__main__, "audit_file", audit)
        self.assertEqual(
            err, f"jwtcheck: {path}: cannot be audited: RecursionError: too\\ndeep\n"
        )

    def test_file_in_a_locked_folder(self):
        real = os.stat

        def stat(path, **kwargs):
            if os.path.basename(path) == "b.env":
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, **kwargs)

        path, err = self._run(os, "stat", stat)
        self.assertIn(f"jwtcheck: {path}: [Errno 13] Permission denied", err)


if __name__ == "__main__":
    unittest.main()
