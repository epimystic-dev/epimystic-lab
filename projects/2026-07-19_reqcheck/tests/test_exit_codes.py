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

    def test_exit_code_of_a_process_that_cannot_write_to_stderr(self):
        # Python flushes its own stderr again at exit. A failure there would
        # replace the exit code with 120.
        project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys\nfrom reqcheck import cli\n"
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
        self.assertEqual(err.getvalue(), "reqcheck: internal error: Unprintable: (no message)\n")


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
            "reqcheck: cannot read: r.txt (OSError: [Errno 22] Invalid argument)\n",
        )

    def test_one_file_does_not_end_the_run(self):
        real = cli.audit_file

        def audit(path, **kwargs):
            if os.path.basename(path) == "b.txt":
                raise RecursionError("too\ndeep")
            return real(path, **kwargs)

        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, n) for n in ("a.txt", "b.txt", "c.txt", "d.txt")]
            # a.txt includes b.txt, which is then named as well.
            for path, text in zip(paths, ("-r b.txt\nx\n", "x\n", "x\n", "y==1.0\n")):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            with mock.patch.object(cli, "audit_file", audit):
                rc = cli.main(paths, out, err)
                clean = io.StringIO()
                clean_rc = cli.main([paths[1], paths[3]], io.StringIO(), clean)
        self.assertEqual(rc, 2)
        self.assertIn(f"{paths[0]}:2: WARN REQ-A001", out.getvalue())
        self.assertIn(f"{paths[2]}:1: WARN REQ-A001", out.getvalue())
        line = f"reqcheck: cannot read: {paths[1]} (RecursionError: too\\ndeep)"
        self.assertEqual(
            err.getvalue().splitlines(),
            [f"{line} (included at {paths[0]}:1)", line],
        )
        # A clean file beside it does not make the run a clean one.
        self.assertEqual(clean_rc, 2)
        self.assertEqual(clean.getvalue(), line + "\n")


if __name__ == "__main__":
    unittest.main()
