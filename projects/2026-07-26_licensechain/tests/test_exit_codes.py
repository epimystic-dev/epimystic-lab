"""A run that did not finish must never look like a pass or a mild warning.

Exit code 1 means "warnings only" in licensechain. A crash used to end with a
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

from licensechain import cli, loader


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _python(*args, stdin=b""):
    env = os.environ.copy()
    env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
    # Bytes that are not UTF-8 must fail to decode on every platform.
    env["PYTHONIOENCODING"] = "utf-8:strict"
    r = subprocess.run(
        [sys.executable, *args],
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=60,
    )
    return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8")


# Runs the command line with one function replaced by one that raises.
CRASH = """
import sys
from licensechain import cli, loader

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny")

cli._main = boom
sys.argv = ["licensechain", "any-file"]
sys.exit(cli.main())
"""


class Crash(unittest.TestCase):
    def test_crash_exits_two_with_one_line(self):
        rc, out, err = _python("-c", CRASH)
        self.assertEqual(rc, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(
            err.splitlines(),
            ["licensechain: internal error: RuntimeError: x\\ny"],
        )

    def test_interrupt_is_not_reported_as_a_crash(self):
        with mock.patch.object(cli, "_main", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.main()

    def test_help_and_usage_errors_keep_their_codes(self):
        self.assertEqual(_python("-m", "licensechain", "--help")[0], 0)
        self.assertEqual(_python("-m", "licensechain", "--nope")[0], 2)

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
        self.assertEqual(err.getvalue(), "licensechain: internal error: Unprintable: (no message)\n")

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
            rc, out, err = _python("-m", "licensechain", *args, path)
        self.assertNotIn("Traceback", out + err)
        return rc, out, err

    # Both files are refused with a message of their own.

    def test_byte_that_is_not_utf8_cannot_be_loaded(self):
        rc, _, err = self._run_on("m.json", b'{"a": "caf\xe9"}')
        self.assertEqual(rc, 2, err)
        self.assertIn("not valid UTF-8", err)

    def test_deep_nesting_cannot_be_loaded(self):
        rc, _, err = self._run_on("m.json", b"[" * 20000 + b"]" * 20000)
        self.assertEqual(rc, 2, err)
        self.assertIn("nesting deeper than 256 levels", err)

    def test_file_that_may_not_be_opened(self):
        denied = PermissionError(13, "Permission denied", "m.json")
        with mock.patch("builtins.open", side_effect=denied):
            with self.assertRaisesRegex(loader.LoadError, "permission denied"):
                loader.load_manifest("m.json")
        with self.assertRaisesRegex(loader.LoadError, "not found"):
            loader.load_manifest("no-such-manifest.json")

    def test_byte_that_is_not_utf8_on_stdin(self):
        rc, out, err = _python(
            "-m", "licensechain", "-", stdin=b'{"a": "caf\xe9"}'
        )
        self.assertEqual(rc, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertIn("UnicodeDecodeError", err)


if __name__ == "__main__":
    unittest.main()
