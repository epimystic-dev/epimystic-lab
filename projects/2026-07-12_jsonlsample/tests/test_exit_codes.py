"""A check that did not run must never look like a pass or a mild warning."""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from jsonlsample import __main__ as command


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
from jsonlsample import __main__ as m

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny \\u202e")

m.run = boom
sys.exit(m.main())
""")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(p.stdout, "")
        self.assertEqual(p.stderr, "jsonlsample: internal error: RuntimeError: x\\ny \\u202e\n")

    def test_exit_code_of_a_process_that_cannot_write_to_stderr(self):
        # Python flushes its own stderr again at exit. A failure there would
        # replace the exit code with 120.
        code = ("import sys\nfrom jsonlsample import __main__ as m\n"
                "def broken(*args, **kwargs):\n    raise RuntimeError('x')\n"
                "m.run = broken\nsys.exit(m.main())\n")
        with open(__file__, "rb") as read_only:
            r = subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, timeout=60,
                               stdout=subprocess.DEVNULL, stderr=read_only)
        self.assertEqual(r.returncode, 2)

    def test_crash_whose_message_cannot_be_read(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        err = io.StringIO()
        with mock.patch.object(command, "run", side_effect=Unprintable), \
                contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ended:
                command.main()
        self.assertEqual(ended.exception.code, 2)
        self.assertEqual(err.getvalue(), "jsonlsample: internal error: Unprintable: (no message)\n")


class HostileFiles(unittest.TestCase):
    def test_deep_nesting_and_bytes_that_are_not_utf8(self):
        directory = tempfile.mkdtemp(prefix="jsonlsample_exit_")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        path = os.path.join(directory, "hostile.jsonl")
        for data in (b"[" * 20000 + b"]" * 20000 + b"\n", b'{"a": "caf\xe9"}\n'):
            with open(path, "wb") as f:
                f.write(data)
            p = run("-m", "jsonlsample", "-n", "1", path)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertNotIn("Traceback", p.stdout + p.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
