"""A run that did not finish must never look like a pass or a mild warning.

Exit code 1 means "findings" in envcheck. A crash used to end with a
traceback and that same code, so a CI job that tolerates it accepted a check
that never finished. A crash now ends with 2 and one line on stderr.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from envcheck import cli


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
from envcheck import cli

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny")

cli._main = boom
sys.argv = ["envcheck", "any-file"]
sys.exit(cli.main())
"""


class Crash(unittest.TestCase):
    def test_crash_exits_two_with_one_line(self):
        rc, out, err = _python("-c", CRASH)
        self.assertEqual(rc, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(
            err.splitlines(),
            ["envcheck: internal error: RuntimeError: x\\ny"],
        )

    def test_interrupt_is_not_reported_as_a_crash(self):
        with mock.patch.object(cli, "_main", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.main()

    def test_help_and_usage_errors_keep_their_codes(self):
        self.assertEqual(_python("-m", "envcheck", "--help")[0], 0)
        self.assertEqual(_python("-m", "envcheck", "--nope")[0], 2)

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
        self.assertEqual(err.getvalue(), "envcheck: internal error: Unprintable: (no message)\n")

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
            rc, out, err = _python("-m", "envcheck", *args, path)
        self.assertNotIn("Traceback", out + err)
        return rc, out, err

    def test_byte_that_is_not_utf8_is_a_finding(self):
        rc, out, err = self._run_on(".env.example", b"A=caf\xe9\n", "--no-drift")
        self.assertEqual(rc, 1, err)
        self.assertIn("E009", out)


class OneFileOfTwo(unittest.TestCase):
    """A file that cannot be judged is named, and the other one is judged."""

    def _run(self, broken, template, env, *args):
        real = cli.parse

        def parse(path):
            if os.path.basename(str(path)) == broken:
                raise RecursionError("too\ndeep")
            return real(path)

        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, "a.env"), os.path.join(tmp, "b.env")]
            for path, data in zip(paths, (template, env)):
                with open(path, "wb") as fh:
                    fh.write(data)
            with mock.patch.object(cli, "parse", parse):
                with redirect_stdout(out), redirect_stderr(err):
                    rc = cli.main([*paths, *args])
        return rc, out.getvalue(), err.getvalue(), paths

    def test_env_that_cannot_be_judged(self):
        rc, out, err, paths = self._run("b.env", b"not an assignment\n", b"A=1\n")
        self.assertEqual(rc, 2, err)
        self.assertIn("a.env:1:1: E001", out)
        self.assertIn(
            f"envcheck: cannot read env {paths[1]}: RecursionError: too\\ndeep\n", err
        )

    def test_template_that_cannot_be_judged(self):
        rc, out, err, paths = self._run(
            "a.env", b"A=1\n", b"not an assignment\nB=2\n", "--json"
        )
        self.assertEqual(rc, 2, err)
        self.assertIn(f"envcheck: cannot read template {paths[0]}: ", err)
        payload = json.loads(out)
        # No D002 for B: there is no template to compare with.
        self.assertEqual(
            [(f["code"], f["file"]) for f in payload["findings"]],
            [("E001", paths[1])],
        )
        self.assertEqual(payload["summary"]["files_scanned"], 1)

    def test_json_report_names_the_file_that_was_not_read(self):
        # Empty findings alone would look like a pass in a saved report.
        for broken, role in (("a.env", "template"), ("b.env", "env")):
            with self.subTest(broken=broken):
                rc, out, err, paths = self._run(broken, b"A=1\n", b"A=1\n", "--json")
                self.assertEqual(rc, 2, err)
                payload = json.loads(out)
                self.assertEqual(payload["findings"], [])
                path = paths[broken == "b.env"]
                self.assertEqual(
                    payload["errors"],
                    [f"cannot read {role} {path}: RecursionError: too\\ndeep"],
                )
        rc, out, err, _ = self._run(None, b"A=1\n", b"A=1\n", "--json")
        self.assertEqual((rc, json.loads(out)["errors"]), (0, []), err)

    def test_no_finding_in_the_other_file_is_no_pass(self):
        for broken in ("a.env", "b.env"):
            with self.subTest(broken=broken):
                rc, out, err, _ = self._run(broken, b"A=1\n", b"A=1\n")
                self.assertEqual(rc, 2, err)
                self.assertEqual(out, "")
                self.assertNotIn("no issues", err)


class RefusedFile(unittest.TestCase):
    """A file that the system refuses to describe is not an absent one."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)

    def _write(self, name, data):
        with open(name, "wb") as fh:
            fh.write(data)

    def _run(self, refused, *args):
        """Run the command as if `refused` lay in a locked folder."""
        real_stat, real_parse = os.stat, cli.parse

        def denied(path):
            return PermissionError(13, "Permission denied", str(path))

        def stat(path, *a, **kw):
            if str(path) == refused:
                raise denied(path)
            return real_stat(path, *a, **kw)

        def parse(path):
            if str(path) == refused:
                raise denied(path)
            return real_parse(path)

        def exists(path, **kw):
            # As from Python 3.14 on; before, it raises.
            return str(path) != refused and os.path.lexists(str(path))

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(os, "stat", stat), \
                mock.patch.object(Path, "exists", exists), \
                mock.patch.object(cli, "parse", parse), \
                redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_default_env(self):
        self._write(".env.example", b"A=1\nnot an assignment\n")
        self._write(".env", b"A=1\n")
        rc, out, err = self._run(".env")
        self.assertEqual(rc, 2, err)
        self.assertIn(".env.example:2:1: E001", out)
        self.assertIn("envcheck: cannot read env .env: [Errno 13] Permission denied", err)
        self._write(".env.example", b"A=1\n")
        for args in ((), ("--json",)):
            with self.subTest(args=args):
                rc, _, err = self._run(".env", *args)
                self.assertEqual(rc, 2, err)
                self.assertIn("envcheck: cannot read env .env: ", err)
                self.assertNotIn("no issues", err)

    def test_named_file(self):
        self._write("weak.env", b"not an assignment\n")
        self._write("x.txt", b"A=1\n")
        for role, args in (("env", ("weak.env", "x.txt")),
                           ("template", ("x.txt", "weak.env"))):
            with self.subTest(role=role):
                rc, out, err = self._run("x.txt", *args)
                self.assertEqual(rc, 2, err)
                self.assertIn("weak.env:1:1: E001", out)
                self.assertIn(
                    f"envcheck: cannot read {role} x.txt: [Errno 13] Permission denied",
                    err,
                )
                rc, out, _ = self._run("x.txt", *args, "--json")
                self.assertEqual(rc, 2)
                self.assertEqual(
                    [(f["code"], f["file"]) for f in json.loads(out)["findings"]],
                    [("E001", "weak.env")],
                )

    def test_absent_file(self):
        self._write(".env.example", b"A=1\n")
        rc, _, err = self._run("other")
        self.assertEqual((rc, err), (0, "envcheck: no issues\n"))
        for args in ((".env.example", "none"), (".env.example", ".env.example/none"),
                     ("none", ".env.example")):
            with self.subTest(args=args):
                rc, _, err = self._run("other", *args)
                self.assertEqual(rc, 2)
                self.assertIn(" not found: ", err)


if __name__ == "__main__":
    unittest.main()
