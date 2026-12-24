"""What could not be read is reported, and the verdict is not "allowed".

The unread part may hold a ban. The rest of the repository is still judged.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from aicontribcheck import cli, scanner
from aicontribcheck.scanner import MAX_FILE_BYTES


ALLOW = "AI-generated contributions are welcome.\n"
BAN = "AI-generated contributions are not accepted.\n"


def _refuse(name, folder):
    """Replacement for a function of os that fails for one folder only."""
    real = getattr(os, name)

    def refuse(path=".", *args, **kwargs):
        if not isinstance(path, int) and os.path.abspath(path) == folder:
            raise PermissionError(13, "Permission denied", path)
        return real(path, *args, **kwargs)

    return mock.patch.object(os, name, refuse)


class NotRead(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.abspath(tmp.name)

    def _write(self, name, text):
        path = os.path.join(self.root, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def _run(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main([self.root, *args])
        self.assertNotIn("internal error", err.getvalue())
        return rc, out.getvalue()

    def _run_locked(self, folder, *args):
        with _refuse("listdir", folder), _refuse("scandir", folder):
            return self._run(*args)

    def _unread(self, out):
        report = json.loads(out)
        return report["verdict"], [
            (f["path"], f["read_error"]) for f in report["files"] if f["read_error"]
        ]

    def test_everything_read_is_allowed(self):
        self._write("CONTRIBUTING.md", ALLOW)
        self._write(".github/README.md", "Hello\n")
        self.assertEqual(self._run()[0], 0)

    def test_locked_folder_below_the_root(self):
        self._write("CONTRIBUTING.md", ALLOW)
        folder = os.path.dirname(self._write(".github/AI_POLICY.md", BAN))
        rc, out = self._run_locked(folder, "--json")
        self.assertEqual(rc, 1)
        verdict, unread = self._unread(out)
        self.assertEqual(verdict, "unknown")
        self.assertEqual([path for path, _ in unread], [folder])
        self.assertIn("Permission denied", unread[0][1])
        self.assertIn("AICONTRIB-002", out)
        self.assertEqual(self._run_locked(folder, "--strict")[0], 2)
        rc, out = self._run_locked(folder)
        self.assertEqual(rc, 1)
        self.assertIn("  not read        : ", out)
        self.assertIn(".github: list failed: ", out)

    def test_locked_root(self):
        self._write("CONTRIBUTING.md", BAN)
        # The folders below it can still be read.
        self._write("docs/CONTRIBUTING.md", ALLOW)
        rc, out = self._run_locked(self.root, "--json")
        self.assertEqual(rc, 1)
        verdict, unread = self._unread(out)
        self.assertEqual(verdict, "unknown")
        self.assertEqual([path for path, _ in unread], [self.root])
        self.assertIn("AICONTRIB-002", out)

    def test_ban_elsewhere_stays_a_ban(self):
        self._write("CONTRIBUTING.md", BAN)
        folder = os.path.dirname(self._write("docs/README.md", ALLOW))
        rc, out = self._run_locked(folder, "--json")
        self.assertEqual(rc, 2)
        self.assertEqual(self._unread(out)[0], "banned")

    def test_folder_whose_files_cannot_be_opened(self):
        # On POSIX a folder with "r" but without "x" can be listed, but the
        # system does not say what the names in it are.
        self._write("CONTRIBUTING.md", ALLOW)
        policy = self._write(".github/AI_POLICY.md", BAN)
        below = os.path.join(self.root, ".github", "PULL_REQUEST_TEMPLATE")
        real = {name: getattr(os.path, name) for name in ("isfile", "isdir", "getsize")}

        def refused(path):
            return os.path.abspath(path) in (policy, below)

        def getsize(path):
            if refused(path):
                raise PermissionError(13, "Permission denied", path)
            return real["getsize"](path)

        with _refuse("stat", policy), _refuse("stat", below), \
                mock.patch.object(os.path, "getsize", getsize), \
                mock.patch.object(os.path, "isfile",
                                  lambda p: not refused(p) and real["isfile"](p)), \
                mock.patch.object(os.path, "isdir",
                                  lambda p: not refused(p) and real["isdir"](p)):
            rc, out = self._run("--json")
        self.assertEqual(rc, 1)
        verdict, unread = self._unread(out)
        self.assertEqual(verdict, "unknown")
        self.assertEqual([path for path, _ in unread], [policy, below])

    def test_file_that_is_too_large(self):
        self._write("CONTRIBUTING.md", ALLOW)
        path = self._write("README.md", "x" * (MAX_FILE_BYTES + 1))
        rc, out = self._run("--json")
        self.assertEqual(rc, 1)
        verdict, unread = self._unread(out)
        self.assertEqual(verdict, "unknown")
        self.assertEqual([p for p, _ in unread], [path])

    def test_more_files_than_the_limit(self):
        self._write("CONTRIBUTING.md", ALLOW)
        self._write("README.md", "Hello\n")
        with mock.patch.object(scanner, "MAX_FILES", 2):
            # As many files as the limit allows: nothing was left out.
            self.assertEqual(self._run()[0], 0)
            first = self._write("docs/AI_POLICY.md", BAN)
            self._write("docs/README.md", "Hello\n")
            rc, out = self._run("--json")
            self.assertEqual(rc, 1)
            self.assertEqual(
                self._unread(out),
                ("unknown", [(self.root, "more than 2 policy files: 2 not read, "
                                         f"the first is {first}")]),
            )
            self.assertEqual(self._run("--strict")[0], 2)
            self.assertIn(": more than 2 policy files: ", self._run()[1])

    def test_locked_folder_behind_the_limit(self):
        self._write("CONTRIBUTING.md", ALLOW)
        folder = os.path.dirname(self._write("docs/AI_POLICY.md", BAN))
        with mock.patch.object(scanner, "MAX_FILES", 1):
            rc, out = self._run_locked(folder, "--json")
            self.assertEqual(rc, 1)
            verdict, unread = self._unread(out)
            self.assertEqual(verdict, "unknown")
            self.assertEqual([path for path, _ in unread], [folder])
            self._write(".github/README.md", "Hello\n")
            unread = self._unread(self._run_locked(folder, "--json")[1])[1]
            self.assertEqual([path for path, _ in unread], [folder, self.root])

    def _assert_scanned(self, count, run):
        rc, out = run()
        self.assertIn(f"  files scanned   : {count}\n", out)
        report = json.loads(run("--json")[1])
        self.assertEqual(report["summary"]["files_scanned"], count)

    def test_only_what_was_read_counts_as_scanned(self):
        self._write("CONTRIBUTING.md", BAN)
        folder = os.path.dirname(self._write("docs/README.md", "Hello\n"))
        self._assert_scanned(2, self._run)
        self._assert_scanned(1, lambda *args: self._run_locked(folder, *args))
        with mock.patch.object(scanner, "MAX_FILES", 1):
            self._assert_scanned(1, self._run)
        self._write("README.md", "x" * (MAX_FILE_BYTES + 1))
        self._assert_scanned(2, self._run)

    def _run_with_crash(self, name):
        real = cli.run_rules

        def rules(fs, text):
            if os.path.basename(fs.path) == name:
                raise RecursionError("too\ndeep")
            real(fs, text)

        with mock.patch.object(cli, "run_rules", rules):
            return self._run("--json")

    def test_one_file_does_not_end_the_run(self):
        path = self._write("AGENTS.md", "Hello\n")
        self._write("CONTRIBUTING.md", ALLOW)
        rc, out = self._run_with_crash("AGENTS.md")
        self.assertEqual(rc, 1)
        self.assertEqual(
            self._unread(out),
            ("unknown", [(path, "not judged: RecursionError: too\\ndeep")]),
        )
        self._write("README.md", BAN)
        rc, out = self._run_with_crash("AGENTS.md")
        self.assertEqual(rc, 2)
        self.assertIn("AICONTRIB-001", out)


if __name__ == "__main__":
    unittest.main()
