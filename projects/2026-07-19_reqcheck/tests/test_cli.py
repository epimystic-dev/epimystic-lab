"""End-to-end CLI tests for reqcheck."""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from reqcheck.cli import main, EXIT_CLEAN, EXIT_WARN, EXIT_ERROR


OK_REQS = """\
# clean sample
requests==2.31.0
numpy==1.26.0
pyyaml==6.0.1
"""

BAD_REQS = """\
# a variety of issues
requsts==1.0
foo>=1.0
--trusted-host internal.example.com
git+https://example.com/foo/bar.git@main#egg=bar
-e ./local
foo==2.0
"""


class CliOnFixtureTests(unittest.TestCase):
    def _write(self, text: str) -> str:
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_ok_fixture_exits_clean(self):
        # Text-mode clean run: no findings on stdout (stdout stays empty so
        # `jq` / `test -s` CI wrappers do not choke), summary on stderr per
        # docs/CONVENTIONS.md Stdout / stderr discipline.
        path = self._write(OK_REQS)
        out = io.StringIO()
        err = io.StringIO()
        code = main([path], stdout=out, stderr=err)
        self.assertEqual(code, EXIT_CLEAN)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("no findings", err.getvalue())

    def test_bad_fixture_exits_error(self):
        path = self._write(BAD_REQS)
        out = io.StringIO()
        err = io.StringIO()
        code = main([path], stdout=out, stderr=err)
        # --trusted-host raises severity to error.
        self.assertEqual(code, EXIT_ERROR)
        # Warning rules should still be reported.
        text = out.getvalue()
        for rule in ("REQ-A001", "REQ-A003", "REQ-A004", "REQ-A005", "REQ-A006", "REQ-A008"):
            self.assertIn(rule, text, f"{rule} missing from output:\n{text}")

    def test_json_output_shape(self):
        path = self._write(BAD_REQS)
        out = io.StringIO()
        code = main([path, "--format", "json"], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(out.getvalue())
        # Post-0.3.0: wrapping object documented in docs/CONVENTIONS.md
        # Structured output. The pre-0.3.0 bare-array shape has been replaced.
        self.assertIsInstance(payload, dict)
        for top_key in ("tool", "version", "source", "findings", "summary"):
            self.assertIn(top_key, payload)
        self.assertEqual(payload["tool"], "reqcheck")
        self.assertEqual(payload["source"], path)
        self.assertIsInstance(payload["findings"], list)
        for row in payload["findings"]:
            for key in ("rule", "severity", "file", "line", "column", "message"):
                self.assertIn(key, row)
        summary = payload["summary"]
        self.assertEqual(summary["total_findings"], len(payload["findings"]))
        self.assertEqual(summary["files_scanned"], 1)
        # by_severity rolls up to the same vocabulary each finding carries,
        # so a consumer that reads `by_severity.error` sees the same term it
        # would see on each record under `severity`.
        self.assertIn("by_severity", summary)
        self.assertIn("error", summary["by_severity"])
        self.assertGreaterEqual(summary["by_severity"]["error"], 1)

    def test_missing_file_reports_and_exits_error(self):
        out = io.StringIO()
        err = io.StringIO()
        code = main(["/nonexistent/path/xxx.txt"], stdout=out, stderr=err)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("no such file", err.getvalue())

    def test_strict_promotes_warn_to_error(self):
        path = self._write("foo>=1.0\n")
        out = io.StringIO()
        code = main([path, "--strict"], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("ERROR REQ-A001", out.getvalue())

    def test_include_info_shows_a009(self):
        path = self._write("--index-url https://pypi.example.com/simple\n")
        out = io.StringIO()
        code = main([path, "--include-info"], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, EXIT_WARN)  # info is severity 'info' -> warn exit code
        self.assertIn("REQ-A009", out.getvalue())

    def test_info_hidden_by_default(self):
        path = self._write("--index-url https://pypi.example.com/simple\n")
        out = io.StringIO()
        code = main([path], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, EXIT_CLEAN)
        self.assertNotIn("REQ-A009", out.getvalue())

    def test_multi_file(self):
        p1 = self._write("foo==1.0\n")
        p2 = self._write("bar>=2.0\n")
        out = io.StringIO()
        code = main([p1, p2], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, EXIT_WARN)
        text = out.getvalue()
        self.assertIn(p2, text)


class HostileInputTests(unittest.TestCase):
    """Regression coverage for boundary inputs that previously raised
    tracebacks out of the CLI. Each test corresponds to a demonstrated
    pre-fix crash captured by the 2026-07-31 hostile-input probe."""

    def _write_bytes(self, data: bytes) -> str:
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        self.addCleanup(os.unlink, path)
        return path

    def test_directory_path_is_reported_not_traceback(self):
        # On Windows, open() of a directory raises PermissionError, not
        # IsADirectoryError; the POSIX-only handler would leak a traceback.
        d = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, d)
        out = io.StringIO()
        err = io.StringIO()
        code = main([d], stdout=out, stderr=err)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("is a directory", err.getvalue())
        self.assertIn(d, err.getvalue())

    def test_invalid_utf8_is_reported_not_traceback(self):
        # An 0xff byte in the middle of the file previously bubbled a
        # UnicodeDecodeError from fh.read().
        path = self._write_bytes(b"foo==1.0\n\xff\xfe\x00bar==2.0\n")
        out = io.StringIO()
        err = io.StringIO()
        code = main([path], stdout=out, stderr=err)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("not valid UTF-8", err.getvalue())
        self.assertIn(path, err.getvalue())

    def test_random_binary_is_reported_not_traceback(self):
        # A 4 KB blob of random bytes almost always trips utf-8 decoding.
        # Choose a deterministic non-UTF-8 payload for CI reproducibility.
        payload = bytes(range(256)) * 16  # 4096 bytes, includes 0xff, 0xfe etc.
        path = self._write_bytes(payload)
        out = io.StringIO()
        err = io.StringIO()
        code = main([path], stdout=out, stderr=err)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("not valid UTF-8", err.getvalue())


class ByteOrderMarkTests(unittest.TestCase):
    def test_utf16_and_utf32_files_are_read(self):
        # `pip freeze > requirements.txt` in Windows PowerShell 5.1 is UTF-16.
        for encoding in ("utf-16", "utf-32"):
            fd, path = tempfile.mkstemp(suffix=".txt")
            with os.fdopen(fd, "wb") as fh:
                fh.write("requsts==1.0\r\n".encode(encoding))
            self.addCleanup(os.unlink, path)
            out = io.StringIO()
            code = main([path], stdout=out, stderr=io.StringIO())
            self.assertEqual(code, EXIT_WARN, encoding)
            self.assertIn(":1: WARN REQ-A003", out.getvalue())

    def test_damaged_utf16_file_is_reported(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "wb") as fh:
            fh.write("foo==1.0\n".encode("utf-16")[:-1])
        self.addCleanup(os.unlink, path)
        err = io.StringIO()
        self.assertEqual(main([path], stdout=io.StringIO(), stderr=err), EXIT_ERROR)
        self.assertIn("not valid UTF-16", err.getvalue())


class IncludeTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="rqc_inc_")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def _write(self, name, text):
        path = os.path.join(self.root, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return path

    def _run(self, *args):
        out, err = io.StringIO(), io.StringIO()
        code = main(["--json"] + list(args), stdout=out, stderr=err)
        payload = json.loads(out.getvalue())
        found = [(f["rule"], f["file"], f["line"]) for f in payload["findings"]]
        return code, found, payload, err.getvalue()

    def test_included_file_is_checked_under_its_own_path(self):
        base = self._write("base.txt", "requsts==1.0\n")
        dev = self._write("dev.txt", "-r base.txt\n")
        code, found, payload, _ = self._run(dev)
        self.assertEqual(code, EXIT_WARN)
        self.assertEqual(found, [("REQ-A003", base, 1)])
        self.assertEqual(payload["source"], dev)
        self.assertEqual(payload["summary"]["files_scanned"], 2)

    def test_nested_includes_are_relative_to_the_including_file(self):
        self._write("base.txt", "foo==1.0\n")
        leaf = self._write("sub/leaf.txt", "bar>=1.0\n")
        self._write("sub/mid.txt", "-rleaf.txt\n--requirement=../base.txt\n")
        top = self._write("top.txt", "-r sub/mid.txt\n")
        code, found, payload, _ = self._run(top)
        self.assertEqual((code, found), (EXIT_WARN, [("REQ-A001", leaf, 1)]))
        self.assertEqual(payload["summary"]["files_scanned"], 4)

    def test_circular_include_ends_and_each_file_is_checked_once(self):
        a = self._write("a.txt", "-r b.txt\nfoo>=1.0\n")
        b = self._write("b.txt", "-r a.txt\nbar>=1.0\n")
        for args in ([a], [a, b]):
            code, found, payload, _ = self._run(*args)
            self.assertEqual(code, EXIT_WARN)
            self.assertEqual(found, [("REQ-A001", a, 2), ("REQ-A001", b, 2)])
            self.assertEqual(payload["source"], ",".join(args))
            self.assertEqual(payload["summary"]["files_scanned"], 2)

    def test_missing_include_is_an_error_that_names_the_line(self):
        dev = self._write("dev.txt", "foo==1.0\n-r gone.txt\n")
        code, found, _, err = self._run(dev)
        self.assertEqual((code, found), (EXIT_ERROR, []))
        self.assertIn("no such file: " + os.path.join(self.root, "gone.txt"), err)
        self.assertIn("(included at " + dev + ":2)", err)

    def test_include_that_is_no_possible_path_is_an_error(self):
        dev = self._write("dev.txt", "-r a" + chr(0) + "b.txt\n-r .\n")
        code, _, _, err = self._run(dev)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("<U+0000>", err)
        self.assertIn("is a directory", err)

    @unittest.skipUnless(os.path.exists("/dev/null"), "needs a device file")
    def test_include_of_a_device_is_an_error(self):
        dev = self._write("dev.txt", "-r /dev/null\n")
        code, _, _, err = self._run(dev)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("not a regular file: /dev/null", err)

    def test_include_of_something_that_is_no_regular_file_is_an_error(self):
        # The same branch on systems without device files.
        base = self._write("base.txt", "requsts==1.0\n")
        dev = self._write("dev.txt", "-r base.txt\n")
        with mock.patch("reqcheck.cli.os.path.isfile", return_value=False):
            code, found, _, err = self._run(dev)
        self.assertEqual((code, found), (EXIT_ERROR, []))
        self.assertIn("not a regular file: " + base, err)

    def test_no_follow(self):
        self._write("base.txt", "requsts==1.0\n")
        dev = self._write("dev.txt", "-r base.txt\n-r gone.txt\n")
        code, found, payload, _ = self._run("--no-follow", dev)
        self.assertEqual((code, found), (EXIT_CLEAN, []))
        self.assertEqual(payload["summary"]["files_scanned"], 1)

    def test_constraint_file_is_not_checked_and_stderr_says_so(self):
        self._write("limits.txt", "requsts>=1.0\n")
        dev = self._write("dev.txt", "foo==1.0\n-c limits.txt\n")
        code, found, _, err = self._run(dev)
        self.assertEqual((code, found), (EXIT_CLEAN, []))
        self.assertIn(dev + ":2: constraint file not checked: limits.txt", err)

    def test_remote_include_is_reported(self):
        dev = self._write("dev.txt", "-r https://example.invalid/base.txt\n")
        code, found, _, _ = self._run(dev)
        self.assertEqual((code, found), (EXIT_WARN, [("REQ-A014", dev, 1)]))


class ExampleFileTests(unittest.TestCase):
    """The example fixtures under examples/ are documented in README; make
    sure they behave the way the README claims."""

    def _examples_dir(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(here, "examples")

    def test_examples_ok_exits_clean(self):
        path = os.path.join(self._examples_dir(), "ok.txt")
        if not os.path.exists(path):
            self.skipTest("examples/ok.txt not shipped in this run")
        out = io.StringIO()
        code = main([path], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, EXIT_CLEAN, out.getvalue())

    def test_examples_bad_exits_error(self):
        path = os.path.join(self._examples_dir(), "bad.txt")
        if not os.path.exists(path):
            self.skipTest("examples/bad.txt not shipped in this run")
        out = io.StringIO()
        code = main([path], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, EXIT_ERROR, out.getvalue())

    def test_examples_bad_findings(self):
        # The new rules of 0.4.0 add nothing to the documented output.
        path = os.path.join(self._examples_dir(), "bad.txt")
        out = io.StringIO()
        main([path, "--json", "--include-info"], stdout=out, stderr=io.StringIO())
        self.assertEqual(
            [(f["line"], f["rule"]) for f in json.loads(out.getvalue())["findings"]],
            [
                (3, "REQ-A003"), (4, "REQ-A001"), (5, "REQ-A004"),
                (6, "REQ-A005"), (7, "REQ-A006"), (8, "REQ-A008"),
            ],
        )


class JsonAliasFlagTests(unittest.TestCase):
    """`--json` is a boolean shortcut for `--format json`. Third and final
    tool to converge on the single flag name documented in
    docs/CONVENTIONS.md (envcheck 2026-08-13, jwtcheck 2026-08-14). Before
    this change argparse would reject `--json` with SystemExit(2)."""

    def _write(self, text: str) -> str:
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_json_alias_produces_wrapping_object_on_findings(self):
        path = self._write(BAD_REQS)
        out = io.StringIO()
        code = main([path, "--json"], stdout=out, stderr=io.StringIO())
        # BAD_REQS contains --trusted-host (REQ-A005 error) so rc==EXIT_ERROR.
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(out.getvalue())
        self.assertIsInstance(payload, dict)
        rules = {row["rule"] for row in payload["findings"]}
        self.assertIn("REQ-A005", rules)

    def test_json_alias_clean_input_returns_zero_with_empty_findings(self):
        path = self._write(OK_REQS)
        out = io.StringIO()
        code = main([path, "--json"], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, EXIT_CLEAN)
        # Post-0.3.0: reqcheck now ships the lab-wide wrapping object. A
        # convergence-aware CI consumer can still confirm the payload came
        # from reqcheck even on a clean run, so we check `tool`/`version`
        # alongside the empty findings list - this is the deliberate
        # departure from the text-mode "zero bytes on clean stdout"
        # discipline that envcheck locked 2026-10-23 for the same reason.
        from reqcheck import __version__
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["tool"], "reqcheck")
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["source"], path)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["summary"]["total_findings"], 0)
        self.assertEqual(payload["summary"]["files_scanned"], 1)
        self.assertIsInstance(payload["summary"]["by_severity"], dict)

    def test_json_alias_output_matches_format_json_byte_for_byte(self):
        # The alias must be a faithful shortcut, not a parallel-but-diverging
        # code path. Proven by byte-for-byte identity on the same input.
        path = self._write(BAD_REQS)
        buf_alias, buf_legacy = io.StringIO(), io.StringIO()
        rc_alias = main([path, "--json"], stdout=buf_alias, stderr=io.StringIO())
        rc_legacy = main(
            [path, "--format", "json"], stdout=buf_legacy, stderr=io.StringIO()
        )
        self.assertEqual(rc_alias, rc_legacy)
        self.assertEqual(buf_alias.getvalue(), buf_legacy.getvalue())

    def test_json_wins_when_conflicting_format_text_also_given(self):
        # `--json` is the more explicit intent; when both flags are given
        # JSON must win so `--json` is safe to pass in a wrapper that also
        # inherits a legacy `--format text` default. (Matches envcheck /
        # jwtcheck last-wins-by-specificity semantics.)
        path = self._write(BAD_REQS)
        buf = io.StringIO()
        code = main(
            [path, "--json", "--format", "text"], stdout=buf, stderr=io.StringIO()
        )
        self.assertEqual(code, EXIT_ERROR)
        # Text formatter would produce a "REQ-A005:" prefixed line, not JSON.
        json.loads(buf.getvalue())  # would raise if text formatter had run


class VersionFlagTests(unittest.TestCase):
    """Parity with jsonlcheck / jwtcheck / licensechain / aicontribcheck /
    skillcheck: `--version` prints `reqcheck <version>` on stdout and exits 0.
    CI consumers that log tool versions rely on this."""

    def test_version_prints_name_and_version_and_exits_zero(self):
        # argparse's action="version" writes to sys.stdout directly, bypassing
        # the stdout= argument main() accepts. redirect_stdout patches sys.stdout
        # itself, so this captures argparse's write.
        from reqcheck import __version__
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(buf.getvalue().strip(), f"reqcheck {__version__}")


if __name__ == "__main__":
    unittest.main()
