"""End-to-end CLI tests."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from jsonldiff.cli import main


class CLIFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jsonldiff_")

    def tearDown(self):
        for p in Path(self.tmp).glob("*"):
            p.unlink()
        os.rmdir(self.tmp)

    def _write(self, name: str, content: str) -> str:
        p = Path(self.tmp) / name
        p.write_bytes(content.encode("utf-8"))
        return str(p)


class CLIBehavior(CLIFixture):
    def test_equal_returns_zero(self):
        a = self._write("a.jsonl", '{"x":1}\n')
        b = self._write("b.jsonl", '{"x":1}\n')
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main([a, b, "--quiet"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue(), "")

    def test_differences_default_still_zero_without_exit_code(self):
        a = self._write("a.jsonl", '{"x":1}\n')
        b = self._write("b.jsonl", '{"x":2}\n')
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main([a, b, "--quiet"])
        self.assertEqual(rc, 0)
        self.assertIn("x:", out.getvalue())

    def test_exit_code_flag_returns_one_on_diffs(self):
        a = self._write("a.jsonl", '{"x":1}\n')
        b = self._write("b.jsonl", '{"x":2}\n')
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = main([a, b, "--exit-code", "--quiet"])
        self.assertEqual(rc, 1)

    def test_a_limit_never_hides_every_difference(self):
        a = self._write("a.jsonl", '{"x":1,"y":1}\n')
        b = self._write("b.jsonl", '{"x":2,"y":2}\n')
        for limit, code, lines in (("0", 2, 0), ("-1", 2, 0), ("x", 2, 0), ("1", 1, 1), ("9", 1, 2)):
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(limit=limit), redirect_stdout(out), redirect_stderr(err):
                try:
                    rc = main([a, b, "--max-diffs", limit, "--exit-code"])
                except SystemExit as exc:
                    rc = exc.code
                self.assertEqual((rc, len(out.getvalue().splitlines())), (code, lines))
                self.assertNotIn("no differences", err.getvalue())

    def test_missing_input_returns_two(self):
        a = self._write("a.jsonl", '{"x":1}\n')
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            rc = main([a, "no-such-file.jsonl"])
        self.assertEqual(rc, 2)

    def test_parse_error_returns_two(self):
        a = self._write("a.jsonl", "not-json\n")
        b = self._write("b.jsonl", '{"x":1}\n')
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = main([a, b, "--quiet"])
        self.assertEqual(rc, 2)

    def test_json_format_emits_ndjson(self):
        a = self._write("a.jsonl", '{"x":1,"y":2}\n')
        b = self._write("b.jsonl", '{"x":9,"y":2}\n')
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            main([a, b, "--format", "json", "--quiet"])
        records = [json.loads(l) for l in out.getvalue().splitlines() if l.strip()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["kind"], "changed")
        self.assertEqual(records[0]["path"], "x")
        self.assertEqual(records[0]["baseline"], 1)
        self.assertEqual(records[0]["candidate"], 9)

    def test_ignore_flag_repeats(self):
        a = self._write("a.jsonl", '{"m":{"acc":1},"t":1}\n')
        b = self._write("b.jsonl", '{"m":{"acc":2},"t":2}\n')
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = main([a, b, "--ignore", "m", "--ignore", "t", "--exit-code", "--quiet"])
        self.assertEqual(rc, 0)

    def test_key_mode(self):
        a = self._write("a.jsonl", '{"id":"a","v":1}\n{"id":"b","v":2}\n')
        b = self._write("b.jsonl", '{"id":"b","v":22}\n{"id":"a","v":1}\n')
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = main([a, b, "--key", "id", "--format", "json", "--exit-code", "--quiet"])
        self.assertEqual(rc, 1)
        records = [json.loads(l) for l in out.getvalue().splitlines() if l.strip()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["key"], "b")


class SameFileTwice(CLIFixture):
    def test_a_file_never_differs_from_itself(self):
        examples = Path(__file__).resolve().parent.parent / "examples"
        files = [str(p) for p in examples.glob("*.jsonl")]
        self.assertTrue(files)
        files.append(self._write(
            "undefined.jsonl",
            '{"id":1,"bleu":NaN}\n{"id":true,"bleu":[Infinity,-Infinity,-0.0]}\n',
        ))
        for f in files:
            for mode in ([], ["--key", "id"]):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = main([f, f, "--exit-code"] + mode)
                self.assertEqual((rc, out.getvalue()), (0, ""), f)


class VersionFlag(unittest.TestCase):
    """Parity with every other CLI in the lab: `--version` prints
    `jsonldiff <version>` on stdout and exits 0. CI consumers and the
    house-invariant checker (`tools/lab_project_check.py`) both rely on it."""

    def test_version_prints_name_and_version_and_exits_zero(self):
        from jsonldiff import __version__
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            with self.assertRaises(SystemExit) as cm:
                main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(buf_out.getvalue().strip(), f"jsonldiff {__version__}")


if __name__ == "__main__":
    unittest.main()
