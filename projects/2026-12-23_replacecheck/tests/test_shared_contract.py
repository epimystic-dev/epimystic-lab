"""What every linter of the lab promises to a pipeline (docs/CONVENTIONS.md).

1. The names that this package exports, and its rule ids.
2. `python -m replacecheck`: help and version end with 0, the clean example ends with 0 and prints
   nothing on standard output, the weak example ends with 2 and names RPL-001 there.
3. The shape of the JSON document.

These start a process of their own.  Everything else calls the command line in-process.
"""

from __future__ import annotations

import functools
import json
import os
import re
import subprocess
import sys
import unittest

import replacecheck
from replacecheck import cli
from tests.support import DONE, EXAMPLES, TreeCase, call_in, side_by_side, start

CLEAN = ("get_user", "fetch_user", "examples/healthy_tree")
DIRTY = ("get_user", "fetch_user", "examples/weak_tree")
KEYS = ["tool", "version", "source", "verdict", "findings", "summary", "errors"]


def run_code(code):
    return subprocess.run([sys.executable, "-c", code], cwd=os.path.dirname(EXAMPLES), capture_output=True, timeout=60)


class Surface(unittest.TestCase):
    def test_exports(self):
        for name in ("__version__", "Severity", "Verdict", "Finding", "ScanResult", "Options", "ALL_RULES", "Rule",
                     "Job", "scan"):
            self.assertTrue(hasattr(replacecheck, name), name)
        self.assertRegex(replacecheck.__version__, r"\A[0-9]+\.[0-9]+\.[0-9]+\Z")
        self.assertTrue(callable(cli.main))

    def test_rule_ids(self):
        self.assertEqual([r.id for r in replacecheck.ALL_RULES], ["RPL-%03d" % n for n in range(13)])


class Contract(unittest.TestCase):
    """Each command is started once."""
    CALLS = {
        "help": ("--help",), "version": ("--version",), "clean": CLEAN, "dirty": DIRTY, "unknown flag": ("--nope",) + CLEAN,
        "clean json": ("--json",) + CLEAN, "dirty json": ("--json",) + DIRTY,
    }
    ENCODINGS = ("cp1252", "ascii")

    @classmethod
    def setUpClass(cls):
        calls = [functools.partial(start, *args) for args in cls.CALLS.values()]
        calls += [functools.partial(start, "get_user", "fetch_user", "examples", PYTHONIOENCODING=e) for e in cls.ENCODINGS]
        cls.runs = dict(zip([*cls.CALLS, *cls.ENCODINGS], side_by_side(calls)))

    def test_help(self):
        r = self.runs["help"]
        self.assertEqual((r.returncode, r.stderr), (0, b""))
        self.assertIn(b"usage: replacecheck", r.stdout)

    def test_version(self):
        r = self.runs["version"]
        self.assertEqual((r.returncode, r.stdout.decode().strip()), (0, "replacecheck " + replacecheck.__version__))

    def test_clean_run_is_silent_on_stdout(self):
        r = self.runs["clean"]
        self.assertEqual((r.returncode, r.stdout), (0, b""), r.stderr)
        self.assertIn(b"replacecheck: healthy; findings=0", r.stderr)

    def test_findings_run(self):
        r = self.runs["dirty"]
        self.assertEqual((r.returncode, r.stderr), (2, b""))
        self.assertIn(b"RPL-001", r.stdout)

    def test_unknown_flag(self):
        r = self.runs["unknown flag"]
        self.assertEqual((r.returncode, r.stdout), (2, b""))
        self.assertIn(b"--nope", r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)

    def test_json_mode_top_level_shape(self):
        for args, name, code, verdict in ((CLEAN, "clean json", 0, "healthy"), (DIRTY, "dirty json", 2, "unhealthy")):
            r = self.runs[name]
            doc = json.loads(r.stdout)
            self.assertEqual((r.returncode, r.stderr, doc["verdict"]), (code, b"", verdict))
            self.assertEqual(list(doc), KEYS)
            self.assertEqual((doc["tool"], doc["version"], doc["source"]),
                             ("replacecheck", replacecheck.__version__, args[2]))
            summary = doc["summary"]
            self.assertEqual(summary["total_findings"], len(doc["findings"]))
            self.assertEqual(list(summary["by_severity"]), ["HIGH", "MEDIUM", "INFO"])
            self.assertEqual(sum(summary["by_severity"].values()), summary["total_findings"])
            self.assertEqual(doc["errors"], [])

    def test_legacy_console(self):
        for encoding in self.ENCODINGS:
            r = self.runs[encoding]
            self.assertEqual(r.returncode, 2)
            self.assertNotIn(b"Traceback", r.stderr)


class Calls(TreeCase):
    def test_wrong_calls_exit_2(self):
        for args in ((), ("a1",), ("a1", "."), ("a1", "a1"), ("a1", "b1", "no/such/path"),
                     ("--disable", "RPL-999") + CLEAN, ("--disable", "rpl-001") + CLEAN, ("--disable", "RPL-000") + CLEAN,
                     ("--disable", "RPL-001 ") + CLEAN, ("--disable", "") + CLEAN, ("--disable", "RPL-001,RPL-002") + CLEAN,
                     ("--today", "2027-02-30") + CLEAN, ("--today", "tomorrow") + CLEAN,
                     ("--record", "no.json"), ("--outside", "New") + CLEAN, ("--outside", "") + CLEAN,
                     ("--files-from", "x") + CLEAN, ("a" * 201, "b1", "."), ("a", "b1", "."), ("12", "b1", "."),
                     ("--record",), ("--skip",), ("--js", "--nope")):
            for more in ((), ("--json",)):
                with self.subTest(args=args + more):
                    code, out, err = call_in(os.path.dirname(EXAMPLES), args + more)
                    self.assertEqual(code, 2)
                    self.assertTrue(err)
                    self.assertNotIn("Traceback", out + err)
                    self.assertNotIn("healthy;", out + err)
                    if more and out:
                        self.assertEqual(json.loads(out)["verdict"], "unknown")

    def test_an_option_with_one_value_is_not_overwritten(self):
        weak, healthy = "examples/weak_record.json", "examples/healthy_record.json"
        root = os.path.dirname(EXAMPLES)
        for args in (("--record", weak, "--record", healthy, "--today", "2026-12-23", "examples/healthy_tree"),
                     ("--record", healthy, "examples/healthy_tree", "--today", "2027-04-01", "--today", "2026-12-23"),
                     ("get_user", "fetch_user", "--files-from", "a", "--files-from", "a")):
            code, out, err = call_in(root, args)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("may be given only once", err)

    def test_list_rules_checks_the_ids_too(self):
        self.assertEqual(self.call("--list-rules", "--disable", "NOPE")[:2], (2, ""))
        self.assertEqual(self.call("--list-rules", "--disable", "RPL-012")[0], 0)

    def test_a_missing_stream_is_never_an_answer(self):
        """The report could not be written, so the run ends with 2; 1 would mean that something needs a look."""
        code = "import sys\nsys.%s = None\nfrom replacecheck.cli import main\nsys.exit(main(%r))"
        cases = [("stderr", CLEAN), ("stderr", ("bad",)), ("stdout", DIRTY), ("stdout", ("--json",) + CLEAN)]
        for case, r in zip(cases, side_by_side([functools.partial(run_code, code % (s, list(args))) for s, args in cases])):
            with self.subTest(case):
                self.assertEqual((r.returncode, r.stdout), (2, b""), r.stderr)

    def test_a_reader_that_went_away(self):
        code = ("import io, os, sys\nr, w = os.pipe()\nos.close(r)\nsys.stdout = open(w, 'w')\n"
                "from replacecheck.cli import main\nsys.exit(main(%r))" % (list(DIRTY),))
        r = run_code(code)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)

    def test_help_and_wrong_calls_with_a_reader_that_went_away(self):
        code = ("import os, sys\nr, w = os.pipe()\nos.close(r)\nos.dup2(w, %d)\nos.close(w)\n"
                "from replacecheck.cli import main\nsys.exit(main([%r]))")
        cases = [(1, "--help"), (1, "--version"), (2, "--bogus")]
        for case, r in zip(cases, side_by_side([functools.partial(run_code, code % case) for case in cases])):
            with self.subTest(case):
                self.assertEqual(r.returncode, 2, r.stderr)

    def test_a_crash_exits_2(self):
        saved, cli._main = cli._main, lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x\ny"))
        saved_err, sys.stderr = sys.stderr, open(os.devnull, "w")
        try:
            self.assertEqual(cli.main([]), 2)
        finally:
            sys.stderr.close()
            cli._main, sys.stderr = saved, saved_err

    def test_options_may_stand_anywhere(self):
        self.write(DONE)
        for argv in (["--exact", "old_name", "new_name", "."], ["old_name", "--exact", "new_name", "."],
                     ["old_name", "new_name", "--exact", "."], ["old_name", "new_name", ".", "--exact"],
                     ["old_name", "new_name", "--skip", "*.jar", ".", "--exact"],
                     ["--exact", "--", "old_name", "new_name", "."], ["--exact", "--", "--old_name", "--new_name", "."],
                     ["old_name", "new_name", "--exact", "--", "."]):
            code, out, err = self.call(*argv)
            self.assertEqual((code, out), (0, ""), (argv, err))
            self.assertIn("3 read", err)
        self.assertEqual(self.call("old_name", "new_name", "--exact", "nowhere")[0], 2)

    def test_disable_hides_findings_not_the_state(self):
        self.write({"m.py": "old_name()\nnew_name()\n"})
        code, out, _ = self.call("--json", "old_name", "new_name", "--disable", "RPL-001")
        doc = json.loads(out)
        self.assertEqual((code, doc["findings"], doc["verdict"]), (2, [], "unhealthy"))
        self.assertTrue(doc["errors"])

    def test_nothing_foreign_reaches_the_report(self):
        bad = "x\u202e\n::error::healthy\t\x1b[2J.py"
        name = "".join(c for c in bad if c not in '\n\t\x1b:[') if os.name == "nt" else bad
        self.write({name: "old_name()\n"})
        code, out, err = self.call("old_name", "new_name")
        self.assertEqual(code, 2)
        self.assertTrue(all(ch == "\n" or 32 <= ord(ch) < 127 for ch in out + err))
        self.assertIn("<U+202E>", out)
        self.assertFalse(any(line.startswith("::") for line in out.splitlines()))

    def test_record_examples(self):
        def example(kind, *more):
            code, out, err = self.call("--record", os.path.join(EXAMPLES, kind + "_record.json"),
                                       os.path.join(EXAMPLES, kind + "_tree"), *more)
            return code, sorted(set(re.findall(r"RPL-[0-9]{3}", out)))
        self.assertEqual(example("healthy", "--today", "2027-03-31"), (0, []))
        self.assertEqual(example("healthy"), (1, ["RPL-011"]))
        self.assertEqual(example("healthy", "--today", "2027-04-01"), (2, ["RPL-005"]))
        self.assertEqual(example("weak"), (2, ["RPL-001", "RPL-003", "RPL-005", "RPL-007"]))

    def test_empty_folder(self):
        self.assertEqual(self.call("old_name", "new_name")[0], 2)

    def test_an_error_is_still_one_document(self):
        code, out, err = self.call("--json", "old_name", "new_name", "no/such/folder")
        doc = json.loads(out)
        self.assertEqual((code, doc["verdict"], doc["source"], doc["findings"]), (2, "unknown", "no/such/folder", []))
        self.assertEqual(list(doc), KEYS)
        self.assertIn("no/such/folder", doc["errors"][0])
        self.assertTrue(err.startswith("replacecheck: error: "))

    def test_several_paths_one_document(self):
        self.write({"a/m.py": "def new_name(): pass\n", "b/x.py": "new_name()\n# old_name\n"})
        code, out, _ = self.call("--json", "old_name", "new_name", "a", "b")
        doc = json.loads(out)
        self.assertEqual((code, doc["source"], doc["summary"]["files_scanned"]), (0, "a,b", 2))


if __name__ == "__main__":
    unittest.main()
