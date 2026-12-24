"""Same input, same bytes; and no result depends on today's date."""

from __future__ import annotations

import functools
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tests.support import DONE, OLD, ROOT, USES_OLD, TreeCase, entry, side_by_side, start

BUSY = dict(DONE, **{
    "b.py": USES_OLD, "jobs/c.py": USES_OLD, "jobs/d.js": "oldName();\nOldName();\nold_name();\n", "o.py": OLD,
    "requirements.txt": "old_name\nnew_name\n", "guide.md": "Call old_name first.\n", "c.yml": "old_name: 1\nx: OLD_NAME\n",
    "longer.py": "old_name_a()\nold_name_b()\nmy_old_name()\n", "x.zip": b"PK\x03\x04", "y.bin": b"\x00old_name\x00",
    ".git/x": "old_name\n", "node_modules/x.js": "old_name\n", "tests/t.py": "m.old_name()\nm.new_name()\n"})
RECORD = [entry("both-running", until="2027-03-31", allow=[
    {"path": "jobs", "uses": 9, "why": "later"}, {"path": "gone.py", "why": "later"}]), entry(old="my_old_name")]


class SameBytes(TreeCase):
    def both(self):
        """The bytes of a run with a record, then of one without; the record stays in the folder."""
        return [self.run_on({}, record=RECORD)[2:], self.run_on({})[2:]]

    def test_again_and_in_another_order(self):
        self.write(BUSY)
        first = self.both()
        self.assertTrue(first[0][0] and first[1][0])
        self.assertEqual(self.both(), first)
        self.fresh()
        self.write(dict(reversed(list(BUSY.items()))))
        self.assertEqual(self.both(), first)

    def test_with_another_hash_seed(self):
        self.write(BUSY)
        calls = [functools.partial(start, *form, "old_name", "new_name", cwd=self.dir, PYTHONHASHSEED=seed)
                 for form in ((), ("--json",)) for seed in ("0", "4242")]
        done = side_by_side(calls)
        for runs in (done[:2], done[2:]):
            self.assertEqual(runs[0].returncode, 2)
            self.assertTrue(runs[0].stdout)
            self.assertEqual({(r.returncode, r.stdout, r.stderr) for r in runs}, {(2, runs[0].stdout, runs[0].stderr)})

    def test_the_order_of_a_file_list_changes_nothing(self):
        self.write(BUSY)
        names = [p for p in BUSY if not p.startswith((".git/", "node_modules/"))]
        lists = [names, list(reversed(names)), sorted(names) + [names[0]]]
        out = {self.run_on({}, "old_name", "new_name", "--files-from", "-", stdin="\n".join(x).encode()).out for x in lists}
        self.assertEqual(len(out), 1)

    def test_findings_are_in_a_fixed_order(self):
        doc = self.run_on(BUSY).doc
        order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
        ranks = [order[f["severity"]] for f in doc["findings"]]
        self.assertEqual(ranks, sorted(ranks))
        for case in doc["summary"]["replacements"]:
            for key in ("old_in_use", "new_in_use", "old_in_words", "new_not_counted"):
                places = [(m["path"], m["line"], m["col"]) for m in case[key]]
                self.assertEqual(places, sorted(places), key)


class NoClock(TreeCase):
    def test_another_day_gives_the_same_bytes(self):
        """Neither the clock nor the age of a file is looked at."""
        self.write(BUSY)
        want = self.run_on({}, record=RECORD)[2:]
        checked = self.run_on({}, "--today", "2027-03-01", record=RECORD)[2:]
        for day in (0, 4102444800):
            for folder, _, names in os.walk(self.dir):
                for name in names:
                    os.utime(os.path.join(folder, name), (day, day))
            with mock.patch.object(time, "time", lambda: float(day)), mock.patch.object(time, "time_ns", lambda: day * 10 ** 9), \
                    mock.patch.object(time, "localtime", lambda *a: time.gmtime(day)):
                self.assertEqual(self.run_on({}, record=RECORD)[2:], want)
                self.assertEqual(self.run_on({}, "--today", "2027-03-01", record=RECORD)[2:], checked)

    def test_no_date_from_today_in_the_report(self):
        self.write(BUSY)
        for args in ((), ("--json",)):
            code, out, err = self.call(*args, "old_name", "new_name")
            self.assertNotIn(time.strftime("%Y-%m-%d"), out + err)


class NothingIsChanged(TreeCase):
    def test_the_tree_is_only_read(self):
        self.write(BUSY)

        def picture():
            seen = {}
            for folder, dirs, names in os.walk(self.dir):
                for name in names:
                    path = os.path.join(folder, name)
                    with open(path, "rb") as fh:
                        seen[path] = (fh.read(), os.stat(path).st_mtime_ns)
                seen[folder] = sorted(dirs)
            return seen
        before = picture()
        self.call("old_name", "new_name")
        self.call("--json", "old_name", "new_name")
        self.assertEqual(picture(), before)

    def python(self, *args):
        """Start Python in the tree twice: as it is, and without sys.orig_argv, which Python 3.9 does not have."""
        with tempfile.TemporaryDirectory() as aside:
            with open(os.path.join(aside, "sitecustomize.py"), "w", encoding="ascii") as fh:
                fh.write("import sys\nvars(sys).pop('orig_argv', None)\n")
            paths = (ROOT, os.pathsep.join((ROOT, aside)))
            return side_by_side([functools.partial(
                subprocess.run, [sys.executable, *args], cwd=self.dir, capture_output=True, timeout=60,
                env=dict(os.environ, PYTHONPATH=path, PYTHONDONTWRITEBYTECODE="1")) for path in paths])

    def test_code_in_the_tree_is_not_run(self):
        """A file named like a standard module that this tool loads, in the folder where the tool is started."""
        trap = "raise SystemExit(0)\n"
        names = ("json.py", "argparse.py", "fnmatch.py", "dataclasses.py", "conftest.py")
        self.write(dict(DONE, **dict({name: trap for name in names}, **{"b.py": USES_OLD})))
        for form in (("-m", "replacecheck"), ("-mreplacecheck",), ("-Bm", "replacecheck.__main__"), ("-mreplacecheck.__main__",)):
            for r in self.python(*form, "old_name", "new_name"):
                with self.subTest(form=form):
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertIn(b"BOTH RUNNING", r.stdout)

    def test_another_program_can_import_the_package(self):
        self.write({"tool/__init__.py": "import replacecheck\n", "tool/__main__.py": "import helper\nprint(helper.X)\n",
                    "helper.py": "X = 'found'\n"})
        for args in ((), ("-m", "replacecheck")):
            for r in self.python("-m", "tool", *args):
                with self.subTest(args=args):
                    self.assertEqual((r.returncode, r.stdout.strip()), (0, b"found"), r.stderr)

    def test_nothing_is_taken_away_where_python_adds_no_folder(self):
        """With -I the first entry of sys.path is not the current folder."""
        code = ("import sys; sys.argv[:1] = ['-m']; sys.orig_argv = ['python', '-I', '-m', 'replacecheck']; "
                "sys.path.insert(0, %r); before = list(sys.path); import replacecheck; print(sys.path == before)" % ROOT)
        for r in self.python("-I", "-c", code):
            self.assertEqual((r.returncode, r.stdout.strip()), (0, b"True"), r.stderr)


if __name__ == "__main__":
    unittest.main()
