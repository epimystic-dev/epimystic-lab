"""Bad input is never healthy: exit code 2, a message on standard error, no traceback.

One class for each part of the fail-closed checklist: the scope, the bytes of a file, the record, the clock,
rule ids, printing.
"""

from __future__ import annotations

import builtins
import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from replacecheck import ALL_RULES
from replacecheck.cli import main
from tests.support import DONE, NEW, NOTE, OLD, ROOT, USES_NEW, USES_OLD, TreeCase, entry

PLAIN = ("old_name", "new_name")


class FailClosed(TreeCase):
    def refused(self, *args, stdin=None, says=""):
        """No answer: exit 2, `unknown`, one JSON document, a message on standard error."""
        code, out, err = self.call(*args, stdin=stdin)
        self.assertEqual((code, out), (2, ""), (args, err))
        self.assertTrue(err.startswith("replacecheck: error: "), err)
        self.assertNotIn("Traceback", err)
        self.assertIn(says, err)
        self.assertTrue(all(ch == "\n" or 32 <= ord(ch) < 127 for ch in err), ascii(err))
        code, out, err = self.call("--json", *args, stdin=stdin)
        doc = json.loads(out)
        self.assertEqual((code, doc["verdict"], doc["findings"]), (2, "unknown", []))
        self.assertTrue(doc["errors"])
        return doc

    def not_read(self, r, *paths):
        self.assertEqual((r.code, r.states), (2, ["unproven"]), r.doc["findings"])
        self.assertEqual([n["path"] for n in r.doc["summary"]["not_read"]], list(paths))
        self.assertEqual([f["path"] for f in r.of("RPL-000")], list(paths))


class TheScope(FailClosed):
    def test_paths_that_give_nothing(self):
        self.write({"docs/empty/x": ""})
        self.remove("docs/empty/x")
        for path in ("missing", "docs", "docs/empty", "", "missing/deeper.py"):
            with self.subTest(path):
                self.refused(*PLAIN, path)

    def test_one_missing_path_among_good_ones(self):
        self.write(DONE)
        self.refused(*PLAIN, ".", "missing", says="missing")

    def test_everything_skipped(self):
        self.write(DONE)
        self.refused(*PLAIN, "--skip", "*")

    def test_only_unreadable_files(self):
        self.write({"a.zip": b"PK\x03\x04"})
        code, out, err = self.call("--json", *PLAIN)
        self.assertEqual(code, 2)
        self.assertIn(json.loads(out)["verdict"], ("unknown", "unhealthy"))

    def test_empty_files_are_no_evidence(self):
        self.assertEqual(self.run_on({"a.py": "", "b.md": ""}).code, 2)

    def test_file_lists(self):
        self.write(dict(DONE, **{"empty.txt": "", "blank.txt": "\n\n"}))
        for name in ("empty.txt", "blank.txt", "missing.txt", "."):
            with self.subTest(name):
                self.refused(*PLAIN, "--files-from", name)
        self.refused(*PLAIN, "--files-from", "-", stdin=b"")
        self.refused(*PLAIN, "--files-from", "-", stdin=b"\x00\x00")

    def test_a_listed_file_that_is_missing(self):
        self.write(dict(DONE, **{"list.txt": "m.py\na.py\nCHANGELOG.md\nlost.py\n"}))
        self.not_read(self.run_on({}, *PLAIN, "--files-from", "list.txt"), "lost.py")

    def test_a_file_that_may_not_be_opened(self):
        self.write(dict(DONE, **{"sub/secret.py": "x = 1\n"}))
        real = builtins.open

        def guarded(name, *a, **k):
            if "secret" in str(name):
                raise PermissionError(13, "Permission denied")
            return real(name, *a, **k)
        with mock.patch.object(builtins, "open", guarded):
            self.not_read(self.run_on({}), "sub/secret.py")

    def test_a_folder_that_may_not_be_listed(self):
        self.write(dict(DONE, **{"sub/secret/x.py": USES_OLD}))
        scandir, listdir = os.scandir, os.listdir

        def guard(real):
            def guarded(path="."):
                if "secret" in str(path):
                    raise PermissionError(13, "Permission denied")
                return real(path)
            return guarded
        with mock.patch.object(os, "scandir", guard(scandir)), mock.patch.object(os, "listdir", guard(listdir)):
            self.not_read(self.run_on({}), "sub/secret")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes here")
    def test_a_pipe_is_not_waited_for(self):
        self.write(DONE)
        os.mkfifo(os.path.join(self.dir, "pipe"))
        env = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run([sys.executable, "-m", "replacecheck", "--json", *PLAIN], capture_output=True, cwd=self.dir,
                           env=env, timeout=60)
        doc = json.loads(r.stdout)
        self.assertEqual((r.returncode, [n["path"] for n in doc["summary"]["not_read"]]), (2, ["pipe"]))

    def test_what_is_left_out_is_named(self):
        folders = [".git", ".hg", ".svn", ".bzr", ".jj", "node_modules", "site-packages", "__pycache__", ".tox", ".nox",
                   ".eggs", ".gradle", ".terraform", ".mypy_cache", ".pytest_cache", ".ruff_cache"]
        files = dict(DONE, **{f + "/x.py": USES_OLD for f in folders})
        files.update({"env/pyvenv.cfg": "home = x\n", "env/x.py": USES_OLD})
        r = self.run_on(files)
        self.assertEqual((r.code, r.states), (0, ["replaced"]))
        self.assertEqual(sorted(n["path"] for n in r.doc["summary"]["left_out"]), sorted(folders + ["env"]))
        self.assertEqual(r.doc["summary"]["files_scanned"], 3)
        self.assertIn("%d left out" % (len(folders) + 1), self.call(*PLAIN)[2])

    def test_folders_with_similar_names_are_read(self):
        for folder in ("git", ".github", "node_modules2", "dist", "build", "vendor", "env"):
            r = self.run_on(dict(DONE, **{folder + "/x.py": USES_OLD}))
            self.assertEqual((r.code, r.of("RPL-001")[0]["path"]), (2, folder + "/x.py"))
            self.remove(folder)

    def test_paths_that_overlap_are_one_scope(self):
        self.write({"m.py": NEW, "a.py": USES_NEW, "CHANGELOG.md": NOTE, "sub/b.py": "m.old_name()\n"})
        r = self.run_on({}, *PLAIN, ".", "sub")
        self.assertEqual((r.doc["summary"]["files_scanned"], r.of("RPL-001")[0]["message"]),
                         (4, "old_name is still in use here: 1 place"))

    def test_hidden_files_are_read(self):
        r = self.run_on(dict(DONE, **{".hidden/.tool.py": USES_OLD}))
        self.assertEqual((r.code, r.of("RPL-001")[0]["path"]), (2, ".hidden/.tool.py"))


class TheBytes(FailClosed):
    def test_archives(self):
        for name, data in (("a.zip", b"PK\x03\x04"), ("a.gz", b"\x1f\x8b\x08\x00"), ("a.bz2", b"BZh91AY"),
                           ("a.xz", b"\xfd7zXZ\x00"), ("a.7z", b"7z\xbc\xaf\x27\x1c"), ("a.rar", b"Rar!\x1a\x07\x00"),
                           ("a.zst", b"\x28\xb5\x2f\xfd"), ("no_suffix", b"PK\x03\x04")):
            with self.subTest(name):
                self.not_read(self.run_on(dict(DONE, **{name: data + b"\x01rest"})), name)
                self.remove(name)

    def test_damaged_utf_16_and_32(self):
        good = "x = 1\n"
        for data in (good.encode("utf-16") + b"a", b"\xff\xfe\x00\xd8a\x00", good.encode("utf-32") + b"a",
                     b"\xff\xfe\x00\x00\xff\xff\xff\xff"):
            with self.subTest(data):
                self.not_read(self.run_on(dict(DONE, **{"x.py": data})), "x.py")

    def test_the_old_name_is_found_in_every_encoding(self):
        text = "# caf\u00e9\r\nold_name()\r\n"
        for data in (text.encode("utf-8"), text.encode("utf-8-sig"), text.encode("utf-16"),
                     b"\xfe\xff" + text.encode("utf-16-be"), text.encode("utf-32"), text.replace("\r\n", "\r").encode("utf-8"),
                     text.encode("latin-1"), text.encode("cp037", "replace") + b"\nold_name\n"):
            with self.subTest(data):
                self.assertEqual(self.run_on(dict(DONE, **{"x.py": data})).code, 2)

    def test_line_numbers_do_not_depend_on_line_ends(self):
        for end in ("\n", "\r\n", "\r"):
            r = self.run_on(dict(DONE, **{"x.py": end.join(["# a", "", "old_name()", ""])}))
            self.assertEqual(r.of("RPL-001")[0]["lines"], [3], repr(end))

    def test_the_new_name_in_damaged_text_proves_nothing(self):
        r = self.run_on({"m.py": NEW, "a.py": b"# \xe9\nm.new_name()\n", "CHANGELOG.md": NOTE})
        self.assertEqual((r.code, r.states, r.of("RPL-002")[0]["path"]), (2, ["unproven"], "a.py"))

    def test_both_running_is_said_even_when_a_file_was_not_read(self):
        r = self.run_on(dict(DONE, **{"b.py": USES_OLD, "a.zip": b"PK\x03\x04"}))
        self.assertEqual((r.code, r.states, r.ids), (2, ["both-running"], ["RPL-000", "RPL-001"]))


def rec(*entries):
    return {"format": "replacecheck/1", "replacements": list(entries)}


def allow(**more):
    return dict({"path": "a.py", "why": "x"}, **more)


WHOLE = json.dumps(rec(entry()))
BAD_RECORDS = {
    "top level is text": '"replacecheck/1"', "top level is null": "null", "no format": json.dumps({"replacements": [entry()]}),
    "no replacements": '{"format": "replacecheck/1"}', "format is a number": WHOLE.replace('"replacecheck/1"', "1"),
    "replacements is one object": json.dumps({"format": "replacecheck/1", "replacements": entry()}),
    "an entry is text": json.dumps(rec("old_name")), "an entry is null": json.dumps(rec(None)),
    "old missing": json.dumps(rec({"new": "a1", "claim": "replaced", "why": "x"})),
    "new missing": json.dumps(rec({"old": "a1", "claim": "replaced", "why": "x"})),
    "why missing": json.dumps(rec({"old": "a1", "new": "b1", "claim": "replaced"})),
    "old is empty": json.dumps(rec(entry(old=""))), "old is an empty list": json.dumps(rec(entry(old=[]))),
    "old is a number": json.dumps(rec(entry(old=12))), "old holds a number": json.dumps(rec(entry(old=["a1", 1]))),
    "old holds nine forms": json.dumps(rec(entry(old=["n%d" % i for i in range(9)]))),
    "old is not ASCII": json.dumps(rec(entry(old="caf\u00e9"))), "old is too long": json.dumps(rec(entry(old="a" * 201))),
    "one form is in both": json.dumps(rec(entry(old=["a1", "b1"], new=["c1", "b1"]))),
    "why is null": json.dumps(rec(entry(why=None))), "why is a number": json.dumps(rec(entry(why=3))),
    "claim is another state": json.dumps(rec(entry("gap"))), "claim is planned": json.dumps(rec(entry("planned"))),
    "claim is both running": json.dumps(rec(entry("both running", until="open"))), "claim is null": json.dumps(rec(entry(None))),
    "until in capitals": json.dumps(rec(entry("both-running", until="Open"))),
    "until is null": json.dumps(rec(entry("both-running", until=None))),
    "until has a time": json.dumps(rec(entry("both-running", until="2027-01-01T00:00:00Z"))),
    "until has other digits": json.dumps(rec(entry("both-running", until="\u0662\u0660\u0662\u0667-01-01"))),
    "allow is an object": json.dumps(rec(entry(allow=allow()))), "allow holds text": json.dumps(rec(entry(allow=["a.py"]))),
    "allow without path": json.dumps(rec(entry(allow=[{"why": "x"}]))), "allow with an empty path": json.dumps(rec(entry(allow=[allow(path="")]))),
    "allow with a number as path": json.dumps(rec(entry(allow=[allow(path=1)]))),
    "allow the whole folder": json.dumps(rec(entry(allow=[allow(path=".")]))),
    "allow every depth": json.dumps(rec(entry(allow=[allow(path="**")]))),
    "allow with an unknown key": json.dumps(rec(entry(allow=[allow(use=1)]))),
    "uses is a fraction": json.dumps(rec(entry(allow=[allow(uses=1.0)]))), "uses is negative": json.dumps(rec(entry(allow=[allow(uses=-1)]))),
    "uses is null": json.dumps(rec(entry(allow=[allow(uses=None)]))),
    "uses has five thousand digits": json.dumps(rec(entry(allow=[allow(uses=77)]))).replace("77", "7" * 5000 + "e1"),
    "outside is null": json.dumps(rec(entry(outside=None))), "outside in capitals": json.dumps(rec(entry(outside=["New"]))),
    "outside holds a list": json.dumps(rec(entry(outside=[["new"]]))),
    "package is text": json.dumps(rec(entry(package="true"))), "package is null": json.dumps(rec(entry(package=None))),
    "exact is text": json.dumps(rec(entry(exact="false"))), "gone is empty": json.dumps(rec(entry(gone=""))),
    "gone is false": json.dumps(rec(entry(gone=False))),
    "a repeated top key": WHOLE[:-1] + ', "format": "replacecheck/1"}',
    "a repeated key in an allowance": json.dumps(rec(entry(allow=[allow(uses=1)]))).replace('"uses": 1', '"uses": 1, "uses": 99'),
    "NaN in a value": json.dumps(rec(entry(allow=[allow(uses=7)]))).replace('"uses": 7', '"uses": NaN'),
    "Infinity in a value": json.dumps(rec(entry(allow=[allow(uses=7)]))).replace('"uses": 7', '"uses": Infinity'),
    "a comment": WHOLE + " // end", "two documents": WHOLE + WHOLE, "a trailing comma": WHOLE[:-1] + ",}",
    "deep objects": '{"a":' * 5000 + "1" + "}" * 5000, "deep but closed": "[" * 3000 + "]" * 3000,
    "only blanks": " \n", "single quotes": WHOLE.replace('"', "'"),
}


class TheRecord(FailClosed):
    def test_refused(self):
        self.write(DONE)
        for name, text in BAD_RECORDS.items():
            with self.subTest(name):
                self.write({"r.json": text})
                self.refused("--record", "r.json")

    def test_the_same_record_without_the_fault_is_accepted(self):
        """The cases above fail for their fault and not for the frame around it."""
        full = entry("both-running", until="2027-01-31", outside=["callers"], package=False, exact=False,
                     gone="x", allow=[allow(uses=1)])
        for record in (rec(entry()), rec(full), rec(entry(old=["a1", "a2"])), rec(entry(old=["n%d" % i for i in range(8)]))):
            self.write(dict(DONE, **{"r.json": json.dumps(record)}))
            code, out, err = self.call("--json", "--record", "r.json", "--today", "2027-01-01")
            self.assertEqual((json.loads(out)["errors"], err), ([], ""), record)

    def test_bytes(self):
        self.write(DONE)
        for data in (b"", WHOLE.encode("utf-16")[:-1], b"\xff\xfe\x00\xd8", WHOLE.encode("utf-8").replace(b"a test", b"a t\xe9st"),
                     WHOLE.encode("utf-16-le"), b"PK\x03\x04", b"\x00" * 9):
            with self.subTest(data[:20]):
                self.write({"r.json": data})
                self.refused("--record", "r.json")

    def test_a_record_that_is_a_folder_or_missing(self):
        self.write(dict(DONE, **{"folder/x.py": "x = 1\n"}))
        self.refused("--record", "folder")
        self.refused("--record", "nowhere.json", says="nowhere.json")

    def test_names_beside_a_record_are_paths(self):
        self.write(dict(DONE, **{"r.json": WHOLE}))
        self.refused("--record", "r.json", "old_name", "new_name")

    def test_a_reason_in_another_script_is_shown_escaped(self):
        why = "caf\u00e9 \u202e \ud800"
        record = [entry(why=why, allow=[{"path": "o.py", "why": why}])]
        r = self.run_on(dict(DONE, **{"o.py": OLD}), record=record)
        self.assertEqual((r.code, r.ids), (0, []))
        self.assertTrue(r.out.isascii() and r.err.isascii())
        code, out, err = self.call("--record", "replacements.json")
        self.assertEqual(code, 0)
        self.assertTrue((out + err).isascii(), ascii(out + err))


class TheClock(FailClosed):
    RECORD = [entry("both-running", until="2027-03-31", allow=[{"path": "b.py", "uses": 2, "why": "later"}])]

    def test_dates_that_do_not_exist(self):
        self.write(DONE)
        for bad in ("2027-02-29", "2027-13-01", "2027-00-01", "2027-01-00", "2027-1-1", "27-01-01", "20270101", "0000-01-01",
                    "today", "", "2027-01-01 ", "2027-01-01\n", "\u0662\u0660\u0662\u0667-01-01", "2100-02-29"):
            with self.subTest(bad):
                code, out, err = self.call(*PLAIN, "--today", bad)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err)

    def test_leap_days_exist(self):
        self.write(DONE)
        for good in ("2028-02-29", "2000-02-29"):
            self.assertEqual(self.call(*PLAIN, "--today", good)[0], 0)

    def test_without_a_date_the_end_is_never_taken_as_checked(self):
        r = self.run_on(dict(DONE, **{"b.py": USES_OLD}), record=self.RECORD)
        self.assertEqual((r.code, r.ids), (1, ["RPL-011"]))

    def test_a_date_that_was_not_checked_cannot_be_hidden(self):
        files = dict(DONE, **{"b.py": USES_OLD})
        record = [entry("both-running", until="2020-01-01", allow=[{"path": "b.py", "uses": 2, "why": "x"}])]
        self.assertEqual(self.run_on(files, "--disable", "RPL-011", record=record).code, 1)
        self.assertEqual(self.run_on({}, "--disable", "RPL-005", "--today", "2026-12-24", record=record).code, 2)
        self.assertEqual(self.run_on({}, "--today", "2020-01-01", record=record).code, 0)

    def test_open_needs_no_date(self):
        r = self.run_on(dict(DONE, **{"b.py": USES_OLD}), record=[dict(self.RECORD[0], until="open")])
        self.assertEqual((r.code, r.ids), (0, []))


class RuleIds(FailClosed):
    def test_what_disable_refuses(self):
        self.write(DONE)
        for bad in ("RPL-013", "RPL-1", "RPL-0001", "rpl-012", "RPL-012 ", "RPL-012\n", "RPL-*", "", "all", "RPL-000", "ESC-001"):
            with self.subTest(bad):
                code, out, err = self.call(*PLAIN, "--disable", bad)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err)
                # A good one beside it does not help.
                self.assertEqual(self.call(*PLAIN, "--disable", "RPL-012", "--disable", bad)[0], 2)

    def test_all_rules_that_can_be_hidden_are_hidden(self):
        args = PLAIN + tuple(x for r in ALL_RULES if r.id != "RPL-000" for x in ("--disable", r.id))
        for files, code in ((dict(DONE, **{"b.py": USES_OLD}), 2), ({"m.py": OLD, "a.py": USES_OLD}, 2),
                            ({"m.py": NEW, "CHANGELOG.md": NOTE}, 2), ({"m.py": NEW, "a.py": USES_NEW}, 1),
                            (dict(DONE, **{"x.zip": b"PK\x03\x04"}), 2), (DONE, 0)):
            self.fresh()
            r = self.run_on(files, *args)
            self.assertEqual(r.code, code, files)
            self.assertLessEqual(set(r.ids), {"RPL-000"})
            if code:
                self.assertNotEqual(r.doc["verdict"], "healthy")
            if code == 2:
                self.assertTrue(r.doc["errors"] or r.ids)

    def test_an_unread_file_cannot_be_hidden(self):
        self.write(dict(DONE, **{"x.zip": b"PK\x03\x04"}))
        self.assertEqual(self.call(*PLAIN, "--disable", "RPL-000")[0], 2)


class Crashes(FailClosed):
    def test_a_fault_while_reading(self):
        self.write(DONE)
        real = builtins.open

        def broken(name, *a, **k):
            if str(name).endswith("m.py"):
                raise RuntimeError("old_name\n::error:: \u202e")
            return real(name, *a, **k)
        with mock.patch.object(builtins, "open", broken):
            for more in ((), ("--json",)):
                code, out, err = self.call(*PLAIN, *more)
                self.assertEqual(code, 2)
                self.assertNotIn("Traceback", out + err)
                self.assertTrue((out + err).isascii())
                self.assertFalse([x for x in (out + err).splitlines() if x.startswith("::")])

    def test_output_that_cannot_be_written(self):
        class Broken(io.StringIO):
            def write(self, text):
                raise OSError(28, "No space left on device")
        self.write(dict(DONE, **{"b.py": USES_OLD}))
        here = os.getcwd()
        os.chdir(self.dir)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                for argv in (list(PLAIN), ["--json"] + list(PLAIN)):
                    self.assertEqual(main(argv, Broken(), io.StringIO(), None), 2)
        finally:
            os.chdir(here)


class Printing(FailClosed):
    def test_every_echo_is_escaped(self):
        self.write(DONE)
        bad = "x\u202e\u00e9\x1b[2J"
        for args in ((bad, "b1"), ("a1", bad), PLAIN + (bad,), PLAIN + ("--disable", bad), PLAIN + ("--today", bad),
                     PLAIN + ("--outside", bad), PLAIN + ("--files-from", bad), ("--record", bad), ("--" + bad,) + PLAIN):
            with self.subTest(args=args):
                code, out, err = self.call(*args)
                self.assertEqual(code, 2)
                self.assertTrue(err)
                self.assertTrue(all(ch == "\n" or 32 <= ord(ch) < 127 for ch in out + err), ascii(out + err))

    def test_a_skip_that_is_echoed(self):
        self.write(DONE)
        code, out, err = self.call(*PLAIN, "--skip", "\u202e*.jar")
        self.assertEqual(code, 0)
        self.assertIn("<U+202E>*.jar matched nothing", err)

    def test_names_in_a_record_error(self):
        self.write(dict(DONE, **{"r.json": json.dumps(rec(entry("rep\u202elaced")))}))
        self.refused("--record", "r.json")

    def test_foreign_file_names_in_json_and_text(self):
        self.write(dict(DONE, **{"caf\u00e9.py": USES_OLD}))
        code, out, err = self.call(*PLAIN)
        self.assertIn("caf<U+00E9>.py", out)
        code, out, err = self.call("--json", *PLAIN)
        self.assertTrue(out.isascii())
        self.assertEqual(json.loads(out)["findings"][0]["path"][:3], "caf")


if __name__ == "__main__":
    unittest.main()
