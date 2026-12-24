"""What is read, what is left out, what counts as not read."""

from __future__ import annotations

import io
import json
import lzma
import os
import unittest
import zipfile
from unittest import mock

from replacecheck import Job, Options, Pair, from_paths, scan
from replacecheck.tree import MAX_BYTES, Binary, Text, decode, times_in_binary
from tests.support import DONE, TreeCase, call_in


class Decode(unittest.TestCase):
    def test_encodings_that_are_read(self):
        for data in (b"a\xc3\xa9\n", b"\xef\xbb\xbfa\xc3\xa9\n", "a\u00e9\n".encode("utf-16"), b"\xfe\xff" +
                     "a\u00e9\n".encode("utf-16-be"), "a\u00e9\n".encode("utf-32"), b"a\xc3\xa9\r\n", b"a\xc3\xa9\r"):
            self.assertEqual(decode(data), Text("a\u00e9\n", True, False), data)

    def test_bytes_that_are_not_utf8(self):
        self.assertEqual(decode(b"caf\xe9"), Text("caf\u00e9", False, False))

    def test_refused(self):
        for data in (b"PK\x03\x04", b"\x1f\x8b", b"\xff\xfea", b"BZh9"):
            self.assertIsInstance(decode(data), str, data)

    def test_archives_whatever_stands_before_them(self):
        packed = io.BytesIO(b"#!/usr/bin/env python3\n")
        packed.seek(0, 2)
        with zipfile.ZipFile(packed, "a", zipfile.ZIP_DEFLATED) as z:
            z.writestr("__main__.py", "old_name()\n")
        for data in (packed.getvalue(), lzma.compress(b"old_name()", format=lzma.FORMAT_ALONE), b"\x04\x22\x4d\x18x"):
            self.assertIsInstance(decode(data), str, data[:9])

    def test_binary(self):
        self.assertIsInstance(decode(b"a\x00b"), Binary)
        # A short name has to stand alone: it would turn up by chance.
        self.assertEqual(times_in_binary(b"\x00old\x00 xold\x00old_\x00", "old"), 1)
        self.assertEqual(times_in_binary(b"\x00nightlyold_nameops\x00", "old_name"), 1)
        for encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            self.assertEqual(times_in_binary("a old_name()".encode(encoding), "old_name"), 1, encoding)
        self.assertEqual(times_in_binary("a old b".encode("utf-16-le"), "old"), 1)


class Scope(TreeCase):
    def paths(self, r, key):
        return [n["path"] for n in r.doc["summary"][key]]

    def test_left_out_and_said_so(self):
        r = self.run_on(dict(DONE, **{
            ".git/config": "old_name\n", "web/node_modules/x/i.js": "old_name();\n",
            "env2/pyvenv.cfg": "home = x\n", "env2/lib/y.py": "old_name()\n", "dist/z.js": "old_name();\n"}),
            "old_name", "new_name", ".", "--skip", "dist")
        self.assertEqual(r.states, ["replaced"])
        self.assertEqual(sorted(self.paths(r, "left_out")), [".git", "dist", "env2", "web/node_modules"])

    def test_a_path_given_by_name_is_read(self):
        r = self.run_on({"node_modules/x.py": "old_name()\n"}, "old_name", "new_name", "node_modules")
        self.assertEqual(r.doc["summary"]["files_scanned"], 1)

    def test_too_large(self):
        self.write(DONE)
        with open(os.path.join(self.dir, "big.sql"), "wb") as fh:
            fh.seek(MAX_BYTES)
            fh.write(b"x")
        r = self.run_on({})
        self.assertEqual((r.code, r.states, self.paths(r, "not_read")), (2, ["unproven"], ["big.sql"]))

    def test_unreadable_file(self):
        real = open

        def fake(name, *a, **k):
            if str(name).endswith("secret.py"):
                raise PermissionError(13, "Permission denied")
            return real(name, *a, **k)
        self.write(dict(DONE, **{"secret.py": "x = 1\n"}))
        import builtins
        builtins.open, saved = fake, builtins.open
        try:
            r = self.run_on({})
        finally:
            builtins.open = saved
        self.assertEqual((r.code, self.paths(r, "not_read")), (2, ["secret.py"]))

    def test_nul_bytes_in_a_file_that_should_be_text(self):
        for path, data in (("w.py", "from app import old_name\n".encode("utf-16-le")), ("w.py", b"x = 1\x00\n")):
            r = self.run_on(dict(DONE, **{path: data}))
            self.assertEqual((r.code, r.states, self.paths(r, "not_read")), (2, ["unproven"], ["w.py"]))
        self.assertEqual(self.run_on({"w.py": "x = 1\n", "w.bin": b"x = 1\x00\n", "a.plist": b"bplist00\x00"}).code, 0)

    def test_a_link_to_the_old_name_is_a_use_and_one_to_the_new_name_no_proof(self):
        """Without real links, so that it runs where they need a privilege."""
        unused = {"m.py": "def new_name(): pass\n", "CHANGELOG.md": DONE["CHANGELOG.md"]}
        for files, target, answer, place in ((DONE, "old_name", "both-running", ["RPL-001"]), (DONE, "lib/old_name", "both-running", ["RPL-001"]),
                                             (DONE, "new_name", "replaced", []), (DONE, "other", "replaced", []),
                                             (unused, "new_name", "unproven", ["RPL-002"])):
            with self.subTest(target=target, files=sorted(files)):
                self.fresh()
                self.write(dict(files, tool="x"))
                with mock.patch("replacecheck.tree._is_link", lambda path: path.endswith("tool")), mock.patch("os.readlink", lambda path: target):
                    r = self.run_on({})
                self.assertEqual((r.states, r.ids, self.paths(r, "left_out")), ([answer], place, ["tool"]))

    def test_link_target_is_text(self):
        self.write(DONE)
        try:
            os.symlink("old_name", os.path.join(self.dir, "tool"))
        except (OSError, NotImplementedError):
            self.skipTest("links need a privilege here")
        self.assertEqual(self.run_on({}).states, ["both-running"])

    @unittest.skipUnless(os.name == "nt", "junctions exist on Windows only")
    def test_a_junction_to_a_folder_above_is_listed_and_not_followed(self):
        import _winapi
        self.write(dict(DONE, **{"sub/b.py": "x = 1\n"}))
        _winapi.CreateJunction(self.dir, os.path.join(self.dir, "sub", "loop"))
        self.addCleanup(os.rmdir, os.path.join(self.dir, "sub", "loop"))
        r = self.run_on({})
        self.assertEqual((r.code, r.states, self.paths(r, "left_out")), (0, ["replaced"], ["sub/loop"]))
        self.assertEqual(r.doc["summary"]["files_scanned"], 5)

    def test_file_list(self):
        self.write(dict(DONE, **{"local.py": "old_name()\n"}))
        for sep in (b"\n", b"\x00", b"\r\n"):
            r = self.run_on({}, "old_name", "new_name", "--files-from", "-", stdin=sep.join(
                [b"m.py", b"a.py", b"CHANGELOG.md", b""]))
            self.assertEqual((r.code, r.states), (0, ["replaced"]), sep)
        r = self.run_on({}, "old_name", "new_name", "--files-from", "-", stdin=b"m.py\na.py\ngone.py\nCHANGELOG.md\n")
        self.assertEqual((r.code, self.paths(r, "not_read")), (2, ["gone.py"]))

    def test_the_forms_of_skip(self):
        self.write(dict(DONE, **{"web/dist/z.js": "old_name();\n", "web/dist/deep/y.js": "old_name();\n"}))
        for glob in ("dist", "web/dist", "web", "*.js", "d?st", "web/*", "web/dist/"):
            self.assertEqual(self.run_on({}, "old_name", "new_name", "--skip", glob).states, ["replaced"], glob)
        for glob in ("dis", "eb/dist", "*.ts", "z.js", "deep", "DIST2", "/dist"):
            self.assertEqual(self.run_on({}, "old_name", "new_name", "--skip", glob).states, ["both-running"], glob)
        self.assertEqual(self.run_on({}, "old_name", "new_name", "--skip", "z.js", "--skip", "deep").states, ["replaced"])

    def test_a_listed_entry_that_cannot_be_read_can_be_left_out(self):
        """A file that was deleted, and a submodule, which `git ls-files` lists as a folder."""
        self.write(dict(DONE, **{"vendor/x.py": "old_name()\n"}))
        names = b"m.py\na.py\nCHANGELOG.md\ngone.py\nvendor\n"
        r = self.run_on({}, "old_name", "new_name", "--files-from", "-", stdin=names)
        self.assertEqual((r.code, self.paths(r, "not_read")), (2, ["gone.py", "vendor"]))
        r = self.run_on({}, "old_name", "new_name", "--files-from", "-", "--skip", "gone.py", "--skip", "vendor", stdin=names)
        self.assertEqual((r.code, self.paths(r, "not_read"), self.paths(r, "left_out")), (0, [], ["gone.py", "vendor"]))
        self.write({"list.txt": "gone.py\nvendor\n"})
        self.assertIn("gone.py: listed, but not there; vendor: listed, but a folder",
                      self.call("old_name", "new_name", "--files-from", "list.txt")[2])

    def test_a_scope_can_be_judged_twice(self):
        self.write(dict(DONE, **{"x.zip": b"PK\x03\x04"}))
        scope = from_paths([self.dir], [])
        runs = [scan([Job(Pair(["old_name"], ["new_name"]))], scope, Options(), "x") for _ in range(2)]
        self.assertEqual([[f.rule_id for f in r.findings] for r in runs], [["RPL-000"]] * 2)
        self.assertEqual([len(r.unread) for r in runs], [1, 1])

    def test_own_records_are_left_out(self):
        self.write({"r.json": '{"format": "replacecheck/1", "replacements": [{"old": "old_name"}]}'})
        self.assertEqual(self.run_on(DONE).states, ["replaced"])


class HowTheScopeIsWritten(TreeCase):
    """The same files give the same answer, whatever the folders above them are called."""
    TREES = {
        "finished": ({"app/m.py": "def new_name():\n    return 1\n", "jobs/a.py": "from m import new_name\nnew_name()\n",
                      "CHANGELOG.md": "- old_name was replaced by new_name\n"}, "replaced", 0),
        "one string is left": ({"app/m.py": "def new_name():\n    return 1\nnew_name()\n", "jobs/a.py": "db.run('old_name')\n",
                                "CHANGELOG.md": "- old_name was replaced by new_name\n"}, "both-running", 2),
        "a guide is left": ({"app/m.py": "def new_name():\n    return 1\nnew_name()\n", "jobs/README.md": "Call old_name.\n",
                             "CHANGELOG.md": "- old_name was replaced by new_name\n"}, "replaced", 1),
        "only tests use it": ({"app/m.py": "def new_name():\n    return 1\n", "tests/a.py": "new_name()\n",
                               "CHANGELOG.md": "- old_name was replaced by new_name\n"}, "gap", 2),
    }

    def test_below_folders_that_mean_something_inside_a_scope(self):
        for above in ("work", "releases/x", "testing/x", "demo", "old_name", "new_name"):
            for label, (files, state, code) in self.TREES.items():
                self.fresh()
                self.write({above + "/" + path: text for path, text in files.items()})
                root = os.path.join(self.dir, *above.split("/"))
                tops = sorted({path.split("/")[0] for path in files})
                ways = {
                    "the folder": (self.dir, [above]), "from inside": (root, ["."]), "parts from inside": (root, tops),
                    "parts from above": (self.dir, [above + "/" + t for t in tops]),
                    "whole paths": (self.dir, [os.path.join(root, t) for t in tops]),
                    "through ..": (root, ["../" + os.path.basename(root) + "/" + t for t in tops]),
                    "a list": (self.dir, ["--files-from", "list.txt"]),
                    "a list of whole paths": (self.dir, ["--files-from", "full.txt"]),
                }
                self.write({"list.txt": "\n".join(above + "/" + p for p in files),
                            "full.txt": "\n".join(os.path.join(root, *p.split("/")) for p in files)})
                for way, (folder, args) in ways.items():
                    with self.subTest(above=above, tree=label, way=way):
                        got, out, err = call_in(folder, ["--json", "old_name", "new_name", *args])
                        doc = json.loads(out)
                        self.assertEqual((doc["summary"]["replacements"][0]["state"], got), (state, code), doc["findings"])

    def test_one_more_path_changes_nothing(self):
        self.write({"examples/x/a.py": "new_name()\n# old_name\n", "LICENSE": "x\n"})
        self.assertEqual(self.run_on({}, "old_name", "new_name", "examples/x").code, 0)
        self.assertEqual(self.run_on({}, "old_name", "new_name", "examples/x", "LICENSE").code, 0)

    def test_a_package_that_is_the_root(self):
        self.write({"app/x.py": "from . import legacy\n", "app/z.py": "import app.modern\n", "app/legacy.py": "x = 1\n"})
        r = self.run_on({}, "app.legacy", "app.modern", "app")
        self.assertEqual((r.code, r.of("RPL-001")[0]["path"], r.cases[0]["old_paths"]), (2, "x.py", ["legacy.py"]))

    def test_a_workflow_given_by_itself_still_starts_things(self):
        self.write({".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - run: |\n          new_name x\n# old_name\n"})
        for path in (".github/workflows/ci.yml", ".github/workflows"):
            self.assertEqual(self.run_on({}, "old_name", "new_name", path).code, 0)


if __name__ == "__main__":
    unittest.main()
