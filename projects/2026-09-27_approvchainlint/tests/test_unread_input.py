"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from approvchainlint.cli import main


EXAMPLES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"
)


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(list(args))
    return rc, out.getvalue(), err.getvalue()


def run_json(*args):
    rc, out, _err = run("--json", *args)
    return rc, json.loads(out)


def example(name):
    with open(os.path.join(EXAMPLES, name), "rb") as f:
        return f.read()


class TreeTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="approvchainlint-unread-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


class UnreadInputTests(TreeTestCase):
    def test_a_missing_path_is_an_error(self):
        rc, _out, err = run(os.path.join(self.dir, "no-such.json"))
        self.assertEqual(rc, 2)
        self.assertIn("error: path does not exist: ", err)

    def test_a_missing_path_beside_a_clean_file(self):
        good = self.write("settings.json", "{}")
        rc, doc = run_json(good, os.path.join(self.dir, "no-such.json"))
        self.assertEqual((rc, doc["verdict"], len(doc["errors"])), (2, "unhealthy", 1))

    def test_a_folder_without_a_matching_file_is_unknown(self):
        self.write("other.txt", "text")
        rc, _out, err = run(self.dir)
        self.assertEqual(rc, 1)
        self.assertIn("verdict=unknown", err)
        self.assertEqual(run("--strict", self.dir)[0], 2)

    def test_a_file_above_max_bytes_is_not_scanned_in_part(self):
        path = self.write("settings.json", "{}" + " " * 50)
        rc, doc = run_json("--max-bytes", "10", path)
        self.assertEqual(rc, 2)
        self.assertIn("larger than --max-bytes 10; not scanned", doc["errors"][0])

    def test_the_file_limit_is_reported(self):
        self.write("a/settings.json", "{}")
        self.write("b/settings.json", "{}")
        rc, doc = run_json("--max-files", "1", self.dir)
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (1, "unknown", []))
        self.assertEqual(doc["incomplete"], [
            "inventory truncated: scanned 1 of 2 candidate files; raise --max-files"
        ])
        self.assertEqual(run("--strict", "--max-files", "1", self.dir)[0], 2)
        self.assertIn("incomplete: inventory truncated",
                      run("--max-files", "1", self.dir)[2])


class CommentedSettingsTests(TreeTestCase):
    def test_a_commented_settings_file_is_read(self):
        self.write(".vscode/settings.json",
                   '{\n  // team\n  "permissions": {"deny": ["Bash(rm:*)"]},\n}\n')
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (0, "healthy", []))

    def test_the_rules_still_run_below_a_comment(self):
        path = self.write("settings.json", b"// note\n" + example("weak_config.json"))
        rc, doc = run_json(path)
        _rc, plain = run_json(os.path.join(EXAMPLES, "weak_config.json"))
        self.assertEqual(rc, 2)
        self.assertEqual(doc["summary"], plain["summary"])

    def test_an_unclosed_comment_is_an_error(self):
        path = self.write("settings.json", b"{} /* " + example("weak_config.json"))
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertIn("json decode error", doc["errors"][0])

    def test_a_broken_file_is_still_an_error(self):
        path = self.write("settings.json", '{"a": ')
        rc, doc = run_json(path)
        self.assertEqual(rc, 2)
        self.assertIn("json decode error", doc["errors"][0])


if __name__ == "__main__":
    unittest.main()
