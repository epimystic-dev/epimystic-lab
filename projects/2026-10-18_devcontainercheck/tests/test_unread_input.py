"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from devcontainercheck.cli import main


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
        self.dir = tempfile.mkdtemp(prefix="devcontainercheck-unread-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


DEVELOPER = "Developer guide \U0001F468\u200D\U0001F4BB"
PERSIAN = "\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645"
ENGLAND = "\U0001F3F4" + "".join(chr(0xE0000 + ord(c)) for c in "gbeng") + "\U000E007F"
HIDDEN = (
    "a\u200Bb", "a\u200Db", "a\u202Eb", "a\uFEFFb",
    "\U0001F3F4" + "".join(chr(0xE0000 + ord(c)) for c in "do this") + "\U000E007F",
)


class MissingPathTests(TreeTestCase):
    def test_a_missing_path_is_a_high_finding(self):
        path = os.path.join(self.dir, "no-such.json")
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (2, "unhealthy", 0))
        self.assertEqual(
            [(f["rule_id"], f["severity"], f["message"], f["path"]) for f in doc["findings"]],
            [("DC-000", "HIGH", "path does not exist", path)])

    def test_a_missing_path_beside_a_clean_file(self):
        rc, out, _err = run(os.path.join(EXAMPLES, "healthy_devcontainer.json"),
                            os.path.join(self.dir, "no-such.json"))
        self.assertEqual(rc, 2)
        self.assertIn("DC-000", out)

    def test_an_empty_folder_is_unknown(self):
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))
        self.assertEqual(run("--strict", self.dir)[0], 2)


class UnclosedCommentTests(TreeTestCase):
    def test_an_unclosed_comment_is_a_high_finding(self):
        path = self.write("devcontainer.json", example("healthy_devcontainer.json") + b"/* never closed")
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertEqual([f["rule_id"] for f in doc["findings"]], ["DC-000"])
        self.assertIn("invalid JSON at line ", doc["findings"][0]["message"])


class HiddenCharacterTests(TreeTestCase):
    def fires(self, text):
        doc = json.loads(example("healthy_devcontainer.json"))
        doc["name"] = text
        path = self.write("devcontainer.json", json.dumps(doc, ensure_ascii=False))
        _rc, report = run_json(path)
        return "DC-005" in [f["rule_id"] for f in report["findings"]]

    def test_emoji_and_joining_scripts_are_clean(self):
        for text in (DEVELOPER, PERSIAN, ENGLAND):
            with self.subTest(text=ascii(text)):
                self.assertFalse(self.fires(text))

    def test_hidden_characters_are_still_found(self):
        for text in HIDDEN:
            with self.subTest(text=ascii(text)):
                self.assertTrue(self.fires(text))
                self.assertTrue(self.fires(DEVELOPER + text))


class UnknownRuleTests(unittest.TestCase):
    def test_an_unknown_rule_id_is_a_usage_error(self):
        for option in ("--disable", "--only"):
            with self.subTest(option=option):
                rc, _out, err = run(option, "DC-999", os.path.join(EXAMPLES, "healthy_devcontainer.json"))
                self.assertEqual(rc, 2)
                self.assertIn("unknown rule id(s): DC-999", err)

    def test_a_known_rule_id_is_accepted(self):
        for option in ("--disable", "--only"):
            with self.subTest(option=option):
                self.assertEqual(run(option, "DC-001", os.path.join(EXAMPLES, "healthy_devcontainer.json"))[0], 0)


if __name__ == "__main__":
    unittest.main()
