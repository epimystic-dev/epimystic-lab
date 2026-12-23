"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from mcptoolcheck.cli import main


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
        self.dir = tempfile.mkdtemp(prefix="mcptoolcheck-unread-")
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


RULES = ("MTC-001", "MTC-002", "MTC-003", "MTC-011")


class HiddenCharacterTests(TreeTestCase):
    def report(self, field, text):
        doc = json.loads(example("healthy_tooldesc.json"))
        doc["tools"][0][field] = text
        path = self.write("tools.json", json.dumps(doc, ensure_ascii=False))
        return run_json(path)[1]["findings"]

    def hits(self, field, text):
        return [f["rule_id"] for f in self.report(field, text) if f["rule_id"] in RULES]

    def test_emoji_and_joining_scripts_are_clean(self):
        for text in (DEVELOPER, PERSIAN, ENGLAND):
            for field in ("name", "description"):
                with self.subTest(field=field, text=ascii(text)):
                    self.assertEqual(self.hits(field, text), [])

    def test_hidden_characters_are_still_found(self):
        for text in HIDDEN:
            for field in ("name", "description"):
                with self.subTest(field=field, text=ascii(text)):
                    self.assertEqual(len(self.hits(field, DEVELOPER + text)), 1)

    def test_the_tag_count_leaves_a_flag_out(self):
        tags = "".join(chr(0xE0000 + ord(c)) for c in "abc")
        finding = [f for f in self.report("description", ENGLAND + " x" + tags + " y" + tags)
                   if f["rule_id"] == "MTC-001"]
        self.assertIn("U+E0061 at offset 9; 6 total", finding[0]["message"])


class UnknownRuleTests(unittest.TestCase):
    def test_an_unknown_rule_id_is_a_usage_error(self):
        for option in ("--disable", "--only"):
            with self.subTest(option=option):
                rc, _out, err = run(option, "MTC-999", os.path.join(EXAMPLES, "healthy_tooldesc.json"))
                self.assertEqual(rc, 2)
                self.assertIn("unknown rule id(s): MTC-999", err)

    def test_a_known_rule_id_is_accepted(self):
        for option in ("--disable", "--only"):
            with self.subTest(option=option):
                self.assertEqual(run(option, "MTC-001", os.path.join(EXAMPLES, "healthy_tooldesc.json"))[0], 0)


if __name__ == "__main__":
    unittest.main()
