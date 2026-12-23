"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from agentmemcheck.cli import main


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
        self.dir = tempfile.mkdtemp(prefix="agentmemcheck-unread-")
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


def entry(number, content):
    return {"id": str(number), "content": content, "source": "user_message",
            "created_at": "2020-01-01T00:00:00Z", "ttl": 60}


class JsonLinesTests(TreeTestCase):
    def test_a_line_separator_inside_a_string_does_not_end_the_record(self):
        lines = [json.dumps(entry(i, "a\u2028b"), ensure_ascii=False) for i in (1, 2)]
        path = self.write("store.jsonl", "\n".join(lines) + "\n")
        _rc, doc = run_json(path)
        self.assertEqual(doc["entries_scanned"], 2)
        self.assertNotIn("AMC-000", [f["rule_id"] for f in doc["findings"]])

    def test_a_broken_line_is_still_an_error(self):
        path = self.write("store.jsonl", json.dumps(entry(1, "a")) + "\nnot json\n")
        rc, doc = run_json(path)
        self.assertEqual(rc, 2)
        self.assertEqual([f["rule_id"] for f in doc["findings"]], ["AMC-000"])


class HiddenCharacterTests(TreeTestCase):
    def fires(self, text):
        path = self.write("store.json", json.dumps([entry(1, text)], ensure_ascii=False))
        _rc, report = run_json(path)
        return "AMC-001" in [f["rule_id"] for f in report["findings"]]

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
                rc, _out, err = run(option, "AMC-999", os.path.join(EXAMPLES, "healthy_memstore.json"))
                self.assertEqual(rc, 2)
                self.assertIn("unknown rule id(s): AMC-999", err)

    def test_a_known_rule_id_is_accepted(self):
        for option in ("--disable", "--only"):
            with self.subTest(option=option):
                self.assertEqual(run(option, "AMC-001", os.path.join(EXAMPLES, "healthy_memstore.json"))[0], 0)


if __name__ == "__main__":
    unittest.main()
