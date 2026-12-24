"""Input that was not read, or only in part, never leads to a clean verdict."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from mcpservercheck.cli import main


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
        self.dir = tempfile.mkdtemp(prefix="mcpservercheck-unread-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


WEAK = {"servers": {"helper": {"command": "bash", "args": ["-c", "echo hi"]}}}


class NamedFileTests(TreeTestCase):
    def test_a_comment_does_not_switch_the_rules_off(self):
        path = self.write("mcp.json", b"// note\n" + example("weak_mcp.json"))
        rc, doc = run_json(path)
        plain_rc, plain = run_json(os.path.join(EXAMPLES, "weak_mcp.json"))
        self.assertEqual((rc, plain_rc), (2, 2))
        self.assertEqual(sorted(f["rule_id"] for f in doc["findings"]),
                         sorted(f["rule_id"] for f in plain["findings"]))
        self.assertEqual(doc["errors"], [])

    def test_a_finding_keeps_its_line_below_comments(self):
        path = self.write("mcp.json", "/* one\n two */\n" + json.dumps(WEAK))
        _rc, doc = run_json(path)
        self.assertEqual({f["line"] for f in doc["findings"]}, {3})

    def test_a_trailing_comma_is_accepted(self):
        path = self.write("mcp.json", json.dumps(WEAK)[:-1] + ",}")
        rc, doc = run_json(path)
        self.assertEqual(rc, 2)
        self.assertEqual(doc["errors"], [])
        self.assertTrue(doc["findings"])

    def test_a_comment_marker_inside_a_string_is_kept(self):
        path = self.write("mcp.json", '{"mcpServers": {}, "url": "https://a.example/x", "b": "/* , ] */"}')
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["errors"]), (0, []))

    def test_a_file_that_was_cut_off_is_an_error(self):
        path = self.write("mcp.json", json.dumps(WEAK, indent=1)[:-3])
        rc, out, _err = run(path)
        self.assertEqual(rc, 2)
        self.assertIn("verdict: unhealthy", out)
        self.assertRegex(out, r"ERROR parse-error: .*invalid JSON at line \d+ column \d+: ")

    def test_an_unclosed_comment_is_an_error(self):
        path = self.write("mcp.json", "{} /* " + json.dumps(WEAK))
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertIn("invalid JSON at line 1 column 4: ", doc["errors"][0])

    def test_a_merge_marker_is_an_error(self):
        path = self.write("mcp.json", '{\n<<<<<<< HEAD\n"a": 1\n}\n')
        self.assertEqual(run(path)[0], 2)

    def test_one_byte_above_max_bytes(self):
        data = json.dumps(WEAK)
        path = self.write("mcp.json", data)
        size = str(len(data))
        rc, doc = run_json("--max-bytes", size, path)
        self.assertEqual((rc, doc["errors"]), (2, []))
        self.assertTrue(doc["findings"])
        rc, doc = run_json("--max-bytes", str(len(data) - 1), path)
        self.assertEqual((rc, doc["verdict"], doc["findings"]), (2, "unhealthy", []))
        self.assertIn("larger than --max-bytes " + str(len(data) - 1) + "; not scanned",
                      doc["errors"][0])

    def test_a_file_that_cannot_be_opened(self):
        path = self.write("mcp.json", "{}")
        with mock.patch("mcpservercheck.scanner.open", create=True,
                        side_effect=PermissionError("denied")):
            rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertIn("read-error", doc["errors"][0])


class JsonLinesTests(TreeTestCase):
    def test_a_line_that_does_not_parse_is_named(self):
        path = self.write("a.jsonl", '{"a": 1}\nnot json\n{"b": 2}\n{cut\n')
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertIn("invalid JSON on line 2, 4 (line 2: ", doc["errors"][0])

    def test_the_other_lines_are_still_checked(self):
        path = self.write("a.jsonl", "not json\n" + json.dumps(WEAK) + "\n")
        _rc, doc = run_json(path)
        self.assertEqual({f["line"] for f in doc["findings"]}, {2})

    def test_a_line_separator_inside_a_string_does_not_end_the_record(self):
        record = dict(WEAK, note="a\u2028b")
        path = self.write("a.jsonl", json.dumps(record, ensure_ascii=False) + "\n")
        rc, doc = run_json(path)
        self.assertEqual((rc, doc["errors"]), (2, []))
        self.assertTrue(doc["findings"])

    def test_windows_line_ends(self):
        path = self.write("a.jsonl", '{"mcpServers": {}}\r\n\r\n{"b": 2}\r\n')
        self.assertEqual(run(path)[0], 0)


class FolderTests(TreeTestCase):
    def test_an_unrelated_broken_file_keeps_the_verdict_but_is_counted(self):
        self.write(".mcp.json", example("healthy_mcp.json"))
        broken = self.write("tsconfig.json", '{"compilerOptions": {')
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (0, "healthy", []))
        self.assertEqual(doc["files_unparsed"], 1)
        self.assertEqual(doc["unparsed"], [broken])
        _rc, _out, err = run(self.dir)
        self.assertIn("files_unparsed=1", err)

    def test_an_unrelated_broken_file_is_an_error_under_strict(self):
        self.write(".mcp.json", example("healthy_mcp.json"))
        self.write("tsconfig.json", '{"compilerOptions": {')
        rc, doc = run_json("--strict", self.dir)
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertIn("tsconfig.json", doc["errors"][0])

    def test_a_folder_in_which_nothing_could_be_read_is_unknown(self):
        self.write("tsconfig.json", '{"compilerOptions": {')
        rc, doc = run_json(self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))

    def test_a_broken_file_with_a_relevant_key_is_an_error(self):
        self.write(".mcp.json", example("healthy_mcp.json"))
        for key in ("mcpServers", "servers", "command", "args"):
            with self.subTest(key=key):
                self.write("other.json", '{"' + key + '" : [')
                self.assertEqual(run(self.dir)[0], 2)

    def test_a_broken_file_named_after_mcp_is_an_error(self):
        self.write(".mcp.json", example("healthy_mcp.json"))
        self.write("my-MCP-old.json", "{")
        self.assertEqual(run(self.dir)[0], 2)

    def test_the_file_limit_is_reported(self):
        self.write("a.json", example("healthy_mcp.json"))
        self.write("b.json", example("weak_mcp.json"))
        rc, doc = run_json("--max-files", "1", self.dir)
        self.assertEqual((rc, doc["verdict"]), (1, "unknown"))
        self.assertEqual(doc["incomplete"], [
            "inventory truncated: scanned 1 of 2 candidate files; raise --max-files"
        ])
        self.assertEqual(run("--strict", "--max-files", "1", self.dir)[0], 2)
        self.assertIn("INCOMPLETE inventory truncated",
                      run("--max-files", "1", self.dir)[1])

    def test_a_worse_verdict_survives_the_file_limit(self):
        self.write("a.json", example("weak_mcp.json"))
        self.write("b.json", example("healthy_mcp.json"))
        self.assertEqual(run("--max-files", "1", self.dir)[0], 2)


class UnknownRuleTests(unittest.TestCase):
    def test_an_unknown_rule_id_is_a_usage_error(self):
        rc, _out, err = run("--disable", "MSC-999", os.path.join(EXAMPLES, "healthy_mcp.json"))
        self.assertEqual(rc, 2)
        self.assertIn("unknown rule id(s): MSC-999", err)


if __name__ == "__main__":
    unittest.main()
