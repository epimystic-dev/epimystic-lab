"""Files in UTF-16 and UTF-32 are linted like the same text in UTF-8."""

import codecs
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from agentmdlint.config import Config
from agentmdlint.scanner import read_file, scan_path
from agentmdlint.types import Verdict
from agentmdlint.verdict import compute_verdict


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIDE = (
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
)


def example(name):
    with open(os.path.join(PROJECT_ROOT, "examples", name), encoding="utf-8") as f:
        return f.read()


class WideEncodings(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="agentmdlint_unreadable_")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.path = os.path.join(self.dir, "AGENTS.md")

    def write(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def findings(self, data):
        self.write(data)
        report = scan_path(self.dir, Config())
        self.assertEqual([fr.read_error for fr in report.file_reports], [None])
        return report.all_findings()

    def test_the_findings_do_not_depend_on_the_encoding(self):
        text = example("unhealthy_AGENTS.md")
        expected = self.findings(text.encode("utf-8"))
        self.assertIn("AGENTMD-008", [f.rule_id for f in expected])
        for mark, encoding in WIDE:
            self.assertEqual(self.findings(mark + text.encode(encoding)), expected, encoding)

    def test_the_mark_itself_is_not_part_of_the_text(self):
        for mark, encoding in WIDE:
            data = mark + "a\u00e9\U0001f600".encode(encoding)
            self.write(data)
            self.assertEqual(
                read_file(self.path, Config()), ("a\u00e9\U0001f600", len(data), None)
            )

    def test_a_damaged_file_is_still_linted(self):
        # Half of a surrogate pair, half of a code unit at the end.
        text = example("unhealthy_AGENTS.md").encode("utf-16-le")
        found = self.findings(codecs.BOM_UTF16_LE + b"\x00\xd8\n\x00" + text + b"x")
        self.assertIn("AGENTMD-008", [f.rule_id for f in found])

    def test_a_text_cut_inside_a_character_is_never_healthy(self):
        for name, verdict in (
            ("unhealthy_AGENTS.md", Verdict.UNHEALTHY), ("healthy_AGENTS.md", Verdict.UNKNOWN),
        ):
            text = example(name)
            expected = self.findings(text.encode("utf-8"))
            for mark, encoding in WIDE:
                with self.subTest(name=name, encoding=encoding):
                    self.write(mark + (text + "\n").encode(encoding)[:-1])
                    report = scan_path(self.dir, Config())
                    self.assertEqual(report.all_findings(), expected)
                    self.assertEqual(compute_verdict(report, Config())[0], verdict)
                    self.assertEqual(len(report.incomplete), 1)
                    self.assertIn(self.path + ": damaged text: ", report.incomplete[0])
                    self.assertTrue(read_file(self.path, Config())[0].endswith("\ufffd"))

    def test_the_byte_limit_may_cut_a_character_in_two(self):
        self.write(codecs.BOM_UTF16_LE + "ab\U0001f600c".encode("utf-16-le"))
        for limit, text in ((5, "a"), (6, "ab"), (7, "ab"), (8, "ab"), (10, "ab\U0001f600")):
            cfg = Config(max_bytes=limit)
            self.assertEqual(read_file(self.path, cfg)[0], text)
            (note,) = scan_path(self.dir, cfg).incomplete
            self.assertIn("read in part", note)

    def test_a_mark_in_front_of_plain_text_hides_nothing(self):
        # Read as UTF-16 the text is a row of unrelated characters, but a
        # program that ignores the mark sees the plain text.
        # The tails give both an even and an odd number of bytes.
        text = example("unhealthy_AGENTS.md").encode("utf-8")
        expected = {f.rule_id for f in self.findings(text)}
        for mark, encoding in WIDE:
            for tail in (b"", b"\n", b"\x00", b"\n\x00", b"\x00\xd8", b"\n\x00\xd8"):
                with self.subTest(encoding=encoding, tail=tail):
                    found = {f.rule_id for f in self.findings(mark + text + tail)}
                    self.assertLessEqual(expected, found)

    def test_plain_text_behind_two_stray_bytes_is_no_damage(self):
        for text in (b"A plain text.\n", b"A plain text\n", "Ein sch\u00f6ner Text.\n".encode("utf-8")):
            self.write(b"\xff\xfe" + text)
            self.assertEqual(scan_path(self.dir, Config()).incomplete, [])

    def test_a_cut_text_without_a_zero_byte_is_damaged(self):
        self.write(codecs.BOM_UTF16_LE + "\u4e2d\u6587".encode("utf-16-le") + b"\x2d")
        (note,) = scan_path(self.dir, Config()).incomplete
        self.assertIn("damaged text", note)

    def test_a_large_file_is_reported_once(self):
        # Both readings of the file have the same size.
        text = example("healthy_AGENTS.md")
        self.write(codecs.BOM_UTF16_LE + text.encode("utf-16-le"))
        report = scan_path(self.dir, Config(soft_bytes=10))
        self.assertEqual([f.rule_id for f in report.all_findings()], ["AGENTMD-001"])

    def test_other_text_keeps_the_latin1_fallback(self):
        self.write(b"caf\xe9")
        self.assertEqual(read_file(self.path, Config()), ("caf\u00e9", 4, None))
        self.write(b"\xff\xfeab")
        self.assertEqual(read_file(self.path, Config()), ("\u00ff\u00feab", 4, None))

    def test_command_line(self):
        self.write(codecs.BOM_UTF16_LE + example("unhealthy_AGENTS.md").encode("utf-16-le"))
        p = subprocess.run(
            [sys.executable, "-m", "agentmdlint", self.dir],
            capture_output=True, text=True, timeout=60,
            env=dict(os.environ, PYTHONPATH=PROJECT_ROOT),
        )
        self.assertNotIn("Traceback", p.stdout + p.stderr)
        self.assertEqual(p.returncode, 2)
        self.assertIn("AGENTMD-008", p.stdout)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
