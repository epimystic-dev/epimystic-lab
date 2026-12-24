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
