"""The README shows what the tool prints."""

from __future__ import annotations

import io
import json
import os
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout

from aicontribcheck import cli
from aicontribcheck.report import _visible
from aicontribcheck.scanner import _CANONICAL_NAMES


HERE = os.path.dirname(os.path.abspath(__file__))


def _run(*args):
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(out):
        cli.main(list(args))
    return out.getvalue()


class Readme(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, os.pardir, "README.md"), encoding="utf-8") as fh:
            self.text = fh.read()
        self.schema = self.text.split("## JSON schema")[1].split("## Examples")[0]
        self.repo = os.path.join(HERE, "fixtures", "ban_repo")

    def test_schema_names_every_key(self):
        report = json.loads(_run("--json", self.repo))
        top, finding = re.findall(r"```json\n(.*?)```", self.schema, re.S)
        # The blocks are JSON apart from the "..." that stands for more.
        top = json.loads(re.sub(r",? *\.\.\.(?= *[\]}])", "", top))
        self.assertEqual(set(top), set(report))
        self.assertEqual(set(top["files"][0]), set(report["files"][0]))
        self.assertEqual(set(top["summary"]), set(report["summary"]))
        self.assertEqual(
            set(top["summary"]["counts_by_severity"]),
            set(report["summary"]["counts_by_severity"]),
        )
        self.assertEqual(set(json.loads(finding)), set(report["findings"][0]))

    def test_schema_names_every_kind(self):
        for kind in {kind for kind, _ in _CANONICAL_NAMES} | {"folder", "unknown"}:
            self.assertIn(f"`{kind}`", self.schema)

    def test_example_of_the_banned_repo(self):
        block = self.text.split("**Banned repo**")[1].split("```")[1]
        shown = block.split("findings:\n")[1].split("$ echo")[0]
        printed = _run(self.repo).split("findings:\n")[1]
        printed = printed.replace(_visible(self.repo + os.sep), ".../")
        self.assertEqual(shown, printed)


if __name__ == "__main__":
    unittest.main()
