"""The project's own files: plain ASCII, no clock, no four-digit year, nothing that runs or fetches anything."""

from __future__ import annotations

import ast
import os
import re
import sys
import unittest

from tests.support import ROOT


def files(*suffixes):
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d != "__pycache__" and not d.endswith(".egg-info")]
        for n in names:
            if n.endswith(suffixes):
                yield os.path.join(folder, n)


class Source(unittest.TestCase):
    def test_ascii(self):
        for path in files(".py", ".md", ".json", ".toml", ".txt"):
            with open(path, "rb") as fh:
                data = fh.read()
            self.assertTrue(all(c in (9, 10, 13) or 32 <= c < 127 for c in data), path)

    def test_no_clock_and_no_year(self):
        for path in files(".py"):
            if os.sep + "replacecheck" + os.sep in path[len(ROOT):]:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                self.assertIsNone(re.search(r"\b(?:datetime|time)\b\s*\.|import\s+(?:datetime|time)\b", text), path)
                self.assertIsNone(re.search(r"\b20[0-9]{2}\b", text), path)

    def test_syntax_of_python_3_9(self):
        for path in files(".py"):
            with open(path, encoding="utf-8") as fh:
                ast.parse(fh.read(), path, feature_version=(3, 9))

    def test_only_reads(self):
        """Standard library only, no network, no process, nothing from the tree is executed."""
        allowed = getattr(sys, "stdlib_module_names", None)
        banned = {"socket", "ssl", "urllib", "http", "ftplib", "smtplib", "subprocess", "multiprocessing", "ctypes",
                  "importlib", "runpy", "pickle", "shutil", "tempfile", "random", "webbrowser"}
        for path in files(".py"):
            if os.sep + "replacecheck" + os.sep not in path[len(ROOT):]:
                continue
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertNotIn(name, banned, path)
                    self.assertTrue(allowed is None or name in allowed or name == "replacecheck", (path, name))
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("eval", "exec", "compile", "__import__", "input"), path)

    def test_patterns(self):
        for path in files(".py"):
            if os.sep + "replacecheck" + os.sep in path[len(ROOT):]:
                with open(path, encoding="utf-8") as fh:
                    tree = ast.parse(fh.read())
                for node in ast.walk(tree):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str) and "\\" in node.value:
                        self.assertNotIn("\\d", node.value, path)
                        self.assertFalse(re.search(r"(?<![\\\[$])\$\Z", node.value), (path, node.value))


if __name__ == "__main__":
    unittest.main()
