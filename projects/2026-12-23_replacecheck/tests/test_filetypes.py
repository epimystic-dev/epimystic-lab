"""Which kind a file is, and what kind of place it is."""

from __future__ import annotations

import unittest

from replacecheck import filetypes as F
from replacecheck.places import READERS

KINDS = {
    "python": ["a.py", "a.pyi", "a.pyw"], "script": ["a.js", "a.jsx", "a.mjs", "a.cjs", "a.ts", "a.tsx", "a.d.ts"],
    "shell": ["a.sh", "a.bash"], "docker": ["Dockerfile", "Dockerfile.dev", "web.dockerfile", "Containerfile"], "sql": ["a.sql"],
    "requirements": ["requirements.txt", "requirements-dev.txt", "requirements/base.txt", "constraints.in"], "json": ["a.json", "a.jsonc"],
    "yaml": ["a.yml", "a.yaml"], "toml": ["a.toml", "Pipfile"], "ini": ["a.ini", "setup.cfg", ".flake8"], "env": [".env", ".env.local", "prod.env"],
    "doc": ["README", "README.md", "README.txt", "install.txt", "INSTALL", "readme", "docs/x.txt", "LICENSE", "CHANGELOG", "CHANGES.rst", "a.md"],
    F.UNKNOWN: ["a.zzz", "a.txt", "CODEOWNERS", ".gitignore", "install", "bin/support", "a.java", "a.go", "go.mod", "a.css", "a.html", "a.vue",
                "Makefile", "docs/CMakeLists.txt", "n.ipynb", "x.service", "a.rst", "a.mdx", ".envrc", "a.pyx", "SConstruct", "Procfile"],
}


class FileTypes(unittest.TestCase):
    def test_kinds(self):
        for kind, paths in KINDS.items():
            for path in paths:
                self.assertEqual(F.file_type(path, "x\n"), kind, path)

    def test_there_is_a_reader_for_each_kind_and_no_other(self):
        self.assertEqual(set(READERS), set(KINDS) - {F.UNKNOWN})

    def test_first_line_of_a_script(self):
        for head, kind in (("#!/usr/bin/env python3\n", "python"), ("#!/usr/bin/env node\n", "script"), ("#!/bin/sh\n", "shell"),
                           ("#!/usr/bin/perl\n", F.UNKNOWN), ("#!/usr/bin/fish\n", F.UNKNOWN)):
            self.assertEqual(F.file_type("bin/tool", head), kind)
        self.assertEqual(F.file_type("a.zzz", "#!/bin/sh\n"), F.UNKNOWN)
        for name in ("install", "INSTALL", "bin/upgrade", "news"):
            self.assertEqual(F.file_type(name, "#!/bin/sh\n"), "shell", name)

    def test_kinds_of_places(self):
        yes = {
            F.is_test_path: ["tests/a.py", "a/test_b.py", "b_test.go", "a.spec.ts", "conftest.py", "UserTests.cs", "examples/a.py"],
            F.is_history_path: ["CHANGELOG", "HISTORY.md", "docs/changelog.rst", "docs/adr/1.md", "newsfragments/3.txt"],
            F.is_start_file: ["docker-compose.yml", "compose.prod.yaml", "a/.github/workflows/ci.yml", ".gitlab-ci.yml"],
            F.is_lock_file: ["poetry.lock", "web/package-lock.json", "yarn.lock"],
            F.is_python_dependency_file: ["pyproject.toml", "setup.py", "requirements.txt"],
        }
        no = {
            F.is_test_path: ["contest/a.py", "latest.py", "src/protest_x.py", "src/main/java/com/x/test/A.java", "com/example/demo/A.java"],
            F.is_history_path: ["README.md", "history/a.md"], F.is_start_file: ["a.yml", "workflows/ci.yml", "composed.py", "Procfile"],
            F.is_lock_file: ["lock.py", "go.sum"], F.is_python_dependency_file: ["package.json", "a.txt"],
        }
        for table, want in ((yes, True), (no, False)):
            for test, paths in table.items():
                for path in paths:
                    self.assertEqual(test(path), want, (test.__name__, path))


if __name__ == "__main__":
    unittest.main()
