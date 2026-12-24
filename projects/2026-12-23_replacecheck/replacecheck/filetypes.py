"""What kind of file is this?  Decided from the path and, for scripts, the first line.

The table holds every file type that the tool understands.  Everything else is UNKNOWN: there each
mention of the old name may be in use, and no mention of the new one proves anything.
"""

from __future__ import annotations

import re

UNKNOWN = "unknown"
_BY_EXTENSION = {
    "python": "py pyi pyw", "script": "js jsx mjs cjs ts tsx mts cts", "shell": "sh bash zsh ksh", "sql": "sql",
    "docker": "dockerfile containerfile", "json": "json jsonc", "yaml": "yaml yml", "toml": "toml", "ini": "ini cfg",
    "env": "env", "doc": "md markdown",
}
_BY_NAME = {"pipfile": "toml", ".flake8": "ini", ".env": "env"}
EXT = {e: kind for kind, exts in _BY_EXTENSION.items() for e in exts.split()}
_FIRST_LINE = (("python", re.compile(r"\bpython[0-9.]*\b")), ("script", re.compile(r"\b(?:node|deno|bun)\b")),
               ("shell", re.compile(r"\b(?:sh|bash|zsh|ksh|dash)\b")))

HISTORY_STEMS = frozenset(
    "changelog changelogs changes history news releases release_notes release-notes releasenotes "
    "upgrading upgrade migration migrating deprecations".split())
DOC_STEMS = HISTORY_STEMS | frozenset(
    "readme license licence notice authors contributors contributing copying install todo notes "
    "faq support security maintainers thanks credits".split())
HISTORY_DIRS = frozenset(
    "changelog changelogs changelog.d changes newsfragments news whatsnew releases release-notes "
    "release_notes releasenotes adr adrs decisions blog".split())
# Written in small letters and without an extension, only these are surely documents: "install" may be a script.
SMALL_DOC_STEMS = frozenset("changelog changelogs readme license licence notice authors contributors contributing copying".split())
TEST_DIRS = frozenset("test tests __tests__ spec specs testing testdata fixtures".split())
EXAMPLE_DIRS = frozenset("example examples sample samples demo demos".split())
DOMAINS = frozenset("com org net io edu gov".split())       # com/example/demo is a package, not an example
_TEST_FILE_RE = re.compile(r"(?:test_.*|.*_test|.*_spec|.*\.test|.*\.spec|conftest|.*Tests?)\.[A-Za-z0-9]+\Z")
LOCK_FILES = frozenset(
    "poetry.lock pipfile.lock uv.lock pdm.lock package-lock.json npm-shrinkwrap.json yarn.lock "
    "pnpm-lock.yaml bun.lock".split())
_START_RE = re.compile(
    r"(?:\A|/)(?:(?:docker-)?compose[^/]*\.ya?ml|\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|"
    r"\.circleci/config\.yml)\Z")
_REQ_RE = re.compile(r"(?:requirements|constraints)[^/]*\.(?:txt|in)\Z")

VCS_DIRS = frozenset([".git", ".hg", ".svn", ".bzr", ".jj"])
INSTALLED_DIRS = frozenset(
    "node_modules __pycache__ site-packages .tox .nox .mypy_cache .pytest_cache .ruff_cache .eggs "
    ".gradle .terraform".split())


def _base(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


def is_test_path(rel: str) -> bool:
    parts = rel.split("/")
    folders = rel.lower().split("/")[:-1]
    if _TEST_FILE_RE.match(parts[-1]):
        return True
    for k, p in enumerate(folders):
        if folders[k:k + 2] == ["src", "main"]:
            return False                                # below it stands what is shipped
        if p in TEST_DIRS or (p in EXAMPLE_DIRS and not DOMAINS & set(folders[:k])):
            return True
    return False


def is_history_path(rel: str) -> bool:
    parts = rel.lower().split("/")
    return any(p in HISTORY_DIRS for p in parts[:-1]) or parts[-1].split(".", 1)[0] in HISTORY_STEMS


def is_start_file(rel: str) -> bool:
    return bool(_START_RE.search(rel))


def is_lock_file(rel: str) -> bool:
    return _base(rel).lower() in LOCK_FILES


def is_python_dependency_file(rel: str) -> bool:
    return file_type(rel, "") == "requirements" or _base(rel).lower() in ("pyproject.toml", "setup.cfg", "setup.py", "pipfile")


def file_type(rel: str, head: str) -> str:
    """The kind of a file; head is the start of its text."""
    low = _base(rel).lower()
    stem, _, ext = low.rpartition(".")
    if not stem:                                        # README, .gitignore
        ext = ""
    if low in _BY_NAME or low.startswith(".env."):
        return _BY_NAME.get(low, "env")
    if _REQ_RE.match(low) or ("/requirements/" in "/" + rel.lower() and ext in ("txt", "in")):
        return "requirements"
    if ext in EXT:
        return EXT[ext]
    if low.split(".", 1)[0] in ("dockerfile", "containerfile"):
        return "docker"
    if not ext and head.startswith("#!"):
        first = head.split("\n", 1)[0]
        return next((kind for kind, words in _FIRST_LINE if words.search(first)), UNKNOWN)
    known = SMALL_DOC_STEMS if not ext and _base(rel) == low else DOC_STEMS
    if ext in ("", "txt", "rst") and low.split(".", 1)[0] in known:
        return "doc"
    if ext == "txt" and re.search(r"(?:\A|/)docs?/", rel.lower()) and low != "cmakelists.txt":
        return "doc"
    return UNKNOWN
