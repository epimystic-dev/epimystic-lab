"""Shared helpers.

Every tree is written to a temporary folder outside the checkout.  The command line is called
in-process; `start` is for the few checks in which a process of its own is the point.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union

from replacecheck.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")

NEW = "def new_name():\n    return 1\n"
OLD = "def old_name():\n    return 1\n"
USES_NEW = "from m import new_name\nnew_name()\n"
USES_OLD = "from m import old_name\nold_name()\n"
NOTE = "- old_name was replaced by new_name\n"
# A finished replacement: the new name is provided and used, and a changelog remembers the old one.
DONE = {"m.py": NEW, "a.py": USES_NEW, "CHANGELOG.md": NOTE}

OLD_LISTS = ("old_in_use", "old_left_behind", "old_on_offer", "old_in_words", "old_in_itself", "old_set_aside")
NEW_LISTS = ("new_provided", "new_in_use", "new_in_tests", "new_not_counted")


def put(item: Tuple[str, bytes]) -> None:
    path, data = item
    with open(path, "wb") as fh:
        fh.write(data)
    with open(path, "rb") as fh:
        fh.read()


class Run(NamedTuple):
    code: int
    doc: dict
    out: str
    err: str

    @property
    def ids(self) -> List[str]:
        return sorted({f["rule_id"] for f in self.doc["findings"]})

    @property
    def cases(self) -> List[dict]:
        return self.doc["summary"]["replacements"]

    @property
    def states(self) -> List[str]:
        return [c["state"] for c in self.cases]

    def of(self, rule_id: str) -> List[dict]:
        return [f for f in self.doc["findings"] if f["rule_id"] == rule_id]


def call_in(folder: str, args: Sequence[str], stdin: Optional[bytes] = None) -> Tuple[int, str, str]:
    """Run the command line in `folder` and return exit code, standard output, standard error.

    What the argument parser prints itself goes to the streams of the process, so both are caught.
    """
    here = os.getcwd()
    os.chdir(folder)
    try:
        out, err = io.StringIO(), io.StringIO()
        given = None if stdin is None else io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(args), out, err, given)
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()
    finally:
        os.chdir(here)


def start(*args: str, cwd: str = ROOT, **env: str) -> "subprocess.CompletedProcess[bytes]":
    """`python -m replacecheck` as a pipeline starts it."""
    e = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1", **env)
    return subprocess.run([sys.executable, "-m", "replacecheck", *args], capture_output=True, env=e, cwd=cwd,
                          stdin=subprocess.DEVNULL, timeout=120)


def side_by_side(calls: Sequence[Callable[[], "subprocess.CompletedProcess[bytes]"]]) -> List["subprocess.CompletedProcess[bytes]"]:
    """A process takes long to start and little to run, so they start together."""
    with ThreadPoolExecutor(8) as pool:
        return [f.result() for f in [pool.submit(c) for c in calls]]


class TreeCase(unittest.TestCase):
    """Write a small tree, run the command in it, read the JSON document."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="replacecheck_")
        self.addCleanup(tmp.cleanup)
        self._top, self._count = tmp.name, 0
        self.fresh()

    def fresh(self) -> None:
        """Go on in an empty folder."""
        self._count += 1
        self.dir = os.path.join(self._top, "t%d" % self._count)
        os.mkdir(self.dir)
        self._written: Dict[str, bytes] = {}
        self._folders = {self.dir}

    def write(self, files: Dict[str, Union[str, bytes]]) -> None:
        """Write files; a file that already has this content is left alone."""
        fresh = []
        for rel, body in files.items():
            data = body if isinstance(body, bytes) else body.encode("utf-8")
            if self._written.get(rel) == data:
                continue
            path = os.path.join(self.dir, *rel.split("/"))
            folder = os.path.dirname(path)
            if folder not in self._folders:
                os.makedirs(folder, exist_ok=True)
                self._folders.add(folder)
            fresh.append((path, data))
            self._written[rel] = data
        # A virus scanner may look at each new file when it is first opened.  Side by side that takes less long.
        if len(fresh) > 8:
            with ThreadPoolExecutor(8) as pool:
                list(pool.map(put, fresh))
        else:
            for item in fresh:
                put(item)

    def remove(self, rel: str) -> None:
        """Take a file, or a folder with everything in it, away again."""
        path = os.path.join(self.dir, *rel.split("/"))
        if os.path.isdir(path):
            shutil.rmtree(path)
            self._folders = {self.dir}
        else:
            os.remove(path)
        self._written = {k: v for k, v in self._written.items() if k != rel and not k.startswith(rel + "/")}

    def call(self, *args: str, stdin: Optional[bytes] = None) -> Tuple[int, str, str]:
        return call_in(self.dir, args, stdin)

    def run_on(self, files, *args: str, record: Optional[Sequence[dict]] = None, stdin=None) -> Run:
        self.write(files)
        if record is not None:
            self.write({"replacements.json": json.dumps({"format": "replacecheck/1", "replacements": list(record)})})
            args = ("--record", "replacements.json") + args
        else:
            args = args or ("old_name", "new_name")
        code, out, err = self.call("--json", *args, stdin=stdin)
        return Run(code, json.loads(out), out, err)


def entry(claim: str = "replaced", **more) -> dict:
    e = {"old": "old_name", "new": "new_name", "claim": claim, "why": "a test"}
    e.update(more)
    return e


def where(case: dict, lists: Sequence[str]) -> Dict[str, List[str]]:
    """path -> the lists of the report in which the file appears, each once, sorted."""
    got: Dict[str, set] = {}
    for key in lists:
        for m in case[key]:
            got.setdefault(m["path"], set()).add(key)
    return {path: sorted(keys) for path, keys in got.items()}
