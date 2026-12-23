"""Shared CI-consumer contract test (see epimystic-lab/docs/CONVENTIONS.md).

CONVENTIONS.md documents three invariants that CI consumers rely on across
every lab linter. This file locks the three for licensechain by asserting
them directly against the ``python -m licensechain`` subprocess entry point:

  1. ``python -m <tool> --help`` returns rc 0.
  2. ``python -m <tool>`` on a known-clean input returns rc 0.
  3. ``python -m <tool>`` on a known-dirty input returns non-zero.

These invariants are exercised indirectly by other files in this suite, but
this file collects them in one named contract test so any regression against
CONVENTIONS.md surfaces here first. The clean/dirty commands are the same
ones CONVENTIONS.md cites in its evidence table for licensechain
(``examples/ok_chain.json`` for clean; ``examples/bad_chain.json`` for
dirty), so a regression to either fixture also trips.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

from licensechain import __version__


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES_DIR = os.path.join(PKG_DIR, "examples")


def _run(*args: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "licensechain", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


class SharedContractInvariants(unittest.TestCase):
    def test_help_returns_zero(self):
        # Invariant 1: --help must exit 0 so shell wrappers can probe the
        # tool without triggering their own error branches.
        r = _run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("licensechain", r.stdout)

    def test_missing_path_exits_two(self):
        # The exact code matters: 1 means "warnings only", and a CI job that
        # tolerates warnings would then never notice a mistyped path.
        r = _run("no-such-file.x")
        self.assertEqual(r.returncode, 2, msg=r.stdout + r.stderr)
        self.assertIn("no-such-file.x", r.stdout + r.stderr)

    def test_known_clean_input_returns_zero(self):
        # Invariant 2: a clean run must exit 0 so CI jobs that gate on
        # `test $? -eq 0` do not need per-tool knowledge.
        # examples/ok_chain.json is the clean-input command documented in
        # docs/CONVENTIONS.md for licensechain.
        path = os.path.join(EXAMPLES_DIR, "ok_chain.json")
        self.assertTrue(
            os.path.isfile(path),
            "examples/ok_chain.json is a documented artifact; missing here "
            "means the example fixture regressed and the README/"
            "CONVENTIONS.md example command no longer runs.",
        )
        r = _run(path)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_clean_text_run_writes_nothing_to_stdout(self):
        # docs/CONVENTIONS.md Stdout / stderr discipline: a silent rc=0
        # text-mode run must produce zero bytes on stdout, so downstream
        # `jq` / `test -s` / `| head` consumers can rely on empty stdout
        # meaning "nothing to look at". The "no findings" summary is
        # diagnostic prose and belongs on stderr. Regression-locks the
        # 2026-09-25 move of the text-mode summary from stdout to stderr;
        # a future revert would surface here first.
        path = os.path.join(EXAMPLES_DIR, "ok_chain.json")
        r = _run(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "",
            "clean text-mode run leaked to stdout: " + repr(r.stdout),
        )
        # Summary must still be produced somewhere so operators reading
        # the terminal know the tool ran; stderr is the target channel.
        self.assertIn("no findings", r.stderr)

    def test_known_dirty_input_returns_nonzero(self):
        # Invariant 3: a run with findings must exit non-zero so the same
        # CI gate above actually catches something. We additionally require
        # licensechain-shaped output on stdout so a Python-launcher rc=2
        # (e.g. a missing __main__.py, or argparse rejecting an unknown
        # flag) cannot pass this test by accident: LIC-009 is a
        # licensechain-specific rule code that can only appear if the tool
        # actually ran and produced its documented NOASSERTION diagnostic
        # against bad_chain.json (mystery-lib declares license
        # "NOASSERTION"). LIC-009 is severity=error under licensechain's
        # Convention B tiering (see docs/CONVENTIONS.md), so its presence
        # also anchors the rc=2 outcome to the specific rule rather than
        # to argparse noise. The shared-contract test asserts only the
        # weaker CONVENTIONS.md-shared "rc != 0 iff findings" invariant so
        # a future move onto (or off) Convention B does not need to touch
        # this file; the tighter licensechain-specific rc=2 assertion is
        # already exercised by tests/test_cli.py.
        path = os.path.join(EXAMPLES_DIR, "bad_chain.json")
        self.assertTrue(
            os.path.isfile(path),
            "examples/bad_chain.json is a documented artifact; missing "
            "here means the example fixture regressed and the README/"
            "CONVENTIONS.md example command no longer runs.",
        )
        r = _run(path)
        self.assertNotEqual(
            r.returncode,
            0,
            "licensechain exited 0 on a known-dirty input; the "
            "CI-consumer contract in docs/CONVENTIONS.md requires a "
            "non-zero rc here.",
        )
        self.assertIn(
            "LIC-009",
            r.stdout,
            "expected licensechain to emit the LIC-009 diagnostic for "
            "the mystery-lib NOASSERTION line in bad_chain.json; instead "
            "stdout was: " + repr(r.stdout),
        )

    def test_json_mode_top_level_shape(self):
        # docs/CONVENTIONS.md convergence target for severity-based linters
        # is a wrapping object of shape
        # ``{"tool", "version", "source", "findings": [...], "summary": {...}}``.
        # licensechain reached this shape in 0.3.0; the existing
        # ``{source, findings, summary}`` keys stay in place for consumers
        # that only read those, and ``tool`` / ``version`` are the two new
        # additive keys. This test is the regression lock: if a future
        # change drops ``tool`` or ``version`` from the top-level payload
        # the drift surfaces here first.
        path = os.path.join(EXAMPLES_DIR, "ok_chain.json")
        r = _run("--json", path)
        self.assertEqual(r.returncode, 0, r.stderr)
        payload = json.loads(r.stdout)
        self.assertEqual(
            payload.get("tool"),
            "licensechain",
            "JSON top-level must identify the producer; got: "
            + repr(payload.get("tool")),
        )
        self.assertEqual(
            payload.get("version"),
            __version__,
            "JSON top-level version must match the package __version__; "
            "got: " + repr(payload.get("version")),
        )
        # Pre-0.3.0 keys remain so existing CI consumers do not regress.
        for key in ("source", "findings", "summary"):
            self.assertIn(
                key,
                payload,
                "pre-0.3.0 top-level key " + repr(key) + " must remain in "
                "the JSON payload so existing CI consumers do not break; "
                "got keys: " + repr(sorted(payload.keys())),
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
