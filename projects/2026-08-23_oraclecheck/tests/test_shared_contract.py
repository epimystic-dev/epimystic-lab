"""Shared CI-consumer contract test (see epimystic-lab/docs/CONVENTIONS.md).

CONVENTIONS.md documents three invariants that CI consumers rely on across
every lab linter. This file locks the three for oraclecheck by asserting
them directly against the ``python -m oraclecheck`` subprocess entry point:

  1. ``python -m <tool> --help`` returns rc 0.
  2. ``python -m <tool>`` on a known-clean input returns rc 0.
  3. ``python -m <tool>`` on a known-dirty input returns non-zero.

The ``test_json_mode_top_level_shape`` invariant below additionally locks
the 0.3.0 JSON top-level shape convergence target documented in
CONVENTIONS.md Structured output: ``tool``, ``version``, ``source``,
``findings``, and ``summary`` top-level keys, with every pre-0.3.0 key
retained alongside (additive-only convergence).

These invariants are exercised indirectly by other files in this suite, but
this file collects them in one named contract test so any regression against
CONVENTIONS.md surfaces here first. The clean/dirty inputs are the shipped
demonstration fixtures (``examples/healthy_test.py`` /
``examples/unhealthy_test.py``), so a regression to those fixtures also
trips.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES_DIR = os.path.join(PKG_DIR, "examples")


def _run(*args: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "oraclecheck", *args],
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
        self.assertIn("oraclecheck", r.stdout)

    def test_missing_path_exits_two(self):
        # The exact code matters: 1 means "warnings only", and a CI job that
        # tolerates warnings would then never notice a mistyped path.
        r = _run("no-such-file.x")
        self.assertEqual(r.returncode, 2, msg=r.stdout + r.stderr)
        self.assertIn("no-such-file.x", r.stdout + r.stderr)

    def test_known_clean_input_returns_zero(self):
        # Invariant 2: a clean run must exit 0 so CI jobs that gate on
        # `test $? -eq 0` do not need per-tool knowledge. The healthy
        # example asserts against hand-written literals only, so no
        # oraclecheck rule can fire regardless of the SUT-inference hint
        # or system clock - the assertion stays stable without pinning.
        path = os.path.join(EXAMPLES_DIR, "healthy_test.py")
        self.assertTrue(
            os.path.isfile(path),
            "examples/healthy_test.py is a documented artifact; missing "
            "here means the example fixture regressed and the README's "
            "demonstration input no longer exists.",
        )
        r = _run(path)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_clean_text_run_writes_nothing_to_stdout(self):
        # Invariant 4 (docs/CONVENTIONS.md Stdout / stderr discipline):
        # a silent rc=0 text-mode run must produce zero bytes on stdout,
        # so a `jq` / `test -s` / `| head` CI wrapper piping the tool's
        # stdout can rely on empty stdout meaning "nothing to look at".
        # oraclecheck follows Convention B (severity-tiered), so rc=0
        # means verdict healthy with no HIGH/MEDIUM finding. The healthy
        # example asserts against hand-written literals only, so no
        # oraclecheck rule can fire regardless of the SUT-inference hint
        # or system clock - the clean-run shape is stable without pinning.
        # The verdict-and-counts summary line must land on stderr, not
        # stdout. --json mode is exempt from this invariant (JSON output
        # goes to stdout regardless of rc); the JSON path is exercised
        # by tests/test_cli.py's --json tests.
        path = os.path.join(EXAMPLES_DIR, "healthy_test.py")
        self.assertTrue(
            os.path.isfile(path),
            "examples/healthy_test.py is a documented artifact; "
            "missing here means the example fixture regressed.",
        )
        r = _run(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "",
            "oraclecheck emitted bytes on stdout for a rc=0 text-mode "
            "run; docs/CONVENTIONS.md Stdout / stderr discipline "
            "requires the verdict-and-counts summary to route to stderr "
            "in this case. stdout was: " + repr(r.stdout),
        )
        self.assertIn(
            "verdict: healthy",
            r.stderr,
            "expected the verdict line on stderr for a rc=0 text-mode "
            "run; stderr was: " + repr(r.stderr),
        )

    def test_json_mode_top_level_shape(self):
        # 0.3.0 convergence lock (docs/CONVENTIONS.md Structured output).
        # The target wrapping-object shape is
        # `{"tool", "version", "source", "findings": [...], "summary": {...}}`
        # with pre-0.3.0 keys (`verdict`, `exit_code`, `files_scanned`,
        # `files_errored`, `findings_total`, `findings_visible`, `errors`)
        # additionally retained for backward compatibility. We assert on
        # the clean-input case so neither the include-info toggle nor
        # verdict-rollup state is in the way; the empty-findings list
        # still has to be a list, not an absent key, and the summary dict
        # still has to carry total_findings / files_scanned / by_severity
        # (which is where a convergence-aware consumer reads the rollup).
        path = os.path.join(EXAMPLES_DIR, "healthy_test.py")
        self.assertTrue(
            os.path.isfile(path),
            "examples/healthy_test.py is a documented artifact; "
            "missing here means the example fixture regressed.",
        )
        r = _run("--json", path)
        self.assertEqual(r.returncode, 0, r.stderr)
        payload = json.loads(r.stdout)
        self.assertEqual(payload.get("tool"), "oraclecheck")
        # Match the package's own __version__ so a future bump keeps the
        # lock aligned without a manual edit here.
        import oraclecheck
        self.assertEqual(payload.get("version"), oraclecheck.__version__)
        self.assertIn("source", payload)
        self.assertTrue(
            payload["source"].endswith("healthy_test.py")
            or payload["source"] == path,
            "expected source to echo the scanned path; got: "
            + repr(payload.get("source")),
        )
        self.assertIsInstance(payload.get("findings"), list)
        self.assertIsInstance(payload.get("summary"), dict)
        for sub_key in ("total_findings", "files_scanned", "by_severity"):
            self.assertIn(
                sub_key,
                payload["summary"],
                "summary sub-key '" + sub_key + "' missing; the "
                "convergence target shape requires total_findings, "
                "files_scanned, and by_severity (see "
                "docs/CONVENTIONS.md Structured output).",
            )
        for sev_key in ("HIGH", "MEDIUM", "INFO"):
            self.assertIn(
                sev_key,
                payload["summary"]["by_severity"],
                "summary.by_severity sub-key '" + sev_key + "' missing; "
                "oraclecheck's severity tiers are HIGH / MEDIUM / INFO.",
            )
        # Pre-0.3.0 keys must still be present (additive-only convergence).
        for pre_key in (
            "verdict",
            "exit_code",
            "files_scanned",
            "files_errored",
            "findings_total",
            "findings_visible",
            "errors",
        ):
            self.assertIn(
                pre_key,
                payload,
                "pre-0.3.0 top-level key '" + pre_key + "' missing; the "
                "convergence must be additive-only (see "
                "docs/CONVENTIONS.md Structured output).",
            )

    def test_known_dirty_input_returns_nonzero(self):
        # Invariant 3: a run with findings must exit non-zero so the same
        # CI gate above actually catches something. We additionally require
        # oraclecheck-shaped output on stdout so a Python-launcher rc=2
        # (e.g. a missing __main__.py, or argparse rejecting an unknown
        # flag) cannot pass this test by accident: ORACLE-001 is an
        # oraclecheck-specific rule code that can only appear if the tool
        # actually ran and produced its documented self-comparison
        # diagnostic against the paired `mymod.compute(3), mymod.compute(3)`
        # assertion at unhealthy_test.py:17. ORACLE-001 is severity=HIGH
        # under oraclecheck's Convention B tiering, so its presence also
        # anchors the rc=2 outcome to the specific rule rather than to
        # argparse noise. It is also structural-AST-only (no time or SUT
        # inference), so it fires independent of --today or filename-
        # derived SUT hints, keeping the assertion stable across
        # environments. The shared-contract test asserts only the weaker
        # CONVENTIONS.md-shared "rc != 0 iff findings" invariant so a
        # future move onto (or off) Convention B does not need to touch
        # this file; the tighter oraclecheck-specific rc=2 assertion on
        # the anchored-oracle fixtures is already exercised by
        # tests/test_end_to_end.py.
        path = os.path.join(EXAMPLES_DIR, "unhealthy_test.py")
        self.assertTrue(
            os.path.isfile(path),
            "examples/unhealthy_test.py is a documented artifact; "
            "missing here means the example fixture regressed and the "
            "README's demonstration input no longer exists.",
        )
        r = _run(path)
        self.assertNotEqual(
            r.returncode,
            0,
            "oraclecheck exited 0 on a known-dirty input; the CI-consumer "
            "contract in docs/CONVENTIONS.md requires a non-zero rc here.",
        )
        self.assertIn(
            "ORACLE-001",
            r.stdout,
            "expected oraclecheck to emit the ORACLE-001 diagnostic for "
            "the paired mymod.compute(3), mymod.compute(3) self-comparison "
            "in unhealthy_test.py; instead stdout was: " + repr(r.stdout),
        )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
