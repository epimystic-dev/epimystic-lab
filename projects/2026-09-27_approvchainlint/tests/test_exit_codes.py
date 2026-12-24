"""A run that did not finish, or a mistyped rule id, never looks like a pass.

Exit code 1 means "warnings only", so a crash exits with 2 and one line on
stderr. Files that are damaged or nested too deeply are in
test_unreadable_input.py.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from approvchainlint import cli, rules


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEAK = os.path.join(PROJECT_ROOT, "examples", "weak_config.json")

# Runs the command line with one function replaced by one that raises.
CRASH = """
import sys
from approvchainlint import cli

def boom(*args, **kwargs):
    raise RuntimeError("x\\ny\\xe9")

setattr(cli, sys.argv[1], boom)
sys.exit(cli.main(["."]))
"""


def python(*args):
    env = dict(os.environ, PYTHONPATH=PROJECT_ROOT)
    return subprocess.run([sys.executable, *args], capture_output=True, text=True,
                          env=env, timeout=60)


def rules_of(*args):
    """The rule ids that a run on the weak example reports."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        cli.main(["--json", *args, WEAK])
    return {f["rule"] for f in json.loads(out.getvalue())["findings"]}


class CrashTests(unittest.TestCase):
    def test_a_crash_exits_two_with_one_line(self):
        for name in ("_main", "scan_paths"):
            with self.subTest(function=name):
                p = python("-c", CRASH, name)
                self.assertEqual((p.returncode, p.stdout), (2, ""))
                self.assertEqual(p.stderr.splitlines(),
                                 ["approvchainlint: internal error: RuntimeError: x\\ny\\xe9"])

    def test_a_crash_in_one_rule_is_an_error_and_the_other_rules_run(self):
        def boom(*_args):
            raise RuntimeError("x\ny")

        with mock.patch.object(rules.REGISTRY[0], "check", boom):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(["--json", WEAK])
        doc = json.loads(out.getvalue())
        self.assertEqual((rc, doc["verdict"]), (2, "unhealthy"))
        self.assertEqual(doc["errors"], [WEAK + ": rule AC-001 crashed: RuntimeError: x\ny"])
        self.assertEqual({f["rule"] for f in doc["findings"]}, rules_of() - {"AC-001"})

    def test_an_interrupt_is_not_a_crash(self):
        with mock.patch.object(cli, "scan_paths", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.main(["."])

    def test_help_and_usage_errors_keep_their_codes(self):
        self.assertEqual(python("-m", "approvchainlint", "--help").returncode, 0)
        p = python("-m", "approvchainlint", "--no-such-flag")
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("internal error", p.stderr)


class RuleIdTests(unittest.TestCase):
    def test_an_unknown_rule_id_is_a_usage_error(self):
        # Ids are exact, and input that was not checked cannot be hidden.
        for rule in ("NOPE-999", "ac-001", "AC-000"):
            with self.subTest(rule=rule):
                p = python("-m", "approvchainlint", "--disable", rule, PROJECT_ROOT)
                self.assertEqual(p.returncode, 2)
                self.assertEqual(p.stdout, "")
                self.assertIn(rule, p.stderr.splitlines()[0])

    def test_a_known_rule_id_works(self):
        self.assertEqual(rules_of() - rules_of("--disable", "AC-001"), {"AC-001"})


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
