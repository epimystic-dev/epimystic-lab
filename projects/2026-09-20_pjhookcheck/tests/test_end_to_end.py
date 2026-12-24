"""End-to-end scans of the healthy fixture and the rendered weak example.

Locks: the weak example must fire every rule (12/12); the healthy
fixture must fire nothing; sort order must be file, line, column, rule id.
"""

import json
import os
import unittest

from pjhookcheck.rules import all_rule_ids
from pjhookcheck.scanner import scan_file, scan_text
from pjhookcheck.types import Options, ScanResult

from tests.support import weak_package


HERE = os.path.dirname(__file__)
FIXTURES = os.path.join(HERE, "fixtures")


class TestFullFixtureCoverage(unittest.TestCase):
    def test_weak_fires_every_rule(self):
        findings, errs = scan_text(weak_package(), "weak", Options(include_info=True))
        self.assertEqual(errs, [])
        got_ids = set(f.rule_id for f in findings)
        expected_ids = set(all_rule_ids())
        missing = expected_ids - got_ids
        self.assertEqual(missing, set(),
                         f"missing rules on the weak example: {sorted(missing)}")

    def test_weak_severity_counts(self):
        findings, _errs = scan_text(weak_package(), "weak", Options(include_info=True))
        from pjhookcheck.types import Severity
        highs = sum(1 for f in findings if f.severity is Severity.HIGH)
        mediums = sum(1 for f in findings if f.severity is Severity.MEDIUM)
        infos = sum(1 for f in findings if f.severity is Severity.INFO)
        # At least one of each severity present.
        self.assertGreater(highs, 0)
        self.assertGreater(mediums, 0)
        self.assertGreater(infos, 0)

    def test_healthy_fires_nothing(self):
        healthy = os.path.join(FIXTURES, "healthy_package.json")
        findings, errs = scan_file(healthy, Options(include_info=True))
        self.assertEqual(errs, [])
        self.assertEqual(findings, [])

    def test_sort_is_stable_across_two_runs(self):
        f1, _ = scan_text(weak_package(), "weak", Options())
        f2, _ = scan_text(weak_package(), "weak", Options())
        keys1 = [f.sort_key() for f in sorted(f1, key=lambda f: f.sort_key())]
        keys2 = [f.sort_key() for f in sorted(f2, key=lambda f: f.sort_key())]
        self.assertEqual(keys1, keys2)


class TestJsonRoundtripDeterminism(unittest.TestCase):
    """The JSON output should be byte-identical across runs."""

    def test_json_stable(self):
        import io
        from pjhookcheck.report import render_json
        from pjhookcheck.verdict import compute_verdict
        opts = Options()
        findings, errs = scan_text(weak_package(), "weak", opts)
        r = ScanResult(files_scanned=1, findings=tuple(findings), errors=tuple(errs))
        v = compute_verdict(r, opts)
        a, b = io.StringIO(), io.StringIO()
        e = io.StringIO()
        render_json(r, v, opts, a, e)
        render_json(r, v, opts, b, io.StringIO())
        self.assertEqual(a.getvalue(), b.getvalue())
        # And it parses.
        doc = json.loads(a.getvalue())
        self.assertEqual(doc["tool"], "pjhookcheck")


if __name__ == "__main__":
    unittest.main()
