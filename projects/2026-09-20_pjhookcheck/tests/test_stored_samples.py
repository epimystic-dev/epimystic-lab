"""No package.json with a HIGH finding is stored in this project.

Virus scanners delete such files after a clone, and everyone who clones the
repository sees a malware alert. Tests render the weak example in memory.
"""

import os
import shutil
import tempfile
import unittest

from pjhookcheck.scanner import scan_paths
from pjhookcheck.types import Options, Severity

from tests.support import EXAMPLES, FIXTURES


def scan(folder):
    """(files scanned, errors, HIGH rule ids) of all JSON files below folder."""
    result = scan_paths([folder], ("*.json",), Options())
    high = [f.rule_id for f in result.findings if f.severity is Severity.HIGH]
    return result.files_scanned, result.errors, high


class StoredSamplesTests(unittest.TestCase):
    def test_no_stored_file_has_a_high_finding(self):
        for folder in (EXAMPLES, FIXTURES):
            with self.subTest(folder=os.path.basename(folder)):
                files, errors, high = scan(folder)
                self.assertGreater(files, 0)
                self.assertEqual((errors, high), ((), []))

    def test_the_guard_sees_a_weak_file(self):
        folder = tempfile.mkdtemp(prefix="pjhcheck_guard_")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        with open(os.path.join(folder, "any_name.json"), "w", encoding="utf-8") as f:
            f.write('{"dependencies": {"a": "github:x/y"}}')
        self.assertEqual(scan(folder), (1, (), ["PJH-004"]))


if __name__ == "__main__":
    unittest.main()
