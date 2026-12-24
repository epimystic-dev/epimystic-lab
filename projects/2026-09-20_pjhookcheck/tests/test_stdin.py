"""The path "-" reads one package.json from standard input."""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from pjhookcheck.rules import all_rule_ids
from pjhookcheck.scanner import discover, scan_file, scan_text
from pjhookcheck.types import Options

from tests.support import fixture_path, run_cli, weak_package


CLEAN = b"{}"
# One MEDIUM finding, PJH-009.
UNPINNED = b'{"dependencies": {"left-pad": "*"}}'


def run_json(*args, stdin):
    rc, out, _err = run_cli(["--json", *args], stdin=stdin)
    return rc, json.loads(out)


class StdinTests(unittest.TestCase):
    def test_the_weak_example_fires_every_rule(self):
        rc, doc = run_json("--include-info", "-", stdin=weak_package().encode("ascii"))
        self.assertEqual((rc, doc["verdict"], doc["errors"]), (2, "unhealthy", []))
        self.assertEqual({f["rule"] for f in doc["findings"]}, set(all_rule_ids()))
        self.assertEqual({f["path"] for f in doc["findings"]}, {"<stdin>"})

    def test_text_report_names_stdin(self):
        rc, out, err = run_cli(["-"], stdin=UNPINNED)
        self.assertEqual(rc, 1)
        self.assertTrue(out.startswith("<stdin>:1:"), out)
        self.assertIn("files=1", err)

    def test_clean_input(self):
        rc, doc = run_json("-", stdin=CLEAN)
        self.assertEqual((rc, doc["verdict"], doc["files_scanned"]), (0, "healthy", 1))

    def test_empty_input_is_an_error(self):
        rc, doc = run_json("-", stdin=b"")
        self.assertEqual(rc, 2)
        self.assertIn("<stdin>: json decode error", doc["errors"][0])

    def test_closed_stdin_is_an_error(self):
        with mock.patch("sys.stdin", None):
            findings, errors = scan_file("-", Options())
        self.assertEqual(findings, [])
        self.assertEqual(errors, ["<stdin>: cannot read: standard input is closed"])

    def test_max_bytes(self):
        self.assertEqual(run_cli(["--max-bytes", "2", "-"], stdin=CLEAN)[0], 0)
        rc, doc = run_json("--max-bytes", "2", "-", stdin=CLEAN + b" ")
        self.assertEqual(rc, 2)
        self.assertEqual(doc["errors"],
                         ["<stdin>: larger than --max-bytes 2; not scanned"])

    def test_a_byte_that_is_not_utf_8(self):
        rc, doc = run_json("-", stdin=b'{"name": "caf\xe9", "dependencies": {"a": "*"}}')
        self.assertEqual(rc, 2)
        self.assertEqual(doc["errors"], ["<stdin>: not valid UTF-8 (byte 13)"])
        self.assertEqual([f["rule"] for f in doc["findings"]], ["PJH-009"])

    def test_beside_a_file_and_read_once(self):
        rc, doc = run_json("-", fixture_path("healthy_package.json"), "-", stdin=UNPINNED)
        self.assertEqual((rc, doc["files_scanned"], doc["errors"]), (1, 2, []))
        self.assertEqual([f["path"] for f in doc["findings"]], ["<stdin>"])

    def test_glob_does_not_apply(self):
        self.assertEqual(discover(["-"], ("*.pkg.json",), max_files=10), ["-"])

    def test_the_file_limit_counts_stdin(self):
        rc, doc = run_json("--max-files", "0", "-", stdin=UNPINNED)
        self.assertEqual((rc, doc["verdict"], len(doc["incomplete"])), (1, "unknown", 1))


class ScanTextTests(unittest.TestCase):
    def test_findings_and_errors(self):
        findings, errors = scan_text(UNPINNED.decode("ascii"), "name.json", Options())
        self.assertEqual([(f.rule_id, f.path) for f in findings],
                         [("PJH-009", "name.json"), ("PJH-012", "name.json")])
        self.assertEqual(errors, [])
        findings, errors = scan_text("{", "name.json", Options())
        self.assertEqual(findings, [])
        self.assertIn("name.json: json decode error", errors[0])

    def test_a_file_gives_the_same_as_its_text(self):
        folder = tempfile.mkdtemp(prefix="pjhcheck_text_")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        path = os.path.join(folder, "package.json")
        with open(path, "wb") as f:
            f.write(UNPINNED)
        self.assertEqual(scan_file(path, Options()),
                         scan_text(UNPINNED.decode("ascii"), path, Options()))


if __name__ == "__main__":
    unittest.main()
