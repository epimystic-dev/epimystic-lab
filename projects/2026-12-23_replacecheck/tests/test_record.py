"""The record is strict: anything it does not know is refused with exit code 2."""

from __future__ import annotations

import json
import unittest

from replacecheck.record import RecordError, check_date, parse
from tests.support import TreeCase, entry


def rec(*entries, **more):
    d = {"format": "replacecheck/1", "replacements": list(entries)}
    d.update(more)
    return json.dumps(d)


BAD = {
    "empty": "", "not an object": "[]", "wrong format": rec(entry(), format="replacecheck/2"),
    "format in capitals": rec(entry(), format="ReplaceCheck/1"), "no entries": rec(),
    "unknown key": rec(entry(clam="x")), "unknown top key": rec(entry(), note="x"),
    "claim in capitals": rec(entry("Replaced")), "claim with a space": rec(entry("replaced ")),
    "claim missing": rec({"old": "a1", "new": "b1", "why": "x"}), "claim is a list": rec(entry(["replaced"])),
    "empty why": rec(entry(why=" ")), "both without until": rec(entry("both-running")),
    "until on replaced": rec(entry(until="2027-01-01")), "until is no date": rec(entry("both-running", until="soon")),
    "until is no day": rec(entry("both-running", until="2027-02-30")),
    "until with trailing newline": rec(entry("both-running", until="2027-02-03\n")),
    "uses is true": rec(entry(allow=[{"path": "a", "why": "x", "uses": True}])),
    "uses in quotes": rec(entry(allow=[{"path": "a", "why": "x", "uses": "1"}])),
    "uses is zero": rec(entry(allow=[{"path": "a", "why": "x", "uses": 0}])),
    "allow everything": rec(entry(allow=[{"path": "*", "why": "x"}])),
    "allow without why": rec(entry(allow=[{"path": "a"}])), "outside unknown": rec(entry(outside=["News"])),
    "outside is text": rec(entry(outside="new")), "exact is 1": rec(entry(exact=1)), "gone is true": rec(entry(gone=True)),
    "same names": rec(entry(new="old_name")), "a name with a space": rec(entry(old="old name")),
    "twice": rec(entry(), entry()), "repeated key": rec(entry()).replace('"why"', '"why": "x", "why"'),
    "NaN": '{"format": NaN}', "Infinity": '{"format": -Infinity}', "deep": "[" * 100000, "cut off": rec(entry())[:-3],
}


class Parse(unittest.TestCase):
    def test_refused(self):
        for name, text in BAD.items():
            with self.subTest(name):
                self.assertRaises(RecordError, parse, text)

    def test_accepted(self):
        e = parse(rec(entry("both-running", until="open", old=["Old-Lib", "oldlib"], package=True,
                            outside=["old"], allow=[{"path": "a/b.py", "why": "x", "uses": 3}])))[0]
        self.assertEqual((e.old, e.claim, e.allow[0].uses, e.outside), (("Old-Lib", "oldlib"), "both-running", 3,
                                                                       frozenset(["old"])))

    def test_dates(self):
        self.assertEqual(check_date("2028-02-29", "x"), "2028-02-29")
        for bad in ("2027-02-29", "2027-2-3", "27-02-03", "2027-13-01", "2027-00-10", "2027-01-32", "0000-01-01",
                    "2027-01-01T00:00", "\u0662\u0660\u0662\u0667-01-01", 20270101, None):
            self.assertRaises(RecordError, check_date, bad, "x")


class FromTheCommandLine(TreeCase):
    def test_a_bad_record_is_exit_2_and_one_json_document(self):
        self.write({"a.py": "x = 1\n"})
        for name, text in BAD.items():
            with self.subTest(name):
                self.write({"r.json": text})
                code, out, err = self.call("--json", "--record", "r.json")
                doc = json.loads(out)
                self.assertEqual((code, doc["verdict"], doc["findings"]), (2, "unknown", []))
                self.assertTrue(doc["errors"] and err.startswith("replacecheck: error: "))

    def test_utf16_and_bom_are_read(self):
        self.write({"a.py": "x = 1\n"})
        for data in (rec(entry()).encode("utf-16"), b"\xef\xbb\xbf" + rec(entry()).encode()):
            self.write({"r.json": data})
            code, out, _ = self.call("--json", "--record", "r.json")
            self.assertEqual(json.loads(out)["errors"], [])

    def test_bytes_that_are_not_text(self):
        self.write({"a.py": "x = 1\n", "r.json": b"{\"format\": \"\xe9\"}"})
        self.assertEqual(self.call("--record", "r.json")[0], 2)


if __name__ == "__main__":
    unittest.main()
