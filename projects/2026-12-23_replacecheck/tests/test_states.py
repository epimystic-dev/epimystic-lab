"""The decision table: every combination of none and some, and what the flags change.

First the function that decides, then the same sixteen rows as real trees through the command line.
"""

from __future__ import annotations

import itertools
import unittest

from replacecheck.judge import BOTH, GAP, MAYBE, NO, REPLACED, UNCHANGED, UNPROVEN, YES, state_of
from tests.support import NEW, NOTE, OLD, TreeCase

# old in use, old provided here, new in use, new provided here -> state
TABLE = {
    (0, 0, 0, 0): GAP, (0, 0, 0, 1): GAP, (0, 0, 1, 0): REPLACED, (0, 0, 1, 1): REPLACED,
    (0, 1, 0, 0): UNCHANGED, (0, 1, 0, 1): GAP, (0, 1, 1, 0): GAP, (0, 1, 1, 1): REPLACED,
    (1, 0, 0, 0): UNCHANGED, (1, 0, 0, 1): GAP, (1, 0, 1, 0): BOTH, (1, 0, 1, 1): BOTH,
    (1, 1, 0, 0): UNCHANGED, (1, 1, 0, 1): UNCHANGED, (1, 1, 1, 0): BOTH, (1, 1, 1, 1): BOTH,
}


class States(unittest.TestCase):
    def test_table_is_complete(self):
        self.assertEqual(set(TABLE), set(itertools.product((0, 1), repeat=4)))

    def test_every_row(self):
        for (live, old, used, new), want in TABLE.items():
            with self.subTest(live=live, old=old, used=used, new=new):
                self.assertEqual(state_of(live * YES, old * 7, used * YES, new * 3, trace=True, unread=False), want)

    def test_a_doubt_on_either_side_leaves_it_unproven(self):
        for live, old, used, new in itertools.product((NO, MAYBE, YES), (0, 1), (NO, MAYBE, YES), (0, 1)):
            if MAYBE in (live, used):
                self.assertEqual(state_of(live, old, used, new, trace=True, unread=False), UNPROVEN)

    def test_unread_files_leave_only_what_was_seen(self):
        for (live, old, used, new) in TABLE:
            want = BOTH if live and used else UNPROVEN
            self.assertEqual(state_of(live * YES, old, used * YES, new, trace=True, unread=True), want)

    def test_replaced_needs_a_trace(self):
        self.assertEqual(state_of(NO, 0, YES, 1, trace=False, unread=False), UNPROVEN)
        self.assertEqual(state_of(0, 0, 0, 0, trace=False, unread=False), UNPROVEN)

    def test_outside(self):
        self.assertEqual(state_of(NO, 1, YES, 0, trace=True, unread=False, outside=frozenset(["new"])), REPLACED)
        self.assertEqual(state_of(YES, 0, NO, 1, trace=True, unread=False, outside=frozenset(["old"])), UNCHANGED)


# One file for each of the four facts, in the order of the table.
FACTS = [("use_old.py", "m.old_name()\n"), ("old.py", OLD), ("use_new.py", "m.new_name()\n"), ("new.py", NEW)]
# The five answers as the report spells them.
REPLACED_, BOTH_, UNCHANGED_, GAP_, UNPROVEN_ = "replaced", "both-running", "unchanged", "gap", "unproven"
ROWS = {
    "----": GAP_, "---x": GAP_, "--x-": REPLACED_, "--xx": REPLACED_, "-x--": UNCHANGED_, "-x-x": GAP_, "-xx-": GAP_,
    "-xxx": REPLACED_, "x---": UNCHANGED_, "x--x": GAP_, "x-x-": BOTH_, "x-xx": BOTH_, "xx--": UNCHANGED_,
    "xx-x": UNCHANGED_, "xxx-": BOTH_, "xxxx": BOTH_,
}


class Trees(TreeCase):
    def go(self, row, *options):
        """The tree of one row, on top of whatever is in the folder already."""
        for mark, (path, text) in zip(row, FACTS):
            if mark == "x":
                self.write({path: text})
            elif path in self._written:
                self.remove(path)
        return self.run_on({}, "old_name", "new_name", *options)

    def test_every_row(self):
        self.write({"CHANGELOG.md": NOTE})
        self.assertEqual(len(ROWS), 16)
        for row, want in ROWS.items():
            with self.subTest(row):
                r = self.go(row)
                code = 2 if want != REPLACED_ else 1 if row == "-xxx" else 0
                self.assertEqual((r.states, r.code), ([want], code), r.doc["findings"])

    def test_an_unread_file_leaves_only_both_running(self):
        self.write({"CHANGELOG.md": NOTE, "x.zip": b"PK\x03\x04"})
        for row, state in ROWS.items():
            with self.subTest(row):
                r = self.go(row)
                self.assertEqual((r.states, r.code), ([BOTH_ if state == BOTH_ else UNPROVEN_], 2))

    def test_without_a_trace(self):
        self.assertEqual((self.go("--xx").states, self.go("--xx").code), ([UNPROVEN_], 1))
        self.assertEqual((self.go("---x").states, self.go("---x").code), ([UNPROVEN_], 2))
        self.assertEqual((self.go("--xx", "--gone").states, self.go("--xx", "--gone").code), ([REPLACED_], 0))
        self.assertEqual((self.go("---x", "--gone").states, self.go("---x", "--gone").code), ([GAP_], 2))
        # A leftover is a trace, a longer name is none.
        self.assertEqual(self.go("-xxx").states, [REPLACED_])
        self.write({"longer.py": "my_old_name()\n"})
        self.assertEqual(self.go("--xx").states, [UNPROVEN_])

    def test_outside(self):
        self.write({"CHANGELOG.md": NOTE})
        for row, side, want in (("-xx-", "new", REPLACED_), ("x--x", "old", UNCHANGED_), ("---x", "callers", REPLACED_),
                                ("-x-x", "callers", BOTH_), ("-x--", "callers", UNCHANGED_), ("----", "callers", GAP_),
                                ("-xx-", "old", GAP_), ("x--x", "new", GAP_)):
            with self.subTest(row, outside=side):
                self.assertEqual(self.go(row, "--outside", side).states, [want])

    def test_gone_does_not_excuse_a_live_use(self):
        self.assertEqual((self.go("x-xx", "--gone").states, self.go("x-xx", "--gone").code), ([BOTH_], 2))


if __name__ == "__main__":
    unittest.main()
