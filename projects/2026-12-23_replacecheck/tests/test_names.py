"""What a name may look like, and how else it may be written."""

from __future__ import annotations

import unittest

from replacecheck.names import (NameProblem, find_name, is_plain_word, other_spellings, parse_names,
                                with_identifiers)
from replacecheck.places import Pair
from replacecheck.source import DOUBT, JOINS, MINUS, WORDS


class Names(unittest.TestCase):
    def test_accepted(self):
        for text, want in (("get_user", ["get_user"]), ("--old-flag", ["old-flag"]), ("Old-Lib, oldlib", ["Old-Lib", "oldlib"]),
                           ("a1,a1", ["a1"]), ("@scope/pkg", ["@scope/pkg"]), ("com.x.Y", ["com.x.Y"]), ("a::b", ["a::b"]),
                           ("$store", ["$store"])):
            self.assertEqual(parse_names(text, "OLD"), want)

    def test_refused(self):
        for text in ("", ",", "a", "12", "-", "a b", "a,", "caf\u00e9", "x" * 201, "a\n", ".", "*", "a1,b2,c3,d4,e5,f6,g7,h8,i9"):
            self.assertRaises(NameProblem, parse_names, text, "OLD")

    def test_identifier_form(self):
        self.assertEqual(with_identifiers(["old-lib"]), ["old-lib", "old_lib"])
        self.assertEqual(with_identifiers(["@s/old-lib", "x.y-z"]), ["@s/old-lib", "x.y-z"])

    def test_other_spellings(self):
        want = {"get_user", "GET_USER", "get-user", "getUser", "GetUser", "Get-User"}
        for name in want:
            self.assertEqual(set(other_spellings(name)), want - {name})
        self.assertIn("parse_html_2", other_spellings("parseHTML2"))
        for name in ("paint", "Paint", "a.b_c", "@s/a-b"):
            self.assertEqual(other_spellings(name), [])

    def test_a_changed_style_is_not_its_own_leftover(self):
        self.assertEqual(Pair(["getUser"], ["get_user"]).old_other, [])
        self.assertNotIn("old_lib", Pair(["old-lib"], ["new-lib"]).old_other)

    def test_plain_words(self):
        self.assertTrue(is_plain_word("paint") and is_plain_word("Paint"))
        self.assertFalse(any(map(is_plain_word, ("PAINT", "paintIt", "paint_it", "paint2", "paint-it"))))

    def test_where_a_name_ends(self):
        def found(text, form, hyphen):
            return [text[at.wide[0]:at.wide[1]] for at in find_name(text, form, lambda pos: hyphen)]
        self.assertEqual(found("old xold old_ old1 old-x x-old old- -old (old) \u00e9old", "old", JOINS),
                         ["old", "xold", "old_", "old1", "old-x", "x-old", "old", "old", "old", "\u00e9old"])
        self.assertEqual(found("old-x x-old", "old", MINUS), ["old", "old"])
        self.assertEqual(found("oldold old", "old", JOINS), ["oldold", "old"])
        self.assertEqual(found("x@s/p @s/pq", "@s/p", JOINS), ["@s/p", "@s/pq"])

    def test_when_a_hyphen_leaves_a_doubt(self):
        def doubts(text, form, hyphen):
            return [at.doubt for at in find_name(text, form, lambda pos: hyphen)]
        self.assertEqual(doubts("a-old old-b old a-old_b", "old", DOUBT), [True, True, False, False])
        self.assertEqual(doubts("a-old", "old", JOINS), [False])
        for hyphen, want in ((JOINS, True), (DOUBT, True), (WORDS, False), (MINUS, False)):       # get_user has no hyphen of its own
            self.assertEqual(doubts("a-get_user", "get_user", hyphen), [want])
        self.assertEqual(doubts("a-old-lib-b", "old-lib", DOUBT), [False])


if __name__ == "__main__":
    unittest.main()
