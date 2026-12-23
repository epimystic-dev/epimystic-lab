"""The shared hidden-character module: what it reports and what it leaves alone."""

import unittest

from devcontainercheck.hidden import decode_tags, hidden_runs, is_benign


ZWJ = "\u200D"
ZWNJ = "\u200C"
MAN, WOMAN, GIRL = "\U0001F468", "\U0001F469", "\U0001F467"
LAPTOP = "\U0001F4BB"
BLACK_FLAG = "\U0001F3F4"


def tags(text):
    return "".join(chr(0xE0000 + ord(c)) for c in text)


def kinds(text):
    return [kind for _start, _length, kind in hidden_runs(text)]


class OrdinaryTextTests(unittest.TestCase):
    def test_developer_emoji(self):
        self.assertEqual(kinds("guide " + MAN + ZWJ + LAPTOP + " end"), [])

    def test_skin_tone_emoji(self):
        self.assertEqual(kinds(WOMAN + "\U0001F3FD" + ZWJ + LAPTOP), [])

    def test_family_emoji(self):
        self.assertEqual(kinds(MAN + ZWJ + WOMAN + ZWJ + GIRL), [])

    def test_rainbow_flag(self):
        self.assertEqual(kinds("\U0001F3F3\uFE0F" + ZWJ + "\U0001F308"), [])

    def test_flag_of_england(self):
        self.assertEqual(kinds(BLACK_FLAG + tags("gbeng") + "\U000E007F"), [])

    def test_persian_word_with_non_joiner(self):
        self.assertEqual(kinds("\u0645\u06CC" + ZWNJ + "\u062E\u0648\u0627\u0647\u0645"), [])

    def test_devanagari_word_with_joiner(self):
        self.assertEqual(kinds("\u0915\u094D" + ZWJ + "\u0937"), [])

    def test_byte_order_mark_at_the_start(self):
        self.assertEqual(kinds("\uFEFFtext"), [])

    def test_tab_and_line_ends(self):
        self.assertEqual(kinds("a\tb\r\nc\n"), [])


class HiddenTextTests(unittest.TestCase):
    def test_tag_text_is_one_run_and_can_be_decoded(self):
        text = "ab" + tags("do this") + "cd"
        self.assertEqual(hidden_runs(text), [(2, 7, "tag")])
        self.assertEqual(decode_tags(text[2:9]), "do this")

    def test_tag_text_behind_a_black_flag(self):
        self.assertEqual(kinds(BLACK_FLAG + tags("do this") + "\U000E007F"), ["tag"])

    def test_zero_width_space(self):
        self.assertEqual(hidden_runs("a\u200Bb"), [(1, 1, "zero-width")])

    def test_joiner_between_latin_letters(self):
        self.assertEqual(kinds("a" + ZWJ + "b"), ["zero-width"])
        self.assertFalse(is_benign("a" + ZWJ + "b", 1))

    def test_joiner_at_the_edge_of_the_text(self):
        self.assertEqual(kinds(ZWJ + LAPTOP), ["zero-width"])
        self.assertEqual(kinds(LAPTOP + ZWJ), ["zero-width"])

    def test_right_to_left_override(self):
        self.assertEqual(kinds("a\u202Eb"), ["bidi"])

    def test_byte_order_mark_in_the_middle_of_a_line(self):
        self.assertEqual(kinds("a\uFEFFb"), ["zero-width"])

    def test_control_and_private_use(self):
        self.assertEqual(kinds("a\x0Cb\x85c\uE000d\U000F0000"),
                         ["control", "control", "private-use", "private-use"])


if __name__ == "__main__":
    unittest.main()
