"""Find characters a reader cannot see, without flagging emoji or joining scripts."""

import unicodedata

BIDI = frozenset([*range(0x202A, 0x202F), *range(0x2066, 0x206A)])
_FLAGS = frozenset(
    "".join(chr(0xE0000 + ord(c)) for c in code) + "\U000E007F"
    for code in ("gbeng", "gbsct", "gbwls"))        # England, Scotland, Wales


def is_tag(ch):
    return 0xE0000 <= ord(ch) <= 0xE007F


def _neighbour(text, i, step):
    """Next character in one direction, skipping emoji style and skin-tone modifiers."""
    i += step
    while 0 <= i < len(text) and (text[i] == "\uFE0F" or 0x1F3FB <= ord(text[i]) <= 0x1F3FF):
        i += step
    return text[i] if 0 <= i < len(text) else ""


def _pictograph(ch):
    return ch != "" and (unicodedata.category(ch) == "So" or ch == "\u2194")


def _joining_letter(ch):
    """Letter or mark of a script beyond Hebrew, where joiners are ordinary spelling."""
    return ch != "" and ord(ch) >= 0x0600 and unicodedata.category(ch)[0] in "LM"


def is_benign(text, i):
    """True for a joiner inside an emoji or a joining script, or a tag in a national flag."""
    ch = text[i]
    if ch in "\u200C\u200D":
        before, after = _neighbour(text, i, -1), _neighbour(text, i, 1)
        if ch == "\u200D" and _pictograph(before) and _pictograph(after):
            return True
        return _joining_letter(before) and _joining_letter(after)
    if is_tag(ch):
        start, end = i, i
        while start > 0 and is_tag(text[start - 1]):
            start -= 1
        while end < len(text) and is_tag(text[end]):
            end += 1
        return start > 0 and text[start - 1] == "\U0001F3F4" and text[start:end] in _FLAGS
    return False


def hidden_runs(text):
    """[(offset, length, kind)], kind: tag, bidi, zero-width, control or private-use."""
    out, i = [], 0
    while i < len(text):
        cp, kind, length = ord(text[i]), None, 1
        if is_tag(text[i]):
            while i + length < len(text) and is_tag(text[i + length]):
                length += 1
            kind = "tag"
        elif cp in BIDI:
            kind = "bidi"
        elif cp in (0x200B, 0x200C, 0x200D, 0x2060) or (cp == 0xFEFF and i > 0):
            kind = "zero-width"
        elif (cp < 32 and cp not in (9, 10, 13)) or 0x7F <= cp <= 0x9F:
            kind = "control"
        elif 0xE000 <= cp <= 0xF8FF or 0xF0000 <= cp <= 0xFFFFD or 0x100000 <= cp <= 0x10FFFD:
            kind = "private-use"
        if kind and not is_benign(text, i):
            out.append((i, length, kind))
        i += length
    return out


def decode_tags(run):
    """The ASCII text that a run of tag characters spells."""
    return "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)
