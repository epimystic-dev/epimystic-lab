"""json.loads that refuses hostile nesting the same way on every interpreter."""
from __future__ import annotations

import json
import re

MAX_DEPTH = 256
_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"?|[\[\]{}]', re.S)


def check_depth(text, limit=MAX_DEPTH):
    """Raise json.JSONDecodeError at the first bracket nested deeper than ``limit``."""
    depth = 0
    for m in _TOKEN.finditer(text):
        c = text[m.start()]
        if c == "[" or c == "{":
            depth += 1
            if depth > limit:
                raise json.JSONDecodeError("nesting deeper than %d levels" % limit, text, m.start())
        elif c == "]" or c == "}":
            depth -= 1


def loads(text, **kw):
    check_depth(text)
    return json.loads(text, **kw)
