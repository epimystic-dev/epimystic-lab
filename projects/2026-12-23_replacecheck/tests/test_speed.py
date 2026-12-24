"""Time grows in proportion to size, on input made to hurt.

Processor time is measured, not the clock on the wall, and a slow result is measured again:
a busy machine must not look like a slow scanner.
"""

from __future__ import annotations

import time
import unittest

from replacecheck.filetypes import file_type
from replacecheck.places import Pair, mentions
from replacecheck.source import Source

PAIR = Pair(["old_name", "paint", "app.old", "parts/old"], ["new_name", "brush"])
# file, start, the part that is repeated, end
SHAPES = [
    ("a.py", "", "old_name \n", ""), ("a.py", "x = [", "old_name, ", "]"), ("a.py", "'\'\'", "\\", " old_name"),
    ("a.py", "", "def old_name():\n    return new_name()\n", ""), ("a.py", "from m import (", "old_name, ", ")\n"), ("a.py", "", "aaaaaaaaa", "old_name"),
    ("a.py", "", "import a; ", "old_name"), ("a.py", "", "# /// script\n", "# old_name"), ("a.py", "x = (", '"zz old_name" ', ")"),
    ("a.py", "x = 1", " + old_name", ""), ("a.py", "x = '\u00e9'", ", old_name", ""), ("a.py", "", "__all__ += ['old_name']\n", ""),
    ("a.py", "f'{old_name} ", "{old_name}", "'"), ("a.py", "", "@old_name\n", "def old_name(): pass"), ("a.py", "", "from .a.b import old\n", ""),
    ("a.js", "", "old_name(", ""), ("a.js", "", "/* ", "old_name"), ("a.js", "a = /[", "x", " old_name\n"), ("a.js", "var a =/[=/a]", "[=/a]", ""),
    ("a.js", "", "const old_name = 1;\n", ""), ("a.js", "const {", "old_name, ", "} = require('x')"), ("a.js", "x = `", "${ {old_name ", "`"),
    ("a.js", "class A { ", "old_name() { } ", "}"), ("a.js", "", "exports.a = old_name\n", ""), ("a.js", "", "exports = module.", "x"),
    ("a.js", "", "import old_name from './old_name';\n", "old_name;"), ("a.jsx", "x = <a ", "old_name ", "/>"), ("a.jsx", "x = ", "<a ", ""),
    ("a.js", "", "old_name.a.a.a = 1;", ""), ("a.js", "/* eslint", " old_name", "*/"), ("a.js", "let a = 1", ", old_name = 2", ""),
    ("a.ts", "let x: ", "Map<old_name, ", "a"), ("a.ts", "f<", "a, old_name, ", "b>(1)"), ("a.ts", "", "type A = { b: old_name }\n", ""),
    ("a.js", "", "define(old_name, ", ""), ("a.js", "x = a", ".b.old_name", ";"), ("a.js", "x = ", "[old_name, ", ""), ("a.py", "x = ", "[old_name, ", ""),
    ("a.py", "x = [", "[old_name], ", "]"), ("a.js", "// ", "a=a:old_name", ""), ("a.py", "# ", "a=`", "old_name"), ("a.json", '{"help": "', "a b c d old_name ", '"}'),
    ("a.sql", "", "create procedure p as begin select old_name; ", ""), ("a.sh", "", "$old_name-", ""), ("a.sh", "", "((a-old_name)) ", ""), ("a.sh", "", "x \\\n old_name \\\n", ""), ("a.sh", "", "old_name() { old_name; }\n", ""),
    ("a.sh", "", "cat <<A\nold_name\nA\n", ""), ("a.sh", "", "cat <<A\n", ""), ("a.sh", '"', "old_name ", '"'), ("a.sh", "", "`old_name` ", ""),
    ("Dockerfile", "", "RUN old_name \\\n", ""), ("Dockerfile", "ENV ", "old_name=1 ", ""), ("a.sql", "", "select ", "old_name"),
    ("a.sql", "", "create table old_name (a int)", ""), ("a.sql", "", "$$ old_name ", ""), ("a.sql", "select 'x", " old_name", "'"),
    ("package.json", '{"dependencies": {', '"old_name": "1",', '"a": 1}}'), ("a.json", "", '{"a": ', '"old_name"'), ("a.json", '{"run": "', "old_name ", '"}'),
    ("a.json", '{"description": "', "old_name ", '"}'), ("a.yml", "", "x: |\n  old_name a\n- - - b: old_name\n", ""), ("a.yml", "", "- ", "old_name"),
    ("a.yml", "a: b\n", "  old_name c\n", ""), ("a.yml", "run: |\n", "  old_name c\n", ""), ("a.yml", "a: [", "old_name, ", "]"), ("a.yml", "a: x", " ", "old_name"),
    ("a.yml", "", "apiVersion: 1\nkind: Pod\nmetadata:\n  name: old_name\n---\n", ""), ("a.yml", "", 'a: "x\n', "old_name"),
    ("a.toml", "a = [", "'old_name', ", "]"), ("a.toml", "a = '\'\'", "x old_name\n", "'\'\'"), ("a.toml", "a", " ", "old_name"),
    ("a.ini", "[a]\nx =\n", "  old_name\n", ""), (".env", "", "OLD=old_name a\n", ""), ("requirements.txt", "a ", "old_name ", ""),
    ("README.md", "", "`paint` old_name is now new_name\n", ""), ("README.md", "", "paint `", ""), ("a.go", "", "// old_name\n", ""), ("a.go", "", "a-old_name-", ""),
    ("a.go", "", '"old"', ""), ("a.html", "", "./", "old"),
]


def cost(path, text):
    start = time.process_time()
    mentions(Source(path, text, file_type(path, "")), PAIR, path == "requirements.txt")
    return time.process_time() - start


class Speed(unittest.TestCase):
    def test_four_times_the_input_is_not_sixteen_times_the_work(self):
        for path, start, part, end in SHAPES:
            with self.subTest(path=path, text=start + part + part):
                seen = []
                for _ in range(4):
                    took = [cost(path, start + part * n + end) for n in (400, 1600)]
                    if took[1] < 0.3 or took[1] < 10 * took[0]:
                        break
                    seen.append(took)
                else:
                    self.fail("more than ten times the time for four times the text: %r" % seen)


if __name__ == "__main__":
    unittest.main()
