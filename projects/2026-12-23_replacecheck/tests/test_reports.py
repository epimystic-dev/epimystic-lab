"""What people who tried to get a wrong answer found in the last round, each as a tree of its own.

The old name is get_user and the new one fetch_user, unless a row says otherwise.
"""

from __future__ import annotations

import unittest

from tests.support import TreeCase

NAMES, STAGES, FILES = ("get_user", "fetch_user"), ("OldStage", "NewStage"), ("parts/button", "b/button")
MADE = "function fetch_user(id) { return id; }\n"


def stack(line):
    return "Resources:\n  Api:\n    Properties:\n      " + line + "\n      StageName: !Sub '${NewStage}'\n"


# A live reference in a value that has a tag or an anchor.
TAGS = ["Name: !Ref OldStage", "Name: !Join ['-', [!Ref OldStage, api]]", "Name: !If [IsProd, prod, !Ref OldStage]",
        "Name: !GetAtt OldStage.Arn", "label: !env OldStage", "name: &x OldStage", "name: !!str OldStage", "Path: !Ref OldStage",
        "Name: !Join\n        - '-'\n        - - !Ref OldStage\n          - api", "Description: !Sub 'the ${OldStage} of all things'",
        "Comment: 'the {{ OldStage }} of all things'", "Title: Fn OldStage {} of all things"]
# Trees in which nothing uses fetch_user.
UNUSED = {
    "passed on over several lines": {"src/fetch_user.ts": "export const fetch_user = 1;\n",
                                     "src/index.ts": "export {\n  fetch_user,\n  Other,\n} from './fetch_user';\n"},
    "passed on by a package": {"app/fetch_user.py": "def fetch_user():\n    pass\n",
                               "app/__init__.py": "from app.fetch_user import fetch_user\n"},
    "exported as key: value": {"a.js": MADE + "module.exports = { fetch_user: fetch_user };\n"},
    "exported under another key": {"a.js": MADE + "module.exports = { get: fetch_user };\n"},
    "exported over several lines": {"a.js": MADE + "module.exports = {\n  fetch_user: fetch_user,\n};\n"},
    "exported in the default object": {"a.js": MADE + "export default { fetch_user: fetch_user }\n"},
    "added to the exports": {"a.js": MADE + "Object.assign(module.exports, { fetch_user })\n"},
    "exported with an equals sign": {"a.ts": MADE + "export = fetch_user;\n"},
    "exported in a shell": {"a.sh": "fetch_user() {\n  ls\n}\nexport -f fetch_user\n"},
}
# The same in files that are not understood: the answer has to be unproven, and the report has to name the file.
UNKNOWN = {
    "a.h": "typedef struct {\n  int a;\n} fetch_user;\n", "a.hs": "newtype fetch_user = A Int\n", "a.jl": "fetch_user(a) = a + 1\n",
    "a.swift": "enum E {\n  case fetch_user\n}\n", "a.rb": "define_method(:fetch_user) { 1 }\n", "a.psm1": "Export-ModuleMember -Function fetch_user\n",
    "Makefile": "define fetch_user\nendef\n", "a.cshtml": "@* call @Html.fetch_user(1) here *@\n<p>x</p>\n",
    "a.blade.php": "{{-- {{ fetch_user(1) }} --}}\n", "a.html": "{% comment %} {{ fetch_user }} {% endcomment %}\n",
    "a.sql": "{# {{ fetch_user }} #}\nselect 1;\n", "a.yaml": "{{- /*\nfetch_user\n*/ -}}\nx: 1\n",
    "templates/_helpers.tpl": '{{- define "fetch_user" -}}\nx\n{{- end -}}\n', "a.go": "x := fetch_user(1)\n",
}
# get_user is started here, or may be, however much the text looks like a sentence.
COMMANDS = [
    "- hosts: all\n  tasks:\n    - name: x\n      ansible.builtin.shell: |\n        get_user\n        pip install .\n",
    "data:\n  build.sh: |\n    get_user\n    docker build -t app .\n", "data:\n  build.sh: |\n    get_user\n    echo All done.\n",
    "data:\n  build.sh: |\n    get_user\n    echo Finished!\n", "user_data: |\n  get_user\n  pip install .\n",
    "content: |\n  get_user\n  pip install .\n", "pre_build: |\n  get_user\n  pip install .\n", "cmds:\n  - |\n    get_user\n    pip install .\n",
    "entry: get_user run on .\n", "start: get_user run on .\n", "description: |\n  get_user\n  pip install .\n",
]
# The table customers is there, and nothing reads it.
RIGHTS = [
    "grant select on customers to reporting;", "grant select, insert on customers to app;", "revoke insert on customers from public;",
    "create trigger t before update on customers for each row execute function f();", "comment on table customers is 'x';",
    "create view v as select 1;\ngrant select on v to x;", "create table orders (c bigint references customers (id));",
    "create index i on customers (id);", "alter table customers add column a int;", "create view v as select * from customers;",
]
# DataGrid is there, and nobody renders or calls it.
HANDED_ON = [
    "export const kit = { DataGrid };", "export const api = { getOne: DataGrid };", "export const api = Object.freeze({ DataGrid: DataGrid });",
    "const api = { DataGrid }; export default api;", 'exports["DataGrid"] = DataGrid;', 'module.exports["DataGrid"] = DataGrid;',
    'window["DataGrid"] = DataGrid;', "define(function () { return { DataGrid: DataGrid }; });", "const Grid = DataGrid;",
    "export const Grid = memo(DataGrid);", "exports.Grid = kit.DataGrid;",
]
TYPES = ["const a: Map<string, fetch_user> = b;", "const a: Record<string, fetch_user> = b;", 'fetch_user<string>("a");', "run<string, fetch_user>();"]
# The old name N in a statement of its own, right behind its definition or a declaration, and no semicolon anywhere.
SEPARATE = {
    "a.ts": ["export type N = Partial<User>\n\nexport function f(x: N) { return x.a }", "type N = (a: string) => void\nlet x: N = y",
             "declare const N: Array<string>\nN.map(f)", "const N = document.getElementById('root')!\ncreateRoot(N)",
             "abstract class A {\n  abstract N(): void\n  run() { this.N() }\n}", "declare function N(a: string): void\nexport function f() { N('a') }",
             "type N = Foo<-1>\n@d class A { a: N }", "const N = y.default\nx = () => { N() }",
             "function N(a) { return a }\n\nconst A = ['a', 'b'] as const\nN(A)", "const A = [1] as const\n\nN.run(A)",
             "const A = { b: 1 } as const satisfies B\nN(A)", "x = a.const\nN()", "x = a?.let\nN(x)", "x = b as type\nN<A>(x)",
             "x = a.function\nN(x)", "x = <const>['a']\nN(x)", "x = y as typeof N\nx()", "log?.(A)?.(N)", "a?.[N]", "x = a.function(N)",
             "x = b ? c.default(N) : d", "x = b ? f<A>(N) : d", "declare class A { constructor(a: string | readonly N[]); }", "x = y as keyof N\nx()", "x = y as N\nx()"],
    "a.tsx": ["type N = PropsWithChildren<{ a: B }>\n\nexport default function F({ a }: N) { return <p/> }",
              "function N(a) { return a }\nconst A = ['a'] as const\nN(A)", "const A = [1] as const\nexport const f = () => <N a={A} />"],
    "a.js": ["function N(a) { return a }\nx = a.var\nN(x)"],
    "a.sql": ["create view N as select 1\nselect * from N", "create table N (a int)\ninsert into N values (1)"],
}
# The new name N is exported, listed, returned or declared again behind a type that ends without a semicolon.
NO_PROOF = [
    "type A = Partial<User>\nexport default N", "type A = Partial<User>\nconst kit = [N]", "type A = () => void\nexport const x = N",
    "export let a: B\nconst kit = { N }", "export const f = () => N", "export const f = { get a() { return N } }", "export const routes = { a: () => N }",
    "function f() {\n  return N\n}", "type X<T> = T extends Map<string, infer N> ? 1 : 2;", "type X = { [N in K]: string };",
    "declare class A { constructor(N: string); set a(N: B); f(N?: string): void }", "const f = <T extends A>(N: T): T => { return 1 }",
    "declare function f<T>(N: T): T", "interface A { [N: string]: B }", "function f(a: B, readonly N: C): D { return 1 }",
    "const z: Array<A>= N", "const z: Map<string, A[]>= N;", "let z: Array<Array<A>>= N", "const A = [1] as const\nexport default N",
]
FOR_TOOLS = {"a.js": "//= require get_user\n", "a.yml": "# yaml-language-server: $schema=get_user.json\n", "b.yml": "# renovate: datasource=docker depName=get_user\n",
             "a.py": "x = 1  # noqa: get_user\n", "a.sql": "-- name: get_user :one\n"}


class Reports(TreeCase):
    def result(self, files, pair=NAMES, *options):
        self.fresh()
        return self.run_on(dict({"CHANGELOG.md": "%s replaced by %s\n" % pair}, **files), *pair, *options)

    def test_a_value_with_a_tag_is_no_sentence(self):
        for line in TAGS:
            with self.subTest(line):
                r = self.result({"a.yml": stack(line)}, STAGES)
                self.assertEqual((r.code, r.ids), (2, ["RPL-001"]))

    def test_a_script_in_a_value_is_no_sentence(self):
        for text in COMMANDS:
            with self.subTest(text):
                r = self.result({"a.yml": text, "run.sh": "fetch_user\n"})
                self.assertEqual((r.code, r.ids), (2, ["RPL-001"]))
        r = self.result({"a.yml": "description: get_user ran here every night.\n", "run.sh": "fetch_user\n"})
        self.assertEqual((r.code, r.states), (0, ["replaced"]))

    def test_rights_and_definitions_do_not_use_a_table(self):
        made = "create table customers (id bigint);\n"
        for text in RIGHTS:
            with self.subTest(text):
                r = self.result({"db/2.sql": made + text + "\n"}, ("clients", "customers"))
                self.assertEqual((r.code, r.ids), (2, ["RPL-002"]))
        self.assertEqual(self.result({"db/2.sql": made + "select id from customers;\n"}, ("clients", "customers")).code, 0)

    def test_a_component_that_is_only_handed_on(self):
        files = {"src/DataGrid.js": "export function DataGrid() { return 1; }\n"}
        for text in HANDED_ON:
            with self.subTest(text):
                r = self.result(dict(files, **{"src/kit.js": 'import { DataGrid } from "./DataGrid";\n' + text + "\n"}), ("OldTable", "DataGrid"))
                self.assertEqual((r.code, r.ids), (2, ["RPL-002"]))
        self.assertEqual(self.run_on({"src/a.jsx": "x = <DataGrid />;\n"}, "OldTable", "DataGrid").code, 0)

    def test_a_python_name_that_is_only_handed_on(self):
        for text in ("__all__ = ['fetch_user']", "T = {'a': fetch_user}", "T = [fetch_user]", "run([fetch_user])", "api = fetch_user"):
            with self.subTest(text):
                r = self.result({"m.py": "def fetch_user(): pass\n", "a.py": "from m import fetch_user\n" + text + "\n"})
                self.assertEqual((r.code, r.ids), (2, ["RPL-002"]))

    def test_a_type_between_angle_brackets(self):
        for text in TYPES:
            with self.subTest(text):
                self.assertEqual(self.result({"a.ts": "interface fetch_user {}\n" + text + "\n"}).code, 0)

    def test_the_next_statement_is_no_part_of_the_definition(self):
        for path, texts in SEPARATE.items():
            new = {"n.sql": "create table fetch_user (a int);\nselect * from fetch_user;\n"} if path == "a.sql" else {
                "n.py": "def fetch_user(): pass\n", "use.py": "from n import fetch_user\nfetch_user()\n"}
            for text in texts:
                with self.subTest(text):
                    r = self.result(dict(new, **{path: text.replace("N", "get_user") + "\n"}))
                    self.assertEqual((r.code, r.states, r.ids), (2, ["both-running"], ["RPL-001"]))
                    self.assertEqual(self.run_on({}, *NAMES, "--disable", "RPL-001").code, 2)

    def test_a_new_name_that_is_handed_on_behind_a_type(self):
        for text in NO_PROOF:
            with self.subTest(text):
                r = self.result({"n.ts": "export type fetch_user = { a: 1 }\n", "a.ts": text.replace("N", "fetch_user") + "\n"})
                self.assertEqual((r.code, r.states, r.ids), (2, ["unproven"], ["RPL-002"]))
        self.assertEqual(self.result({"a.ts": "type A = Partial<User>\nlet x: fetch_user\n"}).code, 0)

    def test_a_comment_that_a_tool_may_read(self):
        for path, text in FOR_TOOLS.items():
            with self.subTest(path):
                r = self.result({path: text, "u.py": "fetch_user(1)\n"})
                self.assertEqual((r.code, r.states, r.ids), (2, ["unproven"], ["RPL-001"]))
                self.assertEqual([m["role"] for m in r.cases[0]["old_in_use"]], ["directive"])
                out = self.call(*NAMES)[1]
                self.assertIn("\n  old  in use       -\n       in a comment that a tool may read  1 place, first " + path + " L1\n", out)
        self.assertEqual(self.result({"a.py": "# Note: get_user is gone\nfetch_user(1)\n"}).code, 0)

    def test_a_finished_rename_in_a_cloud_template(self):
        for value in ("!Ref NewStage", "!GetAtt NewStage.Arn", "!Sub '${NewStage}'", "!Join ['-', [!Ref NewStage, api]]"):
            with self.subTest(value):
                r = self.result({"a.yml": "Parameters:\n  NewStage:\n    Type: String\nResources:\n  Api:\n    Properties:\n"
                                          "      StageName: " + value + "\n"}, STAGES)
                self.assertEqual((r.code, r.states), (0, ["replaced"]))

    def test_what_is_only_exported_is_not_in_use(self):
        for name, files in UNUSED.items():
            with self.subTest(name):
                r = self.result(files)
                self.assertEqual((r.code, r.ids), (2, ["RPL-002"]))
                self.assertIn(r.states[0], ("gap", "unproven"))

    def test_a_file_that_is_not_understood_proves_nothing(self):
        for path, text in UNKNOWN.items():
            with self.subTest(path):
                r = self.result({path: text})
                self.assertEqual((r.code, r.states, r.ids), (2, ["unproven"], ["RPL-002"]))
                self.assertEqual(r.of("RPL-002")[0]["path"], path)

    def test_a_file_that_is_not_understood_may_use_the_old_name(self):
        done = {"m.py": "def fetch_user():\n    pass\n", "u.py": "import m\nm.fetch_user()\n"}
        for path, text in UNKNOWN.items():
            with self.subTest(path):
                r = self.result(dict(done, **{path: text.replace("fetch_user", "get_user")}))
                self.assertEqual((r.code, r.states, r.ids), (2, ["unproven"], ["RPL-001"]))
                self.assertEqual(r.of("RPL-001")[0]["path"], path)
                self.assertRegex(r.of("RPL-001")[0]["message"], r"\Aget_user may be in use here, because this .+: 1 place\Z")
        r = self.result(dict(done, **{"b.swift": 'func f() { let p = #"C:\\"#; let u = "//"; get_user(1) }\n'}))
        self.assertEqual((r.code, r.states), (2, ["unproven"]))

    def test_a_relative_path_in_a_file_that_is_not_understood(self):
        for files in ({"a.rb": 'require "b/button"\n', "parts/bar.rb": 'require_relative "button"\n'},
                      {"a.scss": '@use "b/button";\n', "parts/bar.scss": '@use "./button";\n'}):
            r = self.result(dict(files, **{"u.js": "import b from './b/button';\nb();\n"}), FILES)
            self.assertEqual((r.code, r.states, r.ids), (2, ["unproven"], ["RPL-001"]))

    def test_any_option_letter_may_stand_before_a_name(self):
        r = self.result({"a.sh": "docker run -eOLD_VAR=1 x\necho $NEW_VAR\n"}, ("OLD_VAR", "NEW_VAR"))
        self.assertEqual((r.code, r.states, r.ids), (2, ["unproven"], ["RPL-001"]))

    def test_a_record_or_a_skip_settles_a_doubt(self):
        files = {"m.py": "def fetch_user():\n    pass\n", "u.py": "import m\nm.fetch_user()\n", "a.go": "// was get_user\n"}
        self.assertEqual(self.result(files).code, 2)
        self.assertEqual(self.run_on({}, *NAMES, "--skip", "*.go").code, 0)
        for claim in ({"claim": "replaced"}, {"claim": "both-running", "until": "open"}):
            record = [dict({"old": "get_user", "new": "fetch_user", "why": "x",
                            "allow": [{"path": "a.go", "uses": 1, "why": "a comment"}]}, **claim)]
            self.assertEqual(self.run_on({}, record=record).code, 0, claim)

    def test_a_disabled_rule_does_not_hide_a_doubt(self):
        self.result({"a.go": "fetch_user(1)\n"})
        for rule in ("RPL-002", "RPL-009"):
            self.assertEqual(self.run_on({}, *NAMES, "--disable", rule).code, 2)


if __name__ == "__main__":
    unittest.main()
