# replacecheck

Checks whether an old name in your code has really been replaced by the new
one: nothing uses the old one any more, and something does use the new one.

Standard library only, Python 3.9 or later, no network. It reads files as text
and never imports, runs or changes them.

```sh
git clone https://github.com/epimystic-dev/epimystic-lab
cd epimystic-lab/projects/2026-12-23_replacecheck
python -m replacecheck get_user fetch_user examples/weak_tree
```

For your own code, install the command once, here in this folder. It brings no
other package with it. Then run it in your checkout:

```sh
python -m pip install .
cd path/to/checkout
replacecheck OLD NEW
```

In a checkout that you do not trust, start it like this and not with
`python -m replacecheck`: with `-m`, Python looks for modules in the current
folder first, and a file there such as `types.py` would run before this tool
starts. From Python 3.11 on, `python -P -m replacecheck` is safe too.

A name can be a function, class, module, package, configuration key, table,
service, image tag, host name or command-line option. It understands Python,
JavaScript, TypeScript, shell, SQL, container files, JSON, YAML, TOML, INI,
`.env`, dependency lists, and Markdown or plain text. In every other file it can
only say that a name stands there, and then the answer is *unproven*.

If the replacement is finished and no comment or changelog mentions the old name
any more, the answer is *unproven* with exit code 1, because a misspelled name
would look the same. Check the spelling, then add `--gone`.

On this page: [an example](#try-it), [the five answers](#five-answers),
[options](#options), [what counts as what](#what-counts-as-what),
[rules](#rules), [the record](#a-long-migration-the-record),
[JSON](#json-output), [limits](#limits-and-false-positives).

## The problem

"Replace X with Y" is two jobs. The old one has to stop being used, and the new
one has to be there and be used. Either half is easily left unfinished:

- one job that runs at night still imports the old function;
- the configuration file still sets the old key, and the code already reads the
  new one, so the setting is ignored;
- the dependency list still installs the old package.

A text search shows every mention alike, a live call just like a line in the
changelog, and it says nothing about the new name.

Coding agents leave the same gaps. In a benchmark of large refactorings they
often edited the core files correctly and missed the remaining call sites,
documents, configuration and test setup (arXiv:2608.09802, section 5.2). In a
benchmark of clean-up tasks they removed much less obsolete code when the task
did not ask for it (arXiv:2611.30350).

## Try it

`examples/weak_tree` is a small web project. Its changelog says that three
things were replaced. None of the three is finished.

**The forgotten caller.**

```text
$ python -m replacecheck get_user fetch_user examples/weak_tree
get_user -> fetch_user
  BOTH RUNNING - the old name and the new one are both in use
  old  in use       2 places, first jobs/nightly.py L3
       in words     3 places, first CHANGELOG.md L5 (2 files)
  new  provided     1 place, first app/users.py L8
       in use       1 place, first app/web.py L8
       not counted  2 places, first CHANGELOG.md L5 (2 files)
  note naming both  CHANGELOG.md L5
HIGH RPL-001 jobs/nightly.py L3,L8: get_user is still in use here: 2 places
    Move this to fetch_user.
scope: 8 read, 0 not read, 0 left out; paths start at examples/weak_tree
replacecheck: unhealthy; findings=1, INFO hidden=1
exit 2
```

The nightly job imports a function that no longer exists. It will fail tonight.

**The setting nobody reads.**

```text
$ python -m replacecheck session_timeout idle_timeout examples/weak_tree
session_timeout -> idle_timeout
  GAP - in this tree neither name is both provided and in use
  old  in use       -
       left behind  1 place, first config.json L2
       in words     1 place, first CHANGELOG.md L6
  new  provided     not in this tree
       in use       1 place, first app/web.py L4
       not counted  1 place, first CHANGELOG.md L6
  note naming both  CHANGELOG.md L6
HIGH RPL-003 config.json L2: this still provides session_timeout, but app/web.py L4 already asks for idle_timeout
    Rename it here. If idle_timeout comes from outside this tree, remove this entry and say --outside new.
scope: 8 read, 0 not read, 0 left out; paths start at examples/weak_tree
replacecheck: unhealthy; findings=1
exit 2
```

**The dependency nobody removed.**

```text
$ python -m replacecheck oldhttp newhttp examples/weak_tree --package
oldhttp -> newhttp
  REPLACED - the old name is no longer in use, the new one is
  old  in use       -
       on offer     1 place, first requirements.txt L2
       in words     1 place, first CHANGELOG.md L7
  new  provided     1 place, first requirements.txt L1
       in use       1 place, first app/users.py L3
       not counted  2 places, first CHANGELOG.md L7 (2 files)
  note naming both  CHANGELOG.md L7
MEDIUM RPL-007 requirements.txt L2: oldhttp is still declared as a dependency, and nothing here uses it
    Drop the entry.
scope: 8 read, 0 not read, 0 left out; paths start at examples/weak_tree
replacecheck: needs-attention; findings=1
exit 1
```

A finished replacement prints nothing on standard output and exits with 0; the
report then goes to standard error. Try it with
`python -m replacecheck get_user fetch_user examples/healthy_tree`.

If you name one folder, all paths in the report start in that folder, and the
line `scope:` says so. Otherwise they are written the way you gave them.

## Five answers

For each name the tool asks two things. Is it **provided** here: does something
define, set or declare it, or does a file or folder carry it? And is it **in
use** here: does something call, read or start it?

| Answer | What it means |
|---|---|
| replaced | Nothing here uses the old name, and something uses the new one. Something old may still need cleaning up. |
| both running | Both names are in use. |
| unchanged | The old name is in place, and nothing uses the new one yet, even if it is already built. |
| gap | Neither name is both provided and in use here. Often one half was renamed and the other was not. |
| unproven | The files do not settle it: a place may or may not be a use, a file could not be read, or the old name left no trace at all. |

The tool never answers *replaced* where it is not sure. A place **in doubt** may
be a use of the old name, and it does not show that the new one is in use. If
the answer depends on such a place, it is *unproven*, with exit code 2, and the
report names the file. Look at the place. If it is no use, name it in a
[record](#a-long-migration-the-record), or leave the file out with `--skip`.

If the old name occurs nowhere, not even in a changelog, the answer is
*unproven* too, because a misspelled name would look exactly like a perfect
result.

A use of the old name in a test counts, because work is left. A use of the new
name only in tests does not count, because nothing has taken over yet. The one
exception is a package that the dependency lists ask for only under a heading
with `dev` or `test` in it. For a helper that only tests need, check the folder
of the tests by itself, as a library:
`replacecheck OLD NEW tests --outside callers`.

Tests are files such as `test_x.py`, `x_test.py`, `x.spec.ts` and `XTests.js`,
and everything below a folder called `test`, `tests`, `__tests__`, `spec`,
`specs`, `testing`, `testdata` or `fixtures`. Folders called `example`, `sample`
or `demo` (or `examples` and so on) count as well, but not inside a package path
such as `com/example/demo`. Nothing below `src/main` is a test. Only folders
inside the scope matter: a checkout that lies in a folder called `demo` is not a
test, and the same holds for `releases` or a folder with one of the two names.

### Exit codes

| Exit code | Verdict | When |
|---|---|---|
| 0 | `healthy` | Replaced and nothing left to do; or a record whose every claim holds, with all remaining places named |
| 1 | `needs-attention` | Replaced, but something is left to clean up; or no trace of the old name; or the record is behind the tree |
| 2 | `unhealthy` | Both running, unchanged or gap; a place in doubt or a file that could not be read; a claim in the record that the tree contradicts |
| 2 | `unknown` | No answer: wrong call, unreadable record, no file read, or an internal error |

A HIGH finding gives 2 and a MEDIUM finding 1. INFO findings are hidden and
change nothing, unless `--strict` is given; then they give 1. `--disable` hides
findings, but it cannot turn an unfinished replacement into exit code 0.

## Options

Options may stand anywhere. After `--` there are only names and paths, so
`python -m replacecheck -- --old-flag --new-flag` works. Without a path the
current folder is read. A name uses ASCII letters, digits and
`_ - . / : @ $ +`. Several forms of one name are separated by commas:
`Old-Lib,oldlib`.

What the files cannot show, you can say:

| Option | Use it when |
|---|---|
| `--outside new` | The new name is provided from somewhere else, for example a setting that comes from a secret store |
| `--outside old` | The same for the old name |
| `--outside callers` | This is a library: whatever it defines or re-exports counts as in use |
| `--package` | Both names are packages or modules. In Python, JavaScript and TypeScript a variable, function or class with that name is then only listed as "set aside", so that a variable called `paint` is not taken for the package `paint`; imports and strings still count. In YAML files a key counts only in a list of packages. Do not say it when the old name is a function or a class |
| `--gone` | The old name is spelled right and is expected to have left no trace |
| `--exact` | The old name in another spelling is something else |

| Option | What it does |
|---|---|
| `--record FILE` | Check every replacement in the record. `outside`, `package`, `gone` and `exact` are then written in the record |
| `--today YYYY-MM-DD` | The date to check end dates against |
| `--skip GLOB` | Leave files or folders out, for example `--skip "*.jar"`. Repeatable; the report lists them |
| `--files-from FILE` | Read the list of files from FILE, or from standard input when FILE is `-` |
| `--json` | Print one JSON document |
| `--strict` | INFO findings need attention too |
| `--include-info` | Show INFO findings |
| `--disable RULE_ID` | Hide the findings of one rule. Repeatable |
| `--list-rules`, `--version`, `--help` | Print and exit |

`--record`, `--today` and `--files-from` may be given only once.

The file list has one path per line, or paths separated by NUL bytes, relative
to the current folder. A path that is not there, or that is a folder, counts as
not read until it is left out with `--skip`. That happens with a file that was
deleted and with a submodule. If all files of the list lie in one folder, that
folder is the scope, as if you had named it: a list with nothing but files below
`tests` is judged as a program of its own. So pass the whole list, not only the
files of one change. To check exactly the tracked files:

```sh
git ls-files -z | replacecheck OLD NEW --files-from -
```

## What counts as what

This table decides the answer.

| Where the name stands | Old name | New name |
|---|---|---|
| Python, JavaScript, TypeScript: a call, an argument of a call, an attribute that is read, a name in an expression or a condition, a decorator, a base class, a JSX element, a type | in use | in use |
| There, a name that is only handed on: assigned (`x = name`), the whole value of a `return`, a lambda, an arrow function or a getter (`return name`, `() => name`), or listed in an object, a dictionary or an array (`{ name }`, `{ key: name }`, `[name]`) | in use | in doubt |
| There, an import of a module when something it brings in is used in the same file | in use | in use |
| Any other import: one thing imported by its name, or a module of which nothing is used here | in use | not counted: brought in is not used |
| An import that brings in no name, such as `import "name"` or `from name import *`; `import name` when nothing here refers to it | in use | in doubt |
| Passed on under its own name: `__all__`, `export { name }`, `module.exports = { name }`, an import in `__init__.py` | on offer | not counted |
| Exported as the default or under another name, or inside an exported value; given to `Object.assign`, `Object.freeze` or `define` | in doubt | in doubt |
| A definition, an assignment, a key that is set, a file or folder with that name | left behind | provided |
| `old = new`, `def old(): return new()`, `import new as old` | on offer | counts only while the old name is in use itself |
| `new = old`, `def new(): return old()` | in use, inside the new one (RPL-004) | provided |
| A parameter, a field, an object key, `thing.name = 3`, a loop variable, and every form that is not listed here | in doubt | in doubt |
| A string in code that is exactly the name, or a path, dotted name or address with the name in it; a keyword argument | in use | in doubt |
| Any other string, also SQL in a string | in doubt | in doubt |
| Shell: a command, `$name`, `${name}`. Container file: the image behind `FROM`, `--from=name`, a command, `$name` | in use | in use |
| There, any other word, such as the argument of a command | in use | in doubt |
| SQL: a statement that reads or changes rows (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE`), or the name right behind `CALL` or `EXEC` | in use | in use |
| SQL: every other place, such as `ALTER`, `DROP`, `GRANT`, `COMMENT`, an index, a trigger, a foreign key, or a query inside a view or a function that is created | in doubt | in doubt |
| JSON, YAML, TOML, INI, `.env`: a value without blanks, an entry of a list, a reference such as `!Ref name`, `${name}` or `{{ name }}` | in use | in use |
| There, a value that is a command, below `run`, `script`, `command` and similar keys (a comment inside it is in doubt) | in use | as in the shell |
| There, one line of four words or more below a [key for people](#keys-for-people), without a tag, a reference or a sign of a command | in words | not counted |
| There, any other value of several words, such as a text block or a sentence in a list; `name` or `id` of an item in a list; a key of such an item | in doubt | in doubt |
| A file that starts things (compose file, CI workflow, YAML with `apiVersion:` and `kind:`): a service, a job, a workload | in use | in use and provided |
| The same: any other key | in use | provided |
| An entry in a dependency list, also in a `# /// script` block of a Python file | on offer | provided |
| A lock file | in words | not counted |
| Comments, docstrings, documents, changelogs, decision records | in words | not counted |
| Comments that a tool may read: `rule: name` at the start with the first word in small letters, `key=name` and `key:name` without a blank, `//= require name`, `#!`, `type:`, `noqa`, `eslint`, `syntax=`, `@jsx`, `/// <reference`, `import("x")` in a type comment, `/*+ hints */` in SQL, a hole such as `{{ name }}`, and the like, but not [every tool's](#limits-and-false-positives). A remark behind such a comment is words | in doubt | in doubt |
| A variant of a tag, such as `node:18-alpine` when the name is `node:18`; a name behind an option letter, as in `-DNAME=1` | in doubt | in doubt |
| A file that is not understood, comments included; a text that is not valid UTF-8 | in doubt | in doubt |
| A binary file in which the letters stand, even inside a longer word (a name of two or three letters has to stand alone) | cannot be judged (RPL-000) | not counted |

Details that decide cases:

- **Whole names only.** `get_user_async` is not `get_user`. A hyphen belongs to
  the name in data, prose and strings, so `old-worker-2` is not `old-worker`. It
  subtracts in code, in a hole such as `{{ a-b }}`, in shell arithmetic and in
  awk programs. Where that is not certain (a string of several words, a file
  that is not understood, or `x-get_user` in data), the place is in doubt.
  Longer names with the old one inside are listed in the report.
- **The longer name wins.** If the new name contains the old one (`cache` and
  `cache.v2`), a place counts for the longer one.
- **`old-lib` is looked for as `old_lib` too**, because a hyphen cannot stand in
  an identifier. In Python dependency files, names that differ only in case and
  in `-`, `_` and `.` are the same name.
- **`from app import legacy` is a mention of `app.legacy`**, and inside `app` so
  are `from . import legacy` and `from .legacy import x`. In the same way
  `./Button` in `parts/Bar.js` is a mention of `parts/Button`.
- **A key below other keys** is a mention of the dotted name: `limit:` below
  `app:` stands for `app.limit`, in YAML, JSON, TOML and INI files.
- **Everyday words.** If the name is one plain word such as `paint`, a document
  counts it only where it is set as code or is the whole heading. The other
  places are listed as "set aside". This holds for documents only.
- **Handing a name on is no use of it.** `handlers = { fetch_user }`,
  `export const kit = [fetch_user]`, `api = fetch_user` or `() => fetch_user` do
  not show that anybody calls `fetch_user`. In Python the same holds for
  `__all__`, for a value that is assigned or returned, for the default of a
  parameter, and for lists and dictionaries outside functions.
- **A name inside its own definition** (recursion, or files of one folder that
  import each other) does not keep that name alive. Inside means between the
  braces of a function, method, class, interface or enum, or in the body in
  Python. A type alias, a method without a body, an arrow function without
  braces, any other variable and an SQL statement have no inside: the old name
  counts there like anywhere else. Files that are not understood or that start
  things have none either.
- **A statement can end without a semicolon.** In JavaScript, TypeScript and SQL
  a line that starts with a word such as `export`, `const` or `select` starts a
  new one, unless the line before cannot end there, as behind `=` or `union all`.
  In SQL a trigger, function, procedure or rule goes on to its semicolon or `GO`.

#### Keys for people

A value in a data file is taken for mere words only below `description`,
`summary`, `title`, `label`, `comment`, `comments`, `note`, `notes`, `message` or
`help`, and only if it stands on one line and is no entry of a list. A script in a
text block may look like a sentence, so everywhere else the place is in doubt.

### Which files are understood

| Kind | Files | How they are read |
|---|---|---|
| Python | `.py`, `.pyi`, `.pyw`, scripts with a Python first line | With the parser of the Python that runs the tool |
| JavaScript, TypeScript | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`, scripts with a node first line | Comments, strings, patterns, templates and JSX are told apart |
| Shell | `.sh`, `.bash`, `.zsh`, `.ksh`, scripts with such a first line | Quotes, expansions, `<<` texts and comments are told apart |
| Container files | `Dockerfile`, `Containerfile`, `.dockerfile` | One instruction after the other |
| SQL | `.sql` | One statement after the other. A file with template holes or `\'` is not followed |
| Data | `.json`, `.jsonc`, `.yaml`, `.yml`, `.toml`, `.ini`, `.cfg`, `.flake8`, `.env`, `.env.*` | Keys and values. A YAML file that is a template is not followed |
| Dependency lists | `requirements*.txt`, `constraints*.txt`, and the lists in `pyproject.toml`, `setup.cfg`, `setup.py`, `Pipfile`, `Cargo.toml`, `package.json`, `environment.yml` | Entries. The lock files of Python and JavaScript are words |
| Documents | `.md`, `.markdown`; `.txt` below `docs`; README, changelog, licence and similar files with the ending `.txt`, `.rst` or none | All of it is words |

**Everything else that is text is not understood**: other languages, web pages,
style sheets, page templates, notebooks, make files. Nothing in such a file is
taken for a comment, a definition or a use. The same holds for a file of the
kinds above that the tool cannot follow to its end, for example because a quote
does not close or because the syntax is newer than the Python that runs it.

UTF-8 is read with or without a byte-order mark, UTF-16 and UTF-32 with one.

Some things are left out without being asked, and the report names them: version
control folders (`.git` and its relatives), installed packages and caches (such
as `node_modules`, `site-packages`, `__pycache__`), virtual environments, and
this tool's own records. A folder that you name as the path is always read.
A link inside the tree is not followed: only the name it points to is read, and
the report lists the link. A link to the old name is a use of it. A link to the
new one proves nothing.

A file larger than 20 MB, a compressed archive, a file that cannot be opened, or
a file with the extension of a text format and NUL bytes in it (often UTF-16
without a byte-order mark) counts as *not read*. The answer is then *unproven*
or *both running*, never *replaced*, until the file is left out by name.

## Rules

`python -m replacecheck --list-rules` prints the first three columns.

| Rule | Severity | Title | Reported when | What to do |
|---|---|---|---|---|
| RPL-000 | HIGH | part of the tree could not be judged | A file was not read, or the old name stands in a file that is not text | Fix or rebuild the file, or leave it out with `--skip` |
| RPL-001 | HIGH | the old name is still in use | A place outside the definition of either name uses the old one, or may | Move the place to the new name, or settle the doubt |
| RPL-002 | HIGH | the new name is not in use | The new name is missing, only written about, only imported, used only in tests, built and unused, or stands only in places that prove nothing | Connect it, or check the spelling |
| RPL-003 | HIGH | what is provided and what is used carry different names | One half carries the old name and the other half the new one | Rename the half that was forgotten |
| RPL-004 | HIGH | the new name still runs on the old one | The new name is a second name for the old one, or wraps it | Move the work over |
| RPL-005 | HIGH | the record claims what the tree contradicts | The claim is not true, or the end date has passed and the old name is still in use | Finish the work, or correct the record |
| RPL-006 | MEDIUM | the old one is left behind, unused | The old definition, key, file or folder is still here and nothing uses it | Remove it |
| RPL-007 | MEDIUM | the old one is still on offer, unused | The old dependency is still declared, or the old name still forwards or is re-exported | Drop the entry; remove the forwarding name once outside callers have moved |
| RPL-008 | MEDIUM | the old name lives on in another spelling | The same words are live as `old_name`, `OLD_NAME`, `old-name`, `oldName`, `OldName` or `Old-Name` | Move it too, or say `--exact` |
| RPL-009 | MEDIUM | no trace of the old name | The old name occurs nowhere that counts, not even in a changelog | Check the spelling; if it is right, say `--gone` |
| RPL-010 | MEDIUM | a guide names only the old name | The code is done, but a document names the old name and never the new one | Update the document |
| RPL-011 | MEDIUM | the record is behind the tree | An allowance matches nothing or is too large, a transition is over, or an end date was not checked | Update the record; pass `--today` |
| RPL-012 | INFO | the old name is still mentioned | A comment, docstring, document or lock file mentions the old name | Nothing, or tidy up |

RPL-000 cannot be disabled. An unknown rule id after `--disable` is an error.

## A long migration: the record

If old and new have to run side by side for a while, write that down in a small
JSON file and check it in the pipeline. The run fails when "done" is not true,
when a finished replacement creeps back, when a new use of the old name appears,
or when the transition outlives its date. This is `examples/healthy_record.json`:

```json
{
  "format": "replacecheck/1",
  "replacements": [
    {
      "old": "get_user",
      "new": "fetch_user",
      "claim": "replaced",
      "why": "one lookup for the web app and the jobs"
    },
    {
      "old": "oldhttp",
      "new": "newhttp",
      "claim": "both-running",
      "package": true,
      "until": "2027-03-31",
      "why": "timeouts by default",
      "allow": [
        {
          "path": "jobs/export.py",
          "uses": 1,
          "why": "the partner accepts the new client in March"
        }
      ]
    }
  ]
}
```

```sh
replacecheck --record replacements.json --today "$(date +%F)" .
```

The tool never reads the clock, so the date has to be passed in. With
`--record examples/healthy_record.json examples/healthy_tree`:

| Date given | Exit code | Why |
|---|---|---|
| `--today 2026-12-23` | 0 | Both claims hold, and the one use that is left is named |
| none | 1 | RPL-011: the end date was not checked |
| `--today 2027-04-01` | 2 | RPL-005: the end date has passed and the old name is still in use |

| Key | Needed | Value |
|---|---|---|
| `format` | yes | exactly `replacecheck/1` |
| `replacements` | yes | a list with at least one entry |
| `old`, `new` | yes | a name, or a list of forms of one name |
| `claim` | yes | exactly `replaced` or `both-running` |
| `why` | yes | a sentence: what connects the two |
| `until` | with `both-running`, and only there | a date `YYYY-MM-DD`, or `open` |
| `allow` | no | a list of excused places, each with `path`, `why` and, for live uses, `uses` |
| `outside` | no | a list from `old`, `new`, `callers` |
| `package`, `exact` | no | `true` or `false` |
| `gone` | no | a sentence: why no trace is expected |

- `path` is a file, a folder or a pattern, but not everything. Write it as the
  report writes it: from the folder that is checked, if that is one folder.
- `uses` is a whole number from 1: up to that many live uses are excused there.
  Without it, only what is unused is excused: leftovers, offers, other
  spellings, documents.
- Name every remaining place by itself. A total for the whole tree would hide it
  when one use goes and another one comes.
- The number should only ever go down. If it is larger than what is left,
  RPL-011 asks you to lower it.

An unknown key, a repeated key, a fixed value in another spelling, `true` or a
quoted number for `uses`, NaN, or an impossible date is an error with exit
code 2. A replacement that is only planned does not belong in the record.

## JSON output

`--json` prints one document to standard output, also when the run cannot give
an answer. Only a command line that cannot be parsed, for example with an
unknown option, prints just the usage and an error on standard error. This is
the result for
`session_timeout idle_timeout examples/weak_tree`, shortened:

```json
{
  "tool": "replacecheck",
  "version": "0.1.1",
  "source": "examples/weak_tree",
  "verdict": "unhealthy",
  "findings": [
    {
      "rule_id": "RPL-003",
      "severity": "HIGH",
      "message": "this still provides session_timeout, but app/web.py L4 already asks for idle_timeout",
      "path": "config.json",
      "line": 2,
      "lines": [2],
      "hint": "Rename it here. If idle_timeout comes from outside this tree, remove this entry and say --outside new.",
      "replacement": "session_timeout -> idle_timeout"
    }
  ],
  "summary": {
    "total_findings": 1,
    "files_scanned": 8,
    "by_severity": {"HIGH": 1, "MEDIUM": 0, "INFO": 0},
    "not_read": [],
    "left_out": [],
    "replacements": [
      {
        "old": ["session_timeout"],
        "new": ["idle_timeout"],
        "state": "gap",
        "old_left_behind": [
          {"path": "config.json", "line": 2, "col": 4, "role": "defined", "test": false}
        ],
        "new_in_use": [
          {"path": "app/web.py", "line": 4, "col": 26, "role": "use", "test": false}
        ]
      }
    ]
  },
  "errors": []
}
```

`state` is one of `replaced`, `both-running`, `unchanged`, `gap`, `unproven`.
Findings of every severity are listed, INFO included. If the run cannot give an
answer, `verdict` is `unknown`, `findings` is empty and `errors` holds the
message.

Every place carries a `role`:

| Role | Counts for the old name as | Counts for the new name as |
|---|---|---|
| `use`, `module` | in use | in use |
| `started` | in use | in use and provided |
| `import` | in use | not counted |
| `unclear` | in doubt, listed as in use | in doubt, listed as not counted |
| `directive` | in doubt. The report lists it on a line of its own, "in a comment that a tool may read"; JSON lists it as in use | in doubt, listed as not counted |
| `defined` | left behind | provided |
| `declared` | on offer | provided |
| `offered` | on offer | not counted |
| `forward` | on offer: the old name hands over to the new one | - |
| `alias` | - | provided: the new name is a second name for the old one |
| `text`, `history`, `locked` | in words | not counted |
| `aside` | set aside: an everyday word in running text or, with `--package`, a place that is no import | not counted |

Four lists decide nothing. They are there so that nothing is dropped in silence:
`old_in_itself` (the old name inside its own definition or folder),
`old_set_aside`, `new_not_counted` and `longer_names`.

## Limits and false positives

**It will ask about things that are fine.**

- *Files it does not understand.* Every mention of the old name there needs a
  look, even in a comment. If the new name is used only in such files, no record
  can turn the answer into *replaced*.
- *A new name that is used only through strings*, such as `config["new_key"]`,
  `getattr(x, "name")` or a table in SQL inside a program. A string is no proof,
  so the answer stays *unproven*.
- *A new name that is only handed on*: it is exported, returned, kept in a table
  of handlers, or stored under another name, and only that one is called. A type
  inside a tuple, as in `let x: [string, NewUser]`, is taken for such a list.
- *An old type that mentions itself*, as in `type Tree = { left: Tree }`, or an
  old function that is wrapped and calls itself, as in `const f = memo(() => f())`.
  The answer is *both running* although nothing else uses the name.
- *A comment that looks like a setting*, such as a line of a configuration file
  that was commented out.
- *Database migrations* that have to keep the old name. Leave them out, for
  example with `--skip migrations`, and keep a changelog line as the trace.
- *Everyday words.* A variable, key or method that happens to be called like the
  old name counts, and so does the word in a log message or an error text. Use a
  longer form (`app.auth` for `auth`), `--package`, or a record.
- *A message that says which name gives way*, such as a deprecation warning
  outside the old function itself.
- *A rule or test that forbids the old name* mentions it in live code. Record
  the place with `uses`.
- *The same method name on two classes, or a parameter called like a function.* The
  tool knows neither types nor scopes.
- *Binary files.* The letters of the old name inside a longer word are enough,
  because such a file may store its fields without anything between them.
- *Archives.* A `.jar` or `.zip` in the tree makes the first answer *unproven*
  until it is left out by name.

**It will miss things.**

- Names put together at run time: `"old_" + kind`, `getattr(x, prefix + "user")`.
- Everything outside the tree: other repositories, databases, secret stores,
  dashboards, installed copies.
- A variable, parameter or attribute that is called like the *new* name counts
  as the new name in use, and so does a value in a data file.
- A comment for a tool that is not in the table above. In `# noinspection get_user`
  the old name is taken for mere words.
- The old name in words that a tool reads all the same: types in documentation
  comments, examples in docstrings that a test runner executes, a sentence in a
  data file that a program compares.
- A name of several parts that a file which is not understood writes in parts,
  such as `limit` below `app`. A path is found there by its last part in quotes
  or behind a slash.
- What stands inside compressed parts of a file that is not text, such as a PDF,
  and archives without a signature at the start or end, such as brotli and raw
  deflate. The common archive formats are recognised.
- A Python name written in full-width or other compatible letters, which Python
  itself reads as the plain name.
- A name written with escape sequences, such as `"\u0067et_user"`.

**What *replaced* does not mean.** It says that nothing in the files that were
read uses the old name, and that something uses the new one. It does not say
that the new one works, that it does the same thing, or that the change was a
good idea. For that you need tests.

## How it differs from similar tools

| Kind of tool | What it does | What is different here |
|---|---|---|
| A text search | Finds every occurrence of a text | It does not tell a live call from a dead definition or a changelog line, and it says nothing about the new name |
| A lint rule that bans a name, or a deprecation mark that a type checker reads | Reports uses precisely, in one language | It needs a setting or a mark and checks only the old side. Once a replacement is finished, a ban is the better guard inside that language. replacecheck also reads configuration, workflows, SQL and documents |
| A dead-code or unused-dependency finder | Finds what nothing uses, in one language | It does not know which name was meant to take over, so it cannot say that a replacement is half done |
| A codemod or the rename command of an editor | Makes the change | It changes what it can parse. replacecheck looks at what was left |
| A leftover finder for renames | Lists what remains of the old name | The closest relative. The ones we looked at do not check separately that the new name is provided and used, or compare a recorded claim with the tree |

For a machine or service that was shut down *without* a successor, `gonecheck`
in the sister repository [`defense-lab`](https://github.com/epimystic-dev/defense-lab)
asks the matching question.

## Where the rules come from

The separate proof for each side, the different ways a change can stop halfway,
and the four kinds of remainder (in use, left behind, on offer, in words) were
worked out from the DIYAN Sciences, a body of books by Devaraj S, used with the
author's permission. [DERIVATION.md](DERIVATION.md) shows the step from each
passage to each rule, and lists what is ours. This origin is no evidence that
the tool works; the tests are there for that.

Public sources:

- SWE-Bench ProMax, [arXiv:2608.09802](https://arxiv.org/abs/2608.09802), and
  RepoClean, [arXiv:2611.30350](https://arxiv.org/abs/2611.30350): the two
  benchmarks named above.
- [Software Engineering at Google, chapter 15](https://abseil.io/resources/swe-book/html/ch15.html):
  lists of still permitted uses that stop new ones (RPL-001, RPL-011, the record).
- [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html): announce
  first, remove later, and update the documentation (RPL-007, RPL-010).
- [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/): list what was
  deprecated and removed. Such a line is the trace RPL-009 asks for.
- [Python packaging, names and normalization](https://packaging.python.org/en/latest/specifications/name-normalization/):
  when two project names are equal.
- [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259): why repeated keys and NaN
  are refused in the record.

## Tests

```sh
python -m unittest discover -s tests
```

On 24 December 2026 the reading of JavaScript and TypeScript was also compared
with the parser of TypeScript 5.6, on 4,195 files from published npm packages.
This is not part of the tests.

- Of 514,175 places where a name is called, read or used as a type, none was
  taken for a definition, an import, an export or mere words. 2 in 100 were
  *unclear*, which never counts in favour of *replaced*.
- Of 274,889 places where a name is only declared, passed on or exported, 224
  were taken for a use. Most are parameters in unusual signatures.
- 2 files could not be followed, and the tool says so.

## Changes in 0.1.1

- On Python 3.9, `python -m replacecheck` ran a file such as `json.py` from the folder where it was
  started, in place of the module of that name in the standard library. It no longer does.
- On every version, a few names cannot be kept out this way, for example `types.py`, because Python
  loads those modules before this tool starts. The introduction says how to start it safely.

## License

MIT. See [LICENSE](LICENSE). The quotations in [DERIVATION.md](DERIVATION.md) are not
covered by it; that file names their licence.

---

*Produced by Epimystic, a human-machine hybrid intelligence, under maker-checker.*
