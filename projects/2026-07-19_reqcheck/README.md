# reqcheck

Offline supply-chain hygiene linter for `pip`-style requirements files.
Zero runtime dependencies. Pure Python standard library. MIT-licensed.

`reqcheck` reads a `requirements.txt`-shaped manifest and reports the
pre-install risks that `pip install` itself does not: unpinned versions,
mixed hash discipline, typosquat-shape package names, duplicate
declarations, `--trusted-host` (TLS-verification bypass), VCS URLs whose
ref is not a commit SHA, non-ASCII characters in package names
(homograph shape), local installs that look like committed-by-accident
dev conveniences, downloads over plain `http://`, direct archives without
a hash, additional package indexes, and unresolved merge conflicts. A
line that it cannot check is reported too, never skipped in silence.

It runs entirely offline. There are no network calls, ever - the
typosquat check compares against a small curated static snapshot of
widely-installed Python packages.

## Why

AI coding agents and human developers alike routinely install
dependencies from a `requirements.txt` without pre-flight verification.
The pattern is systematic enough that the recent arXiv paper 2607.15143
("Setup Complete, Now You Are Compromised", 2026-07-16) frames it as a
supply-chain risk vector in its own right: install steps proceed with
unpinned versions, missing hashes, typosquat-shape names, non-TLS
custom indexes, and VCS URLs whose refs drift with the remote.

`reqcheck` is the small pre-install linter that answers "is this
manifest hygienic?" It runs as a pre-commit hook, a CI check, or an
agent tool call *before* `pip install` runs.

This is an independent clean-room implementation; it is not affiliated
with or endorsed by the authors of arXiv 2607.15143, whose paper is
cited only as motivation.

## Install

    python -m pip install .

or run directly from a clone:

    python -m reqcheck requirements.txt

Requires Python 3.9+. No third-party dependencies.

## Rules

| Rule       | Severity | What it catches                                                                                              |
|------------|----------|--------------------------------------------------------------------------------------------------------------|
| REQ-A001   | warn     | Unpinned requirement (no exact-version `==X.Y.Z`).                                                           |
| REQ-A002   | warn     | Missing `--hash=` on a requirement, when the file otherwise pins hashes (or `--require-hashes` is set).      |
| REQ-A003   | warn     | Package name is edit-distance <= 2 from a widely-installed package (typosquat shape).                         |
| REQ-A004   | warn     | Same package declared more than once (PEP 503-normalized comparison).                                        |
| REQ-A005   | error    | `--trusted-host` present (disables TLS verification for that host).                                          |
| REQ-A006   | warn     | VCS URL (`git+`/`hg+`/`svn+`/`bzr+`) without a pinned commit SHA (branch/tag/missing ref).                    |
| REQ-A007   | warn     | Non-ASCII character in the identifier portion of the name (homograph shape).                                 |
| REQ-A008   | warn     | Editable local install (`-e ./path` or `-e file:...`); likely dev-only, easy to commit by accident.          |
| REQ-A009   | info     | Custom package index configured (`--index-url` / `--extra-index-url`); requires `--include-info` to surface. |
| REQ-A010   | error    | Unresolved merge conflict marker (seven `<`, `>`, `\|` or `=`).                                              |
| REQ-A011   | error    | Archive or repository fetched over an unencrypted connection (`http://`, `git+http://`, ...) without a hash. |
| REQ-A012   | warn     | Direct archive (`https://`, `file:` or a path) without a hash. Silent where REQ-A002 fires on the line.      |
| REQ-A013   | warn     | `--extra-index-url` present: a public package can replace an internal one of the same name.                  |
| REQ-A014   | warn     | Line that cannot be checked: not understood, a remote `-r`, or content from a variable such as `${PKG_URL}`. |
| REQ-A015   | warn     | Local folder without `-e` (`.`, `./vendor/pkg`).                                                             |
| REQ-A016   | warn     | Package index or link page over `http://` (`-i`, `--extra-index-url`, `-f`); pip ignores it unless trusted.  |

Exit codes:

- `0` - no findings
- `1` - warnings only (or info if `--include-info`)
- `2` - at least one error (or any warning under `--strict`), a file
  that cannot be read, or an internal error (one line on stderr)

## What is read

- **Continued lines.** Lines that end in a backslash are joined as pip
  joins them, so the output of `pip-compile --generate-hashes` is read in
  full. A finding points at the first physical line.
- **The forms that pip accepts.** Versions in parentheses
  (`requests (>=2.0)`), `--hash` and `--config-settings` after a version,
  `name @ url` with or without the spaces, archives given by URL or path,
  and local folders. For an archive the package name comes from `#egg=` or
  from the file name, so REQ-A003 and REQ-A004 apply to it as well.
- **Hashes** as `--hash=alg:hex`, or as a `#sha256=`, `#sha384=` or
  `#sha512=` fragment of an archive URL.
- **Included files.** `-r FILE` is read relative to the including file and
  checked too, each file once, with its own path in the findings (for
  standard input: relative to the current folder). An included file that is
  missing or unreadable is an error with exit code `2`. Use `--no-follow`
  if you name every file on the command line, or if you check files from a
  stranger: a `-r` line can point anywhere on your disk, and REQ-A014
  quotes lines that it does not understand.
- **Not read:** constraint files (`-c FILE`; stderr says so) and remote
  includes (`-r https://...`; REQ-A014).
- **Encodings.** UTF-8, and UTF-16 or UTF-32 with a byte-order mark, as
  written by `pip freeze > requirements.txt` in Windows PowerShell 5.1.

### Changed in 0.4.1

- An internal error ends with exit code `2` and one line on stderr. Before,
  it ended with a traceback and `1`, the code for warnings.
- A file that cannot be read or checked, for whatever reason, is named on
  stderr and makes the exit code `2`; the other files are still checked, and
  the line `no findings` is left out.
- Python 3.9 or newer is required, because the version of setuptools that
  the package now needs does not run on 3.8.

### Changed in 0.4.0

Files that used to pass can now fail, on purpose:

- Requirements with a trailing backslash were skipped; all rules now apply
  to them. The same holds for files that are included with `-r`.
- An additional index (`--extra-index-url`) is a warning (REQ-A013), so the
  exit code is `1`. Before, it was only a hidden INFO finding.
- Direct downloads, local folders, `http://` indexes, merge markers and
  lines that are not understood are reported (REQ-A010 to REQ-A016).
- An archive such as `foo-1.0.tar.gz` is no longer taken for a package of
  that name: REQ-A012 replaces REQ-A001 on such a line.
- REQ-A001 to REQ-A009 and the meaning of the exit codes are unchanged.

## Example

Given `examples/bad.txt`:

    # reqcheck: fixture with a variety of hygiene issues.
    # Every non-comment line trips at least one rule.
    requsts==1.0
    foo>=1.0
    foo==2.0
    --trusted-host internal.example.com
    git+https://example.com/foo/bar.git@main#egg=bar
    -e ./local-package

Running:

    $ python -m reqcheck examples/bad.txt

Produces:

    examples/bad.txt:3: WARN REQ-A003: package name 'requsts' is edit-distance-1 from widely-installed 'requests'; verify intent
        suggestion: if you meant 'requests', correct the name
    examples/bad.txt:4: WARN REQ-A001: unpinned requirement 'foo': no exact-version '==X.Y.Z' spec (found: ['>=1.0'])
        suggestion: pin explicitly, e.g. 'foo==<exact-version>'
    examples/bad.txt:5: WARN REQ-A004: 'foo' already declared on line 4; the later declaration may override the earlier
        suggestion: remove the duplicate; keep the intended pin
    examples/bad.txt:6: ERROR REQ-A005: --trusted-host internal.example.com disables TLS certificate verification for that host; strong supply-chain risk
        suggestion: remove --trusted-host and use a properly TLS-certified index
    examples/bad.txt:7: WARN REQ-A006: git+ URL '@main': not a >=7-hex commit SHA; the installed code will drift with the remote
        suggestion: pin to a full commit SHA: '<url>@<40-hex-sha>#egg=<name>'
    examples/bad.txt:8: WARN REQ-A008: editable local install './local-package' in requirements: usually a development-only convenience; verify not committed by accident
        suggestion: move -e local installs to a dev-only requirements-dev.txt, or install directly during development

    $ echo $?
    2

In the text report, hidden characters render as `<U+XXXX>` (a Cyrillic
letter in a package name prints as `<U+0430>`, a zero-width space in a
path as `<U+200B>`), so the report cannot crash a legacy console and
cannot conceal the character it is flagging.

JSON output for CI:

    python -m reqcheck --json examples/bad.txt

(`--format json` is retained as an alias for existing callers.)

Since 0.3.0 the JSON payload is a single wrapping object of shape
`{"tool", "version", "source", "findings": [...], "summary": {...}}`
(matching the lab-wide shape documented in `docs/CONVENTIONS.md`);
pre-0.3.0 reqcheck emitted a bare `findings` array.

Print the tool version (for CI-side version logging):

    python -m reqcheck --version

## Scope and limits

- **pip-style requirements files only.** No `pyproject.toml` PEP 621
  parsing, no `Pipfile`/`Pipfile.lock`, no `poetry.lock`, no
  `conda`/`environment.yml`. Extending is straightforward but out of
  scope for this release.
- **No network calls.** The typosquat comparison uses a curated static
  snapshot of ~55 widely-installed package names, not a live query
  against a PyPI mirror. False negatives are expected: a typosquat
  against a package outside the snapshot will not be flagged. False
  positives against unfamiliar-but-legitimate packages are avoided by
  a `KNOWN_LEGITIMATE` exclusion list plus a minimum-name-length gate.
- **Every file is judged on its own.** REQ-A002 and REQ-A004 do not
  compare a file with the files that it includes.
- **Hash algorithm is not validated.** REQ-A002 checks whether a
  `--hash=alg:hex` fragment is present, not whether `alg` is one of
  pip's supported algorithms.
- **REQ-A003 uses edit-distance shape.** It is a heuristic, not proof
  of malicious intent - a legitimate fork with a similar name will
  also trip it. The suggested action is "verify intent," not "block."
- **REQ-A006 accepts any hex string of length >= 7 as a commit SHA.** A
  seven-hex tag that happens to look like a short SHA would pass the
  check. In practice, tags do not have that shape.

## Contract

The Python API is intentionally small:

    from reqcheck import parse_text, audit_parsed, audit_file, Finding

`parse_text(text, path=...) -> ParsedFile` - line-oriented parser. A line
with several options yields one `Line` for each of them.

`audit_parsed(pf, include_info=False) -> list[Finding]` - apply the
rules to a `ParsedFile`.

`audit_file(path, include_info=False) -> (ParsedFile, list[Finding])`
 - read + parse + audit a file on disk. Only the command line follows `-r`.

Each `Finding` has `rule`, `severity`, `message`, `location`, `file`,
`name`, `suggestion`, and a `to_dict()` for JSON-friendly output.

## Testing

    python -m unittest discover -s tests

The tests cover the parser, rules, typosquat check, and CLI.

## License

MIT. See `LICENSE`.
