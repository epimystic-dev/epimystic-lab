# pjhookcheck

Offline static linter for `package.json` lifecycle-hook and install-time
supply-chain shapes.

Zero dependencies, pure Python standard library. Python 3.10+.

## The problem

npm-family package managers (npm, pnpm, yarn, bun) run the `preinstall`,
`install`, `postinstall`, `prepare`, `preprepare`, `prepublishOnly`,
`prepack`, and `postpack` scripts declared in `package.json` every time
a user runs a plain install. That is a shell interpreter running author-
supplied code on the machine of every consumer, before any application
code has been imported.

Recent field evidence shows that the *hook configuration alone*, not any
package content, is enough to steer downstream execution:

- The AUR 400-package post-install compromise reported in September 2026
  demonstrates that a `postinstall` shim was sufficient to distribute
  malware to every consumer of the affected packages.
- The `pino-SDK-v2` exfiltration and the Shai-Hulud v2 npm supply-chain
  wave both used lifecycle hooks to read `.env` at install time.
- arXiv 2609.03884 shows that lifecycle-hook configuration alone was
  enough to compromise all seven evaluated AI agent harnesses, with
  per-harness success up to 92.5 percent.
- A companion survey in arXiv 2609.07360 measured a 16 percent
  security-defect rate across 3,171 repositories, with install-time
  hooks routinely shipping without a lockfile or any pre-install check.

`pjhookcheck` reads a `package.json` before it is committed or installed
and reports twelve install-time shape defects across two surfaces:
lifecycle-hook command lines and dependency-specifier shapes.

## Install and run

    git clone <this repo>
    cd projects/2026-09-20_pjhookcheck
    python -m pjhookcheck examples/healthy_package.json              # rc 0
    python examples/render_weak.py | python -m pjhookcheck -         # rc 2, findings on stdout

The weak example is printed by a script and not stored as a file, because virus
scanners take it for real malware and delete it. Do not save its output.

No install step is required to run it - it is standard-library only. To
install it as a command:

    python -m pip install -e .
    pjhookcheck package.json

### Usage

    python -m pjhookcheck [PATH ...] [options]

`PATH` may be a `.json` file or a directory. When it is a directory the
walker matches `package.json` and `**/package.json` by default; add
`--glob PATTERN` to widen. The path `-` reads one `package.json` from
standard input, which the report calls `<stdin>`; a file with that name is
`./-`.

| Flag | Effect |
|---|---|
| `--json` | Emit the structured report on stdout instead of text |
| `--strict` | Show INFO findings and escalate them to unhealthy; an unknown verdict becomes rc 2 |
| `--include-info` | Show INFO findings (hidden without this or `--strict`) |
| `--disable CODE` | Turn off one rule; repeatable |
| `--list-rules` | Print the rule registry and exit 0 |
| `--glob PAT` | Extra glob pattern when walking directories; repeatable |
| `--max-files N` | Upper bound on files scanned (default 5000); files left out are reported |
| `--max-bytes N` | Per-file byte cap (default 5 MiB); a larger file is an error |
| `--version` | Print the version and exit 0 |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | `healthy` - no findings at or above the active severity filter |
| 1 | `needs-attention` - MEDIUM findings only (or INFO under `--include-info`) |
| 1 | `unknown` - no matching file, or `--max-files` left files out; with `--strict` this is `unhealthy` |
| 2 | `unhealthy` - at least one HIGH finding, INFO under `--strict`, a path that does not exist, a `package.json` whose JSON is not an object, a folder that cannot be listed, a file above `--max-bytes`, text that is not valid UTF-8, JSON nested deeper than 256 levels, any other read/parse error, or a rule or file whose check crashed |
| 2 | A usage error, or an internal error: the run did not finish, and stderr says so in one line |

A `package.json` without scripts or dependencies is normal, so it is `healthy`. JSON
that is not an object cannot be a `package.json`: it is an error if the file has that
name (in upper or lower case), was named on the command line, or came from standard
input. Another file that only `--glob` matched is then left out and not counted. A
folder without a `package.json` is `unknown`, and stderr says why.

Findings go to **stdout**; all labels, summaries, and diagnostics go to
**stderr**, so `python -m pjhookcheck --json p.json | jq` is safe.

In the text report, hidden characters render as `<U+XXXX>` (a zero-width
space in a path, dependency name, or snippet prints as `<U+200B>`), so the
report cannot crash a legacy console and cannot conceal the character.

## Rules

| ID | Severity | What it flags |
|---|---|---|
| PJH-001 | HIGH   | Lifecycle hook pipes a remote fetch into a shell interpreter (`curl \| sh`, `wget \| bash`, `iwr \| iex`, `Invoke-WebRequest \| Invoke-Expression`) |
| PJH-002 | HIGH   | Lifecycle hook uses an inline-eval interpreter flag (`node -e`, `python -c`, `sh -c`, `bash -c`, `powershell -Command`) |
| PJH-003 | HIGH   | Lifecycle hook decodes an encoded blob and passes the result to a shell or eval site (`base64 -d \| sh`, `Buffer.from(...,'base64').toString`, long `atob(...)`) |
| PJH-004 | HIGH   | Dependency specifier is a git URL, GitHub / GitLab / Bitbucket / Gist shorthand, or a tarball URL - not registry-plus-hash pinned |
| PJH-005 | HIGH   | `file:` dependency specifier escapes the repository root (absolute, tilde, `..`, or drive-lettered path) |
| PJH-006 | HIGH   | Lifecycle hook references a sensitive user or system path (`~/.ssh/`, `~/.bashrc`, `~/.zshrc`, `~/.npmrc`, `~/.aws/`, `/etc/`, `/usr/`, and equivalents) |
| PJH-007 | MEDIUM | Lifecycle hook installs a package globally (`npm i -g`, `yarn global add`, `pnpm add -g`, `bun add -g`) |
| PJH-008 | MEDIUM | Lifecycle hook prints an environment variable with a credential-shape name (`echo $NPM_TOKEN`, `printf %s ${GITHUB_TOKEN}`, and equivalents) |
| PJH-009 | MEDIUM | Dependency version specifier has no security floor (`latest`, `*`, `x`, `1.x`, `>=0.0.0`, and equivalents) |
| PJH-010 | MEDIUM | `bundleDependencies` / `bundledDependencies` present - transitive dependencies bundled here are hidden from the lockfile and audit tools |
| PJH-011 | MEDIUM | Lifecycle hook body is heavily obfuscated (dense hex or unicode escapes, single line over 400 characters, or a 200+ character base64-shape run) |
| PJH-012 | INFO   | `packageManager` field absent - corepack cannot pin the CLI, so install-time behaviour depends on which CLI is on PATH (hidden by default; visible with `--include-info` or `--strict`) |

Split: **6 HIGH, 5 MEDIUM, 1 INFO**.

## What this tool does NOT do

- It does not execute anything it reads.
- It does not open a network connection.
- It does not know about the *contents* of `node_modules/` or the
  lockfile - lockfile hygiene is a separate surface.
- It does not detect malicious *runtime* behaviour or arbitrary
  code-obfuscation shapes beyond a few well-known signals.
- It does not replace `npm audit`, `pip-audit`-adjacent CVE feeds, or
  a Software Bill of Materials.

A linter reports shapes. It cannot detect an attack, and a clean run
is not a safety certificate. Treat it as a pre-flight primitive: a
package.json that survives this pass has cleared the twelve shape
defects the rules encode, not "safe."

## Design notes

- **Zero dependencies.** Stdlib only, tested on Python 3.10+.
- **Deterministic output.** The findings are sorted by
  `(file, line, column, rule_id, property_path)` so the same input
  always produces the same output.
- **JSON path anchoring.** Findings carry a JSON property path
  (`scripts.postinstall`, `dependencies.foo`) as the primary anchor,
  plus a best-effort text line and column.
- **Diagnostics on stderr.** All summary and error text goes to stderr,
  so `--json ... | jq` and shell redirects behave.
- **No claim of completeness.** The rules cover well-documented shapes
  that have appeared in public incidents. Novel obfuscation of
  `preinstall` can bypass any rule the tool ships with, and detecting
  novel obfuscation is out of scope.

## Test suite

    python -m unittest discover -s tests

The suite covers types invariants, parse helpers, per-rule
positive-plus-negative discrimination across all twelve rules with a
weak-example-fires-every-rule global invariant, scanner discovery,
single-file and standard-input behaviour, verdict rollup and exit-code
mapping, text and JSON report determinism, and `python -m pjhookcheck`
subprocess smoke tests. One test fails if a file with a HIGH finding is
stored under `examples/` or `tests/fixtures/`.

## Provenance

This is an independent implementation. Rules are derived from public
specification text (npm and pnpm docs on `scripts` and dependency-URL
specifiers), from named public field incidents (the AUR 400-package
post-install compromise; the Shai-Hulud v2 and `pino-SDK-v2`
exfiltration campaigns), and from published research (arXiv 2609.03884
"A Blind Trust, the Bloody Thrust: When Attacker-Controlled Hook Updates
Steer AI Agent Harnesses"; arXiv 2609.07360 "Scanning the Harness: An
Empirical Study of Supply-Chain Defects in AI Coding-Agent
Configurations"). No reference implementation of an install-hook linter
was read, vendored, or mirrored. The tool is not affiliated with or
endorsed by any package manager, registry, or research group.

## Changes in 0.3.1

- `--strict` shows the INFO finding PJH-012, which decides the verdict there. Before,
  the run failed without naming it.
- A `package.json` whose JSON is not an object is an error (exit 2). Before, it was
  called healthy.
- If no file was found, the text report says so in one line.
- `--glob` adds a pattern, as documented. Before, it replaced the default: a folder
  was then checked without its `package.json`, and a named file that did not match
  the pattern was left out without a word. Either could end as `healthy`.

## Changes in 0.3.0

- The path `-` reads one `package.json` from standard input. Before, `-` was a
  file name.
- `examples/weak_package.json` is gone, because virus scanners deleted it after a
  clone. `examples/render_weak.py` prints a weak example instead.
- A crash exits with 2 and one line on stderr. Before, it ended with a traceback
  and exit 1, the code for MEDIUM findings only.
- A crash inside one rule is an error (exit 2) that names the rule, and the other
  rules still run. Before, it was an INFO finding, hidden by default, and the file
  could be called healthy. In Python, `rules.run_all()` now returns the findings and
  the errors, as two lists.
- A file that is not valid UTF-8 is an error (exit 2) that names the first bad
  byte. The file is still read as Latin-1, so that the rules run. Before, nothing
  said so.
- JSON nested deeper than 256 levels is an error (exit 2), on every Python
  version. Before, the run could end with a traceback and exit 1. The same goes
  for a number with more digits than Python converts.
- A folder that cannot be listed is an error (exit 2) that names it. Before, it
  was skipped without a word.
  If that is expected, name the files instead of the folder.
- Symbolic links to folders are not followed. A folder that a Windows junction
  leads to is read once.
- A file whose check fails unexpectedly is an error (exit 2) too, and the other
  files are still checked. Before, the run ended there.

## Changes in 0.2.0

- A path that does not exist is an error (exit 2). Before, a mistyped path or a
  moved file gave exit 0.
- `unknown` exits 1 instead of 0, for example for a folder without a matching
  file. A CI job that scans such a folder on purpose has to allow exit 1.
- A file above `--max-bytes` is an error; it is no longer cut and parsed.
- If `--max-files` leaves files out, the report says so in `incomplete`, and
  `healthy` becomes `unknown` (exit 1), or `unhealthy` with `--strict`.

## License

MIT.

---

*Produced by a human-machine hybrid intelligence, under maker-checker.*
