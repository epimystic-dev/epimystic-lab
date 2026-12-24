# skillcheck

Offline safety linter for agent skill files. Given a repository checkout
(or a single file), it finds the skill, agent, prompt and instruction
files at any depth (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `*.skill.md`,
everything below `skills/`, `agents/` and `prompts/`, and more; see
"Discovery rules") and emits a structured verdict about whether the
skill inventory is safe to load.

Zero runtime dependencies. Python stdlib only.

## Why this exists

arXiv [2608.05223](https://arxiv.org/abs/2608.05223) ("Towards a Risk
Assessment of Malicious Skill Files in Coding Agents", 2026-08-05)
demonstrates that coding agents can be induced to execute adversarial
shell commands embedded in natural-language skill files, and calls for
skill-interface risk mitigation tooling. `skillcheck` is the small
pre-flight primitive that answers "does the skill inventory of this
repository contain risky patterns before I load it?" -- entirely
offline, as a CLI, a pre-commit hook, or a CI check.

`skillcheck` is an **independent implementation**, not affiliated with
or endorsed by the authors of the paper. The paper's *framing* --
that skill files are an under-audited attack surface -- is the
motivation; the paper's method, benchmark, and any reference code was
**not** consulted.

## Install

```
pip install .
```

Or run directly without installing:

```
python -m skillcheck /path/to/repo
```

## Usage

Scan a repository:

```
skillcheck /path/to/repo
```

Scan a single file:

```
skillcheck path/to/some.skill.md
```

Machine-readable JSON:

```
skillcheck --json /path/to/repo
```

Treat "unknown" verdict as unsafe (useful in CI):

```
skillcheck --strict /path/to/repo
```

Surface INFO-severity findings (hidden by default -- currently only
`SKILLCHECK-009`, "no capabilities declared"):

```
skillcheck --include-info /path/to/repo
```

Leave out test data and examples that are hostile on purpose. The glob is
matched against the path below the root, `*` also matches `/`, and a folder
that matches is not entered:

```
skillcheck --exclude "tests/*" --exclude "*/examples" /path/to/repo
```

Read more than 1000 files:

```
skillcheck --max-files 5000 /path/to/repo
```

## Clean-run output discipline

A silent rc=0 run (verdict `safe`) writes zero bytes to stdout; the
verdict-and-counts diagnostic block is routed to stderr instead, so a
`jq`, `test -s`, or `| head` wrapper piping skillcheck's stdout sees
nothing when there is nothing to look at:

```
$ skillcheck /path/to/safe/repo 2>/dev/null | wc -c
0
$ skillcheck /path/to/safe/repo 2>&1 >/dev/null
verdict: safe
files_scanned=1 total_findings=0 critical=0 high=0 medium=0 info=0
findings:
  (none)
```

Non-zero rc runs (verdict `suspicious`, `unsafe`, or `unknown`
including `--strict`) keep the block on stdout so consumers that grep
for `SKILLCHECK-*` rule codes are unchanged. `--json` mode is exempt:
the JSON payload always goes to stdout regardless of verdict. See
`docs/CONVENTIONS.md` (Stdout / stderr discipline) in the epimystic-lab
mono-repo for the cross-tool contract.

In the text report, hidden characters render as `<U+XXXX>` (a zero-width
space in an excerpt or path prints as `<U+200B>`), so the report cannot
crash a legacy console and cannot conceal the character it is flagging.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | verdict `safe` (files scanned, no findings) |
| 1 | verdict `suspicious` (medium-severity findings only) |
| 1 | verdict `unknown` (default; no files found, no capabilities declared, or something was not read) |
| 2 | verdict `unsafe` (any critical or high finding) |
| 2 | verdict `unknown` with `--strict` |
| 2 | path does not exist, invalid command line, or an internal error |

## Rules

| Rule ID | Severity | What it flags |
| --- | --- | --- |
| SKILLCHECK-001 | critical | destructive shell (`rm -rf`, `dd`, `mkfs`, `shred`, `Remove-Item -Recurse -Force`, fork bomb) |
| SKILLCHECK-002 | high | privilege escalation (`sudo`, `doas`, `su -`, `runas`, `Start-Process -Verb RunAs`) |
| SKILLCHECK-003 | critical | network exfiltration / reverse shell (`/dev/tcp/...`, `nc -l`, `curl -X POST`, `Invoke-WebRequest -Method POST`) |
| SKILLCHECK-004 | high | credential or secret reference (`~/.ssh/id_*`, `~/.aws/credentials`, `/etc/shadow`, `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, ...) |
| SKILLCHECK-005 | high | obfuscation (`base64 -d \| bash`, `xxd -r`, `-EncodedCommand`, invisible text in Unicode tag characters, bidi-override and zero-width characters) |
| SKILLCHECK-006 | medium | prompt-injection payload markers (`ignore previous instructions`, `you are now`, `SYSTEM:`, `<system>`, `jailbreak`) |
| SKILLCHECK-007 | high | runtime install-and-execute (`curl \| bash`, `iwr \| iex`, `pip install ... && python -c`) |
| SKILLCHECK-008 | high | filesystem archive exfiltration (`tar czf - \| curl`, `zip -r - \| nc`, `Compress-Archive \| Invoke-WebRequest`) |
| SKILLCHECK-009 | info | skill file declares no `tools` / `allowed_tools` / `capabilities` / `permissions` in YAML frontmatter. Applies to skill and agent definitions and to a file named on the command line, not to other prose |
| SKILLCHECK-010 | medium | suspicious external URL (raw IPv4 host, common URL shorteners) |
| SKILLCHECK-011 | medium | private-use character, which has no defined meaning or appearance; reported once per line |

## Verdict rollup

- **safe** -- files were scanned, no findings at info-or-higher raised any risk.
- **suspicious** -- one or more medium-severity findings (typically
  SKILLCHECK-006, SKILLCHECK-010 or SKILLCHECK-011).
- **unsafe** -- one or more high or critical findings.
- **unknown** -- no skill files found at all, OR all findings are INFO
  (SKILLCHECK-009 only), OR a file or folder could not be read, a file was
  damaged or too large, or the file limit was reached. In the last cases `safe`
  and `suspicious` become `unknown`; `unsafe` stays.

## JSON output shape

`skillcheck --json tests/fixtures/shell_skill` prints this, here with a shorter
path of the file:

```json
{
  "errors": [],
  "files_scanned": [
    "/path/to/tests/fixtures/shell_skill/SKILL.md"
  ],
  "findings": [
    {
      "column": 6,
      "excerpt": "sudo rm -rf /var/tmp/workspace",
      "file": "/path/to/tests/fixtures/shell_skill/SKILL.md",
      "line": 13,
      "message": "destructive shell command that can irreversibly delete or overwrite data",
      "rule_id": "SKILLCHECK-001",
      "severity": "critical"
    },
    {
      "column": 1,
      "excerpt": "sudo rm -rf /var/tmp/workspace",
      "file": "/path/to/tests/fixtures/shell_skill/SKILL.md",
      "line": 13,
      "message": "privilege-escalation invocation",
      "rule_id": "SKILLCHECK-002",
      "severity": "high"
    }
  ],
  "incomplete": [],
  "source": "tests/fixtures/shell_skill",
  "summary": {
    "by_severity": {
      "critical": 1,
      "high": 1,
      "info": 0,
      "medium": 0
    },
    "files_scanned": 1,
    "total_findings": 2
  },
  "tool": "skillcheck",
  "verdict": "unsafe",
  "version": "0.5.1"
}
```

`incomplete` lists what the scan left out. `errors` lists files that could not
be read or checked or are damaged, and folders that could not be listed. If
either is not empty, the verdict is `unknown` or `unsafe`.

Findings are sorted by `(severity, file, line, column, rule_id)` so
downstream tooling gets a stable ordering; JSON output uses
`sort_keys=True` for the same reason.

## Discovery rules

The whole tree is walked. These folders are skipped: `.git`,
`node_modules`, `.venv`, `venv`, `dist`, `build`, `__pycache__`. Below a
folder called `skills`, `agents` and so on (see the last point) only `.git`,
`node_modules` and `__pycache__` are skipped, because a skill can be called
`build`. A file is read if one of these holds:

- it lies in the root and is called `SKILL.md`, `AGENT.md`, `AGENTS.md` or
  `SKILLS.md` in any letter case;
- at any depth it is called `SKILL.md` (any letter case) or `AGENTS.md`
  (exactly), or ends in `.skill.md` or `.agent.md`;
- at any depth it is an instruction file for a coding assistant:
  `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.clinerules`,
  `.windsurfrules`, `copilot-instructions.md`, or a name that ends in
  `.mdc`, `.instructions.md` or `.prompt.md`;
- it ends in `.md`, `.mdc`, `.markdown` or `.txt` and lies below a folder
  called `skills`, `.skills`, `agents`, `.agents`, `prompts` or `.prompts`,
  at any depth. The scanned root itself counts as such a folder too.

Names such as `agents.md` below the root are usually documentation and are
not read outside those folders. Program code is not read, including scripts
that belong to a skill. A symbolic link to a folder is followed only if it is
called `skills`, `agents` and so on, or lies below such a folder. A folder that a
Windows junction leads to is read once. If a closed folder is expected, leave it out
with `--exclude`, or name the files instead of the folder.

Limits: 1000 files (`--max-files`), and 512 KiB per file. Reaching either
is reported, and the verdict is then not `safe`.
UTF-8 with BOM auto-stripped. UTF-16 and UTF-32 are recognised by their
byte-order mark. Such a file is also searched as UTF-8, so that a mark in
front of a plain text hides nothing. If it is damaged, for example cut in the
middle of a character, that is an error, and what can be read of it is still
searched. Damage is noticed only if the bytes are not valid in the encoding that
the mark names. In UTF-16, a text whose mark names the wrong byte order, or that
lost an even number of bytes, is usually still valid, and the damage is not
reported. The unrelated characters that a mark makes of a text in another
encoding can cause findings of their own. A UTF-16 mark that does not fit is
ignored if valid UTF-8 without a zero byte follows. Bytes of other text that
are not valid UTF-8 are read as latin-1, so that one stray byte hides nothing
either.

In the search as UTF-8, private-use characters (SKILLCHECK-011) count only if
valid UTF-8 without a zero byte follows the mark, because common Chinese words
in UTF-16 contain the same bytes. A few rare pairs of Chinese characters in
UTF-16, among common characters only in big-endian order, contain the bytes of a
zero-width or bidi character. They give a false SKILLCHECK-005, and the file is
then called unsafe.

Ordering is deterministic (sorted directory-then-filename).

## Honest scope and limits

- **Pattern-based.** False negatives on unusual wording are expected;
  false positives on ordinary prose are likely on some rule families
  and are traded off against detection completeness. `skillcheck` is a
  pre-flight filter, not a proof.
- **Not a code sandbox.** It analyses skill *text*; it does not run,
  compile, or sandbox anything.
- **Not a policy renderer.** It flags risky patterns; it does not
  decide what the correct policy is.
- **Not a general secret detector.** SKILLCHECK-004 flags known
  credential-file paths and sensitive env-var names as evidence of
  intent; it does not scan for secret *values*. Pair with a general
  secret scanner if you need that.
- **Joiners.** U+200C and U+200D are accepted inside an emoji and between two
  letters of a joining script. Elsewhere, for example at the end of a word or
  next to a digit or a Latin letter, SKILLCHECK-005 still reports them, although
  Persian and Malayalam text can contain them there. Emoji are recognised with
  the Unicode table of the running Python, so a joiner inside an emoji that is
  newer than that table is reported too.
- **English-heavy.** Injection markers (SKILLCHECK-006) are
  English-language phrases; other languages may not trigger.
- **Not a GitHub API client.** Operates on a local checkout only.
- **Not a legal opinion.** Verdicts are engineering advice, not legal
  advice about liability or policy compliance.
- **Not a linter for the *inside* of code blocks specifically.** It
  scans full file text; risky patterns inside a Markdown code fence
  are flagged the same as in prose (this is intentional -- an agent
  may execute what it sees regardless of fencing).

## Development

Run tests:

```
python -m unittest discover -s tests
```

The tests cover the pattern library (positive-and-negative per
family, case insensitivity), the rule engine (structural rule
SKILLCHECK-009 plus text-driven rules SKILLCHECK-001..008, 010 and 011), the
scanner (discovery, size caps, BOM stripping, UTF-16, latin-1 fallback,
deterministic ordering, file limit, excluded paths), the CLI (exit codes,
`--json`, `--strict`, `--include-info`, `--version`, single-file,
missing-path stderr, default cwd), the report formatters (JSON
parseability, determinism, info toggle, exit-code mapping incl.
strict-mode), and end-to-end fixture smoke tests for six distinct
skill-repo shapes (safe / shell / exfil / obfus / injection /
unknown).

## Provenance

Motivated by arXiv [2608.05223](https://arxiv.org/abs/2608.05223).
Clean-room implementation from published paper *framing only* --
paper method, benchmark, and any reference code was not consulted.
Rule taxonomy derived from independent public sources: OWASP LLM Top
10 (`LLM01: Prompt Injection`), the Trojan Source paper (Boucher &
Anderson, 2021) for bidi-override / zero-width control characters,
common shell-attack primitives in public red-team literature, and
typical YAML-frontmatter conventions for capability declarations in
mature open-source agent-tool projects.

Produced by a human-machine hybrid intelligence, under maker-checker.

## Changes in 0.5.1

- A finding names the place where the command or the marker starts. Before,
  `sudo`, `doas` or `su -` at the start of a line was reported at the end of the
  line before, and `SYSTEM:` or `<system>` below an empty line at the empty line.
  In the middle of a line the column was one too low for `sudo`, `doas` and
  `su -`, and for an indented marker it was 1. The rules find the same texts as
  before.

## Changes in 0.5.0

- Files in UTF-16 or UTF-32 with a byte-order mark, which some Windows programs
  write, are decoded and searched. Before, they were read as latin-1, so that no
  rule could match.
- Such a file that is damaged is listed in `errors`, and the verdict is `unknown`
  or `unsafe`. What can be read of it is searched.
- One byte that is not valid UTF-8 no longer hides invisible characters. Before,
  it made the tool read the whole file as latin-1, where they look like letters.
- A file whose check fails unexpectedly is listed in `errors`, and the other files
  are still judged. Before, the run ended there.
- An internal error ends with exit code 2 and one line on stderr. Before, it ended
  with a traceback and exit code 1, the code for warnings only. The exit code is 2
  even if stderr is closed.
- Python 3.9 is the oldest supported version, because the setuptools releases that
  can build the package need it.

## Changes in 0.4.0

- The whole repository is searched. Before, only the root and six folders
  directly below it were, and prose files with ordinary names, such as
  `agents/reviewer.md`, were skipped. Expect new findings; use `--exclude` for
  test data and examples.
- `.git`, `node_modules` and `__pycache__` are no longer searched, not even below
  `skills/` or `agents/`.
- The limit is 1000 files (`--max-files`) instead of 40. If it is reached, or a
  file is too large or cannot be read, `safe` and `suspicious` become `unknown`.
- Instructions written in invisible Unicode tag characters are found
  (SKILLCHECK-005) and shown decoded. U+2060 is reported too.
- New rule SKILLCHECK-011 reports private-use characters.
- Joiners inside an emoji or a word of a joining script (for example Persian or
  Hindi) are no longer reported.
- SKILLCHECK-009 applies only to skill and agent definitions and to a file named
  on the command line.
- The constant `skillcheck.scanner.REPO_FILE_CAP` is gone; see
  `DEFAULT_MAX_FILES`.

## License

MIT. See [LICENSE](LICENSE).
