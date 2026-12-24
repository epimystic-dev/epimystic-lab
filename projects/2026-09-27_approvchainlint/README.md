# approvchainlint

Offline static linter for agent-tool approval configuration files.

Zero dependencies, pure Python standard library. Python 3.10+.

## The problem

An approval record binds a human decision to a command or tool call.
The workflow that call activates can exercise transitive effects the
record does not disclose: package hooks, MCP network authority,
filesystem writes.

arXiv 2609.28586 (Zhang et al., "Agent Approval Laundering: Transitive
Effects Beyond the Approved Invocation", submitted 2026-09-23)
formalises closure-bound approval over six effect classes (subprocess,
network, filesystem-write, eval, persistent-state, external-hook) and
proves an information-limit result: identical policy-visible fields can
require different effect-specific decisions, so record-only policies
cannot guarantee closure.

Reinforcing signal from the same week's Hacker News:

- HN 49852101, "AI: Who Still Uses Permissions?" - documented user
  frustration driving sticky-approval / auto-approve patterns.
- HN 49830471, a "Show HN" for a tooling gateway that manages agent
  tool-call approvals on the user's behalf - middleware that approves
  for the user, the very laundering pattern the paper names.

`approvchainlint` reads a coding-agent `settings.json` with a
`permissions` block, an MCP `mcp.json` file, or a generic agent-tool
descriptor and reports twelve shape defects that enable approval
laundering.

This is an independent implementation. It is not affiliated with or
endorsed by the authors of arXiv 2609.28586.

## Install and run

    git clone <this repo>
    cd projects/2026-09-27_approvchainlint
    python -m approvchainlint examples/healthy_config.json    # rc 0
    python -m approvchainlint examples/weak_config.json       # rc 2

No install step is required to run it - it is standard-library only.
To install it as a command:

    python -m pip install -e .
    approvchainlint settings.json

### Usage

    python -m approvchainlint [PATH ...] [options]

`PATH` may be a `.json` file or a directory. When it is a directory
the walker matches these file names by default: `settings.json`,
`.mcp.json`, `mcp.json`, `tools.json`, `agent-tools.json`,
`permissions.json`. Comments and trailing commas are accepted.

| Flag | Effect |
|---|---|
| `--json` | Emit the structured report on stdout instead of text |
| `--strict` | Show INFO findings and escalate them to unhealthy; an unknown verdict becomes rc 2 |
| `--include-info` | Show INFO findings (hidden without this or `--strict`) |
| `--disable CODE` | Turn off one rule; repeatable |
| `--list-rules` | Print the rule registry and exit 0 |
| `--max-files N` | Upper bound on files scanned (default 5000); files left out are reported |
| `--max-bytes N` | Per-file byte cap (default 5 MiB); a larger file is an error |
| `--version` | Print the version and exit 0 |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | `healthy` - no findings at or above the active severity filter |
| 1 | `needs-attention` - MEDIUM findings only (or INFO under `--include-info`) |
| 1 | `unknown` - no matching file, no file that holds anything to judge (see below), or `--max-files` left files out; with `--strict` this is `unhealthy` |
| 2 | `unhealthy` - at least one HIGH finding, INFO under `--strict`, a path that does not exist, a named file whose JSON is not an object, a folder that cannot be listed, a file above `--max-bytes`, text that is not valid UTF-8, JSON nested deeper than 256 levels, any other read/parse error, or a rule or file whose check crashed |
| 2 | A usage error, or an internal error: the run did not finish, and stderr says so in one line |

### Files with nothing to judge

A file has something to judge if it holds one of these:

- `permissions` with a list of texts under `allow`, `ask` or `deny`, or with a
  `defaultMode`
- `mcpServers` with a server that is an object
- `tools` or `approvals` as a list with an object in it
- `startup_approvals`, `pre_approved_tools`, `initial_permissions` or `defaultAllow`
  as a list with a text or an object in it

A file whose blocks are all empty, such as `{"permissions": {}}` or `{"tools": []}`,
counts too: nothing can be wrong in it. If no file that was read holds any of them,
no rule had anything to judge, and the verdict is `unknown`. This happens with a
mistyped key such as `permission`, and in a folder whose `settings.json` has only
editor settings. The report says so on stderr:

```
$ approvchainlint typo.json
approvchainlint: files=1 high=0 medium=0 info=0 errors=0
approvchainlint: nothing was checked: no file that was read holds permissions, approvals, tools or MCP servers that the rules judge
approvchainlint: verdict=unknown
```

One file with something to judge is enough for a verdict. The other files are only
counted, in `files_unrecognised` in the JSON report. A file whose JSON is not an
object is an error if it was named on the command line; in a folder scan it counts
as a file with nothing to judge.

### Output

Findings go to **stdout**; summary lines, errors, and the verdict go
to **stderr**, so `python -m approvchainlint --json p.json | jq` is
safe.

In the text report, hidden characters render as `<U+XXXX>` (a zero-width
space in a path, tool name, or snippet prints as `<U+200B>`), so the report
cannot crash a legacy console and cannot conceal the character.

## Rules

| ID | Severity | What it flags |
|---|---|---|
| AC-001 | HIGH   | Wildcard-scoped subprocess/shell/eval pre-approval, or `defaultMode` set to `acceptEdits` / `bypassPermissions` / `auto` |
| AC-002 | HIGH   | Sticky, auto-approved, or unbounded-TTL approval entry (sticky/auto_approve/remember/permanent/remember_approval/always_allow true; ttl_seconds >= 3600; or no ttl on a HIGH-effect entry) |
| AC-003 | HIGH   | Approval scope is broader than the tool's declared surface (wildcard args against a fixed command/path, or wildcard host against a specific `network_hosts` list) |
| AC-004 | HIGH   | Delegator tool declares child tools (`delegates_to` / `child_tools` / `subagents` / `spawns` / `invokes_tools` / `sub_agents` / `dispatches_to`) without a `require_child_approval` / `record_transitive_effects` / `bind_child_approvals` binding |
| AC-005 | HIGH   | Network-capable tool (or MCP server with a curl/wget/http/pip/npm/npx command) with no `allowlist_hosts` / `allow_hosts` / `hosts_allowlist` / `allowed_urls` / `host_allowlist` |
| AC-006 | MEDIUM | Approval entry is a bare tool name with no argument scope (matches `^[A-Za-z_][A-Za-z0-9_]*$`) |
| AC-007 | MEDIUM | Tool labeled `read_only` / `type: read` / `mode: read` declares subprocess / shell / exec / eval / filesystem_write / write / network / net / http / fetch / run / execute capabilities |
| AC-008 | MEDIUM | Duplicate approval keys with divergent policy fields (same tool name in `approvals[]` with different ttl_seconds / sticky / require_approval, or identical scopes in `permissions.allow`) |
| AC-009 | MEDIUM | Post-approval install-hook capability (`on_load` / `on_activate` / `preinstall` / `postinstall` / `setup_hook` / `startup_command` / `boot_command` / `init_command`) without its own gate in `approvals[]` / `permissions.allow` |
| AC-010 | INFO   | Delegator tool has no `audit_log` / `trace` / `record_effects` / `log_transitive` field, so transitive effects will not be recorded (hidden by default; visible with `--include-info` or `--strict`) |
| AC-011 | INFO   | Tool has an approval-shape field but no `effects` / `capabilities` enumerating any of the six paper effect classes (hidden by default; visible with `--include-info` or `--strict`) |
| AC-012 | INFO   | Pre-approved HIGH-effect tool listed at session start via `startup_approvals` / `pre_approved_tools` / `initial_permissions` / `defaultAllow` (hidden by default; visible with `--include-info` or `--strict`) |

Split: **5 HIGH, 4 MEDIUM, 3 INFO**.

## What this tool does NOT do

- It does not execute anything it reads.
- It does not open a network connection.
- It does not evaluate whether an approval decision was correct - only
  whether the record shape is one that can hide transitive effects.
- It does not detect malicious *runtime* behaviour.
- It does not replace a policy engine, a signed approval log, or a
  human review.

A linter reports shapes. It cannot detect an attack, and a clean run
is not a safety certificate. Treat it as a pre-flight primitive: a
config that survives this pass has cleared the twelve shape defects
the rules encode, not "safe."

## Design notes

- **Zero dependencies.** Stdlib only, tested on Python 3.10+.
- **Deterministic output.** Findings are sorted by
  `(file, line, column, rule_id, property_path)` so the same input
  always produces the same output.
- **JSON path anchoring.** Findings carry a JSON property path
  (`permissions.allow[0]`, `tools.<name>.delegates_to`) as the primary
  anchor, plus a best-effort text line and column.
- **Diagnostics on stderr.** All summary and error text goes to stderr,
  so `--json ... | jq` and shell redirects behave.
- **No claim of completeness.** The rules cover well-documented shapes
  named in the paper's abstract and in schema documentation. Novel
  approval-chain patterns can bypass any rule the tool ships with.

## Test suite

    python -m unittest discover -s tests

## Provenance

Rules are derived from the public abstract of arXiv 2609.28586 and
from standard tool-config schema documentation (the coding-agent
`permissions` block convention, the Model Context Protocol `mcp.json`
shape, generic agent-tool descriptor conventions). No reference
implementation of an approval-chain linter was read, vendored, or
mirrored. The tool is an independent implementation and is not
affiliated with or endorsed by any tool vendor, registry, or research
group, including the authors of arXiv 2609.28586.

## Changes in 0.3.1

- If no file that was read holds anything to judge, the verdict is `unknown`
  (exit 1), or `unhealthy` (exit 2) with `--strict`, and the report says why.
  Before, it was `healthy`, for example after a mistyped key. A CI job that scans a
  folder without an approval configuration on purpose has to allow exit 1.
- A named file whose JSON is not an object is an error (exit 2). Before, it was
  called healthy.
- `--strict` shows the INFO findings, which decide the verdict there. Before, the
  run failed without naming them.
- The JSON report has a new key `files_unrecognised`: how many files were read but
  hold nothing to judge.

## Changes in 0.3.0

- A crash exits with 2 and one line on stderr. Before, it ended with a traceback
  and exit 1, the code for MEDIUM findings only.
- A crash inside one rule is an error (exit 2) that names the rule, and the other
  rules still run. Before, it was an INFO finding, hidden by default, and the file
  could be called healthy. In Python, `rules.run_all()` now returns the findings and
  the errors, as two lists.
- A `ttl_seconds` too large for a float, such as `1e999`, is reported by AC-002.
  Before, it made that rule crash.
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
- Comments and trailing commas are accepted, so a commented
  `.vscode/settings.json` no longer fails the check.

## License

MIT.

---

*Produced by a human-machine hybrid intelligence, under maker-checker.*
