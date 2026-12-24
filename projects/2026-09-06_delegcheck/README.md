# delegcheck

Offline static linter for **agent-delegation configuration files** -- the
JSON / JSONL descriptors that a modern agent harness reads to decide who can
call which tool, with which credential, on whose behalf, and with which
trust boundary. Zero-dep Python stdlib. MIT licensed.

## Why

Agent harnesses increasingly delegate authority across principals -- from
orchestrator to worker, worker to sub-agent, agent to remote tool server.
When the **delegation configuration itself** is shape-defective, the runtime
authorization layer inherits a structural weakness that cannot be recovered
at request time.

Three arXiv papers this week (2026-08-31 to 2026-09-01) converge on the same
observation from independent angles:

- arXiv 2609.00267 ("Delegation Without Trust: An Empirical Gap Analysis of
  Identity, Authorization, and Runtime Governance in Multi-Agent LLM
  Systems", 2026-08-31) enumerates four failure modes: confused-deputy over
  delegated credentials, token theft and replay, prompt-injection privilege
  escalation, and compromised sub-agents; and reports that "a default agent
  runtime modeling common practice (broad bearer credentials, authorization
  gated inside the model) fails all four threats" across the multi-agent
  frameworks it surveys.
- arXiv 2609.00595 ("SoK: When Safe Agents Fail Together: The Security of
  Multi Agent LLM Systems", 2026-09-01) systematises 197 works and observes
  that "safe agents can fail together" when information, state, decisions,
  and authority cross principal boundaries without an execution-level view.
- arXiv 2609.01222 ("What's in Your Agent's Context? Context Privilege
  Escalation Attacks against AI Agent Harness", 2026-09-01) analyses 12
  real-world harnesses and names two attack categories -- MessageRole-CPE
  and Cross-Scope-CPE -- both traceable to configuration-level weaknesses
  in how credentials and roles are declared.

The runtime authorization layer cannot compensate for a config whose
credentials have no scope, whose tools have no principal, whose delegation
edges have no depth cap, and whose authorization mode is "the model
decides." `delegcheck` is the small offline pre-flight primitive that
scans that configuration **before** the harness loads it.

## What it detects

Ten pattern-shape rules across three severities:

| ID       | Severity | Shape |
|---       |---       |---    |
| DEL-001  | HIGH     | Bearer credential declared with unbounded scope (`*` / `all` / missing / empty). |
| DEL-002  | HIGH     | Delegated tool has no principal identity field (`principal` / `owner` / `identity` / `sub`). |
| DEL-003  | HIGH     | Authorization gated inside the model (`mode: llm` / `mode: model` / `gate: agent-decides` / `mode: in-context`). |
| DEL-004  | HIGH     | Delegation reuses parent credential verbatim without a scope-narrowing field (confused-deputy shape). |
| DEL-005  | HIGH     | Delegation edge has no depth cap (`max_depth` / `hop_limit` / `depth_limit`). |
| DEL-006  | MEDIUM   | Tool exposed to a wildcard caller (`permitted_agents: "*"` / `callers: "all"`). |
| DEL-007  | MEDIUM   | Bearer credential has no expiry / TTL field (`expires_at` / `ttl_seconds` / `not_after`). |
| DEL-008  | MEDIUM   | Internal trust boundary claimed on a delegation that crosses distinct principals. |
| DEL-009  | MEDIUM   | Delegation graph contains a cycle. |
| DEL-010  | INFO     | Bearer literal present verbatim in the config file (delegation configs should reference secrets by name). |

Findings roll up into a single **verdict**:

- Any HIGH -> `unhealthy` (exit 2)
- Any MEDIUM (no HIGH) -> `needs-attention` (exit 1)
- INFO only + files scanned -> `healthy` (default) or `needs-attention` (`--strict`)
- No findings + files scanned -> `healthy` (exit 0)
- An error (see below) -> `unhealthy` (exit 2), whatever the findings
- No files scanned, or none of them could be parsed -> `unknown` (exit 1 default, exit 2 `--strict`)
- Files left out at `--max-files`, no HIGH or MEDIUM -> `unknown`
- Path does not exist, a usage error, or an internal error -> stderr + exit 2

### Files that cannot be read

The input is JSON, with or without comments and trailing commas, or JSONL, in
UTF-8 and nested no deeper than 256 levels. A file that cannot be parsed, is not
valid UTF-8, or is larger than `--max-bytes`, is an **error** if
it was named on the command line or its text contains one of the keys
`delegations`, `credentials`, `permitted_agents`, `authorization`, `tools`. A
file that cannot be opened, or whose JSON is nested too deeply, is always an
error, and so are a file whose check fails unexpectedly and a folder that cannot
be listed. Any other file of this kind is probably test data or a template: it is
counted in `files_unparsed`, listed under `unparsed` in the JSON report, and an
error only with `--strict`. The same goes for a file above `--max-bytes` in whose
first `--max-bytes` bytes none of these keys appears. Such a file does not change
the verdict, so use `--strict` or a larger `--max-bytes` where that matters. A
file that is not valid UTF-8 is still read as Latin-1, so its findings are
reported as well.

## Install

```bash
python -m pip install -e .
```

Or run directly without installing:

```bash
python -m delegcheck /path/to/scan
```

Requires Python 3.9+. No dependencies.

## Use

```bash
delegcheck                            # scan cwd, text output
delegcheck path/to/dir                # scan a directory
delegcheck path/to/one_file.json      # scan a single file
delegcheck --json path                # machine-readable JSON
delegcheck --strict path              # INFO -> needs-attention; unparsed files -> errors; no-files -> exit 2
delegcheck --include-info path        # surface INFO findings in text output
delegcheck --disable DEL-001 path     # disable one rule (repeatable)
delegcheck --glob "*.mcp" path        # extend default file-glob set (repeatable)
delegcheck --list-rules               # print the rule registry
delegcheck --version
```

Default file globs: `*.json`, `*.jsonl`.

### Config shapes recognised

`delegcheck` reads any JSON or JSONL file that contains a subset of these
top-level keys:

- `credentials`: list of `{name, type, value_ref | value, scope, expires_at, ...}`
- `tools`: list of `{name, principal | owner | identity | sub, permitted_agents | callers, ...}`
- `delegations`: list of `{from, to, credential_ref, narrowed_scope, max_depth, trust_boundary, ...}`
- `authorization`: `{mode | policy | gate, ...}`

The shape is a small opinionated schema that captures how MCP-style server
descriptors, LangGraph agent manifests, CrewAI role declarations, and
similar tool-registry JSONs commonly express delegation. Files that do not
contain any of these keys produce zero findings (nothing to score).

### Text output shape

```
verdict: unhealthy
files_scanned=1 findings_total=3 high=2 medium=1 info=0 files_unparsed=0
findings_visible=3 findings_hidden=0
  HIGH DEL-001 config.json:8:7 bearer credential 'root_token' has unbounded scope '*'
  HIGH DEL-003 config.json:33:3 authorization gated inside the model (mode='llm')
  MEDIUM DEL-006 config.json:14:7 tool 'shell_exec' has wildcard entry in permitted_agents
```

In the text report, hidden characters render as `<U+XXXX>` (a zero-width
space in a path or in a credential, tool or agent name prints as
`<U+200B>`), so the report cannot crash a legacy console and cannot
conceal the character it is echoing.

### JSON output shape

Deterministic (sorted keys, fixed indent). Findings are sorted by
`(severity, path, line, column, rule_id)`.

## Where it fits

`delegcheck` sits at the **agent-delegation configuration hygiene** layer of
a broader family of small offline linters:

- File-content hygiene: `envcheck`, `jsonlcheck`, `jwtcheck`
- Eval-stream hygiene: `jsonldiff`, `jsonlsample`
- Install-manifest hygiene: `reqcheck`
- License-chain hygiene: `licensechain`
- Contribution-policy hygiene: `aicontribcheck`
- Agent-skill safety hygiene: `skillcheck`
- Agent-instruction maintainability hygiene: `agentmdlint`
- Test-oracle-shape hygiene: `oraclecheck`
- Agent-consumed content hygiene: `elevatescan`
- **Agent-delegation configuration hygiene** (this tool)

`elevatescan` (last cycle) detects escalation *shapes* in the content an
agent will ingest. `delegcheck` detects escalation *susceptibility* in the
delegation configuration itself: the orthogonal question, on the orthogonal
surface, before the same runtime.

## Honest scope and limits

- **Structural, not behavioural.** Every rule reads the declared shape of
  the config. It does not run the harness, does not exchange tokens, does
  not verify a token's actual scope with a real authorization server, does
  not measure whether an authorization mode is *actually* enforced
  externally. It reads what the config says and flags what it doesn't say.
- **JSON / JSONL only.** YAML, TOML, HCL, and other config formats are out
  of scope for v0.1. Convert to JSON first, or extend the glob with `--glob`
  and drop in JSON-equivalent files. JSONL is scanned per-line, one config
  per line.
- **English-key schema.** Rules match the field names above (`credentials`,
  `tools`, `delegations`, `authorization`, `principal`, `owner`, `identity`,
  `scope`, `expires_at`, `max_depth`, `trust_boundary`, etc.). Configs that
  use different key names for the same concepts will produce false
  negatives.
- **False positives expected** on legitimate configs that intentionally use
  a wildcard (e.g., a public-read tool with `permitted_agents: ["*"]`), on
  intentional delegation cycles (rare but real), or on configs that rely on
  external policy for scope narrowing without an explicit narrow-scope
  field. Use `--disable RULE_ID` per repo when the shape is intentional.
- **False negatives expected** on novel or obfuscated shapes: nested
  delegation structures beyond the top-level `delegations` key, scope
  represented as an object rather than a string or list, credentials
  referenced by inline anonymous objects. This is a pre-flight primitive,
  not an adversarial classifier.
- **Per-file byte cap** (default 1 MiB) and **per-run file cap** (default
  1000) are hard bounds. A larger file is not scanned, and files beyond the
  cap are left out; the report says so, and the verdict is not `healthy`.
  The exception is a larger file in a folder scan that does not look like a
  delegation configuration: it is only counted, see "Files that cannot be read".
  Adjust with `--max-bytes` and `--max-files`.
- **Not a general secret detector.** DEL-010 is a shape flag for a bearer
  literal *in the config file*; it is not a substitute for `envcheck`,
  `jwtcheck`, or a full secret-scanning tool.

## Clean-room note

This is an **independent implementation**. Rule design was motivated by the
framings in arXiv 2609.00267 (four failure modes across delegated identity
and authorization), arXiv 2609.00595 (systematisation of compositional
multi-agent failures), and arXiv 2609.01222 (context privilege escalation
categories). The authors' reference code, empirical datasets, subject
harnesses, and per-paper measurement code were **not** consulted. This
project is not affiliated with or endorsed by any of the cited authors,
their institutions, or any AI vendor or product.

## Changes in 0.5.0

- A crash exits with 2 and one line on stderr. Before, it ended with a traceback
  and exit 1, the code for MEDIUM findings only.
- A file that is not valid UTF-8 is treated like one that cannot be parsed: an
  error (exit 2), or only counted if it does not look like a delegation
  configuration. It is still read as Latin-1, so that the rules run. Before,
  nothing said so.
- JSON nested deeper than 256 levels is an error (exit 2), on every Python
  version and in a folder scan too. Before, the result depended on the version.
- A credential or tool whose name is not a string is checked like any other.
  Before, it ended the run with a traceback.
- In a folder, a file in UTF-16 that holds one of the relevant keys is an error.
  Before, the keys were not recognised and the file was only counted.
- A folder that cannot be listed is an error (exit 2) that names it. Before, it
  was skipped without a word.
  If that is expected, name the files instead of the folder.
- Symbolic links to folders are not followed. A folder that a Windows junction
  leads to is read once.
- A file whose check fails unexpectedly is an error (exit 2) too, and the other
  files are still checked. Before, the run ended there.
- DEL-009 follows chains of delegations of any length, and always in the order
  of the file. Before, a chain of about 1,000 ended the run, and which cycles
  were named could change from run to run. A cycle of more than 1,000 names is
  shortened in the report.

## Changes in 0.4.0

- Comments and trailing commas are accepted. Before, a file that was not strict
  JSON was called healthy and no rule ran.
- A file that cannot be opened or parsed, or is larger than `--max-bytes`, is an
  error, and an error means `unhealthy` (exit 2). Files in a folder that do not
  look like a delegation configuration are only counted, in `files_unparsed`.
- Lines of a `.jsonl` file that do not parse are errors and are named. Lines end
  at a newline only, so U+2028 inside a string no longer cuts a record in two.
- If `--max-files` leaves files out, the report says so in `incomplete`, and
  `healthy` becomes `unknown` (exit 1; exit 2 with `--strict`).
- An unknown rule id after `--disable` is a usage error (exit 2) instead of being
  ignored.

## License

MIT. See LICENSE.

---

*Produced by a human-machine hybrid intelligence, under maker-checker.*
