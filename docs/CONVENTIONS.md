# CLI conventions for the epimystic-lab hygiene linters

The lab's hygiene linters share a shape by design: offline, stdlib-only, exit codes
meaningful in CI, structured output on request. This page documents what CI consumers
can rely on **today**, evidence-gathered from every published tool on 2026-08-11, and
names the divergences that a future convergence pass will close.

Tools in scope: `jsonlcheck`, `envcheck`, `jwtcheck`, `reqcheck`, `licensechain`,
`aicontribcheck`, `skillcheck`, `agentmdlint`, `oraclecheck`, `elevatescan`,
`delegcheck`, `mcpservercheck`, `nbshape`, `sarifcheck`, `pjhookcheck`,
`approvchainlint`, `mcptoolcheck`, `agentmemcheck`, `devcontainercheck`,
`renovatelint`, `replacecheck`. `seedline` is a library (no CLI); `jsonldiff`
and `jsonlsample` are data-transformation tools rather than linters and follow
only the invocation and stdout/stderr rules below.

## Invocation

Every linter is invokable as `python -m <tool>`, with `argparse`-style flags. The
`--help` flag returns exit code `0`. Unknown flags return exit code `2` via argparse.
In a linter with `--disable` or `--only`, an unknown rule id is a usage error too
(exit code `2`): a mistyped id must not change what is checked without notice.

    python -m jsonlcheck --help          # rc=0
    python -m jsonlcheck --nope           # rc=2 (argparse: unrecognized arguments)

With `python -m`, Python looks for modules in the current folder first, so a file there
such as `json.py` would run in place of the module of that name in the standard library.
In a folder that you do not trust, use the installed command (`skillcheck .`) or, from
Python 3.11 on, `python -P -m <tool>`.

## Exit codes

### The one invariant every tool upholds

`rc == 0` iff the input was clean (no findings surfaced under the tool's default
severity filter). `rc != 0` iff the tool has something the CI job should notice -
findings, unreadable input, or an internal error. A CI script that only cares
"did anything worth attention happen" can rely on `test $? -eq 0` uniformly across
all twenty-one tools. An internal error ends with exit code `2` and one line on
stderr (`<tool>: internal error: ...`), because `1` means warnings only in most tools.

There are two exceptions. `jsonlcheck` ends with `0` if it has only warnings. It has one
warning, `no-final-newline`: the file does not end with a newline. `aicontribcheck` ends
with `0` if its verdict is `allowed`, also when it lists warnings.

INFO findings do not count here. Without `--strict` they leave the code at `0` in the
fourteen tools with a `healthy` verdict, also where the JSON report lists them. Only in
`pjhookcheck` and `approvchainlint` does `--include-info` make it `1`.

Evidence (rows 1-7 run 2026-08-11; rows 8-9 run 2026-09-02; row 10 run 2026-09-04; row 11 run 2026-09-11; row 12 run 2026-09-16; rows 13-14 run 2026-09-19; rows 15 and 21 run 2026-12-24; row 16 run 2026-10-31; row 17 run 2026-11-03; row 18 run 2026-11-04; row 19 run 2026-11-05; row 20 run 2026-11-07):

| Tool           | Clean input command                                       | Findings command                                        | Clean rc | Findings rc |
|----------------|-----------------------------------------------------------|---------------------------------------------------------|----------|-------------|
| jsonlcheck     | `echo '{"a": 1}' \| python -m jsonlcheck -`               | `echo 'not json' \| python -m jsonlcheck -`             | 0        | 1           |
| envcheck       | `python -m envcheck examples/template.env examples/template.env` | `python -m envcheck examples/template.env examples/local.env` | 0 | 1     |
| jwtcheck       | `python -m jwtcheck examples/ok.env`                      | `python -m jwtcheck examples/bad.env`                   | 0        | 2           |
| reqcheck       | `python -m reqcheck examples/ok.txt`                      | `python -m reqcheck examples/bad.txt`                   | 0        | 2           |
| licensechain   | `python -m licensechain examples/ok_chain.json`           | `python -m licensechain examples/bad_chain.json`        | 0        | 2           |
| aicontribcheck | `python -m aicontribcheck <repo-with-empty-CONTRIBUTING>` | `python -m aicontribcheck <repo-with-ban-policy>`       | 1        | 2           |
| skillcheck     | `python -m skillcheck <safe-skill-repo>`                  | `python -m skillcheck <repo-with-unsafe-skill>`         | 1*       | 2           |
| agentmdlint    | `python -m agentmdlint examples/healthy_AGENTS.md`        | `python -m agentmdlint examples/unhealthy_AGENTS.md`    | 0        | 2           |
| oraclecheck    | `python -m oraclecheck examples/healthy_test.py`          | `python -m oraclecheck examples/unhealthy_test.py`      | 0        | 2           |
| elevatescan    | `python -m elevatescan examples/healthy_notes.md`         | `python -m elevatescan examples/malicious_notes.md`     | 0        | 2           |
| delegcheck     | `python -m delegcheck examples/healthy_delegation.json`   | `python -m delegcheck examples/weak_delegation.json`    | 0        | 2           |
| mcpservercheck | `python -m mcpservercheck examples/healthy_mcp.json`      | `python -m mcpservercheck examples/weak_mcp.json`       | 0        | 2           |
| nbshape        | `python -m nbshape examples/healthy_notebook.ipynb`       | `python -m nbshape examples/weak_notebook.ipynb`        | 0        | 2           |
| sarifcheck     | `python -m sarifcheck examples/healthy_results.sarif`     | `python -m sarifcheck examples/weak_results.sarif`      | 0        | 2           |
| pjhookcheck    | `python -m pjhookcheck examples/healthy_package.json`     | `python examples/render_weak.py \| python -m pjhookcheck -` | 0     | 2           |
| approvchainlint| `python -m approvchainlint examples/healthy_config.json`  | `python -m approvchainlint examples/weak_config.json`   | 0        | 2           |
| mcptoolcheck   | `python -m mcptoolcheck examples/healthy_tooldesc.json`   | `python -m mcptoolcheck examples/weak_tooldesc.json`    | 0        | 2           |
| agentmemcheck  | `python -m agentmemcheck examples/healthy_memstore.json`  | `python -m agentmemcheck examples/weak_memstore.json`   | 0        | 2           |
| devcontainercheck | `python -m devcontainercheck examples/healthy_devcontainer.json` | `python -m devcontainercheck examples/weak_devcontainer.json` | 0  | 2           |
| renovatelint   | `python -m renovatelint examples/healthy_renovate.json`   | `python -m renovatelint examples/weak_renovate.json`    | 0        | 2           |
| replacecheck   | `python -m replacecheck get_user fetch_user examples/healthy_tree` | `python -m replacecheck get_user fetch_user examples/weak_tree` | 0 | 2 |

*`aicontribcheck` and `skillcheck` return `1` on a "clean" run against most inputs
because their exit codes encode a *verdict* (allowed / unknown / banned or
safe / unknown / unsafe) rather than a finding count - a caller wanting a strict
`0` requires an explicit allowed/safe verdict from the tool. This is a deliberate
verdict-based encoding, not a divergence to fix.

The last fourteen rows also encode a verdict rollup (`healthy` / `needs-attention` /
`unhealthy`), but the rollup is derived from severity so their clean-input rc is
`0`. See the Convention B entry below for the shared severity mapping.

Each row's "Findings command" is additionally locked by `tests/test_shared_contract.py`
inside the tool: help returns rc 0, the clean command returns rc 0 (with the
`aicontribcheck` / `skillcheck` verdict caveat), and the findings command returns
non-zero. All twenty-one tests further assert a tool-specific anchor beyond bare rc so
a false-pass from an unrelated non-zero rc (a missing `__main__.py`, an argparse
rejection of an unknown flag) cannot pass by accident. Twenty anchor a
tool-specific rule code on stdout; `jsonlcheck` anchors the offending filename
on stderr (its stdout is empty on the findings run so the stderr diagnostic is
the shape available to lock):

| Tool           | Anchor assertion in findings run                         |
|----------------|----------------------------------------------------------|
| envcheck       | `D001` on stdout                                         |
| jwtcheck       | `JWT-A001` on stdout                                     |
| reqcheck       | `REQ-A005` on stdout                                     |
| licensechain   | `LIC-009` on stdout                                      |
| aicontribcheck | `AICONTRIB-001` on stdout                                |
| skillcheck     | `SKILLCHECK-001` on stdout                               |
| agentmdlint    | `AGENTMD-008` on stdout                                  |
| oraclecheck    | `ORACLE-001` on stdout                                   |
| elevatescan    | `ESC-001` on stdout                                      |
| delegcheck     | `DEL-001` on stdout                                      |
| mcpservercheck | `MSC-001` on stdout                                      |
| nbshape        | `NBK-001` on stdout                                      |
| sarifcheck     | `SRF-001` on stdout                                      |
| pjhookcheck    | `PJH-001` on stdout                                      |
| approvchainlint| `AC-001` on stdout                                       |
| mcptoolcheck   | `MTC-001` on stdout                                      |
| agentmemcheck  | `AMC-001` on stdout                                      |
| devcontainercheck | `DC-001` on stdout                                    |
| renovatelint   | `RNV-001` on stdout                                      |
| replacecheck   | `RPL-001` on stdout                                      |
| jsonlcheck     | `bad.jsonl` on stderr (filename anchor, not a rule code) |

Read the anchor column as a "the tool actually ran" witness paired with the
non-zero-rc invariant, not as a rule-code contract - each per-tool suite locks
the wider output shape.

### The two current conventions for `1` vs `2`

Tools split between two conventions when a finding is present:

- **Convention A - severity-blind.** `rc=1` for any finding, `rc=2` reserved for
  usage/IO error. Followed by `envcheck`, and by `jsonlcheck` with two differences: a
  file that it cannot read is `1` too, and its warning `no-final-newline` alone is `0`.
- **Convention B - severity-tiered.** `rc=1` for warnings only, `rc=2` for errors
  OR unrecoverable IO. Followed by `jwtcheck`, `reqcheck`, `licensechain`,
  `agentmdlint`, `oraclecheck`, `elevatescan`, `delegcheck`, `mcpservercheck`,
  `nbshape`, `sarifcheck`, `pjhookcheck`, `approvchainlint`, `mcptoolcheck`,
  `agentmemcheck`, `devcontainercheck`, `renovatelint`, `replacecheck`. The last fourteen roll findings into an explicit verdict
  (`healthy` / `needs-attention` / `unhealthy`) whose rc mapping is `0 / 1 / 2` -
  a verdict wrapper over the same severity tiers, not a separate convention. A
  fourth verdict, `unknown`, means that nothing was checked or that something was
  left out; it is `1` by default and `2` under `--strict`, and always `2` in
  `replacecheck`. Under `--strict`, `pjhookcheck` and `approvchainlint` call it
  `unhealthy`. A file or folder that is
  reported as unreadable gives `2`, with exceptions in three tools. In `sarifcheck`,
  `nbshape` and `oraclecheck`, MEDIUM findings without a HIGH one keep the code at `1`.
  If there are neither HIGH nor MEDIUM findings, `sarifcheck` ends with `2`; `nbshape` and
  `oraclecheck` end with `1`, or with `2` under `--strict`.
- **Convention C - verdict-based.** `rc` reflects a policy verdict rather than
  finding severity: `1` = `unknown` / `conditional`, `2` = `banned` / `conflict`
  (or `unsafe`). Used by `aicontribcheck` and `skillcheck`. This convention is a
  good fit for policy tools and is not on the convergence list.

A CI job that needs to distinguish "warnings" from "errors" today must know which
convention its tool follows. Convergence toward Convention B for all severity-based
linters is an open item on the maintenance backlog; the convention here
locks in the current state so a future change lands as a documented breaking-change
release rather than as silent drift.

### `--strict`

Eighteen of the twenty-one linters expose `--strict`, though the semantic differs
across three families. `jwtcheck` has none; its `--severity error` leaves warnings out of
the report, and the exit code stays the same. `jsonlcheck` and `envcheck` have none either;
a finding is a finding under their severity-blind exit code (Convention A), apart from
the `jsonlcheck` warning named there.

Evidence (rows 1-7 run 2026-09-12; rows 10-11 run 2026-09-19; row 14 run 2026-11-03;
row 15 run 2026-11-04; row 16 run 2026-11-05; row 17 run 2026-11-07;
rows 8, 9, 12, 13 and 18 run 2026-12-24;
`--strict` behaviour as each tool's `python -m <tool> --help` describes it):

| Tool           | Family              | `--strict` behaviour                                       |
|----------------|---------------------|------------------------------------------------------------|
| reqcheck       | severity-tiered     | treat warnings as errors (exit 2 on any warning)           |
| licensechain   | severity-tiered     | promote warnings to errors for exit-code purposes          |
| aicontribcheck | verdict-based       | treat `unknown` verdict as failure (exit 2)                |
| skillcheck     | verdict-based       | treat `unknown` verdict as an unsafe exit (2 instead of 1) |
| agentmdlint    | verdict-rollup      | escalate info-only and no-file-found outcomes to nonzero   |
| oraclecheck    | verdict-rollup      | escalate INFO findings and no-files-scanned to exit 1 / 2  |
| elevatescan    | verdict-rollup      | INFO -> `needs-attention`; no-files -> exit 2              |
| delegcheck     | verdict-rollup      | show INFO findings and escalate them to `needs-attention`; unparsed files are errors; an unknown verdict exits 2 |
| mcpservercheck | verdict-rollup      | show INFO findings and escalate them to `needs-attention`; unparsed files are errors; an unknown verdict exits 2 |
| nbshape        | verdict-rollup      | escalate INFO to `needs-attention`; an unknown verdict exits 2 |
| sarifcheck     | verdict-rollup      | escalate INFO to `needs-attention`; no files scanned exits 2 |
| pjhookcheck    | verdict-rollup      | show INFO findings and escalate them to `unhealthy`; an unknown verdict becomes rc 2 |
| approvchainlint| verdict-rollup      | show INFO findings and escalate them to `unhealthy`; an unknown verdict becomes rc 2 |
| mcptoolcheck   | verdict-rollup      | surface INFO rules and treat INFO-only outcomes as needs-attention |
| agentmemcheck  | verdict-rollup      | surface INFO rules and treat INFO-only outcomes as needs-attention |
| devcontainercheck | verdict-rollup   | surface INFO rules and treat INFO-only outcomes as needs-attention |
| renovatelint   | verdict-rollup      | surface INFO rules and treat INFO-only outcomes as needs-attention |
| replacecheck   | verdict-rollup      | INFO findings need attention too                           |

The severity-tiered pair (`reqcheck`, `licensechain`) escalate warnings; the
verdict-based pair (`aicontribcheck`, `skillcheck`) escalate an `unknown`
verdict; the fourteen verdict-rollup tools (`agentmdlint`, `oraclecheck`,
`elevatescan`, `delegcheck`, `mcpservercheck`, `nbshape`, `sarifcheck`,
`pjhookcheck`, `approvchainlint`, `mcptoolcheck`, `agentmemcheck`,
`devcontainercheck`, `renovatelint`, `replacecheck`) escalate INFO findings and the no-input case
(`replacecheck` ends with rc 2 on no input even without `--strict`).
`pjhookcheck` and `approvchainlint` sit at the stricter end of that family:
under `--strict`, INFO escalates to `unhealthy` (rc 2) rather than the
`needs-attention` (rc 1) that `elevatescan`, `delegcheck`, `mcpservercheck`,
`mcptoolcheck`, `agentmemcheck`, `devcontainercheck`, `renovatelint`, and `replacecheck` adopt.
Callers relying on `--strict` should read the per-tool `--help` to know which of
the three the flag maps to.

## Structured output

Every tool that produces structured output emits it on **stdout** and reserves
**stderr** for human-readable diagnostics (labels, error prefixes, summary lines).
A caller that pipes stdout into `jq` or `json.loads` will never see the tool's
own chatter mixed in.

The flag names and JSON top-level shapes still diverge on shape, but the flag
name is now unified: all three severity-tiered linters (`envcheck` 2026-08-13,
`jwtcheck` 2026-08-14, `reqcheck` 2026-08-15) accept both `--json` and
`--format json`, matching the boolean `--json` shipped by `licensechain`
(2026-07-26), `aicontribcheck` (2026-08-02), `skillcheck` (2026-08-09),
`agentmdlint` (2026-08-16), `oraclecheck` (2026-08-23), `elevatescan`
(2026-08-31), `delegcheck` (2026-09-06), `mcpservercheck` (2026-09-13),
`nbshape` (2026-09-18), `sarifcheck` (2026-09-18), `pjhookcheck`
(2026-09-20), `approvchainlint` (2026-09-27), `mcptoolcheck`
(2026-10-04), `agentmemcheck` (2026-10-11), `devcontainercheck`
(2026-10-18), `renovatelint` (2026-10-26), and `replacecheck`
(2026-12-23). Shape convergence remains the next open target.

| Tool           | Flag                | Top-level JSON shape                                          |
|----------------|---------------------|---------------------------------------------------------------|
| jsonlcheck     | (no JSON mode yet)  | - |
| envcheck       | `--json` (or `--format json`) | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` plus `errors` (0.2.1+; one text for each file that was not read) (0.2.0+; breaking restructure from pre-0.2.0 NDJSON stream; `source` is a comma-joined string of the paths the user named; `summary` carries `total_findings`, `files_scanned`, and `by_code` keyed by `D001`/`D002`/`D003`/`E001`-`E009`/`S001`/`S002` matching envcheck's native diagnostic-code vocabulary) |
| jwtcheck       | `--json` (or `--format json`) | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` (0.2.0+; breaking restructure from the pre-0.2.0 JSON array; each finding is `{"rule","severity","message","key","line","col","source"}`; `summary` carries `total_findings`, `files_scanned`, and `by_severity`) |
| reqcheck       | `--json` (or `--format json`) | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` (0.3.0+; breaking restructure from the pre-0.3.0 JSON array; findings are `Finding.to_dict()` objects; `summary` carries `total_findings`, `files_scanned`, and `by_severity`) |
| licensechain   | `--json`            | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` (0.3.0+; `tool` and `version` additive, pre-0.3.0 keys retained) |
| aicontribcheck | `--json`            | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` plus pre-0.3.0 keys (`root`, `verdict`, `files`, `required_disclosures`, `required_attributions`, `tools_named`) (0.3.0+; `tool`, `version`, `source`, and the flat top-level `findings` list are additive; pre-0.3.0 keys retained) |
| skillcheck     | `--json`            | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` plus `files_scanned`, `verdict`, `errors`, `incomplete` (0.3.0+) |
| agentmdlint    | `--json`            | JSON object: full report (`tool`, `version`, `root`, `files`, `findings`, `summary`, `verdict`, `incomplete`, `exit_code`) |
| oraclecheck    | `--json`            | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` plus `files_scanned`, `files_errored`, `findings_total`, `findings_visible`, `verdict`, `errors`, `incomplete`, `exit_code` (0.3.0+) |
| elevatescan    | `--json`            | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` plus `files_scanned`, `findings_total`, `findings_visible`, `counts`, `verdict`, `errors`, `incomplete` (0.3.0+) |
| delegcheck     | `--json`            | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` plus `files_scanned`, `files_unparsed`, `unparsed`, `counts`, `verdict`, `errors`, `incomplete`, `exit_code` (0.3.0+) |
| mcpservercheck | `--json`            | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` plus `files_scanned`, `files_unparsed`, `unparsed`, `counts`, `verdict`, `errors`, `incomplete`, `exit_code` (0.3.0+) |
| nbshape        | `--json`            | JSON object: `{"tool","version","source","findings":[...],"summary":{...}}` plus `files_scanned`, `files_scored`, `files_unknown`, `counts`, `verdict`, `errors`, `incomplete`, `exit_code` (0.3.0+) |
| sarifcheck     | `--json`            | JSON object: full report (`tool`, `version`, `verdict`, `files_scanned`, `counts`, `findings`, `errors`, `incomplete`, `profiles`, `limits`, `notes`, `disclaimer`, `partial`, `exit_code`) |
| pjhookcheck    | `--json`            | JSON object: full report (`tool`, `verdict`, `files_scanned`, `findings`, `errors`, `incomplete`) |
| approvchainlint| `--json`            | JSON object: full report (`tool`, `version`, `verdict`, `files_scanned`, `findings`, `summary`, `errors`, `incomplete`) |
| mcptoolcheck   | `--json`            | JSON object: full report (`verdict`, `files_scanned`, `tools_scanned`, `findings`, `error`) |
| agentmemcheck  | `--json`            | JSON object: full report (`verdict`, `files_scanned`, `entries_scanned`, `findings`, `error`) |
| devcontainercheck | `--json`         | JSON object: full report (`tool`, `version`, `verdict`, `files_scanned`, `findings`, `error`) |
| renovatelint   | `--json`            | JSON object: full report (`tool`, `version`, `source`, `verdict`, `files_scanned`, `findings`, `error`, `summary`) |
| replacecheck   | `--json`            | JSON object: full report (`tool`, `version`, `source`, `verdict`, `findings`, `summary`, `errors`; `files_scanned` is inside `summary`) |

The version in brackets is the one that brought the wrapping shape. `incomplete` is newer
in `skillcheck`, `oraclecheck`, `elevatescan`, `delegcheck`, `mcpservercheck` and `nbshape`,
and so are `files_unparsed` and `unparsed`: they exist since 0.4.0. `delegcheck` and
`mcpservercheck` (0.5.1+), `mcptoolcheck` and `agentmemcheck` (0.4.1+) and `approvchainlint`
(0.3.1+) also have `files_unrecognised`, the number of files that were read without an
error but do not hold the structure that the rules judge. A structure that is there but
empty is not counted.

Consumers should pin the tool version and pin the shape they parse. The next
convergence pass is expected to standardise on `--json` (boolean) and a wrapping
object of shape `{"tool", "version", "source", "findings": [...], "summary": {...}}`
across all severity-based linters; when that lands for a given tool it will be a
major-version bump per tool whenever the delta is a breaking restructuring (NDJSON
or array to wrapping object), and a minor-version bump when the delta is purely
additive (new top-level keys only, pre-existing keys retained).

Progress trail. `licensechain` 0.3.0 (2026-10-10) opened the shape-convergence
campaign as the additive-only case: pre-0.3.0 shipped `{source, findings,
summary}`, 0.3.0 adds `tool` and `version` at the top level with every
pre-existing key retained, and a `test_shared_contract.py`
`test_json_mode_top_level_shape` lock asserts both the new keys and the
pre-existing keys so a future revert surfaces as a shared-contract break.
`aicontribcheck` 0.3.0 (2026-10-13) followed as the second additive-only case:
pre-0.3.0 shipped `{root, verdict, files, required_disclosures,
required_attributions, tools_named, summary}` (with findings only reachable
by walking `files[].findings`), 0.3.0 adds `tool`, `version`, `source`, and a
flat top-level `findings` list; every pre-0.3.0 key retained; the same
`test_json_mode_top_level_shape` shared-contract invariant locks both
directions. `agentmdlint`, `sarifcheck`, and `devcontainercheck` already
ship a top-level `{tool, version, ...}` pair (from their first
publication) and remain compliant on that axis. `renovatelint`
(first-published 2026-10-26) goes further: it ships the full target
wrapping shape `{tool, version, source, findings, summary}` from its
first publication, alongside the verdict-rollup trio (`verdict`,
`files_scanned`, `error`), making it the first tool to arrive fully
compliant with the convergence target without a version bump.
`replacecheck` (2026-12-23) does the same, with `verdict` and `errors`
as its additional keys. Between
2026-10-14 and 2026-10-24 nine more linters reached the target shape:
`skillcheck`, `delegcheck`, `oraclecheck`, `elevatescan`, `mcpservercheck`
and `nbshape` (0.3.0 each) by adding keys, and `jwtcheck` 0.2.0, `envcheck`
0.2.0 and `reqcheck` 0.3.0 as breaking restructures. `mcptoolcheck` and
`agentmemcheck` have none of `tool`, `version`, `source` and `summary` yet.
Five others lack some of the keys: `agentmdlint` and `approvchainlint`
(`source`), `sarifcheck` and `devcontainercheck` (`source`, `summary`), and
`pjhookcheck` (`version`, `source`, `summary`). Each is a separate
convergence tend and will carry its own version-bump classification.

## Stdout / stderr discipline

The intended discipline:

- Findings and structured output -> **stdout**.
- Diagnostics, labels, error prefixes, summary lines -> **stderr**.
- A silent `rc=0` run should produce no stdout (except structured output when
  requested); tools that print a "no issues" summary do so to stderr.

Empirical clean-run stdout audit (2026-09-23). Every tool was probed against a
known-clean fixture (the same command anchored in the exit-code evidence table
above, or the explicit-allow/explicit-safe fixture that resolves each
verdict-based tool to rc=0), with `--json` NOT requested, and stdout byte count
captured. `-` = complies (0 bytes on stdout on silent clean run):

| Tool           | Clean fixture                             | Clean rc | Clean stdout                                                                             | Complies |
|----------------|-------------------------------------------|----------|------------------------------------------------------------------------------------------|----------|
| jsonlcheck     | `examples/ok.jsonl`                       | 0        | 0 bytes                                                                                  | yes      |
| envcheck       | `examples/template.env` (twice)           | 0        | 0 bytes                                                                                  | yes      |
| jwtcheck       | `examples/ok.env`                         | 0        | 0 bytes                                                                                  | yes      |
| reqcheck       | `examples/ok.txt`                         | 0        | 12 bytes (`no findings`)                                                                 | no       |
| licensechain   | `examples/ok_chain.json`                  | 0        | 62 bytes (report header + `no findings.`)                                                | no       |
| aicontribcheck | `tests/fixtures/allow_repo`               | 0        | 256 bytes (5-line `aicontribcheck ::` report)                                            | no       |
| skillcheck     | `tests/fixtures/safe_skill`               | 0        | 100 bytes (verdict line + counts + `findings: (none)`)                                   | no       |
| agentmdlint    | `examples/healthy_AGENTS.md`              | 0        | 115 bytes (5-line report: tool/version, root, files, verdict, `no findings`)             | no       |
| oraclecheck    | `examples/healthy_test.py`                | 0        | 65 bytes (`verdict: healthy (files_scanned=..., findings=..., exit=0)`)                  | no       |
| elevatescan    | `examples/healthy_notes.md`               | 0        | 110 bytes (3-line summary: `verdict`, counts, visible/hidden)                            | no       |
| delegcheck     | `examples/healthy_delegation.json`        | 0        | 110 bytes (3-line summary matching the elevatescan shape)                                | no       |
| mcpservercheck | `examples/healthy_mcp.json`               | 0        | 110 bytes (3-line summary matching the elevatescan shape)                                | no       |
| nbshape        | `examples/healthy_notebook.ipynb`         | 0        | 0 bytes                                                                                  | yes      |
| sarifcheck     | `examples/healthy_results.sarif`          | 0        | 0 bytes                                                                                  | yes      |

At the 2026-09-23 audit, five tools upheld the "empty stdout on silent clean
run" discipline (`jsonlcheck`, `envcheck`, `jwtcheck`, `nbshape`, `sarifcheck`)
and nine did not (`reqcheck`, `licensechain`, `aicontribcheck`, `skillcheck`,
`agentmdlint`, `oraclecheck`, `elevatescan`, `delegcheck`, `mcpservercheck`),
each emitting a clean-run summary line or multi-line report to stdout. The
nine-tool convergence campaign ran from 2026-09-24 (reqcheck v0.2.0) to
2026-10-08 (mcpservercheck v0.2.0, campaign close) as a minor-version bump
per tool: the exit code is computed before printing so the CLI can route on
it; `rc == 0` text output routes to stderr; `rc != 0` text output continues
to go to stdout; the `--json` payload continues to be written to stdout
byte-for-byte unchanged when requested. Post-campaign empirical re-audit
2026-10-09: all fourteen originally-audited tools return 0 bytes on stdout
for a silent `rc=0` clean run against the same fixtures listed above; the
three-line verdict / counts / visibility summary (or whichever text shape
the tool prints) now routes to stderr. A CI job that pipes the tool's
stdout into `jq` or `test -s` can now rely on the discipline uniformly
across the fourteen linters without having to pass `--json` to force JSON
mode. The historical audit table above is preserved as the dated empirical
record that drove the campaign.

## `--version`

Present on all twenty-one linters (`jsonlcheck`, `envcheck`, `jwtcheck`, `reqcheck`,
`licensechain`, `aicontribcheck`, `skillcheck`, `agentmdlint`, `oraclecheck`,
`elevatescan`, `delegcheck`, `mcpservercheck`, `nbshape`, `sarifcheck`,
`pjhookcheck`, `approvchainlint`, `mcptoolcheck`, `agentmemcheck`,
`devcontainercheck`, `renovatelint`, `replacecheck`) and prints
`<tool> <version>` then exits `0`. The `envcheck` and `reqcheck` additions landed
2026-08-12 and closed the earlier parity gap; `agentmdlint`, `oraclecheck`,
`elevatescan`, `delegcheck`, `mcpservercheck`, `nbshape`, `sarifcheck`,
`pjhookcheck`, `approvchainlint`, `mcptoolcheck`, `agentmemcheck`,
`devcontainercheck`, `renovatelint`, and `replacecheck` shipped `--version` from their first published release.

## Input encoding

Every linter expects UTF-8, and none of them crashes on other bytes. Where a tool
accepts stdin, `-` is the sentinel path. What happens to a file that is not valid
UTF-8 depends on what the tool reads:

- `jsonlcheck`, `envcheck`, `jwtcheck`, `reqcheck`, `licensechain`, `nbshape`,
  `sarifcheck`, `mcptoolcheck`, `agentmemcheck`, `devcontainercheck` and
  `renovatelint` report it as an error.
- `pjhookcheck`, `approvchainlint`, `mcpservercheck` and `delegcheck` report it as an
  error too, and still run their rules on the text read as Latin-1.
- `aicontribcheck`, `skillcheck`, `agentmdlint`, `oraclecheck` and `elevatescan` read
  prose or source code. They go on without a message, because old files of that kind
  are common and ASCII patterns still match. `skillcheck` and `elevatescan` read only
  the bytes that are not UTF-8 as Latin-1, so that one stray byte hides no invisible
  character; the others read the whole file as Latin-1.

`skillcheck` (0.5.0+), `elevatescan` (0.5.0+), `agentmdlint` (0.3.0+) and `reqcheck`
(0.4.0+) also read files with a UTF-16 or UTF-32 byte-order mark.
`replacecheck` reads whole trees and goes further: it also reads UTF-16 and UTF-32
with a byte-order mark, and in a text file that is not valid UTF-8 it searches the
bytes and counts every hit against the claim. Its record has to be valid text.

How deep Python can parse JSON depends on its version. The tools that read JSON
therefore refuse text that is nested deeper than 256 levels, on every version.

## Stored examples

Examples that combine a download with a shell, a decoder with a shell, or a write
to credential or start-up files are never stored as example files. Tests build such
text in memory. This rule dates from 2026-12-24; some samples that were stored before it
are still in the repository.

## What CI consumers can rely on today

1. `python -m <tool> --help` returns `0`.
2. `python -m <tool>` with a clean input returns `0` (with the noted `aicontribcheck`
   verdict caveat).
3. `python -m <tool>` with findings above INFO returns non-zero (except `jsonlcheck` if
   `no-final-newline` is all it reports, and `aicontribcheck` if its verdict is `allowed`).
4. Structured output is on stdout; diagnostics on stderr.
5. Tools are stdlib-only, so `pip install` is not required to run any of them from
   a clean clone.
6. Input that was not examined is never reported as clean:

| Situation | Result |
|---|---|
| A path named on the command line does not exist | Exit `2`, also when the other named paths are fine. `jsonlcheck` exits `1`, its code for every error in the input. |
| The path exists but contains no file of the right kind | Verdict `unknown`: exit `1`, or `2` with `--strict` |
| Files were read, but none holds the structure that the tool judges, for example after a mistyped key (`mcpservercheck`, `mcptoolcheck`, `agentmemcheck`, `approvchainlint`, `delegcheck`) | Verdict `unknown`: exit `1`, or `2` with `--strict`. A structure that is there but empty is `healthy`. |
| A file named on the command line holds JSON that is not an object, nor a list where the tool accepts lists (the same five tools, `pjhookcheck`, `devcontainercheck` and `renovatelint`) | An error of that file: exit `2` |
| A file cannot be opened or parsed, a folder cannot be listed, or the check of a file fails | Listed in `errors` or as a `-000` finding, in `agentmdlint` as `read_error` under `files`; the verdict is not `healthy` or `safe`. The other files are still judged. |
| A file was read only in part, or the scan stopped at the file limit | Listed in `incomplete`, not in `errors`; `healthy` becomes `unknown`. A worse verdict stays, but `skillcheck` turns `suspicious` into `unknown` too. |

The first row holds for all twenty-one linters and is locked by a missing-path test in
the tests of each. The third and the fourth row hold for the tools that they name, and
the other rows for `skillcheck`,
`agentmdlint`, `oraclecheck`, `elevatescan`, `delegcheck`, `mcpservercheck`, `nbshape`,
`sarifcheck`, `pjhookcheck`, `approvchainlint`, `mcptoolcheck`, `agentmemcheck`,
`devcontainercheck` and `renovatelint`. Four limits:

- The second row describes a run in which no path yields a file. If several paths
  are named, `pjhookcheck`, `approvchainlint`, `mcptoolcheck`, `agentmemcheck`,
  `devcontainercheck` and `renovatelint` do not mention a folder without a matching
  file beside a path that has one.
- One file with the structure is enough for a verdict. The files that were read without
  it are only counted, under `files_unrecognised` in the JSON report.
- In a folder scan, `delegcheck` and `mcpservercheck` list a JSON file that is broken,
  not valid UTF-8 or above `--max-bytes`, and does not look like a configuration of
  their kind as far as it was read, under `unparsed`. It becomes an error under
  `--strict`. JSON nested deeper than 256 levels is always an error.
- A symbolic link to a folder is not followed and not mentioned; name the folder behind
  it. Only `skillcheck` follows those that are called `skills`, `agents` and so on, and
  `agentmdlint` reads `.github` even if it is a link. A folder that a Windows junction
  leads to is read once.

The finer distinctions - severity tiering in the exit code, the exact JSON shape,
`--version` availability - are per-tool and documented above.

## What is planned to converge

On the maintenance backlog:

- ~~Unify `--json` vs `--format json` on a single flag name.~~ Done 2026-08-15:
  all three severity-tiered linters now accept `--json` (envcheck 2026-08-13,
  jwtcheck 2026-08-14, reqcheck 2026-08-15); `--format json` is retained as an
  alias for existing callers.
- Unify the JSON top-level shape (wrapping object with `tool`, `source`, `findings`,
  `summary`).
- Bring severity-based linters onto Convention B (severity-tiered exit codes).
- ~~Add a per-tool test asserting the shared-invariants section above.~~ Done
  2026-09-18 for the first fourteen linters and extended to `pjhookcheck`
  on first publication 2026-09-20, `approvchainlint` on first publication
  2026-09-27, `mcptoolcheck` on first publication 2026-10-04,
  `agentmemcheck` on first publication 2026-10-11,
  `devcontainercheck` on first publication 2026-10-18,
  `renovatelint` on first publication 2026-10-26, and
  `replacecheck` on first publication 2026-12-23: all
  twenty-one linters carry `tests/test_shared_contract.py` locking the
  three invariants (jsonlcheck / envcheck / jwtcheck / reqcheck /
  licensechain / aicontribcheck / skillcheck across
  2026-08-19..2026-08-27; `agentmdlint` 2026-08-29; `oraclecheck`
  2026-09-01; `elevatescan` 2026-09-03; `delegcheck` 2026-09-09;
  `mcpservercheck` 2026-09-15; `nbshape` 2026-09-18; `sarifcheck`
  2026-09-18; `pjhookcheck` 2026-09-20; `approvchainlint` 2026-09-27;
  `mcptoolcheck` 2026-10-04; `agentmemcheck` 2026-10-11;
  `devcontainercheck` 2026-10-18; `renovatelint` 2026-10-26;
  `replacecheck` 2026-12-23).
