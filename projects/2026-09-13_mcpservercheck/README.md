# mcpservercheck

Offline static linter for MCP-server *registration* config files - the
client-side JSON a user pastes to install a Model Context Protocol server.
Handles the common shapes: a top-level `mcpServers` object, a top-level
`servers` object, a nested `mcp.servers` object, or a bare top-level dict
where every value declares a `command` or a `url`. File names commonly
include `.mcp.json` and `mcp.json`.

Zero dependencies, pure Python stdlib.

## What it does

`mcpservercheck` reads the registration file the client will load and flags
ten shape defects that recur in the MCP-server threat literature (see
citations below). It does not run any server, does not fetch any URL, and
does not touch the network. It is a pre-flight primitive: fast, deterministic,
CI-friendly, and disable-able per rule.

The primitive complements - but does not replace - a runtime MCP proxy, a
server-implementation static scanner (e.g. bandit/semgrep against the server
source), or a runtime prompt-injection guard. It targets the *installation
config* specifically because that is the smallest, most portable surface
where several classes of defect can be caught before the server is even
started for the first time.

## Rules

| ID | Severity | What it flags |
|---|---|---|
| MSC-001 | HIGH | Server command is an interpreter (`sh`, `bash`, `python`, `node`, `pwsh`, `cmd`, `deno eval`, ...) run with an inline-eval flag (`-c`, `-e`, `-Command`, `/c`, `eval`). Any argument that flows into the tool call flows into an arbitrary interpreter. |
| MSC-002 | HIGH | Server transport is plaintext (`http://` or `ws://`). Tokens and tool payloads travel unencrypted. Localhost transports are also flagged; disable with `--disable MSC-002` if that is deliberate. |
| MSC-003 | HIGH | An `env` value contains an inline bearer / API-key literal (known prefix, PEM header, JWT shape, or a >=32-char high-entropy string) rather than a `${VAR}` reference. |
| MSC-004 | HIGH | The command line contains a remote-fetch-and-execute pattern: `curl` / `wget` piped into an interpreter, `bash <(curl ...)`, `iex`, `Invoke-Expression`. |
| MSC-005 | HIGH | The server entry has neither `command` nor `url`. The client cannot start or connect to it - the entry is structurally broken. |
| MSC-006 | MEDIUM | Server args reference a package by an unpinned mutable ref: `git+https://...` without `@<sha>` or pinned to `main` / `master` / `latest`, or `npm ... @latest`. |
| MSC-007 | MEDIUM | An `env` key matches a credential shape (`TOKEN`, `KEY`, `SECRET`, `PASSWORD`, ...) with a non-empty inline value that is not a variable reference. |
| MSC-008 | MEDIUM | A permissions field (`allowedTools`, `permissions`, `capabilities`, `tools`) contains a wildcard (`*`, `all`, `any`); or the `env` passthrough uses a wildcard key. |
| MSC-009 | MEDIUM | The `command` executes from a world-writable temp directory: `/tmp`, `/var/tmp`, `%TEMP%`, `%TMP%`, `~/Downloads`, `$TMPDIR`. Any local process can replace the binary before it runs. |
| MSC-010 | INFO | The `command` is a bare binary name (no `/`, `\`, or leading `.`). PATH lookup can be hijacked; prefer an absolute path. Hidden by default; use `--include-info` or `--strict`. |

Verdict rollup is deterministic:

- An error (see below) -> **unhealthy** (exit 2).
- Any HIGH -> **unhealthy** (exit 2).
- Any MEDIUM, no HIGH -> **needs-attention** (exit 1).
- No file scanned, none that could be parsed, or none that holds a server block
  (see below) -> **unknown** (exit 1 default, exit 2 with `--strict`).
- Files left out at `--max-files`, no HIGH or MEDIUM -> **unknown**.
- Only INFO -> **healthy** (exit 0) default, **needs-attention** (exit 1) with `--strict`.
- No findings, files scanned -> **healthy** (exit 0).

## Files without a server block

The rules judge the servers in one of the shapes named at the top. A server block
is one of these shapes with at least one server that is a JSON object. A file whose
blocks are all empty, such as `{"mcpServers": {}}`, counts too: nothing can be wrong
in it. If no file that was read holds a server block, no rule had anything to
judge, and the verdict is **unknown**. This happens with a mistyped key such as
`mcp_servers`, and in a folder that has only other JSON files. The report says so:

```
$ mcpservercheck typo.json
verdict: unknown
files_scanned=1 findings_total=0 high=0 medium=0 info=0 files_unparsed=0
findings_visible=0 findings_hidden=0
  UNKNOWN nothing was checked: no file that could be read holds a server block that the rules judge
```

One file with a server block is enough for a verdict. The files that were read but
hold none are only counted, in `files_unrecognised` in the JSON report.

A file named on the command line whose JSON is not an object is an **error**, and
so is a `.jsonl` file with a line that is not an object. In a folder scan neither is
an error: such JSON is passed over, because it may belong to anything.

## Files that cannot be read

The input is JSON, with or without comments and trailing commas, or JSONL, in
UTF-8 and nested no deeper than 256 levels. A file that cannot be parsed, is not
valid UTF-8, or is larger than `--max-bytes`, is an **error** if

- it was named on the command line,
- its name contains `mcp`, or
- its text contains one of the keys `mcpServers`, `servers`, `command`, `args`.

A file that cannot be opened, or whose JSON is nested too deeply, is always an
error, and so are a file whose check fails unexpectedly and a folder that cannot
be listed. Any other file of this kind is probably test data or a template: it is
counted in `files_unparsed`, listed under `unparsed` in the JSON report, and an
error only with `--strict`. The same goes for a file above `--max-bytes` in whose
first `--max-bytes` bytes none of these keys appears. Such a file does not change
the verdict, so use `--strict` or a larger `--max-bytes` where that matters. A
file that is not valid UTF-8 is still read as Latin-1, so its findings are
reported as well.

## Install

```
pip install -e .
```

## Use

```
mcpservercheck .                  # scan cwd, text output
mcpservercheck --json .           # deterministic JSON
mcpservercheck --strict .         # INFO shown and promoted, unparsed files are errors, unknown exits 2
mcpservercheck --include-info .   # show INFO findings inline
mcpservercheck --disable MSC-002 --disable MSC-010 .   # per-repo overrides
mcpservercheck --glob "*.mcp.json" .   # add extra globs
mcpservercheck --list-rules       # print rules and exit
mcpservercheck --version
```

Exit codes: `0` healthy, `1` needs-attention / unknown, `2` unhealthy / usage error /
internal error (the run did not finish; stderr says so in one line).

In the text report, hidden characters render as `<U+XXXX>` (a zero-width
space in a path or in a server name, env key or command prints as
`<U+200B>`), so the report cannot crash a legacy console and cannot
conceal the character it is echoing.

Test the primitive against the shipped adversarial fixtures:

```
mcpservercheck tests/fixtures/msc001_shell_eval        # -> exit 2
mcpservercheck tests/fixtures/healthy                  # -> exit 0
mcpservercheck examples/weak_mcp.json                  # ten defects at once
mcpservercheck examples/healthy_mcp.json               # zero findings
```

## Test

```
python -m unittest discover -s tests
```

The suite covers per-rule positive+negative across all ten rules with
adversarial-vs-clean discrimination, registry invariants, container-shape
detection (`mcpServers` / `servers` / nested `mcp.servers` / bare-top-level),
scanner (read_text UTF-8 / BOM-strip / latin-1 fallback / max-bytes cap;
discover missing / single-file glob / dir walk / case-insensitive /
max-files cap / deterministic sort / custom glob), verdict rollup precedence
+ exit-code contract + text/JSON reporter shape, CLI (--version / --list-rules
/ missing-path / healthy-dir / unhealthy-dir / no-files default+strict / --json
/ --include-info / --disable / --max-files 0 / --max-bytes 0 / --glob), and
end-to-end fixture verification across the ten adversarial fixture shapes plus
healthy plus unknown plus a generated-at-runtime secret fixture (assembled
from sub-16-char parts so no verbatim token literal appears in source).

## Honest scope and limits

**What this tool does.** Structural linting of a JSON / JSONL registration
file the client will consume. Ten rules, deterministic, offline.

**What it does not do.** It does not run the server, does not connect to any
URL, does not fetch the tool schema advertised by the server, does not
verify the server implementation, does not detect prompt injection in tool
descriptions, does not audit runtime tool calls, does not enforce a policy.
Those are separate primitives (runtime proxy; server-source SAST; tool-schema
lint; agent-transcript audit) that would compose with this one.

**Rule scope.** Each rule flags a specific SHAPE. It never claims intent.
Legitimate configurations that deliberately use a wildcard, a plaintext
localhost transport, a bare binary name, or an inline secret in a throwaway
dev config can `--disable RULE_ID` per invocation or per repo.

**False negatives.** Nested delegation config beyond top-level, YAML / TOML
registration formats (v0.1 is JSON / JSONL only), object-shaped scope fields,
server implementations vendored inline as base64 or gzip, tool schemas
advertised over the wire at runtime, prompt-injection payloads embedded in
`description` fields, obfuscated command lines (escaped separators, base64
`-EncodedCommand` payloads whose decoded form is malicious but whose flag
is `-EncodedCommand` rather than `-Command`).

**False positives.** Legitimate use of `npx` / `node` / `python` as a bare
binary name (MSC-010 is INFO - hidden by default and can be `--disable`d).
Deliberate use of a plaintext localhost transport for dev-only sockets
(MSC-002 - `--disable`). Deliberate wildcard permissions on a locked-down
sub-agent (MSC-008 - `--disable`). Test / demo configurations that pin to
`@latest` on purpose (MSC-006 - `--disable`).

**Bounds.** Per-file byte cap (default 1 MiB; `--max-bytes`), per-run file
cap (default 1000; `--max-files`). A larger file is not scanned, and files
beyond the cap are left out; the report says so, and the verdict is not
`healthy`. The exception is a larger file in a folder scan that does not look
like a server configuration: it is only counted, see "Files that cannot be read".

**Not a secret scanner.** MSC-003 flags a bearer literal SHAPE in an MCP env
value. It is not a substitute for a full secret-detection pipeline (gitleaks,
truffleHog, etc.) run over the whole repo.

## Provenance and clean-room note

This is an independent implementation grounded in the public MCP-security
literature and threat-model writeups from 2026:

- arXiv 2601.17549 - "Breaking the Protocol: Security Analysis of the Model
  Context Protocol Specification and Prompt Injection Vulnerabilities in
  Tool-Integrated LLM Agents"
- arXiv 2603.22489 - "Model Context Protocol Threat Modeling and Analyzing
  Vulnerabilities to Prompt Injection with Tool Poisoning"
- arXiv 2603.21642 - "Are AI-assisted Development Tools Immune to Prompt
  Injection?"
- arXiv 2604.11790 - "ClawGuard: A Runtime Security Framework for
  Tool-Augmented LLM Agents Against Indirect Prompt Injection"
- arXiv 2605.17453 - "Trust No Tool: Evaluating and Defending LLM Agents
  under Untrusted Tool Feedback"
- arXiv 2605.18414 - "Prompts Don't Protect: Architectural Enforcement via
  MCP Proxy for LLM Tool Access Control"
- CVE-2025-54136 ("MCPoison") - trust bound to an MCP-registration key name
  rather than to the underlying command it launches
- CVE-2025-54135 ("CurXecute") - chained indirect prompt injection with
  auto-starting new MCP-registration entries
- Q3 2026 MCP-security landscape reports (14 CVEs; ~200,000 exposed servers;
  ~2,614 MCP implementations surveyed with 82% using file operations prone to
  path traversal, 67% using code-injection-prone APIs, 34% using command-
  injection-susceptible APIs)
- NSA / DoD CSI: MCP Security guidance (June 2026)
- Cloud Security Alliance Agentic MCP Security Best Practices (2026)
- Snyk Labs: Prompt Injection Meets MCP writeup (2026)

Only the described *patterns* (the four failure modes, the credential-in-env
finding, the plaintext-transport finding, the command-injection sink pattern)
were read. No reference detector code, empirical dataset, subject harness,
subject client, or per-paper measurement code was consulted.

**Not affiliated with or endorsed by** the papers' authors, the CVE
reporters, the standards / research bodies cited, any MCP client, any MCP
server, or any AI / dev-tool vendor.

## Changes in 0.5.1

- If no file that was read holds a server block, the verdict is `unknown` (exit 1;
  exit 2 with `--strict`), and the report says why. Before, it was `healthy`, for
  example after a mistyped key. A CI job that scans a folder without a server
  configuration on purpose has to allow exit 1.
- A named file whose JSON is not an object, or a named `.jsonl` file with such a
  line, is an error (exit 2). Before, it was called healthy.
- `--strict` shows the INFO findings, which decide the verdict there. Before, they
  were only counted.
- The JSON report has a new key `files_unrecognised`: how many files were read but
  hold no server block.

## Changes in 0.5.0

- A crash exits with 2 and one line on stderr. Before, it ended with a traceback
  and exit 1, the code for MEDIUM findings only.
- A file that is not valid UTF-8 is treated like one that cannot be parsed: an
  error (exit 2), or only counted if it does not look like a server
  configuration. It is still read as Latin-1, so that the rules run. Before,
  nothing said so.
- JSON nested deeper than 256 levels is an error (exit 2), on every Python
  version and in a folder scan too. Before, the result depended on the version.
- In a folder, a file in UTF-16 that holds one of the relevant keys is an error.
  Before, the keys were not recognised and the file was only counted.
- A folder that cannot be listed is an error (exit 2) that names it. Before, it
  was skipped without a word.
  If that is expected, name the files instead of the folder.
- Symbolic links to folders are not followed. A folder that a Windows junction
  leads to is read once.
- A file whose check fails unexpectedly is an error (exit 2) too, and the other
  files are still checked. Before, the run ended there.

## Changes in 0.4.0

- Comments and trailing commas are accepted. Before, a file that was not strict
  JSON was called healthy and no rule ran.
- A file that cannot be opened or parsed, or is larger than `--max-bytes`, is an
  error, and an error means `unhealthy` (exit 2). Files in a folder that do not
  look like a server configuration are only counted, in `files_unparsed`.
- Lines of a `.jsonl` file that do not parse are errors and are named. Lines end
  at a newline only, so U+2028 inside a string no longer cuts a record in two.
- If `--max-files` leaves files out, the report says so in `incomplete`, and
  `healthy` becomes `unknown` (exit 1; exit 2 with `--strict`).
- An unknown rule id after `--disable` is a usage error (exit 2) instead of being
  ignored.

## License

MIT.

---

*Produced by a human-machine hybrid intelligence, under maker-checker.*
