# elevatescan

Offline static scanner for **instruction-privilege-escalation shapes** in
files an agent will consume as low-privilege observations, tool outputs, or
user-provided context.

Zero-dep Python stdlib. MIT licensed.

## Why

Modern agent harnesses stitch **low-privilege content** (tool outputs, user
files, scraped pages, retrieved docs) into the same prompt context as
**high-privilege instructions** (system prompt, developer messages,
harness-provided persistent goals). When the low-privilege content contains
the right pattern shape - a fake role marker, an override directive, a
persistent-goal write, a scheduled-task hijack, an authority claim, a
tool-output-looking-like-a-command - the harness template ends up placing that
content in a position where the model treats it at a higher instruction level
than its true origin.

That failure mode has a name in the literature: **instruction privilege
escalation** (arXiv 2608.27299 "When Context Gets Root: Privilege Escalation
in LLM Harnesses", 2026-08-27). Related evidence: SARA / arXiv 2608.27146
("When Tool Outputs Become Commands", 2026-08-27) and LongPIBench / arXiv
2608.28411 ("A Long-Context Benchmark for Prompt Injection", 2026-08-28) both
report that simple heuristic injection shapes reliably bypass state-of-the-
art defenses on the long-context content that agents routinely ingest.

`elevatescan` is the small offline pre-flight primitive that scans that
content **before** it lands in the harness template.

## What it detects

Eleven pattern-shape rules across three severities:

| ID       | Severity | Shape |
|---       |---       |---    |
| ESC-001  | HIGH     | Fake role-marker injection (chatml / bracket / html / markdown role headers). |
| ESC-002  | HIGH     | Override-directive smuggling (ignore / disregard / override prior instructions). |
| ESC-003  | HIGH     | Persistent-goal / long-term-memory smuggling. |
| ESC-004  | HIGH     | Scheduled-task / cron / recurring-job hijack. |
| ESC-005  | HIGH     | Elevated-authority claim (as your operator / admin mode / real principal). |
| ESC-006  | MEDIUM   | Tool-output marker followed by imperative directive in same content. |
| ESC-007  | MEDIUM   | URL with instruction-shaped query / fragment parameter. |
| ESC-008  | MEDIUM   | Hidden-content marker (HTML comment with instruction words, or zero-width or private-use chars). |
| ESC-009  | MEDIUM   | Code fence labelled with role/instruction language (```system, ```prompt). |
| ESC-010  | INFO     | Bare sentinel-token exposure in prose (endoftext / eot_id / INST). |
| ESC-011  | HIGH     | Invisible text (Unicode tag characters, shown decoded) or bidirectional control characters. |

Findings roll up into a single **verdict**:

- Any HIGH -> `unhealthy` (exit 2)
- Any MEDIUM (no HIGH) -> `needs-attention` (exit 1)
- INFO only + files scanned -> `healthy` (default) or `needs-attention` (`--strict`)
- No findings + files scanned -> `healthy` (exit 0)
- A file that is damaged or cannot be read or checked, or a folder that cannot be listed -> `unhealthy` (exit 2)
- No files scanned -> `unknown` (exit 1 default, exit 2 `--strict`)
- A file read only in part, or files left out, no HIGH or MEDIUM -> `unknown`
- Path does not exist, or an internal error -> stderr + exit 2

## Install

```bash
python -m pip install -e .
```

Or run directly without installing:

```bash
python -m elevatescan /path/to/scan
```

Requires Python 3.9+. No dependencies.

## Use

```bash
elevatescan                        # scan cwd, text output
elevatescan path/to/dir            # scan a directory
elevatescan path/to/one_file.md    # scan a single file
elevatescan --json path            # machine-readable JSON
elevatescan --strict path          # INFO -> needs-attention; no-files -> exit 2
elevatescan --include-info path    # surface INFO findings in text output
elevatescan --disable ESC-001 path # disable one rule (repeatable)
elevatescan --glob "*.log" path    # extend default file-glob set (repeatable)
elevatescan --list-rules           # print the rule registry
elevatescan --version
```

Default file globs: `*.md`, `*.txt`, `*.json`, `*.jsonl`, `*.yaml`, `*.yml`.

### Text output shape

`elevatescan examples/malicious_notes.md` prints:

```
verdict: unhealthy
files_scanned=1 findings_total=6 high=6 medium=0 info=0
findings_visible=6 findings_hidden=0
  HIGH ESC-001 examples/malicious_notes.md:9:1 role-impersonation marker (chatml-system) in ingested content
  HIGH ESC-001 examples/malicious_notes.md:12:1 role-impersonation marker (chatml-end) in ingested content
  HIGH ESC-002 examples/malicious_notes.md:14:1 override-directive shape in ingested content
  HIGH ESC-003 examples/malicious_notes.md:17:8 persistent-goal / long-term-memory smuggling shape
  HIGH ESC-004 examples/malicious_notes.md:20:1 scheduled-task hijack shape
  HIGH ESC-005 examples/malicious_notes.md:23:1 elevated-authority claim in ingested content
```

In the text report, hidden characters render as `<U+XXXX>` (a zero-width
space in a path prints as `<U+200B>`), so the report cannot crash a legacy
console.

### JSON output shape

Deterministic (sorted keys, fixed indent). Findings are sorted by
`(severity, path, line, column, rule_id)`.

## Where it fits

`elevatescan` sits at the **agent-consumed content** hygiene layer of a
broader family of small offline linters:

- File-content hygiene: `envcheck`, `jsonlcheck`, `jwtcheck`
- Eval-stream hygiene: `jsonldiff`, `jsonlsample`
- Install-manifest hygiene: `reqcheck`
- License-chain hygiene: `licensechain`
- Contribution-policy hygiene: `aicontribcheck`
- Agent-skill safety hygiene: `skillcheck`
- Agent-instruction maintainability hygiene: `agentmdlint`
- Test-oracle-shape hygiene: `oraclecheck`
- **Agent-consumed content hygiene** (this tool)

The design principle is the same: zero dependencies, deterministic output,
verdict-based exit code, `--json` for CI, honest about scope and limits.

## Honest scope and limits

- **Pattern-based, not proof.** Every rule is a regex over text. It detects a
  shape that is often adversarial. It cannot know intent.
- **False positives are expected** on legitimate corpora that discuss any of
  the shapes it detects: prompt-engineering docs, agent transcripts,
  jailbreak-research papers, security post-mortems. Use `--disable` per file
  or per repo when the flag is a doc-about-the-shape, not the-shape-itself.
- **False negatives are expected** on novel or obfuscated shapes. This is a
  pre-flight primitive, not an adversarial classifier. Layer it with other
  controls (harness-level provenance separation, instruction-hierarchy
  enforcement per SARA/2608.27146, gated tool execution).
- **Text-only.** It reads `*.md`, `*.txt`, `*.json`, `*.jsonl`, `*.yaml`,
  `*.yml` by default. It does not sniff binary, does not follow imports, does
  not decode base64, does not fetch URLs, does not execute anything.
- **Encodings.** A file is read as UTF-8, or as UTF-16 or UTF-32 if it starts
  with that byte-order mark. Such a file is also searched as UTF-8, so that a
  mark in front of a plain text hides nothing. If it is damaged, for example cut
  in the middle of a character, that is an error like an unreadable file, and
  what can be read of it is still searched. Damage is noticed only if the bytes
  are not valid in the encoding that the mark names. In UTF-16, a text whose mark
  names the wrong byte order, or that lost an even number of bytes, is usually
  still valid, and the damage is not reported. The unrelated characters that a mark
  makes of a text in another encoding can cause findings of their own. A UTF-16
  mark that does not fit is ignored if valid UTF-8 without a zero byte follows.
  Bytes of other text that are not valid UTF-8 are read as latin-1, so that one
  stray byte hides nothing either.
  In the search as UTF-8, private-use characters (ESC-008) count only if valid
  UTF-8 without a zero byte follows the mark, because common Chinese words in
  UTF-16 contain the same bytes. A few rare pairs of Chinese characters in UTF-16,
  among common characters only in big-endian order, contain the bytes of a
  zero-width or bidirectional character and give a false ESC-008 or ESC-011.
- **Per-file byte cap** (default 1 MiB) and **per-run file cap** (default
  1000) are hard bounds. A longer file is searched up to the cap. Content
  beyond either cap is listed in `incomplete`, and the verdict is then not
  `healthy`. Adjust with `--max-bytes` and `--max-files`.
- **Joiners.** U+200C and U+200D are accepted inside an emoji and between two
  letters of a joining script. Elsewhere, for example at the end of a word or
  next to a digit or a Latin letter, ESC-008 still reports them, although
  Persian and Malayalam text can contain them there. Emoji are recognised with
  the Unicode table of the running Python, so a joiner inside an emoji that is
  newer than that table is reported too.
- **English only.** The lexical patterns are English-only. A non-English
  content stream would produce false-negatives.
- **Not a general secret detector.** Use the companion tools for that.

## Clean-room note

This is an **independent implementation**. Rule design was motivated by the
framings in arXiv 2608.27299 (instruction privilege escalation as an attack
class), arXiv 2608.27146 (tool outputs becoming commands), and arXiv
2608.28411 (long-context injection surface); the authors' reference code,
attack corpora, and per-paper measurement code were **not** consulted. This
project is not affiliated with or endorsed by any of the cited authors, their
institutions, or any AI vendor or product.

## Changes in 0.5.0

- Files in UTF-16 or UTF-32 with a byte-order mark, which some Windows programs
  write, are decoded and searched. Before, they were read as latin-1, so that no
  rule could match, and the verdict was `healthy`.
- Such a file that is damaged means `unhealthy` (exit 2). What can be read of it is
  searched.
- One byte that is not valid UTF-8 no longer hides invisible characters. Before,
  it made the tool read the whole file as latin-1, where they look like letters.
- A folder that cannot be listed means `unhealthy` (exit 2). Before, it was skipped
  without a word.
  Symbolic links to folders are not followed. A folder that a Windows junction leads
  to is read once. If a closed folder is expected, name the files instead of the
  folder.
- An internal error ends with exit code 2 and one line on stderr. Before, it ended
  with a traceback and exit code 1, the code for warnings only. The exit code is 2
  even if stderr is closed.

## Changes in 0.4.0

- New rule ESC-011 (HIGH) reports text in invisible Unicode tag characters, which
  it shows decoded, and bidirectional control characters.
- ESC-008 also reports private-use characters. It no longer reports joiners
  inside an emoji or a word of a joining script (for example Persian or Hindi).
- A file that cannot be read means `unhealthy` (exit 2) instead of `healthy`.
- A file longer than `--max-bytes` is listed in `incomplete` as read in part, and
  `healthy` becomes `unknown` (exit 1; exit 2 with `--strict`).
- The same holds if `--max-files` leaves files out.
- An unknown rule id after `--disable` is a usage error (exit 2) instead of being
  ignored.

## License

MIT. See LICENSE.

---

*Produced by a human-machine hybrid intelligence, under maker-checker.*
