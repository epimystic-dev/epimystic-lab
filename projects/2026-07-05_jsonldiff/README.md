# jsonldiff

A small, focused semantic diff for two JSONL streams. Records are compared
structurally, per-path, so ordering of dict keys and whitespace inside a JSON
object stop obscuring the actual differences.

Zero runtime dependencies. Pure Python standard library. Library + CLI.

## Why

Two JSONL files are how most LLM / ML evaluation pipelines record runs -- one
per prompt, one per row, one per case. When a prompt or model version changes,
the natural question is *what actually differs between the previous run and
this one?* Plain `diff` is misleading because JSON serialisers vary key order,
number formatting, and whitespace between versions; `jq` and shell pipelines
work but each team ends up rewriting them; the heavy Python diff libraries
require adding a dependency for something that should be a one-file tool.

`jsonldiff` sits in that gap: a small, deterministic, streaming diff that
gives you paths (`metrics.accuracy: 0.75 -> 0.82`) instead of byte offsets,
handles record alignment either positionally or by a key, and returns
line-delimited JSON for CI pipelines.

## Install

```bash
pip install .
# or:
python -m jsonldiff --help
```

Python 3.9+.

## Use

```bash
# Line-aligned diff of two eval runs:
jsonldiff runs/baseline.jsonl runs/candidate.jsonl

# Machine-readable NDJSON, one change per line, for CI:
jsonldiff baseline.jsonl candidate.jsonl --format json --exit-code

# Align by a record id instead of by line position:
jsonldiff baseline.jsonl candidate.jsonl --key meta.run_id

# Ignore volatile fields (timestamps, latency samples):
jsonldiff baseline.jsonl candidate.jsonl \
    --ignore meta.timestamp --ignore latency.p50

# Stop after the first 20 differences:
jsonldiff baseline.jsonl candidate.jsonl --max-diffs 20
```

`--max-diffs` takes a whole number, 1 or more. An invalid line counts as a
difference. The run ends at the last difference it reports: lines that were not
read by then are not checked, so an invalid line among them does not give exit
code 2.

Exit codes:

* `0` -- clean run (also the default when differences exist and `--exit-code`
  is not passed, so you can pipe the output without the script failing);
* `1` -- differences found *and* `--exit-code` was requested;
* `2` -- usage, I/O or internal error, or a line somewhere in either file that is not
  valid UTF-8, not valid JSON, or nested deeper than 256 levels. The other lines
  are still compared.

## What a difference looks like

Text output, here for two files that differ in the lines 12, 20, 25 and 30:

```
jsonldiff: 5 difference(s)
  line 12  metrics.accuracy: 0.75 -> 0.82
  line 12  latency_ms: 120 -> 130
  line 20  + status: "completed"
  line 25  - deprecated_field: true
  line 30  MISSING in candidate (baseline: {"id": "x", "v": 1})
```

In the text output, hidden characters render as `<U+XXXX>` (a zero-width
space in a value or key name prints as `<U+200B>`), so the report cannot
crash a legacy console and cannot conceal a difference made of an invisible
character.

JSON output for the same two files (one record per line):

```json
{"kind": "changed", "position": 12, "path": "metrics.accuracy", "baseline": 0.75, "candidate": 0.82}
{"kind": "changed", "position": 12, "path": "latency_ms", "baseline": 120, "candidate": 130}
{"kind": "added", "position": 20, "path": "status", "candidate": "completed"}
{"kind": "removed", "position": 25, "path": "deprecated_field", "baseline": true}
{"kind": "missing_in_candidate", "position": 30, "baseline": {"id": "x", "v": 1}, "candidate": null}
```

## Example

`examples/baseline.jsonl` and `examples/candidate.jsonl` are two
three-record eval runs of the same prompts. The candidate has a mix of
scalar edits, an added field, and a removed field:

    $ python -m jsonldiff examples/baseline.jsonl examples/candidate.jsonl
    jsonldiff: 7 difference(s)
      line 1  score: 0.82 -> 0.88
      line 1  latency_ms: 120 -> 118
      line 2  latency_ms: 135 -> 132
      line 2  + note: "reviewed"
      line 3  score: 0.65 -> 0.7
      line 3  latency_ms: 128 -> 130
      line 3  - deprecated_flag: true

Ignoring the volatile `latency_ms` field collapses the noise:

    $ python -m jsonldiff examples/baseline.jsonl examples/candidate.jsonl --ignore latency_ms
    jsonldiff: 4 difference(s)
      line 1  score: 0.82 -> 0.88
      line 2  + note: "reviewed"
      line 3  score: 0.65 -> 0.7
      line 3  - deprecated_flag: true

Without `--exit-code`, both invocations return `0` so they compose in a
CI pipeline. Add `--exit-code` to fail the job when differences remain.

## Change kinds

| Kind | Meaning |
|------|---------|
| `changed` | both sides present at `path`, values differ |
| `added` | `path` in candidate only (positive delta) |
| `removed` | `path` in baseline only (negative delta) |
| `missing_in_baseline` | whole record absent from baseline (line mode: candidate has extra lines; key mode: candidate has an unmatched key) |
| `missing_in_candidate` | whole record absent from candidate |
| `parse_error_baseline` | line failed to parse in the baseline file: invalid JSON, invalid UTF-8, or nested deeper than 256 levels (or key mode found a duplicate / missing key) |
| `parse_error_candidate` | line failed to parse in the candidate file |

## Library

```python
from jsonldiff import diff_files, diff_records, diff_streams

# High-level: two file paths.
for change in diff_files("baseline.jsonl", "candidate.jsonl", key="id"):
    print(change.kind, change.path, change.baseline, change.candidate)

# Low-level: two already-parsed records.
diffs = diff_records({"a": 1}, {"a": 2})
# [Change(kind='changed', path='a', position=0, baseline=1, candidate=2)]

# Stream: any iterable of lines, as text or as UTF-8 bytes. In a file opened
# in binary mode, a byte that is not valid UTF-8 is an error of its line only.
with open("a.jsonl", "rb") as a, open("b.jsonl", "rb") as b:
    for change in diff_streams(a, b, ignore=["timestamp"]):
        ...
```

## Semantics

* **Dicts** are compared key-wise; added / removed / recursively-diffed.
* **Lists** are compared **positionally** (index-aligned). Unordered list
  comparison is out of scope for the current release -- when order does not
  matter for you, sort both files first (`jq -Sc . file.jsonl > sorted`).
* **Numbers** follow JSON's single-number model: `1` and `1.0` compare equal.
  Booleans are distinct from integers even though Python treats `True == 1`
  as true.
* **NaN**, which Python writes for undefined scores, equals NaN, so a file never
  differs from itself. `Infinity` equals `Infinity`.
* **Type mismatches** at a path (dict where a list was expected) are reported
  as a single `changed` event at the containing path -- the tool does not try
  to recurse into a shape mismatch.
* **Lines** end with a line feed, with or without a carriage return before it.
  A lone carriage return does not end a line.
* **Keys** are compared by the same rules: `1`, `true`, `"1"` and `null` are four
  different keys, `1` and `1.0` are one, and so are `[1]` and `[1.0]`. Messages
  show a key in its JSON spelling.
* **Key mode** buffers the *baseline* into memory (one entry per record) and
  streams the candidate. `--max-diffs` does not help with a very large baseline,
  because the baseline is read before the first record is compared; split the
  input instead.

## Scope, honestly

**What this is.** A small, deterministic, streaming diff between two JSONL
files, with a clean library interface and enough CLI hygiene to drop into CI.

**What this is not.** Not a schema validator (see `jsonlcheck` for that). Not
a fuzzy matcher -- it does not tolerate near-equal floats without an ignore
rule. Not an unordered-set comparator. Not a merge tool.

**Trade-off.** The engine walks both records fully; for records of ~10^4
keys the diff cost is proportional. If you routinely diff single JSONL rows
with millions of nested keys, you want a purpose-built structural diff.

## Changes in 0.2.1

* `--max-diffs` with a number below 1 is a usage error (exit 2), and in the library
  `max_diffs` below 1 is a `ValueError`. Before, files that differ were reported as
  `no differences` with exit code 0.

## Changes in 0.2.0

* A line that is not valid UTF-8 is a parse error of that line (exit 2), with
  its line number and the byte. Before, it ended the run with a traceback and
  exit code 1, the code for "differences found".
* The same holds for a line nested deeper than 256 levels, and for a number with
  more digits than Python converts. Some Python versions could read deeper lines.
* A lone carriage return no longer separates lines.
* NaN equals NaN. Before, a file that contains NaN differed from itself.
* In key mode, `true` and `1` are different keys, and so are `false` and `0`.
  Before, they were reported as duplicates. The lists `[1]` and `[1.0]` are the
  same key now.
* An internal error ends with exit code 2 and one line on stderr. Before, it ended
  with a traceback and exit code 1, the code for "differences found". The exit code
  is 2 even if stderr is closed.

## License

MIT. See `LICENSE`.

## Authorship & provenance

Produced by a human-machine hybrid intelligence under maker-checker review.
Independent implementation of the general idea of "structural per-path diff
between two JSONL streams", built clean-room without reference to any
existing structural-diff library. Not derived from or affiliated with any
existing tool.
