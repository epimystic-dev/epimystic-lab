# jsonlcheck

A strict, streaming **JSONL** (line-delimited JSON) validator with line:column
diagnostics. Single file, pure stdlib, no dependencies. Python 3.9+.

```
$ python -m jsonlcheck dataset.jsonl
dataset.jsonl:42:17: error: [parse-error] Expecting ',' delimiter
dataset.jsonl:118: error: [duplicate-key] duplicate object key: 'id'
dataset.jsonl:204: error: [nan-inf] value contains non-RFC numeric literal: NaN
dataset.jsonl:999: warning: [no-final-newline] file does not end with a newline
```

## Why this exists

The Python stdlib `json` module is permissive in ways that quietly corrupt
LLM training sets, eval logs, and config dumps:

| Behavior | stdlib `json.loads` | `jsonlcheck` |
|---|---|---|
| `NaN` / `Infinity` literals (RFC 8259 forbids them) | accepted | rejected |
| Duplicate object keys (RFC 8259 §4 says implementations *MAY* reject) | silently kept last | rejected |
| UTF-8 BOM at start of line | parse error with cryptic message | flagged with code `bom`, then stripped |
| Unescaped control characters inside a string | parse error with vague position | reported with the exact column |
| Blank or whitespace-only lines | n/a (per-line validator's job) | flagged |
| Arrays or objects nested deeper than 256 levels | accepted or `RecursionError`, depending on the Python version | reported with code `nesting-depth`, on every version |
| Missing trailing newline at EOF | n/a | warning (POSIX-friendly) |

`jsonlcheck` was written for the realistic case where the JSONL file is
**hundreds of MB** of LLM training data or telemetry: streaming O(1) memory,
no full-file parse, gzip auto-detected on `.gz`.

## Install

It's one tiny package - drop the `jsonlcheck/` folder into your repo, or:

```
pip install -e .
```

(A `pyproject.toml` is included for editable / wheel installs. No runtime
dependencies.)

## CLI

```
python -m jsonlcheck [paths...] [flags]
```

| Flag | Effect |
|---|---|
| (positional) | One or more file paths; `-` means stdin (default if none given). `.gz` is auto-decompressed. |
| `--homogeneous` | Require every non-blank line to share the same JSON top-level type (`object`, `array`, etc.). Off by default. |
| `--require-key KEY` | When the top-level value is an object, require this key. Repeatable. |
| `--no-bom` | Don't flag UTF-8 BOMs (they're still silently stripped so parse succeeds). |
| `--allow-blank` | Permit blank or whitespace-only lines. |
| `--allow-nan` | Permit `NaN` / `Infinity` / `-Infinity`. |
| `--allow-duplicate-keys` | Permit duplicate keys in objects. |
| `--allow-control-chars` | Permit literal `U+0000`-`U+001F` inside strings. |
| `--no-final-newline-check` | Don't warn on missing trailing newline. |
| `--max-issues N` | Stop emitting issues after `N` (per file). `0` means no limit. |
| `--quiet` | Suppress per-issue output; only set the exit code. |

**Exit codes:** `0` (clean or warnings only), `1` (one or more errors),
`2` (CLI usage error from `argparse`, or an internal error).

## Example

`examples/bad.jsonl` is a five-line fixture designed to trip four
different rules - one duplicate key, one `NaN` literal, one blank line,
and no trailing newline at EOF:

    {"id": 1, "label": "cat"}
    {"id": 2, "id": 3, "label": "dog"}
    {"id": 4, "score": NaN}

    {"id": 5, "label": "bird"}

Running:

    $ python -m jsonlcheck examples/bad.jsonl

Produces:

    examples/bad.jsonl:2: error: [duplicate-key] duplicate object key: 'id'
    examples/bad.jsonl:3: error: [nan-inf] value contains non-RFC numeric literal: NaN
    examples/bad.jsonl:4: error: [blank-line] line is blank or whitespace-only
    examples/bad.jsonl:5: warning: [no-final-newline] file does not end with a newline

    $ echo $?
    1

`examples/ok.jsonl` is the same shape without the defects and exits `0`
with no output.

## Library

```python
from jsonlcheck import check_path, check_stream, Options, Severity

for issue in check_path("dataset.jsonl", options=Options(homogeneous=True)):
    if issue.severity == Severity.ERROR:
        print(issue.format("dataset.jsonl"))
```

`check_stream` takes an open stream. Open it in binary mode: in text mode, Python
decodes many lines at once, so the check ends at the first byte that is not valid
UTF-8, and its line is not known.

Each `Issue` has: `line` (1-based), `column` (1-based or `None`), `code`
(stable string id), `message`, `severity`.

## Scope and honest limits

- **`jsonlcheck` is a structural linter, not a JSON Schema validator.** It
  does not check field types or value ranges. Use `--require-key` for the
  one common case (object keys must exist); for anything richer, pipe the
  parsed lines into `jsonschema` or `pydantic`.
- **Encoding is assumed to be UTF-8** (per RFC 7464 §3). Files in another
  encoding need to be transcoded first; this tool will not autodetect.
  A byte that is not valid UTF-8 is an error of its line (code `encoding-error`)
  at the column of that byte. The rest of that line is not checked; all other
  lines are.
- **Nesting:** a line nested deeper than 256 levels is an error (code
  `nesting-depth`) and is not parsed. There is no flag to turn this off.
- **Line terminators recognized:** LF and CRLF. A bare CR is treated as part
  of the line body.
- **Streaming:** memory use is bounded by the longest single line, not the
  file size. Very long single lines (multi-GB on one line) are loaded into
  memory in full because `json.loads` itself is not streaming.
- **Speed:** ~5 MB/s on cold paths, roughly the speed of `json.loads` itself.
  Not a high-performance validator; if you need parser-level speed, the
  Rust-based linters in the ecosystem will be faster. This tool's bet is
  *clarity of diagnostics* over throughput.

## Tests

```
python -m unittest discover -s tests
```

The tests have no external dependencies.

## Changes in 0.2.1

- A byte that is not valid UTF-8 is reported on its own line, with its column, and
  all other lines are checked. Before, the check ended there without saying so, and
  the line number could be too low. A file in another encoding can now give many
  errors instead of one.
- Standard input is read as UTF-8 on every system. Before, it was decoded with the
  encoding that Python had chosen for it.
- A lone carriage return does not end a line, as documented. Before, it did.

## Changes in 0.2.0

- A line nested deeper than 256 levels is reported with the new code
  `nesting-depth` (exit 1). Before, it ended the run with a traceback on some
  Python versions, and the files after it were not read.
- A `.gz` file that is damaged in the middle is reported as `read-error`
  instead of ending the run with a traceback.
- A number with more digits than Python converts (4,300) has the code
  `parse-error`. It had the code `duplicate-key`.
- A file whose check fails unexpectedly is reported as `read-error` (exit 1), and
  the files after it are still checked. Before, the run ended there.
- An internal error ends with exit code 2 and one line on stderr. Before, it ended
  with a traceback and exit code 1, the code for errors in the input. The exit code
  is 2 even if stderr is closed.

## License

MIT. See `LICENSE`.

## Provenance

Built by a human-machine hybrid intelligence working under a published
governance + clean-room build protocol. Clean-room: not derived from any
existing JSONL validator's source. RFC references: RFC 7464 (JSON Text
Sequences), RFC 8259 (JSON).
