"""Filesystem discovery + safe source reads."""

from __future__ import annotations

import ast
import os
from pathlib import Path
from typing import List, Optional, Tuple

from oraclecheck._walk import walk
from oraclecheck.config import Config
from oraclecheck.parse import parse_source, strip_bom
from oraclecheck.rules import evaluate_module
from oraclecheck.types import Finding, ScanResult


def infer_sut_module(path: str) -> Optional[str]:
    """Heuristic: given `tests/test_foo.py` -> 'foo'; `test_foo.py` -> 'foo';
    `foo_test.py` -> 'foo'. Returns None for filenames that don't match.
    """
    name = os.path.basename(path)
    stem, ext = os.path.splitext(name)
    if ext != ".py":
        return None
    if stem.startswith("test_"):
        return stem[len("test_"):]
    if stem.endswith("_test"):
        return stem[: -len("_test")]
    if stem == "tests":
        return None
    return None


def discover_counted(
    root: str, config: Config, onerror=lambda error: None
) -> Tuple[List[str], int]:
    """Return absolute paths of test files under `root`, respecting max_files,
    and the number of files that matched. `onerror` is called with the OSError
    of each folder that cannot be listed.

    Discovery order: deterministic sort by relative path.
    A single-file path is returned unmodified as a singleton if it exists.
    """
    root_path = Path(root)
    if not root_path.exists():
        return [], 0
    if root_path.is_file():
        return [str(root_path.resolve())], 1

    matches: List[str] = []
    top = str(root_path)
    for dirpath, dirnames, filenames in walk(top, onerror):
        dirnames.sort()
        for fn in sorted(filenames):
            fn_lower = fn.lower()
            for pat in config.test_globs:
                if _fnmatch_ci(fn_lower, pat.lower()):
                    matches.append(str(Path(dirpath) / fn))
                    break
    matches.sort()
    return matches[: config.max_files], len(matches)


def discover_test_files(root: str, config: Config) -> List[str]:
    """The file list of discover_counted() without the count."""
    return discover_counted(root, config)[0]


def _fnmatch_ci(name: str, pat: str) -> bool:
    """Simple case-insensitive glob: only *, ?; no character classes."""
    from fnmatch import fnmatchcase
    return fnmatchcase(name, pat)


def _read_capped(
    path: str, config: Config
) -> Tuple[Optional[str], Optional[str], bool]:
    """Read at most max_bytes. Returns (source, err, truncated)."""
    try:
        with open(path, "rb") as f:
            raw = f.read(config.max_bytes + 1)
        truncated = len(raw) > config.max_bytes
        if truncated:
            raw = raw[: config.max_bytes]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
        return strip_bom(text), None, truncated
    except FileNotFoundError:
        return None, f"file not found: {path}", False
    except PermissionError:
        return None, f"permission denied: {path}", False
    except OSError as e:
        return None, f"read error: {path}: {e}", False


def read_source(path: str, config: Config) -> Tuple[Optional[str], Optional[str]]:
    """Read a file to text. Returns (source, err). Enforces max_bytes."""
    text, err, _truncated = _read_capped(path, config)
    return text, err


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return type(exc).__name__ + ": " + text


def scan_tree(root: str, config: Config) -> Tuple[List[ScanResult], List[str]]:
    """Discover and evaluate every test file under `root`.

    Returns the per-file ScanResult list (with findings or error, findings
    within each file sorted) and messages about what the scan left out.
    """
    locked: List[OSError] = []
    files, matched = discover_counted(root, config, onerror=locked.append)
    incomplete: List[str] = []
    if matched > len(files):
        incomplete.append(
            f"inventory truncated: scanned {len(files)} of {matched} "
            "candidate files; raise --max-files"
        )
    results: List[ScanResult] = [
        ScanResult(path=str(e.filename), error=f"cannot list folder: {e}")
        for e in locked
    ]
    for f in files:
        result = ScanResult(path=f)
        results.append(result)
        try:
            text, err, truncated = _read_capped(f, config)
            if truncated:
                # The rest of a file can hold any number of tests, and a cut
                # source may still parse.
                err = f"larger than --max-bytes {config.max_bytes}; not scanned"
            if err is not None:
                result.error = err
                continue
            # Per-file SUT hint; fall back to config.sut_module if set.
            sut = config.sut_module or infer_sut_module(f)
            per_file_cfg = _with_sut(config, sut)
            module = parse_source(text or "", f)
            if module is None:
                result.error = "syntax error"
            else:
                result.findings = evaluate_module(module, text or "", f, per_file_cfg)
        except (RecursionError, MemoryError):
            # The rules walk an expression recursively, so they can give up
            # on one that the parser accepted.
            result.error = "expression nested too deeply to analyse"
        except Exception as exc:
            # Whatever happens to one file, the others are still judged.
            result.error = "cannot check file: " + _reason(exc)
    return results, incomplete


def scan_path(root: str, config: Config) -> List[ScanResult]:
    """The per-file results of scan_tree() without its messages."""
    return scan_tree(root, config)[0]


def _with_sut(config: Config, sut: Optional[str]) -> Config:
    return Config(
        max_files=config.max_files,
        max_bytes=config.max_bytes,
        test_globs=config.test_globs,
        test_dirs=config.test_dirs,
        assert_methods=config.assert_methods,
        sut_module=sut,
        include_info=config.include_info,
        strict=config.strict,
        disabled_rules=config.disabled_rules,
    )
