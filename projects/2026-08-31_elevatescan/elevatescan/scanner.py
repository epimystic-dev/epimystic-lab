from __future__ import annotations

import codecs
import fnmatch
import os
from pathlib import Path
from typing import List, Tuple

from .config import Config
from .rules import ALL_RULES
from .types import Finding, ScanResult

BOM = "﻿"


def strip_bom(s: str) -> str:
    if s.startswith(BOM):
        return s[len(BOM):]
    return s


def read_text_capped(path: Path, max_bytes: int) -> Tuple[str, bool]:
    """Return the text of the first max_bytes bytes, and whether there are more."""
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    try:
        # The limit may cut a character in two; only then is an incomplete
        # last character no reason to fall back to latin-1.
        text = codecs.getincrementaldecoder("utf-8")().decode(data, final=not truncated)
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    return strip_bom(text), truncated


def read_text(path: Path, max_bytes: int) -> str:
    return read_text_capped(path, max_bytes)[0]


def _matches_any_glob(name: str, globs: List[str]) -> bool:
    lower = name.lower()
    for g in globs:
        if fnmatch.fnmatch(lower, g.lower()):
            return True
    return False


def discover_counted(path: Path, globs: List[str], max_files: int) -> Tuple[List[Path], int]:
    """Return (files, matched): at most max_files files, and how many matched."""
    if not path.exists():
        return [], 0
    if path.is_file():
        if _matches_any_glob(path.name, globs):
            return [path], 1
        return [], 0
    matches: List[Path] = []
    matched = 0
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for fname in sorted(files):
            if _matches_any_glob(fname, globs):
                matched += 1
                if len(matches) < max_files:
                    matches.append(Path(root) / fname)
    return matches, matched


def discover(path: Path, globs: List[str], max_files: int) -> List[Path]:
    return discover_counted(path, globs, max_files)[0]


def scan_path(path: Path, config: Config) -> ScanResult:
    result = ScanResult()
    files, matched = discover_counted(path, config.globs, config.max_files)
    result.files_scanned = len(files)
    if matched > len(files):
        result.incomplete.append(
            f"inventory truncated: scanned {len(files)} of {matched} "
            "candidate files; raise --max-files"
        )
    enabled_rules = [r for r in ALL_RULES if r.id not in config.disabled_rules]
    for f in files:
        try:
            text, truncated = read_text_capped(f, config.max_bytes)
        except OSError as exc:
            result.errors.append((str(f), f"read-error: {exc}"))
            continue
        if truncated:
            result.incomplete.append(
                f"{f}: read in part: only the first {config.max_bytes} bytes "
                "were searched; raise --max-bytes"
            )
        findings: List[Finding] = []
        for rule in enabled_rules:
            try:
                findings.extend(rule.check(text, str(f)))
            except Exception as exc:  # defensive: no rule may crash the run
                result.errors.append((str(f), f"rule-error {rule.id}: {exc}"))
        result.findings.extend(findings)
    result.findings.sort(key=lambda x: x.sort_key())
    return result
