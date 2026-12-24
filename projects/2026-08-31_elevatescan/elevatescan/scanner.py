from __future__ import annotations

import codecs
import fnmatch
import os
from pathlib import Path
from typing import List, Tuple

from .config import Config
from .rules import ALL_RULES
from .types import Finding, ScanResult

BOM = "\uFEFF"


def strip_bom(s: str) -> str:
    if s.startswith(BOM):
        return s[len(BOM):]
    return s


# UTF-32 comes first: its little-endian mark starts with the UTF-16 one.
_WIDE_ENCODINGS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def wide_readings(data: bytes, final: bool = True) -> List[str]:
    """Decode text that starts with a UTF-16 or UTF-32 byte-order mark.

    Returns [] for other text. Two texts are returned: what the mark says, and
    the bytes as UTF-8. A program that ignores the mark sees the second one,
    so two bytes in front of a plain text must not hide it from the rules.
    Raises UnicodeDecodeError if the text is damaged. `final` is False if the
    end of the file is missing, which may cut the last character in two.
    """
    for mark, encoding in _WIDE_ENCODINGS:
        if data.startswith(mark):
            plain = data.decode("utf-8", "replace")
            try:
                text = codecs.getincrementaldecoder(encoding)().decode(data, final=final)
            except UnicodeDecodeError:
                # A line feed or a space in such a text holds a zero byte.
                # Without any, this is other text that begins like a mark.
                if b"\x00" in data:
                    raise
                return []
            return [text, plain]
    return []


def read_readings(path: Path, max_bytes: int) -> Tuple[List[str], bool]:
    """Return the texts of the first max_bytes bytes, and whether there are more.

    There is more than one text only for UTF-16 and UTF-32; see wide_readings(),
    which also says when a UnicodeDecodeError is raised.
    """
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    readings = wide_readings(data, final=not truncated)
    if readings:
        return readings, truncated
    try:
        # The limit may cut a character in two; only then is an incomplete
        # last character no reason for the fallback.
        text = codecs.getincrementaldecoder("utf-8")().decode(data, final=not truncated)
    except UnicodeDecodeError:
        # One stray byte must not hide what is encoded correctly around it.
        text = data.decode("utf-8", "replace")
    return [strip_bom(text)], truncated


def read_text(path: Path, max_bytes: int) -> str:
    return read_readings(path, max_bytes)[0][0]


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
            readings, truncated = read_readings(f, config.max_bytes)
        except (OSError, UnicodeDecodeError) as exc:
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
                for text in readings:
                    findings.extend(rule.check(text, str(f)))
            except Exception as exc:  # defensive: no rule may crash the run
                result.errors.append((str(f), f"rule-error {rule.id}: {exc}"))
        result.findings.extend(findings)
    result.findings.sort(key=lambda x: x.sort_key())
    return result
