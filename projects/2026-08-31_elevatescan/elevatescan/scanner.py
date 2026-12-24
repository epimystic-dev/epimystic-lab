from __future__ import annotations

import codecs
import fnmatch
import os
import re
from pathlib import Path
from typing import List, Optional, Tuple

from ._walk import walk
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


# A byte that is no UTF-8 becomes the latin-1 letter with its number.
_STRAY_BYTES = {0xDC00 + byte: byte for byte in range(0x80, 0x100)}


def decode_loosely(data: bytes) -> str:
    """UTF-8, with the bytes that are none read as latin-1.

    To read all of a text as latin-1 because of one such byte would turn the
    invisible characters in it into ordinary letters.
    """
    return data.decode("utf-8", "surrogateescape").translate(_STRAY_BYTES)


_PRIVATE_USE = re.compile("[\ue000-\uf8ff\U000f0000-\U000ffffd\U00100000-\U0010fffd]")


def _is_plain_text(data: bytes, final: bool) -> bool:
    """True if there is flawless UTF-8 without a zero byte after a UTF-16 mark."""
    try:
        codecs.getincrementaldecoder("utf-8")().decode(data[2:], final)
    except UnicodeDecodeError:
        return False
    return b"\x00" not in data


def wide_readings(
    data: bytes, final: bool = True
) -> Tuple[List[str], Optional[UnicodeDecodeError]]:
    """Decode text that starts with a UTF-16 or UTF-32 byte-order mark.

    Returns (texts, damage), and ([], None) for other text. There are two texts:
    what the mark says, and the bytes as UTF-8. A program that ignores the mark
    sees the second one, so two bytes in front of a plain text must not hide it
    from the rules. The bytes of common Chinese words in UTF-16 look like
    private-use characters there, so these are kept only in plain text.
    If the bytes are not what the mark says, `damage` is the
    reason and the first text has U+FFFD in place of what cannot be decoded.
    `final` is False if the end of the file is missing, which may cut the last
    character in two; that is no damage.
    """
    for mark, encoding in _WIDE_ENCODINGS:
        if data.startswith(mark):
            decoder = codecs.getincrementaldecoder(encoding)
            damage = None
            try:
                text = decoder().decode(data, final)
            except UnicodeDecodeError as e:
                # A line feed or a space in such a text holds a zero byte.
                # Without any, and if every byte makes sense as UTF-8, this is
                # plain text behind two stray bytes.
                if _is_plain_text(data, final):
                    return [], None
                damage = e
                text = decoder("replace").decode(data, final)
            other = decode_loosely(data)
            if not _is_plain_text(data, final):
                other = _PRIVATE_USE.sub("?", other)
            return [text, other], damage
    return [], None


def read_readings(
    path: Path, max_bytes: int
) -> Tuple[List[str], bool, Optional[UnicodeDecodeError]]:
    """Return (texts, truncated, damage) for the first max_bytes bytes.

    `truncated` says whether there are more. There is more than one text, and
    there can be damage, only for UTF-16 and UTF-32; see wide_readings().
    """
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    readings, damage = wide_readings(data, final=not truncated)
    if readings:
        return readings, truncated, damage
    try:
        # The limit may cut a character in two; only then is an incomplete
        # last character no reason for the fallback.
        text = codecs.getincrementaldecoder("utf-8")().decode(data, final=not truncated)
    except UnicodeDecodeError:
        text = decode_loosely(data)
    return [strip_bom(text)], truncated, None


def read_text(path: Path, max_bytes: int) -> str:
    """Return the text. Raises UnicodeDecodeError if a UTF-16 or UTF-32 text is damaged."""
    readings, _, damage = read_readings(path, max_bytes)
    if damage is not None:
        raise damage
    return readings[0]


def _matches_any_glob(name: str, globs: List[str]) -> bool:
    lower = name.lower()
    for g in globs:
        if fnmatch.fnmatch(lower, g.lower()):
            return True
    return False


def discover_counted(
    path: Path, globs: List[str], max_files: int, onerror=lambda error: None
) -> Tuple[List[Path], int]:
    """Return (files, matched): at most max_files files, and how many matched.

    onerror is called with the OSError of each folder that cannot be listed.
    """
    if not path.exists():
        return [], 0
    if path.is_file():
        if _matches_any_glob(path.name, globs):
            return [path], 1
        return [], 0
    matches: List[Path] = []
    matched = 0
    top = str(path)
    for root, dirs, files in walk(top, onerror):
        dirs.sort()
        for fname in sorted(files):
            if _matches_any_glob(fname, globs):
                matched += 1
                if len(matches) < max_files:
                    matches.append(Path(root) / fname)
    return matches, matched


def discover(path: Path, globs: List[str], max_files: int) -> List[Path]:
    return discover_counted(path, globs, max_files)[0]


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return type(exc).__name__ + ": " + text


def scan_path(path: Path, config: Config) -> ScanResult:
    result = ScanResult()
    files, matched = discover_counted(
        path, config.globs, config.max_files,
        onerror=lambda e: result.errors.append(
            (str(e.filename), f"read-error: cannot list folder: {e}")
        ),
    )
    result.files_scanned = len(files)
    if matched > len(files):
        result.incomplete.append(
            f"inventory truncated: scanned {len(files)} of {matched} "
            "candidate files; raise --max-files"
        )
    enabled_rules = [r for r in ALL_RULES if r.id not in config.disabled_rules]
    for f in files:
        try:
            readings, truncated, damage = read_readings(f, config.max_bytes)
        except OSError as exc:
            result.errors.append((str(f), f"read-error: {exc}"))
            continue
        except Exception as exc:
            result.errors.append((str(f), f"read-error: {_reason(exc)}"))
            continue
        if damage is not None:
            # What can be read of the file is still searched.
            result.errors.append((str(f), f"read-error: {damage}"))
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
                result.errors.append((str(f), f"rule-error {rule.id}: {_reason(exc)}"))
        result.findings.extend(findings)
    result.findings.sort(key=lambda x: x.sort_key())
    return result
