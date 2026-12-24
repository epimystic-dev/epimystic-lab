"""Filesystem discovery + orchestration."""

import codecs
import os
import stat
from typing import List, Optional, Tuple

from .config import Config
from .parse import parse_document
from .rules import evaluate
from .types import FileReport, Finding, ScanReport, Severity


def _may_be_file(path: str) -> bool:
    """True for a file, and for what the system does not let us look at.

    read_file() then names the reason.
    """
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except PermissionError:
        return True
    except OSError:
        # A link to nowhere holds nothing. Anything else was listed and is there,
        # for example a file whose path is too long for Windows.
        return not os.path.islink(path)


def discover_counted(
    root: str, cfg: Config, onerror=lambda error: None
) -> Tuple[List[str], int]:
    """Return canonical instruction-file paths under root, sorted deterministically,
    at most cfg.max_files of them, and how many there are.

    onerror is called once with the OSError of each folder that cannot be listed.

    A single file path (not a directory) is treated as its own singleton candidate
    regardless of filename -- callers that need discovery filtering should pass a
    directory.
    """
    if os.path.isfile(root):
        return [os.path.normpath(root)], 1
    if not os.path.isdir(root):
        return [], 0

    hits: List[str] = []
    locked = set()
    lowered_targets = {t.lower(): t for t in cfg.files}

    for target in cfg.files:
        candidate = os.path.join(root, target)
        if os.path.isfile(candidate):
            hits.append(os.path.normpath(candidate))
            continue
        # case-insensitive fallback for canonical root-relative names
        target_dir = os.path.dirname(target)
        target_base = os.path.basename(target)
        dir_path = os.path.join(root, target_dir) if target_dir else root
        try:
            for entry in os.listdir(dir_path):
                if entry.lower() == target_base.lower():
                    full = os.path.join(dir_path, entry)
                    if _may_be_file(full):
                        hits.append(os.path.normpath(full))
        except OSError as e:
            # Most repositories have no .github folder; that is not an error.
            there = isinstance(e, PermissionError) or os.path.isdir(dir_path)
            if there and dir_path not in locked:
                locked.add(dir_path)
                onerror(e)

    # de-duplicate while preserving deterministic order
    seen = set()
    unique = []
    for p in sorted(hits):
        if p not in seen:
            seen.add(p)
            unique.append(p)

    matched = len(unique)
    if cfg.max_files and matched > cfg.max_files:
        unique = unique[: cfg.max_files]
    return unique, matched


def discover_files(root: str, cfg: Config) -> List[str]:
    """The file list of discover_counted() without the count."""
    return discover_counted(root, cfg)[0]


# UTF-32 comes first: its little-endian mark starts with the UTF-16 one.
_WIDE_ENCODINGS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def _is_plain_text(data: bytes, final: bool) -> bool:
    """True if there is flawless UTF-8 without a zero byte after a UTF-16 mark."""
    try:
        codecs.getincrementaldecoder("utf-8")().decode(data[2:], final)
    except UnicodeDecodeError:
        return False
    return b"\x00" not in data


def wide_text(data: bytes, final: bool = True) -> Tuple[Optional[str], Optional[str]]:
    """Decode text that starts with a UTF-16 or UTF-32 byte-order mark.

    Returns (text, damage). If the bytes are not what the mark says, `damage` is
    the reason and the text has U+FFFD in place of what cannot be decoded. The
    text is None for other text, and if there is no zero byte: every line feed,
    space and English letter in such a text holds one, so no rule could match.
    Without any, plain text behind two stray bytes is no damage either.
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
                if _is_plain_text(data, final):
                    return None, None
                damage = str(e)
                text = decoder("replace").decode(data, final)
            return (text if b"\x00" in data else None), damage
    return None, None


def _read_capped(
    path: str, cfg: Config
) -> Tuple[List[str], int, Optional[str], bool, Optional[str]]:
    """Return (texts, bytes_read, error, truncated, damage).

    bytes_read is the on-disk size we ingested (capped at cfg.max_bytes). BOM is
    stripped from the text. If UTF-8 decode fails, we fall back to latin-1.
    A UTF-16 or UTF-32 byte-order mark gives a second text, which comes first;
    see wide_text(), also for `damage`. A program that ignores the mark sees the
    other one, so a mark in front of a plain text must not hide it.
    """
    try:
        size = os.path.getsize(path)
    except OSError as e:
        return [""], 0, "stat_failed: " + str(e), False, None
    try:
        with open(path, "rb") as fh:
            data = fh.read(cfg.max_bytes)
            truncated = bool(fh.read(1))
    except OSError as e:
        return [""], 0, "read_failed: " + str(e), False, None
    wide, damage = wide_text(data, final=not truncated)
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="replace")
    bytes_read = min(size, len(data) + (3 if size > cfg.max_bytes else 0))
    texts = [text] if wide is None else [wide, text]
    return texts, min(size, cfg.max_bytes), None, truncated, damage


def read_file(path: str, cfg: Config) -> Tuple[str, int, Optional[str]]:
    """Return (text, bytes_read, error): the first text of _read_capped()."""
    texts, bytes_read, error = _read_capped(path, cfg)[:3]
    return texts[0], bytes_read, error


def _evaluate_texts(
    path: str, texts: List[str], cfg: Config, bytes_read: int
) -> List[Finding]:
    """Lint the first text, and add the findings of the second if it is one.

    The second reading of an ordinary UTF-16 file is no text and matches no rule
    above INFO, except for the file size, which the first one reports too.
    """
    findings: List[Finding] = []
    for number, text in enumerate(texts):
        known = set(findings)
        more = [
            f for f in evaluate(parse_document(path, text), cfg, bytes_read)
            if f not in known
        ]
        if number == 0 or any(f.severity != Severity.INFO for f in more):
            findings.extend(more)
    return findings


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return type(exc).__name__ + ": " + text


def scan_path(root: str, cfg: Optional[Config] = None) -> ScanReport:
    cfg = cfg or Config()
    report = ScanReport(root=os.path.normpath(root))
    files, matched = discover_counted(
        root, cfg,
        onerror=lambda e: report.file_reports.append(FileReport(
            path=os.path.normpath(e.filename), read_error="list_failed: " + str(e),
        )),
    )
    if matched > len(files):
        report.incomplete.append(
            "inventory truncated: scanned " + str(len(files)) + " of "
            + str(matched) + " candidate files; raise --max-files"
        )
    for path in files:
        fr = FileReport(path=path)
        report.file_reports.append(fr)
        try:
            texts, fr.bytes_read, fr.read_error, truncated, damage = _read_capped(path, cfg)
            if truncated:
                report.incomplete.append(
                    path + ": read in part: only the first " + str(cfg.max_bytes)
                    + " bytes were linted; raise --max-bytes"
                )
            if damage is not None:
                report.incomplete.append(
                    path + ": damaged text: " + damage
                    + "; only what could be decoded was linted"
                )
            if fr.read_error is None:
                fr.findings = _evaluate_texts(path, texts, cfg, fr.bytes_read)
        except Exception as e:
            # Whatever happens to one file, the others are still linted.
            fr.read_error = "check_failed: " + _reason(e)
    return report
