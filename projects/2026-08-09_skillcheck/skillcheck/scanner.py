"""Filesystem scanner for skillcheck.

Discovers the skill, agent and instruction files of a repo checkout at any
depth, in a deterministic order and up to a file limit, and reads each file
with a size cap. A byte-order mark says that a file is UTF-16 or UTF-32;
any other file is UTF-8, and a byte that is none is read as latin-1. Whatever is left
out is named in the report. Independent of the rules engine.
"""

from __future__ import annotations

import codecs
import errno
import os
import re
from fnmatch import fnmatchcase
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from skillcheck.rules import evaluate_text, evaluate_structural
from skillcheck.verdict import Finding, Report, Verdict, Severity


CANONICAL_FILENAMES = frozenset(
    n.lower()
    for n in (
        "SKILL.md",
        "skill.md",
        "AGENT.md",
        "agent.md",
        "AGENTS.md",
        "agents.md",
        "SKILLS.md",
        "skills.md",
    )
)

CANONICAL_DIRECTORIES = ("skills", ".skills", "agents", ".agents", "prompts", ".prompts")

SKILL_SUFFIXES = (".skill.md", ".agent.md")

# Files that coding assistants load as standing instructions, at any depth.
INSTRUCTION_FILENAMES = frozenset((
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    "copilot-instructions.md",
))
INSTRUCTION_SUFFIXES = (".mdc", ".instructions.md", ".prompt.md")

# Prose below a canonical directory. Program code is not read, because many
# packages contain a folder called agents.
TEXT_SUFFIXES = (".md", ".mdc", ".markdown", ".txt")

SKIPPED_DIRECTORIES = frozenset(
    (".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__")
)
# Below a canonical directory, "build" or "dist" can be the name of a skill.
SKIPPED_IN_CANONICAL_DIRECTORIES = frozenset((".git", "node_modules", "__pycache__"))

FILE_SIZE_CAP_BYTES = 512 * 1024
DEFAULT_MAX_FILES = 1000


def _is_skill_definition(rel_path: str) -> bool:
    """True for a file that defines a skill or an agent.

    `rel_path` is the path below the root, with forward slashes. Only these
    files are expected to declare capabilities (SKILLCHECK-009).
    """
    folder, _, name = rel_path.rpartition("/")
    low = name.lower()
    if low.endswith(SKILL_SUFFIXES):
        return True
    if folder:
        # Below the root, names such as agents.md are usually documentation.
        return low == "skill.md" or name == "AGENTS.md"
    return low in CANONICAL_FILENAMES


def _is_candidate(rel_path: str, in_canonical_dir: bool) -> bool:
    name = rel_path.rpartition("/")[2]
    low = name.lower()
    return (
        _is_skill_definition(rel_path)
        or name in INSTRUCTION_FILENAMES
        or low.endswith(INSTRUCTION_SUFFIXES)
        or (in_canonical_dir and low.endswith(TEXT_SUFFIXES))
    )


def _is_canonical_dir(name: str) -> bool:
    return name.lower() in CANONICAL_DIRECTORIES


def _is_junction(path: str) -> bool:
    try:
        return bool(getattr(os.lstat(path), "st_reparse_tag", 0))
    except OSError:
        return False


def discover_candidates(
    root: str,
    exclude: Sequence[str] = (),
    onerror: Optional[Callable[[OSError], None]] = None,
) -> List[Tuple[str, bool]]:
    """Return (absolute path, is a skill definition) for every candidate.

    Walks the whole tree below `root` except SKIPPED_DIRECTORIES (below a
    canonical directory only SKIPPED_IN_CANONICAL_DIRECTORIES) and whatever
    matches a glob in `exclude`; the globs are matched against the path below
    the root, and a folder that matches is not entered. A folder that cannot
    be listed is passed to `onerror` as an OSError.

    A symbolic link to a folder is followed only if it is a canonical
    directory or lies below one. Links that form a loop do no harm.
    """
    root = os.path.abspath(root)
    found: List[Tuple[str, bool]] = []
    entered = set()
    patterns = [glob.replace(os.sep, "/").rstrip("/") for glob in exclude]

    pending = [(root, "", _is_canonical_dir(os.path.basename(root)))]
    while pending:
        folder, prefix, in_canonical_dir = pending.pop()
        key = (os.path.realpath(folder), in_canonical_dir)
        if key in entered:
            continue
        entered.add(key)
        skipped = (
            SKIPPED_IN_CANONICAL_DIRECTORIES if in_canonical_dir
            else SKIPPED_DIRECTORIES
        )
        try:
            with os.scandir(folder) as listing:
                entries = sorted(listing, key=lambda entry: entry.name)
        except OSError as e:
            # A Windows junction to nowhere holds nothing to judge.
            nowhere = isinstance(e, FileNotFoundError) and _is_junction(folder)
            if onerror is not None and not nowhere:
                onerror(e)
            continue
        for entry in entries:
            name = entry.name
            full = os.path.join(folder, name)
            rel_path = prefix + name
            if any(fnmatchcase(rel_path, pattern) for pattern in patterns):
                continue
            try:
                is_folder = entry.is_dir()
            except PermissionError:
                # A link into a closed folder. Trying to list it names the reason.
                is_folder = not _is_candidate(rel_path, in_canonical_dir)
            except OSError:
                is_folder = False
            if is_folder:
                inside = in_canonical_dir or _is_canonical_dir(name)
                if name in skipped:
                    continue
                if os.path.islink(full) and not inside:
                    continue
                if os.name == "nt" and name[-1:] in (".", " "):
                    # Windows drops this character and would open another folder.
                    if onerror is not None:
                        onerror(FileNotFoundError(
                            errno.ENOENT, "Windows cannot open this name", full))
                    continue
                pending.append((full, rel_path + "/", inside))
            elif _is_candidate(rel_path, in_canonical_dir):
                found.append((full, _is_skill_definition(rel_path)))

    found.sort(key=lambda c: (
        os.path.dirname(c[0]).lower(), os.path.basename(c[0]).lower(), c[0],
    ))
    # One file can have two names, for example CLAUDE.md linked to AGENTS.md.
    unique: Dict[str, Tuple[str, bool]] = {}
    for full, is_definition in found:
        first, known = unique.get(os.path.realpath(full), (full, False))
        unique[os.path.realpath(full)] = (first, known or is_definition)
    return list(unique.values())


def discover_skill_files(
    root: str,
    max_files: int = DEFAULT_MAX_FILES,
    exclude: Sequence[str] = (),
) -> List[str]:
    """Return a deterministic list of absolute paths of candidate skill files
    under `root`, at most `max_files` of them.

    A single-file `root` is returned as it is, whatever its name.
    """
    if not os.path.exists(root):
        return []
    if os.path.isfile(root):
        return [os.path.abspath(root)]
    return [path for path, _ in discover_candidates(root, exclude)][:max_files]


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


def _read_readings(path: str) -> Tuple[List[str], Optional[str]]:
    """Return (texts, error). There is more than one text only for UTF-16 and
    UTF-32; see wide_readings(). If such a file is damaged, there are texts and
    an error. Enforces FILE_SIZE_CAP_BYTES, strips UTF-8 BOM, reads the bytes of
    other text that are not valid UTF-8 as latin-1.
    """
    try:
        size = os.path.getsize(path)
    except OSError as e:
        return [], f"cannot stat {path}: {e}"
    if size > FILE_SIZE_CAP_BYTES:
        return [], f"file too large ({size} > {FILE_SIZE_CAP_BYTES}): {path}"
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        return [], f"cannot read {path}: {e}"
    readings, damage = wide_readings(raw)
    if damage is not None:
        return readings, f"cannot decode {path}: {damage}"
    if readings:
        return readings, None
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = decode_loosely(raw)
    return [text], None


def read_skill_file(path: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (text, error). The text is None if there is an error."""
    readings, err = _read_readings(path)
    return (readings[0] if err is None else None), err


def _reason(exc: BaseException) -> str:
    """The type and the text of an exception, on one line of plain ASCII."""
    try:
        text = ascii(str(exc))[1:-1]
    except Exception:
        text = "(no message)"
    return type(exc).__name__ + ": " + text


def scan_path(
    path: str,
    max_files: int = DEFAULT_MAX_FILES,
    exclude: Sequence[str] = (),
) -> Report:
    """Scan `path` (file or directory) and return a Report."""
    all_findings: List[Finding] = []
    errors: List[str] = []
    incomplete: List[str] = []
    files_used: List[str] = []
    candidates: List[Tuple[str, bool]] = []
    if not os.path.exists(path):
        errors.append(f"path does not exist: {path}")
    elif os.path.isfile(path):
        # A file named by the user counts as a skill whatever it is called.
        candidates.append((os.path.abspath(path), True))
    else:
        candidates = discover_candidates(
            path, exclude,
            onerror=lambda e: errors.append(f"cannot list folder: {e}"),
        )
    if len(candidates) > max_files:
        incomplete.append(
            f"inventory truncated: scanned {max_files} of {len(candidates)} "
            "candidate files; raise --max-files"
        )
    for f, is_definition in candidates[:max_files]:
        try:
            readings, err = _read_readings(f)
            if err is not None:
                errors.append(err)
            if not readings:
                continue
            for text in readings:
                all_findings.extend(evaluate_text(text, f))
            if is_definition:
                all_findings.extend(evaluate_structural(readings[0], f))
            files_used.append(f)
        except Exception as e:
            # Whatever happens to one file, the others are still judged.
            errors.append(f"cannot check {f}: {_reason(e)}")
    all_findings.sort(key=Finding.sort_key)
    return _finalize(Report(
        verdict=Verdict.UNKNOWN,
        findings=all_findings,
        files_scanned=files_used,
        errors=errors,
        source=path,
        incomplete=incomplete,
    ))


def _finalize(report: Report) -> Report:
    """Compute the verdict rollup from the report's findings."""
    has_crit = any(f.severity == Severity.CRITICAL for f in report.findings)
    has_high = any(f.severity == Severity.HIGH for f in report.findings)
    has_med = any(f.severity == Severity.MEDIUM for f in report.findings)
    has_info = any(f.severity == Severity.INFO for f in report.findings)
    non_info = has_crit or has_high or has_med

    if has_crit or has_high:
        report.verdict = Verdict.UNSAFE
    elif has_med:
        report.verdict = Verdict.SUSPICIOUS
    elif has_info and not non_info:
        report.verdict = Verdict.UNKNOWN
    elif not report.findings and report.files_scanned:
        report.verdict = Verdict.SAFE
    elif not report.files_scanned:
        report.verdict = Verdict.UNKNOWN
    else:
        report.verdict = Verdict.SAFE
    # Something was not read, so nothing better than unknown can be said.
    if (report.errors or report.incomplete) and report.verdict != Verdict.UNSAFE:
        report.verdict = Verdict.UNKNOWN
    return report
