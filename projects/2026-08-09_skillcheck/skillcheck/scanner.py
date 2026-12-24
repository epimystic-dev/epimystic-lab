"""Filesystem scanner for skillcheck.

Discovers the skill, agent and instruction files of a repo checkout at any
depth, in a deterministic order and up to a file limit, and reads each file
with a size cap. A byte-order mark says that a file is UTF-16 or UTF-32;
any other file is UTF-8, and a byte that is none is replaced. Whatever is left
out is named in the report. Independent of the rules engine.
"""

from __future__ import annotations

import codecs
import os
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
            names = sorted(os.listdir(folder))
        except OSError as e:
            if onerror is not None:
                onerror(e)
            continue
        for name in names:
            full = os.path.join(folder, name)
            rel_path = prefix + name
            if any(fnmatchcase(rel_path, pattern) for pattern in patterns):
                continue
            if os.path.isdir(full):
                inside = in_canonical_dir or _is_canonical_dir(name)
                if name in skipped:
                    continue
                if os.path.islink(full) and not inside:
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


def _read_readings(path: str) -> Tuple[List[str], Optional[str]]:
    """Return (texts, error). There is more than one text only for UTF-16 and
    UTF-32; see wide_readings(). Enforces FILE_SIZE_CAP_BYTES, strips UTF-8
    BOM, replaces the bytes of other text that are not valid UTF-8.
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
    try:
        readings = wide_readings(raw)
    except UnicodeDecodeError as e:
        return [], f"cannot decode {path}: {e}"
    if readings:
        return readings, None
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        # One stray byte must not hide what is encoded correctly around it.
        text = raw.decode("utf-8", "replace")
    return [text], None


def read_skill_file(path: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (text, error). The text is None if there is an error."""
    readings, err = _read_readings(path)
    return (readings[0] if readings else None), err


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
        readings, err = _read_readings(f)
        if err is not None:
            errors.append(err)
            continue
        files_used.append(f)
        for text in readings:
            all_findings.extend(evaluate_text(text, f))
        if is_definition:
            all_findings.extend(evaluate_structural(readings[0], f))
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
