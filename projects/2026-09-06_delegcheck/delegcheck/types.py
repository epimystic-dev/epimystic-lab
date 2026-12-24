"""Domain types for delegcheck."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Tuple


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"


class Verdict(str, Enum):
    HEALTHY = "healthy"
    NEEDS_ATTENTION = "needs-attention"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


_SEV_RANK = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.INFO: 2}


def severity_rank(sev):
    return _SEV_RANK[sev]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    path: str
    line: int
    column: int
    message: str
    snippet: str

    def sort_key(self):
        return (
            severity_rank(self.severity),
            self.path,
            self.line,
            self.column,
            self.rule_id,
        )


@dataclass
class ScanResult:
    files_scanned: int = 0
    findings: Tuple[Finding, ...] = field(default_factory=tuple)
    errors: Tuple[str, ...] = field(default_factory=tuple)
    # The scanned path (file or directory) the findings were derived from.
    # Populated by scan_path(); carried on the ScanResult so format_json
    # can surface it as the CLI-output `source` key per the 0.3.0 top-
    # level-shape convergence (docs/CONVENTIONS.md Structured output).
    # Default "" preserves backward compatibility for direct ScanResult
    # construction in tests and library consumers.
    source: str = ""
    # (path, message) of files that could not be read as JSON and do not
    # look like a config of the kind this tool checks. They leave the
    # verdict alone by default and are errors under --strict.
    unparsed: Tuple[Tuple[str, str], ...] = field(default_factory=tuple)
    # What the run left out, for example files beyond --max-files. Not an
    # error, but the verdict cannot be healthy.
    incomplete: Tuple[str, ...] = field(default_factory=tuple)
    # How many files were read but hold nothing that the rules judge. If no
    # other file was read, the verdict is unknown.
    files_unrecognised: int = 0

    @property
    def files_unparsed(self) -> int:
        return len(self.unparsed)
