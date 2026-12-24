"""Shared datatypes for mcptoolcheck.

Severity, Verdict, Finding, ScanResult, and Options are the shape
surface the rest of the package - and the lab-wide shared contract -
agrees on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, List, Optional, Sequence, Tuple


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"


class Verdict(str, Enum):
    HEALTHY = "healthy"
    NEEDS_ATTENTION = "needs-attention"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Finding:
    """One rule firing against one tool descriptor at one JSON pointer."""

    rule_id: str
    severity: Severity
    message: str
    tool_name: str
    pointer: str
    path: str = ""
    hint: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "tool_name": self.tool_name,
            "pointer": self.pointer,
            "path": self.path,
            "hint": self.hint,
        }


@dataclass
class ScanResult:
    """The outcome of scanning one or more files."""

    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    tools_scanned: int = 0
    verdict: Verdict = Verdict.UNKNOWN
    error: Optional[str] = None
    # How many files were read but hold nothing that the rules judge. If no
    # other file was read, the verdict is unknown.
    files_unrecognised: int = 0

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "files_scanned": self.files_scanned,
            "tools_scanned": self.tools_scanned,
            "findings": [f.to_dict() for f in self.findings],
            "error": self.error,
            "files_unrecognised": self.files_unrecognised,
        }


@dataclass(frozen=True)
class Options:
    """Scan-time options surfaced by the CLI."""

    strict: bool = False
    include_info: bool = False
    disabled: Tuple[str, ...] = ()
    only: Tuple[str, ...] = ()

    def rule_enabled(self, rule_id: str) -> bool:
        if self.only and rule_id not in self.only:
            return False
        if rule_id in self.disabled:
            return False
        return True


__all__ = [
    "Severity",
    "Verdict",
    "Finding",
    "ScanResult",
    "Options",
]
