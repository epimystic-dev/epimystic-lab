"""Shared datatypes."""

from __future__ import annotations

from dataclasses import dataclass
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


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    path: str = ""
    lines: Tuple[int, ...] = ()
    hint: str = ""
    replacement: str = ""

    def to_dict(self) -> dict:
        d = {"rule_id": self.rule_id, "severity": self.severity.value, "message": self.message, "path": self.path}
        if self.lines:
            d["line"] = self.lines[0]
        d.update(lines=list(self.lines), hint=self.hint, replacement=self.replacement)
        return d


@dataclass(frozen=True)
class Options:
    strict: bool = False
    include_info: bool = False
    disabled: Tuple[str, ...] = ()
    today: str = ""
