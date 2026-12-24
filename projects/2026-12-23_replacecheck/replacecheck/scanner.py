"""Judge every replacement in one scope and roll the findings up into a verdict."""

from __future__ import annotations

from typing import FrozenSet, List, NamedTuple, Optional, Sequence

from .judge import BOTH, REPLACED, UNPROVEN, gather
from .model import Finding, Options, Severity, Verdict
from .places import Pair
from .record import Entry
from .rules import ALL_RULES, Case, unread_files
from .tree import Note, Scope


class Job(NamedTuple):
    pair: Pair
    entry: Optional[Entry] = None
    outside: FrozenSet[str] = frozenset()
    gone: bool = False


class ScanResult:
    def __init__(self, source: str = "", scope: Optional[Scope] = None, errors: Sequence[str] = ()):
        self.source, self.scope, self.errors = source, scope or Scope(), list(errors)
        self.unread: List[Note] = list(self.scope.unread)
        self.left_out: List[Note] = list(self.scope.left_out)
        self.files_scanned = 0
        self.base = ""                       # the folder in which the reported paths start, if it is another one
        self.cases: List[Case] = []
        self.findings: List[Finding] = []
        self.verdict = Verdict.UNKNOWN


def scan(jobs: Sequence[Job], scope: Scope, options: Options, source: str) -> ScanResult:
    res = ScanResult(source, scope)
    evs, res.files_scanned, res.unread, res.left_out = gather([j.pair for j in jobs], scope)
    res.findings.extend(ALL_RULES[0].findings(unread_files(res.unread)))        # RPL-000, never disabled
    for job, ev in zip(jobs, evs):
        case = Case(ev, job.entry, job.outside, job.gone, options.today)
        res.cases.append(case)
        for rule in ALL_RULES:
            if rule.id not in options.disabled:
                res.findings.extend(rule.check(case))
    res.verdict = verdict(res, options)
    if options.disabled and res.verdict is Verdict.UNHEALTHY and not any(f.severity is Severity.HIGH for f in res.findings):
        res.errors.append("not replaced; --disable hides the findings: " + ", ".join(options.disabled))
    return res


def least(case: Case) -> int:
    """The lowest exit code this replacement can have, whatever rules are hidden."""
    if case.ev.unread or case.ev.opaque:
        return 2
    state = case.found_state if case.both_claimed else case.state
    if state == UNPROVEN:                      # 1 if everything was read and clear, and only the trace is missing
        return 2 if case.in_doubt or not case.new_in_use else 1
    if case.both_claimed and state == BOTH:
        if case.uses_left or case.expired:
            return 2
        return 1 if case.unchecked else 0      # an end date that nobody looked at
    if state == REPLACED:
        return 1 if case.both_claimed else 0
    return 2


def verdict(res: ScanResult, options: Options) -> Verdict:
    if not res.files_scanned or not res.cases:
        return Verdict.UNKNOWN
    level = max(least(c) for c in res.cases)
    severities = {f.severity for f in res.findings}
    if Severity.HIGH in severities:
        level = 2
    elif Severity.MEDIUM in severities or (options.strict and Severity.INFO in severities):
        level = max(level, 1)
    return (Verdict.HEALTHY, Verdict.NEEDS_ATTENTION, Verdict.UNHEALTHY)[level]


def exit_code(v: Verdict) -> int:
    return {Verdict.HEALTHY: 0, Verdict.NEEDS_ATTENTION: 1}.get(v, 2)
