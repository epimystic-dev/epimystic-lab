"""Text and JSON output.  Everything echoed from the tree is made printable first."""

from __future__ import annotations

import json
from collections import Counter
from typing import Dict, List, Sequence, TextIO

from . import __version__
from .judge import BOTH, GAP, MAYBE, REPLACED, UNCHANGED, UNPROVEN
from .model import Finding, Options, Severity
from .places import Mention
from .rules import Case, count
from .scanner import ScanResult

TOOL = "replacecheck"
MEANING = {
    REPLACED: "REPLACED - the old name is no longer in use, the new one is",
    BOTH: "BOTH RUNNING - the old name and the new one are both in use",
    UNCHANGED: "UNCHANGED - the old name is in place, the new one is not in use",
    GAP: "GAP - in this tree neither name is both provided and in use",
    UNPROVEN: "UNPROVEN - what was read does not show that the old name has ended",
}


def visible(text: str) -> str:
    """Printable ASCII; every other character as <U+XXXX>."""
    return "".join(ch if 32 <= ord(ch) < 127 else "<U+%04X>" % ord(ch) for ch in text)


def _places(ms: Sequence[Mention], paths: Sequence[str] = ()) -> str:
    out = [visible(p) for p in paths[:3]] + (["..."] if len(paths) > 3 else [])
    if ms:
        files = sorted({m.path for m in ms})
        first = min(ms, key=lambda m: (m.path, m.line))
        out.append(count(len(ms), "place") + ", first " + visible(first.path) + " L" + str(first.line)
                   + ("" if len(files) == 1 else " (" + str(len(files)) + " files)"))
    return "; ".join(out) or "-"


def _meaning(c: Case) -> str:
    if c.state == BOTH and not (c.live and c.ev.used):
        return "BOTH RUNNING - both names are in use or offered to the callers outside this tree"
    if c.state == UNPROVEN and not c.ev.unread and not c.old_in_use and c.new_in_use == MAYBE:
        return "UNPROVEN - nothing here uses the old name, but nothing shows for certain that the new one is in use"
    if c.state == UNPROVEN and not (c.ev.trace or c.gone or c.ev.unread or c.in_doubt) and c.new_in_use:
        return "UNPROVEN - nothing here uses the old name and the new one is in use, but the old one was never seen"
    return MEANING[c.state]


def case_lines(c: Case) -> List[str]:
    """The two proofs always have their lines; the other ones appear when there is something to say."""
    ev = c.ev
    outside = " (said to come from outside)"
    out = [visible(ev.pair.label), "  " + _meaning(c)]
    out.append("  old  in use       " + _places([m for m in ev.live if m.role != "directive"]))
    told, offered = [m for m in ev.live if m.role == "directive"], _places(ev.offered) + (outside if "old" in c.outside else "")
    for name, places in (("in a comment that a tool may read  ", _places(told)), ("left behind", _places(ev.left, ev.old_paths)),
                         ("on offer", offered), ("in words", _places(ev.words)), ("in itself", _places(ev.itself)),
                         ("set aside", _places(ev.aside))):
        if places != "-":
            out.append("       " + name.ljust(13) + places)
    out.append("  new  provided     " + (_places(ev.provided, ev.new_paths) if ev.provided or ev.new_paths
                                          else "not in this tree") + (outside if "new" in c.outside else ""))
    out.append("       in use       " + _places(ev.used))
    for name, places in (("in tests", _places(ev.tried)), ("not counted", _places(ev.uncounted))):
        if places != "-":
            out.append("       " + name.ljust(13) + places)
    out.append("  note naming both  " + (visible(ev.notes[0][0]) + " L" + str(ev.notes[0][1]) if ev.notes else "-"))
    if ev.longer:
        names = sorted(ev.longer.items(), key=lambda t: (-t[1], t[0]))
        out.append("  longer names with the old one inside: " + ", ".join(
            visible(n) + " (" + str(k) + ")" for n, k in names[:8])
            + (", and " + str(len(names) - 8) + " more" if len(names) > 8 else ""))
    for a, n in c.excused:
        out.append("  excused by the record: " + visible(a.path) + " (" + str(n) + ") - " + visible(a.why))
    return out


def scope_lines(r: ScanResult) -> List[str]:
    out = ["scope: " + str(r.files_scanned) + " read, " + str(len(r.unread)) + " not read, "
           + str(len(r.left_out)) + " left out" + ("; paths start at " + visible(r.base) if r.base else "")]
    groups: Dict[str, List[str]] = {}
    for n in r.left_out:
        groups.setdefault(n.why, []).append(n.path)
    for why, paths in sorted(groups.items()):
        names = Counter(p.rsplit("/", 1)[-1] for p in paths)
        some = [visible(b) + (" x" + str(k) if k > 1 else "") for b, k in sorted(names.items())]
        out.append("  " + visible(why) + ": " + ", ".join(some[:6]) + (", and " + str(len(some) - 6) + " more names" if len(some) > 6 else ""))
    return out + ["  --skip " + visible(p) + " matched nothing" for p in sorted(r.scope.unused_skips)]


_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.INFO: 2}


def shown(r: ScanResult, o: Options) -> List[Finding]:
    fs = [f for f in r.findings if f.severity is not Severity.INFO or o.include_info or o.strict]
    return sorted(fs, key=lambda f: (f.replacement, _ORDER[f.severity], f.rule_id, f.path, f.lines))


def write_text(r: ScanResult, o: Options, stream: TextIO) -> None:
    fs = shown(r, o)
    groups: Dict[str, List[Finding]] = {}
    for f in fs:
        groups.setdefault(f.replacement, []).append(f)
    for c in r.cases:
        for line in case_lines(c):
            stream.write(line + "\n")
        _findings(groups.get(c.ev.pair.label, []), stream)
    _findings(groups.get("", []), stream)
    for line in scope_lines(r) + [visible(e) for e in r.errors]:
        stream.write(line + "\n")
    hidden = len(r.findings) - len(fs)
    stream.write(TOOL + ": " + r.verdict.value + "; findings=" + str(len(fs)) + (", INFO hidden=" + str(hidden) if hidden else "") + "\n")


def _findings(fs: Sequence[Finding], stream: TextIO) -> None:
    for k, f in enumerate(fs):
        where = " ".join(x for x in (visible(f.path), ",".join("L" + str(n) for n in f.lines)) if x)
        stream.write(f.severity.value + " " + f.rule_id + " " + (where + ": " if where else "") + visible(f.message) + "\n")
        if f.hint and [(g.rule_id, g.hint) for g in fs[k + 1:k + 2]] != [(f.rule_id, f.hint)]:
            stream.write("    " + visible(f.hint) + "\n")     # once, below the findings that share it


def _listed(ms: Sequence[Mention]) -> list:
    return [{"path": m.path, "line": m.line, "col": m.col, "role": m.role, "test": m.test}
            for m in sorted(ms, key=lambda m: (m.path, m.line, m.col))]


def document(r: ScanResult) -> dict:
    fs = sorted(r.findings, key=lambda f: (f.replacement, f.rule_id, f.path, f.lines))
    cases = []
    for c in r.cases:
        ev = c.ev
        cases.append({
            "old": ev.pair.old_given, "new": ev.pair.new_given, "state": c.state,
            "claim": c.entry.claim if c.entry else None,
            "old_in_use": _listed(ev.live), "old_left_behind": _listed(ev.left), "old_paths": ev.old_paths,
            "old_on_offer": _listed(ev.offered), "old_in_words": _listed(ev.words),
            "old_in_itself": _listed(ev.itself), "old_set_aside": _listed(ev.aside),
            "new_provided": _listed(ev.provided), "new_paths": ev.new_paths, "new_in_use": _listed(ev.used),
            "new_in_tests": _listed(ev.tried), "new_not_counted": _listed(ev.uncounted),
            "notes": [{"path": p, "line": n} for p, n in ev.notes], "longer_names": ev.longer,
            "excused": [{"path": a.path, "why": a.why, "places": n} for a, n in c.excused],
        })
    return {
        "tool": TOOL, "version": __version__, "source": r.source, "verdict": r.verdict.value,
        "findings": [f.to_dict() for f in fs],
        "summary": {
            "total_findings": len(fs), "files_scanned": r.files_scanned,
            "by_severity": {s.value: sum(1 for f in fs if f.severity is s) for s in Severity},
            "not_read": [{"path": n.path, "why": n.why} for n in r.unread],
            "left_out": [{"path": n.path, "why": n.why} for n in r.left_out],
            "replacements": cases,
        },
        "errors": r.errors,
    }


def write_json(r: ScanResult, stream: TextIO) -> None:
    stream.write(json.dumps(document(r), indent=2, ensure_ascii=True) + "\n")
