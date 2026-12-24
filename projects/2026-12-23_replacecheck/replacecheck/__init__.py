"""replacecheck - has the old name really been replaced by the new one?"""

import sys

__version__ = "0.1.1"


def _start() -> str:
    """The command line as far as the program's name, without the arguments that belong to the program."""
    given = getattr(sys, "orig_argv", None)
    if given is not None:
        return " ".join(given[:-len(sys.argv[1:]) or None])
    frame = sys._getframe()  # Python 3.9 does not keep the command line, but runpy knows the name that came after -m.
    while frame is not None and frame.f_code.co_name != "_run_module_as_main":
        frame = frame.f_back
    return "-m " + frame.f_locals["mod_name"] if frame else ""


# `python -m replacecheck` looks for modules in the current folder first.  That is often the tree being judged, and a
# json.py in it would run in place of the real one.  While this file is loaded that way, argv[0] is "-m".  It is that
# for every program started with -m, so only this one's own start counts.  With -I or -P Python adds no such folder.
if sys.argv[:1] == ["-m"] and not (sys.flags.isolated or getattr(sys.flags, "safe_path", False)) \
        and _start().endswith(tuple("m" + gap + __name__ + end for gap in (" ", "") for end in ("", ".__main__"))):
    del sys.path[:1]

from .model import Finding, Options, Severity, Verdict  # noqa: E402
from .places import Pair  # noqa: E402
from .rules import ALL_RULES, Rule  # noqa: E402
from .scanner import Job, ScanResult, scan  # noqa: E402
from .tree import from_paths  # noqa: E402

__all__ = ["__version__", "Severity", "Verdict", "Finding", "ScanResult", "Options", "ALL_RULES", "Rule", "Pair", "Job", "from_paths", "scan"]
