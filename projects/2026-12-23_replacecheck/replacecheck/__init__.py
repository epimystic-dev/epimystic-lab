"""replacecheck - has the old name really been replaced by the new one?"""

import sys

__version__ = "0.1.0"

# `python -m replacecheck` looks for modules in the current folder first.  That is often the tree being judged, and a
# json.py in it would run in place of the real one.  While this file is loaded that way, argv[0] is "-m".  It is that
# for every program started with -m, so where Python tells (from 3.10 on), only this one's own start counts.
_given = " ".join(getattr(sys, "orig_argv", ("-m", __name__))[:-len(sys.argv[1:]) or None])
if sys.argv[:1] == ["-m"] and _given.endswith(("m " + __name__, "m" + __name__, "m " + __name__ + ".__main__")) \
        and not getattr(sys.flags, "safe_path", False):
    del sys.path[:1]

from .model import Finding, Options, Severity, Verdict  # noqa: E402
from .places import Pair  # noqa: E402
from .rules import ALL_RULES, Rule  # noqa: E402
from .scanner import Job, ScanResult, scan  # noqa: E402
from .tree import from_paths  # noqa: E402

__all__ = ["__version__", "Severity", "Verdict", "Finding", "ScanResult", "Options", "ALL_RULES", "Rule", "Pair", "Job", "from_paths", "scan"]
