"""Shared test helpers.

Test fixtures that contain secret-shape strings (bearer tokens, private
keys) are assembled at runtime from sub-16-character parts so that no
verbatim secret literal appears in the source tree; the publish gate
scans for whole-secret shapes and a false positive there blocks the
project.

The weak package.json is rendered in memory by examples/render_weak.py and
is never written to disk: virus scanners take it for real malware and
delete the file, wherever it lies. The same goes for any hook that pipes a
download into a shell. A test that needs a weak file on disk uses a harmless
defect, for example the dependency version "*".
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import tempfile
from typing import Any, Dict, Sequence, Tuple
from unittest import mock

from pjhookcheck.cli import main as cli_main
from pjhookcheck.parse import load_json
from pjhookcheck.rules import run_all
from pjhookcheck.types import Options


FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "examples")
RENDER_WEAK = os.path.join(EXAMPLES, "render_weak.py")


def weak_package() -> str:
    """The text of the weak example, rendered in memory."""
    spec = importlib.util.spec_from_file_location("render_weak", RENDER_WEAK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.render()


def make_hs_token() -> str:
    """Assemble a 40-char high-entropy token from sub-16-char parts."""
    return "".join(("Xk2vJ9pQ3wRnT5", "yBz7cLmA1sDgV0", "hUeIjOwQrK4pMn"))


def scan_string(content: str, path: str = "in-memory.json",
                options: Options = Options()) -> Any:
    """Run every rule against a JSON string."""
    doc, err = load_json(content)
    if err is not None:
        return err, []
    findings, errors = run_all(doc, content, path, options)
    if errors:
        raise AssertionError(errors)
    return None, findings


def scan_dict(obj: Dict[str, Any], path: str = "in-memory.json",
              options: Options = Options()) -> Any:
    return scan_string(json.dumps(obj, indent=2), path, options)


def write_temp(content: str, name: str = "package.json") -> Tuple[str, str]:
    """Write content to a fresh temp dir. Returns (dir, file_path)."""
    d = tempfile.mkdtemp(prefix="pjhcheck_")
    p = os.path.join(d, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)
    return d, p


def run_cli(argv: Sequence[str], stdin: bytes = b"") -> Tuple[int, str, str]:
    """Invoke the CLI in-process. Returns (rc, stdout, stderr)."""
    out = io.StringIO()
    err = io.StringIO()
    with mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin))):
        rc = cli_main(list(argv), stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def rule_ids(findings) -> Tuple[str, ...]:
    return tuple(f.rule_id for f in findings)


def fixture_path(name: str) -> str:
    return os.path.join(FIXTURES, name)
