#!/usr/bin/env python3
"""Acceptance test for tutorial-verifiable-agent-identity.md (GHST-82, U8).

Extracts every ```python fenced block from the tutorial and executes them in
one shared namespace against the INSTALLED `layr0` wheel — the plan's
verification: "copy-paste the tutorial into a fresh venv; every block
executes." It also fails if the tutorial re-introduces a messaging API the
0.1.x wheel does not ship (send/encrypt/recv/Session/StandaloneAgent as a
`layr0.X`/`.X(` call), which is the exact over-claim U8 exists to prevent.

Run (after `maturin develop` or `pip install layr0`):
    python python/docs/verify_tutorial.py
Exit 0 = every block ran and no forbidden messaging call is advertised.
"""
import re
import sys
from pathlib import Path

DOC = Path(__file__).with_name("tutorial-verifiable-agent-identity.md")
FORBIDDEN = ("send", "encrypt", "recv", "Session", "StandaloneAgent")


def main() -> int:
    md = DOC.read_text()
    blocks = re.findall(r"```python\n(.*?)```", md, re.S)
    if not blocks:
        print("FAIL: no python code blocks found in the tutorial")
        return 1

    ns: dict = {}
    for i, block in enumerate(blocks, 1):
        try:
            exec(block, ns)  # noqa: S102 — running our own doc, by design
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL: block {i} raised {type(exc).__name__}: {exc}")
            return 1
        print(f"block {i}: OK")

    advertised = [
        w for w in FORBIDDEN
        if re.search(rf"layr0\.{w}\b|\.{w}\(", md)
    ]
    if advertised:
        print(f"FAIL: tutorial advertises 0.2-only messaging API(s): {advertised}")
        return 1

    print(f"OK: {len(blocks)} blocks executed clean; no messaging over-claim")
    return 0


if __name__ == "__main__":
    sys.exit(main())
