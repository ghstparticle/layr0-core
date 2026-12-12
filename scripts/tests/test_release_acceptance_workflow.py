#!/usr/bin/env python3
"""Offline checks for the one owner-authorized reserved-pair release gate."""
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / ".github/workflows/reference-agent-release-check.yml").read_text()


def validate(text):
    assert "schedule:" not in text, "release acceptance must remain manual"
    assert "inputs.confirm_reserved_pair" in text, "reserved pair needs explicit intent"
    before_steps = text.split("    steps:", 1)[0]
    assert "secrets." not in before_steps, "secrets must not reach job setup/builds"
    assert "contents: read" in before_steps and "contents: write" not in text
    for action in re.findall(r"uses: ([^\s]+)", text):
        assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", action), "mutable third-party action"
    for step in re.split(r"^      - ", text, flags=re.M)[1:]:
        if "secrets." in step:
            assert "uses:" not in step and "cargo " not in step, "secrets reach setup or compilation"
        if "uses: actions/checkout@" in step:
            assert "persist-credentials: false" in step
    assert "for round in 1 2 3 4 5" in text, "bounded five-round acceptance missing"
    assert "target/debug/examples/reserved_inbox_preflight" in text


def summary_script(text):
    step = text.split("      - name: Extract T2FM JSON and enforce hard-fail ceiling\n", 1)[1]
    block = step.split("        run: |\n", 1)[1].split("\n      - ", 1)[0]
    return "\n".join(line[10:] for line in block.splitlines()) + "\n"


validate(TEXT)
for bad in [
    TEXT.replace("contents: read", "contents: write", 1),
    TEXT.replace("    steps:", "      E2E_ALICE_SEED: ${{ secrets.E2E_ALICE_SEED }}\n    steps:", 1),
    re.sub(r"actions/checkout@[0-9a-f]{40}", "actions/checkout@v5", TEXT, count=1),
]:
    try:
        validate(bad)
    except AssertionError:
        pass
    else:
        raise AssertionError("unsafe mutation accepted")

script = summary_script(TEXT)
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    cases = [
        (5, {"ok": True, "duration_ms": 100}, 10, True),
        (4, {"ok": True, "duration_ms": 100}, 10, False),
        (5, {"ok": False, "duration_ms": 100}, 10, False),
        (5, {"ok": True, "duration_ms": 15000}, 10, False),
        (5, {"ok": True, "duration_ms": 100}, 9, False),
        (5, {"ok": True}, 10, False),
        (5, {"ok": True, "duration_ms": None}, 10, False),
        (5, {"ok": True, "duration_ms": -1}, 10, False),
        (5, {"ok": True, "duration_ms": "100"}, 10, False),
        (5, {"ok": True, "duration_ms": True}, 10, False),
        (5, {"ok": True, "duration_ms": 1.5}, 10, False),
    ]
    for count, record, connections, expected in cases:
        lines = ["relay WebSocket connected"] * connections
        lines += [json.dumps(record, separators=(",", ":")) for _ in range(count)]
        (root / "e2e.log").write_text("\n".join(lines) + "\n")
        result = subprocess.run(["bash", "-c", script], cwd=root,
                                env={**os.environ, "T2FM_HARD_FAIL_MS": "15000"},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert (result.returncode == 0) == expected, (count, record, connections)

print("PASS reserved-pair intent, immutable actions, secret isolation, and eleven actual summary outcomes")
