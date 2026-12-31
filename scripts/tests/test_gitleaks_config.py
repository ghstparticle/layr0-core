#!/usr/bin/env python3
"""Prove that .gitleaks.toml still detects secrets.

A config that loads no rules, or an allowlist that is too wide, makes gitleaks
pass silently. These tests plant synthetic secrets, scan them with the real
config, and then check that weakened copies of the config are caught.

Needs gitleaks on PATH and Python 3.11+. Run:
    python3 scripts/tests/test_gitleaks_config.py
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import unittest

REPO = Path(__file__).resolve().parents[2]
CONFIG = (REPO / ".gitleaks.toml").read_text(encoding="utf-8")
WORKFLOW = (REPO / ".github/workflows/security.yml").read_text(encoding="utf-8")
LEAKS_FOUND = 7  # Not 1, which gitleaks also returns for a broken config.

ENTRY_KEYS = {"description", "condition", "targetRules", "paths", "regexTarget", "regexes"}
REQUIRED_STEPS = (
    "run: python3 scripts/tests/test_gitleaks_config.py",
    "run: gitleaks detect --config .gitleaks.toml --source . --verbose --redact --no-banner --exit-code 1",
    "run: gitleaks detect --no-git --config .gitleaks.toml --source . --verbose --redact --no-banner --exit-code 1",
    'echo "${GITLEAKS_SHA256}  ${tmp}/gitleaks.tar.gz" | sha256sum -c -',
)


def fake(label, length, alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"):
    """Deterministic random-looking text, so no token is written in this file."""
    digest = b"".join(hashlib.sha256(f"{label}{i}".encode()).digest() for i in range(length // 32 + 1))
    return "".join(alphabet[byte % len(alphabet)] for byte in digest[:length])


HEX = "0123456789abcdef"
PEM = "-----{} RSA PRIVATE" + " KEY-----"
# Rule that must fire -> planted text.
CANARIES = {
    "stripe-access-token": "stripe = " + "sk_" + "live_" + fake("stripe", 32),
    "github-pat": "github = " + "ghp" + "_" + fake("github", 36),
    "cloudflare-api-key": 'cloudflare_api_token = "' + fake("cloudflare", 40, HEX) + '"',
    "private-key": PEM.format("BEGIN") + "\n" + fake("pem", 256) + "\n" + PEM.format("END"),
    "generic-api-key": 'service_api_key = "' + fake("generic", 40) + '"',
}


def literal(pattern):
    """The one string that `pattern` matches, or None if it can match others."""
    if not (pattern.startswith("^") and pattern.endswith("$")):
        return None
    body = pattern[1:-1]
    if re.search(r"[.+*?()\[\]{}|^$\\]", re.sub(r"\\[.+*?()\[\]{}|^$\\]", "", body)):
        return None
    return re.sub(r"\\(.)", r"\1", body)


def allowed_values(config):
    """{path: {allowlisted value}} for a config that passes static_problems()."""
    allowed = {}
    for entry in tomllib.loads(config)["allowlists"]:
        for path in entry["paths"]:
            allowed.setdefault(literal(path), set()).update(literal(r) for r in entry["regexes"])
    return allowed


def static_problems(config):
    data = tomllib.loads(config)
    problems = []
    if data.get("extend") != {"useDefault": True}:
        problems.append("[extend] must contain useDefault = true and nothing else")
    # Rejects [[rules]], which can replace a built-in rule, and [allowlist].
    for key in data.keys() - {"minVersion", "extend", "allowlists"}:
        problems.append(f"unexpected top-level key: {key}")
    for number, entry in enumerate(data.get("allowlists", []), 1):
        where = f"allowlist {number}"
        if entry.keys() != ENTRY_KEYS:
            problems.append(f"{where}: keys must be exactly {sorted(ENTRY_KEYS)}")
        if entry.get("condition") != "AND":
            problems.append(f"{where}: condition must be AND")
        if entry.get("targetRules") != ["generic-api-key"]:
            problems.append(f"{where}: targetRules must be only generic-api-key")
        if entry.get("regexTarget") != "secret":
            problems.append(f"{where}: regexTarget must be secret")
        for key in ("paths", "regexes"):
            if not entry.get(key):
                problems.append(f"{where}: {key} must not be empty")
            for pattern in entry.get(key, []):
                if literal(pattern) is None:
                    problems.append(f"{where}: {pattern} is not an anchored literal")
    return problems


def scan(config, files, git=False):
    """Scan `files` from their own root; return {(path, rule, secret)}.

    The source is relative, as in CI: with an absolute one gitleaks reports
    absolute paths, and the anchored allowlist paths would never apply.
    With `git`, the files are committed and then deleted.
    """
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory, "tree")
        root.mkdir()
        config_file = Path(directory, "config.toml")
        config_file.write_text(config, encoding="utf-8")
        report = Path(directory, "report.json")
        for path, text in files.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        if git:
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
            identity = ["-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid"]
            for args in (["init", "-q"], ["add", "--all"], [*identity, "commit", "-qm", "plant"],
                         ["rm", "-rq", "."], [*identity, "commit", "-qm", "delete"]):
                subprocess.run(["git", *args], cwd=root, env=env, check=True)
        result = subprocess.run(
            ["gitleaks", "detect", *([] if git else ["--no-git"]), "--config", str(config_file),
             "--source", ".", "--no-banner", "--exit-code", str(LEAKS_FOUND),
             "--report-format", "json", "--report-path", str(report)],
            cwd=root, capture_output=True, text=True)
        if result.returncode not in (0, LEAKS_FOUND):
            raise RuntimeError(f"gitleaks failed: {result.stderr.strip()}")
        findings = {(f["File"], f["RuleID"], f["Secret"]) for f in json.loads(report.read_text())}
        if bool(findings) != (result.returncode == LEAKS_FOUND):
            raise RuntimeError("gitleaks exit code does not match its report")
        return findings


def runtime_problems(config, allowed, git=False):
    """Scan planted files with `config`; `allowed` comes from the real config."""
    problems = []
    try:
        planted = "\n".join(CANARIES.values()) + "\n"
        paths = ["src/planted.rs", "docs/planted.md", *allowed]
        caught = {(path, rule) for path, rule, _ in scan(config, dict.fromkeys(paths, planted), git)}
        problems += [f"missed {rule} in {path}" for path in paths for rule in CANARIES
                     if (path, rule) not in caught]

        def lines(values):
            return "".join(f'api_key = "{value}"\n' for value in sorted(values))

        found = scan(config, {path: lines(values) for path, values in allowed.items()}, git)
        problems += [f"flagged allowlisted {value} in {path}" for path, _, value in found]

        elsewhere = {f"elsewhere/{path}": lines(values) for path, values in allowed.items()}
        found = {(path, value) for path, _, value in scan(config, elsewhere, git)}
        problems += [f"missed {value} in {path}" for path, values in allowed.items()
                     for value in values if (f"elsewhere/{path}", value) not in found]
    except RuntimeError as error:
        problems.append(str(error))
    return problems


def workflow_problems(workflow):
    lines = [line.strip().removeprefix("- ") for line in workflow.splitlines()]
    return [f"security.yml must contain: {step}" for step in REQUIRED_STEPS if step not in lines]


# Ways to weaken the config: name -> (text to replace, replacement).
# Only the first match is replaced, so allowlist edits hit the first entry.
FIRST_REGEXES = re.search(r"regexes = \[.*?\n\]\n", CONFIG, re.S).group()
FIRST_PATHS = re.search(r"paths = \[.*?\n\]\n", CONFIG, re.S).group()
MUTATIONS = {
    "useDefault removed": ("[extend]\nuseDefault = true\n", ""),
    "useDefault false": ("useDefault = true", "useDefault = false"),
    "rule disabled": ("useDefault = true", 'useDefault = true\ndisabledRules = ["private-key"]'),
    "path-only entry": (FIRST_REGEXES, ""),
    "value-only entry": (FIRST_PATHS, ""),
    "condition OR": ('condition = "AND"', 'condition = "OR"'),
    "condition removed": ('condition = "AND"\n', ""),
    "any value": (FIRST_REGEXES, "regexes = ['''.*''']\n"),
    "any path": (FIRST_PATHS, "paths = ['''.*''']\n"),
    "all rules targeted": ('targetRules = ["generic-api-key"]\n', ""),
    "blanket entry added": (
        "\n[[allowlists]]\n", "\n[[allowlists]]\npaths = ['''^docs/''']\n\n[[allowlists]]\n"),
    "built-in rule replaced": (
        "\n[[allowlists]]\n",
        "\n[[rules]]\nid = \"stripe-access-token\"\nregex = '''never-matches'''\n\n[[allowlists]]\n"),
}


class GitleaksConfigTests(unittest.TestCase):
    def test_config_is_strict(self):
        self.assertEqual(static_problems(CONFIG), [])

    def test_planted_secrets_are_caught_in_the_working_tree(self):
        self.assertEqual(runtime_problems(CONFIG, allowed_values(CONFIG)), [])

    def test_planted_secrets_are_caught_in_git_history(self):
        self.assertEqual(runtime_problems(CONFIG, allowed_values(CONFIG), git=True), [])

    def test_weakened_configs_are_caught(self):
        allowed = allowed_values(CONFIG)
        for name, (old, new) in MUTATIONS.items():
            with self.subTest(mutation=name):
                weakened = CONFIG.replace(old, new, 1)
                self.assertNotEqual(weakened, CONFIG)
                self.assertTrue(static_problems(weakened), "static check missed it")
                self.assertTrue(runtime_problems(weakened, allowed), "planted secrets missed it")

    def test_config_without_rules_is_caught(self):
        """The original fault: an allowlist alone loads no rules and exits 0."""
        no_rules = "[allowlist]\nregexes = ['''^unused$''']\n"
        planted = {"src/planted.rs": "\n".join(CANARIES.values())}
        self.assertEqual(scan(no_rules, planted), set())
        self.assertTrue(static_problems(no_rules))
        self.assertTrue(runtime_problems(no_rules, {}))

    def test_workflow_runs_the_scans_and_this_test(self):
        self.assertEqual(workflow_problems(WORKFLOW), [])
        for step in REQUIRED_STEPS:
            with self.subTest(removed=step):
                self.assertTrue(workflow_problems(WORKFLOW.replace(step, "run: 'true'")))


if __name__ == "__main__":
    unittest.main()
