"""Supply-chain signal catalog for layr0-core PR gating.

Defense-in-depth PR tripwire (backed by GitHub Rulesets and CODEOWNERS review,
not a standalone tamper-proof boundary). Diff-aware, fail-closed checks:

  - S0a: Fail-closed parser integrity — invalid YAML/TOML/JSON (or unavailable
         TOML parser) on any scoped head file emits a block finding.
  - S0b: Git symlinks — blocks any newly added or modified git symlink
         (mode 120000) anywhere in the repository.
  - S0c: Gate self-modification tripwire — blocks neutering of the supply-chain
         workflow or scanner scripts, and emits a loud advisory (block under
         --strict) on any modification to existing PR gate files.
  - S1: Unpinned GitHub Actions & Docker images (including action.yml/action.yaml
        anywhere in the repo and Docker `runs.image: docker://...`).
  - S2: Unsafe `pull_request_target` combined with PR-head checkout (case-
        insensitive `actions/checkout`, bracket notation, env-indirected refs,
        YAML block scalars, `gh pr checkout`, and `git fetch ... pull/...` +
        checkout/reset/merge).
  - S3: Overly broad workflow permissions (`write-all`) and `id-token: write`
        outside the explicit publishing allowlist (`release-pypi.yml`).
  - S4: Remote code execution via curl/wget piped or downloaded-and-executed
        in a shell/interpreter (including subshell `-c` execution, `sudo -E`,
        multi-line pipes, process substitution with `source`/`.`, quoted URLs
        with semicolons, and download-then-execute) or base64-decoded execution
        (short/bundled/long decode flags and Python base64 decode exec) across
        workflows, actions, and repository scripts (including `.github/actions/**`).
  - S5: Cargo supply-chain checks — blocks ANY addition/modification under
        `.cargo/**` (rustflags, `[env]`, `paths`, `include`, `credential-provider`,
        `linker`, `runner`, `source.*`, etc.), `[patch.*]`, legacy `[replace]`,
        `git`/`rev`/`branch`/`tag` changes, `registry-index`, suspicious `path`,
        `[build_dependencies]`/`[dev_dependencies]`/`[project]` spellings,
        `proc-macro = true` / `crate-type = ["proc-macro"]`, and new `build.rs`
        or custom `build` scripts.
  - S6: Package lifecycle & dependency checks — `preinstall`/`postinstall`/
        install hooks, unpinned `http(s)://`/`git://`/`ssh://`/`git@`/`file:`/
        non-40-SHA `git+*`/`github:`/`gitlab:`/`bitbucket:`/`user/repo` deps
        across `dependencies`/`devDependencies`/`optionalDependencies`/
        `peerDependencies`/`overrides`/`resolutions`, and Python `setup.py`
        install hooks or in-tree `pyproject.toml` `build-system.backend-path`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

import yaml

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    path: str
    line: int | None
    severity: str  # "block" | "advise"
    signal_id: str
    message: str
    remediation: str

    def is_block(self) -> bool:
        return self.severity == "block"


@dataclass(frozen=True)
class FileChange:
    path: str
    base_content: str | None
    head_content: str | None
    added_lines: list[tuple[int, str]]
    head_mode: str | None = None


# ---------------------------------------------------------------------------
# Repository configuration & path-scope helpers
# ---------------------------------------------------------------------------

FIRST_PARTY_ACTION_OWNERS: frozenset[str] = frozenset({"actions", "github"})

# Workflows legitimately permitted to mint OIDC tokens (`id-token: write`).
ID_TOKEN_ALLOWLIST: frozenset[str] = frozenset(
    {".github/workflows/release-pypi.yml"}
)

# Canonical workspace member directories (relative to repo root) allowed as
# intra-workspace `path = ...` targets in Cargo.toml.
WORKSPACE_MEMBER_DIRS: frozenset[str] = frozenset(
    {".", "sdk", "python", "reference-agent", "mcp", "layr0", "relay"}
)

GATE_SELF_FILES: frozenset[str] = frozenset(
    {
        ".github/workflows/verify-supply-chain.yml",
        ".github/workflows/pr-title.yml",
        ".github/workflows/conversation-resolution-check.yml",
        ".github/scripts/verify-supply-chain/scan.py",
        ".github/scripts/verify-supply-chain/signals.py",
    }
)

NPM_LIFECYCLE_HOOKS: frozenset[str] = frozenset(
    {
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "prepublish",
        "prepublishOnly",
        "prepack",
        "postpack",
    }
)

NPM_DEPENDENCY_SECTIONS: tuple[str, ...] = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
    "overrides",
    "resolutions",
)

CARGO_CONFIG_HIGH_RISK_KEYS: frozenset[str] = frozenset(
    {
        "rustc-wrapper",
        "rustc-workspace-wrapper",
        "linker",
        "rustc",
        "rustdoc",
        "rustflags",
        "rustdocflags",
        "runner",
        "env",
        "paths",
        "include",
        "credential-provider",
        "replace-with",
        "directory",
        "git",
        "local-registry",
        "patch",
        "replace",
    }
)

_PACKAGE_SCOPES: frozenset[str] = frozenset({"mcp", "python", "py"})
_SCRIPT_SUFFIXES: tuple[str, ...] = (".sh", ".bash", ".zsh", ".py", ".mjs", ".js")


def is_workflow(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return (
        len(parts) >= 3
        and parts[0] == ".github"
        and parts[1] == "workflows"
        and path.endswith((".yml", ".yaml"))
    )


def is_action_manifest(path: str) -> bool:
    """Any action.yml / action.yaml anywhere in the repository (local actions
    can be invoked from any directory via `uses: ./path/to/action`)."""
    return PurePosixPath(path).name in ("action.yml", "action.yaml")


# Backward-compatible alias
is_composite_action = is_action_manifest


def is_script_file(path: str) -> bool:
    parts = PurePosixPath(path).parts
    if not parts:
        return False
    if parts[0] == ".githooks":
        return True
    if path.endswith(".sh"):
        return True
    if parts[0] == "scripts":
        return path.endswith(_SCRIPT_SUFFIXES)
    if len(parts) >= 2 and parts[0] == ".github" and parts[1] in ("scripts", "actions"):
        return path.endswith(_SCRIPT_SUFFIXES)
    if parts[0] in _PACKAGE_SCOPES:
        return path.endswith(_SCRIPT_SUFFIXES)
    return False


def is_cargo_dir_file(path: str) -> bool:
    """True for any file inside a `.cargo/` directory at any depth."""
    parts = PurePosixPath(path).parts
    return len(parts) >= 2 and ".cargo" in parts[:-1]


def is_cargo_config(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return (
        len(parts) >= 2
        and parts[-2] == ".cargo"
        and parts[-1] in ("config", "config.toml")
    )


def is_cargo_manifest(path: str) -> bool:
    return PurePosixPath(path).name == "Cargo.toml" or is_cargo_config(path)


def is_build_rs(path: str) -> bool:
    return PurePosixPath(path).name == "build.rs"


def is_package_manifest_or_hook(path: str) -> bool:
    parts = PurePosixPath(path).parts
    if not parts:
        return False
    name = parts[-1]
    if name == "package.json":
        return True
    if parts[0] in _PACKAGE_SCOPES:
        if name in ("pyproject.toml", "setup.py"):
            return True
        lower = name.lower()
        if "preinstall" in lower or "postinstall" in lower:
            return True
    return False


# ---------------------------------------------------------------------------
# Fail-closed parsing helpers
# ---------------------------------------------------------------------------


def _parse_yaml_checked(content: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if content is None:
        return (None, None)
    try:
        parsed = yaml.safe_load(content)
    except (yaml.YAMLError, TypeError, ValueError) as exc:
        return (None, f"YAML parse error: {exc}")
    if not isinstance(parsed, dict):
        return (None, f"YAML root must be a mapping, got {type(parsed).__name__}")
    return (parsed, None)


def _parse_toml_checked(content: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if content is None:
        return (None, None)
    if tomllib is None:
        return (None, "TOML parser (tomllib) is unavailable in this Python runtime")
    try:
        parsed = tomllib.loads(content)
    except Exception as exc:
        return (None, f"TOML parse error: {exc}")
    if not isinstance(parsed, dict):
        return (None, f"TOML root must be a table, got {type(parsed).__name__}")
    return (parsed, None)


def _parse_json_checked(content: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if content is None:
        return (None, None)
    try:
        parsed = json.loads(content)
    except Exception as exc:
        return (None, f"JSON parse error: {exc}")
    if not isinstance(parsed, dict):
        return (None, f"JSON root must be an object, got {type(parsed).__name__}")
    return (parsed, None)


def _parse_yaml(content: str | None) -> dict[str, Any] | None:
    parsed, _ = _parse_yaml_checked(content)
    return parsed


def _parse_toml(content: str | None) -> dict[str, Any] | None:
    parsed, _ = _parse_toml_checked(content)
    return parsed


def _parse_json(content: str | None) -> dict[str, Any] | None:
    parsed, _ = _parse_json_checked(content)
    return parsed


def _find_line_in(content: str | None, needle: str) -> int | None:
    if not content or not needle:
        return None
    for idx, line in enumerate(content.splitlines(), start=1):
        if needle in line:
            return idx
    return None


def _workflow_on(parsed: Any) -> Any:
    """Extract workflow `on:` (YAML 1.1 parses unquoted `on` as boolean True)."""
    if not isinstance(parsed, dict):
        return None
    if "on" in parsed:
        return parsed["on"]
    if True in parsed:
        return parsed[True]
    return None


def _iter_workflow_steps(parsed: Any) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    if not isinstance(parsed, dict):
        return steps
    jobs = parsed.get("jobs")
    if isinstance(jobs, dict):
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            job_steps = job.get("steps")
            if isinstance(job_steps, list):
                for step in job_steps:
                    if isinstance(step, dict):
                        steps.append(step)
    runs = parsed.get("runs")
    if isinstance(runs, dict):
        run_steps = runs.get("steps")
        if isinstance(run_steps, list):
            for step in run_steps:
                if isinstance(step, dict):
                    steps.append(step)
    return steps


# ---------------------------------------------------------------------------
# S0a/b/c: Symlinks, parser integrity, and gate self-modification tripwire
# ---------------------------------------------------------------------------


def signal_git_symlink(change: FileChange) -> list[Finding]:
    """S0b. Block any newly added or modified git symlink anywhere in the repo.
    layr0-core tracks zero symlinks; symlinks can redirect sensitive paths such
    as `.cargo` or `.github/workflows` to unscoped directories."""
    if change.head_mode != "120000":
        return []
    target = (change.head_content or "").strip()
    return [
        Finding(
            path=change.path,
            line=1,
            severity="block",
            signal_id="git_symlink_introduced",
            message=(
                f"Git symlink {change.path!r} -> {target!r} introduced or modified. "
                "Symlinks can alias protected paths into unscoped directories."
            ),
            remediation="Remove the symlink and commit regular files instead.",
        )
    ]


def signal_parse_integrity(change: FileChange) -> list[Finding]:
    """S0a. Fail closed whenever a scoped head manifest or workflow cannot be
    parsed, preventing malformed syntax from bypassing structural signals."""
    if change.head_content is None or change.head_mode == "120000":
        return []

    findings: list[Finding] = []
    parts = PurePosixPath(change.path).parts
    name = parts[-1] if parts else ""

    if is_workflow(change.path) or is_action_manifest(change.path):
        _, err = _parse_yaml_checked(change.head_content)
        if err is not None:
            findings.append(
                Finding(
                    path=change.path,
                    line=1,
                    severity="block",
                    signal_id="workflow_yaml_invalid",
                    message=f"Workflow/action YAML could not be parsed ({err}); failing closed.",
                    remediation="Fix the YAML syntax error so structural supply-chain checks can inspect the file.",
                )
            )

    if is_cargo_manifest(change.path):
        _, err = _parse_toml_checked(change.head_content)
        if err is not None:
            findings.append(
                Finding(
                    path=change.path,
                    line=1,
                    severity="block",
                    signal_id="cargo_toml_invalid",
                    message=f"Cargo manifest/config could not be parsed ({err}); failing closed.",
                    remediation="Ensure valid TOML syntax and Python 3.11+ (tomllib) availability.",
                )
            )

    if name == "package.json":
        _, err = _parse_json_checked(change.head_content)
        if err is not None:
            findings.append(
                Finding(
                    path=change.path,
                    line=1,
                    severity="block",
                    signal_id="package_json_invalid",
                    message=f"package.json could not be parsed ({err}); failing closed.",
                    remediation="Fix the JSON syntax error so lifecycle hooks and dependencies can be audited.",
                )
            )

    if name == "pyproject.toml" and parts and parts[0] in _PACKAGE_SCOPES:
        _, err = _parse_toml_checked(change.head_content)
        if err is not None:
            findings.append(
                Finding(
                    path=change.path,
                    line=1,
                    severity="block",
                    signal_id="pyproject_toml_invalid",
                    message=f"pyproject.toml could not be parsed ({err}); failing closed.",
                    remediation="Ensure valid TOML syntax and Python 3.11+ (tomllib) availability.",
                )
            )

    return findings


def _verify_supply_chain_workflow_intact(parsed: dict[str, Any] | None) -> str | None:
    """Return a reason string if verify-supply-chain.yml appears neutered, else None."""
    if parsed is None:
        return None  # S0a already blocks invalid YAML
    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return "workflow defines no jobs"
    run_texts: list[str] = []
    has_named_job = False
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if job_id == "scan" or job.get("name") == "verify-supply-chain":
            has_named_job = True
        steps = job.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, dict) and isinstance(step.get("run"), str):
                    run_texts.append(step["run"])
    if not has_named_job:
        return "missing `verify-supply-chain` scan job"
    combined = "\n".join(run_texts)
    if ".github/scripts/verify-supply-chain/scan.py" not in combined:
        return "workflow no longer invokes `.github/scripts/verify-supply-chain/scan.py`"
    if "--diff-filter=D" not in combined:
        return "workflow removed the scanner deletion/rename guard (`--diff-filter=D`)"
    return None


def signal_scanner_self_modification(change: FileChange) -> list[Finding]:
    """S0c. Detect attempts to neuter or silently modify PR gating files.

    Blocks neutering of verify-supply-chain.yml, scan.py, or signals.py (even
    on initial bootstrap). Emits a loud advisory (block under --strict) on any
    modification to existing PR gate files so CODEOWNERS reviewers see it.
    """
    if change.path not in GATE_SELF_FILES or change.head_content is None or change.head_mode == "120000":
        return []

    neuter_reason: str | None = None
    if change.path == ".github/workflows/verify-supply-chain.yml":
        neuter_reason = _verify_supply_chain_workflow_intact(_parse_yaml(change.head_content))
    elif change.path == ".github/scripts/verify-supply-chain/scan.py":
        if "signals.run_signals(" not in change.head_content or "changed_files(" not in change.head_content:
            neuter_reason = "scan.py no longer runs `changed_files()` and `signals.run_signals()`"
    elif change.path == ".github/scripts/verify-supply-chain/signals.py":
        if "ALL_SIGNALS" not in change.head_content or "def run_signals(" not in change.head_content:
            neuter_reason = "signals.py removed `ALL_SIGNALS` or `run_signals()`"
        elif re.search(r"ALL_SIGNALS\s*=\s*\(\s*\)", change.head_content):
            neuter_reason = "signals.py emptied `ALL_SIGNALS`"

    if neuter_reason is not None:
        return [
            Finding(
                path=change.path,
                line=1,
                severity="block",
                signal_id="scanner_gate_neutered",
                message=f"PR appears to weaken or disable the supply-chain gate: {neuter_reason}.",
                remediation="Restore the intact scanner/workflow steps or obtain explicit out-of-band maintainer review.",
            )
        ]

    if change.base_content is not None and change.base_content != change.head_content:
        return [
            Finding(
                path=change.path,
                line=change.added_lines[0][0] if change.added_lines else 1,
                severity="advise",
                signal_id="scanner_self_modified",
                message=(
                    f"PR modifies PR-gating file {change.path!r}. Because `pull_request` workflows "
                    "execute from the PR merge ref, changes to gate files require explicit CODEOWNERS review."
                ),
                remediation="Have a repository maintainer audit every change to gate workflows and scanner scripts.",
            )
        ]

    return []


# ---------------------------------------------------------------------------
# S1: Unpinned GitHub Actions & Docker images
# ---------------------------------------------------------------------------

_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


def _extract_uses_refs(parsed: Any) -> list[str]:
    refs: list[str] = []
    if not isinstance(parsed, dict):
        return refs
    jobs = parsed.get("jobs")
    if isinstance(jobs, dict):
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            job_uses = job.get("uses")
            if isinstance(job_uses, str) and job_uses.strip():
                refs.append(job_uses.strip())
    for step in _iter_workflow_steps(parsed):
        uses = step.get("uses")
        if isinstance(uses, str) and uses.strip():
            refs.append(uses.strip())
    runs = parsed.get("runs")
    if isinstance(runs, dict):
        image = runs.get("image")
        if isinstance(image, str) and image.strip().lower().startswith("docker://"):
            refs.append(image.strip())
    return refs


def _classify_unpinned_uses(uses: str) -> tuple[str, str] | None:
    """Return (severity, signal_id) if `uses` is unpinned, else None."""
    if uses.startswith("./"):
        return None
    if uses.lower().startswith("docker://"):
        if _DOCKER_DIGEST_RE.search(uses):
            return None
        return ("block", "unpinned_docker_action")
    if "@" not in uses:
        return ("block", "unpinned_third_party_action")
    target, ref = uses.rsplit("@", 1)
    if _FULL_SHA_RE.fullmatch(ref):
        return None
    owner = target.split("/", 1)[0].lower()
    if owner in FIRST_PARTY_ACTION_OWNERS:
        return ("advise", "unpinned_first_party_action")
    return ("block", "unpinned_third_party_action")


def signal_unpinned_actions(change: FileChange) -> list[Finding]:
    """S1. Require 40-char commit SHA pinning for newly added third-party
    GitHub Actions and sha256 digest pinning for docker:// actions/images."""
    if not (is_workflow(change.path) or is_action_manifest(change.path)):
        return []
    if change.head_content is None or change.head_mode == "120000":
        return []

    head_refs = _extract_uses_refs(_parse_yaml(change.head_content))
    if not head_refs:
        return []

    base_refs = set(_extract_uses_refs(_parse_yaml(change.base_content)))
    seen: set[str] = set()
    findings: list[Finding] = []
    for uses in head_refs:
        if uses in base_refs or uses in seen:
            continue
        seen.add(uses)
        classified = _classify_unpinned_uses(uses)
        if classified is None:
            continue
        severity, signal_id = classified
        if signal_id == "unpinned_docker_action":
            msg = f"Docker action/image {uses!r} is not pinned to an immutable @sha256 digest."
            rem = "Pin the image with `@sha256:<64-hex-digest>`."
        elif signal_id == "unpinned_first_party_action":
            msg = f"First-party GitHub Action {uses!r} uses a mutable ref instead of a 40-char commit SHA."
            rem = "Prefer pinning to a full 40-character commit SHA with a version comment (e.g., `@<sha> # v6.0.2`)."
        else:
            msg = f"Third-party GitHub Action {uses!r} is not pinned to a full 40-character commit SHA."
            rem = "Pin the action to an immutable 40-char commit SHA with a trailing tag comment (e.g., `owner/repo@<40-hex-sha> # vX.Y.Z`)."
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, uses),
                severity=severity,
                signal_id=signal_id,
                message=msg,
                remediation=rem,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# S2: pull_request_target + PR-head checkout
# ---------------------------------------------------------------------------

_DANGEROUS_REF_RE = re.compile(
    r"github\.event(?:\.pull_request|\[['\"]pull_request['\"]\])"
    r"(?:\.head|\[['\"]head['\"]\])"
    r"|github\.event(?:\.pull_request|\[['\"]pull_request['\"]\])"
    r"(?:\.merge_commit_sha|\[['\"]merge_commit_sha['\"]\])"
    r"|github(?:\.head_ref|\[['\"]head_ref['\"]\])"
    r"|refs/pull/[^\n]*?/(?:merge|head)"
    r"|\bpull/[^\s'\"]*?/(?:merge|head)\b"
)
_GH_PR_CHECKOUT_RE = re.compile(r"\bgh\s+pr\s+checkout\b")
_GIT_FETCH_PR_RE = re.compile(
    r"\bgit\s+[^\n;]*\bfetch\b[^\n;]*(?:(?:refs/)?pull/[^\s'\"]+/(?:head|merge)|"
    r"github\.event(?:\.pull_request|\[['\"]pull_request['\"]\])(?:\.head|\[['\"]head['\"]\])|"
    r"github(?:\.head_ref|\[['\"]head_ref['\"]\]))"
)
_GIT_CHECKOUT_FETCH_HEAD_RE = re.compile(
    r"\bgit\s+(?:checkout|switch|reset|merge|cherry-pick|restore)\b[^\n;]*(?:FETCH_HEAD|(?:refs/)?pull/[^\s'\"]+/(?:head|merge))"
)
_GIT_CHECKOUT_ANY_RE = re.compile(
    r"\bgit\s+(?:checkout|switch|reset\s+--hard|merge|cherry-pick|restore)\b"
)


def _has_pr_target_trigger(on_node: Any) -> bool:
    if on_node is None:
        return False
    if isinstance(on_node, str):
        return on_node.strip() == "pull_request_target"
    if isinstance(on_node, list):
        return any(
            isinstance(item, str) and item.strip() == "pull_request_target"
            for item in on_node
        )
    if isinstance(on_node, dict):
        return "pull_request_target" in on_node
    return False


def _collect_tainted_env_keys(env_block: Any) -> set[str]:
    tainted: set[str] = set()
    if not isinstance(env_block, dict):
        return tainted
    for k, v in env_block.items():
        if isinstance(k, str) and isinstance(v, str) and _DANGEROUS_REF_RE.search(v):
            tainted.add(k)
    return tainted


def _references_tainted_env(value: str, tainted_keys: set[str]) -> str | None:
    for key in sorted(tainted_keys):
        if re.search(
            rf"\benv(?:\.{re.escape(key)}\b|\[['\"]{re.escape(key)}['\"]\])"
            rf"|\$\{{?{re.escape(key)}\}}?\b",
            value,
        ):
            return key
    return None


def _walk_pr_head_checkouts(parsed: Any) -> list[str]:
    found: list[str] = []
    if not isinstance(parsed, dict):
        return found

    wf_tainted = _collect_tainted_env_keys(parsed.get("env"))
    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict):
        return found

    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        job_tainted = wf_tainted | _collect_tainted_env_keys(job.get("env"))
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        job_fetched_pr = False
        for step in steps:
            if not isinstance(step, dict):
                continue
            step_tainted = job_tainted | _collect_tainted_env_keys(step.get("env"))
            uses = step.get("uses")
            if isinstance(uses, str) and uses.strip().lower().startswith("actions/checkout"):
                with_block = step.get("with")
                if isinstance(with_block, dict):
                    ref = with_block.get("ref")
                    if isinstance(ref, str):
                        if _DANGEROUS_REF_RE.search(ref):
                            found.append(ref.strip())
                        else:
                            tainted_key = _references_tainted_env(ref, step_tainted)
                            if tainted_key is not None:
                                found.append(f"{ref.strip()} (via env.{tainted_key})")
            run_cmd = step.get("run")
            if isinstance(run_cmd, str):
                active_lines = [
                    line.strip()
                    for line in run_cmd.splitlines()
                    if line.strip() and not line.strip().startswith("#")
                ]
                joined = "\n".join(active_lines)
                if _GH_PR_CHECKOUT_RE.search(joined):
                    found.append("gh pr checkout")
                if _GIT_FETCH_PR_RE.search(joined):
                    job_fetched_pr = True
                if _GIT_CHECKOUT_FETCH_HEAD_RE.search(joined):
                    found.append("git checkout FETCH_HEAD / PR ref")
                elif job_fetched_pr and _GIT_CHECKOUT_ANY_RE.search(joined):
                    found.append("git fetch PR ref + git checkout")
                elif step_tainted and _GIT_CHECKOUT_ANY_RE.search(joined):
                    tainted_key = _references_tainted_env(joined, step_tainted)
                    if tainted_key is not None:
                        found.append(f"git checkout via env.{tainted_key}")
    return found


def signal_workflow_trust(change: FileChange) -> list[Finding]:
    """S2. Block pull_request_target workflows that check out PR head code."""
    if not is_workflow(change.path) or change.head_content is None or change.head_mode == "120000":
        return []

    head = _parse_yaml(change.head_content)
    if not _has_pr_target_trigger(_workflow_on(head)):
        return []

    head_refs = _walk_pr_head_checkouts(head)
    if not head_refs:
        return []

    base = _parse_yaml(change.base_content)
    base_refs: set[str] = set()
    if base is not None and _has_pr_target_trigger(_workflow_on(base)):
        base_refs = set(_walk_pr_head_checkouts(base))

    new_dangerous = [r for r in head_refs if r not in base_refs]
    if not new_dangerous:
        return []

    danger_text = new_dangerous[0]
    needle = danger_text.split(" (via ")[0]
    return [
        Finding(
            path=change.path,
            line=_find_line_in(change.head_content, needle)
            or _find_line_in(change.head_content, "pull_request_target"),
            severity="block",
            signal_id="workflow_trust_pr_head_checkout",
            message=(
                f"pull_request_target workflow checks out PR head code (matched: {danger_text!r}). "
                "Untrusted PR code would run with base-branch secrets and write tokens."
            ),
            remediation=(
                "Use `pull_request` instead, or omit the PR-head checkout so "
                "only base-branch code runs under pull_request_target."
            ),
        )
    ]


# ---------------------------------------------------------------------------
# S3: Overly broad workflow permissions & id-token: write outside allowlist
# ---------------------------------------------------------------------------


def _permission_blocks(parsed: Any) -> list[Any]:
    blocks: list[Any] = []
    if not isinstance(parsed, dict):
        return blocks
    if "permissions" in parsed:
        blocks.append(parsed["permissions"])
    jobs = parsed.get("jobs")
    if isinstance(jobs, dict):
        for job in jobs.values():
            if isinstance(job, dict) and "permissions" in job:
                blocks.append(job["permissions"])
    return blocks


def _has_write_all(parsed: Any) -> bool:
    for perm in _permission_blocks(parsed):
        if isinstance(perm, str) and perm.strip() == "write-all":
            return True
    return False


def _has_id_token_write(parsed: Any) -> bool:
    for perm in _permission_blocks(parsed):
        if isinstance(perm, str) and perm.strip() == "write-all":
            return True
        if isinstance(perm, dict):
            val = perm.get("id-token")
            if isinstance(val, str) and val.strip() == "write":
                return True
    return False


def signal_workflow_permissions(change: FileChange) -> list[Finding]:
    """S3. Block `permissions: write-all` everywhere and `id-token: write`
    outside the publishing allowlist."""
    if not is_workflow(change.path) or change.head_content is None or change.head_mode == "120000":
        return []

    head = _parse_yaml(change.head_content)
    base = _parse_yaml(change.base_content)
    findings: list[Finding] = []

    if _has_write_all(head) and not _has_write_all(base):
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, "write-all"),
                severity="block",
                signal_id="workflow_overbroad_permissions",
                message="Workflow declares `permissions: write-all`, granting unrestricted token scopes.",
                remediation="Declare explicit least-privilege permissions (for example, `contents: read`).",
            )
        )

    if (
        change.path not in ID_TOKEN_ALLOWLIST
        and _has_id_token_write(head)
        and not _has_id_token_write(base)
        and not _has_write_all(head)
    ):
        allowlist_label = ", ".join(sorted(ID_TOKEN_ALLOWLIST)) or "(none)"
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, "id-token"),
                severity="block",
                signal_id="id_token_outside_allowlist",
                message=(
                    f"`id-token: write` is granted outside the publishing allowlist ({allowlist_label})."
                ),
                remediation=(
                    "Remove `id-token: write` or, if adding an OIDC publishing workflow, "
                    "add it to ID_TOKEN_ALLOWLIST in signals.py with maintainer review."
                ),
            )
        )

    return findings


# ---------------------------------------------------------------------------
# S4: curl/wget piped/downloaded-and-executed or base64-decoded execution
# ---------------------------------------------------------------------------

_SHELL_TARGETS = r"(?:sh|bash|zsh|dash|ksh|ash|python3?|perl|ruby|node|pwsh|eval)"
_SOURCE_OR_SHELL = rf"(?:{_SHELL_TARGETS}|source)"
_EXEC_PREFIX = r"(?:(?:sudo|env)\s+(?:-[A-Za-z0-9_=-]+\s+)*)*"
# Matches shell arguments including semicolons inside single/double quotes,
# stopping at unquoted semicolons or newlines. Quotes are excluded from the
# final branch so every character belongs to a single disjoint alternative
# (eliminating exponential ReDoS backtracking on many quoted arguments).
_QUOTED_SAFE_SPAN = r'(?:"[^"\n]*"|\'[^\'\n]*\'|[^;\n"\'])*?'
_BASE64_DECODE_FLAG = r"(?:\s-[A-Za-z]*[dD][A-Za-z]*\b|\s--decode\b)"

_REMOTE_PIPE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # curl/wget ... | [sudo -E] sh/bash/...
    re.compile(
        rf"\b(?:curl|wget)\b{_QUOTED_SAFE_SPAN}\|\s*{_EXEC_PREFIX}(?:[A-Za-z0-9_./-]+/)?{_SHELL_TARGETS}\b"
    ),
    # sh/bash/source/. <(curl/wget ...)
    re.compile(
        rf"(?:\b{_SOURCE_OR_SHELL}\b|(?:^|[;&|]\s*)\.)\s+{_QUOTED_SAFE_SPAN}<\(\s*(?:curl|wget)\b"
    ),
    # eval "$(curl ...)" or bash/sh/python -c "$(curl ...)"
    re.compile(
        rf"(?:\beval\b|\b{_SHELL_TARGETS}\b[^\n;]*\s-[a-zA-Z]*c\b)\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b"
    ),
    # Same-statement curl -o FILE / wget -O FILE / > FILE && sh FILE / ./FILE
    re.compile(
        rf"\b(?:curl|wget)\b{_QUOTED_SAFE_SPAN}(?:(?:-o|--output|-O)\s+|>+\s*)[\"']?([^\s\"'&;|]+)[\"']?"
        rf"[^\n]*(?:&&|;)\s*(?:chmod\s+[^\n&;]+(?:&&|;)\s*)?{_EXEC_PREFIX}"
        rf"(?:(?:{_SOURCE_OR_SHELL}\s+|\./)[\"']?\1[\"']?\b)"
    ),
)

_DOWNLOAD_TO_FILE_RE = re.compile(
    rf"\b(?:curl|wget)\b{_QUOTED_SAFE_SPAN}(?:(?:-o|--output|-O)\s+|>+\s*)[\"']?([^\s\"'&;|]+)[\"']?"
)

_BASE64_EXEC_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        rf"\bbase64\b{_QUOTED_SAFE_SPAN}{_BASE64_DECODE_FLAG}{_QUOTED_SAFE_SPAN}\|\s*{_EXEC_PREFIX}(?:[A-Za-z0-9_./-]+/)?{_SHELL_TARGETS}\b"
    ),
    re.compile(
        rf"(?:\b{_SOURCE_OR_SHELL}\b|(?:^|[;&|]\s*)\.)\s+{_QUOTED_SAFE_SPAN}<\([^\n)]*\bbase64\b[^\n)]*{_BASE64_DECODE_FLAG}"
    ),
    re.compile(
        rf"(?:\beval\b|\b{_SHELL_TARGETS}\b[^\n;]*\s-[a-zA-Z]*c\b)\s+[\"']?(?:\$\(|`)[^\n)]*\bbase64\b[^\n)]*{_BASE64_DECODE_FLAG}"
    ),
    re.compile(
        r"\b(?:exec|eval)\s*\([^\n]*\bbase64\.(?:b64decode|urlsafe_b64decode|decodebytes)\s*\("
    ),
    re.compile(
        r"\bsubprocess\.\w+\s*\([^\n]*\bbase64\.(?:b64decode|urlsafe_b64decode|decodebytes)\s*\("
    ),
)


def _normalize_shell_lines(text: str) -> list[str]:
    """Join trailing `\\`, `|`, `&&`, and `||` continuations and drop pure `#`
    comment lines."""
    statements: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        if stripped.endswith(("|", "&&", "||")):
            buf += stripped + " "
            continue
        buf += stripped
        statements.append(buf)
        buf = ""
    if buf:
        statements.append(buf)
    return statements


def _scan_statements(statements: list[str]) -> list[tuple[str, str]]:
    """Return [(signal_id, matched_statement)] for dangerous shell/exec statements,
    including two-step download-to-file followed by execution in the same block."""
    hits: list[tuple[str, str]] = []
    downloaded_files: set[str] = set()
    for stmt in statements:
        matched_remote = any(p.search(stmt) for p in _REMOTE_PIPE_PATTERNS)
        if not matched_remote and downloaded_files:
            for fname in sorted(downloaded_files):
                if re.search(
                    rf"(?:^|[;&|]\s*){_EXEC_PREFIX}(?:(?:{_SOURCE_OR_SHELL}\s+|\./)[\"']?{re.escape(fname)}[\"']?(?:\s|$|[;&|]))",
                    stmt,
                ):
                    matched_remote = True
                    break
        if matched_remote:
            hits.append(("remote_pipe_to_shell", stmt))
        if any(p.search(stmt) for p in _BASE64_EXEC_PATTERNS):
            hits.append(("base64_decoded_exec", stmt))
        for m in _DOWNLOAD_TO_FILE_RE.finditer(stmt):
            target = m.group(1)
            if target and not target.startswith("-") and target != "/dev/null":
                downloaded_files.add(target)
    return hits


def _workflow_run_blocks(parsed: Any) -> list[list[str]]:
    blocks: list[list[str]] = []
    for step in _iter_workflow_steps(parsed):
        run_cmd = step.get("run")
        if isinstance(run_cmd, str):
            blocks.append(_normalize_shell_lines(run_cmd))
    return blocks


def signal_remote_or_encoded_exec(change: FileChange) -> list[Finding]:
    """S4. Block curl/wget piped or downloaded-and-executed in shell, or
    base64-decoded execution in workflows, actions, and repository scripts."""
    if change.head_content is None or change.head_mode == "120000":
        return []

    is_wf = is_workflow(change.path) or is_action_manifest(change.path)
    if not (is_wf or is_script_file(change.path)):
        return []

    if is_wf:
        head_hits: list[tuple[str, str]] = []
        for block in _workflow_run_blocks(_parse_yaml(change.head_content)):
            head_hits.extend(_scan_statements(block))
        base_hits: set[tuple[str, str]] = set()
        for block in _workflow_run_blocks(_parse_yaml(change.base_content)):
            base_hits.update(_scan_statements(block))
    else:
        head_hits = _scan_statements(_normalize_shell_lines(change.head_content))
        base_hits = set(
            _scan_statements(_normalize_shell_lines(change.base_content))
            if change.base_content is not None
            else []
        )

    findings: list[Finding] = []
    emitted: set[tuple[str, str]] = set()
    for signal_id, stmt in head_hits:
        key = (signal_id, stmt)
        if key in base_hits or key in emitted:
            continue
        emitted.add(key)
        snippet = stmt[:120] + ("..." if len(stmt) > 120 else "")
        needle = stmt.split()[0] if stmt.split() else stmt
        line = _find_line_in(change.head_content, stmt[:40]) or _find_line_in(change.head_content, needle)
        if signal_id == "remote_pipe_to_shell":
            msg = f"Remote content fetched via curl/wget is executed directly in a shell/interpreter: {snippet!r}."
            rem = "Download to a file, verify a pinned SHA-256 checksum, and execute only verified artifacts."
        else:
            msg = f"Base64-decoded payload is executed directly: {snippet!r}."
            rem = "Remove obfuscated base64 execution and run plain, reviewable source code."
        findings.append(
            Finding(
                path=change.path,
                line=line,
                severity="block",
                signal_id=signal_id,
                message=msg,
                remediation=rem,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# S5: Rust / Cargo supply-chain signals
# ---------------------------------------------------------------------------

_CARGO_DEP_KEYS: tuple[str, ...] = (
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
)


def _iter_cargo_dep_tables(parsed: dict[str, Any] | None) -> list[tuple[str, dict[str, Any]]]:
    """Yield (section_label, dep_table) for all Cargo dependency tables,
    including Cargo's legacy underscore spellings (`dev_dependencies`,
    `build_dependencies`)."""
    if not parsed:
        return []
    tables: list[tuple[str, dict[str, Any]]] = []
    for key in _CARGO_DEP_KEYS:
        tbl = parsed.get(key)
        if isinstance(tbl, dict):
            tables.append((key, tbl))
    ws = parsed.get("workspace")
    if isinstance(ws, dict):
        ws_deps = ws.get("dependencies")
        if isinstance(ws_deps, dict):
            tables.append(("workspace.dependencies", ws_deps))
    target = parsed.get("target")
    if isinstance(target, dict):
        for cfg, cfg_tbl in target.items():
            if not isinstance(cfg_tbl, dict):
                continue
            for key in _CARGO_DEP_KEYS:
                tbl = cfg_tbl.get(key)
                if isinstance(tbl, dict):
                    tables.append((f"target.{cfg}.{key}", tbl))
    return tables


def _extract_cargo_deps(parsed: dict[str, Any] | None) -> dict[tuple[str, str], Any]:
    out: dict[tuple[str, str], Any] = {}
    for section, tbl in _iter_cargo_dep_tables(parsed):
        for dep_name, spec in tbl.items():
            out[(section, dep_name)] = spec
    return out


def _extract_cargo_patches(parsed: dict[str, Any] | None) -> dict[tuple[str, str], Any]:
    out: dict[tuple[str, str], Any] = {}
    if not parsed:
        return out
    patch = parsed.get("patch")
    if not isinstance(patch, dict):
        return out
    for source, crates in patch.items():
        if isinstance(crates, dict):
            for crate_name, spec in crates.items():
                out[(str(source), str(crate_name))] = spec
    return out


def _extract_cargo_replaces(parsed: dict[str, Any] | None) -> dict[str, Any]:
    if not parsed:
        return {}
    replace = parsed.get("replace")
    if not isinstance(replace, dict):
        return {}
    return {str(k): v for k, v in replace.items()}


def _find_high_risk_cargo_config_keys(node: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if not isinstance(node, dict):
        return found
    for k, v in node.items():
        key_str = str(k)
        full = f"{prefix}.{key_str}" if prefix else key_str
        if key_str in CARGO_CONFIG_HIGH_RISK_KEYS:
            found.append(full)
        if isinstance(v, dict):
            found.extend(_find_high_risk_cargo_config_keys(v, full))
    return found


def _resolve_repo_relative_path(manifest_path: str, raw_path: str) -> str | None:
    p = PurePosixPath(raw_path)
    if p.is_absolute() or raw_path.startswith("~"):
        return None
    parent_parts = list(PurePosixPath(manifest_path).parent.parts)
    if parent_parts == ["."]:
        parent_parts = []
    stack = list(parent_parts)
    for part in p.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return None
            stack.pop()
        else:
            stack.append(part)
    return "/".join(stack) if stack else "."


def _has_proc_macro(parsed: dict[str, Any] | None) -> bool:
    if not parsed:
        return False
    lib = parsed.get("lib")
    if not isinstance(lib, dict):
        return False
    if lib.get("proc-macro") is True or lib.get("proc_macro") is True:
        return True
    for key in ("crate-type", "crate_type"):
        ct = lib.get(key)
        if isinstance(ct, list) and any(
            isinstance(item, str) and item.strip() == "proc-macro" for item in ct
        ):
            return True
    return False


def _package_build_script(parsed: dict[str, Any] | None) -> str | None:
    if not parsed:
        return None
    for section in ("package", "project"):
        pkg = parsed.get(section)
        if isinstance(pkg, dict):
            build = pkg.get("build")
            if isinstance(build, str) and build.strip():
                return build.strip()
    return None


def signal_cargo_supply_chain(change: FileChange) -> list[Finding]:
    """S5. Guard against any `.cargo/**` change, suspicious Cargo.toml
    git/rev/branch/tag/path/patch/replace/registry-index overrides, and newly
    introduced build.rs or proc-macro crates."""
    if change.head_mode == "120000" or change.head_content is None:
        return []

    findings: list[Finding] = []

    # 0. Block ANY addition or modification under `.cargo/**` (covers rustflags,
    #    [env], paths, include, credential-provider, linker, runner, source.*, etc.).
    if is_cargo_dir_file(change.path):
        if change.base_content != change.head_content:
            parsed_cfg = _parse_toml(change.head_content) if is_cargo_config(change.path) else None
            high_risk = _find_high_risk_cargo_config_keys(parsed_cfg) if parsed_cfg else []
            detail = f" (keys: {', '.join(sorted(set(high_risk))[:8])})" if high_risk else ""
            findings.append(
                Finding(
                    path=change.path,
                    line=change.added_lines[0][0] if change.added_lines else 1,
                    severity="block",
                    signal_id="cargo_dir_change",
                    message=(
                        f"Cargo configuration file {change.path!r} was added or modified{detail}. "
                        "`.cargo/**` settings (rustflags, [env], paths, include, credential-provider, "
                        "linker, runner, source.*) can execute arbitrary code or hijack crates during build/test."
                    ),
                    remediation=(
                        "Revert `.cargo/**` changes or obtain explicit maintainer review via CODEOWNERS."
                    ),
                )
            )
        return findings

    if is_build_rs(change.path):
        if change.base_content is None:
            findings.append(
                Finding(
                    path=change.path,
                    line=1,
                    severity="block",
                    signal_id="cargo_new_build_rs",
                    message=(
                        f"New Cargo build script {change.path!r} executes arbitrary Rust code at compile time."
                    ),
                    remediation=(
                        "Avoid adding new build.rs scripts where possible; if required, "
                        "document the necessity and obtain explicit maintainer approval."
                    ),
                )
            )
        elif change.base_content != change.head_content:
            findings.append(
                Finding(
                    path=change.path,
                    line=change.added_lines[0][0] if change.added_lines else 1,
                    severity="advise",
                    signal_id="cargo_modified_build_rs",
                    message=f"Existing build script {change.path!r} was modified (runs arbitrary code at build time).",
                    remediation="Ensure a maintainer audits all changes to compile-time build scripts.",
                )
            )
        return findings

    if not is_cargo_manifest(change.path):
        return []

    head = _parse_toml(change.head_content)
    base = _parse_toml(change.base_content)
    if head is None:
        return []  # S0a already blocks invalid TOML

    # 1. [patch.*] overrides
    head_patches = _extract_cargo_patches(head)
    base_patches = _extract_cargo_patches(base)
    for (source, crate_name), spec in sorted(head_patches.items()):
        if (source, crate_name) in base_patches and base_patches[(source, crate_name)] == spec:
            continue
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, crate_name)
                or _find_line_in(change.head_content, "[patch."),
                severity="block",
                signal_id="cargo_patch_override",
                message=(
                    f"New Cargo `[patch.{source}]` override for `{crate_name}` redirects dependency resolution."
                ),
                remediation="Remove the `[patch]` override and depend on a published, audited crates.io version.",
            )
        )

    # 2. Legacy [replace] overrides
    head_replaces = _extract_cargo_replaces(head)
    base_replaces = _extract_cargo_replaces(base)
    for crate_spec, target in sorted(head_replaces.items()):
        if crate_spec in base_replaces and base_replaces[crate_spec] == target:
            continue
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, crate_spec)
                or _find_line_in(change.head_content, "[replace]"),
                severity="block",
                signal_id="cargo_replace_override",
                message=(
                    f"Legacy Cargo `[replace]` override for `{crate_spec}` redirects dependency resolution."
                ),
                remediation="Remove the `[replace]` override and depend on a published, audited crates.io version.",
            )
        )

    # 3. git/rev/branch/tag, registry-index, and suspicious path dependencies
    head_deps = _extract_cargo_deps(head)
    base_deps = _extract_cargo_deps(base)
    for (section, dep_name), spec in sorted(head_deps.items()):
        if not isinstance(spec, dict):
            continue
        base_spec = base_deps.get((section, dep_name))

        # Any git dependency added, OR rev/branch/tag/git changed on an existing git dep
        if isinstance(spec.get("git"), str):
            head_git_tuple = (
                spec.get("git"),
                spec.get("rev"),
                spec.get("branch"),
                spec.get("tag"),
            )
            base_git_tuple = (
                (
                    base_spec.get("git"),
                    base_spec.get("rev"),
                    base_spec.get("branch"),
                    base_spec.get("tag"),
                )
                if isinstance(base_spec, dict)
                else None
            )
            if head_git_tuple != base_git_tuple:
                findings.append(
                    Finding(
                        path=change.path,
                        line=_find_line_in(change.head_content, str(spec.get("git")))
                        or _find_line_in(change.head_content, dep_name),
                        severity="block",
                        signal_id="cargo_git_dependency",
                        message=(
                            f"Dependency `{dep_name}` in `[{section}]` adds or modifies a git source "
                            f"({spec.get('git')!r}, rev={spec.get('rev')!r}, branch={spec.get('branch')!r}, tag={spec.get('tag')!r})."
                        ),
                        remediation="Use a published crates.io version verified by `cargo deny check`.",
                    )
                )

        # registry-index / registry_index override
        for reg_key in ("registry-index", "registry_index"):
            reg_val = spec.get(reg_key)
            if isinstance(reg_val, str):
                base_reg = base_spec.get(reg_key) if isinstance(base_spec, dict) else None
                if reg_val != base_reg:
                    findings.append(
                        Finding(
                            path=change.path,
                            line=_find_line_in(change.head_content, reg_val)
                            or _find_line_in(change.head_content, dep_name),
                            severity="block",
                            signal_id="cargo_registry_index_override",
                            message=(
                                f"Dependency `{dep_name}` in `[{section}]` specifies custom `{reg_key}` ({reg_val!r})."
                            ),
                            remediation="Remove custom registry-index overrides and depend on crates.io.",
                        )
                    )

        dep_path = spec.get("path")
        if isinstance(dep_path, str):
            base_path = base_spec.get("path") if isinstance(base_spec, dict) else None
            if dep_path != base_path:
                resolved = _resolve_repo_relative_path(change.path, dep_path)
                if resolved is None:
                    findings.append(
                        Finding(
                            path=change.path,
                            line=_find_line_in(change.head_content, dep_path)
                            or _find_line_in(change.head_content, dep_name),
                            severity="block",
                            signal_id="cargo_path_escapes_repo",
                            message=(
                                f"Dependency `{dep_name}` in `[{section}]` uses path {dep_path!r} "
                                "which is absolute or escapes the repository root."
                            ),
                            remediation="Never reference local filesystem paths outside the workspace.",
                        )
                    )
                else:
                    overrode_registry_dep = base_spec is not None and base_path is None
                    if resolved not in WORKSPACE_MEMBER_DIRS or overrode_registry_dep:
                        findings.append(
                            Finding(
                                path=change.path,
                                line=_find_line_in(change.head_content, dep_path)
                                or _find_line_in(change.head_content, dep_name),
                                severity="block",
                                signal_id="cargo_suspicious_path_override",
                                message=(
                                    f"Dependency `{dep_name}` in `[{section}]` uses suspicious local path "
                                    f"{dep_path!r} (resolved: {resolved!r})."
                                ),
                                remediation=(
                                    "Only internal workspace member crates may use `path = ...`; "
                                    "external dependencies must come from crates.io."
                                ),
                            )
                        )

    # 4. proc-macro = true or crate-type = ["proc-macro"]
    if _has_proc_macro(head) and not _has_proc_macro(base):
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, "proc-macro")
                or _find_line_in(change.head_content, "proc_macro"),
                severity="block",
                signal_id="cargo_proc_macro_introduced",
                message="Crate enables `proc-macro`, which executes arbitrary code during compilation.",
                remediation="Avoid introducing new proc-macro crates without explicit security review.",
            )
        )

    # 5. package.build / project.build = "<custom_script>"
    head_build = _package_build_script(head)
    base_build = _package_build_script(base)
    if head_build is not None and head_build != base_build:
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, head_build),
                severity="block",
                signal_id="cargo_custom_build_script",
                message=f"Manifest declares custom compile-time build script `build = {head_build!r}`.",
                remediation="Remove custom build scripts unless explicitly reviewed by maintainers.",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# S6: Suspicious preinstall / postinstall hooks & unpinned package.json deps
# ---------------------------------------------------------------------------

_SETUP_PY_SUSPICIOUS_RE = re.compile(
    r"\b(?:cmdclass|postinstall|preinstall|PostInstall|PreInstall)\b"
    r"|\b(?:os\.system|subprocess\.(?:run|Popen|call|check_call|check_output))\b"
)
_NPM_PINNED_SHA_RE = re.compile(r"#[0-9a-f]{40}$")
_NPM_GH_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#.*)?$")


def _flatten_npm_dep_specs(node: Any, prefix: str = "") -> dict[str, str]:
    """Flatten string dependency specs, recursing into nested `overrides` objects."""
    out: dict[str, str] = {}
    if not isinstance(node, dict):
        return out
    for pkg, spec in node.items():
        key = f"{prefix}.{pkg}" if prefix else str(pkg)
        if isinstance(spec, str):
            out[key] = spec.strip()
        elif isinstance(spec, dict):
            out.update(_flatten_npm_dep_specs(spec, key))
    return out


def _classify_unpinned_npm_dep(spec: str) -> tuple[str, str] | None:
    """Return (signal_id, reason) if an npm dependency spec uses an unpinned URL,
    local file path, or git/shorthand source without a 40-char commit SHA."""
    lower = spec.lower()
    if lower.startswith(("http://", "https://")):
        return (
            "npm_unpinned_url_dependency",
            f"uses a direct remote URL ({spec!r}) bypassing registry integrity checks",
        )
    if lower.startswith("file:"):
        return (
            "npm_local_file_dependency",
            f"uses a local `file:` dependency ({spec!r})",
        )
    if lower.startswith("git://"):
        return (
            "npm_unpinned_git_dependency",
            f"uses cleartext git:// transport ({spec!r})",
        )
    if lower.startswith(("git+", "ssh://", "git@", "github:", "gitlab:", "bitbucket:")):
        if not _NPM_PINNED_SHA_RE.search(spec):
            return (
                "npm_unpinned_git_dependency",
                f"uses git/remote specifier ({spec!r}) without a full 40-character commit SHA pin",
            )
        return None
    if _NPM_GH_SHORTHAND_RE.fullmatch(spec):
        if not _NPM_PINNED_SHA_RE.search(spec):
            return (
                "npm_unpinned_git_dependency",
                f"uses GitHub `user/repo` shorthand ({spec!r}) without a full 40-character commit SHA pin",
            )
    return None


def _walk_toml_install_keys(node: Any, prefix: str = "") -> list[str]:
    hits: list[str] = []
    if not isinstance(node, dict):
        return hits
    for k, v in node.items():
        key_str = str(k)
        full = f"{prefix}.{key_str}" if prefix else key_str
        lower = key_str.lower()
        if lower in ("preinstall", "postinstall", "cmdclass"):
            hits.append(full)
        elif full in (
            "tool.hatch.build.hooks",
            "tool.pdm.build.hooks",
            "tool.setuptools.cmdclass",
        ):
            hits.append(full)
        elif isinstance(v, dict):
            hits.extend(_walk_toml_install_keys(v, full))
    return hits


def signal_package_lifecycle_scripts(change: FileChange) -> list[Finding]:
    """S6. Block newly added/modified preinstall, postinstall, or install
    lifecycle hooks and unpinned git/url/file dependencies in package.json,
    and install hooks or in-tree backend-path in Python packaging files under
    mcp/, python/, or py/."""
    if (
        not is_package_manifest_or_hook(change.path)
        or change.head_content is None
        or change.head_mode == "120000"
    ):
        return []

    parts = PurePosixPath(change.path).parts
    name = parts[-1]
    findings: list[Finding] = []

    # 1. package.json lifecycle scripts & unpinned git/url/file deps
    if name == "package.json":
        head_json = _parse_json(change.head_content)
        if head_json is None:
            return []  # S0a already blocks invalid JSON
        base_json = _parse_json(change.base_content)

        head_scripts = head_json.get("scripts")
        base_scripts = base_json.get("scripts") if isinstance(base_json, dict) else None
        if isinstance(head_scripts, dict):
            for hook, cmd in sorted(head_scripts.items()):
                if hook not in NPM_LIFECYCLE_HOOKS:
                    continue
                base_cmd = base_scripts.get(hook) if isinstance(base_scripts, dict) else None
                if base_cmd == cmd:
                    continue
                findings.append(
                    Finding(
                        path=change.path,
                        line=_find_line_in(change.head_content, f'"{hook}"'),
                        severity="block",
                        signal_id="npm_lifecycle_script",
                        message=(
                            f"package.json defines or modifies install-time lifecycle hook `{hook}`: {cmd!r}."
                        ),
                        remediation="Remove install-time lifecycle scripts; run build/setup explicitly.",
                    )
                )

        for section in NPM_DEPENDENCY_SECTIONS:
            head_specs = _flatten_npm_dep_specs(head_json.get(section))
            base_specs = _flatten_npm_dep_specs(
                base_json.get(section) if isinstance(base_json, dict) else None
            )
            for dep_key, spec in sorted(head_specs.items()):
                if base_specs.get(dep_key) == spec:
                    continue
                classified = _classify_unpinned_npm_dep(spec)
                if classified is None:
                    continue
                signal_id, reason = classified
                findings.append(
                    Finding(
                        path=change.path,
                        line=_find_line_in(change.head_content, spec)
                        or _find_line_in(change.head_content, f'"{dep_key.rsplit(".", 1)[-1]}"'),
                        severity="block",
                        signal_id=signal_id,
                        message=f"package.json `{section}.{dep_key}` {reason}.",
                        remediation=(
                            "Depend on an immutable registry version (or pin git+/github:/gitlab: refs "
                            "to a full 40-character commit SHA)."
                        ),
                    )
                )
        return findings

    # 2. Standalone *preinstall* / *postinstall* files under mcp/, python/, py/
    lower_name = name.lower()
    if parts[0] in _PACKAGE_SCOPES and ("preinstall" in lower_name or "postinstall" in lower_name):
        if change.base_content is None or change.base_content != change.head_content:
            findings.append(
                Finding(
                    path=change.path,
                    line=1,
                    severity="block",
                    signal_id="install_lifecycle_file",
                    message=f"Suspicious install lifecycle script {change.path!r} added or modified.",
                    remediation="Remove install-time hook scripts from mcp/ and python/ packages.",
                )
            )
        return findings

    # 3. setup.py under mcp/, python/, py/
    if name == "setup.py" and parts[0] in _PACKAGE_SCOPES:
        head_hits = [
            line.strip()
            for line in change.head_content.splitlines()
            if not line.strip().startswith("#") and _SETUP_PY_SUSPICIOUS_RE.search(line)
        ]
        base_hits = set(
            line.strip()
            for line in (change.base_content or "").splitlines()
            if not line.strip().startswith("#") and _SETUP_PY_SUSPICIOUS_RE.search(line)
        )
        new_hits = [h for h in head_hits if h not in base_hits]
        if new_hits:
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, new_hits[0]),
                    severity="block",
                    signal_id="python_setup_install_hook",
                    message=(
                        f"setup.py introduces install-time code execution or lifecycle hook: {new_hits[0]!r}."
                    ),
                    remediation="Use declarative pyproject.toml (maturin) without custom setup.py install hooks.",
                )
            )
        return findings

    # 4. pyproject.toml under mcp/, python/, py/
    if name == "pyproject.toml" and parts[0] in _PACKAGE_SCOPES:
        head_toml = _parse_toml(change.head_content)
        if head_toml is None:
            return []  # S0a already blocks invalid TOML
        base_toml = _parse_toml(change.base_content)

        # In-tree build-system.backend-path executes local code at build time
        head_bs = head_toml.get("build-system")
        base_bs = base_toml.get("build-system") if isinstance(base_toml, dict) else None
        head_bp = head_bs.get("backend-path") if isinstance(head_bs, dict) else None
        base_bp = base_bs.get("backend-path") if isinstance(base_bs, dict) else None
        if head_bp is not None and head_bp != base_bp:
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, "backend-path"),
                    severity="block",
                    signal_id="python_in_tree_build_backend",
                    message=(
                        f"pyproject.toml declares in-tree `build-system.backend-path = {head_bp!r}`, "
                        "which executes local Python code during package builds."
                    ),
                    remediation="Use a standard published build backend (such as `maturin`) without `backend-path`.",
                )
            )

        head_keys = set(_walk_toml_install_keys(head_toml))
        base_keys = set(_walk_toml_install_keys(base_toml))
        for key in sorted(head_keys - base_keys):
            leaf = key.rsplit(".", 1)[-1]
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, leaf),
                    severity="block",
                    signal_id="python_pyproject_install_hook",
                    message=f"pyproject.toml adds suspicious install/build lifecycle hook `{key}`.",
                    remediation="Remove install-time lifecycle hooks from pyproject.toml.",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Signal dispatch
# ---------------------------------------------------------------------------

ALL_SIGNALS = (
    signal_git_symlink,
    signal_parse_integrity,
    signal_scanner_self_modification,
    signal_unpinned_actions,
    signal_workflow_trust,
    signal_workflow_permissions,
    signal_remote_or_encoded_exec,
    signal_cargo_supply_chain,
    signal_package_lifecycle_scripts,
)


def run_signals(change: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    for sig in ALL_SIGNALS:
        findings.extend(sig(change))
    return findings
