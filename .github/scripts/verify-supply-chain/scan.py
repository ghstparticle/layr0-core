#!/usr/bin/env python3
"""PR-time supply-chain tripwire scanner for layr0-core.

Walks changed files between `--base-ref` and `--head-ref` using
`git diff --raw --no-renames -z` and `git show` against the exact
`git merge-base` commit (without checking out the PR head), runs the signal
catalog in `signals.py`, and emits escaped GitHub Actions annotations.

Exit code semantics:
  0 — no block-severity findings.
  1 — at least one block-severity finding.
  2 — invalid ref argument or unexpected git plumbing error (fail-closed).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

# Append (never prepend) the scanner directory so `python3 -P` can import
# sibling `signals.py` without allowing any local file to shadow stdlib or
# system site-packages (such as PyYAML).
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.append(_SCRIPT_DIR)

import signals


REPO_ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------
# Git plumbing (fail-closed)
# ---------------------------------------------------------------------------


def validate_git_ref(ref: str, label: str) -> str:
    """Reject empty refs, option-like refs starting with '-', or control chars."""
    if not ref or ref.startswith("-") or any(ord(ch) < 32 or ord(ch) == 127 for ch in ref):
        print(f"::error::Invalid git ref for {label}: {ref!r}", file=sys.stderr)
        raise SystemExit(2)
    return ref


def run_git(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def resolve_merge_base(base_ref: str, head_ref: str) -> str:
    """Resolve the exact merge-base SHA shared by base_ref and head_ref so
    `git show` reads the exact commit that three-dot `git diff base...head`
    compares against (even when base_ref has advanced since branching)."""
    validate_git_ref(base_ref, "--base-ref")
    validate_git_ref(head_ref, "--head-ref")
    result = run_git(["merge-base", base_ref, head_ref])
    if result.returncode != 0 or not result.stdout.strip():
        print(
            f"::error::git merge-base {base_ref} {head_ref} failed: {result.stderr.strip()}",
            file=sys.stderr,
        )
        raise SystemExit(result.returncode or 2)
    return result.stdout.strip()


def git_show(ref: str, path: str, *, required: bool = False) -> str | None:
    validate_git_ref(ref, "ref")
    result = run_git(["show", f"{ref}:{path}"])
    if result.returncode == 0:
        return result.stdout
    if required:
        print(
            f"::error::git show {ref}:{path} failed unexpectedly: {result.stderr.strip()}",
            file=sys.stderr,
        )
        raise SystemExit(result.returncode or 2)
    return None


def changed_files(base_ref: str, head_ref: str) -> list[tuple[str, str, str, str]]:
    """Return [(status, path, old_mode, new_mode)] for files touched between
    base and head.

    Uses `--raw --no-renames -z` so:
    1. Renaming an unscoped file into a scanned path (e.g. `docs/ex.yml` ->
       `.github/workflows/evil.yml` or `layr0/build.rs` -> `sdk/build.rs`) is
       always reported as `D` + `A` (base_content=None), scanning the full file.
    2. Git file modes (`120000` for symlinks) are captured directly.
    """
    validate_git_ref(base_ref, "--base-ref")
    validate_git_ref(head_ref, "--head-ref")
    result = run_git(["diff", "--raw", "--no-renames", "-z", f"{base_ref}...{head_ref}"])
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        raise SystemExit(result.returncode)

    fields = result.stdout.split("\0")
    if fields and fields[-1] == "":
        fields.pop()

    entries: list[tuple[str, str, str, str]] = []
    i = 0
    while i < len(fields):
        meta = fields[i]
        i += 1
        if not meta:
            continue
        if not meta.startswith(":") or i >= len(fields):
            print(f"::error::Unexpected git diff --raw record: {meta!r}", file=sys.stderr)
            raise SystemExit(2)
        parts = meta[1:].split(" ")
        if len(parts) < 5:
            print(f"::error::Malformed git diff --raw metadata: {meta!r}", file=sys.stderr)
            raise SystemExit(2)
        old_mode, new_mode, _old_oid, _new_oid, status = parts[:5]
        path = fields[i]
        i += 1
        entries.append((status[0], path, old_mode, new_mode))
    return entries


def added_lines(base_ref: str, head_ref: str, path: str) -> list[tuple[int, str]]:
    """Return [(head_line_number, text)] for added lines. Fails closed if git
    diff exits non-zero."""
    validate_git_ref(base_ref, "--base-ref")
    validate_git_ref(head_ref, "--head-ref")
    result = run_git(
        ["diff", "--no-renames", "--unified=0", "--no-color", f"{base_ref}...{head_ref}", "--", path]
    )
    if result.returncode != 0:
        print(
            f"::error::git diff failed for {path}: {result.stderr.strip()}",
            file=sys.stderr,
        )
        raise SystemExit(result.returncode)

    added: list[tuple[int, str]] = []
    head_line = 0
    for raw in result.stdout.splitlines():
        if raw.startswith("@@"):
            try:
                plus = raw.split(" ")[2]
                head_line = int(plus[1:].split(",")[0])
            except (IndexError, ValueError):
                head_line = 0
            continue
        if raw.startswith("+++") or raw.startswith("---"):
            continue
        if raw.startswith("+"):
            added.append((head_line, raw[1:]))
            head_line += 1
        elif raw.startswith(" "):
            head_line += 1
    return added


# ---------------------------------------------------------------------------
# Path scoping
# ---------------------------------------------------------------------------


def is_scoped(path: str) -> bool:
    return (
        signals.is_workflow(path)
        or signals.is_action_manifest(path)
        or signals.is_script_file(path)
        or signals.is_cargo_dir_file(path)
        or signals.is_cargo_manifest(path)
        or signals.is_build_rs(path)
        or signals.is_package_manifest_or_hook(path)
    )


# ---------------------------------------------------------------------------
# Annotation emission (property & data escaping)
# ---------------------------------------------------------------------------


def annotation_escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotation_escape_property(value: str) -> str:
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def format_annotation(f: signals.Finding) -> str:
    kind = "error" if f.is_block() else "notice"
    pieces = [f"file={annotation_escape_property(f.path)}"]
    if f.line is not None:
        pieces.append(f"line={f.line}")
    pieces.append(f"title={annotation_escape_property(f'supply-chain:{f.signal_id}')}")
    head = ",".join(pieces)
    body = annotation_escape_data(f"{f.message} | Fix: {f.remediation}")
    return f"::{kind} {head}::{body}"


def emit_annotation(f: signals.Finding) -> None:
    print(format_annotation(f))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def build_change(
    base_ref: str,
    head_ref: str,
    status: str,
    path: str,
    *,
    merge_base: str | None = None,
    old_mode: str = "000000",
    new_mode: str = "100644",
) -> signals.FileChange:
    effective_base = merge_base if merge_base is not None else base_ref
    # When a path is newly added (including via rename under --no-renames) or
    # replaced from a symlink, treat base_content as None so the full file is
    # scanned.
    base_content = (
        None
        if status == "A" or old_mode == "120000"
        else git_show(effective_base, path, required=status in ("M", "T"))
    )
    head_content = None if status == "D" else git_show(head_ref, path, required=True)
    head_mode = None if status == "D" else new_mode
    diff_added = (
        added_lines(base_ref, head_ref, path)
        if head_content is not None and new_mode != "120000"
        else []
    )
    return signals.FileChange(
        path=path,
        base_content=base_content,
        head_content=head_content,
        added_lines=diff_added,
        head_mode=head_mode,
    )


def scan(base_ref: str, head_ref: str, strict: bool) -> list[signals.Finding]:
    validate_git_ref(base_ref, "--base-ref")
    validate_git_ref(head_ref, "--head-ref")
    merge_base = resolve_merge_base(base_ref, head_ref)

    findings: list[signals.Finding] = []
    for status, path, old_mode, new_mode in changed_files(base_ref, head_ref):
        is_symlink = new_mode == "120000" and status != "D"
        if not is_symlink and not is_scoped(path):
            continue
        change = build_change(
            base_ref,
            head_ref,
            status,
            path,
            merge_base=merge_base,
            old_mode=old_mode,
            new_mode=new_mode,
        )
        for finding in signals.run_signals(change):
            if strict and finding.severity == "advise":
                finding = signals.Finding(
                    path=finding.path,
                    line=finding.line,
                    severity="block",
                    signal_id=finding.signal_id + ".strict",
                    message=finding.message + " [strict mode: promoted to block]",
                    remediation=finding.remediation,
                )
            findings.append(finding)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-ref", required=True, help="git ref for the diff base")
    parser.add_argument("--head-ref", default="HEAD", help="git ref for the diff head")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="promote advisory findings to block-severity (off by default)",
    )
    args = parser.parse_args(argv)

    findings = scan(args.base_ref, args.head_ref, args.strict)

    block_count = 0
    for f in findings:
        emit_annotation(f)
        if f.is_block():
            block_count += 1

    if block_count:
        print(
            f"::error::supply-chain scan: {block_count} block-severity finding(s); see annotations above."
        )
        return 1

    advisory_count = sum(1 for f in findings if not f.is_block())
    if advisory_count:
        print(f"::notice::supply-chain scan: {advisory_count} advisory finding(s); see annotations.")
    else:
        print("supply-chain scan: no findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
