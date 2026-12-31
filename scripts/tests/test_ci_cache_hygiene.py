#!/usr/bin/env python3
"""Static and behavioral tests for Rust CI cache hygiene and disk-exhaustion guards."""
from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW = REPO_ROOT / ".github/workflows/ci.yml"
FUZZ_WEEKLY_WORKFLOW = REPO_ROOT / ".github/workflows/fuzz-weekly.yml"
HYGIENE_SCRIPT = REPO_ROOT / "scripts/ci-target-hygiene.sh"

PINNED_CACHE_RE = re.compile(r"^actions/cache@[0-9a-f]{40}$")
WORKSPACE_VER_EXPR = "${{ steps.cache-meta.outputs.workspace_version }}"
RUSTC_VER_EXPR = "${{ steps.cache-meta.outputs.rustc_version }}"
FORBIDDEN_BROAD_RESTORE_PREFIXES = (
    "${{ runner.os }}-cargo-",
    "${{ runner.os }}-xruntime-",
    "${{ runner.os }}-msrv-1.86.0-",
    "${{ runner.os }}-fuzz-",
)


def _split_lines(value: str | None) -> list[str]:
    if not isinstance(value, str):
        return []
    return [line.strip() for line in value.splitlines() if line.strip()]


def _has_target_path(paths: list[str]) -> bool:
    return any(p == "target/" or p == "target" or p.endswith("/target/") or p.endswith("/target") for p in paths)


def _has_cargo_home_path(paths: list[str]) -> bool:
    return any(p.startswith("~/.cargo") for p in paths)


def _restore_prefix(restore_key: str) -> str:
    """Return the static prefix before any dynamic expression."""
    return restore_key.split("${{", 1)[0]


def validate_workflow(text: str, *, workflow_name: str, expected_target_jobs: set[str], pinned_rustc_jobs: set[str] = frozenset(), sharded_jobs: set[str] = frozenset()) -> None:
    parsed = yaml.safe_load(text)
    assert isinstance(parsed, dict), f"{workflow_name}: YAML root must be a mapping"
    jobs = parsed.get("jobs")
    assert isinstance(jobs, dict), f"{workflow_name}: missing jobs mapping"

    seen_target_jobs: set[str] = set()
    target_key_prefixes: dict[str, str] = {}

    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue

        meta_idx: int | None = None
        target_cache_idx: int | None = None
        pre_build_idx: int | None = None
        pre_save_idx: int | None = None
        first_build_idx: int | None = None
        msrv_below_floor_idx: int | None = None

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            run_cmd = step.get("run") if isinstance(step.get("run"), str) else ""

            if isinstance(uses, str) and uses.startswith("actions/cache"):
                assert PINNED_CACHE_RE.fullmatch(uses.strip()), (
                    f"{workflow_name}:{job_id}: actions/cache must be pinned to a 40-char commit SHA, got {uses!r}"
                )
                with_block = step.get("with") or {}
                paths = _split_lines(with_block.get("path"))
                key = str(with_block.get("key") or "").strip()
                restore_keys = _split_lines(with_block.get("restore-keys"))

                is_cargo = _has_cargo_home_path(paths)
                is_target = _has_target_path(paths)
                assert not (is_cargo and is_target), (
                    f"{workflow_name}:{job_id}: ~/.cargo and target/ must not share one actions/cache step"
                )

                if is_cargo:
                    for p in paths:
                        assert p.rstrip("/") != "~/.cargo/registry", (
                            f"{workflow_name}:{job_id}: cache ~/.cargo/registry/index and cache, not unpacked registry/src"
                        )
                        assert not p.startswith("~/.cargo/registry/src"), (
                            f"{workflow_name}:{job_id}: do not cache unpacked ~/.cargo/registry/src"
                        )

                if is_target:
                    seen_target_jobs.add(job_id)
                    target_cache_idx = idx
                    assert step.get("id") == "target-cache", (
                        f"{workflow_name}:{job_id}: target cache step must declare id: target-cache"
                    )
                    assert WORKSPACE_VER_EXPR in key, (
                        f"{workflow_name}:{job_id}: target cache key must include workspace_version: {key!r}"
                    )
                    assert "Cargo.lock" in key, (
                        f"{workflow_name}:{job_id}: target cache key must include Cargo.lock hash: {key!r}"
                    )
                    assert restore_keys, f"{workflow_name}:{job_id}: target cache must define scoped restore-keys"
                    for rk in restore_keys:
                        assert rk not in FORBIDDEN_BROAD_RESTORE_PREFIXES, (
                            f"{workflow_name}:{job_id}: forbidden unversioned restore-key {rk!r}"
                        )
                        assert WORKSPACE_VER_EXPR in rk, (
                            f"{workflow_name}:{job_id}: target restore-key must include workspace_version: {rk!r}"
                        )
                        if job_id not in pinned_rustc_jobs:
                            assert RUSTC_VER_EXPR in key and RUSTC_VER_EXPR in rk, (
                                f"{workflow_name}:{job_id}: target key and restore-key must include rustc_version"
                            )
                        if job_id in sharded_jobs:
                            assert "s${{ matrix.shard }}" in key and "s${{ matrix.shard }}" in rk, (
                                f"{workflow_name}:{job_id}: sharded fuzz target cache must scope by matrix.shard"
                            )
                    # Extract static segment right after ${{ runner.os }}- for cross-job disjointness check.
                    key_after_os = key.replace("${{ runner.os }}-", "", 1)
                    static_tag = _restore_prefix(key_after_os)
                    assert static_tag, f"{workflow_name}:{job_id}: target key missing job-specific static tag"
                    target_key_prefixes[job_id] = static_tag

            if step.get("id") == "cache-meta" and "ci-target-hygiene.sh meta" in run_cmd:
                meta_idx = idx
            if "ci-target-hygiene.sh pre-build" in run_cmd:
                pre_build_idx = idx
                assert "${{" not in run_cmd, (
                    f"{workflow_name}:{job_id}: pre-build run script must not interpolate GitHub expressions directly"
                )
                env_block = step.get("env") or {}
                assert "CACHE_HIT" in env_block, (
                    f"{workflow_name}:{job_id}: pre-build must pass CACHE_HIT via env"
                )
                assert "--max-target-mib" in run_cmd and "--min-free-mib" in run_cmd, (
                    f"{workflow_name}:{job_id}: pre-build must specify --max-target-mib and --min-free-mib"
                )
            if "ci-target-hygiene.sh pre-save" in run_cmd:
                pre_save_idx = idx
                assert "${{" not in run_cmd, (
                    f"{workflow_name}:{job_id}: pre-save run script must not interpolate GitHub expressions directly"
                )
                assert "--max-cache-mib" in run_cmd, (
                    f"{workflow_name}:{job_id}: pre-save must specify --max-cache-mib"
                )
                if job_id == "msrv":
                    assert "--toolchain 1.86.0" in run_cmd, (
                        f"{workflow_name}:msrv: pre-save must pass --toolchain 1.86.0"
                    )
            if first_build_idx is None and (
                "cargo nextest" in run_cmd
                or "cargo +1.86.0 check" in run_cmd
                or "tests/xruntime/run.sh" in run_cmd
                or "cargo fuzz run" in run_cmd
            ):
                first_build_idx = idx
            if job_id == "msrv" and "1.84.0" in str(step.get("with") or ""):
                msrv_below_floor_idx = idx

        if job_id in expected_target_jobs:
            assert meta_idx is not None, f"{workflow_name}:{job_id}: missing cache-meta step"
            assert target_cache_idx is not None, f"{workflow_name}:{job_id}: missing target cache step"
            assert pre_build_idx is not None, f"{workflow_name}:{job_id}: missing pre-build hygiene step"
            assert pre_save_idx is not None, f"{workflow_name}:{job_id}: missing pre-save hygiene step"
            assert first_build_idx is not None, f"{workflow_name}:{job_id}: could not locate build/test step"
            assert meta_idx < target_cache_idx < pre_build_idx < first_build_idx < pre_save_idx, (
                f"{workflow_name}:{job_id}: invalid step ordering "
                f"(meta={meta_idx}, cache={target_cache_idx}, pre_build={pre_build_idx}, "
                f"build={first_build_idx}, pre_save={pre_save_idx})"
            )
            if job_id == "msrv" and msrv_below_floor_idx is not None:
                assert pre_save_idx < msrv_below_floor_idx, (
                    f"{workflow_name}:msrv: pre-save must run before switching toolchain to 1.84.0"
                )

    assert seen_target_jobs == expected_target_jobs, (
        f"{workflow_name}: expected target-caching jobs {sorted(expected_target_jobs)}, got {sorted(seen_target_jobs)}"
    )

    # Ensure no job's static target cache prefix is a prefix of another job's target cache prefix.
    items = sorted(target_key_prefixes.items())
    for i, (job_a, pref_a) in enumerate(items):
        for job_b, pref_b in items[i + 1 :]:
            assert not (pref_a.startswith(pref_b) or pref_b.startswith(pref_a)), (
                f"{workflow_name}: overlapping target cache prefixes between {job_a} ({pref_a!r}) and {job_b} ({pref_b!r})"
            )


class CiCachePolicyTests(unittest.TestCase):
    def test_ci_workflow_passes_cache_hygiene_policy(self):
        validate_workflow(
            CI_WORKFLOW.read_text(encoding="utf-8"),
            workflow_name="ci.yml",
            expected_target_jobs={"test", "cross-runtime-mldsa", "msrv", "fuzz-gate"},
            pinned_rustc_jobs={"msrv"},
            sharded_jobs={"fuzz-gate"},
        )

    def test_fuzz_weekly_workflow_passes_cache_hygiene_policy(self):
        validate_workflow(
            FUZZ_WEEKLY_WORKFLOW.read_text(encoding="utf-8"),
            workflow_name="fuzz-weekly.yml",
            expected_target_jobs={"fuzz"},
            sharded_jobs={"fuzz"},
        )

    def test_mutations_break_policy(self):
        ci_text = CI_WORKFLOW.read_text(encoding="utf-8")
        mutations = {
            "unpinned_cache_action": re.sub(
                r"actions/cache@[0-9a-f]{40}",
                "actions/cache@v5",
                ci_text,
                count=1,
            ),
            "broad_unversioned_restore_key": ci_text.replace(
                "${{ runner.os }}-test-target-v2-${{ steps.cache-meta.outputs.workspace_version }}-${{ steps.cache-meta.outputs.rustc_version }}-",
                "${{ runner.os }}-cargo-",
                1,
            ),
            "missing_rustc_in_restore_key": ci_text.replace(
                "${{ runner.os }}-test-target-v2-${{ steps.cache-meta.outputs.workspace_version }}-${{ steps.cache-meta.outputs.rustc_version }}-",
                "${{ runner.os }}-test-target-v2-${{ steps.cache-meta.outputs.workspace_version }}-",
                1,
            ),
            "merged_cargo_and_target_cache": ci_text.replace(
                "          path: target/\n",
                "          path: |\n            ~/.cargo/registry/\n            target/\n",
                1,
            ),
            "missing_pre_build_step": ci_text.replace(
                "ci-target-hygiene.sh pre-build",
                "true # disabled pre-build",
                1,
            ),
            "missing_pre_save_step": ci_text.replace(
                "ci-target-hygiene.sh pre-save",
                "true # disabled pre-save",
                1,
            ),
            "direct_expression_injection_in_run": ci_text.replace(
                '--cache-hit "${CACHE_HIT:-false}"',
                '--cache-hit "${{ steps.target-cache.outputs.cache-hit }}"',
                1,
            ),
        }
        for name, mutated in mutations.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(mutated, ci_text, f"mutation {name} was a no-op")
                with self.assertRaises(AssertionError, msg=f"mutation {name} was not rejected"):
                    validate_workflow(
                        mutated,
                        workflow_name=f"ci.yml[{name}]",
                        expected_target_jobs={"test", "cross-runtime-mldsa", "msrv", "fuzz-gate"},
                        pinned_rustc_jobs={"msrv"},
                        sharded_jobs={"fuzz-gate"},
                    )


class HygieneScriptBehaviorTests(unittest.TestCase):
    def _make_stub_bin(self, root: Path, *, rustc_version: str = "rustc 1.88.0 (6b00bc388 2025-06-23)", df_avail_kb: int = 20 * 1024 * 1024) -> Path:
        bindir = root / "bin"
        bindir.mkdir(exist_ok=True)
        rustc = bindir / "rustc"
        rustc.write_text(f"#!/usr/bin/env bash\necho '{rustc_version}'\n", encoding="utf-8")
        rustc.chmod(0o755)

        df_stub = bindir / "df"
        df_stub.write_text(
            "#!/usr/bin/env bash\n"
            "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n"
            f"echo '/dev/stub 50000000 10000000 {df_avail_kb} 20% /'\n",
            encoding="utf-8",
        )
        df_stub.chmod(0o755)

        cargo_log = root / "cargo.log"
        cargo = bindir / "cargo"
        cargo.write_text(f"#!/usr/bin/env bash\necho \"$*\" >> '{cargo_log}'\nexit 0\n", encoding="utf-8")
        cargo.chmod(0o755)
        return bindir

    def _write_workspace(self, root: Path, *, root_ver: str = "0.4.0", member_ver: str = "0.4.0", extra_comment: str = "") -> Path:
        manifest = root / "Cargo.toml"
        manifest.write_text(
            f"{extra_comment}"
            '[workspace]\nmembers = [".", "sdk"]\n\n'
            '[package]\nname = "demo-core"\n'
            f'version = "{root_ver}"\n',
            encoding="utf-8",
        )
        (root / "sdk").mkdir(exist_ok=True)
        (root / "sdk/Cargo.toml").write_text(
            f'[package]\nname = "demo-sdk"\nversion = "{member_ver}"\n',
            encoding="utf-8",
        )
        return manifest

    def _run_hygiene(self, args: list[str], *, cwd: Path, bindir: Path, github_output: Path | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PATH"] = f"{bindir}:{env['PATH']}"
        if github_output is not None:
            env["GITHUB_OUTPUT"] = str(github_output)
        else:
            env.pop("GITHUB_OUTPUT", None)
        return subprocess.run(
            ["bash", str(HYGIENE_SCRIPT), *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
        )

    def _parse_kv(self, text: str) -> dict[str, str]:
        return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

    def test_meta_changes_on_version_bump_and_stays_stable_on_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bindir = self._make_stub_bin(root)
            out1 = root / "out1"
            self._write_workspace(root, root_ver="0.4.0", member_ver="0.4.0")
            r1 = self._run_hygiene(["meta"], cwd=root, bindir=bindir, github_output=out1)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            kv1 = self._parse_kv(out1.read_text(encoding="utf-8"))
            self.assertTrue(kv1["workspace_version"].startswith("0.4.0-"))
            self.assertEqual(kv1["rustc_version"], "1.88.0-6b00bc388")

            # Comment-only Cargo.toml change keeps workspace_version identical.
            out2 = root / "out2"
            self._write_workspace(root, root_ver="0.4.0", member_ver="0.4.0", extra_comment="# benign comment\n")
            r2 = self._run_hygiene(["meta"], cwd=root, bindir=bindir, github_output=out2)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            kv2 = self._parse_kv(out2.read_text(encoding="utf-8"))
            self.assertEqual(kv1["workspace_version"], kv2["workspace_version"])

            # Minor bump 0.4.0 -> 0.5.0 changes workspace_version (invalidating target restore-keys).
            out3 = root / "out3"
            self._write_workspace(root, root_ver="0.5.0", member_ver="0.5.0")
            r3 = self._run_hygiene(["meta"], cwd=root, bindir=bindir, github_output=out3)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            kv3 = self._parse_kv(out3.read_text(encoding="utf-8"))
            self.assertTrue(kv3["workspace_version"].startswith("0.5.0-"))
            self.assertNotEqual(kv1["workspace_version"], kv3["workspace_version"])

            # Single member bump also changes workspace_version hash.
            out4 = root / "out4"
            self._write_workspace(root, root_ver="0.5.0", member_ver="0.5.1")
            r4 = self._run_hygiene(["meta"], cwd=root, bindir=bindir, github_output=out4)
            self.assertEqual(r4.returncode, 0, r4.stderr)
            kv4 = self._parse_kv(out4.read_text(encoding="utf-8"))
            self.assertNotEqual(kv3["workspace_version"], kv4["workspace_version"])

    def test_pre_build_cleans_stale_executables_on_fallback_and_preserves_dep_libs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bindir = self._make_stub_bin(root)
            self._write_workspace(root, root_ver="0.5.0", member_ver="0.5.0")

            target = root / "target"
            deps = target / "debug/deps"
            deps.mkdir(parents=True)
            (target / "debug/incremental/old").mkdir(parents=True)
            (target / "nextest").mkdir(parents=True)
            (target / "debug/examples").mkdir(parents=True)

            # Third-party dependency artifacts that MUST be kept:
            keep_rlib = deps / "libserde-1234567890abcdef.rlib"
            keep_rmeta = deps / "libserde-1234567890abcdef.rmeta"
            keep_so = deps / "libserde_derive-1234567890abcdef.so"
            keep_build_script = deps / "build_script_build-1234567890abcdef"
            for f in (keep_rlib, keep_rmeta, keep_so, keep_build_script):
                f.write_bytes(b"keep")
            keep_so.chmod(0o755)
            keep_build_script.chmod(0o755)

            # Stale debug test binary and workspace bin that MUST be removed:
            stale_test_bin = deps / "peer_cli-abcdef0123456789"
            stale_ws_bin = target / "debug/demo-core"
            stale_example = target / "debug/examples/demo_ex"
            for f in (stale_test_bin, stale_ws_bin, stale_example):
                f.write_bytes(b"stale-exe")
                f.chmod(0o755)

            res = self._run_hygiene(
                [
                    "pre-build",
                    "--target-dir",
                    str(target),
                    "--cache-hit",
                    "false",
                    "--max-target-mib",
                    "512",
                    "--min-free-mib",
                    "1024",
                    "--clean-workspace",
                ],
                cwd=root,
                bindir=bindir,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse((target / "debug/incremental").exists())
            self.assertFalse((target / "nextest").exists())
            self.assertFalse((target / "debug/examples").exists())
            self.assertFalse(stale_test_bin.exists())
            self.assertFalse(stale_ws_bin.exists())
            for f in (keep_rlib, keep_rmeta, keep_so, keep_build_script):
                self.assertTrue(f.exists(), f"{f.name} must be preserved")

            cargo_calls = (root / "cargo.log").read_text(encoding="utf-8")
            self.assertIn("clean", cargo_calls)
            self.assertIn("-p demo-core", cargo_calls)
            self.assertIn("-p demo-sdk", cargo_calls)

    def test_pre_build_drops_target_when_size_exceeds_ceiling(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bindir = self._make_stub_bin(root)
            target = root / "target"
            (target / "debug/deps").mkdir(parents=True)
            # Write ~3 MiB blob to exceed 2 MiB ceiling.
            (target / "debug/deps/libhuge.rlib").write_bytes(b"\0" * (3 * 1024 * 1024))

            res = self._run_hygiene(
                [
                    "pre-build",
                    "--target-dir",
                    str(target),
                    "--cache-hit",
                    "true",
                    "--max-target-mib",
                    "2",
                    "--min-free-mib",
                    "1024",
                ],
                cwd=root,
                bindir=bindir,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(target.exists(), "oversized target/ must be dropped before build")
            self.assertIn("ceiling 2MiB", res.stdout)

    def test_pre_build_drops_target_when_free_disk_below_floor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Simulate only 512 MiB free disk (< 4096 MiB floor).
            bindir = self._make_stub_bin(root, df_avail_kb=512 * 1024)
            target = root / "target"
            (target / "debug/deps").mkdir(parents=True)
            (target / "debug/deps/libdep.rlib").write_bytes(b"small")

            res = self._run_hygiene(
                [
                    "pre-build",
                    "--target-dir",
                    str(target),
                    "--cache-hit",
                    "true",
                    "--max-target-mib",
                    "4096",
                    "--min-free-mib",
                    "4096",
                ],
                cwd=root,
                bindir=bindir,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(target.exists(), "target/ must be dropped when free disk is below floor")
            self.assertIn("free disk 512MiB < floor 4096MiB", res.stdout)

    def test_pre_save_prunes_workspace_binaries_and_enforces_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bindir = self._make_stub_bin(root)
            self._write_workspace(root, root_ver="0.5.0", member_ver="0.5.0")

            target = root / "target"
            deps = target / "debug/deps"
            deps.mkdir(parents=True)
            keep_rlib = deps / "libtokio-abcdef.rlib"
            keep_rlib.write_bytes(b"\0" * (1 * 1024 * 1024))
            big_test_bin = deps / "integration_test-0123456789abcdef"
            big_test_bin.write_bytes(b"\0" * (3 * 1024 * 1024))
            big_test_bin.chmod(stat.S_IRWXU)

            # Removing the 3 MiB test binary brings target/ under the 2 MiB cap, so deps survive!
            res = self._run_hygiene(
                [
                    "pre-save",
                    "--target-dir",
                    str(target),
                    "--max-cache-mib",
                    "2",
                    "--clean-workspace",
                ],
                cwd=root,
                bindir=bindir,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(big_test_bin.exists())
            self.assertTrue(keep_rlib.exists())

            # Now inflate deps past cap so pre-save drops target/ completely.
            (deps / "libaws_lc-abcdef.rlib").write_bytes(b"\0" * (3 * 1024 * 1024))
            res2 = self._run_hygiene(
                [
                    "pre-save",
                    "--target-dir",
                    str(target),
                    "--max-cache-mib",
                    "2",
                ],
                cwd=root,
                bindir=bindir,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertFalse(target.exists(), "oversized target/ must not be archived into cache")

    def test_rejects_unsafe_target_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bindir = self._make_stub_bin(root)
            for bad in ("/", ".", "..", str(root / "not-a-build-dir")):
                with self.subTest(bad=bad):
                    res = self._run_hygiene(
                        ["pre-save", "--target-dir", bad, "--max-cache-mib", "1024"],
                        cwd=root,
                        bindir=bindir,
                    )
                    self.assertNotEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
