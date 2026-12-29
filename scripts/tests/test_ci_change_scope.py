"""Exercise scope classification against real synthetic Git trees, without runners."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "ci-change-scope.sh"
FLAG_NAMES = (
    "rust_changed",
    "dependencies",
    "fuzz_changed",
    "explore",
    "workerd_changed",
    "adapters_changed",
    "policy_changed",
)


class ScopeTests(unittest.TestCase):
    def classify(self, paths=(), event="pull_request", base_override=None, base_paths=()):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True).strip()

            git("init", "-q")
            empty = git("write-tree")

            def commit(tree):
                return git("-c", "user.name=CI fixture", "-c", "user.email=ci@example.invalid",
                           "commit-tree", tree, "-m", "synthetic scope fixture")

            base = commit(empty)
            if base_paths:
                for path in base_paths:
                    target = root / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("synthetic base fixture\n")
                git("add", "--all")
                base = commit(git("write-tree"))
                for path in base_paths:
                    (root / path).unlink()
            for path in paths:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("synthetic fixture\n")
            git("add", "--all")
            head = commit(git("write-tree"))
            output = root / "scope-output"
            environment = dict(os.environ, CI_EVENT=event, CI_BASE_SHA=base_override or base,
                               CI_HEAD_SHA=head, GITHUB_OUTPUT=str(output))
            result = subprocess.run(["bash", str(SCRIPT)], cwd=root, env=environment,
                                    capture_output=True, text=True)
            flags = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
            return result.returncode, flags

    def test_path_boundaries(self):
        # Tuple order: (rust_changed, dependencies, fuzz_changed, explore,
        #               workerd_changed, adapters_changed, policy_changed)
        cases = [
            (["docs/guide.md"], (False, False, False, False, False, False, False)),
            (["docs/adr/mcp-stateless-protocol-boundary.md"], (True, False, False, False, False, False, False)),
            (["CHANGELOG.md"], (False, False, False, False, False, False, False)),
            (["docs/name with\na newline.md"], (False, False, False, False, False, False, False)),
            ([".github/workflows/pr-title.yml"], (False, False, False, False, False, False, False)),
            ([".github/workflows/verify-supply-chain.yml"], (False, False, False, False, False, False, False)),
            ([".github/workflows/conversation-resolution-check.yml"], (False, False, False, False, False, False, False)),
            ([".github/workflows/fuzz-weekly.yml"], (False, False, False, False, False, False, False)),
            ([".github/workflows/security.yml"], (False, True, False, False, False, False, False)),
            ([".github/workflows/ci.yml"], (True, False, False, False, False, False, True)),
            ([".github/workflows/release-layr0.yml"], (True, False, False, False, False, False, True)),
            ([".github/workflows/reference-agent-release-check.yml"], (False, False, False, False, False, False, True)),
            (["SKILL.md"], (False, False, False, False, False, False, True)),
            (["scripts/ci-change-scope.sh"], (False, False, False, False, False, False, True)),
            (["scripts/tests/test_ci_change_scope.py"], (False, False, False, False, False, False, True)),
            (["scripts/tests/test_teeth_dirty_guard.sh"], (False, False, False, False, False, False, True)),
            (["stress/harness/teeth.sh"], (True, False, True, True, False, False, True)),
            (["examples/exec-wake/test_wake.py"], (False, False, False, False, False, True, False)),
            (["examples/attestation_demo.rs"], (True, False, False, False, False, True, False)),
            (["tests/xruntime/worker.js"], (False, False, False, False, True, False, False)),
            (["tests/golden/wire_v2_and_sealed_vectors.json"], (True, False, False, False, True, False, False)),
            (["sdk/tests/vectors/mm_proof/v4_valid.json"], (True, False, False, False, True, False, False)),
            (["sdk/tests/permissions.rs"], (True, False, False, False, False, False, False)),
            ([".config/nextest.toml"], (True, False, False, False, False, False, False)),
            (["benches/hotpath.rs"], (True, False, False, False, False, False, False)),
            (["sdk/src/permissions/store.rs"], (True, False, True, False, False, False, False)),
            (["layr0/src/agent/mod.rs"], (True, False, True, False, False, False, False)),
            (["relay/src/main.rs"], (True, False, True, False, False, False, False)),
            (["src/auth/ucan.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/httpsig.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/jcs.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/cose.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/webvh/resolve.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/mm_proof.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/delegation_v1.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/ws_relay.rs"], (True, False, True, False, False, False, False)),
            (["layr0/src/verify.rs"], (True, False, True, True, False, False, False)),
            (["layr0/src/agent/owner_auth.rs"], (True, False, True, True, False, False, False)),
            (["reference-agent/src/run.rs"], (True, False, True, False, False, False, False)),
            (["python/src/lib.rs"], (True, False, True, False, False, False, False)),
            (["src/protocol/wire.rs"], (True, False, True, True, False, False, False)),
            (["stress/fuzz/fuzz_targets/r_wire_two.rs"], (True, False, True, True, False, False, False)),
            (["rust-toolchain.toml"], (True, False, True, True, False, False, False)),
            (["Cargo.lock"], (True, True, True, True, False, False, True)),
            (["stress/fuzz/Cargo.lock"], (True, True, True, True, False, False, True)),
            (["python/Cargo.toml"], (True, True, True, True, False, False, True)),
            ([".cargo/config.toml"], (True, True, True, True, False, False, True)),
            (["deny.toml"], (True, True, True, True, False, False, True)),
        ]
        for paths, values in cases:
            with self.subTest(paths=paths):
                code, flags = self.classify(paths)
                self.assertEqual(code, 0)
                self.assertEqual(
                    flags,
                    dict(zip(FLAG_NAMES, [str(value).lower() for value in values])),
                )

    def test_deleted_dependency_is_not_hidden_by_path_filtering(self):
        code, flags = self.classify(paths=["docs/guide.md"], base_paths=["Cargo.lock"])
        self.assertEqual(code, 0)
        self.assertEqual(flags["rust_changed"], "true")
        self.assertEqual(flags["dependencies"], "true")
        self.assertEqual(flags["fuzz_changed"], "true")
        self.assertEqual(flags["explore"], "true")
        self.assertEqual(flags["policy_changed"], "true")

    def test_explicit_manual_and_schedule_run_all_optional_gates(self):
        for event in ["workflow_dispatch", "schedule"]:
            code, flags = self.classify(event=event)
            self.assertEqual(code, 0)
            self.assertEqual(set(flags.values()), {"true"})
            self.assertEqual(set(flags.keys()), set(FLAG_NAMES))

    def test_new_main_branch_runs_all_optional_gates(self):
        code, flags = self.classify(event="push", base_override="0" * 40)
        self.assertEqual(code, 0)
        self.assertEqual(set(flags.values()), {"true"})
        self.assertEqual(set(flags.keys()), set(FLAG_NAMES))

    def test_invalid_or_missing_git_objects_fail_without_skip_outputs(self):
        for base in ["bad;echo injected", "f" * 40, "0" * 40]:
            code, flags = self.classify(base_override=base)
            self.assertNotEqual(code, 0)
            self.assertEqual(flags, {})
