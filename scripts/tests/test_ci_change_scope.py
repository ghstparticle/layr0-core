"""Exercise scope classification against real synthetic Git trees, without runners."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "ci-change-scope.sh"
REPO = SCRIPT.parents[1]
FLAG_NAMES = (
    "rust_changed",
    "dependencies",
    "run_fuzz",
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
        # Tuple order: (rust_changed, dependencies, run_fuzz, explore,
        #               workerd_changed, adapters_changed, policy_changed)
        cases = [
            (["docs/guide.md"], (False, False, False, False, False, False, False)),
            (["docs/adr/mcp-stateless-protocol-boundary.md"], (True, False, False, False, False, False, False)),
            (["CHANGELOG.md"], (False, False, False, False, False, False, False)),
            (["docs/name with\na newline.md"], (False, False, False, False, False, False, False)),
            ([".github/workflows/pr-policy.yml"], (False, False, False, False, False, False, False)),
            ([".github/workflows/fuzz-weekly.yml"], (False, False, False, False, False, False, False)),
            ([".github/workflows/security.yml"], (False, True, False, False, False, False, False)),
            ([".github/workflows/ci.yml"], (True, False, True, False, False, False, True)),
            ([".github/workflows/release-layr0.yml"], (True, False, False, False, False, False, True)),
            ([".github/workflows/reference-agent-release-check.yml"], (False, False, False, False, False, False, True)),
            (["SKILL.md"], (False, False, False, False, False, False, True)),
            (["scripts/ci-change-scope.sh"], (False, False, True, False, False, False, True)),
            (["scripts/ci-target-hygiene.sh"], (True, False, True, False, False, False, True)),
            (["scripts/tests/test_ci_change_scope.py"], (False, False, False, False, False, False, True)),
            (["scripts/tests/test_teeth_dirty_guard.sh"], (False, False, False, False, False, False, True)),
            (["stress/harness/teeth.sh"], (True, False, True, True, False, False, True)),
            (["examples/exec-wake/test_wake.py"], (False, False, False, False, False, True, False)),
            (["examples/systemd/layr0-agent@.service"], (True, False, False, False, False, True, False)),
            (["examples/orca-wake/policy_vectors.json"], (True, False, False, False, False, True, False)),
            (["examples/systemd/README.md"], (False, False, False, False, False, True, False)),
            (["examples/attestation_demo.rs"], (True, False, False, False, False, True, False)),
            (["tests/xruntime/worker.js"], (False, False, False, False, True, False, False)),
            (["tests/golden/wire_v2_and_sealed_vectors.json"], (True, False, False, False, True, False, False)),
            (["sdk/tests/vectors/mm_proof/v4_valid.json"], (True, False, False, False, True, False, False)),
            (["sdk/tests/permissions.rs"], (True, False, False, False, False, False, False)),
            ([".config/nextest.toml"], (True, False, False, False, False, False, False)),
            (["benches/hotpath.rs"], (True, False, False, False, False, False, False)),
            (["sdk/src/permissions/store.rs"], (True, False, True, False, False, False, False)),
            (["layr0/src/agent/mod.rs"], (True, False, False, False, False, False, False)),
            (["relay/src/main.rs"], (True, False, True, False, False, False, False)),
            (["src/auth/ucan.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/httpsig.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/jcs.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/cose.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/webvh/resolve.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/mm_proof.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/delegation_v1.rs"], (True, False, True, True, False, False, False)),
            (["sdk/src/ws_relay.rs"], (True, False, True, False, False, False, False)),
            (["layr0/src/cli.rs", "layr0/tests/report_bug_cli.rs"], (True, False, False, False, False, False, False)),
            (["mcp/src/tools.rs", "mcp/README.md"], (True, False, False, False, False, False, False)),
            (["server.json"], (True, False, False, False, False, False, True)),
            (["mcp_config.json"], (True, False, False, False, False, False, True)),
            (["orca-plugin.json"], (True, False, False, False, False, False, True)),
            ([".claude-plugin/plugin.json"], (True, False, False, False, False, False, True)),
            ([".claude-plugin/marketplace.json"], (True, False, False, False, False, False, True)),
            ([".antigravity-plugin/plugin.json"], (True, False, False, False, False, False, True)),
            (["packaging/homebrew/layr0.rb"], (True, False, False, False, False, False, True)),
            (["packaging/mcpb/manifest.json"], (True, False, False, False, False, False, True)),
            (["skills/layr0/SKILL.md"], (True, False, False, False, False, False, True)),
            (["scripts/build-mcpb.sh"], (True, False, False, False, False, False, True)),
            (["packaging/hermes/plugin.yaml"], (True, False, False, False, False, False, True)),
            (["packaging/pi-layr0/package.json"], (True, False, False, False, False, False, True)),
            (["herdr-plugin.toml"], (False, False, False, False, False, False, True)),
            (["docs/packaging/layr0.rb"], (False, False, False, False, False, False, True)),
            (["docs/INSTALL_STORES.md"], (False, False, False, False, False, False, True)),
            (["LICENSE-MIT"], (False, False, False, False, False, False, True)),
            (["sdk/LICENSE-MIT"], (True, False, False, False, False, False, True)),
            # One fuzzed file is enough, whatever else the PR touches.
            (["layr0/src/cli.rs", "src/crypto/aead.rs"], (True, False, True, True, False, False, False)),
            (["layr0/build.rs"], (True, False, True, False, False, False, False)),
            (["layr0/src/verify_delegation_v1.rs"], (True, False, True, False, False, False, False)),
            (["layr0/src/verify.rs"], (True, False, True, True, False, False, False)),
            (["layr0/src/agent/owner_auth.rs"], (True, False, True, True, False, False, False)),
            (["reference-agent/src/run.rs"], (True, False, False, False, False, False, False)),
            (["python/src/lib.rs"], (True, False, False, False, False, False, False)),
            (["src/protocol/wire.rs"], (True, False, True, True, False, False, False)),
            (["stress/fuzz/fuzz_targets/r_wire_two.rs"], (True, False, True, True, False, False, False)),
            (["rust-toolchain.toml"], (True, False, True, True, False, False, False)),
            (["Cargo.lock"], (True, True, True, True, False, False, True)),
            (["stress/fuzz/Cargo.lock"], (True, True, True, True, False, False, True)),
            (["python/Cargo.toml"], (True, True, True, True, False, False, True)),
            ([".cargo/config.toml"], (True, True, True, True, False, False, True)),
            (["deny.toml"], (True, True, False, False, False, False, True)),
        ]
        for paths, values in cases:
            with self.subTest(paths=paths):
                code, flags = self.classify(paths)
                self.assertEqual(code, 0)
                self.assertEqual(
                    flags,
                    dict(zip(FLAG_NAMES, [str(value).lower() for value in values])),
                )

    def test_every_packaging_file_runs_the_packaging_tests(self):
        source = (REPO / "scripts/tests/test_packaging_manifests.py").read_text()
        # `REPO_ROOT / "a" / "b"`. Any Cargo.toml has its own cases above.
        parts = re.findall(r'REPO_ROOT((?: / "[^"]+")+)', source)
        paths = {"/".join(re.findall(r'"([^"]+)"', part)) for part in parts} - {"layr0/Cargo.toml"}
        self.assertIn("packaging/mcpb/manifest.json", paths)
        for path in sorted(paths):
            with self.subTest(path=path):
                code, flags = self.classify([path])
                self.assertEqual(code, 0)
                self.assertEqual(flags["policy_changed"], "true")

    def fuzzed_files(self):
        """Every file of a workspace crate that a fuzz target can reach."""
        fuzz = REPO / "stress/fuzz"
        crate_dirs = dict(re.findall(r'^([\w-]+) = \{ path = "([^"]+)"', (fuzz / "Cargo.toml").read_text(), re.M))
        roots = {name.replace("-", "_"): (fuzz / path / "src").resolve() for name, path in crate_dirs.items()}
        self.assertEqual(set(roots), {"layr0", "layr0_core", "layr0_sdk"})

        def resolve(root, module):
            """Deepest source file that `a::b::Item` names under a crate root."""
            found, directory = root / "lib.rs", root
            for part in module.split("::"):
                file = next((f for f in (directory / f"{part}.rs", directory / part / "mod.rs") if f.is_file()), None)
                if file is None:
                    break
                found, directory = file, directory / part
            return found

        sources = [*(fuzz / "fuzz_targets").glob("*.rs"), *(fuzz / "src").glob("*.rs")]
        pending = [(None, source) for source in sources]
        reached = {root / "lib.rs" for root in roots.values()}
        while pending:
            own_root, source = pending.pop()
            text = source.read_text()
            # src/ and sdk/src/ are gated whole. Elsewhere, reject path forms this walk cannot follow.
            if own_root in (None, roots["layr0"]):
                self.assertNotRegex(text, r"\b(?:(?:crate|layr0\w*)::\{|super::[^*])", f"unsupported path in {source}")
            for crate, module in re.findall(r"\b(crate|layr0\w*)::([a-z_]\w*(?:::\w+)*)", text):
                root = own_root if crate == "crate" else roots.get(crate)
                if root is None:
                    continue
                file = resolve(root, module)
                if file not in reached:
                    reached.add(file)
                    pending.append((root, file))
        return sorted(str(file.relative_to(REPO)) for file in reached)

    def test_every_file_a_fuzz_target_reaches_runs_the_fuzz_gate(self):
        files = self.fuzzed_files()
        # Guard the walk itself: these are reached directly and through `crate::`.
        for expected in ["src/protocol/wire.rs", "sdk/src/cose.rs", "layr0/src/verify.rs",
                         "layr0/src/agent/owner_auth.rs", "layr0/src/verify_delegation_v1.rs"]:
            self.assertIn(expected, files)
        for path in files:
            with self.subTest(path=path):
                code, flags = self.classify([path])
                self.assertEqual(code, 0)
                self.assertEqual(flags["run_fuzz"], "true")

    def test_push_to_main_fuzzes_only_when_fuzzed_code_changed(self):
        cases = [
            (["docs/guide.md"], "false"),
            (["layr0/src/cli.rs"], "false"),
            (["layr0/src/agent/mod.rs"], "false"),
            (["mcp/src/tools.rs"], "false"),
            (["deny.toml"], "false"),
            (["src/protocol/wire.rs"], "true"),
            (["src/crypto/aead.rs"], "true"),
            (["layr0/src/verify.rs"], "true"),
            (["Cargo.lock"], "true"),
            (["stress/fuzz/fuzz_targets/r_wire_two.rs"], "true"),
            (["docs/guide.md", "sdk/src/cose.rs"], "true"),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                code, flags = self.classify(paths, event="push")
                self.assertEqual(code, 0)
                self.assertEqual(flags["run_fuzz"], expected)

    def test_deleted_dependency_is_not_hidden_by_path_filtering(self):
        code, flags = self.classify(paths=["docs/guide.md"], base_paths=["Cargo.lock"])
        self.assertEqual(code, 0)
        self.assertEqual(flags["rust_changed"], "true")
        self.assertEqual(flags["dependencies"], "true")
        self.assertEqual(flags["run_fuzz"], "true")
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
