"""Exercise scope classification against real synthetic Git trees, without runners."""
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "ci-change-scope.sh"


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
        cases = [
            (["docs/guide.md"], (False, False, False, False)),
            (["sdk/tests/permissions.rs"], (True, False, False, False)),
            (["sdk/src/permissions/store.rs"], (True, False, True, False)),
            (["layr0/src/agent/mod.rs"], (True, False, True, False)),
            (["src/auth/ucan.rs"], (True, False, True, True)),
            (["reference-agent/src/run.rs"], (True, False, True, False)),
            (["python/src/lib.rs"], (True, False, True, False)),
            (["src/protocol/wire.rs"], (True, False, True, True)),
            (["stress/fuzz/fuzz_targets/r_wire_two.rs"], (True, False, True, True)),
            (["Cargo.lock"], (True, True, True, True)),
            (["stress/fuzz/Cargo.lock"], (True, True, True, True)),
            (["python/Cargo.toml"], (True, True, True, True)),
            ([".cargo/config.toml"], (True, True, True, True)),
            (["deny.toml"], (True, True, True, True)),
            ([".github/workflows/ci.yml"], (True, True, True, True)),
            (["scripts/ci-change-scope.sh"], (True, True, True, True)),
            (["docs/name with\na newline.md"], (False, False, False, False)),
        ]
        for paths, values in cases:
            with self.subTest(paths=paths):
                code, flags = self.classify(paths)
                self.assertEqual(code, 0)
                self.assertEqual(flags, dict(zip(("rust", "dependencies", "security", "explore"),
                                                [str(value).lower() for value in values])))

    def test_deleted_dependency_is_not_hidden_by_path_filtering(self):
        code, flags = self.classify(paths=["docs/guide.md"], base_paths=["Cargo.lock"])
        self.assertEqual(code, 0)
        self.assertEqual(set(flags.values()), {"true"})

    def test_manual_proof_drift_comparison_is_validated_before_infra_checkout(self):
        repo = SCRIPT.parent.parent
        workflow = (repo / ".github/workflows/ci.yml").read_text()
        step = workflow.split("      - name: Validate drift comparison\n", 1)[1]
        step = step.split("      - name: Checkout layr0-infra proofs\n", 1)[0]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        base = subprocess.check_output(["git", "rev-parse", "HEAD^"], cwd=repo, text=True).strip()
        for value, expected in [("", False), ("invalid", False), ("f" * 40, False),
                                (head, False), (head.upper(), False), (base, True)]:
            result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script], cwd=repo,
                                    env=dict(os.environ, CI_DRIFT_BASE=value, GITHUB_SHA=head),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, expected, value)
        missing = subprocess.run(["bash", str(repo / "scripts/proof-drift.sh"),
                                  "--base", "", "--head", head], cwd=repo,
                                 capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("--base and --head required", missing.stderr)

    def test_explicit_manual_and_schedule_run_all_optional_gates(self):
        for event in ["workflow_dispatch", "schedule"]:
            code, flags = self.classify(event=event)
            self.assertEqual(code, 0)
            self.assertEqual(set(flags.values()), {"true"})

    def test_new_main_branch_runs_all_optional_gates(self):
        code, flags = self.classify(event="push", base_override="0" * 40)
        self.assertEqual(code, 0)
        self.assertEqual(set(flags.values()), {"true"})

    def test_invalid_or_missing_git_objects_fail_without_skip_outputs(self):
        for base in ["bad;echo injected", "f" * 40, "0" * 40]:
            code, flags = self.classify(base_override=base)
            self.assertNotEqual(code, 0)
            self.assertEqual(flags, {})
