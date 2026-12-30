#!/usr/bin/env python3
"""Verify Track 1 packaging manifests, deterministic .mcpb builder, and hygiene."""
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_MCPB = REPO_ROOT / "scripts" / "build-mcpb.sh"
CARGO_TOML = REPO_ROOT / "layr0" / "Cargo.toml"
HERDR_MANIFEST = REPO_ROOT / "herdr-plugin.toml"
HERMES_MANIFEST = REPO_ROOT / "packaging" / "hermes" / "plugin.yaml"
HERMES_CATALOG_ENTRY = REPO_ROOT / "packaging" / "hermes" / "catalog-entry.yaml"
PI_PACKAGE = REPO_ROOT / "packaging" / "pi-layr0" / "package.json"
PI_ROAM_MANIFEST = REPO_ROOT / "packaging" / "pi-layr0" / "plugin.json"
PI_SKILL = REPO_ROOT / "packaging" / "pi-layr0" / "skills" / "layr0" / "SKILL.md"
SKILL = REPO_ROOT / "skills" / "layr0" / "SKILL.md"

PACKAGING_FILES = [
    REPO_ROOT / "server.json",
    REPO_ROOT / "packaging" / "mcpb" / "manifest.json",
    REPO_ROOT / "packaging" / "homebrew" / "layr0.rb",
    REPO_ROOT / "packaging" / "homebrew" / "README.md",
    REPO_ROOT / "docs" / "packaging" / "layr0.rb",
    REPO_ROOT / ".claude-plugin" / "plugin.json",
    REPO_ROOT / ".claude-plugin" / "marketplace.json",
    REPO_ROOT / ".antigravity-plugin" / "plugin.json",
    REPO_ROOT / "mcp_config.json",
    REPO_ROOT / "orca-plugin.json",
    REPO_ROOT / "skills" / "layr0" / "SKILL.md",
    REPO_ROOT / "docs" / "INSTALL_STORES.md",
    BUILD_MCPB,
    HERDR_MANIFEST,
    REPO_ROOT / "packaging" / "herdr" / "layr0-pane.sh",
    HERMES_MANIFEST,
    HERMES_CATALOG_ENTRY,
    REPO_ROOT / "packaging" / "hermes" / "__init__.py",
    REPO_ROOT / "packaging" / "hermes" / "layr0_cli.py",
    REPO_ROOT / "packaging" / "hermes" / "README.md",
    PI_PACKAGE,
    PI_ROAM_MANIFEST,
    PI_SKILL,
    REPO_ROOT / "packaging" / "pi-layr0" / "README.md",
    *sorted(PI_PACKAGE.parent.glob("*.ts")),
    *sorted(PI_PACKAGE.parent.glob("*.tsx")),
]

# Minimal valid executable headers for binary-vs-target validation tests.
FAKE_ELF_BIN = b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 56
FAKE_MACHO_THIN_BIN = b"\xcf\xfa\xed\xfe" + b"\x0c\x00\x00\x01" + b"\x00" * 56
FAKE_MACHO_FAT_BIN = b"\xca\xfe\xba\xbe" + struct.pack(">I", 2) + b"\x00" * 56


def crate_version() -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', CARGO_TOML.read_text(encoding="utf-8"), re.M)
    if not m:
        raise AssertionError("missing version in layr0/Cargo.toml")
    return m.group(1)


def flat_yaml(path: Path) -> tuple[dict[str, str], list[str]]:
    """The top-level `key: value` pairs and every `- item` of a simple YAML file, without a YAML library."""
    text = path.read_text(encoding="utf-8")
    pairs = {key: value.strip("\"'") for key, value in re.findall(r"^(\w+): +(.+)$", text, re.M)}
    return pairs, re.findall(r"^ +- (\S+)$", text, re.M)


class PackagingManifestTests(unittest.TestCase):
    def test_herdr_manifest(self) -> None:
        # The rules of herdrdev/herdr src/app/api/plugins/manifest.rs.
        manifest = tomllib.loads(HERDR_MANIFEST.read_text(encoding="utf-8"))
        self.assertLessEqual(
            set(manifest),
            {"id", "name", "version", "min_herdr_version", "description", "platforms", "panes", "actions"},
            "no build, startup or event commands: nothing runs unless the person asks",
        )
        self.assertRegex(manifest["id"], r"^[A-Za-z0-9.:_-]{1,120}$")
        self.assertEqual(manifest["name"], "Layr0")
        self.assertEqual(manifest["version"], crate_version())
        self.assertRegex(manifest["min_herdr_version"], r"^\d+\.\d+\.\d+$")
        self.assertEqual(manifest["platforms"], ["linux", "macos"])
        script = "packaging/herdr/layr0-pane.sh"
        panes = [pane["id"] for pane in manifest["panes"]]
        self.assertEqual(len(panes), len(set(panes)))
        for pane in manifest["panes"]:
            self.assertRegex(pane["id"], r"^[A-Za-z0-9:_-]+$")
            self.assertIn(pane["placement"], {"overlay", "popup", "split", "tab", "zoomed"})
            self.assertEqual(pane["command"], ["sh", script, pane["id"]])
        self.assertEqual([action["id"] for action in manifest["actions"]], panes)
        for action in manifest["actions"]:
            self.assertTrue(action["title"])
            self.assertEqual(action["command"], ["sh", script, "open", action["id"]])

    def test_herdr_panes_fail_without_layr0_and_never_take_mail(self) -> None:
        script = REPO_ROOT / "packaging" / "herdr" / "layr0-pane.sh"
        with tempfile.TemporaryDirectory() as empty:
            run = subprocess.run(
                ["/bin/sh", str(script), "status"],
                env={"PATH": empty}, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False,
            )
        self.assertEqual(run.returncode, 127, run.stderr)
        self.assertIn("not found on PATH", run.stdout)
        waits = re.findall(r"layr0 wait.*", script.read_text(encoding="utf-8"))
        self.assertEqual([wait.split(" ;;")[0] for wait in waits], ["layr0 wait --peek"])

    def test_herdr_open_needs_a_known_pane(self) -> None:
        script = REPO_ROOT / "packaging" / "herdr" / "layr0-pane.sh"
        for args in (["open"], ["open", "nope"]):
            run = subprocess.run(["/bin/sh", str(script), *args], capture_output=True, text=True, check=False)
            self.assertEqual((run.returncode, run.stdout), (2, ""), args)
            self.assertIn("usage:", run.stderr)

    def test_hermes_manifest_and_catalog_entry(self) -> None:
        manifest, tools = flat_yaml(HERMES_MANIFEST)
        entry, entry_tools = flat_yaml(HERMES_CATALOG_ENTRY)
        source = (HERMES_MANIFEST.parent / "__init__.py").read_text(encoding="utf-8")
        self.assertEqual(manifest["name"], "layr0")
        self.assertEqual(manifest["author"], "GhstParticle")
        self.assertEqual(entry["maintainer"], "GhstParticle")
        self.assertEqual(manifest["version"], crate_version())
        self.assertEqual(sorted(tools), sorted(re.findall(r"^def (layr0_\w+)", source, re.M)))
        self.assertEqual(entry_tools, tools)
        for key in ("name", "version", "requires_hermes", "platforms"):
            self.assertEqual(entry[key], manifest[key], key)
        self.assertEqual(entry["repo"], "https://github.com/ghstparticle/layr0-core")
        self.assertEqual(REPO_ROOT / entry["subdir"], HERMES_MANIFEST.parent)
        self.assertRegex(entry["sha"], r"^[0-9a-f]{40}$")
        self.assertEqual((entry["tier"], entry["category"]), ("community", "tools"))
        self.assertIn("Disclosure:", entry["description"])

    def test_pi_and_pi_roam_package(self) -> None:
        package = json.loads(PI_PACKAGE.read_text(encoding="utf-8"))
        root = PI_PACKAGE.parent
        self.assertEqual(package["name"], "@ghstparticle/pi-layr0")
        self.assertEqual(package["version"], crate_version())
        self.assertEqual(package["author"], "GhstParticle")
        self.assertEqual(package["license"], "MIT OR Apache-2.0")
        self.assertLessEqual({"pi-package", "pi-roam-plugin"}, set(package["keywords"]))
        # Pi and Pi Roam provide their own packages. Nothing else is needed, and nothing runs at install.
        self.assertNotIn("dependencies", package)
        self.assertEqual(set(package["peerDependencies"]), set(package["peerDependenciesMeta"]))
        self.assertFalse({"preinstall", "install", "postinstall", "prepare"} & set(package["scripts"]))
        for path in package["pi"]["extensions"] + package["pi"]["skills"] + ["LICENSE-MIT", "LICENSE-APACHE"]:
            self.assertTrue((root / path).exists(), path)

        roam = json.loads(PI_ROAM_MANIFEST.read_text(encoding="utf-8"))
        self.assertLessEqual(
            set(roam), {"$schema", "name", "version", "title", "description", "icon", "requires", "default"}
        )
        self.assertRegex(roam["name"], r"^[a-z0-9]+(-[a-z0-9]+)*(\.[a-z0-9]+(-[a-z0-9]+)*)+$")
        self.assertEqual(roam["version"], package["version"])
        self.assertEqual(package["exports"], {"./contract": "./contract.ts"})
        self.assertLessEqual(len(roam["description"]), 600)
        self.assertIn(f'plugin("{roam["name"]}")', (root / "plugin.ts").read_text(encoding="utf-8"))
        for facet in ("contract.ts", "server.ts", "worker.ts", "web.tsx"):
            self.assertTrue((root / facet).is_file(), facet)
        self.assertEqual(PI_SKILL.read_bytes(), SKILL.read_bytes(), "copy skills/layr0/SKILL.md here again")

    def test_build_mcpb_validate_and_dry_run(self) -> None:
        val = subprocess.run(
            ["bash", str(BUILD_MCPB), "--validate"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(val.returncode, 0, f"validate failed: {val.stdout}\n{val.stderr}")
        self.assertIn("ok: validated", val.stdout)

        dry = subprocess.run(
            ["bash", str(BUILD_MCPB), "--dry-run", "--target", "universal-apple-darwin"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry.returncode, 0, f"dry-run failed: {dry.stdout}\n{dry.stderr}")
        for entry in ("LICENSE-APACHE", "LICENSE-MIT", "NOTICE", "manifest.json", "server/layr0"):
            self.assertIn(entry, dry.stdout)

    def test_build_mcpb_reproducible_and_platform_scoped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fake_elf = td_path / "layr0-linux"
            fake_elf.write_bytes(FAKE_ELF_BIN)
            os.chmod(fake_elf, 0o755)

            out1 = td_path / "run1" / "layr0-linux.mcpb"
            out2 = td_path / "run2" / "layr0-linux.mcpb"
            for out in (out1, out2):
                res = subprocess.run(
                    [
                        "bash",
                        str(BUILD_MCPB),
                        "--binary",
                        str(fake_elf),
                        "--target",
                        "x86_64-unknown-linux-musl",
                        "--output",
                        str(out),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"build failed: {res.stdout}\n{res.stderr}")

            b1 = out1.read_bytes()
            b2 = out2.read_bytes()
            self.assertEqual(b1, b2, ".mcpb archives must be byte-for-byte reproducible")

            digest = hashlib.sha256(b1).hexdigest()
            sha_text = Path(f"{out1}.sha256").read_text(encoding="utf-8").strip()
            self.assertEqual(sha_text, f"{digest}  {out1.name}")

            with zipfile.ZipFile(out1, "r") as zf:
                self.assertEqual(
                    zf.namelist(),
                    ["LICENSE-APACHE", "LICENSE-MIT", "NOTICE", "manifest.json", "server/layr0"],
                )
                bin_info = zf.getinfo("server/layr0")
                self.assertEqual((bin_info.external_attr >> 16) & 0o777, 0o755)
                manifest_info = zf.getinfo("manifest.json")
                self.assertEqual((manifest_info.external_attr >> 16) & 0o777, 0o644)
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertEqual(manifest["version"], crate_version())
                self.assertEqual(manifest["compatibility"]["platforms"], ["linux"])

            # Verify darwin universal bundle scopes compatibility.platforms to ["darwin"].
            fake_fat = td_path / "layr0-universal"
            fake_fat.write_bytes(FAKE_MACHO_FAT_BIN)
            os.chmod(fake_fat, 0o755)
            out_mac = td_path / "layr0-mac.mcpb"
            res_mac = subprocess.run(
                [
                    "bash",
                    str(BUILD_MCPB),
                    "--binary",
                    str(fake_fat),
                    "--target",
                    "universal-apple-darwin",
                    "--output",
                    str(out_mac),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_mac.returncode, 0, f"mac build failed: {res_mac.stderr}")
            with zipfile.ZipFile(out_mac, "r") as zf:
                mac_manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertEqual(mac_manifest["compatibility"]["platforms"], ["darwin"])

            # Template on disk retains both platforms.
            template_manifest = json.loads(
                (REPO_ROOT / "packaging" / "mcpb" / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(template_manifest["compatibility"]["platforms"], ["darwin", "linux"])

    def test_build_mcpb_rejects_target_traversal_and_invalid_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            tiny_text = td_path / "not-a-binary"
            tiny_text.write_bytes(b"hi")
            fake_elf = td_path / "elf-bin"
            fake_elf.write_bytes(FAKE_ELF_BIN)
            fake_thin = td_path / "thin-macho"
            fake_thin.write_bytes(FAKE_MACHO_THIN_BIN)

            # 1. Path traversal / unknown target must fail closed even in --dry-run.
            for bad_target in ("../escape", "foo/bar", "windows-x86_64"):
                res = subprocess.run(
                    ["bash", str(BUILD_MCPB), "--dry-run", "--target", bad_target],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"expected failure for target {bad_target}")
                self.assertIn("unsupported --target", res.stderr)

            # 2. Non-binary (2-byte text file) must be rejected for any target.
            for target in ("universal-apple-darwin", "x86_64-unknown-linux-musl", "local"):
                res = subprocess.run(
                    [
                        "bash",
                        str(BUILD_MCPB),
                        "--binary",
                        str(tiny_text),
                        "--target",
                        target,
                        "--output",
                        str(td_path / f"bad-{target}.mcpb"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"text file must fail for {target}")
                self.assertIn("not a recognized Mach-O or ELF executable", res.stderr)

            # 3. Single-arch Mach-O or ELF must be rejected for universal-apple-darwin.
            for wrong_bin in (fake_elf, fake_thin):
                res = subprocess.run(
                    [
                        "bash",
                        str(BUILD_MCPB),
                        "--binary",
                        str(wrong_bin),
                        "--target",
                        "universal-apple-darwin",
                        "--output",
                        str(td_path / "wrong-universal.mcpb"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"{wrong_bin.name} must fail for universal")
                self.assertIn("Mach-O universal (fat) binary", res.stderr)

    def test_release_workflow_mcpb_assets_match_server_json(self) -> None:
        version = crate_version()
        server_doc = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
        workflow = (REPO_ROOT / ".github" / "workflows" / "release-layr0.yml").read_text(
            encoding="utf-8"
        )

        self.assertEqual(server_doc["version"], version)
        server_packages = server_doc["packages"]
        self.assertEqual(len(server_packages), 3)
        server_identifiers = {pkg["identifier"] for pkg in server_packages}

        # Split workflow into per-job blocks for structural checks without PyYAML.
        linux_job = workflow.split("\n  build-linux:\n", 1)[1].split(
            "\n  build-macos-universal:\n", 1
        )[0]
        macos_job = workflow.split("\n  build-macos-universal:\n", 1)[1].split(
            "\n  release:\n", 1
        )[0]
        release_job = workflow.split("\n  release:\n", 1)[1]

        # Extract Linux matrix targets and confirm build-mcpb.sh uses layr0-${VERSION}-${TARGET}.mcpb.
        linux_targets = re.findall(r"^\s+target:\s+([A-Za-z0-9_.-]+)\s*$", linux_job, re.M)
        self.assertEqual(
            set(linux_targets),
            {"x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"},
        )
        self.assertIn('mcpb="layr0-${VERSION}-${TARGET}.mcpb"', linux_job)
        self.assertIn("bash scripts/build-mcpb.sh", linux_job)
        self.assertIn('--target "${TARGET}"', linux_job)
        self.assertIn('--output "dist/${mcpb}"', linux_job)
        self.assertIn('sha256sum -c "${mcpb}.sha256"', linux_job)

        # Confirm macOS job builds the .mcpb from the signed universal binary after signing + cleanup.
        sign_pos = macos_job.find("- name: Sign and notarize macOS binary")
        destroy_pos = macos_job.find("- name: Destroy signing keychain and keys")
        mcpb_pos = macos_job.find("- name: Build .mcpb bundle and checksum")
        upload_pos = macos_job.find("- name: Upload macOS universal artifact")
        self.assertNotIn(-1, [sign_pos, destroy_pos, mcpb_pos, upload_pos])
        self.assertLess(sign_pos, destroy_pos)
        self.assertLess(destroy_pos, mcpb_pos)
        self.assertLess(mcpb_pos, upload_pos)

        self.assertIn('mcpb="layr0-${VERSION}-universal-apple-darwin.mcpb"', macos_job)
        self.assertIn("--binary dist/universal/layr0", macos_job)
        self.assertIn("--target universal-apple-darwin", macos_job)
        self.assertIn('--output "dist/${mcpb}"', macos_job)
        self.assertIn('shasum -a 256 -c "${mcpb}.sha256"', macos_job)
        self.assertIn("dist/*.mcpb", macos_job)
        self.assertIn("dist/*.sha256", macos_job)

        # Reconstruct the exact GitHub Release download URLs emitted by release-layr0.yml
        # and verify 100% byte-for-byte parity with server.json packages[*].identifier.
        emitted_targets = [*linux_targets, "universal-apple-darwin"]
        expected_urls = {
            f"https://github.com/ghstparticle/layr0-core/releases/download/"
            f"layr0-v{version}/layr0-{version}-{target}.mcpb"
            for target in emitted_targets
        }
        self.assertEqual(
            expected_urls,
            server_identifiers,
            "release-layr0.yml .mcpb asset filenames must match server.json identifier URLs",
        )

        # Release job must verify all 12 assets (3 tar.gz + 3 mcpb + 6 sha256) and attach them.
        self.assertIn("github.repository == 'ghstparticle/layr0-core'", release_job)
        self.assertIn("-name '*.tar.gz' | wc -l | tr -d ' ')\" -eq 3", release_job)
        self.assertIn("-name '*.mcpb' | wc -l | tr -d ' ')\" -eq 3", release_job)
        self.assertIn("-name '*.tar.gz.sha256' | wc -l | tr -d ' ')\" -eq 3", release_job)
        self.assertIn("-name '*.mcpb.sha256' | wc -l | tr -d ' ')\" -eq 3", release_job)
        self.assertIn("-name '*.sha256' | wc -l | tr -d ' ')\" -eq 6", release_job)
        self.assertIn("dist/*.tar.gz dist/*.mcpb dist/*.sha256", release_job)

        # Every job in release-layr0.yml must run strictly on an allowlisted
        # GitHub-hosted runner (no r440, self-hosted, vars.*, or fromJSON).
        allowed_github_hosted_runners = frozenset(
            {
                "ubuntu-latest",
                "ubuntu-24.04",
                "ubuntu-24.04-arm",
                "macos-15",
                "macos-14",
                "macos-15-intel",
            }
        )
        forbidden_runner_tokens = (
            "r440",
            "self-hosted",
            "vars.",
            "fromjson",
            "github.event.repository.private",
        )
        jobs_section = workflow.split("\njobs:\n", 1)[1]
        job_headers = list(re.finditer(r"^  ([A-Za-z0-9_-]+):\s*$", jobs_section, re.M))
        self.assertGreaterEqual(len(job_headers), 5)
        parsed_jobs: dict[str, str] = {}
        for idx, match in enumerate(job_headers):
            job_name = match.group(1)
            start = match.end()
            end = job_headers[idx + 1].start() if idx + 1 < len(job_headers) else len(jobs_section)
            parsed_jobs[job_name] = jobs_section[start:end]

        self.assertEqual(
            set(parsed_jobs),
            {
                "validate-release",
                "verify-gates",
                "build-linux",
                "build-macos-universal",
                "release",
            },
        )
        for job_name, job_body in parsed_jobs.items():
            runs_on_matches = re.findall(r"^\s+runs-on:\s*(.+?)\s*$", job_body, re.M)
            self.assertEqual(
                len(runs_on_matches),
                1,
                f"job {job_name!r} must declare exactly one runs-on",
            )
            runs_on_expr = runs_on_matches[0]
            lowered = runs_on_expr.lower()
            for token in forbidden_runner_tokens:
                self.assertNotIn(
                    token,
                    lowered,
                    f"job {job_name!r} runs-on must not contain {token!r}: {runs_on_expr}",
                )
            if runs_on_expr == "${{ matrix.runner }}":
                matrix_runners = [
                    r.strip("'\"")
                    for r in re.findall(
                        r"^\s+(?:-\s+)?runner:\s*([^\s#]+)\s*$", job_body, re.M
                    )
                ]
                self.assertTrue(
                    matrix_runners,
                    f"job {job_name!r} uses matrix.runner but defines no matrix runner entries",
                )
                for runner_label in matrix_runners:
                    self.assertIn(
                        runner_label,
                        allowed_github_hosted_runners,
                        f"job {job_name!r} matrix runner {runner_label!r} is not an allowlisted GitHub-hosted runner",
                    )
            else:
                runner_label = runs_on_expr.strip("'\"")
                self.assertIn(
                    runner_label,
                    allowed_github_hosted_runners,
                    f"job {job_name!r} runs-on {runs_on_expr!r} is not an allowlisted GitHub-hosted runner",
                )

    def test_publishable_crates_include_synced_license_and_notice_files(self) -> None:
        legal_files = ("LICENSE-MIT", "LICENSE-APACHE", "NOTICE")
        crate_dirs = ("sdk", "mcp", "layr0", "relay")
        for filename in legal_files:
            root_bytes = (REPO_ROOT / filename).read_bytes()
            for crate_dir in crate_dirs:
                sub_path = REPO_ROOT / crate_dir / filename
                self.assertTrue(
                    sub_path.is_file() and not sub_path.is_symlink(),
                    f"{sub_path.relative_to(REPO_ROOT)} must exist as a regular file",
                )
                self.assertEqual(
                    sub_path.read_bytes(),
                    root_bytes,
                    f"{sub_path.relative_to(REPO_ROOT)} drifted from root {filename}",
                )

        # Verify each of the 5 publishable crates declares a clean positive `include`
        # allowlist covering legal files and README while excluding repo-ops paths.
        publishable_manifests = (
            REPO_ROOT / "Cargo.toml",
            REPO_ROOT / "sdk" / "Cargo.toml",
            REPO_ROOT / "mcp" / "Cargo.toml",
            REPO_ROOT / "layr0" / "Cargo.toml",
            REPO_ROOT / "relay" / "Cargo.toml",
        )
        forbidden_prefixes = (".cargo", "docs", ".github", ".githooks", "scripts", "stress")
        for manifest_path in publishable_manifests:
            data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            pkg = data["package"]
            pkg_name = pkg["name"]
            include = pkg.get("include")
            self.assertIsInstance(
                include,
                list,
                f"{pkg_name} ({manifest_path.relative_to(REPO_ROOT)}) must declare package.include",
            )
            self.assertTrue(include, f"{pkg_name} package.include must not be empty")
            for required in ("/LICENSE-MIT", "/LICENSE-APACHE", "/NOTICE"):
                self.assertIn(
                    required,
                    include,
                    f"{pkg_name} package.include must explicitly list {required}",
                )

            # README must be explicitly packaged either via `/README.md` in `include`
            # (for crates with a local README.md) or via `readme = "../README.md"`
            # (which Cargo copies into the archive root as README.md).
            readme = pkg.get("readme")
            self.assertIsInstance(readme, str, f"{pkg_name} must declare package.readme")
            resolved_readme = (manifest_path.parent / readme).resolve()
            self.assertTrue(
                resolved_readme.is_file(),
                f"{pkg_name} package.readme target does not exist: {readme}",
            )
            if readme == "README.md":
                self.assertIn(
                    "/README.md",
                    include,
                    f"{pkg_name} package.include must explicitly list /README.md",
                )
            else:
                self.assertEqual(
                    readme,
                    "../README.md",
                    f"{pkg_name} unexpected package.readme path: {readme}",
                )

            for entry in include:
                normalized = entry.lstrip("/")
                for forbidden in forbidden_prefixes:
                    self.assertFalse(
                        normalized == forbidden or normalized.startswith(f"{forbidden}/"),
                        f"{pkg_name} package.include must not ship {forbidden}: {entry!r}",
                    )

        # `layr0/Cargo.toml` dev-dependency on `layr0-relay` must stay path-only so
        # `cargo publish -p layr0` does not require `layr0-relay` on crates.io first.
        layr0_manifest = tomllib.loads((REPO_ROOT / "layr0" / "Cargo.toml").read_text(encoding="utf-8"))
        relay_dev_dep = layr0_manifest["dev-dependencies"]["layr0-relay"]
        self.assertIsInstance(relay_dev_dep, dict)
        self.assertEqual(relay_dev_dep.get("path"), "../relay")
        self.assertNotIn(
            "version",
            relay_dev_dep,
            "layr0/Cargo.toml [dev-dependencies].layr0-relay must remain path-only (no version key)",
        )

    def test_packaging_hygiene_zero_stale_org_or_host_paths(self) -> None:
        forbidden_patterns = [
            (r"multimail" + r"-dev", "stale pre-transfer GitHub org"),
            (r"/Users/[A-Za-z0-9._-]+/", "machine-specific macOS home path"),
            (r"/home/[A-Za-z0-9._-]+/", "machine-specific Linux home path"),
        ]
        for path in PACKAGING_FILES:
            text = path.read_text(encoding="utf-8")
            for pattern, label in forbidden_patterns:
                self.assertIsNone(
                    re.search(pattern, text, re.I),
                    f"{label} ({pattern}) found in {path.relative_to(REPO_ROOT)}",
                )


if __name__ == "__main__":
    unittest.main()
