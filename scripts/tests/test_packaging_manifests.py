#!/usr/bin/env python3
"""Verify Track 1 packaging manifests, deterministic .mcpb builder, and hygiene."""
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_MCPB = REPO_ROOT / "scripts" / "build-mcpb.sh"
CARGO_TOML = REPO_ROOT / "layr0" / "Cargo.toml"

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


class PackagingManifestTests(unittest.TestCase):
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
