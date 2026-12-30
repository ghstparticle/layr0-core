#!/usr/bin/env bash
# Deterministic, reproducible builder for Layr0 Desktop Extension (.mcpb) bundles.
#
# Bundles a target-scoped `manifest.json` (derived from `packaging/mcpb/manifest.json`),
# `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, and a pre-built static `layr0` binary at
# `server/layr0` into a canonical ZIP archive with fixed timestamps (2026-01-01T00:00:00Z),
# fixed POSIX modes, and sorted entries, then writes a companion `<output>.sha256` file
# and verifies it fail-closed.
#
# Usage:
#   scripts/build-mcpb.sh --validate
#   scripts/build-mcpb.sh --dry-run [--target <target>] [--output <path>]
#   scripts/build-mcpb.sh --binary <path/to/layr0> --target <target> [--output <path>]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="${REPO_ROOT}/packaging/mcpb/manifest.json"
CARGO_TOML="${REPO_ROOT}/layr0/Cargo.toml"

MODE="build"
BINARY=""
TARGET=""
OUTPUT=""

usage() {
  cat <<'EOF'
Usage: scripts/build-mcpb.sh [OPTIONS]

Options:
  --validate           Validate manifest.json and version sync with layr0/Cargo.toml.
  --dry-run            Validate manifest and print deterministic archive layout without building.
  --binary <path>      Path to pre-built `layr0` executable to embed at server/layr0.
  --target <target>    Allowed release target:
                         universal-apple-darwin
                         aarch64-apple-darwin
                         x86_64-apple-darwin
                         x86_64-unknown-linux-musl
                         aarch64-unknown-linux-musl
                         x86_64-unknown-linux-gnu
                         aarch64-unknown-linux-gnu
                         local
  --output <path>      Output .mcpb path (default: dist/layr0-<version>-<target>.mcpb).
  -h, --help           Show this help message.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --validate)
      MODE="validate"
      shift
      ;;
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --binary)
      [ "$#" -ge 2 ] || { echo "error: --binary requires a path" >&2; exit 2; }
      BINARY="$2"
      shift 2
      ;;
    --target)
      [ "$#" -ge 2 ] || { echo "error: --target requires a value" >&2; exit 2; }
      TARGET="$2"
      shift 2
      ;;
    --output)
      [ "$#" -ge 2 ] || { echo "error: --output requires a path" >&2; exit 2; }
      OUTPUT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

command -v python3 >/dev/null 2>&1 || { echo "error: python3 is required" >&2; exit 1; }

export REPO_ROOT MANIFEST CARGO_TOML MODE BINARY TARGET OUTPUT

python3 - <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys
import zipfile
from pathlib import Path

ALLOWED_TARGETS = {
    "universal-apple-darwin": "darwin-universal",
    "aarch64-apple-darwin": "darwin-thin",
    "x86_64-apple-darwin": "darwin-thin",
    "x86_64-unknown-linux-musl": "linux",
    "aarch64-unknown-linux-musl": "linux",
    "x86_64-unknown-linux-gnu": "linux",
    "aarch64-unknown-linux-gnu": "linux",
    "local": "local",
}

MACHO_THIN_64_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
MACHO_FAT_MAGICS = (
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
)
ELF_MAGIC = b"\x7fELF"


def detect_binary_kind(data: bytes) -> str | None:
    if len(data) < 8:
        return None
    magic = data[:4]
    if magic == ELF_MAGIC:
        return "linux"
    if magic in MACHO_FAT_MAGICS:
        # Distinguish Mach-O universal fat headers from Java class files (also 0xCAFEBABE):
        # Mach-O fat headers carry a small nfat_arch count (typically 2..=16), whereas Java
        # class major_version is >= 45 in bytes 6..8.
        if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
            nfat_arch = struct.unpack(">I", data[4:8])[0]
        else:
            nfat_arch = struct.unpack("<I", data[4:8])[0]
        if 2 <= nfat_arch <= 16:
            return "darwin-universal"
        return None
    if magic in MACHO_THIN_64_MAGICS:
        return "darwin-thin"
    return None


def validate_binary_for_target(target_name: str, data: bytes) -> str:
    expected = ALLOWED_TARGETS[target_name]
    actual = detect_binary_kind(data)
    if actual is None:
        sys.exit(
            f"error: input binary is not a recognized Mach-O or ELF executable "
            f"(size={len(data)} bytes, magic={data[:4].hex()!r})"
        )
    if expected == "darwin-universal":
        if actual != "darwin-universal":
            sys.exit(
                f"error: target {target_name!r} requires a Mach-O universal (fat) binary "
                f"with >= 2 architectures, got {actual!r}"
            )
        return "darwin"
    if expected == "darwin-thin":
        if actual not in ("darwin-thin", "darwin-universal"):
            sys.exit(
                f"error: target {target_name!r} requires a Mach-O binary, got {actual!r}"
            )
        return "darwin"
    if expected == "linux":
        if actual != "linux":
            sys.exit(
                f"error: target {target_name!r} requires an ELF binary, got {actual!r}"
            )
        return "linux"
    # target == "local": infer platform from the validated native executable header.
    return "darwin" if actual.startswith("darwin") else "linux"


repo_root = Path(os.environ["REPO_ROOT"])
manifest_path = Path(os.environ["MANIFEST"])
cargo_toml_path = Path(os.environ["CARGO_TOML"])
mode = os.environ["MODE"]
binary_arg = os.environ["BINARY"]
target = os.environ["TARGET"]
output_arg = os.environ["OUTPUT"]

if not manifest_path.is_file():
    sys.exit(f"error: missing manifest: {manifest_path}")
if not cargo_toml_path.is_file():
    sys.exit(f"error: missing Cargo.toml: {cargo_toml_path}")

cargo_text = cargo_toml_path.read_text(encoding="utf-8")
m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_text, re.M)
if not m:
    sys.exit("error: could not parse version from layr0/Cargo.toml")
crate_version = m.group(1)

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
if manifest.get("manifest_version") not in ("0.3", "0.4"):
    sys.exit(f"error: unsupported manifest_version: {manifest.get('manifest_version')!r}")
if manifest.get("version") != crate_version:
    sys.exit(
        f"error: manifest version {manifest.get('version')!r} != layr0/Cargo.toml {crate_version!r}"
    )

server = manifest.get("server") or {}
if server.get("type") != "binary":
    sys.exit(f"error: server.type must be 'binary', got {server.get('type')!r}")
entry_point = server.get("entry_point")
if entry_point != "server/layr0":
    sys.exit(f"error: server.entry_point must be 'server/layr0', got {entry_point!r}")
mcp_config = server.get("mcp_config") or {}
if mcp_config.get("command") != "${__dirname}/server/layr0":
    sys.exit(f"error: unexpected mcp_config.command: {mcp_config.get('command')!r}")
if mcp_config.get("args") != ["mcp"]:
    sys.exit(f"error: unexpected mcp_config.args: {mcp_config.get('args')!r}")

# Guard against unexpanded optional ${user_config.*} env templates bypassing custody checks.
env_map = mcp_config.get("env") or {}
for env_key, env_val in env_map.items():
    if isinstance(env_val, str) and "${user_config." in env_val:
        sys.exit(
            f"error: mcp_config.env.{env_key} must not use optional ${{user_config.*}} substitution"
        )

required_docs = ["LICENSE-APACHE", "LICENSE-MIT", "NOTICE"]
for doc in required_docs:
    if not (repo_root / doc).is_file():
        sys.exit(f"error: missing required repo file: {doc}")

if mode == "validate":
    print(f"ok: validated {manifest_path.relative_to(repo_root)} (layr0 {crate_version}, binary stdio)")
    sys.exit(0)

if not target:
    target = "local"
if target not in ALLOWED_TARGETS:
    allowed_csv = ", ".join(sorted(ALLOWED_TARGETS))
    sys.exit(f"error: unsupported --target {target!r}; allowed values: {allowed_csv}")

if not output_arg:
    output_path = repo_root / "dist" / f"layr0-{crate_version}-{target}.mcpb"
else:
    output_path = Path(output_arg)

planned_entries = [
    ("LICENSE-APACHE", "0644"),
    ("LICENSE-MIT", "0644"),
    ("NOTICE", "0644"),
    ("manifest.json", "0644"),
    ("server/layr0", "0755"),
]

if mode == "dry-run":
    print(f"dry-run: layr0 {crate_version} ({target}) -> {output_path}")
    for arcname, perms in planned_entries:
        print(f"  {perms}  {arcname}")
    sys.exit(0)

if not binary_arg:
    sys.exit("error: --binary <path> is required unless --validate or --dry-run is set")
binary_path = Path(binary_arg)
if not binary_path.is_file():
    sys.exit(f"error: binary not found: {binary_path}")

binary_bytes = binary_path.read_bytes()
bundle_platform = validate_binary_for_target(target, binary_bytes)

# Scope per-bundle compatibility.platforms strictly to the built target OS
# while preserving the multi-platform template on disk.
bundle_manifest = json.loads(json.dumps(manifest))
bundle_manifest.setdefault("compatibility", {})["platforms"] = [bundle_platform]
bundle_manifest_bytes = (json.dumps(bundle_manifest, indent=2) + "\n").encode("utf-8")

output_path.parent.mkdir(parents=True, exist_ok=True)
fixed_time = (2026, 1, 1, 0, 0, 0)

sources = [
    ("LICENSE-APACHE", (repo_root / "LICENSE-APACHE").read_bytes(), 0o644),
    ("LICENSE-MIT", (repo_root / "LICENSE-MIT").read_bytes(), 0o644),
    ("NOTICE", (repo_root / "NOTICE").read_bytes(), 0o644),
    ("manifest.json", bundle_manifest_bytes, 0o644),
    ("server/layr0", binary_bytes, 0o755),
]
sources.sort(key=lambda item: item[0])

tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")
with zipfile.ZipFile(tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for arcname, data, mode_bits in sources:
        info = zipfile.ZipInfo(filename=arcname, date_time=fixed_time)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3  # Unix
        info.external_attr = (0o100000 | mode_bits) << 16
        zf.writestr(info, data)

os.replace(tmp_path, output_path)

digest = hashlib.sha256(output_path.read_bytes()).hexdigest()
sha_path = Path(f"{output_path}.sha256")
sha_path.write_text(f"{digest}  {output_path.name}\n", encoding="utf-8")

# Fail-closed verification of written archive and checksum file.
recorded = sha_path.read_text(encoding="utf-8").strip().split()
if len(recorded) != 2 or recorded[0] != digest or recorded[1] != output_path.name:
    sys.exit("error: checksum verification failed after build")
with zipfile.ZipFile(output_path, "r") as zf:
    bad = zf.testzip()
    if bad is not None:
        sys.exit(f"error: corrupt zip entry: {bad}")
    names = zf.namelist()
    expected_names = [s[0] for s in sources]
    if names != expected_names:
        sys.exit(f"error: unexpected archive entries: {names!r}")

print(f"built: {output_path} (platform={bundle_platform})")
print(f"sha256: {digest}")
PY
