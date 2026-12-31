#!/usr/bin/env bash
# Deterministic Rust CI cache metadata and bounded target/ hygiene.
# Prevents stale cross-version or oversized target/ caches from exhausting
# runner disk space (ENOSPC / lld SIGBUS) across workspace version bumps.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage:
  ci-target-hygiene.sh meta [--toolchain <tc>] [--workspace-manifest <path>]
  ci-target-hygiene.sh pre-build --target-dir <dir> --cache-hit <true|false> --max-target-mib <N> --min-free-mib <M> [--clean-workspace] [--toolchain <tc>] [--workspace-manifest <path>]
  ci-target-hygiene.sh pre-save --target-dir <dir> --max-cache-mib <N> [--clean-workspace] [--toolchain <tc>] [--workspace-manifest <path>]
EOF
  exit 2
}

require_uint() {
  local name="$1" val="$2"
  if ! [[ "$val" =~ ^[0-9]+$ ]] || [ "$val" -eq 0 ]; then
    echo "::error::[cache-hygiene] ${name} must be a positive integer, got: ${val}" >&2
    exit 2
  fi
}

validate_target_dir() {
  local dir="$1"
  if [ -z "$dir" ] || [ "$dir" = "/" ] || [ "$dir" = "." ] || [ "$dir" = ".." ]; then
    echo "::error::[cache-hygiene] refusing unsafe target_dir: ${dir}" >&2
    exit 2
  fi
  local base
  base="$(basename "$dir")"
  case "$base" in
    target|target-*) ;;
    *)
      echo "::error::[cache-hygiene] target_dir basename must be target or target-*, got: ${dir}" >&2
      exit 2
      ;;
  esac
}

dir_size_mib() {
  local dir="$1"
  if [ ! -d "$dir" ]; then
    echo 0
    return 0
  fi
  du -sk "$dir" | awk '{print int(($1 + 1023) / 1024)}'
}

free_disk_mib() {
  local path="$1"
  local probe="$path"
  while [ ! -e "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    probe="$(dirname "$probe")"
  done
  [ -e "$probe" ] || probe="."
  df -Pk "$probe" | awk 'NR==2 {print int($4 / 1024)}'
}

workspace_packages_and_version() {
  local manifest="$1"
  python3 - "$manifest" <<'PY'
import hashlib
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None

manifest = Path(sys.argv[1]).resolve()
if not manifest.is_file():
    sys.exit(f"missing manifest: {manifest}")

def parse_pkg_version(path: Path, ws_version: str | None) -> tuple[str | None, str | None, list[str], str | None]:
    text = path.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        ws = data.get("workspace") if isinstance(data.get("workspace"), dict) else {}
        members = [m for m in ws.get("members", []) if isinstance(m, str)]
        ws_pkg = ws.get("package") if isinstance(ws.get("package"), dict) else {}
        resolved_ws_ver = ws_pkg.get("version") if isinstance(ws_pkg.get("version"), str) else ws_version
        pkg = data.get("package") if isinstance(data.get("package"), dict) else {}
        name = pkg.get("name") if isinstance(pkg.get("name"), str) else None
        ver = pkg.get("version")
        if isinstance(ver, dict) and ver.get("workspace") is True:
            ver = resolved_ws_ver
        elif not isinstance(ver, str):
            ver = None
        return name, ver, members, resolved_ws_ver
    # Minimal fallback when tomllib is unavailable (Python < 3.11)
    pkg_section = re.search(r"(?ms)^\[package\]\s*(.*?)(?=^\[|\Z)", text)
    name = ver = None
    if pkg_section:
        body = pkg_section.group(1)
        m_name = re.search(r'(?m)^name\s*=\s*"([^"]+)"', body)
        m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', body)
        name = m_name.group(1) if m_name else None
        ver = m_ver.group(1) if m_ver else None
    members = []
    ws_section = re.search(r"(?ms)^\[workspace\]\s*(.*?)(?=^\[|\Z)", text)
    if ws_section:
        m_mem = re.search(r"(?s)members\s*=\s*\[(.*?)\]", ws_section.group(1))
        if m_mem:
            members = re.findall(r'"([^"]+)"', m_mem.group(1))
    return name, ver, members, ws_version

root_name, root_ver, members, ws_ver = parse_pkg_version(manifest, None)
root_dir = manifest.parent
pairs: list[tuple[str, str]] = []
seen: set[Path] = set()
for rel in members or ["."]:
    mpath = (root_dir / rel / "Cargo.toml").resolve()
    if mpath in seen or not mpath.is_file():
        continue
    seen.add(mpath)
    name, ver, _, _ = parse_pkg_version(mpath, ws_ver)
    if name and ver:
        pairs.append((name, ver))

if not pairs and root_name and root_ver:
    pairs.append((root_name, root_ver))

if not pairs:
    sys.exit(f"no workspace package versions found in {manifest}")

pairs.sort()
primary_ver = root_ver or pairs[0][1]
digest = hashlib.sha256("\n".join(f"{n}={v}" for n, v in pairs).encode("utf-8")).hexdigest()[:8]
safe_ver = re.sub(r"[^A-Za-z0-9._-]", "", f"{primary_ver}-{digest}")
print(f"VERSION={safe_ver}")
print("PACKAGES=" + " ".join(n for n, _ in pairs))
PY
}

clean_transient_dirs() {
  local target_dir="$1"
  rm -rf \
    "${target_dir}/incremental" \
    "${target_dir}/debug/incremental" \
    "${target_dir}/release/incremental" \
    "${target_dir}/nextest" \
    "${target_dir}/doc" \
    "${target_dir}/tmp" \
    "${target_dir}/debug/examples"
  # Also clean incremental directories inside target-triple subdirs (e.g. fuzz builds).
  find "$target_dir" -maxdepth 3 -type d -name 'incremental' -exec rm -rf {} + 2>/dev/null || true
}

clean_workspace_artifacts() {
  local target_dir="$1"
  local manifest="$2"
  local toolchain="$3"

  if [ -f "$manifest" ] && command -v cargo >/dev/null 2>&1; then
    local meta_out pkg_line
    meta_out="$(workspace_packages_and_version "$manifest")"
    pkg_line="$(printf '%s\n' "$meta_out" | sed -n 's/^PACKAGES=//p')"
    if [ -n "$pkg_line" ]; then
      local -a clean_args=()
      local pkg
      for pkg in $pkg_line; do
        clean_args+=(-p "$pkg")
      done
      if [ -n "$toolchain" ]; then
        cargo "+${toolchain}" clean --manifest-path "$manifest" --target-dir "$target_dir" "${clean_args[@]}" 2>/dev/null || true
      else
        cargo clean --manifest-path "$manifest" --target-dir "$target_dir" "${clean_args[@]}" 2>/dev/null || true
      fi
    fi
  fi

  # Remove orphaned extensionless test/workspace executables in debug/deps/ and debug/.
  # Dependency libraries (*.rlib, *.rmeta, *.so, *.dylib, *.a, *.d) all have extensions
  # and are preserved intact for fast incremental rebuilds.
  local bin_dir f
  for bin_dir in "${target_dir}/debug/deps" "${target_dir}/debug"; do
    if [ -d "$bin_dir" ]; then
      while IFS= read -r -d '' f; do
        if [ -x "$f" ]; then
          rm -f "$f"
        fi
      done < <(find "$bin_dir" -maxdepth 1 -type f ! -name '*.*' ! -name 'build-script-*' ! -name 'build_script_*' -print0)
    fi
  done
}

cmd_meta() {
  local toolchain="" manifest="Cargo.toml"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --toolchain) toolchain="$2"; shift 2 ;;
      --workspace-manifest) manifest="$2"; shift 2 ;;
      *) echo "unknown option: $1" >&2; usage ;;
    esac
  done

  local meta_out ws_ver rustc_raw rustc_ver
  meta_out="$(workspace_packages_and_version "$manifest")"
  ws_ver="$(printf '%s\n' "$meta_out" | sed -n 's/^VERSION=//p')"
  [ -n "$ws_ver" ] || { echo "::error::[cache-hygiene] unable to resolve workspace version" >&2; exit 1; }

  if [ -n "$toolchain" ]; then
    rustc_raw="$(rustc "+${toolchain}" --version)"
  else
    rustc_raw="$(rustc --version)"
  fi
  rustc_ver="$(printf '%s\n' "$rustc_raw" | awk '{print $2 "-" $3}' | tr -cd 'A-Za-z0-9._-')"
  [ -n "$rustc_ver" ] || { echo "::error::[cache-hygiene] unable to parse rustc version: ${rustc_raw}" >&2; exit 1; }

  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
      printf 'workspace_version=%s\n' "$ws_ver"
      printf 'rustc_version=%s\n' "$rustc_ver"
    } >> "$GITHUB_OUTPUT"
  else
    printf 'workspace_version=%s\n' "$ws_ver"
    printf 'rustc_version=%s\n' "$rustc_ver"
  fi
  echo "[cache-hygiene] meta: workspace_version=${ws_ver} rustc_version=${rustc_ver}" >&2
}

cmd_pre_build() {
  local target_dir="" cache_hit="false" max_target_mib="" min_free_mib=""
  local clean_workspace="false" toolchain="" manifest="Cargo.toml"

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --target-dir) target_dir="$2"; shift 2 ;;
      --cache-hit) cache_hit="$2"; shift 2 ;;
      --max-target-mib) max_target_mib="$2"; shift 2 ;;
      --min-free-mib) min_free_mib="$2"; shift 2 ;;
      --clean-workspace) clean_workspace="true"; shift ;;
      --toolchain) toolchain="$2"; shift 2 ;;
      --workspace-manifest) manifest="$2"; shift 2 ;;
      *) echo "unknown option: $1" >&2; usage ;;
    esac
  done

  validate_target_dir "$target_dir"
  require_uint "max-target-mib" "$max_target_mib"
  require_uint "min-free-mib" "$min_free_mib"

  local free_mib
  free_mib="$(free_disk_mib "$target_dir")"
  if [ ! -d "$target_dir" ]; then
    echo "[cache-hygiene] pre-build: ${target_dir} absent (free=${free_mib}MiB)"
    return 0
  fi

  local before_mib
  before_mib="$(dir_size_mib "$target_dir")"
  clean_transient_dirs "$target_dir"
  if [ "$cache_hit" != "true" ] && [ "$clean_workspace" = "true" ]; then
    clean_workspace_artifacts "$target_dir" "$manifest" "$toolchain"
  fi

  local after_mib
  after_mib="$(dir_size_mib "$target_dir")"
  free_mib="$(free_disk_mib "$target_dir")"

  if [ "$after_mib" -gt "$max_target_mib" ]; then
    echo "::notice::[cache-hygiene] pre-build: dropping ${target_dir} (${after_mib}MiB > ceiling ${max_target_mib}MiB) to prevent disk exhaustion"
    rm -rf "$target_dir"
    after_mib=0
    free_mib="$(free_disk_mib "$target_dir")"
  elif [ "$free_mib" -lt "$min_free_mib" ]; then
    echo "::warning::[cache-hygiene] pre-build: dropping ${target_dir} (free disk ${free_mib}MiB < floor ${min_free_mib}MiB) to prevent disk exhaustion"
    rm -rf "$target_dir"
    after_mib=0
    free_mib="$(free_disk_mib "$target_dir")"
  fi

  echo "[cache-hygiene] pre-build: ${target_dir} cache_hit=${cache_hit} size=${before_mib}MiB->${after_mib}MiB (ceiling=${max_target_mib}MiB) free=${free_mib}MiB (floor=${min_free_mib}MiB)"
}

cmd_pre_save() {
  local target_dir="" max_cache_mib=""
  local clean_workspace="false" toolchain="" manifest="Cargo.toml"

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --target-dir) target_dir="$2"; shift 2 ;;
      --max-cache-mib) max_cache_mib="$2"; shift 2 ;;
      --clean-workspace) clean_workspace="true"; shift ;;
      --toolchain) toolchain="$2"; shift 2 ;;
      --workspace-manifest) manifest="$2"; shift 2 ;;
      *) echo "unknown option: $1" >&2; usage ;;
    esac
  done

  validate_target_dir "$target_dir"
  require_uint "max-cache-mib" "$max_cache_mib"

  if [ ! -d "$target_dir" ]; then
    echo "[cache-hygiene] pre-save: ${target_dir} absent"
    return 0
  fi

  local before_mib
  before_mib="$(dir_size_mib "$target_dir")"
  clean_transient_dirs "$target_dir"
  if [ "$clean_workspace" = "true" ]; then
    clean_workspace_artifacts "$target_dir" "$manifest" "$toolchain"
  fi

  local after_mib
  after_mib="$(dir_size_mib "$target_dir")"
  if [ "$after_mib" -gt "$max_cache_mib" ]; then
    echo "::notice::[cache-hygiene] pre-save: dropping ${target_dir} (${after_mib}MiB > cap ${max_cache_mib}MiB) so an oversized cache is not archived"
    rm -rf "$target_dir"
    after_mib=0
  fi

  echo "[cache-hygiene] pre-save: ${target_dir} size=${before_mib}MiB->${after_mib}MiB (cap=${max_cache_mib}MiB)"
}

[ "$#" -ge 1 ] || usage
subcmd="$1"
shift
case "$subcmd" in
  meta) cmd_meta "$@" ;;
  pre-build) cmd_pre_build "$@" ;;
  pre-save) cmd_pre_save "$@" ;;
  *) echo "unknown subcommand: $subcmd" >&2; usage ;;
esac
