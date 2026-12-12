#!/usr/bin/env sh
# Layr0 single static binary installer (U17 / R26).
# Plain HTTPS GitHub Releases + strict SHA-256 verification. Zero npm, zero `gh` auth.
#
# Usage:
#   curl -fsSL https://layr0.dev/install.sh | sh
#   curl -fsSL https://layr0.dev/install.sh | sh -s -- --version 0.1.0
#
# Options:
#   --version <ver>            Pin a specific version (e.g. 0.1.0, v0.1.0, or layr0-v0.1.0)
#   --install-dir <dir>        Override installation directory (default: ~/.local/bin)
#   --print-env-resolution     Print resolved INSTALL_DIR and GITHUB_API_URL and exit
#   --print-release-resolution Print resolved release metadata and asset URLs and exit
#   -h, --help                 Show this help message
#
# Environment seams:
#   LAYR0_INSTALL_DIR          Destination bin dir (default: ~/.local/bin)
#   PROOFNET_INSTALL_DIR       Deprecated alias (honored if LAYR0_INSTALL_DIR unset; fails closed if both set and differ)
#   LAYR0_VERSION              Pin a specific version (e.g. 0.1.0); overridden by --version
#   LAYR0_RELEASE_BASE_URL     Override release asset base URL (offline/smoke test seam)
#   GITHUB_API_URL             Override GitHub API base URL (default: https://api.github.com)

set -eu

REPO="ghstparticle/layr0-core"
REPO_URL="https://github.com/${REPO}"
GITHUB_API_URL="${GITHUB_API_URL:-https://api.github.com}"
GITHUB_API_URL="${GITHUB_API_URL%/}"

MODE="install"
CLI_VERSION=""
CLI_INSTALL_DIR=""

usage() {
  cat >&2 <<EOF
Usage: install.sh [OPTIONS]

Install the single static \`layr0\` binary from ${REPO_URL} with SHA-256 verification.

Options:
  --version <ver>            Pin a release version (e.g. 0.1.0)
  --install-dir <dir>        Destination bin directory (default: ~/.local/bin)
  --print-env-resolution     Print resolved INSTALL_DIR and GITHUB_API_URL and exit
  --print-release-resolution Print resolved release tag, target, and URLs and exit
  -h, --help                 Show this help message

Environment variables:
  LAYR0_INSTALL_DIR          Destination bin dir (default: ~/.local/bin)
  LAYR0_VERSION              Pin release version (overridden by --version)
  LAYR0_RELEASE_BASE_URL     Override release asset base URL (https:// or loopback http://)
  GITHUB_API_URL             Override GitHub API base URL (default: https://api.github.com)
EOF
}

fallback() {
  cat >&2 <<EOF

Could not install a prebuilt layr0 release binary.
Repository & releases: ${REPO_URL}

Fallback build from source (requires Rust toolchain):
  cargo install --git ${REPO_URL} layr0 --locked

Or pin an explicit release version:
  curl -fsSL https://layr0.dev/install.sh | sh -s -- --version 0.1.0
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "Error: --version requires a non-empty version argument." >&2
        exit 1
      fi
      CLI_VERSION="$2"
      shift 2
      ;;
    --version=*)
      CLI_VERSION="${1#--version=}"
      if [ -z "$CLI_VERSION" ]; then
        echo "Error: --version requires a non-empty version argument." >&2
        exit 1
      fi
      shift
      ;;
    --install-dir)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "Error: --install-dir requires a non-empty directory argument." >&2
        exit 1
      fi
      CLI_INSTALL_DIR="$2"
      shift 2
      ;;
    --install-dir=*)
      CLI_INSTALL_DIR="${1#--install-dir=}"
      if [ -z "$CLI_INSTALL_DIR" ]; then
        echo "Error: --install-dir requires a non-empty directory argument." >&2
        exit 1
      fi
      shift
      ;;
    --print-env-resolution)
      MODE="print-env"
      shift
      ;;
    --print-release-resolution)
      MODE="print-release"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

# R20 fail-closed migration check for LAYR0_INSTALL_DIR / PROOFNET_INSTALL_DIR.
if [ -n "${LAYR0_INSTALL_DIR:-}" ] && [ -n "${PROOFNET_INSTALL_DIR:-}" ]; then
  if [ "$LAYR0_INSTALL_DIR" != "$PROOFNET_INSTALL_DIR" ]; then
    echo "Error: both LAYR0_INSTALL_DIR ($LAYR0_INSTALL_DIR) and legacy PROOFNET_INSTALL_DIR ($PROOFNET_INSTALL_DIR) are set to different values." >&2
    exit 1
  fi
  INSTALL_DIR="$LAYR0_INSTALL_DIR"
elif [ -n "${LAYR0_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$LAYR0_INSTALL_DIR"
elif [ -n "${PROOFNET_INSTALL_DIR:-}" ]; then
  echo "Warning: PROOFNET_INSTALL_DIR is deprecated; migrate to LAYR0_INSTALL_DIR." >&2
  INSTALL_DIR="$PROOFNET_INSTALL_DIR"
elif [ -n "$CLI_INSTALL_DIR" ]; then
  INSTALL_DIR="$CLI_INSTALL_DIR"
else
  if [ -z "${HOME:-}" ]; then
    echo "Error: HOME is unset; specify LAYR0_INSTALL_DIR or --install-dir." >&2
    exit 1
  fi
  INSTALL_DIR="${HOME}/.local/bin"
fi

if [ -n "$CLI_INSTALL_DIR" ]; then
  INSTALL_DIR="$CLI_INSTALL_DIR"
fi

if [ "$MODE" = "print-env" ]; then
  printf 'INSTALL_DIR=%s GITHUB_API_URL=%s\n' "$INSTALL_DIR" "$GITHUB_API_URL"
  exit 0
fi

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: required command not found: $1" >&2
    fallback
    exit 1
  fi
}

validate_url_scheme() {
  case "$1" in
    *@*)
      echo "Error: refusing URL with embedded credentials: $1" >&2
      exit 1
      ;;
  esac
  case "$1" in
    https://*)
      return 0
      ;;
    http://127.0.0.1/*|http://127.0.0.1:*|http://127.0.0.1|\
    http://localhost/*|http://localhost:*|http://localhost|\
    http://\[::1\]/*|http://\[::1\]:*|http://\[::1\])
      return 0
      ;;
    *)
      echo "Error: refusing non-HTTPS URL (plain http:// is allowed only for loopback test seams): $1" >&2
      exit 1
      ;;
  esac
}

curl_fetch() {
  fetch_url="$1"
  shift
  validate_url_scheme "$fetch_url"
  case "$fetch_url" in
    https://*)
      curl --proto '=https' --tlsv1.2 -fsSL "$@" "$fetch_url"
      ;;
    *)
      curl -fsSL "$@" "$fetch_url"
      ;;
  esac
}

normalize_version() {
  norm_ver="$1"
  norm_ver="${norm_ver#layr0-v}"
  norm_ver="${norm_ver#v}"
  case "$norm_ver" in
    ""|*..*|*[!0-9A-Za-z._+-]*)
      echo "Error: invalid version string: '$1'" >&2
      exit 1
      ;;
    [0-9]*)
      printf '%s\n' "$norm_ver"
      ;;
    *)
      echo "Error: version must start with a digit: '$1'" >&2
      exit 1
      ;;
  esac
}

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  linux-x86_64)              TARGET="x86_64-unknown-linux-musl" ;;
  linux-aarch64|linux-arm64) TARGET="aarch64-unknown-linux-musl" ;;
  darwin-arm64|darwin-x86_64) TARGET="universal-apple-darwin" ;;
  *)
    echo "Error: unsupported platform ${OS}-${ARCH}" >&2
    fallback
    exit 1
    ;;
esac

json_array_length() {
  if [ "$JSON_PARSER" = "jq" ]; then
    jq -er 'if type == "array" then length else error("expected release array") end'
  else
    python3 -c 'import json, sys
data = json.load(sys.stdin)
if not isinstance(data, list):
    raise SystemExit("expected release array")
print(len(data))'
  fi
}

json_first_stable_layr0_tag() {
  if [ "$JSON_PARSER" = "jq" ]; then
    jq -er '[.[] | select((.draft == false) and (.prerelease == false) and ((.tag_name // "") | startswith("layr0-v")))][0].tag_name // ""'
  else
    python3 -c 'import json, sys
data = json.load(sys.stdin)
if not isinstance(data, list):
    raise SystemExit("expected release array")
print(next((
    r.get("tag_name", "") for r in data
    if not r.get("draft", False)
    and not r.get("prerelease", False)
    and str(r.get("tag_name", "")).startswith("layr0-v")
), ""))'
  fi
}

resolve_latest_version() {
  if [ -n "$CLI_VERSION" ]; then
    normalize_version "$CLI_VERSION"
    return 0
  fi
  if [ -n "${LAYR0_VERSION:-}" ]; then
    normalize_version "$LAYR0_VERSION"
    return 0
  fi

  require_cmd curl
  validate_url_scheme "$GITHUB_API_URL"

  if command -v jq >/dev/null 2>&1; then
    JSON_PARSER="jq"
  elif command -v python3 >/dev/null 2>&1; then
    JSON_PARSER="python3"
  else
    echo "Error: jq or python3 is required to resolve the latest release (or pass --version / LAYR0_VERSION)." >&2
    fallback
    exit 1
  fi

  page=1
  while [ "$page" -le 100 ]; do
    if ! page_json="$(curl_fetch "${GITHUB_API_URL}/repos/${REPO}/releases?per_page=100&page=${page}")"; then
      echo "Error: failed to query GitHub releases for ${REPO} from ${GITHUB_API_URL}." >&2
      fallback
      exit 1
    fi
    if ! page_count="$(printf '%s' "$page_json" | json_array_length)"; then
      echo "Error: unexpected response from GitHub releases API for ${REPO}." >&2
      fallback
      exit 1
    fi
    if [ "$page_count" -eq 0 ]; then
      break
    fi
    if ! tag="$(printf '%s' "$page_json" | json_first_stable_layr0_tag)"; then
      echo "Error: failed to parse GitHub releases JSON for ${REPO}." >&2
      fallback
      exit 1
    fi
    if [ -n "$tag" ]; then
      normalize_version "$tag"
      return 0
    fi
    page=$((page + 1))
  done

  echo "Error: could not find a stable layr0-v* release on ${REPO}." >&2
  fallback
  exit 1
}

VERSION="$(resolve_latest_version)"
RELEASE_TAG="layr0-v${VERSION}"
ARCHIVE="layr0-${VERSION}-${TARGET}.tar.gz"
BASE_URL="${LAYR0_RELEASE_BASE_URL:-${REPO_URL}/releases/download/${RELEASE_TAG}}"
BASE_URL="${BASE_URL%/}"
validate_url_scheme "$BASE_URL"
ASSET_URL="${BASE_URL}/${ARCHIVE}"
CHECKSUM_URL="${BASE_URL}/${ARCHIVE}.sha256"

if [ "$MODE" = "print-release" ]; then
  printf 'RELEASE_TAG=%s\nVERSION=%s\nTARGET=%s\nARCHIVE=%s\nASSET_URL=%s\nCHECKSUM_URL=%s\n' \
    "$RELEASE_TAG" "$VERSION" "$TARGET" "$ARCHIVE" "$ASSET_URL" "$CHECKSUM_URL"
  exit 0
fi

# Verify required tools BEFORE downloading any release artifact.
require_cmd curl
require_cmd tar

if command -v sha256sum >/dev/null 2>&1; then
  SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA_TOOL="shasum"
else
  echo "Error: neither sha256sum nor shasum found; refusing to install unverified binary." >&2
  fallback
  exit 1
fi

WORK_DIR="$(mktemp -d)"
install_tmp=""
cleanup() {
  [ -n "$install_tmp" ] && rm -f "$install_tmp"
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

echo "Downloading layr0 ${VERSION} (${TARGET})..." >&2
if ! curl_fetch "$ASSET_URL" -o "${WORK_DIR}/${ARCHIVE}"; then
  echo "Error: failed to download release archive ${ASSET_URL}." >&2
  fallback
  exit 1
fi
if ! curl_fetch "$CHECKSUM_URL" -o "${WORK_DIR}/${ARCHIVE}.sha256"; then
  echo "Error: failed to download SHA-256 checksum ${CHECKSUM_URL}." >&2
  fallback
  exit 1
fi

echo "Verifying SHA-256 checksum..." >&2
checksum_line="$(awk 'NF { print; exit }' "${WORK_DIR}/${ARCHIVE}.sha256")"
expected_sha="$(printf '%s\n' "$checksum_line" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
expected_name="$(printf '%s\n' "$checksum_line" | awk '{print $2}')"

case "$expected_sha" in
  *[!0-9a-f]*|"")
    echo "Error: malformed SHA-256 checksum file (expected 64 lowercase hex characters)." >&2
    exit 1
    ;;
esac
if [ "${#expected_sha}" -ne 64 ]; then
  echo "Error: malformed SHA-256 digest length (${#expected_sha}, expected 64)." >&2
  exit 1
fi

if [ -n "$expected_name" ]; then
  expected_name="${expected_name#\*}"
  expected_name="${expected_name#./}"
  if [ "$expected_name" != "$ARCHIVE" ]; then
    echo "Error: SHA-256 checksum filename mismatch (expected ${ARCHIVE}, got ${expected_name}); refusing to install." >&2
    exit 1
  fi
fi

if [ "$SHA_TOOL" = "sha256sum" ]; then
  actual_sha="$(sha256sum "${WORK_DIR}/${ARCHIVE}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
else
  actual_sha="$(shasum -a 256 "${WORK_DIR}/${ARCHIVE}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
fi

if [ "$actual_sha" != "$expected_sha" ]; then
  echo "Error: SHA-256 mismatch for ${ARCHIVE} (expected ${expected_sha}, got ${actual_sha}); refusing to install." >&2
  exit 1
fi

# Extract only AFTER SHA-256 verification succeeds.
tar -xzf "${WORK_DIR}/${ARCHIVE}" -C "$WORK_DIR"
if [ ! -f "${WORK_DIR}/layr0" ]; then
  echo "Error: archive ${ARCHIVE} did not contain layr0 binary." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
install_tmp="${INSTALL_DIR}/.layr0.tmp.$$"
cp "${WORK_DIR}/layr0" "$install_tmp"
chmod 0755 "$install_tmp"
mv "$install_tmp" "${INSTALL_DIR}/layr0"
install_tmp=""

echo "Installed layr0 ${VERSION} to ${INSTALL_DIR}/layr0" >&2
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH:" >&2
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\"" >&2
    ;;
esac
echo "Next steps:" >&2
echo "  layr0 init --scid-path" >&2
echo "  layr0 publish" >&2
echo "  layr0 agent &" >&2
echo "  layr0 mcp" >&2
