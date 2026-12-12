#!/usr/bin/env bash
set -euo pipefail

REPO="ghstparticle/layr0-core"
# Env seams — precedence: a PRE-EXISTING export always wins; the :- defaults
# apply only when unset. LAYR0_INSTALL_DIR > PROOFNET_INSTALL_DIR (legacy name,
# still honored) > ~/.local/bin. GITHUB_API_URL is respected if exported (GH
# Actions runners pre-set it — same value as our default; also the test seam).
# Pinned by mcp/tests/install_env_test.sh via --print-env-resolution.
INSTALL_DIR="${LAYR0_INSTALL_DIR:-${PROOFNET_INSTALL_DIR:-$HOME/.local/bin}}"
GITHUB_API_URL="${GITHUB_API_URL:-https://api.github.com}"

# Test-mode entrypoint: print resolved env seams and exit (no network).
if [ "${1:-}" = "--print-env-resolution" ]; then
  echo "INSTALL_DIR=$INSTALL_DIR GITHUB_API_URL=$GITHUB_API_URL"
  exit 0
fi

fallback() {
  cat >&2 <<EOF

No prebuilt layr0-mcp release could be installed.

Fallback build from source:
  cargo install --git https://github.com/ghstparticle/layr0-core layr0-mcp --force
EOF
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: required command not found: $1" >&2
    exit 1
  fi
}

# Detect platform
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  linux-x86_64)   TARGET="x86_64-unknown-linux-gnu" ;;
  linux-aarch64)  TARGET="aarch64-unknown-linux-gnu" ;;
  darwin-arm64)   TARGET="aarch64-apple-darwin" ;;
  darwin-x86_64)  TARGET="x86_64-apple-darwin" ;;
  *) echo "Unsupported platform: ${OS}-${ARCH}" >&2; exit 1 ;;
esac

require_cmd curl
require_cmd tar

if command -v jq >/dev/null 2>&1; then
  JSON_PARSER="jq"
elif command -v python3 >/dev/null 2>&1; then
  JSON_PARSER="python3"
else
  echo "Error: either jq or python3 is required to parse GitHub releases safely." >&2
  exit 1
fi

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

json_first_stable_mcp_tag() {
  if [ "$JSON_PARSER" = "jq" ]; then
    jq -er '[.[] | select(
      (.draft == false) and
      (.prerelease == false) and
      ((.tag_name // "") | startswith("mcp-v"))
    )][0].tag_name // ""'
  else
    python3 -c 'import json, sys
data = json.load(sys.stdin)
if not isinstance(data, list):
    raise SystemExit("expected release array")
print(next((
    item.get("tag_name", "") for item in data
    if not item.get("draft", False)
    and not item.get("prerelease", False)
    and item.get("tag_name", "").startswith("mcp-v")
), ""))'
  fi
}

resolve_latest_mcp_release() {
  local page=1 page_json page_count release_tag

  while [ "$page" -le 100 ]; do
    if ! page_json="$(curl -fsSL "${GITHUB_API_URL}/repos/${REPO}/releases?per_page=100&page=${page}" 2>/dev/null)"; then
      return 1
    fi
    if ! page_count="$(printf '%s' "$page_json" | json_array_length)"; then
      return 1
    fi
    [ "$page_count" -gt 0 ] || return 2
    if ! release_tag="$(printf '%s' "$page_json" | json_first_stable_mcp_tag)"; then
      return 1
    fi
    if [ -n "$release_tag" ]; then
      printf '%s\n' "$release_tag"
      return 0
    fi
    page=$((page + 1))
  done

  return 2
}

if ! RELEASE_TAG="$(resolve_latest_mcp_release)"; then
  echo "Error: could not resolve a stable public mcp-v* release for ${REPO}." >&2
  fallback
  exit 1
fi

VERSION="${RELEASE_TAG#mcp-v}"
if [ -z "$VERSION" ] || [ "$VERSION" = "$RELEASE_TAG" ]; then
  echo "Error: resolved release tag is malformed: ${RELEASE_TAG}." >&2
  fallback
  exit 1
fi

ARCHIVE="layr0-mcp-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${RELEASE_TAG}"
ASSET_URL="${BASE_URL}/${ARCHIVE}"

# Offline-test entrypoint: resolve the paginated release feed and print the
# exact tag/version/artifact contract, but do not download or install it.
if [ "${1:-}" = "--print-release-resolution" ]; then
  printf 'RELEASE_TAG=%s\nVERSION=%s\nARCHIVE=%s\nBASE_URL=%s\nASSET_URL=%s\n' \
    "$RELEASE_TAG" "$VERSION" "$ARCHIVE" "$BASE_URL" "$ASSET_URL"
  exit 0
fi

echo "Installing layr0-mcp ${VERSION} for ${TARGET}..."

# Download binary + checksum
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

curl -fL "$ASSET_URL" -o "${TMPDIR}/${ARCHIVE}" || {
  echo "Error: release asset not found: ${ARCHIVE}" >&2
  fallback
  exit 1
}
curl -fL "${BASE_URL}/${ARCHIVE}.sha256" -o "${TMPDIR}/${ARCHIVE}.sha256" || {
  echo "Error: checksum asset not found: ${ARCHIVE}.sha256" >&2
  fallback
  exit 1
}

# Verify checksum
cd "$TMPDIR"
if command -v sha256sum &>/dev/null; then
  sha256sum -c "${ARCHIVE}.sha256"
elif command -v shasum &>/dev/null; then
  shasum -a 256 -c "${ARCHIVE}.sha256"
else
  echo "Error: no sha256sum or shasum found; cannot verify checksum" >&2
  exit 1
fi

# Extract and install
tar xzf "$ARCHIVE"
mkdir -p "$INSTALL_DIR"
mv layr0-mcp "$INSTALL_DIR/"
chmod +x "$INSTALL_DIR/layr0-mcp"

echo "Installed to ${INSTALL_DIR}/layr0-mcp"

# Check PATH
if ! echo "$PATH" | tr ':' '\n' | grep -qx "$INSTALL_DIR"; then
  echo ""
  echo "Note: ${INSTALL_DIR} is not in your PATH. Add it:"
  echo "  echo 'export PATH=\"${INSTALL_DIR}:\$PATH\"' >> ~/.zshrc"
fi

echo ""
echo "Next: layr0-mcp init"
