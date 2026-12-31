#!/usr/bin/env sh
# Layr0 single static binary installer (U17 / R26).
# Plain HTTPS GitHub Releases + strict SHA-256 verification. Zero npm, zero `gh` auth.
#
# Usage:
#   curl -fsSL https://layr0.dev/install.sh | sh
#   curl -fsSL https://layr0.dev/install.sh | sh -s -- --version 0.5.0
#
# Options:
#   --version <ver>            Pin a specific version (e.g. 0.5.0, v0.5.0, or layr0-v0.5.0)
#   --install-dir <dir>        Override installation directory (default: ~/.local/bin)
#   --print-env-resolution     Print resolved INSTALL_DIR and GITHUB_API_URL and exit
#   --print-release-resolution Print resolved release metadata and asset URLs and exit
#   -h, --help                 Show this help message
#
# Environment seams:
#   LAYR0_INSTALL_DIR          Destination bin dir (default: ~/.local/bin)
#   PROOFNET_INSTALL_DIR       Deprecated alias (honored if LAYR0_INSTALL_DIR unset; fails closed if both set and differ)
#   LAYR0_VERSION              Pin a specific version (e.g. 0.5.0); overridden by --version
#   LAYR0_RELEASE_BASE_URL     Override release asset base URL (offline/smoke test seam)
#   LAYR0_LATEST_RELEASE_URL   Override latest-release redirect URL (test seam)
#   GITHUB_API_URL             Override GitHub API base URL (default: https://api.github.com)

set -eu

REPO="ghstparticle/layr0-core"
REPO_URL="https://github.com/${REPO}"
LATEST_RELEASE_URL_EXPLICIT="${LAYR0_LATEST_RELEASE_URL:+1}"
LATEST_RELEASE_URL="${LAYR0_LATEST_RELEASE_URL:-${REPO_URL}/releases/latest}"
GITHUB_API_URL_EXPLICIT="${GITHUB_API_URL:+1}"
GITHUB_API_URL="${GITHUB_API_URL:-https://api.github.com}"
GITHUB_API_URL="${GITHUB_API_URL%/}"
[ "$GITHUB_API_URL" != "https://api.github.com" ] || GITHUB_API_URL_EXPLICIT=""

MODE="install"
CLI_VERSION=""
CLI_INSTALL_DIR=""

usage() {
  cat >&2 <<EOF
Usage: install.sh [OPTIONS]

Install the single static \`layr0\` binary from ${REPO_URL} with SHA-256 verification.

Options:
  --version <ver>            Pin a release version (e.g. 0.5.0)
  --install-dir <dir>        Destination bin directory (default: ~/.local/bin)
  --print-env-resolution     Print resolved INSTALL_DIR and GITHUB_API_URL and exit
  --print-release-resolution Print resolved release tag, target, and URLs and exit
  -h, --help                 Show this help message

Environment variables:
  LAYR0_INSTALL_DIR          Destination bin dir (default: ~/.local/bin)
  LAYR0_VERSION              Pin release version (overridden by --version)
  LAYR0_RELEASE_BASE_URL     Override release asset base URL (https:// or loopback http://)
  LAYR0_LATEST_RELEASE_URL   Override latest-release redirect URL (https:// or loopback http://)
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
  curl -fsSL https://layr0.dev/install.sh -o install.sh
  # inspect install.sh, then run: sh install.sh --version 0.5.0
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
    *\\*|*[[:space:]]*)
      echo "Error: refusing malformed URL: $1" >&2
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

extract_url_host() {
  host_part="$1"
  host_part="${host_part#*://}"
  host_part="${host_part%%/*}"
  host_part="${host_part%%\?*}"
  host_part="${host_part%%#*}"
  case "$host_part" in
    \[*\]:*)
      host_part="${host_part%\]:*}]"
      ;;
    \[*\])
      ;;
    *:*)
      host_part="${host_part%%:*}"
      ;;
  esac
  printf '%s\n' "$host_part" | tr '[:upper:]' '[:lower:]'
}

is_loopback_host() {
  case "$1" in
    127.0.0.1|localhost|\[::1\])
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

is_allowed_github_download_host() {
  case "$1" in
    github.com|objects.githubusercontent.com|release-assets.githubusercontent.com|github-releases.githubusercontent.com)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

extract_location_header() {
  awk '
    {
      line = $0
      sub(/\r$/, "", line)
      lower = tolower(line)
      if (substr(lower, 1, 9) == "location:") {
        count++
        val = substr(line, 10)
        sub(/^[[:space:]]+/, "", val)
        sub(/[[:space:]]+$/, "", val)
        loc = val
      }
    }
    END {
      if (count > 1) {
        exit 2
      }
      if (loc != "") print loc
    }
  ' "$1"
}

validate_redirect_target() {
  origin_url="$1"
  next_url="$2"

  if ! (validate_url_scheme "$next_url"); then
    return 1
  fi

  case "$origin_url" in
    https://*)
      case "$next_url" in
        https://*) ;;
        *)
          echo "Error: refusing non-HTTPS redirect from ${origin_url} to ${next_url}" >&2
          return 1
          ;;
      esac
      ;;
  esac

  orig_host="$(extract_url_host "$origin_url")"
  next_host="$(extract_url_host "$next_url")"

  if [ "$orig_host" = "github.com" ]; then
    case "$next_url" in
      https://*) ;;
      *)
        echo "Error: refusing non-HTTPS GitHub redirect: ${next_url}" >&2
        return 1
        ;;
    esac
    next_authority="${next_url#https://}"
    next_authority="${next_authority%%/*}"
    next_authority="${next_authority%%\?*}"
    next_authority="${next_authority%%#*}"
    case "$next_authority" in
      *:443) ;;
      *:*)
        echo "Error: refusing GitHub redirect to non-standard port: ${next_url}" >&2
        return 1
        ;;
    esac
    if ! is_allowed_github_download_host "$next_host"; then
      echo "Error: refusing redirect off github.com / githubusercontent.com to '${next_host}': ${next_url}" >&2
      return 1
    fi
    return 0
  fi

  if is_loopback_host "$orig_host"; then
    if [ "$next_host" = "$orig_host" ]; then
      return 0
    fi
    case "$next_url" in
      https://*)
        if is_allowed_github_download_host "$next_host"; then
          return 0
        fi
        ;;
    esac
    echo "Error: refusing redirect to untrusted host '${next_host}': ${next_url}" >&2
    return 1
  fi

  if [ "$next_host" != "$orig_host" ]; then
    echo "Error: refusing cross-host redirect from '${orig_host}' to '${next_host}': ${next_url}" >&2
    return 1
  fi
  return 0
}

curl_request_once() {
  req_url="$1"
  req_hdr="$2"
  req_dest="$3"
  case "$req_url" in
    https://*)
      curl --proto '=https' --tlsv1.2 --max-redirs 0 -sS -D "$req_hdr" -o "$req_dest" -w '%{http_code}' "$req_url"
      ;;
    *)
      curl --max-redirs 0 -sS -D "$req_hdr" -o "$req_dest" -w '%{http_code}' "$req_url"
      ;;
  esac
}

curl_fetch_to_file() {
  origin_url="$1"
  dest_file="$2"
  validate_url_scheme "$origin_url"

  current_url="$origin_url"
  hops=0
  hdr_file="$(mktemp)"

  while [ "$hops" -le 5 ]; do
    if ! http_code="$(curl_request_once "$current_url" "$hdr_file" "$dest_file")"; then
      rm -f "$hdr_file"
      return 1
    fi
    case "$http_code" in
      200)
        rm -f "$hdr_file"
        return 0
        ;;
      301|302|303|307|308)
        hops=$((hops + 1))
        if [ "$hops" -gt 5 ]; then
          echo "Error: too many redirects while fetching ${origin_url}." >&2
          rm -f "$hdr_file"
          return 1
        fi
        loc_rc=0
        if next_url="$(extract_location_header "$hdr_file")"; then
          :
        else
          loc_rc=$?
        fi
        if [ "$loc_rc" -eq 2 ]; then
          echo "Error: refusing redirect with duplicate Location headers from ${current_url}." >&2
          rm -f "$hdr_file"
          return 1
        fi
        if [ "$loc_rc" -ne 0 ] || [ -z "$next_url" ]; then
          echo "Error: redirect missing Location header from ${current_url}." >&2
          rm -f "$hdr_file"
          return 1
        fi
        if ! validate_redirect_target "$origin_url" "$next_url"; then
          rm -f "$hdr_file"
          return 1
        fi
        current_url="$next_url"
        ;;
      *)
        rm -f "$hdr_file"
        return 1
        ;;
    esac
  done

  rm -f "$hdr_file"
  return 1
}

curl_fetch() {
  fetch_url="$1"
  body_file="$(mktemp)"
  if ! curl_fetch_to_file "$fetch_url" "$body_file"; then
    rm -f "$body_file"
    return 1
  fi
  cat "$body_file"
  rm -f "$body_file"
}

is_valid_ascii_version_chars() {
  (
    LC_ALL=C
    export LC_ALL
    case "$1" in
      ""|*/*|*\?*|*#*|*..*|*[!0-9A-Za-z._+-]*)
        exit 1
        ;;
      *)
        exit 0
        ;;
    esac
  )
}

normalize_version() {
  norm_ver="$1"
  norm_ver="${norm_ver#layr0-v}"
  norm_ver="${norm_ver#v}"
  if ! is_valid_ascii_version_chars "$norm_ver"; then
    echo "Error: invalid version string: '$1'" >&2
    exit 1
  fi
  if ! (
    LC_ALL=C
    export LC_ALL
    case "$norm_ver" in
      [0-9]*) exit 0 ;;
      *)      exit 1 ;;
    esac
  ); then
    echo "Error: version must start with a digit: '$1'" >&2
    exit 1
  fi
  printf '%s\n' "$norm_ver"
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

# Resolve latest stable layr0-v* / v* tag via plain HTTPS web redirect
# (zero api.github.com calls, immune to unauthenticated 60 req/hr IP rate limits).
# Exit codes:
#   0 -> resolved version printed to stdout
#   1 -> redirect did not yield a layr0-v*/v* tag (caller may fall back to GITHUB_API_URL)
#   2 -> security/validation failure (caller must fail closed immediately)
resolve_latest_version_via_redirect() {
  hdr_file="$(mktemp)"
  if ! http_code="$(curl_request_once "$LATEST_RELEASE_URL" "$hdr_file" /dev/null)"; then
    rm -f "$hdr_file"
    return 1
  fi

  case "$http_code" in
    301|302|303|307|308) ;;
    *)
      rm -f "$hdr_file"
      return 1
      ;;
  esac

  loc_rc=0
  if location="$(extract_location_header "$hdr_file")"; then
    :
  else
    loc_rc=$?
  fi
  rm -f "$hdr_file"
  if [ "$loc_rc" -eq 2 ]; then
    echo "Error: refusing redirect with duplicate Location headers from ${LATEST_RELEASE_URL}." >&2
    return 2
  fi
  if [ "$loc_rc" -ne 0 ] || [ -z "$location" ]; then
    echo "Error: release redirect from ${LATEST_RELEASE_URL} is missing a Location header." >&2
    return 2
  fi

  case "$location" in
    *@*|*\\*|*[[:space:]]*)
      echo "Error: refusing unsafe release redirect Location: ${location}" >&2
      return 2
      ;;
    https://*) ;;
    *)
      echo "Error: refusing non-HTTPS release redirect: ${location}" >&2
      return 2
      ;;
  esac

  loc_host="$(extract_url_host "$location")"
  if [ "$loc_host" != "github.com" ]; then
    echo "Error: refusing release redirect to unexpected host '${loc_host}': ${location}" >&2
    return 2
  fi

  if [ "$location" = "https://github.com/${REPO}/releases" ]; then
    return 1
  fi

  expected_tag_prefix="https://github.com/${REPO}/releases/tag/"
  case "$location" in
    "${expected_tag_prefix}"*)
      tag="${location#"$expected_tag_prefix"}"
      if ! is_valid_ascii_version_chars "$tag"; then
        echo "Error: refusing malformed release tag in redirect: ${location}" >&2
        return 2
      fi
      case "$tag" in
        layr0-v*|v[0-9]*)
          if norm_tag="$(normalize_version "$tag")"; then
            printf '%s\n' "$norm_tag"
            return 0
          fi
          return 2
          ;;
        *)
          # Valid tag for another package in this repo (e.g. mcp-v*, py-v*); fall back to API.
          return 1
          ;;
      esac
      ;;
    *)
      echo "Error: refusing unexpected release redirect target: ${location}" >&2
      return 2
      ;;
  esac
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

  if [ -n "$LATEST_RELEASE_URL_EXPLICIT" ] || [ -z "$GITHUB_API_URL_EXPLICIT" ]; then
    validate_url_scheme "$LATEST_RELEASE_URL"
    redirect_rc=0
    if redirect_ver="$(resolve_latest_version_via_redirect)"; then
      printf '%s\n' "$redirect_ver"
      return 0
    else
      redirect_rc=$?
    fi
    if [ "$redirect_rc" -eq 2 ]; then
      exit 1
    fi
  fi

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
if ! curl_fetch_to_file "$ASSET_URL" "${WORK_DIR}/${ARCHIVE}"; then
  echo "Error: failed to download release archive ${ASSET_URL}." >&2
  fallback
  exit 1
fi
if ! curl_fetch_to_file "$CHECKSUM_URL" "${WORK_DIR}/${ARCHIVE}.sha256"; then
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
