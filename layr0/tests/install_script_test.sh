#!/usr/bin/env bash
# install_script_test.sh — comprehensive offline test suite for layr0/install.sh.
# Exercises URL construction, platform mapping (Apple Silicon / Intel macOS / Linux
# x86_64 & arm64), --version / LAYR0_VERSION / LAYR0_INSTALL_DIR handling, paginated
# GitHub release lookup, missing tool fail-closed checks (curl, sha256sum/shasum),
# strict SHA-256 digest & filename verification, and clean fallback messages.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="$HERE/../install.sh"

PASS=0
FAIL=0
ok()  { printf '  PASS %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf '  FAIL %s\n' "$*"; FAIL=$((FAIL + 1)); }

WORK="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

# 1. Static hygiene checks on layr0/install.sh
if ! grep -En '(^|[[:space:];|&])gh[[:space:]]' "$INSTALL_SH" >/dev/null; then
  ok "install.sh has zero gh CLI invocations"
else
  bad "install.sh must not invoke gh CLI"
fi

if ! grep -F "multimail-dev" "$INSTALL_SH" >/dev/null; then
  ok "install.sh has zero multimail-dev leftovers"
else
  bad "install.sh contains stale multimail-dev reference"
fi

if sh -n "$INSTALL_SH" && bash -n "$INSTALL_SH"; then
  ok "install.sh passes both sh -n and bash -n"
else
  bad "install.sh failed syntax check"
fi

# 2. --print-env-resolution and R20 fail-closed env conflict checks
env_default="$(env -u LAYR0_INSTALL_DIR -u PROOFNET_INSTALL_DIR -u GITHUB_API_URL HOME="/tmp/fake-home" sh "$INSTALL_SH" --print-env-resolution)"
if [ "$env_default" = "INSTALL_DIR=/tmp/fake-home/.local/bin GITHUB_API_URL=https://api.github.com" ]; then
  ok "default INSTALL_DIR and GITHUB_API_URL resolve cleanly"
else
  bad "unexpected default env resolution: [$env_default]"
fi

env_override="$(env -u PROOFNET_INSTALL_DIR LAYR0_INSTALL_DIR="/opt/layr0/bin" GITHUB_API_URL="https://ghe.example.test/" sh "$INSTALL_SH" --print-env-resolution)"
if [ "$env_override" = "INSTALL_DIR=/opt/layr0/bin GITHUB_API_URL=https://ghe.example.test" ]; then
  ok "LAYR0_INSTALL_DIR override and trailing-slash trimming work"
else
  bad "unexpected override env resolution: [$env_override]"
fi

env_cli_dir="$(env -u LAYR0_INSTALL_DIR -u PROOFNET_INSTALL_DIR sh "$INSTALL_SH" --install-dir /custom/bin --print-env-resolution)"
if [ "$env_cli_dir" = "INSTALL_DIR=/custom/bin GITHUB_API_URL=https://api.github.com" ]; then
  ok "--install-dir CLI override works"
else
  bad "unexpected --install-dir resolution: [$env_cli_dir]"
fi

legacy_err=""
legacy_out="$(env -u LAYR0_INSTALL_DIR PROOFNET_INSTALL_DIR="/opt/legacy" sh "$INSTALL_SH" --print-env-resolution 2>"$WORK/legacy.err")"
legacy_err="$(cat "$WORK/legacy.err")"
if [ "$legacy_out" = "INSTALL_DIR=/opt/legacy GITHUB_API_URL=https://api.github.com" ] &&
   printf '%s' "$legacy_err" | grep -q "PROOFNET_INSTALL_DIR is deprecated"; then
  ok "legacy PROOFNET_INSTALL_DIR works with deprecation warning"
else
  bad "legacy PROOFNET_INSTALL_DIR behavior unexpected: out=[$legacy_out] err=[$legacy_err]"
fi

conflict_out="$(LAYR0_INSTALL_DIR="/opt/a" PROOFNET_INSTALL_DIR="/opt/b" sh "$INSTALL_SH" --print-env-resolution 2>&1)"
conflict_rc=$?
if [ "$conflict_rc" -ne 0 ] && printf '%s' "$conflict_out" | grep -q "different values"; then
  ok "conflicting LAYR0_INSTALL_DIR and PROOFNET_INSTALL_DIR fail closed"
else
  bad "conflicting install dirs should fail closed: rc=$conflict_rc out=[$conflict_out]"
fi

# 3. Platform target & URL construction via mocked uname
MOCK_UNAME_DIR="$WORK/mock-uname"
mkdir -p "$MOCK_UNAME_DIR"
cat > "$MOCK_UNAME_DIR/uname" <<'EOF'
#!/usr/bin/env sh
case "${1:-}" in
  -s) printf '%s\n' "$FAKE_UNAME_S" ;;
  -m) printf '%s\n' "$FAKE_UNAME_M" ;;
  *)  printf '%s %s\n' "$FAKE_UNAME_S" "$FAKE_UNAME_M" ;;
esac
EOF
chmod +x "$MOCK_UNAME_DIR/uname"

check_platform_url() {
  local label="$1" fake_s="$2" fake_m="$3" want_target="$4" ver_arg="$5"
  local got expected
  got="$(
    PATH="$MOCK_UNAME_DIR:$PATH" \
    FAKE_UNAME_S="$fake_s" \
    FAKE_UNAME_M="$fake_m" \
    env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL \
    sh "$INSTALL_SH" --version "$ver_arg" --print-release-resolution
  )"
  expected="RELEASE_TAG=layr0-v0.2.3
VERSION=0.2.3
TARGET=${want_target}
ARCHIVE=layr0-0.2.3-${want_target}.tar.gz
ASSET_URL=https://github.com/ghstparticle/layr0-core/releases/download/layr0-v0.2.3/layr0-0.2.3-${want_target}.tar.gz
CHECKSUM_URL=https://github.com/ghstparticle/layr0-core/releases/download/layr0-v0.2.3/layr0-0.2.3-${want_target}.tar.gz.sha256"
  if [ "$got" = "$expected" ]; then
    ok "$label"
  else
    bad "$label: got=[$got]"
  fi
}

check_platform_url "Apple Silicon macOS resolves universal-apple-darwin + --version 0.2.3" "Darwin" "arm64" "universal-apple-darwin" "0.2.3"
check_platform_url "Intel macOS resolves universal-apple-darwin + --version v0.2.3" "Darwin" "x86_64" "universal-apple-darwin" "v0.2.3"
check_platform_url "Linux x86_64 resolves x86_64-unknown-linux-musl + --version layr0-v0.2.3" "Linux" "x86_64" "x86_64-unknown-linux-musl" "layr0-v0.2.3"
check_platform_url "Linux aarch64 resolves aarch64-unknown-linux-musl" "Linux" "aarch64" "aarch64-unknown-linux-musl" "0.2.3"

# Unsupported platform fails closed with fallback pointing to ghstparticle/layr0-core
unsup_out="$(
  PATH="$MOCK_UNAME_DIR:$PATH" \
  FAKE_UNAME_S="FreeBSD" \
  FAKE_UNAME_M="amd64" \
  sh "$INSTALL_SH" --version 0.1.0 --print-release-resolution 2>&1
)"
unsup_rc=$?
if [ "$unsup_rc" -ne 0 ] && printf '%s' "$unsup_out" | grep -q "https://github.com/ghstparticle/layr0-core"; then
  ok "unsupported platform fails closed with ghstparticle/layr0-core fallback"
else
  bad "unsupported platform handling unexpected: rc=$unsup_rc out=[$unsup_out]"
fi

# Malformed --version, unknown flag, and non-loopback http:// fail closed
bad_ver_out="$(sh "$INSTALL_SH" --version "../evil" --print-release-resolution 2>&1)"
bad_ver_rc=$?
if [ "$bad_ver_rc" -ne 0 ] && printf '%s' "$bad_ver_out" | grep -q "invalid version"; then
  ok "path-traversal --version rejected fail-closed"
else
  bad "malformed --version should fail closed: rc=$bad_ver_rc out=[$bad_ver_out]"
fi

unknown_flag_out="$(sh "$INSTALL_SH" --bogus-flag 2>&1)"
unknown_flag_rc=$?
if [ "$unknown_flag_rc" -ne 0 ] && printf '%s' "$unknown_flag_out" | grep -q "unknown argument"; then
  ok "unknown CLI flag fails closed"
else
  bad "unknown CLI flag should fail closed: rc=$unknown_flag_rc out=[$unknown_flag_out]"
fi

http_remote_out="$(LAYR0_VERSION=0.1.0 LAYR0_RELEASE_BASE_URL="http://evil.example/releases" sh "$INSTALL_SH" --print-release-resolution 2>&1)"
http_remote_rc=$?
if [ "$http_remote_rc" -ne 0 ] && printf '%s' "$http_remote_out" | grep -q "refusing non-HTTPS URL"; then
  ok "remote plaintext http:// release base URL rejected fail-closed"
else
  bad "remote plaintext http:// should fail closed: rc=$http_remote_rc out=[$http_remote_out]"
fi

cred_url_out="$(LAYR0_VERSION=0.1.0 LAYR0_RELEASE_BASE_URL="http://localhost:80@evil.example/releases" sh "$INSTALL_SH" --print-release-resolution 2>&1)"
cred_url_rc=$?
if [ "$cred_url_rc" -ne 0 ] && printf '%s' "$cred_url_out" | grep -q "embedded credentials"; then
  ok "URL with embedded credentials rejected fail-closed"
else
  bad "embedded-credentials URL should fail closed: rc=$cred_url_rc out=[$cred_url_out]"
fi

# 4. Local HTTP fixture server for paginated GitHub releases + real archive & checksum tests
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "${OS}-${ARCH}" in
  linux-x86_64)              HOST_TARGET="x86_64-unknown-linux-musl" ;;
  linux-aarch64|linux-arm64) HOST_TARGET="aarch64-unknown-linux-musl" ;;
  darwin-arm64|darwin-x86_64) HOST_TARGET="universal-apple-darwin" ;;
  *) echo "unsupported test host ${OS}-${ARCH}" >&2; exit 2 ;;
esac

VERSION="0.1.0"
ARCHIVE="layr0-${VERSION}-${HOST_TARGET}.tar.gz"
SERVE="$WORK/serve"
mkdir -p "$SERVE/good" "$SERVE/bad-sha" "$SERVE/bad-name" "$WORK/stage"

cat > "$WORK/stage/layr0" <<'EOF'
#!/usr/bin/env sh
echo "layr0 0.1.0 (fixture)"
EOF
chmod 0755 "$WORK/stage/layr0"
tar -C "$WORK/stage" -czf "$SERVE/good/$ARCHIVE" layr0

if command -v sha256sum >/dev/null 2>&1; then
  GOOD_SHA="$(sha256sum "$SERVE/good/$ARCHIVE" | awk '{print $1}')"
else
  GOOD_SHA="$(shasum -a 256 "$SERVE/good/$ARCHIVE" | awk '{print $1}')"
fi

printf '%s  %s\n' "$GOOD_SHA" "$ARCHIVE" > "$SERVE/good/${ARCHIVE}.sha256"

cp "$SERVE/good/$ARCHIVE" "$SERVE/bad-sha/$ARCHIVE"
printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$ARCHIVE" > "$SERVE/bad-sha/${ARCHIVE}.sha256"

cp "$SERVE/good/$ARCHIVE" "$SERVE/bad-name/$ARCHIVE"
printf '%s  layr0-0.1.0-wrong-target.tar.gz\n' "$GOOD_SHA" > "$SERVE/bad-name/${ARCHIVE}.sha256"

PORT_FILE="$WORK/http.port"
API_LOG="$WORK/api-hits.log"
: > "$API_LOG"
python3 - "$SERVE" "$PORT_FILE" "$API_LOG" <<'PY' &
import http.server, json, os, socketserver, sys
from urllib.parse import urlparse, parse_qs

serve_root = sys.argv[1]
port_file = sys.argv[2]
api_log = sys.argv[3]

class FixtureHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=serve_root, **kwargs)

    def log_message(self, fmt, *args):
        pass

    def send_redirect(self, location, status=302):
        self.send_response(status)
        if location is not None:
            self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        page = qs.get("page", ["1"])[0]

        redirect_routes = {
            "/latest-ok": "https://github.com/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-v-tag": "https://github.com/ghstparticle/layr0-core/releases/tag/v0.5.0",
            "/latest-other-pkg": "https://github.com/ghstparticle/layr0-core/releases/tag/mcp-v0.4.1",
            "/latest-no-releases": "https://github.com/ghstparticle/layr0-core/releases",
            "/latest-evil-host": "https://evil.example/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-lookalike-host": "https://github.com.evil.example/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-wrong-repo": "https://github.com/attacker/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-http": "http://github.com/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-creds": "https://github.com@evil.example/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-bad-tag-traversal": "https://github.com/ghstparticle/layr0-core/releases/tag/layr0-v../evil",
            "/latest-bad-tag-slash": "https://github.com/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0/extra",
            "/latest-bad-tag-alpha": "https://github.com/ghstparticle/layr0-core/releases/tag/layr0-vabc",
            "/latest-bad-port": "https://github.com:444/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-bad-query": "https://github.com?q/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-bad-frag": "https://github.com#f/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0",
            "/latest-empty-location": None,
        }
        if parsed.path in redirect_routes:
            self.send_redirect(redirect_routes[parsed.path])
            return

        if parsed.path == "/latest-non-ascii":
            # Send raw UTF-8 é in Location header to test LC_ALL=C ASCII tag enforcement.
            raw = (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: https://github.com/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0-\xc3\xa9\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n"
            )
            self.wfile.write(raw)
            return

        if parsed.path == "/latest-dup-location":
            self.send_response(302)
            self.send_header("Location", "https://evil.example/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0")
            self.send_header("Location", "https://github.com/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if parsed.path.startswith("/asset-dup-location/"):
            rel = parsed.path[len("/asset-dup-location/"):]
            self.send_response(302)
            self.send_header("Location", "https://evil.example/layr0.tar.gz")
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/good/{rel}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if parsed.path.startswith("/asset-evil-redirect/"):
            self.send_redirect("https://evil.example/layr0-0.1.0.tar.gz")
            return
        if parsed.path.startswith("/asset-good-redirect/"):
            rel = parsed.path[len("/asset-good-redirect/"):]
            self.send_redirect(f"http://127.0.0.1:{self.server.server_address[1]}/good/{rel}")
            return

        if parsed.path == "/trap-api/repos/ghstparticle/layr0-core/releases":
            with open(api_log, "a") as f:
                f.write(self.path + "\n")
            self.send_response(403)
            self.end_headers()
            return

        if parsed.path == "/paginated/repos/ghstparticle/layr0-core/releases":
            with open(api_log, "a") as f:
                f.write(self.path + "\n")
            if page == "1":
                payload = [
                    {"tag_name": "mcp-v0.4.1", "draft": False, "prerelease": False},
                    {"tag_name": "layr0-v9.9.9", "draft": True, "prerelease": False},
                    {"tag_name": "layr0-v9.9.8-rc1", "draft": False, "prerelease": True},
                ]
            elif page == "2":
                payload = [
                    {"tag_name": "py-v0.1.0", "draft": False, "prerelease": False},
                    {"tag_name": "layr0-v0.1.0", "draft": False, "prerelease": False},
                ]
            else:
                payload = []
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path == "/empty/repos/ghstparticle/layr0-core/releases":
            body = b"[]"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

with socketserver.TCPServer(("127.0.0.1", 0), FixtureHandler) as httpd:
    with open(port_file, "w") as f:
        f.write(str(httpd.server_address[1]))
    httpd.serve_forever()
PY
SERVER_PID=$!

for _ in $(seq 1 50); do
  [ -s "$PORT_FILE" ] && break
  sleep 0.1
done
PORT="$(cat "$PORT_FILE")"
if [ -z "$PORT" ]; then
  echo "FATAL: fixture HTTP server failed to start" >&2
  exit 1
fi

# 4a. Redirect-based latest-release resolution parses layr0-v0.5.0 with ZERO API calls (and no jq/python3 needed)
NO_JSON_BIN="$WORK/bin-no-json"
mkdir -p "$NO_JSON_BIN"
for tool in sh uname tr curl mktemp rm awk cat printf; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    ln -sf "$p" "$NO_JSON_BIN/$tool"
  fi
done

: > "$API_LOG"
redir_ok_out="$(
  env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL \
  PATH="$NO_JSON_BIN" \
  LAYR0_LATEST_RELEASE_URL="http://127.0.0.1:${PORT}/latest-ok" \
  GITHUB_API_URL="http://127.0.0.1:${PORT}/trap-api" \
  "$NO_JSON_BIN/sh" "$INSTALL_SH" --print-release-resolution
)"
if printf '%s' "$redir_ok_out" | grep -q '^RELEASE_TAG=layr0-v0.5.0$' &&
   printf '%s' "$redir_ok_out" | grep -q '^VERSION=0.5.0$' &&
   printf '%s' "$redir_ok_out" | grep -q "^ASSET_URL=https://github.com/ghstparticle/layr0-core/releases/download/layr0-v0.5.0/layr0-0.5.0-${HOST_TARGET}.tar.gz$" &&
   [ ! -s "$API_LOG" ]; then
  ok "redirect latest-tag resolution parses layr0-v0.5.0 with zero API calls and no jq/python3"
else
  bad "redirect latest-tag resolution failed: out=[$redir_ok_out] api_log=[$(cat "$API_LOG")]"
fi

: > "$API_LOG"
redir_v_out="$(
  env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL \
  LAYR0_LATEST_RELEASE_URL="http://127.0.0.1:${PORT}/latest-v-tag" \
  GITHUB_API_URL="http://127.0.0.1:${PORT}/trap-api" \
  sh "$INSTALL_SH" --print-release-resolution
)"
if printf '%s' "$redir_v_out" | grep -q '^RELEASE_TAG=layr0-v0.5.0$' && [ ! -s "$API_LOG" ]; then
  ok "redirect latest-tag resolution accepts v0.5.0 tag with zero API calls"
else
  bad "redirect v-tag resolution failed: out=[$redir_v_out] api_log=[$(cat "$API_LOG")]"
fi

# 4a2. Non-layr0 release tag or /releases falls back cleanly to GITHUB_API_URL pagination
: > "$API_LOG"
redir_fallback_out="$(
  env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL \
  LAYR0_LATEST_RELEASE_URL="http://127.0.0.1:${PORT}/latest-other-pkg" \
  GITHUB_API_URL="http://127.0.0.1:${PORT}/paginated" \
  sh "$INSTALL_SH" --print-release-resolution
)"
if printf '%s' "$redir_fallback_out" | grep -q '^RELEASE_TAG=layr0-v0.1.0$' && [ -s "$API_LOG" ]; then
  ok "non-layr0 redirect tag (mcp-v0.4.1) falls back cleanly to GITHUB_API_URL"
else
  bad "non-layr0 redirect fallback failed: out=[$redir_fallback_out]"
fi

: > "$API_LOG"
redir_norel_out="$(
  env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL \
  LAYR0_LATEST_RELEASE_URL="http://127.0.0.1:${PORT}/latest-no-releases" \
  GITHUB_API_URL="http://127.0.0.1:${PORT}/paginated" \
  sh "$INSTALL_SH" --print-release-resolution
)"
if printf '%s' "$redir_norel_out" | grep -q '^RELEASE_TAG=layr0-v0.1.0$' && [ -s "$API_LOG" ]; then
  ok "/releases redirect (no latest) falls back cleanly to GITHUB_API_URL"
else
  bad "/releases redirect fallback failed: out=[$redir_norel_out]"
fi

# 4a3. Malicious / unexpected redirect hosts, non-HTTPS redirects, and malformed tags fail closed (ZERO API fallback!)
check_bad_redirect() {
  local label="$1" path="$2" expect_pat="$3"
  local out rc
  : > "$API_LOG"
  out="$(
    env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL \
    LAYR0_LATEST_RELEASE_URL="http://127.0.0.1:${PORT}${path}" \
    GITHUB_API_URL="http://127.0.0.1:${PORT}/trap-api" \
    sh "$INSTALL_SH" --print-release-resolution 2>&1
  )"
  rc=$?
  if [ "$rc" -ne 0 ] && [ ! -s "$API_LOG" ] && printf '%s' "$out" | grep -q "$expect_pat"; then
    ok "$label"
  else
    bad "$label: rc=$rc api_hits=[$(cat "$API_LOG")] out=[$out]"
  fi
}

check_bad_redirect "malicious redirect host fails closed without API fallback" "/latest-evil-host" "unexpected host"
check_bad_redirect "lookalike redirect host fails closed without API fallback" "/latest-lookalike-host" "unexpected host"
check_bad_redirect "wrong repo redirect fails closed without API fallback" "/latest-wrong-repo" "unexpected release redirect target"
check_bad_redirect "non-HTTPS release redirect fails closed without API fallback" "/latest-http" "non-HTTPS release redirect"
check_bad_redirect "embedded credentials in release redirect fail closed" "/latest-creds" "unsafe release redirect"
check_bad_redirect "path-traversal redirect tag fails closed" "/latest-bad-tag-traversal" "malformed release tag"
check_bad_redirect "multi-segment redirect tag fails closed" "/latest-bad-tag-slash" "malformed release tag"
check_bad_redirect "non-numeric layr0-v redirect tag fails closed" "/latest-bad-tag-alpha" "version must start with a digit"
check_bad_redirect "redirect missing Location header fails closed" "/latest-empty-location" "missing a Location header"
check_bad_redirect "port in Location authority fails closed without API fallback" "/latest-bad-port" "unexpected release redirect target"
check_bad_redirect "query in Location authority fails closed without API fallback" "/latest-bad-query" "unexpected release redirect target"
check_bad_redirect "fragment in Location authority fails closed without API fallback" "/latest-bad-frag" "unexpected release redirect target"
check_bad_redirect "duplicate Location headers in release redirect fail closed" "/latest-dup-location" "duplicate Location"
check_bad_redirect "non-ASCII redirect tag fails closed under sh" "/latest-non-ascii" "malformed release tag"

# Also prove non-ASCII redirect tag fails closed under bash --posix (locale-sensitive ranges).
: > "$API_LOG"
non_ascii_posix_out="$(
  env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL \
  LC_ALL="en_US.UTF-8" \
  LAYR0_LATEST_RELEASE_URL="http://127.0.0.1:${PORT}/latest-non-ascii" \
  GITHUB_API_URL="http://127.0.0.1:${PORT}/trap-api" \
  bash --posix "$INSTALL_SH" --print-release-resolution 2>&1
)"
non_ascii_posix_rc=$?
if [ "$non_ascii_posix_rc" -ne 0 ] && [ ! -s "$API_LOG" ] && printf '%s' "$non_ascii_posix_out" | grep -q "malformed release tag"; then
  ok "non-ASCII redirect tag fails closed under bash --posix with UTF-8 locale"
else
  bad "non-ASCII tag under bash --posix should fail closed: rc=$non_ascii_posix_rc api=[$(cat "$API_LOG")] out=[$non_ascii_posix_out]"
fi

# 4a3b. Pre-set default GITHUB_API_URL=https://api.github.com (as in GitHub Actions) STILL uses redirect with 0 API calls
MOCK_CURL_DIR="$WORK/mock-curl"
MOCK_CURL_LOG="$WORK/mock-curl.log"
mkdir -p "$MOCK_CURL_DIR"
cat > "$MOCK_CURL_DIR/curl" <<'EOF'
#!/usr/bin/env sh
hdr=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -D) hdr="$2"; shift 2 ;;
    -o|-w|--proto|--max-redirs) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
printf '%s\n' "$url" >> "$MOCK_CURL_LOG"
case "$url" in
  "https://github.com/ghstparticle/layr0-core/releases/latest")
    printf 'HTTP/2 302\r\nlocation: https://github.com/ghstparticle/layr0-core/releases/tag/layr0-v0.5.0\r\n\r\n' > "$hdr"
    printf '302'
    exit 0
    ;;
  *)
    printf '403'
    exit 0
    ;;
esac
EOF
chmod +x "$MOCK_CURL_DIR/curl"

for default_api in "https://api.github.com" "https://api.github.com/"; do
  : > "$MOCK_CURL_LOG"
  gha_out="$(
    env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL -u LAYR0_LATEST_RELEASE_URL \
    PATH="$MOCK_CURL_DIR:$PATH" \
    MOCK_CURL_LOG="$MOCK_CURL_LOG" \
    GITHUB_API_URL="$default_api" \
    sh "$INSTALL_SH" --print-release-resolution 2>&1
  )"
  gha_rc=$?
  if [ "$gha_rc" -eq 0 ] &&
     printf '%s' "$gha_out" | grep -q '^RELEASE_TAG=layr0-v0.5.0$' &&
     grep -qx 'https://github.com/ghstparticle/layr0-core/releases/latest' "$MOCK_CURL_LOG" &&
     ! grep -q 'api\.github\.com' "$MOCK_CURL_LOG"; then
    ok "pre-set default GITHUB_API_URL=${default_api} uses redirect with 0 api.github.com calls"
  else
    bad "pre-set default GITHUB_API_URL=${default_api} failed: rc=$gha_rc out=[$gha_out] calls=[$(cat "$MOCK_CURL_LOG")]"
  fi
done

# 4a4. Asset download redirect to untrusted host or duplicate Location fails closed; trusted loopback redirect installs cleanly
DUP_ASSET_DIR="$WORK/install-dup-asset"
dup_asset_out="$(
  env -u PROOFNET_INSTALL_DIR \
  LAYR0_INSTALL_DIR="$DUP_ASSET_DIR" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/asset-dup-location" \
  sh "$INSTALL_SH" --version "$VERSION" 2>&1
)"
dup_asset_rc=$?
if [ "$dup_asset_rc" -ne 0 ] && [ ! -e "$DUP_ASSET_DIR/layr0" ] &&
   printf '%s' "$dup_asset_out" | grep -q "duplicate Location"; then
  ok "asset download redirect with duplicate Location headers fails closed and installs nothing"
else
  bad "duplicate Location asset redirect should fail closed: rc=$dup_asset_rc out=[$dup_asset_out]"
fi
EVIL_ASSET_DIR="$WORK/install-evil-asset"
evil_asset_out="$(
  env -u PROOFNET_INSTALL_DIR \
  LAYR0_INSTALL_DIR="$EVIL_ASSET_DIR" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/asset-evil-redirect" \
  sh "$INSTALL_SH" --version "$VERSION" 2>&1
)"
evil_asset_rc=$?
if [ "$evil_asset_rc" -ne 0 ] && [ ! -e "$EVIL_ASSET_DIR/layr0" ] &&
   printf '%s' "$evil_asset_out" | grep -q "refusing redirect to untrusted host"; then
  ok "asset download redirect to untrusted host fails closed and installs nothing"
else
  bad "untrusted asset redirect should fail closed: rc=$evil_asset_rc out=[$evil_asset_out]"
fi

GOOD_REDIR_DIR="$WORK/install-good-redir"
good_redir_out="$(
  env -u PROOFNET_INSTALL_DIR \
  LAYR0_INSTALL_DIR="$GOOD_REDIR_DIR" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/asset-good-redirect" \
  sh "$INSTALL_SH" --version "$VERSION" 2>&1
)"
good_redir_rc=$?
if [ "$good_redir_rc" -eq 0 ] && [ -x "$GOOD_REDIR_DIR/layr0" ] &&
   [ "$("$GOOD_REDIR_DIR/layr0")" = "layr0 0.1.0 (fixture)" ]; then
  ok "allowed asset redirect installs cleanly after SHA-256 verification"
else
  bad "allowed asset redirect failed: rc=$good_redir_rc out=[$good_redir_out]"
fi

# 4a5. Paginated GitHub releases API skips mcp-v*, drafts, prereleases and finds page 2 layr0-v0.1.0
paginated_out="$(
  env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL -u LAYR0_LATEST_RELEASE_URL \
  GITHUB_API_URL="http://127.0.0.1:${PORT}/paginated" \
  sh "$INSTALL_SH" --print-release-resolution
)"
if printf '%s' "$paginated_out" | grep -q '^RELEASE_TAG=layr0-v0.1.0$' &&
   printf '%s' "$paginated_out" | grep -q "^ASSET_URL=https://github.com/ghstparticle/layr0-core/releases/download/layr0-v0.1.0/${ARCHIVE}$"; then
  ok "paginated GitHub release discovery skips drafts/prereleases/other prefixes"
else
  bad "paginated release discovery failed: [$paginated_out]"
fi

# 4b. No matching layr0-v* release fails closed with ghstparticle/layr0-core fallback
nomatch_out="$(
  env -u LAYR0_VERSION -u LAYR0_RELEASE_BASE_URL \
  GITHUB_API_URL="http://127.0.0.1:${PORT}/empty" \
  sh "$INSTALL_SH" --print-release-resolution 2>&1
)"
nomatch_rc=$?
if [ "$nomatch_rc" -ne 0 ] && printf '%s' "$nomatch_out" | grep -q "https://github.com/ghstparticle/layr0-core"; then
  ok "empty GitHub release list fails closed with fallback message"
else
  bad "empty release list should fail closed: rc=$nomatch_rc out=[$nomatch_out]"
fi

# 4c. Valid install into LAYR0_INSTALL_DIR override
GOOD_DIR="$WORK/install-good"
good_out="$(
  env -u PROOFNET_INSTALL_DIR \
  LAYR0_INSTALL_DIR="$GOOD_DIR" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/good" \
  sh "$INSTALL_SH" --version "$VERSION" 2>&1
)"
good_rc=$?
if [ "$good_rc" -eq 0 ] && [ -x "$GOOD_DIR/layr0" ] &&
   [ "$("$GOOD_DIR/layr0")" = "layr0 0.1.0 (fixture)" ]; then
  ok "valid archive + SHA-256 installs cleanly into LAYR0_INSTALL_DIR"
else
  bad "valid install failed: rc=$good_rc out=[$good_out]"
fi

# 4d. Checksum digest mismatch fails closed and installs NOTHING
BAD_SHA_DIR="$WORK/install-bad-sha"
bad_sha_out="$(
  env -u PROOFNET_INSTALL_DIR \
  LAYR0_INSTALL_DIR="$BAD_SHA_DIR" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/bad-sha" \
  sh "$INSTALL_SH" --version "$VERSION" 2>&1
)"
bad_sha_rc=$?
if [ "$bad_sha_rc" -ne 0 ] && [ ! -e "$BAD_SHA_DIR/layr0" ] &&
   printf '%s' "$bad_sha_out" | grep -q "SHA-256 mismatch"; then
  ok "SHA-256 digest mismatch fails closed and installs nothing"
else
  bad "SHA-256 mismatch should fail closed: rc=$bad_sha_rc out=[$bad_sha_out]"
fi

# 4e. Checksum filename mismatch fails closed and installs NOTHING
BAD_NAME_DIR="$WORK/install-bad-name"
bad_name_out="$(
  env -u PROOFNET_INSTALL_DIR \
  LAYR0_INSTALL_DIR="$BAD_NAME_DIR" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/bad-name" \
  sh "$INSTALL_SH" --version "$VERSION" 2>&1
)"
bad_name_rc=$?
if [ "$bad_name_rc" -ne 0 ] && [ ! -e "$BAD_NAME_DIR/layr0" ] &&
   printf '%s' "$bad_name_out" | grep -q "checksum filename mismatch"; then
  ok "SHA-256 checksum filename mismatch fails closed and installs nothing"
else
  bad "SHA-256 filename mismatch should fail closed: rc=$bad_name_rc out=[$bad_name_out]"
fi

# 5. Missing sha256sum/shasum and missing curl fail closed cleanly
NO_SHA_BIN="$WORK/bin-no-sha"
mkdir -p "$NO_SHA_BIN"
for tool in sh uname tr curl tar mktemp rm mkdir cp chmod mv awk cat printf; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    ln -sf "$p" "$NO_SHA_BIN/$tool"
  fi
done
no_sha_out="$(
  PATH="$NO_SHA_BIN" \
  LAYR0_INSTALL_DIR="$WORK/install-no-sha" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/good" \
  "$NO_SHA_BIN/sh" "$INSTALL_SH" --version "$VERSION" 2>&1
)"
no_sha_rc=$?
if [ "$no_sha_rc" -ne 0 ] && [ ! -e "$WORK/install-no-sha/layr0" ] &&
   printf '%s' "$no_sha_out" | grep -q "neither sha256sum nor shasum found"; then
  ok "missing sha256sum/shasum fails closed before installing"
else
  bad "missing checksum tool should fail closed: rc=$no_sha_rc out=[$no_sha_out]"
fi

NO_CURL_BIN="$WORK/bin-no-curl"
mkdir -p "$NO_CURL_BIN"
for tool in sh uname tr tar mktemp rm mkdir cp chmod mv awk cat printf sha256sum shasum; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    ln -sf "$p" "$NO_CURL_BIN/$tool"
  fi
done
no_curl_out="$(
  PATH="$NO_CURL_BIN" \
  LAYR0_INSTALL_DIR="$WORK/install-no-curl" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/good" \
  "$NO_CURL_BIN/sh" "$INSTALL_SH" --version "$VERSION" 2>&1
)"
no_curl_rc=$?
if [ "$no_curl_rc" -ne 0 ] && [ ! -e "$WORK/install-no-curl/layr0" ] &&
   printf '%s' "$no_curl_out" | grep -q "required command not found: curl"; then
  ok "missing curl fails closed cleanly"
else
  bad "missing curl should fail closed: rc=$no_curl_rc out=[$no_curl_out]"
fi

echo
echo "install_script_test.sh: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
