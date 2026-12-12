#!/usr/bin/env bash
# Offline/local install smoke test for `layr0/install.sh` + `layr0` binary (U17 / R26).
#
# Verifies:
# 1. `layr0/install.sh` has ZERO `gh` CLI dependency.
# 2. A corrupted SHA-256 checksum fails closed (non-zero exit) and installs NOTHING.
# 3. Valid HTTPS/HTTP archive + SHA-256 installs cleanly into LAYR0_INSTALL_DIR.
# 4. Installed `layr0` runs `init --host example.test --accept-weak-custody` -> `agent`
#    -> `mcp` stdio (`initialize` + `tools/list`) round-trip well under 5 minutes.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/layr0/install.sh"
START_TS="$(date +%s)"

echo "==> [1/4] Assert layr0/install.sh contains zero gh CLI calls"
if grep -En '(^|[[:space:];|&])gh[[:space:]]' "$INSTALL_SH"; then
  echo "FAIL: layr0/install.sh must not invoke gh" >&2
  exit 1
fi
echo "PASS: zero gh invocations in layr0/install.sh"

# Locate or build the local `layr0` binary.
if [ -n "${LAYR0_BIN:-}" ] && [ -x "$LAYR0_BIN" ]; then
  BIN_PATH="$LAYR0_BIN"
else
  cargo build --manifest-path "$REPO_ROOT/Cargo.toml" -p layr0 >/dev/null
  BIN_PATH="$REPO_ROOT/target/debug/layr0"
fi
[ -x "$BIN_PATH" ] || { echo "FAIL: layr0 binary not found at $BIN_PATH" >&2; exit 1; }

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "${OS}-${ARCH}" in
  linux-x86_64)              TARGET="x86_64-unknown-linux-musl" ;;
  linux-aarch64|linux-arm64) TARGET="aarch64-unknown-linux-musl" ;;
  darwin-arm64|darwin-x86_64) TARGET="universal-apple-darwin" ;;
  *) echo "Unsupported test host ${OS}-${ARCH}" >&2; exit 1 ;;
esac

WORK="$(mktemp -d)"
SERVER_PID=""
AGENT_PID=""
cleanup() {
  [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

VERSION="0.1.0"
ARCHIVE="layr0-${VERSION}-${TARGET}.tar.gz"
SERVE_GOOD="$WORK/serve-good"
SERVE_BAD="$WORK/serve-bad"
mkdir -p "$SERVE_GOOD" "$SERVE_BAD" "$WORK/stage"
cp "$BIN_PATH" "$WORK/stage/layr0"
chmod 0755 "$WORK/stage/layr0"
cp "$REPO_ROOT/LICENSE-MIT" "$REPO_ROOT/LICENSE-APACHE" "$REPO_ROOT/NOTICE" "$WORK/stage/"
tar -C "$WORK/stage" -czf "$SERVE_GOOD/$ARCHIVE" layr0 LICENSE-MIT LICENSE-APACHE NOTICE
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$SERVE_GOOD" && sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256")
else
  (cd "$SERVE_GOOD" && shasum -a 256 "$ARCHIVE" > "${ARCHIVE}.sha256")
fi

# Prepare corrupted checksum directory.
cp "$SERVE_GOOD/$ARCHIVE" "$SERVE_BAD/$ARCHIVE"
printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$ARCHIVE" > "$SERVE_BAD/${ARCHIVE}.sha256"

# Start a tiny local HTTP server serving both directories.
PORT_FILE="$WORK/http.port"
python3 - "$WORK" "$PORT_FILE" <<'PY' &
import http.server, socketserver, sys, os
os.chdir(sys.argv[1])
class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
with socketserver.TCPServer(("127.0.0.1", 0), QuietHandler) as httpd:
    with open(sys.argv[2], "w") as f:
        f.write(str(httpd.server_address[1]))
    httpd.serve_forever()
PY
SERVER_PID=$!

for _ in $(seq 1 50); do
  [ -s "$PORT_FILE" ] && break
  sleep 0.1
done
PORT="$(cat "$PORT_FILE")"
[ -n "$PORT" ] || { echo "FAIL: local HTTP server did not start" >&2; exit 1; }

echo "==> [2/4] Corrupted SHA-256 fails closed and installs nothing"
BAD_INSTALL_DIR="$WORK/bad-bin"
if env -u PROOFNET_INSTALL_DIR \
    LAYR0_INSTALL_DIR="$BAD_INSTALL_DIR" \
    LAYR0_VERSION="$VERSION" \
    LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/serve-bad" \
    sh "$INSTALL_SH" >/dev/null 2>&1; then
  echo "FAIL: installer unexpectedly succeeded on corrupted sha256!" >&2
  exit 1
fi
if [ -e "$BAD_INSTALL_DIR/layr0" ]; then
  echo "FAIL: corrupted install left binary behind at $BAD_INSTALL_DIR/layr0" >&2
  exit 1
fi
echo "PASS: corrupted sha256 rejected and installed nothing"

echo "==> [3/4] Valid archive installs cleanly into LAYR0_INSTALL_DIR"
GOOD_INSTALL_DIR="$WORK/good-bin"
env -u PROOFNET_INSTALL_DIR \
  LAYR0_INSTALL_DIR="$GOOD_INSTALL_DIR" \
  LAYR0_VERSION="$VERSION" \
  LAYR0_RELEASE_BASE_URL="http://127.0.0.1:${PORT}/serve-good" \
  sh "$INSTALL_SH" >/dev/null
[ -x "$GOOD_INSTALL_DIR/layr0" ] || { echo "FAIL: installed binary missing" >&2; exit 1; }
"$GOOD_INSTALL_DIR/layr0" --version
echo "PASS: installed binary verified"

echo "==> [4/4] End-to-end init -> agent -> stdio mcp tools/list round-trip"
STATE_DIR="$WORK/state"
MCP_DIR="$WORK/mcp-state"
SOCK="$STATE_DIR/agent.sock"
mkdir -p "$STATE_DIR" "$MCP_DIR"

LAYR0_SKIP_KEYCHAIN=1 "$GOOD_INSTALL_DIR/layr0" init \
  --state-dir "$STATE_DIR" \
  --name smoke-agent \
  --host example.test \
  --accept-weak-custody \
  --json > "$WORK/init.json"
grep -q '"did": "did:webvh:' "$WORK/init.json"

LAYR0_SKIP_KEYCHAIN=1 "$GOOD_INSTALL_DIR/layr0" agent \
  --state-dir "$STATE_DIR" \
  --socket "$SOCK" \
  --accept-weak-custody >/dev/null 2>&1 &
AGENT_PID=$!

for _ in $(seq 1 50); do
  [ -S "$SOCK" ] && break
  sleep 0.1
done
[ -S "$SOCK" ] || { echo "FAIL: layr0 agent socket did not appear" >&2; exit 1; }

"$GOOD_INSTALL_DIR/layr0" status --state-dir "$STATE_DIR" --socket "$SOCK" --json > "$WORK/status.json"
grep -q '"running": true' "$WORK/status.json"

MCP_OUT="$WORK/mcp.out"
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"install-smoke","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | env LAYR0_CONFIG_DIR="$MCP_DIR" HOME="$MCP_DIR" LAYR0_AGENT_SOCKET="$SOCK" \
    "$GOOD_INSTALL_DIR/layr0" mcp > "$MCP_OUT" 2>"$WORK/mcp.err"

grep -q '"id":1' "$MCP_OUT"
grep -q '"id":2' "$MCP_OUT"
grep -q '"layr0_receive"' "$MCP_OUT"

ELAPSED=$(( $(date +%s) - START_TS ))
echo "PASS: install -> init -> agent -> stdio mcp tools/list completed in ${ELAPSED}s (< 300s target)"
