#!/usr/bin/env bash
set -euo pipefail

DOCKER="${DOCKER:-/usr/local/bin/docker}"
IMAGE="${LAYR0_QUICKSTART_IMAGE:-rust:slim}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

fail() {
  echo "FAIL[$1]: $2" >&2
  exit 1
}

step() {
  echo "==> $1"
}

step "check docker"
[ -x "$DOCKER" ] || fail "check docker" "docker not found at $DOCKER"
"$DOCKER" version >/dev/null 2>&1 || fail "check docker" "docker daemon is not reachable"

step "run clean container"
# -i is load-bearing: without it docker closes the container's stdin, `bash -s`
# reads EOF and exits 0 having executed NOTHING — a silent false green. The
# success-marker assertion after this block is the tripwire for that class.
CONTAINER_OUT="$(mktemp)"
"$DOCKER" run --rm -i \
  -v "${ROOT_DIR}:/workspace:ro" \
  -e CARGO_TARGET_DIR=/tmp/layr0-target \
  -e LAYR0_CONFIG_DIR=/tmp/layr0-config \
  "$IMAGE" \
  bash -s <<'CONTAINER' | tee "$CONTAINER_OUT"
set -euo pipefail

fail() {
  echo "FAIL[$1]: $2" >&2
  if [ -s /tmp/layr0-mcp.stderr ]; then
    echo "--- layr0-mcp stderr ---" >&2
    cat /tmp/layr0-mcp.stderr >&2
  fi
  exit 1
}

step() {
  echo "==> $1"
}

step "install from local workspace"
cargo install --locked --path /workspace/mcp --root /tmp/layr0-install \
  || fail "install from local workspace" "cargo install --path /workspace/mcp failed"

BIN=/tmp/layr0-install/bin/layr0-mcp
[ -x "$BIN" ] || fail "install from local workspace" "installed binary missing: $BIN"

# Stateless quickstart (2026-07-28): a bare server/discover probe, then a
# tools/list carrying protocol version + client capabilities in params._meta.
# No initialize, no session, no SSE, no batching. The same transcript must
# pass under BOTH the dual default and strict stateless mode.
REQUESTS=/tmp/layr0-mcp-requests.jsonl
cat > "$REQUESTS" <<'JSON'
{"jsonrpc":"2.0","id":1,"method":"server/discover"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
JSON

for MODE_ARGS in "" "--mcp-protocol=stateless"; do
  MODE_LABEL="${MODE_ARGS:-dual-default}"
  step "drive stdio discover and tools/list (${MODE_LABEL})"
  # shellcheck disable=SC2086  # MODE_ARGS is deliberately word-split
  OUTPUT="$(HOME=/tmp/home "$BIN" --stdio $MODE_ARGS --relay https://relay.layr0.dev --name quickstart-container < "$REQUESTS" 2>/tmp/layr0-mcp.stderr)" \
    || fail "drive stdio discover and tools/list (${MODE_LABEL})" "layr0-mcp --stdio exited nonzero"

  printf '%s\n' "$OUTPUT"

  step "assert discover response (${MODE_LABEL})"
  printf '%s\n' "$OUTPUT" | grep -q '"supportedVersions":\[[^]]*"2026-07-28"' \
    || fail "assert discover response (${MODE_LABEL})" "server/discover did not advertise 2026-07-28"
  printf '%s\n' "$OUTPUT" | grep -q '"name":"layr0-mcp"' \
    || fail "assert discover response (${MODE_LABEL})" "serverInfo.name was not layr0-mcp"
  printf '%s\n' "$OUTPUT" | grep -q '"capabilities":{"tools":{}}' \
    || fail "assert discover response (${MODE_LABEL})" "discover response did not advertise tools capability"

  step "assert tool discovery (${MODE_LABEL})"
  printf '%s\n' "$OUTPUT" | grep -q '"tools":\[' \
    || fail "assert tool discovery (${MODE_LABEL})" "tools/list response did not include tools array"
  if printf '%s\n' "$OUTPUT" | grep -q '"error"'; then
    fail "assert tool discovery (${MODE_LABEL})" "modern transcript produced a JSON-RPC error"
  fi

  for tool in \
    layr0_create_identity \
    layr0_load_identity \
    layr0_discover \
    layr0_add_peer \
    layr0_send \
    layr0_receive
  do
    printf '%s\n' "$OUTPUT" | grep -q "\"name\":\"${tool}\"" \
      || fail "assert tool discovery (${MODE_LABEL})" "missing tool: ${tool}"
  done
done

step "success"
CONTAINER

grep -q '^==> success$' "$CONTAINER_OUT" \
  || fail "run clean container" "container script never reached the success marker (empty/partial run)"
rm -f "$CONTAINER_OUT"
echo "PASS: quickstart container test"
