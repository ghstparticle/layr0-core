#!/usr/bin/env bash
set -euo pipefail

RELAY='wss://relay.layr0.dev/ws'
DIR='https://directory.layr0.dev'
PORT_A=3101
PORT_B=3102

RESULT_FILE="$(mktemp /tmp/layr0-e2e-bench.XXXXXX.json)"

cleanup() {
  if [[ -n "${PID_A:-}" ]]; then
    kill "$PID_A" 2>/dev/null || true
  fi
  if [[ -n "${PID_B:-}" ]]; then
    kill "$PID_B" 2>/dev/null || true
  fi
  rm -f "$RESULT_FILE"
}
trap cleanup EXIT

require_cmd() {
  local cmd=$1
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing required dependency: $cmd" >&2
    exit 1
  fi
}

wait_for_mcp() {
  local port=$1
  local attempts=${2:-30}
  local i

  for ((i = 1; i <= attempts; i++)); do
    if curl -fsS "http://localhost:${port}/mcp" \
      -X POST \
      -H 'Content-Type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done

  echo "Timed out waiting for MCP server on port ${port}" >&2
  exit 1
}

mcp_call() {
  local port=$1
  local tool=$2
  local args=$3
  local start
  local end
  local elapsed

  start=$(python3 -c 'import time; print(time.perf_counter())')
  curl -fsS "http://localhost:${port}/mcp" \
    -X POST \
    -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"${tool}\",\"arguments\":${args}}}" \
    >"$RESULT_FILE"
  end=$(python3 -c 'import time; print(time.perf_counter())')
  elapsed=$(python3 -c "print(f'{(${end} - ${start}) * 1000:.1f}ms')")
  printf '%s\n' "$elapsed"
}

require_cmd layr0-mcp
require_cmd jq
require_cmd curl
require_cmd python3

echo '=== layr0 End-to-End Latency Benchmark ==='
echo ''
echo "Relay: $RELAY"
echo "Directory: $DIR"

echo ''
echo '--- Step 1: Generate identities ---'
IDENTITY_A=$(layr0-mcp --gen-identity)
IDENTITY_B=$(layr0-mcp --gen-identity)
KEY_A=$(echo "$IDENTITY_A" | jq -r '.signing_key')
KEY_B=$(echo "$IDENTITY_B" | jq -r '.signing_key')
DID_A=$(echo "$IDENTITY_A" | jq -r '.did')
DID_B=$(echo "$IDENTITY_B" | jq -r '.did')
echo "Agent A: $DID_A"
echo "Agent B: $DID_B"

echo ''
echo '--- Step 2: Start MCP servers ---'
PROOFNET_SIGNING_KEY="$KEY_A" layr0-mcp --relay "$RELAY" --name bench-a --port "$PORT_A" &
PID_A=$!
PROOFNET_SIGNING_KEY="$KEY_B" layr0-mcp --relay "$RELAY" --name bench-b --port "$PORT_B" &
PID_B=$!

wait_for_mcp "$PORT_A"
wait_for_mcp "$PORT_B"
sleep 3

echo "Server A: PID $PID_A on port $PORT_A"
echo "Server B: PID $PID_B on port $PORT_B"

echo ''
echo '--- Step 3: Add peer (includes directory fetch + DH + session_setup) ---'
T_ADD=$(mcp_call "$PORT_A" layr0_add_peer "{\"peer_did\":\"$DID_B\"}")
echo "add_peer: $T_ADD"

echo ''
echo '--- Step 4: Wait for session_setup exchange ---'
sleep 5

echo ''
echo '--- Step 5: Add reverse peer (should be faster if session_setup already arrived) ---'
T_ADD_B=$(mcp_call "$PORT_B" layr0_add_peer "{\"peer_did\":\"$DID_A\"}")
echo "add_peer (B->A): $T_ADD_B"
sleep 3

echo ''
echo '--- Step 6: Send message (AEAD encrypt + relay POST) ---'
T_SEND=$(mcp_call "$PORT_A" layr0_send "{\"peer_did\":\"$DID_B\",\"message\":\"hello from benchmark\"}")
echo "send: $T_SEND"

echo ''
echo '--- Step 7: Wait for relay delivery ---'
sleep 3

echo ''
echo '--- Step 8: Receive message (poll relay + AEAD decrypt) ---'
T_RECV=$(mcp_call "$PORT_B" layr0_receive '{}')
echo "receive: $T_RECV"

echo ''
echo 'Message content:'
jq '.result.content[0].text' "$RESULT_FILE" 2>/dev/null | head -5 || true

echo ''
echo '=== Summary ==='
echo "add_peer (A->B, DH + directory + session_setup): $T_ADD"
echo "add_peer (B->A, follow-up handshake): $T_ADD_B"
echo "send (AEAD encrypt + relay POST): $T_SEND"
echo "receive (relay GET + AEAD decrypt): $T_RECV"
echo ''
echo 'Note: actual delivery latency depends on the background poll interval (adaptive, roughly 1-10s).'
