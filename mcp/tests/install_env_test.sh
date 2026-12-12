#!/usr/bin/env bash
# install_env_test.sh — offline unit test of mcp/install.sh's env-seam
# precedence (GHST-876). No network, no install: drives --print-env-resolution.
# Contract: pre-existing exports win; LAYR0_INSTALL_DIR > PROOFNET_INSTALL_DIR
# (legacy) > ~/.local/bin default; GITHUB_API_URL respected when pre-set.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL="$HERE/../install.sh"

PASS=0; FAIL=0
ok()  { printf '  PASS %s\n' "$*"; PASS=$((PASS+1)); }
bad() { printf '  FAIL %s\n' "$*"; FAIL=$((FAIL+1)); }

expect() {
  local name="$1" want="$2"; shift 2
  local got
  got="$(env -u LAYR0_INSTALL_DIR -u PROOFNET_INSTALL_DIR -u GITHUB_API_URL "$@" bash "$INSTALL" --print-env-resolution)"
  if [ "$got" = "$want" ]; then ok "$name"; else bad "$name: want [$want] got [$got]"; fi
}

expect "defaults when nothing exported" \
  "INSTALL_DIR=$HOME/.local/bin GITHUB_API_URL=https://api.github.com"

expect "pre-set LAYR0_INSTALL_DIR wins over default" \
  "INSTALL_DIR=/opt/layr0 GITHUB_API_URL=https://api.github.com" \
  LAYR0_INSTALL_DIR=/opt/layr0

expect "legacy PROOFNET_INSTALL_DIR honored when LAYR0_INSTALL_DIR unset" \
  "INSTALL_DIR=/opt/legacy GITHUB_API_URL=https://api.github.com" \
  PROOFNET_INSTALL_DIR=/opt/legacy

expect "LAYR0_INSTALL_DIR wins the collision with legacy PROOFNET_INSTALL_DIR" \
  "INSTALL_DIR=/opt/new GITHUB_API_URL=https://api.github.com" \
  LAYR0_INSTALL_DIR=/opt/new PROOFNET_INSTALL_DIR=/opt/legacy

expect "pre-set GITHUB_API_URL respected (GH runner / test seam)" \
  "INSTALL_DIR=$HOME/.local/bin GITHUB_API_URL=https://ghe.example.test" \
  GITHUB_API_URL=https://ghe.example.test

echo
echo "install_env_test.sh: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
