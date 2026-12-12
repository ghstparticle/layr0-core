#!/usr/bin/env bash
# install_release_test.sh — offline coverage for mcp/install.sh release lookup.
# Exercises namespace filtering, draft/prerelease exclusion, pagination,
# no-match failure, tag/version splitting, and the exact download URL.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL="$HERE/../install.sh"
MOCK_BIN="$HERE/fixtures/mock-curl"

PASS=0; FAIL=0
ok()  { printf '  PASS %s\n' "$*"; PASS=$((PASS+1)); }
bad() { printf '  FAIL %s\n' "$*"; FAIL=$((FAIL+1)); }

case "$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)" in
  linux-x86_64) expected_target="x86_64-unknown-linux-gnu" ;;
  linux-aarch64) expected_target="aarch64-unknown-linux-gnu" ;;
  darwin-arm64) expected_target="aarch64-apple-darwin" ;;
  darwin-x86_64) expected_target="x86_64-apple-darwin" ;;
  *) echo "unsupported test host" >&2; exit 2 ;;
esac

curl_log="$(mktemp)"
resolved="$(
  PATH="$MOCK_BIN:$PATH" \
  MOCK_CURL_LOG="$curl_log" \
  MOCK_RELEASES_DIR="$HERE/fixtures/releases-paginated" \
  GITHUB_API_URL="https://api.github.test" \
  bash "$INSTALL" --print-release-resolution
)"

expected="RELEASE_TAG=mcp-v0.4.0
VERSION=0.4.0
ARCHIVE=layr0-mcp-0.4.0-${expected_target}.tar.gz
BASE_URL=https://github.com/ghstparticle/layr0-core/releases/download/mcp-v0.4.0
ASSET_URL=https://github.com/ghstparticle/layr0-core/releases/download/mcp-v0.4.0/layr0-mcp-0.4.0-${expected_target}.tar.gz"

if [ "$resolved" = "$expected" ]; then
  ok "release tag, asset version, and exact URL stay distinct"
else
  bad "unexpected release resolution: [$resolved]"
fi

if [ "$(wc -l < "$curl_log" | tr -d ' ')" = "2" ] &&
   grep -q 'page=1' "$curl_log" && grep -q 'page=2' "$curl_log"; then
  ok "interleaved py/draft/prerelease entries paginate to page 2"
else
  bad "expected exactly two paginated API calls: $(tr '\n' ' ' < "$curl_log")"
fi

set +e
no_match_output="$(
  PATH="$MOCK_BIN:$PATH" \
  MOCK_RELEASES_DIR="$HERE/fixtures/releases-no-match" \
  GITHUB_API_URL="https://api.github.test" \
  bash "$INSTALL" --print-release-resolution 2>&1
)"
no_match_status=$?
set -e
if [ "$no_match_status" -ne 0 ] && printf '%s' "$no_match_output" | grep -q 'could not resolve a stable public mcp-v\* release'; then
  ok "no matching stable mcp-v release fails closed"
else
  bad "no-match case should fail closed: rc=$no_match_status output=[$no_match_output]"
fi

echo
echo "install_release_test.sh: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
