#!/usr/bin/env bash
# Narrow optional jobs by paths; required checks never depend on these flags.
set -euo pipefail
: "${GITHUB_OUTPUT:?GitHub output file required}"
rust=false dependencies=false security=false explore=false
if [[ "${CI_EVENT:-}" != pull_request && "${CI_EVENT:-}" != push ]]; then
  rust=true dependencies=true security=true explore=true
elif [[ "${CI_BASE_SHA:-}" == 0000000000000000000000000000000000000000 && "${CI_EVENT}" == push ]]; then
  rust=true dependencies=true security=true explore=true
else
  [[ "${CI_BASE_SHA:-}" =~ ^[[:xdigit:]]{40}$ && "${CI_HEAD_SHA:-}" =~ ^[[:xdigit:]]{40}$ ]] || {
    echo 'invalid CI comparison SHAs' >&2; exit 1;
  }
  scope_file="$(mktemp)"
  trap 'rm -f "$scope_file"' EXIT
  # Materialize before reading so a failed git diff cannot silently skip jobs.
  git diff --name-only --no-renames -z "$CI_BASE_SHA" "$CI_HEAD_SHA" > "$scope_file"
  while IFS= read -r -d '' path; do
    case "$path" in
      *.rs|Cargo.toml|*/Cargo.toml|Cargo.lock|*/Cargo.lock) rust=true ;;
    esac
    case "$path" in
      Cargo.toml|*/Cargo.toml|Cargo.lock|*/Cargo.lock|.cargo/*|deny.toml) dependencies=true; rust=true; security=true; explore=true ;;
    esac
    case "$path" in
      src/*|sdk/src/*|mcp/src/*|layr0/src/*|reference-agent/src/*|python/src/*|stress/*) security=true ;;
    esac
    case "$path" in
      src/*|stress/*) explore=true ;;
      # SDK and layr0 parsers that have their own fuzz targets.
      sdk/src/httpsig.rs|sdk/src/jcs.rs|sdk/src/cose.rs|sdk/src/webvh/*|sdk/src/mm_proof.rs|sdk/src/delegation_v1.rs) explore=true ;;
      layr0/src/verify.rs|layr0/src/agent/owner_auth.rs) explore=true ;;
    esac
    case "$path" in
      .github/workflows/*|.github/actions/*|scripts/ci-change-scope.sh) rust=true; dependencies=true; security=true; explore=true ;;
    esac
  done < "$scope_file"
fi
printf 'rust=%s\ndependencies=%s\nsecurity=%s\nexplore=%s\n' "$rust" "$dependencies" "$security" "$explore" >> "$GITHUB_OUTPUT"
