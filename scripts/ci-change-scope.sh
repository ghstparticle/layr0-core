#!/usr/bin/env bash
# Narrow CI jobs by changed paths. Fail closed on invalid refs or non-PR/push events.
set -euo pipefail
: "${GITHUB_OUTPUT:?GitHub output file required}"
rust_changed=false dependencies=false fuzz_changed=false explore=false
workerd_changed=false adapters_changed=false policy_changed=false
if [[ "${CI_EVENT:-}" != pull_request && "${CI_EVENT:-}" != push ]]; then
  rust_changed=true dependencies=true fuzz_changed=true explore=true
  workerd_changed=true adapters_changed=true policy_changed=true
elif [[ "${CI_BASE_SHA:-}" == 0000000000000000000000000000000000000000 && "${CI_EVENT}" == push ]]; then
  rust_changed=true dependencies=true fuzz_changed=true explore=true
  workerd_changed=true adapters_changed=true policy_changed=true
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
      *.rs|Cargo.toml|*/Cargo.toml|Cargo.lock|*/Cargo.lock|rust-toolchain|rust-toolchain.toml|.config/*)
        rust_changed=true ;;
      src/*|sdk/*|layr0/*|relay/*|mcp/*|python/*|reference-agent/*|stress/*|benches/*)
        rust_changed=true ;;
      docs/adr/mcp-stateless-protocol-boundary.md)
        rust_changed=true ;;
      tests/xruntime/*)
        workerd_changed=true ;;
      tests/golden/*)
        rust_changed=true; workerd_changed=true ;;
      tests/*)
        rust_changed=true ;;
    esac
    case "$path" in
      sdk/tests/vectors/*)
        workerd_changed=true ;;
    esac
    case "$path" in
      examples/*)
        adapters_changed=true ;;
    esac
    case "$path" in
      Cargo.toml|*/Cargo.toml|Cargo.lock|*/Cargo.lock|.cargo/*|deny.toml)
        dependencies=true; rust_changed=true; fuzz_changed=true; explore=true; policy_changed=true ;;
      rust-toolchain|rust-toolchain.toml)
        rust_changed=true; fuzz_changed=true; explore=true ;;
    esac
    case "$path" in
      src/*|sdk/src/*|mcp/src/*|layr0/src/*|relay/src/*|reference-agent/src/*|python/src/*|stress/*)
        fuzz_changed=true ;;
    esac
    case "$path" in
      src/*|stress/*) explore=true ;;
      # SDK and layr0 parsers that have their own fuzz targets.
      sdk/src/httpsig.rs|sdk/src/jcs.rs|sdk/src/cose.rs|sdk/src/webvh/*|sdk/src/mm_proof.rs|sdk/src/delegation_v1.rs) explore=true ;;
      layr0/src/verify.rs|layr0/src/agent/owner_auth.rs) explore=true ;;
    esac
    case "$path" in
      .github/workflows/ci.yml|.github/workflows/release-layr0.yml)
        rust_changed=true; policy_changed=true ;;
      .github/workflows/security.yml)
        dependencies=true ;;
      .github/workflows/reference-agent-release-check.yml|SKILL.md|scripts/ci-change-scope.sh|scripts/tests/*|stress/harness/teeth.sh)
        policy_changed=true ;;
    esac
  done < "$scope_file"
fi
printf 'rust_changed=%s\ndependencies=%s\nfuzz_changed=%s\nexplore=%s\nworkerd_changed=%s\nadapters_changed=%s\npolicy_changed=%s\n' \
  "$rust_changed" "$dependencies" "$fuzz_changed" "$explore" "$workerd_changed" "$adapters_changed" "$policy_changed" >> "$GITHUB_OUTPUT"
