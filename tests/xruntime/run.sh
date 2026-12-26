#!/usr/bin/env bash
# Cross-runtime differential harness: Rust <-> Cloudflare workerd (and macOS SE).
# Covers ML-DSA-65, wire v2 and sealed-pq-v1.
# XRUNTIME_UPDATE_GOLDEN=1 also replaces the workerd-made envelope in the golden fixture.
# Installs a pinned workerd in an isolated temp directory (zero repo node_modules).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
XRUNTIME_DIR="$REPO_ROOT/tests/xruntime"
WORKERD_VERSION="${WORKERD_VERSION:-1.20261129.1}"
PORT="${XRUNTIME_PORT:-18787}"

TMPDIR_WORK="$(mktemp -d)"
WORKERD_PID=""
cleanup() {
  if [ -n "$WORKERD_PID" ]; then
    kill "$WORKERD_PID" 2>/dev/null || true
    wait "$WORKERD_PID" 2>/dev/null || true
  fi
  rm -rf "$TMPDIR_WORK"
}
trap cleanup EXIT

echo "==> Building Rust xruntime_helper"
cargo build --manifest-path "$REPO_ROOT/Cargo.toml" -p layr0-sdk --example xruntime_helper
HELPER_BIN="$REPO_ROOT/target/debug/examples/xruntime_helper"

echo "==> Installing pinned workerd@${WORKERD_VERSION} into isolated temp dir"
if command -v bun >/dev/null 2>&1; then
  (cd "$TMPDIR_WORK" && bun add --no-save "workerd@${WORKERD_VERSION}" >/dev/null)
elif command -v npm >/dev/null 2>&1; then
  (cd "$TMPDIR_WORK" && npm install --no-save --no-package-lock "workerd@${WORKERD_VERSION}" >/dev/null 2>&1)
else
  echo "error: neither bun nor npm is installed to fetch workerd" >&2
  exit 1
fi
WORKERD_BIN="$TMPDIR_WORK/node_modules/.bin/workerd"
[ -x "$WORKERD_BIN" ] || { echo "error: workerd binary missing at $WORKERD_BIN" >&2; exit 1; }

cp "$XRUNTIME_DIR/worker.js" "$XRUNTIME_DIR/pq_vectors.js" "$TMPDIR_WORK/"
sed "s/127.0.0.1:18787/127.0.0.1:${PORT}/g" "$XRUNTIME_DIR/cfg.capnp" > "$TMPDIR_WORK/cfg.capnp"

echo "==> Starting workerd on 127.0.0.1:${PORT} (compatibilityFlags=[webcrypto_modern_algorithms])"
"$WORKERD_BIN" serve "$TMPDIR_WORK/cfg.capnp" >"$TMPDIR_WORK/workerd.log" 2>&1 &
WORKERD_PID=$!

for _ in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.15
done
curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null || {
  echo "error: workerd failed to start:" >&2
  cat "$TMPDIR_WORK/workerd.log" >&2
  exit 1
}

echo "==> Direction 1: Rust -> workerd (raw ML-DSA-65 + empty-ctx guard + COSE_Sign1 + RFC 9421 sig2)"
RUST_BUNDLE="$("$HELPER_BIN" emit)"

RAW_RES="$(printf '%s' "$RUST_BUNDLE" | curl -fsS -X POST -H 'Content-Type: application/json' --data-binary @- "http://127.0.0.1:${PORT}/verify-raw")"
echo "  /verify-raw:     $RAW_RES"
printf '%s' "$RAW_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d["ok_raw"] and d["ok_spki"] and d["non_empty_ctx_rejected"], d'

COSE_RES="$(printf '%s' "$RUST_BUNDLE" | curl -fsS -X POST -H 'Content-Type: application/json' --data-binary @- "http://127.0.0.1:${PORT}/verify-cose")"
echo "  /verify-cose:    $COSE_RES"
printf '%s' "$COSE_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d["non_empty_ctx_rejected"], d'

HTTPSIG_RES="$(printf '%s' "$RUST_BUNDLE" | curl -fsS -X POST -H 'Content-Type: application/json' --data-binary @- "http://127.0.0.1:${PORT}/verify-httpsig")"
echo "  /verify-httpsig: $HTTPSIG_RES"
printf '%s' "$HTTPSIG_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"], d'

echo "==> Direction 2: workerd -> Rust (WebCrypto ML-DSA-65 sign -> Rust verify raw + SPKI)"
WORKERD_SIG="$(curl -fsS -X POST "http://127.0.0.1:${PORT}/sign")"
printf '%s' "$WORKERD_SIG" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["spki_len"]==1974 and d["raw_len"]==1952 and d["sig_len"]==3309, d'
VERIFY_OUT="$(printf '%s' "$WORKERD_SIG" | "$HELPER_BIN" verify)"
echo "  Rust verify:     $VERIFY_OUT"
printf '%s' "$VERIFY_OUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"], d'

echo "==> Direction 3: Rust-generated X-MM-Proof v4, mm-body-v1 & Subject vectors -> workerd"
MM_VECTORS_DIR="$REPO_ROOT/sdk/tests/vectors/mm_proof"

MM_BODY_RES="$(curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@${MM_VECTORS_DIR}/mm_body_v1.json" "http://127.0.0.1:${PORT}/verify-mm-body-v1")"
echo "  /verify-mm-body-v1:     $MM_BODY_RES"
printf '%s' "$MM_BODY_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d["checked"]>=10, d'

SUBJ_RES="$(curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@${MM_VECTORS_DIR}/subject_decode.json" "http://127.0.0.1:${PORT}/verify-subject-decode")"
echo "  /verify-subject-decode: $SUBJ_RES"
printf '%s' "$SUBJ_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d["checked"]>=10, d'

V4_VALID_RES="$(curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@${MM_VECTORS_DIR}/v4_valid.json" "http://127.0.0.1:${PORT}/verify-mm-proof-v4")"
echo "  /verify-mm-proof-v4 (valid):    $V4_VALID_RES"
printf '%s' "$V4_VALID_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d["checked"]>=3, d'

V4_NEG_RES="$(curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@${MM_VECTORS_DIR}/v4_negative.json" "http://127.0.0.1:${PORT}/verify-mm-proof-v4")"
echo "  /verify-mm-proof-v4 (negative): $V4_NEG_RES"
printf '%s' "$V4_NEG_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d["checked"]>=12, d'

echo "==> Direction 4: wire v2 + sealed-pq-v1 vectors, both ways"
PQ_VECTORS="$REPO_ROOT/tests/golden/wire_v2_and_sealed_vectors.json"
LIVE_VECTORS="$TMPDIR_WORK/pq_vectors.json"

# workerd seals a fresh envelope; Rust then opens it in place of the committed one.
curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@${PQ_VECTORS}" \
  "http://127.0.0.1:${PORT}/seal-pq-vector" >"$TMPDIR_WORK/sealed.json"
python3 - "$PQ_VECTORS" "$TMPDIR_WORK/sealed.json" "$LIVE_VECTORS" <<'PY'
import json, sys
vectors, sealed = (json.load(open(p)) for p in sys.argv[1:3])
positives = vectors["sealed_pq_v1"]["positives"]
positives[:] = [p for p in positives if p["producer"] != "workerd"] + [sealed]
with open(sys.argv[3], "w") as out:
    out.write(json.dumps(vectors, indent=2) + "\n")
PY
LAYR0_VECTORS_FILE="$LIVE_VECTORS" cargo test --manifest-path "$REPO_ROOT/Cargo.toml" \
  -p layr0-core --test wire_v2_sealed_vectors -- --ignored --exact verify_vectors_file_from_env
if [ "${XRUNTIME_UPDATE_GOLDEN:-}" = 1 ]; then
  cp "$LIVE_VECTORS" "$PQ_VECTORS"
fi

PQ_RES="$(curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@${PQ_VECTORS}" "http://127.0.0.1:${PORT}/verify-pq-vectors")"
echo "  /verify-pq-vectors: $PQ_RES"
printf '%s' "$PQ_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d["positives"]==10 and d["negatives"]==61, d'

echo "==> Direction 5: workerd-minted ML-KEM-768 key -> Rust did:webvh genesis"
MINT_RES="$(curl -fsS -X POST "http://127.0.0.1:${PORT}/mint-mlkem768")"
MLKEM_PUB="$(printf '%s' "$MINT_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["seed_len"]==64, d; print(d["pub_b64"])')"
cargo run --quiet --manifest-path "$REPO_ROOT/Cargo.toml" -p layr0-sdk --example mint_workerd_webvh -- \
  --host example.test --path agents/xruntime --mlkem768-pub-b64 "$MLKEM_PUB" \
  --version-time 2026-01-01T00:00:00Z --out-dir "$TMPDIR_WORK/minted"
grep -q '#mlkem768' "$TMPDIR_WORK/minted/did.jsonl"

if [ "$(uname -s)" = "Darwin" ] && command -v swiftc >/dev/null 2>&1; then
  echo "==> Direction 6 (macOS): Apple Secure Enclave ML-DSA-65 probe -> Rust verify"
  swiftc -O "$XRUNTIME_DIR/se_probe.swift" -o "$TMPDIR_WORK/se_probe"
  SE_OUT="$("$TMPDIR_WORK/se_probe")"
  echo "  se_probe:        $(printf '%s' "$SE_OUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); print({k:v for k,v in d.items() if k not in ("pk_raw_b64","sig_b64")})')"
  if printf '%s' "$SE_OUT" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("available") else 1)'; then
    SE_VERIFY="$(printf '%s' "$SE_OUT" | "$HELPER_BIN" verify)"
    echo "  SE -> Rust:      $SE_VERIFY"
    printf '%s' "$SE_VERIFY" | python3 -c 'import json,sys; assert json.load(sys.stdin)["ok"]'
  else
    echo "  (Secure Enclave hardware not available on this host; probe compiled and reported gracefully)"
  fi
fi

echo "==> PASS: Cross-runtime bidirectional verification succeeded"
