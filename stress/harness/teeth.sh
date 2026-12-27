#!/usr/bin/env bash
# teeth.sh — prove the fuzz gate retains TEETH under the conditions it ships in
# (ORCHESTRATOR-OWNED). A green fuzz run only means "found nothing"; it does NOT
# prove the gate *could* find something. This instrument injects a representative
# bug into the layr0-core, sdk or layr0 source for each target, runs that target at the EXACT CI
# budget ($TEETH_SECS, default 60) seeded from ONLY the git-committed corpus (a
# cold CI checkout — NOT the fat local corpus), and asserts the outcome matches
# the row's declared EXPECT. Teeth proven where they ship — the lesson the
# /tmp-symlink VOID and the serde-idempotence vacuity both taught us.
#
# EXPECT semantics:
#   CATCH — the target MUST bite the injected bug within budget (real teeth).
#   MISS  — the target provably CANNOT catch this bug class (e.g. serde-derived
#           CBOR idempotence: encode/decode are mutually inverse by construction,
#           so a differential round-trip oracle is vacuous). Documented as a
#           non-blocking canary, asserted so it can't silently "gain teeth"
#           unnoticed (if it ever CATCHes, promote it).
#
#   ./stress/harness/teeth.sh                       # all rows at 60s
#   TEETH_SECS=60 ./stress/harness/teeth.sh         # explicit CI budget
#   ./stress/harness/teeth.sh "d_wire_two r_wire_six"  # subset
#
# Exit 0 only if every requested row's outcome == its EXPECT.
set -uo pipefail
REPO="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"; cd "$REPO"
export PATH="$HOME/.cargo/bin:$PATH" RUSTUP_TOOLCHAIN=nightly
SECS="${TEETH_SECS:-60}"
ONLY="${1:-}"
TMP="$(mktemp -d)"
cleanup() { git checkout -- src/ sdk/src/ layr0/src/ 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

# target | src-file | injected-bug (sed) | EXPECT | catch-signal-regex
# Anchors are unique (verified). Robustness rows disable a guard -> OOB panic, or
# add a reachable panic!() in the parse path. Differential-wire rows flip a
# field's byte order (custom from_be/to_be logic CAN drift -> caught). The two
# differential-CBOR rows append a byte in to_cbor: serde round-trip applies the
# bug symmetrically to both encodings compared, so idempotence can't see it ->
# EXPECT MISS (proof the oracle is vacuous for serde-derived types).
MANIFEST=$(cat <<'EOF'
d_wire_one|src/protocol/wire.rs|s/let receiver_index_hint = u16::from_be_bytes/let receiver_index_hint = u16::from_le_bytes/|CATCH|DIFFERENTIAL|panicked
d_wire_two|src/protocol/wire.rs|s/let reserved = u16::from_be_bytes/let reserved = u16::from_le_bytes/|CATCH|DIFFERENTIAL|panicked
d_wire_six|src/protocol/wire.rs|s/let total = u16::from_be_bytes/let total = u16::from_le_bytes/|CATCH|DIFFERENTIAL|panicked
d_wire_cookie|src/protocol/wire.rs|s/let nonce = u16::from_be_bytes/let nonce = u16::from_le_bytes/|CATCH|DIFFERENTIAL|panicked
r_wire_one|src/protocol/wire.rs|s/if buf.len() < TYPE_ONE_HEADER_SIZE {/if buf.len() < 1 {/|CATCH|panicked|deadly signal
r_wire_two|src/protocol/wire.rs|s/if buf.len() < TYPE_TWO_HEADER_SIZE {/if buf.len() < 1 {/|CATCH|panicked|deadly signal
r_wire_six|src/protocol/wire.rs|s/if buf.len() < TYPE_SIX_HEADER_SIZE {/if buf.len() < 1 {/|CATCH|panicked|deadly signal
r_wire_cookie|src/protocol/wire.rs|s/if buf.len() < COOKIE_CHALLENGE_SIZE {/if buf.len() < 1 {/|CATCH|panicked|deadly signal
r_decode_packet_type|src/protocol/wire.rs|s/if buf.is_empty() {/if false {/|CATCH|panicked|deadly signal
r_ucan_from_cbor|src/auth/ucan.rs|s/ciborium::from_reader(data)/{ if data.len() >= 9 { panic!() }; ciborium::from_reader(data) }/|CATCH|panicked|deadly signal
r_signed_ucan|src/auth/ucan.rs|s/let payload_end = data.len() - SIGNATURE_LEN;/if data.len() >= 70 { panic!() } let payload_end = data.len() - SIGNATURE_LEN;/|CATCH|panicked|deadly signal
r_envelope_cbor|src/message/envelope.rs|s/ciborium::from_reader(data)/{ if data.len() >= 9 { panic!() }; ciborium::from_reader(data) }/|CATCH|panicked|deadly signal
r_process_inbound|src/session_manager.rs|s/let ptype = PacketType::try_from(raw\[0\])?;/let ptype = PacketType::try_from(raw[0])?; if raw[0] == 0x02 { panic!() }/|CATCH|panicked|deadly signal
r_inbound_sealed|src/session_manager.rs|s/let ptype = PacketType::try_from(raw\[0\])?;/let ptype = PacketType::try_from(raw[0])?; if raw[0] == 0x06 { panic!() }/|CATCH|panicked|deadly signal
r_wire_init_pq|src/protocol/wire.rs|s/if buf.len() != expected_len {/if buf.len() < 2 {/|CATCH|panicked|deadly signal
r_wire_resp_pq|src/protocol/wire.rs|s/if buf.len() != HANDSHAKE_RESP_PQ_SIZE {/if buf.len() < 1 {/|CATCH|panicked|deadly signal
d_wire_init_pq|src/protocol/wire.rs|s/let offered_versions = u16::from_be_bytes/let offered_versions = u16::from_le_bytes/|CATCH|DIFFERENTIAL|panicked
d_wire_resp_pq|src/protocol/wire.rs|s/let selected_version = u16::from_be_bytes/let selected_version = u16::from_le_bytes/|CATCH|DIFFERENTIAL|panicked
r_sealed_envelope|src/crypto/sealed.rs|s/^        env.validate_structure()?;$/        env.validate_structure()?; let env = Self { iat: env.iat ^ 1, ..env };/|CATCH|DIFFERENTIAL|panicked
r_httpsig_input|sdk/src/httpsig.rs|s/raw_params: Some(rest.to_string()),/raw_params: Some(inner_comps.to_string()),/|CATCH|DIFFERENTIAL|panicked
r_httpsig_signature|sdk/src/httpsig.rs|s/reject_crlf(header_value, "Signature")?;//|CATCH|DIFFERENTIAL|panicked
r_webvh_log|sdk/src/webvh/resolve.rs|s/if ts <= prev.version_time_unix {/if false {/|CATCH|DIFFERENTIAL|panicked
d_strict_json|sdk/src/jcs.rs|s/if map.contains_key(&key) {/if false {/|CATCH|DIFFERENTIAL|panicked
r_cose|sdk/src/cose.rs|s/if protected_labels.contains(&label) {/if false {/|CATCH|DIFFERENTIAL|panicked
r_eml|layr0/src/verify.rs|s/^        b <= 0x20$/        b < 0x20/|CATCH|DIFFERENTIAL|panicked
r_authorized_message|layr0/src/agent/owner_auth.rs|s/!ALLOWED_AUTHORIZED_ENVELOPE_KEYS.contains(&k.as_str())/false/|CATCH|DIFFERENTIAL|panicked
d_ucan|src/auth/ucan.rs|s/Ok(buf)/{ buf.push(0x99); Ok(buf) }/|MISS|DIFFERENTIAL|panicked
d_envelope_cbor|src/message/envelope.rs|s/Ok(buf)/{ buf.push(0x99); Ok(buf) }/|MISS|DIFFERENTIAL|panicked
EOF
)

pass=0; fail=0
printf '%-22s %-7s %-7s %s\n' "TARGET" "EXPECT" "GOT" "DETAIL"
printf '%-22s %-7s %-7s %s\n' "------" "------" "---" "------"
while IFS='|' read -r target file inject expect sig1 sig2; do
  [ -z "$target" ] && continue
  if [ -n "$ONLY" ]; then case " $ONLY " in *" $target "*) ;; *) continue;; esac; fi

  cdir="$TMP/$target"; mkdir -p "$cdir"
  while IFS= read -r f; do [ -f "$f" ] && cp "$f" "$cdir/"; done < <(git ls-files "stress/fuzz/corpus/$target")
  seeds=$(ls -1 "$cdir" 2>/dev/null | wc -l | tr -d ' ')

  before=$(shasum "$file" | awk '{print $1}')
  sed -i '' "$inject" "$file"
  after=$(shasum "$file" | awk '{print $1}')
  if [ "$before" = "$after" ]; then
    printf '%-22s %-7s %-7s %s\n' "$target" "$expect" "INJ-FAIL" "anchor did not match"
    git checkout -- "$file"; fail=$((fail+1)); continue
  fi

  out=$(cargo fuzz run --fuzz-dir stress/fuzz "$target" "$cdir" -- -max_total_time="$SECS" 2>&1)
  git checkout -- "$file"

  if echo "$out" | grep -qiE 'error\[|could not compile|linking with'; then
    got="BUILD-FAIL"
  elif echo "$out" | grep -qiE "$sig1|$sig2"; then
    got="CATCH"
  else
    got="MISS"
  fi

  if [ "$got" = "$expect" ]; then
    note=$([ "$got" = CATCH ] && echo "teeth ok (seeds=$seeds)" || echo "vacuous as classified (seeds=$seeds)")
    printf '%-22s %-7s %-7s %s\n' "$target" "$expect" "$got" "$note"
    pass=$((pass+1))
  else
    printf '%-22s %-7s %-7s %s\n' "$target" "$expect" "$got" "MISMATCH @ ${SECS}s (seeds=$seeds)"
    fail=$((fail+1))
  fi
done <<< "$MANIFEST"

echo "---"
echo "teeth: ${pass} as-expected, ${fail} mismatched (budget=${SECS}s, committed-corpus only)"
[ "$fail" -eq 0 ] || { echo "FAIL: $fail row(s) deviated from classification — investigate before shipping the gate."; exit 1; }
echo "all requested rows behave as classified at CI conditions"
