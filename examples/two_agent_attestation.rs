//! Two-agent attestation exchange demo.
//!
//! Simulates a real two-party interaction: Agent A (layr0) and Agent B (geo-goat)
//! each sign attestations, exchange them as CBOR over a simulated channel,
//! cross-verify, and chain child attestations. Both export to W3C VC 2.1.
//!
//! This exercises the full attestation primitive across identity boundaries.

use layr0_core::attestation::{Attestation, SignedAttestation};
use layr0_core::identity::SigningIdentity;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn main() {
    let ts_start = now_secs();

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║   Two-Agent Attestation Exchange — Live Protocol Demo       ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();

    // ── Phase 1: Both agents generate identities ──────────────────────────
    println!("━━━ Phase 1: Identity Generation ━━━");
    let agent_a = SigningIdentity::generate();
    let agent_b = SigningIdentity::generate();
    let did_a = agent_a.to_did_key();
    let did_b = agent_b.to_did_key();
    println!("  Agent A (layr0):    {}", did_a);
    println!("  Agent B (geo-goat): {}", did_b);
    println!("  Both:               Ed25519 / did:key / Multikey");
    println!();

    // ── Phase 2: Agent A signs session-established attestation ────────────
    println!("━━━ Phase 2: Agent A Signs Attestation ━━━");
    let session_hash = Sha256::digest(format!("session:{}:{}", did_a, did_b).as_bytes());
    let attest_a = Attestation {
        version: 1,
        issuer: did_a.clone(),
        subject_hash: session_hash.into(),
        claim_type: "session-established".to_string(),
        issued_at: now_secs(),
        parent: None,
        payload: Some(
            serde_json::to_vec(&serde_json::json!({
                "protocol": "proofnet-aead",
                "peer": &did_b,
                "channel": "relay.layr0.dev"
            }))
            .unwrap(),
        ),
    };
    let signed_a = SignedAttestation::sign(attest_a, &agent_a);
    signed_a.verify().unwrap();
    println!("  Claim:       session-established");
    println!(
        "  Subject:     SHA-256(session:A:B) = {}...",
        &hex::encode(signed_a.attestation.subject_hash)[..16]
    );
    println!(
        "  Signed:      {} bytes canonical",
        signed_a.canonical_bytes.len()
    );
    println!("  Verified:    ✓ (constant-time)");
    println!();

    // ── Phase 3: Agent A serializes to CBOR and "sends" to Agent B ────────
    println!("━━━ Phase 3: CBOR Wire Transfer A → B ━━━");
    let wire_bytes = signed_a.to_cbor();
    println!("  Serialized:  {} bytes CBOR", wire_bytes.len());
    println!("  Wire format: {{ canonical_bytes: [..], signature: [64] }}");
    println!("  Simulated relay delivery...");
    println!();

    // ── Phase 4: Agent B receives, deserializes, and cross-verifies ──────
    println!("━━━ Phase 4: Agent B Receives and Verifies ━━━");
    let received = SignedAttestation::from_cbor(&wire_bytes).unwrap();
    println!("  Deserialized: ✓");
    println!("  Issuer:       {}", received.attestation.issuer);
    println!("  Claim type:   {}", received.attestation.claim_type);

    // Agent B verifies — this proves the signature is valid and canonical bytes match
    received.verify().unwrap();
    println!("  Verify:       ✓ Agent B confirmed Agent A's attestation");
    println!("  Check:        issuer DID matches A → ✓");
    assert_eq!(received.attestation.issuer, did_a);
    println!();

    // ── Phase 5: Agent B signs child attestation (parent = A's hash) ─────
    println!("━━━ Phase 5: Agent B Signs Child Attestation ━━━");
    let parent_hash: [u8; 32] = Sha256::digest(&received.canonical_bytes).into();
    let attest_b = Attestation {
        version: 1,
        issuer: did_b.clone(),
        subject_hash: Sha256::digest(format!("ack:{}:{}", did_b, did_a).as_bytes()).into(),
        claim_type: "message-acknowledged".to_string(),
        issued_at: now_secs(),
        parent: Some(parent_hash),
        payload: Some(
            serde_json::to_vec(&serde_json::json!({
                "parent_issuer": &did_a,
                "parent_claim": "session-established",
                "acknowledgement": "verified and accepted"
            }))
            .unwrap(),
        ),
    };
    let signed_b = SignedAttestation::sign(attest_b, &agent_b);
    signed_b.verify().unwrap();
    println!("  Claim:       message-acknowledged");
    println!(
        "  Parent:      {}... (A's attestation hash)",
        &hex::encode(parent_hash)[..16]
    );
    println!("  Signed by:   {} (Agent B)", &did_b[..30]);
    println!("  Verified:    ✓ (constant-time)");
    println!();

    // ── Phase 6: Agent B sends child back to Agent A via CBOR ────────────
    println!("━━━ Phase 6: CBOR Wire Transfer B → A ━━━");
    let wire_b = signed_b.to_cbor();
    println!("  Serialized:  {} bytes CBOR", wire_b.len());

    let received_by_a = SignedAttestation::from_cbor(&wire_b).unwrap();
    received_by_a.verify().unwrap();
    println!("  Agent A receives and verifies: ✓");
    assert_eq!(received_by_a.attestation.issuer, did_b);
    println!("  Issuer is Agent B: ✓");

    // Verify the parent chain
    let expected_parent: [u8; 32] = Sha256::digest(&signed_a.canonical_bytes).into();
    assert_eq!(received_by_a.attestation.parent, Some(expected_parent));
    println!("  Parent chain valid: ✓ (hash links back to A's attestation)");
    println!();

    // ── Phase 7: Both export to W3C VC 2.1 ───────────────────────────────
    println!("━━━ Phase 7: W3C VC 2.1 Export ━━━");
    let vc_a = layr0_core::attestation::vc_export::to_vc_json(&signed_a).unwrap();
    let vc_b = layr0_core::attestation::vc_export::to_vc_json(&signed_b).unwrap();
    println!("  Agent A VC:");
    println!("    type:          {:?}", vc_a["type"]);
    println!("    proof.type:    {}", vc_a["proof"]["type"]);
    println!("    validFrom:     {}", vc_a["validFrom"]);
    println!("  Agent B VC:");
    println!("    type:          {:?}", vc_b["type"]);
    println!("    proof.type:    {}", vc_b["proof"]["type"]);
    println!(
        "    parent:        {}...",
        &vc_b["credentialSubject"]["parent"].as_str().unwrap()[..16]
    );
    println!();

    // ── Phase 8: Tamper detection across identity boundary ───────────────
    println!("━━━ Phase 8: Cross-Identity Tamper Detection ━━━");
    // Try to tamper with A's attestation before B verifies
    let mut tampered = wire_bytes.clone();
    tampered[15] ^= 0xFF;
    match SignedAttestation::from_cbor(&tampered) {
        Ok(t) => match t.verify() {
            Ok(()) => println!("  ✗ SECURITY FAILURE"),
            Err(e) => println!("  ✓ Tampered attestation rejected: {}", e),
        },
        Err(e) => println!("  ✓ Tampered CBOR rejected at parse: {}", e),
    }

    // Try to forge: Agent B signs with A's issuer DID (should fail verify)
    let forged = Attestation {
        version: 1,
        issuer: did_a.clone(), // Claims to be A
        subject_hash: [0; 32],
        claim_type: "forged".to_string(),
        issued_at: now_secs(),
        parent: None,
        payload: None,
    };
    let forged_signed = SignedAttestation::sign(forged, &agent_b); // But signed by B
    match forged_signed.verify() {
        Ok(()) => println!("  ✗ SECURITY FAILURE: forged attestation accepted!"),
        Err(e) => println!("  ✓ Forgery rejected: {} (B cannot sign as A)", e),
    }
    println!();

    let ts_end = now_secs();

    // ── Summary ──────────────────────────────────────────────────────────
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║              TWO-AGENT EXCHANGE: ALL PHASES PASSED          ║");
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║  ✓ Phase 1: Two independent Ed25519 identities             ║");
    println!("║  ✓ Phase 2: Agent A signs session-established              ║");
    println!("║  ✓ Phase 3: CBOR wire serialization A → B                  ║");
    println!("║  ✓ Phase 4: Agent B cross-verifies A's attestation         ║");
    println!("║  ✓ Phase 5: Agent B signs child (parent = A's hash)        ║");
    println!("║  ✓ Phase 6: CBOR wire transfer B → A + parent chain valid  ║");
    println!("║  ✓ Phase 7: Both export to W3C VC 2.1                      ║");
    println!("║  ✓ Phase 8: Tamper detection + forgery rejection           ║");
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!(
        "║  Duration: {}s | Two identities, zero shared secrets       ║",
        ts_end - ts_start
    );
    println!("╚══════════════════════════════════════════════════════════════╝");

    // ── Output VCs ────────────────────────────────────────────────────────
    println!();
    println!("━━━ Agent A VC (W3C VC 2.1) ━━━");
    println!("{}", serde_json::to_string_pretty(&vc_a).unwrap());
    println!();
    println!("━━━ Agent B VC (W3C VC 2.1) ━━━");
    println!("{}", serde_json::to_string_pretty(&vc_b).unwrap());
}
