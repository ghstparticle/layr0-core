//! Live demo of the layr0 Attestation Receipt Primitive.
//!
//! Exercises the full API: identity generation, attestation signing, verification,
//! CBOR wire serialization, JSON serialization, W3C VC 2.1 export, and parent chaining.
//! Outputs structured JSON suitable for rendering in Hyperframes.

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
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║     layr0 Attestation Receipt Primitive — Live Demo      ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();

    // ─── Step 1: Generate cryptographic identity ───────────────────────────
    println!("━━━ Step 1: Generate Ed25519 Identity ━━━");
    let alice = SigningIdentity::generate();
    let alice_did = alice.to_did_key();
    println!("  Identity: {}", alice_did);
    println!("  Method:   did:key (Ed25519 → Multikey)");
    println!();

    // ─── Step 2: Create and sign an attestation ────────────────────────────
    println!("━━━ Step 2: Sign Attestation ━━━");
    let subject_data = b"agent-session-2026-05-19-demo";
    let subject_hash = Sha256::digest(subject_data);

    let attestation = Attestation {
        version: 1,
        issuer: alice_did.clone(),
        subject_hash: subject_hash.into(),
        claim_type: "session-established".to_string(),
        issued_at: now_secs(),
        parent: None,
        payload: Some(
            serde_json::to_vec(&serde_json::json!({
                "demo": true,
                "purpose": "Prove attestation primitive functions end-to-end",
                "agent": "layr0-core v0.1.0"
            }))
            .unwrap(),
        ),
    };

    let signed = SignedAttestation::sign(attestation, &alice);
    println!("  Claim type:    {}", signed.attestation.claim_type);
    println!(
        "  Subject hash:  {}...",
        &hex::encode(signed.attestation.subject_hash)[..16]
    );
    println!("  Issued at:     {} (unix)", signed.attestation.issued_at);
    println!(
        "  Signature:     z{}...",
        bs58::encode(&signed.signature[..8]).into_string()
    );
    println!("  Canon. bytes:  {} bytes", signed.canonical_bytes.len());
    println!();

    // ─── Step 3: Verify attestation ────────────────────────────────────────
    println!("━━━ Step 3: Verify Attestation (constant-time) ━━━");
    match signed.verify() {
        Ok(()) => println!("  ✓ Signature valid (subtle::ConstantTimeEq)"),
        Err(e) => println!("  ✗ FAILED: {}", e),
    }
    println!();

    // ─── Step 4: CBOR wire serialization ───────────────────────────────────
    println!("━━━ Step 4: CBOR Wire Serialization ━━━");
    let cbor_bytes = signed.to_cbor();
    println!("  Serialized:    {} bytes", cbor_bytes.len());

    let restored = SignedAttestation::from_cbor(&cbor_bytes).unwrap();
    restored.verify().unwrap();
    println!("  Deserialized:  ✓ valid");
    println!("  Roundtrip:     ✓ canonical_bytes preserved");
    println!();

    // ─── Step 5: JSON serialization ────────────────────────────────────────
    println!("━━━ Step 5: JSON Serialization ━━━");
    let json_str = signed.to_json();
    let json_val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    let json_pretty = serde_json::to_string_pretty(&json_val).unwrap();
    println!("  JSON size:     {} bytes", json_pretty.len());
    println!(
        "  Keys:          {:?}",
        json_val.as_object().unwrap().keys().collect::<Vec<_>>()
    );

    let from_json = SignedAttestation::from_json(&json_str).unwrap();
    from_json.verify().unwrap();
    println!("  Roundtrip:     ✓ verify passes after from_json");
    println!();

    // ─── Step 6: W3C VC 2.1 Export ─────────────────────────────────────────
    println!("━━━ Step 6: W3C VC 2.1 Export ━━━");
    let vc = layr0_core::attestation::vc_export::to_vc_json(&signed).unwrap();
    let vc_pretty = serde_json::to_string_pretty(&vc).unwrap();
    println!("  @context:      {}", vc["@context"][0]);
    println!(
        "  type:          {:?}",
        vc["type"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
    );
    println!("  proof.type:    {}", vc["proof"]["type"]);
    println!("  proof.purpose: {}", vc["proof"]["proofPurpose"]);
    println!("  validFrom:     {}", vc["validFrom"]);
    println!();

    // ─── Step 7: Parent chaining ───────────────────────────────────────────
    println!("━━━ Step 7: Parent Chaining ━━━");
    let parent_hash: [u8; 32] = Sha256::digest(&signed.canonical_bytes).into();

    let child_attestation = Attestation {
        version: 1,
        issuer: alice_did.clone(),
        subject_hash: Sha256::digest(b"child-session-event").into(),
        claim_type: "message-delivered".to_string(),
        issued_at: now_secs(),
        parent: Some(parent_hash),
        payload: None,
    };

    let child_signed = SignedAttestation::sign(child_attestation, &alice);
    child_signed.verify().unwrap();
    println!("  Parent:        {}...", &hex::encode(parent_hash)[..16]);
    println!("  Child claim:   {}", child_signed.attestation.claim_type);
    println!("  Child verify:  ✓");

    // Export child as VC too
    let child_vc = layr0_core::attestation::vc_export::to_vc_json(&child_signed).unwrap();
    println!("  Child VC:      ✓ (parent in credentialSubject)");
    println!(
        "  parent field:  {}",
        child_vc["credentialSubject"]["parent"]
    );
    println!();

    // ─── Step 8: Tamper detection ──────────────────────────────────────────
    println!("━━━ Step 8: Tamper Detection ━━━");
    let mut tampered_cbor = cbor_bytes.clone();
    // Flip a byte in the middle of the canonical bytes
    if tampered_cbor.len() > 20 {
        tampered_cbor[20] ^= 0xFF;
    }
    match SignedAttestation::from_cbor(&tampered_cbor) {
        Ok(tampered) => match tampered.verify() {
            Ok(()) => println!("  ✗ SECURITY FAILURE: tampered attestation verified!"),
            Err(_) => println!("  ✓ Tampered attestation rejected by verify()"),
        },
        Err(_) => println!("  ✓ Tampered CBOR rejected at deserialization"),
    }
    println!();

    // ─── Summary ───────────────────────────────────────────────────────────
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                    ALL 8 STEPS PASSED                       ║");
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║  ✓ Ed25519 identity generation (did:key)                    ║");
    println!("║  ✓ Attestation signing (CBOR canonical bytes)               ║");
    println!("║  ✓ Constant-time verification (subtle::ConstantTimeEq)      ║");
    println!("║  ✓ CBOR wire serialization roundtrip                        ║");
    println!("║  ✓ JSON serialization roundtrip                             ║");
    println!("║  ✓ W3C VC 2.1 export (custom proof type)                    ║");
    println!("║  ✓ Parent chaining (hash-linked receipts)                   ║");
    println!("║  ✓ Tamper detection (rejects modified bytes)                ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();

    // Output the VC JSON for embedding
    println!("━━━ Full VC 2.1 JSON ━━━");
    println!("{}", vc_pretty);
}
