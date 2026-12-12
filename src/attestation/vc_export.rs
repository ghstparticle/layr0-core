//! W3C VC 2.1 export adapter for SignedAttestation.
//!
//! One-way export only — no `from_vc_json()`. The VC JSON is a lossy projection
//! (omits payload, canonical_bytes; includes version in credentialSubject for
//! format identification) and cannot reconstruct a full SignedAttestation.
//!
//! IMPORTANT: This is VC 2.1 *structural* conformance — the JSON uses the VC 2.1
//! envelope shape but the proof block uses a custom proof type
//! (`ProofNetEd25519Signature2024`), NOT a W3C Data Integrity cryptosuite.
//! The signature covers CBOR canonical_bytes, not VC-canonicalized inputs.

use sha2::{Digest, Sha256};

use super::{AttestationError, SignedAttestation};

/// Export a SignedAttestation as a W3C VC 2.1 JSON envelope.
///
/// Requires `did:key:` issuer (returns error for other DID methods).
/// The output is structurally VC 2.1 conformant with a custom proof type.
pub fn to_vc_json(attestation: &SignedAttestation) -> Result<serde_json::Value, AttestationError> {
    let did = &attestation.attestation.issuer;
    let multibase_key = did.strip_prefix("did:key:").ok_or_else(|| {
        AttestationError::InvalidIssuer(format!("VC export requires did:key issuer, got: {}", did))
    })?;

    let valid_from = iso8601_from_unix(attestation.attestation.issued_at);
    let proof_value = multibase_encode(&attestation.signature);
    let canonical_hash = hex::encode(Sha256::digest(&attestation.canonical_bytes));
    let verification_method = format!("{}#{}", did, multibase_key);

    let mut credential_subject = serde_json::json!({
        "type": "ProofNetClaim",
        "claimType": attestation.attestation.claim_type,
        "subjectHash": hex::encode(attestation.attestation.subject_hash),
        "version": attestation.attestation.version,
    });

    // Only include parent if present
    if let Some(parent_hash) = attestation.attestation.parent {
        credential_subject["parent"] = serde_json::Value::String(hex::encode(parent_hash));
    }

    Ok(serde_json::json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/undefined-terms/v2"
        ],
        "type": ["VerifiableCredential", "ProofNetAttestation"],
        "issuer": did,
        "validFrom": valid_from,
        "credentialSubject": credential_subject,
        "proof": {
            "type": "ProofNetEd25519Signature2024",
            "verificationMethod": verification_method,
            "proofPurpose": "assertionMethod",
            "proofValue": proof_value,
            "canonicalBytesHash": canonical_hash,
        }
    }))
}

/// Convert a Unix timestamp (seconds) to ISO 8601 string.
///
/// Manual conversion — no chrono dependency.
/// Format: `YYYY-MM-DDTHH:MM:SSZ`
fn iso8601_from_unix(ts: u64) -> String {
    // Days in each month (non-leap, then patched for leap years)
    const DAYS_IN_MONTH: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

    let secs_in_day: u64 = 86400;
    let remaining = ts;

    let time_of_day = remaining % secs_in_day;
    let mut days = remaining / secs_in_day;

    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    // Walk years from 1970
    let mut year: u64 = 1970;
    loop {
        let days_in_year = if is_leap(year) { 366 } else { 365 };
        if days < days_in_year {
            break;
        }
        days -= days_in_year;
        year += 1;
    }

    // Walk months
    let mut month: u64 = 0;
    let mut month_found = false;
    for m in 0..12 {
        let dim = if m == 1 && is_leap(year) {
            29
        } else {
            DAYS_IN_MONTH[m as usize]
        };
        if days < dim {
            month = m;
            month_found = true;
            break;
        }
        days -= dim;
    }
    // Safety: the year loop above guarantees days < 365/366, so the month
    // loop always finds a match. If we somehow get here, the year loop has
    // a bug — fail loudly rather than produce a wrong date.
    debug_assert!(
        month_found,
        "month loop should always find a match (days was within year bounds)"
    );

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month + 1,
        days + 1,
        hours,
        minutes,
        seconds
    )
}

/// Check if a year is a leap year.
fn is_leap(year: u64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Multibase base58btc encoding (prefix 'z').
fn multibase_encode(bytes: &[u8]) -> String {
    format!("z{}", bs58::encode(bytes).into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{Attestation, SignedAttestation};
    use crate::identity::SigningIdentity;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn make_signed_attestation(identity: &SigningIdentity) -> SignedAttestation {
        let attestation = Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0xAB; 32],
            claim_type: "session-established".to_string(),
            issued_at: now_secs(),
            parent: None,
            payload: None,
        };
        SignedAttestation::sign(attestation, identity)
    }

    #[test]
    fn to_vc_json_produces_valid_structure() {
        let identity = SigningIdentity::generate();
        let signed = make_signed_attestation(&identity);
        let vc = to_vc_json(&signed).unwrap();

        // Check @context
        let context = vc["@context"].as_array().unwrap();
        assert_eq!(context.len(), 2);
        assert_eq!(context[0], "https://www.w3.org/ns/credentials/v2");
        assert_eq!(
            context[1],
            "https://www.w3.org/ns/credentials/undefined-terms/v2"
        );

        // Check type
        let types = vc["type"].as_array().unwrap();
        assert!(types.contains(&serde_json::json!("VerifiableCredential")));
        assert!(types.contains(&serde_json::json!("ProofNetAttestation")));

        // Check issuer
        assert_eq!(vc["issuer"].as_str().unwrap(), identity.to_did_key());

        // Check validFrom is ISO 8601
        let valid_from = vc["validFrom"].as_str().unwrap();
        assert!(valid_from.ends_with('Z'));
        assert_eq!(valid_from.len(), 20); // YYYY-MM-DDTHH:MM:SSZ

        // Check credentialSubject
        let subject = &vc["credentialSubject"];
        assert_eq!(subject["type"], "ProofNetClaim");
        assert_eq!(subject["claimType"], "session-established");
        assert!(subject["subjectHash"].as_str().is_some());
        assert_eq!(subject["version"], 1);
        // No parent since it's None
        assert!(subject.get("parent").is_none());

        // Check proof
        let proof = &vc["proof"];
        assert_eq!(proof["type"], "ProofNetEd25519Signature2024");
        assert_eq!(proof["proofPurpose"], "assertionMethod");
        assert!(proof["proofValue"].as_str().unwrap().starts_with('z'));
        assert!(proof["canonicalBytesHash"].as_str().is_some());
    }

    #[test]
    fn to_vc_json_non_did_key_rejects() {
        let identity = SigningIdentity::generate();
        let attestation = Attestation {
            version: 1,
            issuer: "did:web:example.com".to_string(),
            subject_hash: [0; 32],
            claim_type: "test".to_string(),
            issued_at: now_secs(),
            parent: None,
            payload: None,
        };
        // Sign with real identity (the issuer field is just a string in the struct)
        let signed = SignedAttestation::sign(attestation, &identity);
        let result = to_vc_json(&signed);
        assert!(matches!(result, Err(AttestationError::InvalidIssuer(_))));
    }

    #[test]
    fn proof_type_is_custom() {
        let identity = SigningIdentity::generate();
        let signed = make_signed_attestation(&identity);
        let vc = to_vc_json(&signed).unwrap();
        // Must NOT be DataIntegrityProof
        assert_eq!(vc["proof"]["type"], "ProofNetEd25519Signature2024");
        assert_ne!(vc["proof"]["type"], "DataIntegrityProof");
    }

    #[test]
    fn verification_method_matches_did_fragment() {
        let identity = SigningIdentity::generate();
        let signed = make_signed_attestation(&identity);
        let vc = to_vc_json(&signed).unwrap();

        let did = identity.to_did_key();
        let multibase_key = did.strip_prefix("did:key:").unwrap();
        let expected_vm = format!("{}#{}", did, multibase_key);
        assert_eq!(
            vc["proof"]["verificationMethod"].as_str().unwrap(),
            expected_vm
        );
    }

    #[test]
    fn valid_from_iso8601() {
        let identity = SigningIdentity::generate();
        let signed = make_signed_attestation(&identity);
        let vc = to_vc_json(&signed).unwrap();
        let valid_from = vc["validFrom"].as_str().unwrap();
        // Should be YYYY-MM-DDTHH:MM:SSZ
        assert!(valid_from.contains('T'));
        assert!(valid_from.ends_with('Z'));
    }

    #[test]
    fn proof_value_is_multibase_base58btc() {
        let identity = SigningIdentity::generate();
        let signed = make_signed_attestation(&identity);
        let vc = to_vc_json(&signed).unwrap();

        let proof_value = vc["proof"]["proofValue"].as_str().unwrap();
        assert!(
            proof_value.starts_with('z'),
            "multibase base58btc must start with 'z'"
        );

        // Decode and verify it matches original signature
        let decoded = bs58::decode(&proof_value[1..]).into_vec().unwrap();
        assert_eq!(decoded, signed.signature.to_vec());
    }

    #[test]
    fn canonical_bytes_hash_matches() {
        let identity = SigningIdentity::generate();
        let signed = make_signed_attestation(&identity);
        let vc = to_vc_json(&signed).unwrap();

        let expected_hash = hex::encode(sha2::Sha256::digest(&signed.canonical_bytes));
        assert_eq!(
            vc["proof"]["canonicalBytesHash"].as_str().unwrap(),
            expected_hash
        );
    }

    #[test]
    fn credential_subject_includes_version() {
        let identity = SigningIdentity::generate();
        let signed = make_signed_attestation(&identity);
        let vc = to_vc_json(&signed).unwrap();
        assert_eq!(vc["credentialSubject"]["version"], 1);
    }

    #[test]
    fn signature_in_proof_is_verifiable() {
        let identity = SigningIdentity::generate();
        let signed = make_signed_attestation(&identity);
        let vc = to_vc_json(&signed).unwrap();

        // Extract proofValue, decode, and verify against original canonical_bytes
        let proof_value = vc["proof"]["proofValue"].as_str().unwrap();
        let sig_bytes = bs58::decode(&proof_value[1..]).into_vec().unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();

        let verifying_key = identity.verifying_key();
        use ed25519_dalek::Verifier;
        assert!(verifying_key
            .verify(&signed.canonical_bytes, &signature)
            .is_ok());
    }

    #[test]
    fn parent_included_when_present() {
        let identity = SigningIdentity::generate();
        let attestation = Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [0xAB; 32],
            claim_type: "test".to_string(),
            issued_at: now_secs(),
            parent: Some([0xCC; 32]),
            payload: None,
        };
        let signed = SignedAttestation::sign(attestation, &identity);
        let vc = to_vc_json(&signed).unwrap();

        let parent = vc["credentialSubject"]["parent"].as_str().unwrap();
        assert_eq!(parent, hex::encode([0xCC; 32]));
    }

    // -- iso8601_from_unix tests --

    #[test]
    fn iso8601_epoch() {
        assert_eq!(iso8601_from_unix(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn iso8601_known_date() {
        // 2024-01-15T12:30:00Z = 1705321800
        assert_eq!(iso8601_from_unix(1705321800), "2024-01-15T12:30:00Z");
    }

    #[test]
    fn iso8601_leap_year() {
        // 2024-02-29T00:00:00Z = 1709164800
        assert_eq!(iso8601_from_unix(1709164800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn iso8601_dec_31_non_leap() {
        // 2023-12-31T23:59:59Z = 1704067199
        assert_eq!(iso8601_from_unix(1704067199), "2023-12-31T23:59:59Z");
    }

    #[test]
    fn iso8601_dec_31_leap_year() {
        // 2024-12-31T23:59:59Z = 1735689599
        assert_eq!(iso8601_from_unix(1735689599), "2024-12-31T23:59:59Z");
    }
}
