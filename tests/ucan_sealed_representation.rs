//! Round-2 release-review P0 regression: the SignedUcan representation is
//! authenticated — the parsed token can never disagree with the signed bytes.
//!
//! On 04bff7c, `SignedUcan { pub token, pub raw }` allowed this exploit from
//! outside the crate:
//!
//! ```compile_fail
//! # // Sealed representation: field access no longer compiles.
//! # use layr0_core::auth::ucan::{SignedUcan, UcanToken};
//! fn widen(signed: &mut SignedUcan) {
//!     signed.token.cmd = "/".to_string();   // E0616: field is private
//!     signed.token.sub = "did:key:attacker".to_string();
//! }
//! ```
//!
//! `verify_signature` authenticated only `raw` while `validate_chain`
//! authorized from `token`, so the mutation above passed validation under the
//! unchanged signature. Fields are now private; construction is only via
//! `sign()`/`from_bytes()`, both of which guarantee token == parse(raw).

use layr0_core::auth::ucan::{validate_chain, SignedUcan, UcanToken};
use layr0_core::identity::SigningIdentity;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn narrow_token(issuer: &SigningIdentity, sub: &str) -> UcanToken {
    UcanToken {
        iss: issuer.to_did_key(),
        aud: issuer.to_did_key(),
        sub: sub.to_string(),
        cmd: "/narrow/capability".to_string(),
        pol: vec![],
        exp: now() + 300,
        nonce: vec![1, 2, 3, 4],
        prf: vec![],
    }
}

/// The round-2 exploit, replayed at the only mutation surface left: bytes.
/// Re-encode a widened token payload with the ORIGINAL signature appended.
/// `from_bytes` parses it, but signature verification must reject it —
/// authorization can never see a widened token under the narrow signature.
#[test]
fn widened_payload_under_original_signature_is_rejected() {
    let issuer = SigningIdentity::generate();
    let signed = narrow_token(&issuer, &issuer.to_did_key())
        .sign(&issuer)
        .unwrap();

    let mut widened = signed.token().clone();
    widened.cmd = "/".to_string(); // widen the capability
    let mut tampered_raw = widened.to_cbor().unwrap();
    tampered_raw.extend_from_slice(signed.signature_bytes());

    let tampered = SignedUcan::from_bytes(&tampered_raw).unwrap();
    // The parsed token IS the widened one (representation is consistent)...
    assert_eq!(tampered.token().cmd, "/");
    // ...but the chain must fail signature validation.
    let mut roots = HashSet::new();
    roots.insert(issuer.to_did_key());
    let verdict = validate_chain(&[tampered], &roots, None, None, None);
    assert!(
        verdict.is_err(),
        "widened payload under the original narrow signature must not validate"
    );
}

/// Token↔raw agreement: from_bytes(x).token() is exactly the parse of x's
/// payload, and to_bytes() round-trips.
#[test]
fn from_bytes_token_matches_signed_payload() {
    let issuer = SigningIdentity::generate();
    let signed = narrow_token(&issuer, "did:key:zSubject")
        .sign(&issuer)
        .unwrap();

    let reparsed = SignedUcan::from_bytes(signed.to_bytes()).unwrap();
    assert_eq!(reparsed.token().cmd, signed.token().cmd);
    assert_eq!(reparsed.token().sub, signed.token().sub);
    assert_eq!(reparsed.to_bytes(), signed.to_bytes());
    assert_eq!(
        UcanToken::from_cbor(signed.payload_bytes()).unwrap().cmd,
        signed.token().cmd,
        "token() must be exactly the parse of the signed payload"
    );
}
