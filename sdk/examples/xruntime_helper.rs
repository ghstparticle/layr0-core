//! Cross-runtime ML-DSA-65 interop helper used by `tests/xruntime/run.sh` (U12).
//!
//! Subcommands:
//! - `emit`: generates an ML-DSA-65 keypair and prints JSON artifacts (raw sig,
//!   COSE_Sign1 delegation, and RFC 9421 `sig2` HTTP request) to stdout for
//!   verification in Cloudflare `workerd`.
//! - `verify`: reads JSON `{ pk_raw_b64, pk_spki_b64?, msg_b64, sig_b64 }` from
//!   stdin (produced by `workerd` or macOS Secure Enclave) and verifies in Rust.

use std::io::Read;

use base64::prelude::*;
use serde::{Deserialize, Serialize};

use layr0_core::identity::{MlDsa65KeyPair, MlDsa65PublicKey};
use layr0_sdk::delegation_v2::{issue_delegation_mldsa65, DelegationV2Payload, PolicyPredicate};
use layr0_sdk::httpsig::sign_http_request;

#[derive(Serialize)]
struct EmitBundle {
    pk_raw_b64: String,
    pk_spki_b64: String,
    raw_msg_b64: String,
    raw_sig_b64: String,
    cose_sign1_b64: String,
    httpsig_method: String,
    httpsig_target_uri: String,
    httpsig_content_digest: String,
    httpsig_date: String,
    httpsig_signature_input: String,
    httpsig_signature: String,
}

#[derive(Deserialize)]
struct VerifyRequest {
    pk_raw_b64: String,
    #[serde(default)]
    pk_spki_b64: Option<String>,
    msg_b64: String,
    sig_b64: String,
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    match arg.as_str() {
        "emit" => cmd_emit(),
        "verify" => cmd_verify(),
        _ => {
            eprintln!("usage: xruntime_helper <emit|verify>");
            std::process::exit(2);
        }
    }
}

fn cmd_emit() {
    let kp = MlDsa65KeyPair::generate().expect("ML-DSA-65 keygen");
    let pk_raw = kp.public_key().as_bytes();
    let pk_spki = kp.public_key().to_spki();

    // 1. Raw ML-DSA-65 signature (empty context)
    let raw_msg = b"layr0-xruntime-mldsa65-raw-v2";
    let raw_sig = kp.sign(raw_msg).expect("raw sign");

    // 2. COSE_Sign1 (-49) delegation
    let dlg = DelegationV2Payload {
        iss: "did:webvh:QmXruntimeAgent000000000000000000000000000001:layr0.dev".into(),
        aud: "did:webvh:QmXruntimeSvc00000000000000000000000000000001:multimail.dev".into(),
        sub: "did:webvh:QmXruntimeAgent000000000000000000000000000001:layr0.dev".into(),
        cmd: "/email/send".into(),
        pol: vec![PolicyPredicate::FromEquals("agent@layr0.dev".into()).to_raw()],
        nonce: vec![0x77; 16],
        nbf: Some(1_796_726_300),
        exp: 1_796_812_800,
        prf: vec![],
        meta: None,
    };
    let cose_bytes = issue_delegation_mldsa65(&dlg, &kp).expect("cose sign1");

    // 3. RFC 9421 `sig2` (`alg="ml-dsa-65"`)
    let method = "POST";
    let target_uri = "https://directory.layr0.dev/cards";
    let body = br#"{"did":"did:webvh:QmXruntimeAgent000000000000000000000000000001:layr0.dev"}"#;
    let headers = sign_http_request(
        method,
        target_uri,
        body,
        1_796_726_400,
        300,
        "xruntime-nonce-42",
        None,
        Some(&kp),
        None,
    )
    .expect("rfc9421 sign");

    let bundle = EmitBundle {
        pk_raw_b64: BASE64_STANDARD.encode(pk_raw),
        pk_spki_b64: BASE64_STANDARD.encode(pk_spki),
        raw_msg_b64: BASE64_STANDARD.encode(raw_msg),
        raw_sig_b64: BASE64_STANDARD.encode(raw_sig.as_bytes()),
        cose_sign1_b64: BASE64_STANDARD.encode(&cose_bytes),
        httpsig_method: method.into(),
        httpsig_target_uri: target_uri.into(),
        httpsig_content_digest: headers.content_digest,
        httpsig_date: headers.date,
        httpsig_signature_input: headers.signature_input,
        httpsig_signature: headers.signature,
    };

    println!(
        "{}",
        serde_json::to_string(&bundle).expect("serialize emit bundle")
    );
}

fn cmd_verify() {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .expect("read stdin");
    let req: VerifyRequest = serde_json::from_str(&input).expect("parse verify JSON");

    let pk_raw_bytes = BASE64_STANDARD
        .decode(req.pk_raw_b64.trim())
        .expect("decode pk_raw_b64");
    let msg_bytes = BASE64_STANDARD
        .decode(req.msg_b64.trim())
        .expect("decode msg_b64");
    let sig_bytes = BASE64_STANDARD
        .decode(req.sig_b64.trim())
        .expect("decode sig_b64");

    let pk_from_raw = MlDsa65PublicKey::from_bytes(&pk_raw_bytes).expect("valid 1952-byte raw pk");
    pk_from_raw
        .verify_slice(&msg_bytes, &sig_bytes)
        .expect("Rust ML-DSA-65 verify from raw pk MUST succeed");

    // Ensure tampered message fails in Rust
    let mut bad_msg = msg_bytes.clone();
    bad_msg.push(0x01);
    assert!(
        pk_from_raw.verify_slice(&bad_msg, &sig_bytes).is_err(),
        "tampered message MUST fail verification"
    );

    if let Some(spki_b64) = req.pk_spki_b64 {
        let spki_bytes = BASE64_STANDARD
            .decode(spki_b64.trim())
            .expect("decode pk_spki_b64");
        let pk_from_spki =
            MlDsa65PublicKey::from_spki(&spki_bytes).expect("valid 1974-byte SPKI pk");
        assert_eq!(pk_from_spki, pk_from_raw, "SPKI pk must equal raw pk");
        pk_from_spki
            .verify_slice(&msg_bytes, &sig_bytes)
            .expect("Rust ML-DSA-65 verify from SPKI MUST succeed");
    }

    println!(r#"{{"ok":true}}"#);
}
