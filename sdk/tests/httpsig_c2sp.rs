//! U10 conformance, strip-resistance, and property tests for RFC 9421 (`httpsig-pq` v1.0.1)
//! and JCS + detached JWS Agent Cards.

use base64::prelude::*;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

use layr0_core::identity::{MlDsa65KeyPair, MlDsa65PublicKey, SigningIdentity, VerifyingKeyAny};
use layr0_sdk::agent_card::{AgentCard, Capability};
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::httpsig::{
    build_http_signatures_jwks, build_signature_base, compute_content_digest,
    parse_signature_input, sign_http_request, verify_http_request, verify_http_signature,
    HttpRequestComponents, WELL_KNOWN_HTTPSIG_DIRECTORY,
};
use layr0_sdk::identity_v2::IdentityV2;
use layr0_sdk::signed_request::verify_legacy_http_request_v1;

#[derive(serde::Deserialize)]
struct C2spFile {
    vector: C2spVector,
}

#[derive(serde::Deserialize)]
struct C2spVector {
    private_key_seed_hex: String,
    public_key_base64: String,
    signature_base_base64: String,
    signature_base_sha256: String,
    serialized_signature_input: String,
    deterministic_signature_base64: String,
}

fn load_c2sp_mldsa65() -> C2spVector {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("tests/golden/c2sp_httpsig_pq_mldsa65.json");
    let raw = std::fs::read_to_string(&path).expect("read c2sp golden json");
    let file: C2spFile = serde_json::from_str(&raw).expect("parse c2sp golden json");
    file.vector
}

#[test]
fn c2sp_httpsig_pq_mldsa65_signature_base_and_verify_match_byte_for_byte() {
    let v = load_c2sp_mldsa65();
    let expected_base = BASE64_STANDARD.decode(&v.signature_base_base64).unwrap();
    let pk_bytes = BASE64_STANDARD.decode(&v.public_key_base64).unwrap();
    let seed = hex::decode(&v.private_key_seed_hex).unwrap();
    let kp = MlDsa65KeyPair::from_seed_slice(&seed).unwrap();
    assert_eq!(kp.public_key().as_bytes().as_slice(), pk_bytes.as_slice());

    // Reconstruct request from C2SP httpsig-pq v1.0.1 §Test vectors (ML-DSA-65).
    let req = HttpRequestComponents::new("GET", "https://example.com/foo?param=Value&Pet=dog")
        .with_header("host", "example.com")
        .with_header("date", "Mon, 06 Jul 2026 20:00:00 GMT");

    let sig_input_val = v
        .serialized_signature_input
        .strip_prefix("Signature-Input: ")
        .unwrap();
    let parsed_inputs = parse_signature_input(sig_input_val).unwrap();
    let params = parsed_inputs.get("sig1").unwrap();

    // 1. Built signature base equals `signature_base_base64` byte-for-byte.
    let built_base = build_signature_base(&req, params).unwrap();
    assert_eq!(built_base, expected_base);
    assert_eq!(
        hex::encode(Sha256::digest(&built_base)),
        v.signature_base_sha256
    );

    // 2. Vector deterministic signature verifies via RFC 9421 verifier.
    let sig_header = format!("sig1=:{}:", v.deterministic_signature_base64);
    let pk = VerifyingKeyAny::mldsa65(MlDsa65PublicKey::from_bytes(&pk_bytes).unwrap());
    verify_http_signature(
        "sig1",
        &req,
        None,
        sig_input_val,
        &sig_header,
        &pk,
        1_783_368_000,
        false, // C2SP test vector uses custom keyid "test-key-mldsa65"
    )
    .expect("C2SP ML-DSA-65 vector must verify");

    // 3. C2SP Algorithm Binding: `alg="ml-dsa-65"` with an Ed25519 key MUST fail.
    let ed = SigningIdentity::generate();
    let ed_any = VerifyingKeyAny::Ed25519(*ed.verifying_key());
    assert!(verify_http_signature(
        "sig1",
        &req,
        None,
        sig_input_val,
        &sig_header,
        &ed_any,
        1_783_368_000,
        false,
    )
    .is_err());
}

#[test]
fn dual_sig1_sig2_sign_verify_expiry_digest_and_jwks() {
    let ed = SigningIdentity::generate();
    let pq = MlDsa65KeyPair::generate().unwrap();
    let now = 1_796_726_400;
    let body = br#"{"did":"did:webvh:example"}"#;
    let url = "https://directory.layr0.dev/cards";
    let agent_jwks = format!("https://agent.example{WELL_KNOWN_HTTPSIG_DIRECTORY}");

    let headers = sign_http_request(
        "POST",
        url,
        body,
        now,
        300,
        "nonce-1234",
        Some(&ed),
        Some(&pq),
        Some(&agent_jwks),
    )
    .unwrap();

    assert_eq!(
        headers.signature_agent.as_deref(),
        Some("\"https://agent.example/.well-known/http-message-signatures-directory\"")
    );

    let req = HttpRequestComponents::new("POST", url)
        .with_header("content-digest", &headers.content_digest)
        .with_header("date", &headers.date);

    let ed_key = VerifyingKeyAny::Ed25519(*ed.verifying_key());
    let pq_key = VerifyingKeyAny::mldsa65(pq.public_key().clone());

    // Both sig1 (ed25519) and sig2 (ml-dsa-65) verify with strict keyid enforcement
    verify_http_signature(
        "sig1",
        &req,
        Some(body),
        &headers.signature_input,
        &headers.signature,
        &ed_key,
        now + 10,
        true,
    )
    .expect("sig1 verifies");
    verify_http_signature(
        "sig2",
        &req,
        Some(body),
        &headers.signature_input,
        &headers.signature,
        &pq_key,
        now + 10,
        true,
    )
    .expect("sig2 verifies");

    // Cross-algorithm mismatch MUST fail (alg="ed25519" with ML-DSA key; alg="ml-dsa-65" with Ed25519 key)
    assert!(verify_http_signature(
        "sig1",
        &req,
        Some(body),
        &headers.signature_input,
        &headers.signature,
        &pq_key,
        now + 10,
        false,
    )
    .is_err());
    assert!(verify_http_signature(
        "sig2",
        &req,
        Some(body),
        &headers.signature_input,
        &headers.signature,
        &ed_key,
        now + 10,
        false,
    )
    .is_err());

    // Expired signature (`now > expires`) MUST fail
    assert!(verify_http_signature(
        "sig2",
        &req,
        Some(body),
        &headers.signature_input,
        &headers.signature,
        &pq_key,
        now + 301,
        true,
    )
    .is_err());

    // Tampered body MUST fail content-digest check
    assert!(verify_http_signature(
        "sig2",
        &req,
        Some(b"tampered-body"),
        &headers.signature_input,
        &headers.signature,
        &pq_key,
        now + 10,
        true,
    )
    .is_err());

    // JWKS contains AKP (ML-DSA-65) and OKP (Ed25519) with matching kids
    let jwks = build_http_signatures_jwks(Some(pq.public_key()), Some(ed.verifying_key_bytes()));
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["kty"], "AKP");
    assert_eq!(keys[0]["alg"], "ML-DSA-65");
    assert_eq!(keys[0]["kid"], pq.key_id().to_base58());
    assert_eq!(keys[1]["kty"], "OKP");
    assert_eq!(keys[1]["crv"], "Ed25519");
}

#[test]
fn agent_card_jcs_jws_pair_verifies_and_rejects_stripped_mldsa() {
    let legacy = SigningIdentity::generate();
    let id_v2 = IdentityV2::create(
        "directory.layr0.dev",
        &["agents", "bob"],
        Some(legacy),
        "2026-12-08T12:00:00Z",
    )
    .unwrap();

    let mut card = AgentCard {
        version: "2.0.0".into(),
        identity: id_v2.did().to_string(),
        fingerprint: "pn:v2bob12345".into(),
        name: "bob".into(),
        description: "PQC v2 agent".into(),
        capabilities: vec![Capability {
            command: "/email/send".into(),
            description: "Send signed email".into(),
            input_schema: None,
        }],
        oversight_mode: "autonomous".into(),
        supported_message_types: vec!["invoke".into()],
        groups: vec![],
        wire_versions: vec![2, 1],
        wake_mode: None,
        signature: None,
        signatures: vec![],
    };

    card.sign_v2(id_v2.mldsa65(), id_v2.legacy_ed25519())
        .unwrap();
    assert_eq!(card.signatures.len(), 2);

    // Full verification against verified did:webvh log succeeds
    card.verify_v2_with_did_log(id_v2.verified_log()).unwrap();

    // Stripping the ML-DSA-65 JWS (leaving only Ed25519) MUST fail!
    let mut stripped = card.clone();
    stripped.signatures.remove(0);
    assert_eq!(stripped.signatures.len(), 1);
    assert!(stripped
        .verify_v2_with_did_log(id_v2.verified_log())
        .is_err());
    // Even if verifier only had the Ed25519 key, pq_companion triggers strip detection!
    let ed_only = IssuerKeySet {
        mldsa65: None,
        ed25519: Some(*id_v2.legacy_ed25519().unwrap().verifying_key()),
    };
    assert!(stripped.verify_v2(&ed_only).is_err());

    // Tampering a field invalidates signatures
    let mut tampered = card.clone();
    tampered.name = "mallory".into();
    assert!(tampered
        .verify_v2_with_did_log(id_v2.verified_log())
        .is_err());
}

#[test]
fn legacy_http_request_v1_verifier_still_accepts_during_overlap() {
    let id = SigningIdentity::generate();
    let timestamp = "1796726400000";
    let nonce = "overlap-nonce-1";
    let body = r#"{"hello":"world"}"#;
    let body_hash = hex::encode(Sha256::digest(body.as_bytes()));
    let canonical = format!(
        "proofnet-http-request-v1\nservice=directory\nmethod=POST\ntarget=/cards\ntimestamp={timestamp}\nnonce={nonce}\nbody-sha256={body_hash}"
    );
    let sig_b64 = BASE64_STANDARD.encode(id.sign(canonical.as_bytes()).to_bytes());

    let now_secs = 1_796_726_400;
    assert!(verify_legacy_http_request_v1(
        &id.to_did_key(),
        "directory",
        "POST",
        "/cards",
        timestamp,
        nonce,
        body,
        &sig_b64,
        now_secs,
    ));
    assert!(!verify_legacy_http_request_v1(
        &id.to_did_key(),
        "relay", // cross-service replay fails
        "POST",
        "/cards",
        timestamp,
        nonce,
        body,
        &sig_b64,
        now_secs,
    ));
    // P2-3: Stale timestamp beyond ±300 s window MUST fail!
    assert!(!verify_legacy_http_request_v1(
        &id.to_did_key(),
        "directory",
        "POST",
        "/cards",
        timestamp,
        nonce,
        body,
        &sig_b64,
        now_secs + 301,
    ));
    assert!(!verify_legacy_http_request_v1(
        &id.to_did_key(),
        "directory",
        "POST",
        "/cards",
        timestamp,
        nonce,
        body,
        &sig_b64,
        now_secs - 301,
    ));
}

#[test]
fn p1_4_http_request_strip_resistance_and_p2_1_p2_2_hardening() {
    let ed = SigningIdentity::generate();
    let pq = MlDsa65KeyPair::generate().unwrap();
    let now = 1_796_726_400;
    let body = br#"{"action":"register"}"#;
    let url = "https://directory.layr0.dev/cards";

    let both_keys = IssuerKeySet {
        mldsa65: Some(pq.public_key().clone()),
        ed25519: Some(*ed.verifying_key()),
    };
    let ed_only_keys = IssuerKeySet {
        mldsa65: None,
        ed25519: Some(*ed.verifying_key()),
    };

    // 1. Dual-signed request verifies under `verify_http_request`.
    let dual = sign_http_request(
        "POST",
        url,
        body,
        now,
        300,
        "strip-nonce-1",
        Some(&ed),
        Some(&pq),
        None,
    )
    .unwrap();
    let req = HttpRequestComponents::new("POST", url)
        .with_header("content-digest", &dual.content_digest)
        .with_header("date", &dual.date);
    let verified = verify_http_request(
        &req,
        body,
        &dual.signature_input,
        &dual.signature,
        &both_keys,
        now + 10,
        true,
    )
    .expect("dual-signed HTTP request must verify");
    assert!(verified.sig2_verified());
    assert!(verified.sig1_verified());

    // 2. P1-4 strip attack: attacker strips `sig2`, leaving only valid `sig1` (Ed25519),
    //    for an issuer whose DID Document lists an ML-DSA-65 key -> MUST FAIL!
    let ed_only_headers = sign_http_request(
        "POST",
        url,
        body,
        now,
        300,
        "strip-nonce-2",
        Some(&ed),
        None,
        None,
    )
    .unwrap();
    let req_ed = HttpRequestComponents::new("POST", url)
        .with_header("content-digest", &ed_only_headers.content_digest)
        .with_header("date", &ed_only_headers.date);
    assert!(
        verify_http_request(
            &req_ed,
            body,
            &ed_only_headers.signature_input,
            &ed_only_headers.signature,
            &both_keys,
            now + 10,
            true,
        )
        .is_err(),
        "sig1-only request MUST be rejected for an ML-DSA-65 issuer"
    );

    // Same sig1-only request succeeds for a legacy Ed25519-only issuer (`mldsa65: None`).
    let verified_legacy = verify_http_request(
        &req_ed,
        body,
        &ed_only_headers.signature_input,
        &ed_only_headers.signature,
        &ed_only_keys,
        now + 10,
        true,
    )
    .expect("legacy Ed25519-only issuer accepts sig1");
    assert!(!verified_legacy.sig2_verified());
    assert!(verified_legacy.sig1_verified());

    // 3. P2-1: Verbatim `@signature-params` with `tag="web-bot-auth"` and arbitrary parameter order
    //    MUST verify over the exact received substring without reordering/dropping unknown params!
    let digest_hdr = compute_content_digest(body);
    let custom_sig_input = format!(
        "sig2=(\"@method\" \"@target-uri\" \"content-digest\");tag=\"web-bot-auth\";keyid=\"{}\";expires={};created={};alg=\"ml-dsa-65\"",
        pq.key_id().to_base58(),
        now + 120,
        now,
    );
    let parsed_map = parse_signature_input(&custom_sig_input).unwrap();
    let parsed_params = parsed_map.get("sig2").unwrap();
    let custom_req =
        HttpRequestComponents::new("POST", url).with_header("content-digest", &digest_hdr);
    let sig_base = build_signature_base(&custom_req, parsed_params).unwrap();
    let sig_base_str = std::str::from_utf8(&sig_base).unwrap();
    assert!(
        sig_base_str.contains(";tag=\"web-bot-auth\";keyid="),
        "signature base must preserve verbatim @signature-params order and tag"
    );
    let sig_bytes = pq.sign(&sig_base).unwrap();
    let custom_sig_hdr = format!("sig2=:{}:", BASE64_STANDARD.encode(sig_bytes.as_bytes()));
    let pq_only_keys = IssuerKeySet {
        mldsa65: Some(pq.public_key().clone()),
        ed25519: None,
    };
    verify_http_request(
        &custom_req,
        body,
        &custom_sig_input,
        &custom_sig_hdr,
        &pq_only_keys,
        now + 5,
        true,
    )
    .expect("verbatim @signature-params with tag=web-bot-auth must verify");

    // 4. P2-2 parser & strictness checks:
    // (a) `)` inside quoted component parameter does not truncate inner list
    let quoted_paren =
        format!("sig2=(\"x-test\";key=\"a)b\" \"@method\");created={now};alg=\"ml-dsa-65\"");
    let parsed_qp = parse_signature_input(&quoted_paren).unwrap();
    assert_eq!(parsed_qp["sig2"].covered_components.len(), 2);

    // (b) Duplicate covered component rejected
    assert!(parse_signature_input(
        "sig2=(\"@method\" \"@method\");created=1700000000;alg=\"ml-dsa-65\""
    )
    .is_err());

    // (c) Duplicate parameter key rejected
    assert!(parse_signature_input(
        "sig2=(\"@method\");created=1700000000;created=1700000001;alg=\"ml-dsa-65\""
    )
    .is_err());

    // (d) CR/LF injection in Signature-Input rejected
    assert!(parse_signature_input(
        "sig2=(\"@method\");created=1700000000;nonce=\"bad\r\n\";alg=\"ml-dsa-65\""
    )
    .is_err());

    // (e) enforce_keyid=true with missing keyid fails closed
    let no_kid_input = format!(
        "sig2=(\"@method\" \"@target-uri\" \"content-digest\");created={now};expires={};alg=\"ml-dsa-65\"",
        now + 60
    );
    let no_kid_params = parse_signature_input(&no_kid_input).unwrap();
    let no_kid_base = build_signature_base(&custom_req, &no_kid_params["sig2"]).unwrap();
    let no_kid_sig = format!(
        "sig2=:{}:",
        BASE64_STANDARD.encode(pq.sign(&no_kid_base).unwrap().as_bytes())
    );
    assert!(verify_http_request(
        &custom_req,
        body,
        &no_kid_input,
        &no_kid_sig,
        &pq_only_keys,
        now + 5,
        true,
    )
    .is_err());

    // (f) TTL > 300 s (`expires - created = 301`) rejected by `verify_http_request`
    let long_ttl_input = format!(
        "sig2=(\"@method\" \"@target-uri\" \"content-digest\");created={now};expires={};alg=\"ml-dsa-65\";keyid=\"{}\"",
        now + 301,
        pq.key_id().to_base58(),
    );
    let long_ttl_params = parse_signature_input(&long_ttl_input).unwrap();
    let long_ttl_base = build_signature_base(&custom_req, &long_ttl_params["sig2"]).unwrap();
    let long_ttl_sig = format!(
        "sig2=:{}:",
        BASE64_STANDARD.encode(pq.sign(&long_ttl_base).unwrap().as_bytes())
    );
    assert!(verify_http_request(
        &custom_req,
        body,
        &long_ttl_input,
        &long_ttl_sig,
        &pq_only_keys,
        now + 5,
        true,
    )
    .is_err());

    // (g) Missing `content-digest` in covered components rejected by `verify_http_request`
    let no_digest_input = format!(
        "sig2=(\"@method\" \"@target-uri\");created={now};expires={};alg=\"ml-dsa-65\";keyid=\"{}\"",
        now + 60,
        pq.key_id().to_base58(),
    );
    let no_digest_params = parse_signature_input(&no_digest_input).unwrap();
    let no_digest_base = build_signature_base(&custom_req, &no_digest_params["sig2"]).unwrap();
    let no_digest_sig = format!(
        "sig2=:{}:",
        BASE64_STANDARD.encode(pq.sign(&no_digest_base).unwrap().as_bytes())
    );
    assert!(verify_http_request(
        &custom_req,
        body,
        &no_digest_input,
        &no_digest_sig,
        &pq_only_keys,
        now + 5,
        true,
    )
    .is_err());
}

#[test]
fn p2_5_p2_6_agent_card_multi_key_deactivation_and_raw_json_injection_rejection() {
    use layr0_sdk::webvh::{
        compute_jcs_entry_hash, create_initial_entry, parse_utc_iso8601, verify_did_log,
        PreRotatedUpdateKey,
    };
    use serde_json::json;

    let pq1 = MlDsa65KeyPair::generate().unwrap();
    let pq2 = MlDsa65KeyPair::generate().unwrap();
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();

    // DID Document with TWO active ML-DSA-65 assertionMethod keys (pq1 and pq2).
    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:{SCID}:multi.example",
        "verificationMethod": [
            {
                "id": "did:webvh:{SCID}:multi.example#mldsa-1",
                "type": "Multikey",
                "controller": "did:webvh:{SCID}:multi.example",
                "publicKeyMultibase": pq1.public_key().to_multibase()
            },
            {
                "id": "did:webvh:{SCID}:multi.example#mldsa-2",
                "type": "Multikey",
                "controller": "did:webvh:{SCID}:multi.example",
                "publicKeyMultibase": pq2.public_key().to_multibase()
            }
        ],
        "assertionMethod": [
            "did:webvh:{SCID}:multi.example#mldsa-1",
            "did:webvh:{SCID}:multi.example#mldsa-2"
        ]
    });
    let (did, entry1, _) =
        create_initial_entry(&state, k1, &k2, "2026-12-08T10:00:00Z", false, None).unwrap();
    let jsonl = format!("{}\n", serde_json::to_string(&entry1).unwrap());
    let now = parse_utc_iso8601("2026-12-08T10:05:00Z").unwrap();
    let active_log = verify_did_log(&did, &jsonl, None, now).unwrap();

    // Sign Agent Card with the SECOND assertionMethod key (pq2) -> P2-5 kid lookup MUST succeed!
    let mut card = AgentCard {
        version: "2.0.0".into(),
        identity: did.clone(),
        fingerprint: "pn:multi01".into(),
        name: "multi-key-agent".into(),
        description: "has two active ML-DSA keys".into(),
        capabilities: vec![],
        oversight_mode: "autonomous".into(),
        supported_message_types: vec!["invoke".into()],
        groups: vec![],
        wire_versions: vec![2, 1],
        wake_mode: None,
        signature: None,
        signatures: vec![],
    };
    card.sign_v2(&pq2, None).unwrap();
    card.verify_v2_with_did_log(&active_log)
        .expect("2nd active ML-DSA assertionMethod key must verify by kid");

    // P2-6: Raw JSON verification succeeds on verbatim card JSON, but REJECTS an injected unsigned field!
    let raw_json = serde_json::to_string(&card).unwrap();
    AgentCard::verify_v2_json_with_did_log(&raw_json, &active_log)
        .expect("verbatim JSON card must verify");
    let mut injected_val: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    injected_val
        .as_object_mut()
        .unwrap()
        .insert("evil_extra_field".into(), json!("injected-after-signing"));
    let injected_json = serde_json::to_string(&injected_val).unwrap();
    assert!(
        AgentCard::verify_v2_json_with_did_log(&injected_json, &active_log).is_err(),
        "unsigned extra JSON field MUST invalidate detached JWS verification"
    );

    // P2-5: Deactivating the DID log MUST cause card verification to fail closed!
    let mut deact_prelim = json!({
        "versionId": entry1.version_id,
        "versionTime": "2026-12-08T10:02:00Z",
        "parameters": {
            "updateKeys": [k2.multikey()],
            "deactivated": true
        },
        "state": entry1.state
    });
    let eh = compute_jcs_entry_hash(&deact_prelim).unwrap();
    deact_prelim["versionId"] = json!(format!("2-{eh}"));
    let proof = k2
        .consume_to_sign(&deact_prelim, "2026-12-08T10:02:00Z")
        .unwrap();
    deact_prelim["proof"] = json!([proof]);
    let deact_jsonl = format!(
        "{}\n{}",
        serde_json::to_string(&entry1).unwrap(),
        serde_json::to_string(&deact_prelim).unwrap()
    );
    let deact_log = verify_did_log(&did, &deact_jsonl, None, now).unwrap();
    assert!(card.verify_v2_with_did_log(&deact_log).is_err());
    assert!(AgentCard::verify_v2_json_with_did_log(&raw_json, &deact_log).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]

    #[test]
    fn prop_rfc9421_mldsa65_roundtrip_and_body_tamper_reject(
        body in prop::collection::vec(any::<u8>(), 0..256),
        path_suffix in "[a-z0-9]{1,12}",
    ) {
        let pq = MlDsa65KeyPair::generate().unwrap();
        let url = format!("https://relay.layr0.dev/v2/{path_suffix}");
        let now = 1_796_726_400;
        let headers = sign_http_request(
            "POST",
            &url,
            &body,
            now,
            300,
            "prop-nonce",
            None,
            Some(&pq),
            None,
        )
        .unwrap();
        let req = HttpRequestComponents::new("POST", &url)
            .with_header("content-digest", &headers.content_digest)
            .with_header("date", &headers.date);
        let key = VerifyingKeyAny::mldsa65(pq.public_key().clone());
        prop_assert!(verify_http_signature(
            "sig2",
            &req,
            Some(&body),
            &headers.signature_input,
            &headers.signature,
            &key,
            now + 5,
            true,
        ).is_ok());

        let mut bad_body = body.clone();
        bad_body.push(0xFF);
        prop_assert!(verify_http_signature(
            "sig2",
            &req,
            Some(&bad_body),
            &headers.signature_input,
            &headers.signature,
            &key,
            now + 5,
            true,
        ).is_err());
    }
}
