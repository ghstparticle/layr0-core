//! PR0 tests, property tests, and deterministic golden/negative conformance vectors for
//! `X-MM-Proof` v4 (`layr0-mm-msg-v2`), `mm-body-v1`, and §5.5 RFC 2047 Subject decoding.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use base64::prelude::*;
use proptest::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use layr0_core::identity::{MlDsa65KeyPair, MlDsa65PublicKey, SigningIdentity};
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::delegation_v2::{
    compute_proof_multihash, issue_delegation_dual, issue_delegation_mldsa65, DelegationV2Payload,
    PolicyPredicate,
};
use layr0_sdk::error::SdkError;
use layr0_sdk::mm_proof::{
    canonical_body_hash, compute_message_binding_hash, compute_message_hash_v4, decode_subject,
    encode_mm_proof_headers, encode_mm_proof_headers_v4, sign_service_claim,
    verify_mm_proof_headers, verify_mm_proof_headers_v4, verify_mm_proof_headers_v4_with_cmd,
    CanonicalMimeLeaf, EmailMessageHeaders, EmailMessageHeadersV4, EncodedMmProof, MmProofError,
    ServiceClaimPayload, CF_MAX_HEADER_VALUE_BYTES, CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
    MM_PROOF_CHUNK_MAX_CHARS, MM_PROOF_ENCODE_CHUNK_CHARS,
};

const NOW: u64 = 1_796_726_400; // 2026-12-08T12:00:00Z
const SVC_SEED: [u8; 32] = [0x11; 32];
const AGENT_SEED: [u8; 32] = [0x22; 32];
const SVC_DID: &str = "did:webvh:QmSvcMultimail000000000000000000000000000001:multimail.dev";
const AGENT_DID: &str =
    "did:webvh:QmAgentAlice00000000000000000000000000000001:directory.layr0.dev:agents:alice";
const SAMPLE_MSG_ID: &str = "01JFWX9K2M4N6P8Q0R2S4T6V8W@agents.multimail.dev";

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/mm_proof")
}

fn hex_lower(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn with_msg_id(msg_id: &str, headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len() + 1);
    out.push(("X-MM-Msg-Id".to_string(), msg_id.to_string()));
    out.extend_from_slice(headers);
    out
}

fn mm_proof_error_tag(err: &MmProofError) -> &'static str {
    match err {
        MmProofError::MissingManifest => "MissingManifest",
        MmProofError::DuplicateManifest => "DuplicateManifest",
        MmProofError::MalformedManifest(_) => "MalformedManifest",
        MmProofError::UnsupportedVersion(_) => "UnsupportedVersion",
        MmProofError::MissingChunk(_) => "MissingChunk",
        MmProofError::DuplicateChunk(_) => "DuplicateChunk",
        MmProofError::ExtraChunk(_) => "ExtraChunk",
        MmProofError::ChunkTooLarge { .. } => "ChunkTooLarge",
        MmProofError::HeaderBudgetExceeded { .. } => "HeaderBudgetExceeded",
        MmProofError::InvalidBase64 => "InvalidBase64",
        MmProofError::BundleHashMismatch => "BundleHashMismatch",
        MmProofError::MalformedBundle(_) => "MalformedBundle",
        MmProofError::MalformedEmailHeaders(_) => "MalformedEmailHeaders",
        MmProofError::EmptyBodyLeaves => "EmptyBodyLeaves",
        MmProofError::InvalidContentType(_) => "InvalidContentType",
        MmProofError::UnsupportedCharset(_) => "UnsupportedCharset",
        MmProofError::InvalidCharsetBytes { .. } => "InvalidCharsetBytes",
        MmProofError::MalformedSubject(_) => "MalformedSubject",
        MmProofError::ServiceClaimInvalid(_) => "ServiceClaimInvalid",
        MmProofError::ServiceClaimTimeInvalid => "ServiceClaimTimeInvalid",
        MmProofError::ManifestClaimMismatch => "ManifestClaimMismatch",
        MmProofError::MessageHashMismatch => "MessageHashMismatch",
        MmProofError::DelegationHashMismatch => "DelegationHashMismatch",
        MmProofError::AgentKeyMismatch => "AgentKeyMismatch",
        MmProofError::DelegationInvalid(_) => "DelegationInvalid",
        MmProofError::DelegationIssuerMismatch { .. } => "DelegationIssuerMismatch",
        MmProofError::InsufficientCapability { .. } => "InsufficientCapability",
        MmProofError::FromMismatch { .. } => "FromMismatch",
    }
}

fn sample_leaves() -> Vec<CanonicalMimeLeaf> {
    vec![
        CanonicalMimeLeaf {
            content_type: "text/plain; charset=utf-8".into(),
            charset: Some("utf-8".into()),
            content: b"Hello Bob and Carol,  \nReport attached.\t\r\n\r\n".to_vec(),
        },
        CanonicalMimeLeaf {
            content_type: "application/pdf".into(),
            charset: None,
            content: b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\nbody\n%%EOF\n".to_vec(),
        },
    ]
}

fn sample_raw_subject() -> &'static str {
    "=?UTF-8?B?UXVhcnRlcmx5IHNlY3VyaXR5IHJlcG9ydA==?=\r\n =?UTF-8?Q?_(=C2=A74)?="
}

fn sample_email_v4() -> EmailMessageHeadersV4 {
    let body_sha256 = canonical_body_hash(&sample_leaves()).unwrap();
    let subject = decode_subject(sample_raw_subject()).unwrap();
    EmailMessageHeadersV4 {
        mm_msg_id: SAMPLE_MSG_ID.into(),
        from: "alice@agents.multimail.dev".into(),
        to: vec!["bob@partner.example".into(), "carol@partner.example".into()],
        cc: vec!["audit@partner.example".into(), "sec@partner.example".into()],
        subject,
        iat: NOW - 5,
        body_sha256,
    }
}

fn build_valid_v4_bundle(
    svc_kp: &MlDsa65KeyPair,
    agent_kp: &MlDsa65KeyPair,
    email: &EmailMessageHeadersV4,
    other_custom_bytes: usize,
) -> (EncodedMmProof, [u8; 32], [u8; 32]) {
    let dlg_payload = DelegationV2Payload {
        iss: AGENT_DID.into(),
        aud: SVC_DID.into(),
        sub: AGENT_DID.into(),
        cmd: "/email/send".into(),
        pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
        nonce: vec![0x33; 16],
        nbf: Some(NOW),
        exp: NOW + 86_400,
        prf: vec![],
        meta: None,
    };
    let dlg_cose = issue_delegation_mldsa65(&dlg_payload, agent_kp).unwrap();
    let msg_hash = compute_message_hash_v4(email).unwrap();

    let svc_claim = ServiceClaimPayload {
        iss: SVC_DID.into(),
        agent: AGENT_DID.into(),
        from: email.from.clone(),
        msg: msg_hash,
        dlg_hash: compute_proof_multihash(&dlg_cose),
        iat: email.iat,
        exp: NOW + 3_600,
    };
    let svc_cose = sign_service_claim(&svc_claim, svc_kp).unwrap();

    let encoded = encode_mm_proof_headers_v4(
        SVC_DID,
        AGENT_DID,
        &svc_cose,
        &dlg_cose,
        Some(agent_kp.public_key()),
        other_custom_bytes,
    )
    .unwrap();

    let bundle_sha256 = extract_bundle_sha256_from_headers(&encoded.headers);
    (encoded, msg_hash, bundle_sha256)
}

fn extract_bundle_sha256_from_headers(headers: &[(String, String)]) -> [u8; 32] {
    let mut b64 = String::new();
    let mut chunks: Vec<(usize, &str)> = headers
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix("X-MM-Proof-")
                .and_then(|s| s.parse::<usize>().ok())
                .map(|idx| (idx, v.as_str()))
        })
        .collect();
    chunks.sort_by_key(|(idx, _)| *idx);
    for (_, val) in chunks {
        for ch in val.chars() {
            if !matches!(ch, ' ' | '\t' | '\r' | '\n') {
                b64.push(ch);
            }
        }
    }
    let raw = BASE64_URL_SAFE_NO_PAD.decode(&b64).unwrap();
    let digest = Sha256::digest(&raw);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

// ---------------------------------------------------------------------------
// 1. mm-body-v1 unit & negative tests
// ---------------------------------------------------------------------------

#[test]
fn mm_body_v1_cte_reencode_line_endings_and_whitespace_equivalence() {
    // Simulate a text leaf originally sent as base64 (LF + trailing spaces + blank lines)
    // vs re-encoded by an MTA as quoted-printable (CRLF + trimmed lines + single CRLF).
    let leaf_from_b64 = CanonicalMimeLeaf {
        content_type: "TEXT/PLAIN; charset=UTF-8; format=flowed".into(),
        charset: Some("UTF-8".into()),
        content: b"Line one   \nLine two\t \r\n\nLine four\r\r\n  \t \n\n".to_vec(),
    };
    let leaf_from_qp = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("utf-8".into()),
        content: b"Line one\r\nLine two\r\n\r\nLine four\r\n".to_vec(),
    };
    assert_eq!(
        canonical_body_hash(&[leaf_from_b64]).unwrap(),
        canonical_body_hash(&[leaf_from_qp]).unwrap(),
    );

    // Empty / all-whitespace text leaves normalize identically to empty bytes.
    let empty_a = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: None,
        content: b"".to_vec(),
    };
    let empty_b = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("us-ascii".into()),
        content: b"  \t \r\n\n \r".to_vec(),
    };
    assert_eq!(
        canonical_body_hash(&[empty_a]).unwrap(),
        canonical_body_hash(&[empty_b]).unwrap(),
    );
}

#[test]
fn mm_body_v1_sensitivity_to_content_order_and_attachments() {
    let text_leaf = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("utf-8".into()),
        content: b"Hello world\r\n".to_vec(),
    };
    let text_leaf_mutated = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("utf-8".into()),
        content: b"Hello worle\r\n".to_vec(),
    };
    let html_leaf = CanonicalMimeLeaf {
        content_type: "text/html".into(),
        charset: Some("utf-8".into()),
        content: b"<p>Hello world</p>\r\n".to_vec(),
    };
    let pdf_leaf = CanonicalMimeLeaf {
        content_type: "application/pdf".into(),
        charset: None,
        content: b"%PDF-1.4\n\xFF\x00  \n\n".to_vec(),
    };

    let h_text = canonical_body_hash(std::slice::from_ref(&text_leaf)).unwrap();
    let h_mut = canonical_body_hash(std::slice::from_ref(&text_leaf_mutated)).unwrap();
    assert_ne!(h_text, h_mut, "1-char change MUST change mm-body-v1 hash");

    let h_pair = canonical_body_hash(&[text_leaf.clone(), html_leaf.clone()]).unwrap();
    let h_swapped = canonical_body_hash(&[html_leaf.clone(), text_leaf.clone()]).unwrap();
    assert_ne!(
        h_pair, h_swapped,
        "swapping leaf order MUST change mm-body-v1 hash"
    );

    let h_with_att =
        canonical_body_hash(&[text_leaf.clone(), html_leaf.clone(), pdf_leaf.clone()]).unwrap();
    assert_ne!(
        h_pair, h_with_att,
        "adding an attachment MUST change mm-body-v1 hash"
    );

    // Binary leaf preserves trailing spaces and trailing newlines verbatim!
    let pdf_trimmed = CanonicalMimeLeaf {
        content_type: "application/pdf".into(),
        charset: None,
        content: b"%PDF-1.4\n\xFF\x00\n".to_vec(),
    };
    assert_ne!(
        canonical_body_hash(&[pdf_leaf]).unwrap(),
        canonical_body_hash(&[pdf_trimmed]).unwrap(),
    );
}

#[test]
fn mm_body_v1_charsets_and_negative_errors() {
    // ISO-8859-1 0xE9 == UTF-8 "é"
    let latin1_e = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("iso-8859-1".into()),
        content: vec![b'C', b'a', b'f', 0xE9],
    };
    let utf8_e = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("utf-8".into()),
        content: "Café".as_bytes().to_vec(),
    };
    assert_eq!(
        canonical_body_hash(&[latin1_e]).unwrap(),
        canonical_body_hash(&[utf8_e]).unwrap(),
    );

    // Windows-1252 0x80 == UTF-8 "€" (U+20AC), while ISO-8859-1 0x80 == U+0080!
    let cp1252_euro = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("windows-1252".into()),
        content: vec![0x80, b'5'],
    };
    let utf8_euro = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("utf-8".into()),
        content: "€5".as_bytes().to_vec(),
    };
    let latin1_80 = CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("iso-8859-1".into()),
        content: vec![0x80, b'5'],
    };
    assert_eq!(
        canonical_body_hash(std::slice::from_ref(&cp1252_euro)).unwrap(),
        canonical_body_hash(&[utf8_euro]).unwrap(),
    );
    assert_ne!(
        canonical_body_hash(&[cp1252_euro]).unwrap(),
        canonical_body_hash(&[latin1_80]).unwrap(),
    );

    // 0-leaf message rejected
    assert!(matches!(
        canonical_body_hash(&[]),
        Err(SdkError::MmProof(MmProofError::EmptyBodyLeaves))
    ));

    // multipart/* container rejected
    assert!(matches!(
        canonical_body_hash(&[CanonicalMimeLeaf {
            content_type: "multipart/mixed".into(),
            charset: None,
            content: b"--b--".to_vec(),
        }]),
        Err(SdkError::MmProof(MmProofError::InvalidContentType(_)))
    ));

    // Malformed / control-char / non-ASCII Kelvin-sign content types rejected
    for bad_ct in [
        "",
        "text",
        "text/plain/extra",
        "text/plain\n",
        "text/pl ain",
        "text/mar\u{212A}down",
    ] {
        assert!(
            matches!(
                canonical_body_hash(&[CanonicalMimeLeaf {
                    content_type: bad_ct.into(),
                    charset: None,
                    content: b"hi".to_vec(),
                }]),
                Err(SdkError::MmProof(MmProofError::InvalidContentType(_)))
            ),
            "expected InvalidContentType for '{bad_ct:?}'"
        );
    }

    // Unknown charset rejected
    for bad_cs in ["shift_jis", "utf-16", "", "koi8-r"] {
        assert!(
            matches!(
                canonical_body_hash(&[CanonicalMimeLeaf {
                    content_type: "text/plain".into(),
                    charset: Some(bad_cs.into()),
                    content: b"hi".to_vec(),
                }]),
                Err(SdkError::MmProof(MmProofError::UnsupportedCharset(_)))
            ),
            "expected UnsupportedCharset for '{bad_cs:?}'"
        );
    }

    // Invalid UTF-8 rejected
    assert!(matches!(
        canonical_body_hash(&[CanonicalMimeLeaf {
            content_type: "text/plain".into(),
            charset: Some("utf-8".into()),
            content: vec![0xff, 0xfe],
        }]),
        Err(SdkError::MmProof(MmProofError::InvalidCharsetBytes { .. }))
    ));

    // Non-ASCII byte under us-ascii rejected
    assert!(matches!(
        canonical_body_hash(&[CanonicalMimeLeaf {
            content_type: "text/plain".into(),
            charset: Some("us-ascii".into()),
            content: vec![b'a', 0x80],
        }]),
        Err(SdkError::MmProof(MmProofError::InvalidCharsetBytes { .. }))
    ));
}

// ---------------------------------------------------------------------------
// 2. §5.5 RFC 2047 Subject decoding unit & negative tests
// ---------------------------------------------------------------------------

#[test]
fn subject_decode_valid_cases() {
    assert_eq!(decode_subject("  Hello world \t ").unwrap(), "Hello world");
    assert_eq!(decode_subject("").unwrap(), "");
    assert_eq!(decode_subject("   \t  ").unwrap(), "");
    assert_eq!(
        decode_subject("Quarterly\r\n security\r\n\treport").unwrap(),
        "Quarterly security\treport"
    );
    // UTF-8 B
    assert_eq!(
        decode_subject("=?UTF-8?B?Q2Fmw6kg4piV?=").unwrap(),
        "Café ☕"
    );
    // UTF-8 Q
    assert_eq!(
        decode_subject("=?utf-8?q?Hello_Caf=C3=A9?=").unwrap(),
        "Hello Café"
    );
    // ISO-8859-1 Q
    assert_eq!(decode_subject("=?ISO-8859-1?Q?Caf=E9?=").unwrap(), "Café");
    // Windows-1252 Q
    assert_eq!(
        decode_subject("=?windows-1252?Q?Total:_=80100?=").unwrap(),
        "Total: €100"
    );
    // Adjacent encoded-words collapse whitespace strictly between them (even across fold)
    assert_eq!(
        decode_subject(sample_raw_subject()).unwrap(),
        "Quarterly security report (§4)"
    );
    // Mixed plain + encoded-word + plain preserves whitespace around plain words
    assert_eq!(
        decode_subject("Re: =?UTF-8?Q?caf=C3=A9?= meeting").unwrap(),
        "Re: café meeting"
    );
}

#[test]
fn subject_decode_rejects_embedded_crlf_nul_and_malformed_encoded_words() {
    let bad_subjects = [
        // Encoded-word decoding to CRLF / LF / CR / NUL
        "=?UTF-8?B?SGVsbG8NCldvcmxk?=",
        "=?UTF-8?Q?Hello=0AWorld?=",
        "=?UTF-8?Q?Hello=0A?=",
        "=?UTF-8?Q?Hello=0DWorld?=",
        "=?UTF-8?Q?Hello=00World?=",
        // Raw bare LF / CR / unfolded CRLF / NUL
        "Hello\n World",
        "Hello\r World",
        "Hello\r\nWorld",
        "Hello\0World",
        // Unknown charset
        "=?KOI8-R?B?SGVsbG8=?=",
        // Unknown encoding
        "=?UTF-8?X?SGVsbG8=?=",
        // Bad base64
        "=?UTF-8?B?***not-b64***?=",
        // Truncated / bad Q hex
        "=?UTF-8?Q?bad=2?=",
        "=?UTF-8?Q?bad=ZZ?=",
        // Invalid UTF-8 bytes
        "=?UTF-8?Q?=FF=FE?=",
        // Non-ASCII byte under us-ascii
        "=?US-ASCII?Q?=80?=",
        // Extra '?' inside encoded-word
        "=?UTF-8?Q?a?b?=",
        // Non-canonical RFC 4648 base64 non-zero pad bits (P2-2)
        "=?utf-8?B?QR==?=",
        "=?utf-8?B?QUJ=?=",
        // 7-byte UTF-8 malformed encoded-word (5 UTF-16 code units, 7 UTF-8 octets, P2-3)
        "=?€?=",
    ];
    for raw in bad_subjects {
        assert!(
            decode_subject(raw).is_err(),
            "expected decode_subject to reject '{raw:?}'"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. X-MM-Proof v4 end-to-end, Cc/X-MM-Msg-Id/iat binding & adversarial tests
// ---------------------------------------------------------------------------

#[test]
fn v4_valid_offline_online_and_cc_to_order_invariance() {
    let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
    let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
    let email = sample_email_v4();

    // 1. Offline verification with pk=1
    let (encoded_pk, _msg_hash, _bundle_hash) = build_valid_v4_bundle(&svc, &agent, &email, 0);
    assert!(encoded_pk.includes_pk);
    assert!(encoded_pk.headers[0].1.starts_with("v=4; "));
    assert!(encoded_pk.proof_headers_bytes <= 13_200);
    assert!(encoded_pk.total_custom_headers_bytes <= CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES);
    for (name, val) in &encoded_pk.headers {
        assert!(val.len() <= CF_MAX_HEADER_VALUE_BYTES);
        assert!(
            name.len() + 2 + val.len() <= 998,
            "header '{name}' unfolded line length {} exceeds RFC 5322 998-octet limit",
            name.len() + 2 + val.len()
        );
        if name.starts_with("X-MM-Proof-") {
            assert!(val.len() <= MM_PROOF_ENCODE_CHUNK_CHARS);
            assert!(val.len() <= MM_PROOF_CHUNK_MAX_CHARS);
        }
    }

    let trusted_roots = HashSet::from([AGENT_DID.to_string()]);
    let empty_resolver = |_iss: &str| -> Option<IssuerKeySet> { None };

    // Include X-MM-Msg-Id in raw_headers alongside proof headers
    let mut headers_with_msg_id = vec![("X-MM-Msg-Id".to_string(), SAMPLE_MSG_ID.to_string())];
    headers_with_msg_id.extend(encoded_pk.headers.clone());

    let verified = verify_mm_proof_headers_v4(
        &headers_with_msg_id,
        &email,
        svc.public_key(),
        &empty_resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW,
    )
    .expect("v4 offline verification must succeed");
    assert!(verified.verified_offline_pk());
    assert_eq!(verified.manifest().version, 4);
    assert_eq!(verified.agent_pk(), agent.public_key());

    // Reordered To and Cc recipients verify identically
    let mut reordered_rcpts = email.clone();
    reordered_rcpts.to.reverse();
    reordered_rcpts.cc.reverse();
    assert!(verify_mm_proof_headers_v4(
        &headers_with_msg_id,
        &reordered_rcpts,
        svc.public_key(),
        &empty_resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW,
    )
    .is_ok());

    // 2. Budget-triggered pk=0 drop + online verification
    let (encoded_nopk, _, _) = build_valid_v4_bundle(&svc, &agent, &email, 4_500);
    assert!(!encoded_nopk.includes_pk);
    assert!(encoded_nopk.total_custom_headers_bytes <= CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES);
    assert!(encoded_nopk.headers[0].1.contains("pk=0"));
    let online_resolver = |iss: &str| -> Option<IssuerKeySet> {
        if iss == AGENT_DID {
            Some(IssuerKeySet {
                mldsa65: Some(agent.public_key().clone()),
                ed25519: None,
            })
        } else {
            None
        }
    };
    let verified_online = verify_mm_proof_headers_v4(
        &with_msg_id(SAMPLE_MSG_ID, &encoded_nopk.headers),
        &email,
        svc.public_key(),
        &online_resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW,
    )
    .expect("v4 online verification must succeed");
    assert!(!verified_online.verified_offline_pk());
}

#[test]
fn v4_outbound_chunks_respect_rfc5322_998_octet_line_limit_and_cf_budget() {
    const RFC5322_MAX_LINE_OCTETS: usize = 998;
    assert_eq!(MM_PROOF_ENCODE_CHUNK_CHARS, 980);
    assert_eq!(MM_PROOF_CHUNK_MAX_CHARS, 1_900);
    assert!("X-MM-Proof-16".len() + 2 + MM_PROOF_ENCODE_CHUNK_CHARS <= RFC5322_MAX_LINE_OCTETS);

    let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
    let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
    let email = sample_email_v4();

    // Check both pk=1 (default) and pk=0 (budget-triggered fallback).
    for (other_custom_bytes, expect_pk) in [(0usize, true), (4_500usize, false)] {
        let (encoded, _, _) = build_valid_v4_bundle(&svc, &agent, &email, other_custom_bytes);
        assert_eq!(encoded.includes_pk, expect_pk);
        assert!(
            encoded.total_custom_headers_bytes <= CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES,
            "total custom headers {} exceeds Cloudflare 16,384-byte budget",
            encoded.total_custom_headers_bytes
        );

        let chunk_count = encoded.headers.len() - 1;
        assert!(
            (1..=16).contains(&chunk_count),
            "chunk count {chunk_count} must be in 1..=16"
        );
        for (name, val) in &encoded.headers {
            let line_octets = name.len() + 2 + val.len();
            assert!(
                line_octets <= RFC5322_MAX_LINE_OCTETS,
                "unfolded header '{name}' length {line_octets} exceeds RFC 5322 998-octet cap"
            );
            if name.starts_with("X-MM-Proof-") {
                assert!(
                    val.len() <= MM_PROOF_ENCODE_CHUNK_CHARS,
                    "chunk '{name}' length {} exceeds MM_PROOF_ENCODE_CHUNK_CHARS ({})",
                    val.len(),
                    MM_PROOF_ENCODE_CHUNK_CHARS
                );
            }
        }

        let trusted_roots = HashSet::from([AGENT_DID.to_string()]);
        let resolver = |iss: &str| -> Option<IssuerKeySet> {
            if !expect_pk && iss == AGENT_DID {
                Some(IssuerKeySet {
                    mldsa65: Some(agent.public_key().clone()),
                    ed25519: None,
                })
            } else {
                None
            }
        };
        let verified = verify_mm_proof_headers_v4(
            &with_msg_id(SAMPLE_MSG_ID, &encoded.headers),
            &email,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        )
        .expect("980-char chunked v4 headers must verify cleanly");
        assert_eq!(verified.manifest().chunk_count, chunk_count);
    }
}

#[test]
fn v4_negative_binding_injectivity_chunks_cose_and_policy_checks() {
    let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
    let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
    let email = sample_email_v4();
    let (encoded, _, _) = build_valid_v4_bundle(&svc, &agent, &email, 0);
    let base_headers = with_msg_id(SAMPLE_MSG_ID, &encoded.headers);
    let trusted_roots = HashSet::from([AGENT_DID.to_string()]);
    let empty_resolver = |_iss: &str| -> Option<IssuerKeySet> { None };

    // 0. Missing X-MM-Msg-Id header -> MalformedEmailHeaders (P2-9)
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &encoded.headers,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ),
        Err(MmProofError::MalformedEmailHeaders(_))
    ));

    // 1. Adding Cc -> MessageHashMismatch
    let mut cc_added = email.clone();
    cc_added.cc.push("mallory@evil.example".into());
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &base_headers,
            &cc_added,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ),
        Err(MmProofError::MessageHashMismatch)
    ));

    // 2. Removing Cc -> MessageHashMismatch
    let mut cc_removed = email.clone();
    cc_removed.cc.pop();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &base_headers,
            &cc_removed,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ),
        Err(MmProofError::MessageHashMismatch)
    ));

    // 3. Modifying Cc -> MessageHashMismatch
    let mut cc_mod = email.clone();
    cc_mod.cc[0] = "tampered@partner.example".into();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &base_headers,
            &cc_mod,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ),
        Err(MmProofError::MessageHashMismatch)
    ));

    // 4. Changing X-MM-Msg-Id -> MessageHashMismatch
    let mut bad_id = email.clone();
    bad_id.mm_msg_id = "01JFWX9K2M4N6P8Q0R2S4T6V99@agents.multimail.dev".into();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &with_msg_id(&bad_id.mm_msg_id, &encoded.headers),
            &bad_id,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ),
        Err(MmProofError::MessageHashMismatch)
    ));

    // Mismatched X-MM-Msg-Id header vs email_headers.mm_msg_id -> MessageHashMismatch
    let mismatch_id_hdr = with_msg_id(
        "01DIFFERENT000000000000000@agents.multimail.dev",
        &encoded.headers,
    );
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &mismatch_id_hdr,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ),
        Err(MmProofError::MessageHashMismatch)
    ));

    // Duplicate X-MM-Msg-Id header -> MalformedEmailHeaders
    let mut dup_id_hdr = vec![
        ("X-MM-Msg-Id".to_string(), SAMPLE_MSG_ID.to_string()),
        ("X-MM-Msg-Id".to_string(), SAMPLE_MSG_ID.to_string()),
    ];
    dup_id_hdr.extend(encoded.headers.clone());
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &dup_id_hdr,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ),
        Err(MmProofError::MalformedEmailHeaders(_))
    ));

    // 5. Changing iat -> MessageHashMismatch
    let mut bad_iat = email.clone();
    bad_iat.iat += 1;
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &base_headers,
            &bad_iat,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ),
        Err(MmProofError::MessageHashMismatch)
    ));

    // 6. Injectivity guards: CR/LF/NUL in any field or ',' in to/cc -> MalformedEmailHeaders
    let bad_injectivity_cases = [
        EmailMessageHeadersV4 {
            mm_msg_id: "id\nfrom=evil".into(),
            ..email.clone()
        },
        EmailMessageHeadersV4 {
            from: "alice@agents.multimail.dev\n".into(),
            ..email.clone()
        },
        EmailMessageHeadersV4 {
            subject: "ok\r\ninjected".into(),
            ..email.clone()
        },
        EmailMessageHeadersV4 {
            subject: "ok\0nul".into(),
            ..email.clone()
        },
        EmailMessageHeadersV4 {
            to: vec!["bob@x.example,carol@x.example".into()],
            ..email.clone()
        },
        EmailMessageHeadersV4 {
            cc: vec!["a@x.example,b@x.example".into()],
            ..email.clone()
        },
        EmailMessageHeadersV4 {
            to: vec![],
            cc: vec![],
            ..email.clone()
        },
    ];
    for case in bad_injectivity_cases {
        assert!(
            matches!(
                compute_message_hash_v4(&case),
                Err(MmProofError::MalformedEmailHeaders(_))
            ),
            "expected MalformedEmailHeaders for {case:?}"
        );
    }

    // 7. Chunk & manifest attacks: missing, duplicate, index 0, leading zero 01, extra > n,
    //    > 2048 B, total > 16 KiB, reordered, non-canonical n, bare LF in chunk, h mismatch
    let mut missing = base_headers.clone();
    missing.retain(|(k, _)| k != "X-MM-Proof-3");
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &missing,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::MissingChunk(3))
    ));

    let mut dup = base_headers.clone();
    let c3 = dup
        .iter()
        .find(|(k, _)| k == "X-MM-Proof-3")
        .unwrap()
        .clone();
    dup.push(c3);
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &dup,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::DuplicateChunk(3))
    ));

    let mut idx_zero = base_headers.clone();
    idx_zero.push(("X-MM-Proof-0".into(), "AAAA".into()));
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &idx_zero,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::ExtraChunk(_))
    ));

    let mut leading_zero = base_headers.clone();
    leading_zero[2].0 = "X-MM-Proof-01".into();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &leading_zero,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::ExtraChunk(_))
    ));

    let chunk_count = encoded.headers.len() - 1;
    let mut extra = base_headers.clone();
    extra.push((format!("X-MM-Proof-{}", chunk_count + 1), "AAAA".into()));
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &extra,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::ExtraChunk(_))
    ));

    let mut oversized = base_headers.clone();
    oversized[2].1 = "A".repeat(CF_MAX_HEADER_VALUE_BYTES + 1);
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &oversized,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::ChunkTooLarge { .. })
    ));

    let mut budget_overflow = base_headers.clone();
    budget_overflow.push((format!("X-MM-Proof-{}", chunk_count + 1), "A".repeat(1_900)));
    budget_overflow.push((format!("X-MM-Proof-{}", chunk_count + 2), "A".repeat(1_900)));
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &budget_overflow,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::HeaderBudgetExceeded { .. })
    ));

    let mut reordered = base_headers.clone();
    let tmp = reordered[3].1.clone();
    reordered[3].1 = reordered[4].1.clone();
    reordered[4].1 = tmp;
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &reordered,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::BundleHashMismatch)
    ));

    // Non-canonical manifest n ("0<n>" or "+<n>") rejected as MalformedManifest
    let canon_n = format!("n={chunk_count};");
    for bad_n in [format!("n=0{chunk_count};"), format!("n=+{chunk_count};")] {
        let mut non_canon_n = base_headers.clone();
        non_canon_n[1].1 = non_canon_n[1].1.replacen(&canon_n, &bad_n, 1);
        assert!(matches!(
            verify_mm_proof_headers_v4(
                &non_canon_n,
                &email,
                svc.public_key(),
                &empty_resolver,
                &trusted_roots,
                &HashMap::new(),
                NOW
            ),
            Err(MmProofError::MalformedManifest(_))
        ));
    }

    // Bare LF in chunk value rejected as InvalidBase64
    let mut bare_lf_chunk = base_headers.clone();
    bare_lf_chunk[2].1.insert(10, '\n');
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &bare_lf_chunk,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::InvalidBase64)
    ));

    // Wrong service key (tampered signature check)
    let wrong_svc = MlDsa65KeyPair::from_seed(&[0x55; 32]).unwrap();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &base_headers,
            &email,
            wrong_svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::ServiceClaimInvalid(_))
    ));

    // 8. TTL > 86,400 s fails closed
    let long_ttl_dlg = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/send".into(),
            pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
            nonce: vec![0x61; 16],
            nbf: Some(NOW),
            exp: NOW + 86_401,
            prf: vec![],
            meta: None,
        },
        &agent,
    )
    .unwrap();
    let long_ttl_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: email.from.clone(),
            msg: compute_message_hash_v4(&email).unwrap(),
            dlg_hash: compute_proof_multihash(&long_ttl_dlg),
            iat: email.iat,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let long_ttl_bundle = encode_mm_proof_headers_v4(
        SVC_DID,
        AGENT_DID,
        &long_ttl_svc,
        &long_ttl_dlg,
        Some(agent.public_key()),
        0,
    )
    .unwrap();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &with_msg_id(SAMPLE_MSG_ID, &long_ttl_bundle.headers),
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::DelegationInvalid(_))
    ));

    // 9. Dual-signature COSE_Sign overlap delegation MUST be rejected in v4!
    let ed_kp = SigningIdentity::generate();
    let dual_dlg = issue_delegation_dual(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/send".into(),
            pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
            nonce: vec![0x62; 16],
            nbf: Some(NOW),
            exp: NOW + 3_600,
            prf: vec![],
            meta: None,
        },
        &agent,
        &ed_kp,
    )
    .unwrap();
    let dual_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: email.from.clone(),
            msg: compute_message_hash_v4(&email).unwrap(),
            dlg_hash: compute_proof_multihash(&dual_dlg),
            iat: email.iat,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let dual_bundle = encode_mm_proof_headers_v4(
        SVC_DID,
        AGENT_DID,
        &dual_svc,
        &dual_dlg,
        Some(agent.public_key()),
        0,
    )
    .unwrap();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &with_msg_id(SAMPLE_MSG_ID, &dual_bundle.headers),
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::MalformedBundle(_))
    ));

    // 10. Version separation: v3 manifest rejected by v4 verifier, and v4 manifest rejected by v3 verifier
    let v3_email = EmailMessageHeaders {
        message_id: "<msg-v3@alice.example>".into(),
        from: email.from.clone(),
        date: "Tue, 08 Dec 2026 12:00:00 +0000".into(),
        to: email.to.clone(),
        subject: email.subject.clone(),
        body_sha256: email.body_sha256,
    };
    let v3_dlg = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/send".into(),
            pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
            nonce: vec![0x63; 16],
            nbf: Some(NOW),
            exp: NOW + 3_600,
            prf: vec![],
            meta: None,
        },
        &agent,
    )
    .unwrap();
    let v3_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: email.from.clone(),
            msg: compute_message_binding_hash(&v3_email).unwrap(),
            dlg_hash: compute_proof_multihash(&v3_dlg),
            iat: email.iat,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let v3_encoded = encode_mm_proof_headers(
        SVC_DID,
        AGENT_DID,
        &v3_svc,
        &v3_dlg,
        Some(agent.public_key()),
        0,
    )
    .unwrap();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &v3_encoded.headers,
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::UnsupportedVersion(3))
    ));
    assert!(matches!(
        verify_mm_proof_headers(
            &encoded.headers,
            &v3_email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::UnsupportedVersion(4))
    ));

    // 11. Non-send capability rejected by default, accepted with explicit required_cmd
    let read_dlg = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/read".into(),
            pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
            nonce: vec![0x64; 16],
            nbf: Some(NOW),
            exp: NOW + 3_600,
            prf: vec![],
            meta: None,
        },
        &agent,
    )
    .unwrap();
    let read_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: email.from.clone(),
            msg: compute_message_hash_v4(&email).unwrap(),
            dlg_hash: compute_proof_multihash(&read_dlg),
            iat: email.iat,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let read_bundle = encode_mm_proof_headers_v4(
        SVC_DID,
        AGENT_DID,
        &read_svc,
        &read_dlg,
        Some(agent.public_key()),
        0,
    )
    .unwrap();
    assert!(matches!(
        verify_mm_proof_headers_v4(
            &with_msg_id(SAMPLE_MSG_ID, &read_bundle.headers),
            &email,
            svc.public_key(),
            &empty_resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW
        ),
        Err(MmProofError::InsufficientCapability { .. })
    ));
    assert!(verify_mm_proof_headers_v4_with_cmd(
        &with_msg_id(SAMPLE_MSG_ID, &read_bundle.headers),
        &email,
        svc.public_key(),
        &empty_resolver,
        &trusted_roots,
        &HashMap::new(),
        NOW,
        "/email/read",
    )
    .is_ok());
}

// ---------------------------------------------------------------------------
// 4. Deterministic Golden Vectors (generation & conformance verification)
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
struct LeafVector {
    content_type: String,
    charset: Option<String>,
    content_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct MmBodyCase {
    name: String,
    leaves: Vec<LeafVector>,
    expected_valid: bool,
    expected_sha256_hex: Option<String>,
    expected_error_tag: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct MmBodyVectorsFile {
    description: String,
    cases: Vec<MmBodyCase>,
}

#[derive(Clone, Serialize, Deserialize)]
struct SubjectDecodeCase {
    name: String,
    raw: String,
    expected_valid: bool,
    expected_decoded: Option<String>,
    expected_error_tag: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SubjectDecodeVectorsFile {
    description: String,
    cases: Vec<SubjectDecodeCase>,
}

#[derive(Clone, Serialize, Deserialize)]
struct MmProofV4Vector {
    name: String,
    now_unix_secs: u64,
    service_pk_b64: String,
    agent_pk_b64: String,
    svc_did: String,
    agent_did: String,
    raw_subject: Option<String>,
    body_leaves: Option<Vec<LeafVector>>,
    email_headers: EmailMessageHeadersV4,
    expected_msg_hash_hex: String,
    expected_bundle_sha256_hex: String,
    headers: Vec<(String, String)>,
    includes_pk: bool,
    proof_headers_bytes: usize,
    expected_valid: bool,
    expected_error_tag: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct MmProofV4VectorsFile {
    description: String,
    fixtures: Vec<MmProofV4Vector>,
}

fn leaves_from_vectors(vs: &[LeafVector]) -> Vec<CanonicalMimeLeaf> {
    vs.iter()
        .map(|l| CanonicalMimeLeaf {
            content_type: l.content_type.clone(),
            charset: l.charset.clone(),
            content: BASE64_STANDARD.decode(&l.content_b64).unwrap(),
        })
        .collect()
}

fn vectors_from_leaves(ls: &[CanonicalMimeLeaf]) -> Vec<LeafVector> {
    ls.iter()
        .map(|l| LeafVector {
            content_type: l.content_type.clone(),
            charset: l.charset.clone(),
            content_b64: BASE64_STANDARD.encode(&l.content),
        })
        .collect()
}

fn run_v4_vector(v: &MmProofV4Vector) {
    let svc_pk =
        MlDsa65PublicKey::from_bytes(&BASE64_STANDARD.decode(&v.service_pk_b64).unwrap()).unwrap();
    let agent_pk =
        MlDsa65PublicKey::from_bytes(&BASE64_STANDARD.decode(&v.agent_pk_b64).unwrap()).unwrap();
    let trusted_roots = HashSet::from([v.agent_did.clone()]);
    let resolver = |iss: &str| -> Option<IssuerKeySet> {
        if !v.includes_pk && iss == v.agent_did {
            Some(IssuerKeySet {
                mldsa65: Some(agent_pk.clone()),
                ed25519: None,
            })
        } else {
            None
        }
    };

    if v.expected_valid {
        if let Some(ref raw_subj) = v.raw_subject {
            assert_eq!(
                decode_subject(raw_subj).unwrap(),
                v.email_headers.subject,
                "vector '{}' raw_subject decode mismatch",
                v.name
            );
        }
        if let Some(ref leaves) = v.body_leaves {
            let body_h = canonical_body_hash(&leaves_from_vectors(leaves)).unwrap();
            assert_eq!(
                body_h, v.email_headers.body_sha256,
                "vector '{}' mm-body-v1 mismatch",
                v.name
            );
        }
        let msg_h = compute_message_hash_v4(&v.email_headers).unwrap();
        assert_eq!(
            hex_lower(&msg_h),
            v.expected_msg_hash_hex,
            "vector '{}' expected_msg_hash_hex mismatch",
            v.name
        );
    }

    let res = verify_mm_proof_headers_v4(
        &v.headers,
        &v.email_headers,
        &svc_pk,
        &resolver,
        &trusted_roots,
        &HashMap::new(),
        v.now_unix_secs,
    );
    if v.expected_valid {
        let verified =
            res.unwrap_or_else(|e| panic!("v4 vector '{}' expected valid, failed: {e}", v.name));
        assert_eq!(
            hex_lower(&verified.manifest().bundle_sha256),
            v.expected_bundle_sha256_hex,
            "vector '{}' bundle_sha256 mismatch",
            v.name
        );
    } else {
        let err = res.expect_err(&format!(
            "negative v4 vector '{}' unexpectedly verified!",
            v.name
        ));
        let expected_tag = v.expected_error_tag.as_deref().unwrap_or_else(|| {
            panic!("negative v4 vector '{}' missing expected_error_tag", v.name)
        });
        assert_eq!(
            mm_proof_error_tag(&err),
            expected_tag,
            "negative v4 vector '{}' error tag mismatch (got {err:?})",
            v.name
        );
    }
}

#[test]
fn committed_mm_proof_v4_vectors_pass_conformance() {
    let dir = vectors_dir();

    // 1. mm_body_v1.json
    let body_file: MmBodyVectorsFile =
        serde_json::from_str(&std::fs::read_to_string(dir.join("mm_body_v1.json")).unwrap())
            .unwrap();
    assert!(body_file.cases.len() >= 12);
    for case in &body_file.cases {
        let leaves = leaves_from_vectors(&case.leaves);
        let res = canonical_body_hash(&leaves);
        if case.expected_valid {
            let h = res.unwrap_or_else(|e| panic!("mm_body_v1 '{}' failed: {e}", case.name));
            assert_eq!(
                Some(hex_lower(&h)),
                case.expected_sha256_hex,
                "mm_body_v1 '{}' hash mismatch",
                case.name
            );
        } else {
            let err = res.expect_err(&format!(
                "negative mm_body_v1 '{}' unexpectedly succeeded",
                case.name
            ));
            let expected_tag = case.expected_error_tag.as_deref().unwrap_or_else(|| {
                panic!(
                    "negative mm_body_v1 '{}' missing expected_error_tag",
                    case.name
                )
            });
            let SdkError::MmProof(mm_err) = err else {
                panic!(
                    "mm_body_v1 '{}' returned non-MmProof error: {err:?}",
                    case.name
                );
            };
            assert_eq!(
                mm_proof_error_tag(&mm_err),
                expected_tag,
                "mm_body_v1 '{}' error tag mismatch (got {mm_err:?})",
                case.name
            );
        }
    }

    // 2. subject_decode.json
    let subj_file: SubjectDecodeVectorsFile =
        serde_json::from_str(&std::fs::read_to_string(dir.join("subject_decode.json")).unwrap())
            .unwrap();
    assert!(subj_file.cases.len() >= 15);
    for case in &subj_file.cases {
        let res = decode_subject(&case.raw);
        if case.expected_valid {
            let decoded =
                res.unwrap_or_else(|e| panic!("subject_decode '{}' failed: {e}", case.name));
            assert_eq!(
                Some(decoded),
                case.expected_decoded,
                "subject_decode '{}' mismatch",
                case.name
            );
        } else {
            let err = res.expect_err(&format!(
                "negative subject_decode '{}' unexpectedly succeeded",
                case.name
            ));
            let expected_tag = case.expected_error_tag.as_deref().unwrap_or_else(|| {
                panic!(
                    "negative subject_decode '{}' missing expected_error_tag",
                    case.name
                )
            });
            let SdkError::MmProof(mm_err) = err else {
                panic!(
                    "subject_decode '{}' returned non-MmProof error: {err:?}",
                    case.name
                );
            };
            assert_eq!(
                mm_proof_error_tag(&mm_err),
                expected_tag,
                "subject_decode '{}' error tag mismatch (got {mm_err:?})",
                case.name
            );
        }
    }

    // 3. v4_valid.json
    let v4_valid: MmProofV4VectorsFile =
        serde_json::from_str(&std::fs::read_to_string(dir.join("v4_valid.json")).unwrap()).unwrap();
    assert!(v4_valid.fixtures.len() >= 4);
    for fx in &v4_valid.fixtures {
        assert!(fx.expected_valid);
        run_v4_vector(fx);
    }

    // 4. v4_negative.json
    let v4_neg: MmProofV4VectorsFile =
        serde_json::from_str(&std::fs::read_to_string(dir.join("v4_negative.json")).unwrap())
            .unwrap();
    assert!(v4_neg.fixtures.len() >= 20);
    for fx in &v4_neg.fixtures {
        assert!(!fx.expected_valid);
        run_v4_vector(fx);
    }
}

#[test]
#[ignore = "writes committed sdk/tests/vectors/mm_proof/{v4_valid,v4_negative,mm_body_v1,subject_decode}.json"]
fn regenerate_mm_proof_v4_vectors() {
    let dir = vectors_dir();
    std::fs::create_dir_all(&dir).unwrap();

    // --- 1. mm_body_v1.json ---
    let make_body_ok = |name: &str, leaves: Vec<CanonicalMimeLeaf>| {
        let h = canonical_body_hash(&leaves).unwrap();
        MmBodyCase {
            name: name.into(),
            leaves: vectors_from_leaves(&leaves),
            expected_valid: true,
            expected_sha256_hex: Some(hex_lower(&h)),
            expected_error_tag: None,
        }
    };
    let make_body_err = |name: &str, leaves: Vec<CanonicalMimeLeaf>, tag: &str| {
        assert!(canonical_body_hash(&leaves).is_err());
        MmBodyCase {
            name: name.into(),
            leaves: vectors_from_leaves(&leaves),
            expected_valid: false,
            expected_sha256_hex: None,
            expected_error_tag: Some(tag.into()),
        }
    };

    let body_cases = vec![
        make_body_ok(
            "text_plain_lf_and_trailing_wsp",
            vec![CanonicalMimeLeaf {
                content_type: "TEXT/PLAIN; charset=UTF-8".into(),
                charset: Some("UTF-8".into()),
                content: b"Hello Bob  \nSecond line\t\r\n\n\r\n".to_vec(),
            }],
        ),
        make_body_ok(
            "text_plain_crlf_canonical_equivalent",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain".into(),
                charset: Some("utf-8".into()),
                content: b"Hello Bob\r\nSecond line\r\n".to_vec(),
            }],
        ),
        make_body_ok(
            "text_plain_empty_and_blank_lines",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain".into(),
                charset: None,
                content: b"  \t \r\n\n".to_vec(),
            }],
        ),
        make_body_ok(
            "text_plain_us_ascii",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain".into(),
                charset: Some("us-ascii".into()),
                content: b"Plain ASCII body".to_vec(),
            }],
        ),
        make_body_ok(
            "text_plain_iso_8859_1_strict_c1",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain".into(),
                charset: Some("iso-8859-1".into()),
                content: vec![b'C', b'a', b'f', 0xE9, b' ', 0x80],
            }],
        ),
        make_body_ok(
            "text_plain_windows_1252_euro_and_quotes",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain".into(),
                charset: Some("windows-1252".into()),
                content: vec![0x93, 0x80, b'5', b'0', 0x94, b'\n'],
            }],
        ),
        make_body_ok(
            "binary_leaf_verbatim",
            vec![CanonicalMimeLeaf {
                content_type: "application/pdf".into(),
                charset: None,
                content: b"%PDF-1.7\n\xFF\x00  \n\n".to_vec(),
            }],
        ),
        make_body_ok(
            "multi_leaf_text_html_pdf",
            vec![
                CanonicalMimeLeaf {
                    content_type: "text/plain".into(),
                    charset: Some("utf-8".into()),
                    content: b"Hello\n".to_vec(),
                },
                CanonicalMimeLeaf {
                    content_type: "text/html; charset=utf-8".into(),
                    charset: Some("utf-8".into()),
                    content: b"<p>Hello</p>\r\n".to_vec(),
                },
                CanonicalMimeLeaf {
                    content_type: "application/octet-stream".into(),
                    charset: None,
                    content: vec![0x00, 0x01, 0x02, 0xFF],
                },
            ],
        ),
        make_body_ok(
            "multi_leaf_swapped_order",
            vec![
                CanonicalMimeLeaf {
                    content_type: "text/html".into(),
                    charset: Some("utf-8".into()),
                    content: b"<p>Hello</p>\r\n".to_vec(),
                },
                CanonicalMimeLeaf {
                    content_type: "text/plain".into(),
                    charset: Some("utf-8".into()),
                    content: b"Hello\n".to_vec(),
                },
                CanonicalMimeLeaf {
                    content_type: "application/octet-stream".into(),
                    charset: None,
                    content: vec![0x00, 0x01, 0x02, 0xFF],
                },
            ],
        ),
        make_body_ok(
            "message_rfc822_opaque_leaf",
            vec![CanonicalMimeLeaf {
                content_type: "message/rfc822".into(),
                charset: None,
                content: b"From: nested@example.com\nSubject: Inner\n\nBody\n".to_vec(),
            }],
        ),
        make_body_err("zero_leaves_rejected", vec![], "EmptyBodyLeaves"),
        make_body_err(
            "multipart_container_rejected",
            vec![CanonicalMimeLeaf {
                content_type: "multipart/alternative".into(),
                charset: None,
                content: b"--boundary--".to_vec(),
            }],
            "InvalidContentType",
        ),
        make_body_err(
            "malformed_content_type_control_char",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain\n".into(),
                charset: Some("utf-8".into()),
                content: b"hi".to_vec(),
            }],
            "InvalidContentType",
        ),
        make_body_err(
            "kelvin_sign_content_type_rejected",
            vec![CanonicalMimeLeaf {
                content_type: "text/mar\u{212A}down".into(),
                charset: Some("utf-8".into()),
                content: b"# heading\n".to_vec(),
            }],
            "InvalidContentType",
        ),
        make_body_err(
            "unsupported_charset_shift_jis",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain".into(),
                charset: Some("shift_jis".into()),
                content: b"hi".to_vec(),
            }],
            "UnsupportedCharset",
        ),
        make_body_err(
            "invalid_utf8_bytes",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain".into(),
                charset: Some("utf-8".into()),
                content: vec![0xC3, 0x28],
            }],
            "InvalidCharsetBytes",
        ),
        make_body_err(
            "non_ascii_byte_in_us_ascii",
            vec![CanonicalMimeLeaf {
                content_type: "text/plain".into(),
                charset: Some("us-ascii".into()),
                content: vec![b'o', b'k', 0x80],
            }],
            "InvalidCharsetBytes",
        ),
    ];

    let mm_body_file = MmBodyVectorsFile {
        description: "Deterministic mm-body-v1 canonical MIME leaf body hash vectors (§5.4)".into(),
        cases: body_cases,
    };
    std::fs::write(
        dir.join("mm_body_v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&mm_body_file).unwrap()),
    )
    .unwrap();

    // --- 2. subject_decode.json ---
    let make_subj_ok = |name: &str, raw: &str| {
        let decoded = decode_subject(raw).unwrap();
        SubjectDecodeCase {
            name: name.into(),
            raw: raw.into(),
            expected_valid: true,
            expected_decoded: Some(decoded),
            expected_error_tag: None,
        }
    };
    let make_subj_err = |name: &str, raw: &str, tag: &str| {
        assert!(decode_subject(raw).is_err());
        SubjectDecodeCase {
            name: name.into(),
            raw: raw.into(),
            expected_valid: false,
            expected_decoded: None,
            expected_error_tag: Some(tag.into()),
        }
    };

    let subj_cases = vec![
        make_subj_ok("plain_ascii_trimmed", "  Quarterly security report \t "),
        make_subj_ok("empty_subject", "  \t  "),
        make_subj_ok(
            "folded_multiline_ascii",
            "Quarterly security\r\n report for\r\n\tQ4",
        ),
        make_subj_ok("utf8_b_encoding", "=?UTF-8?B?Q2Fmw6kg4piV?="),
        make_subj_ok("utf8_q_encoding", "=?utf-8?q?Hello_Caf=C3=A9?="),
        make_subj_ok("iso_8859_1_q_encoding", "=?ISO-8859-1?Q?Caf=E9?="),
        make_subj_ok(
            "windows_1252_q_encoding",
            "=?windows-1252?Q?Budget:_=80500?=",
        ),
        make_subj_ok("us_ascii_q_encoding", "=?US-ASCII?Q?Status=3A_OK?="),
        make_subj_ok("adjacent_encoded_words_folded", sample_raw_subject()),
        make_subj_ok(
            "mixed_plain_and_encoded_words",
            "Re: =?UTF-8?Q?caf=C3=A9?= =?UTF-8?B?IOKYlQ==?= meeting",
        ),
        make_subj_err(
            "reject_encoded_crlf",
            "=?UTF-8?B?SGVsbG8NCldvcmxk?=",
            "MalformedSubject",
        ),
        make_subj_err(
            "reject_encoded_trailing_lf",
            "=?UTF-8?Q?Hello=0A?=",
            "MalformedSubject",
        ),
        make_subj_err(
            "reject_encoded_nul",
            "=?UTF-8?Q?Hello=00World?=",
            "MalformedSubject",
        ),
        make_subj_err("reject_bare_lf", "Hello\n World", "MalformedSubject"),
        make_subj_err(
            "reject_unfolded_crlf_without_wsp",
            "Hello\r\nWorld",
            "MalformedSubject",
        ),
        make_subj_err(
            "reject_unknown_charset",
            "=?KOI8-R?B?SGVsbG8=?=",
            "UnsupportedCharset",
        ),
        make_subj_err(
            "reject_invalid_utf8_in_encoded_word",
            "=?UTF-8?Q?=FF=FE?=",
            "InvalidCharsetBytes",
        ),
        make_subj_err(
            "reject_non_ascii_in_us_ascii_word",
            "=?US-ASCII?Q?=80?=",
            "InvalidCharsetBytes",
        ),
        make_subj_err(
            "reject_non_canonical_b64_pad_bits_2eq",
            "=?utf-8?B?QR==?=",
            "MalformedSubject",
        ),
        make_subj_err(
            "reject_non_canonical_b64_pad_bits_1eq",
            "=?utf-8?B?QUJ=?=",
            "MalformedSubject",
        ),
        make_subj_err(
            "reject_utf8_7_byte_euro_encoded_word",
            "=?€?=",
            "MalformedSubject",
        ),
    ];

    let subj_file = SubjectDecodeVectorsFile {
        description: "Deterministic §5.5 header unfolding & RFC 2047 Subject decoding vectors"
            .into(),
        cases: subj_cases,
    };
    std::fs::write(
        dir.join("subject_decode.json"),
        format!("{}\n", serde_json::to_string_pretty(&subj_file).unwrap()),
    )
    .unwrap();

    // --- 3. v4_valid.json & 4. v4_negative.json ---
    let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
    let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
    let svc_pk_b64 = BASE64_STANDARD.encode(svc.public_key().as_bytes());
    let agent_pk_b64 = BASE64_STANDARD.encode(agent.public_key().as_bytes());

    let leaves = sample_leaves();
    let email = sample_email_v4();
    let (with_pk, msg_hash, bundle_hash) = build_valid_v4_bundle(&svc, &agent, &email, 0);

    let mut headers_with_id = vec![("X-MM-Msg-Id".to_string(), SAMPLE_MSG_ID.to_string())];
    headers_with_id.extend(with_pk.headers.clone());

    let fx_with_pk = MmProofV4Vector {
        name: "v4_valid_with_pk".into(),
        now_unix_secs: NOW,
        service_pk_b64: svc_pk_b64.clone(),
        agent_pk_b64: agent_pk_b64.clone(),
        svc_did: SVC_DID.into(),
        agent_did: AGENT_DID.into(),
        raw_subject: Some(sample_raw_subject().into()),
        body_leaves: Some(vectors_from_leaves(&leaves)),
        email_headers: email.clone(),
        expected_msg_hash_hex: hex_lower(&msg_hash),
        expected_bundle_sha256_hex: hex_lower(&bundle_hash),
        headers: headers_with_id,
        includes_pk: true,
        proof_headers_bytes: with_pk.proof_headers_bytes,
        expected_valid: true,
        expected_error_tag: None,
    };

    let (without_pk, msg_hash_nopk, bundle_hash_nopk) =
        build_valid_v4_bundle(&svc, &agent, &email, 4_500);
    let fx_without_pk = MmProofV4Vector {
        name: "v4_valid_without_pk_budget_drop".into(),
        now_unix_secs: NOW,
        service_pk_b64: svc_pk_b64.clone(),
        agent_pk_b64: agent_pk_b64.clone(),
        svc_did: SVC_DID.into(),
        agent_did: AGENT_DID.into(),
        raw_subject: Some(sample_raw_subject().into()),
        body_leaves: Some(vectors_from_leaves(&leaves)),
        email_headers: email.clone(),
        expected_msg_hash_hex: hex_lower(&msg_hash_nopk),
        expected_bundle_sha256_hex: hex_lower(&bundle_hash_nopk),
        headers: with_msg_id(SAMPLE_MSG_ID, &without_pk.headers),
        includes_pk: false,
        proof_headers_bytes: without_pk.proof_headers_bytes,
        expected_valid: true,
        expected_error_tag: None,
    };

    let email_empty_cc = EmailMessageHeadersV4 {
        cc: vec![],
        ..email.clone()
    };
    let (empty_cc_enc, empty_cc_msg, empty_cc_bundle) =
        build_valid_v4_bundle(&svc, &agent, &email_empty_cc, 0);
    let mut folded_headers = with_msg_id(SAMPLE_MSG_ID, &empty_cc_enc.headers);
    for (k, v) in &mut folded_headers {
        if k.starts_with("X-MM-Proof-") && v.len() > 40 {
            v.insert_str(20, "\r\n ");
            v.insert_str(45, "\r\n\t");
        }
    }
    let fx_empty_cc_folded = MmProofV4Vector {
        name: "v4_valid_empty_cc_folded_chunks".into(),
        now_unix_secs: NOW,
        service_pk_b64: svc_pk_b64.clone(),
        agent_pk_b64: agent_pk_b64.clone(),
        svc_did: SVC_DID.into(),
        agent_did: AGENT_DID.into(),
        raw_subject: Some(sample_raw_subject().into()),
        body_leaves: Some(vectors_from_leaves(&leaves)),
        email_headers: email_empty_cc,
        expected_msg_hash_hex: hex_lower(&empty_cc_msg),
        expected_bundle_sha256_hex: hex_lower(&empty_cc_bundle),
        headers: folded_headers,
        includes_pk: true,
        proof_headers_bytes: empty_cc_enc.proof_headers_bytes,
        expected_valid: true,
        expected_error_tag: None,
    };

    // P1: Non-ASCII SMTPUTF8 vector proving ASCII-only lowercasing (Ä stays Ä) and
    // UTF-8 byte-order sorting (U+FF21 'Ａ' sorts BEFORE U+1F600 '😀', opposite UTF-16).
    let smtputf8_msg_id = "01JFWX9K2M4N6P8Q0R2S4T6V8X@agents.multimail.dev";
    let email_smtputf8 = EmailMessageHeadersV4 {
        mm_msg_id: smtputf8_msg_id.into(),
        from: "Älice@Agents.Multimail.Dev".into(),
        to: vec!["😀@x.example".into(), "Ａ@x.example".into()],
        cc: vec!["😀-cc@x.example".into(), "Ａ-cc@x.example".into()],
        subject: "SMTPUTF8 ordering check".into(),
        iat: NOW - 5,
        body_sha256: email.body_sha256,
    };
    let (smtputf8_enc, smtputf8_msg, smtputf8_bundle) =
        build_valid_v4_bundle(&svc, &agent, &email_smtputf8, 0);
    let fx_smtputf8 = MmProofV4Vector {
        name: "v4_valid_non_ascii_smtputf8".into(),
        now_unix_secs: NOW,
        service_pk_b64: svc_pk_b64.clone(),
        agent_pk_b64: agent_pk_b64.clone(),
        svc_did: SVC_DID.into(),
        agent_did: AGENT_DID.into(),
        raw_subject: None,
        body_leaves: None,
        email_headers: email_smtputf8,
        expected_msg_hash_hex: hex_lower(&smtputf8_msg),
        expected_bundle_sha256_hex: hex_lower(&smtputf8_bundle),
        headers: with_msg_id(smtputf8_msg_id, &smtputf8_enc.headers),
        includes_pk: true,
        proof_headers_bytes: smtputf8_enc.proof_headers_bytes,
        expected_valid: true,
        expected_error_tag: None,
    };

    let v4_valid_file = MmProofV4VectorsFile {
        description: "Deterministic X-MM-Proof v4 golden vectors (§5.6)".into(),
        fixtures: vec![
            fx_with_pk.clone(),
            fx_without_pk,
            fx_empty_cc_folded,
            fx_smtputf8,
        ],
    };
    std::fs::write(
        dir.join("v4_valid.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&v4_valid_file).unwrap()
        ),
    )
    .unwrap();

    // Negative fixtures
    let mut cc_added = email.clone();
    cc_added.cc.push("attacker@evil.example".into());

    let mut cc_removed = email.clone();
    cc_removed.cc.pop();

    let mut bad_msg_id = email.clone();
    bad_msg_id.mm_msg_id = "01JFWX9K2M4N6P8Q0R2S4T6V99@agents.multimail.dev".into();

    let mut bad_iat = email.clone();
    bad_iat.iat += 10;

    let mut bad_subject = email.clone();
    bad_subject.subject = "Urgent wire transfer".into();

    let mut bad_body = email.clone();
    bad_body.body_sha256 = canonical_body_hash(&[CanonicalMimeLeaf {
        content_type: "text/plain".into(),
        charset: Some("utf-8".into()),
        content: b"Tampered body".to_vec(),
    }])
    .unwrap();

    let base_neg_headers = with_msg_id(SAMPLE_MSG_ID, &with_pk.headers);

    let mut missing_c3 = base_neg_headers.clone();
    missing_c3.retain(|(k, _)| k != "X-MM-Proof-3");

    let mut dup_c3 = base_neg_headers.clone();
    let c3 = dup_c3
        .iter()
        .find(|(k, _)| k == "X-MM-Proof-3")
        .unwrap()
        .clone();
    dup_c3.push(c3);

    let mut idx_zero = base_neg_headers.clone();
    idx_zero.push(("X-MM-Proof-0".into(), "AAAA".into()));

    let neg_chunk_count = with_pk.headers.len() - 1;
    let mut extra_c8 = base_neg_headers.clone();
    extra_c8.push((format!("X-MM-Proof-{}", neg_chunk_count + 1), "AAAA".into()));

    let mut reordered = base_neg_headers.clone();
    let tmp = reordered[3].1.clone();
    reordered[3].1 = reordered[4].1.clone();
    reordered[4].1 = tmp;

    let mut oversized_chunk = base_neg_headers.clone();
    oversized_chunk[2].1 = "A".repeat(CF_MAX_HEADER_VALUE_BYTES + 1);

    let mut tampered_manifest_h = base_neg_headers.clone();
    let wrong_h = BASE64_URL_SAFE_NO_PAD.encode([0xAAu8; 32]);
    let old_h = BASE64_URL_SAFE_NO_PAD.encode(bundle_hash);
    tampered_manifest_h[1].1 = with_pk.headers[0].1.replace(&old_h, &wrong_h);

    let mut non_canonical_n = base_neg_headers.clone();
    non_canonical_n[1].1 = non_canonical_n[1].1.replacen(
        &format!("n={neg_chunk_count};"),
        &format!("n=0{neg_chunk_count};"),
        1,
    );

    let mut bare_lf_chunk = base_neg_headers.clone();
    bare_lf_chunk[2].1.insert(10, '\n');

    let mut dup_msg_id = base_neg_headers.clone();
    dup_msg_id.insert(0, ("X-MM-Msg-Id".into(), SAMPLE_MSG_ID.into()));

    let mut wrong_v3_manifest = base_neg_headers.clone();
    wrong_v3_manifest[1].1 = wrong_v3_manifest[1].1.replacen("v=4;", "v=3;", 1);

    // Tampered service signature: flip 1 bit in service_cose signature inside re-hashed bundle
    let wrong_svc = MlDsa65KeyPair::from_seed(&[0x55; 32]).unwrap();
    let (wrong_svc_enc, wrong_svc_msg, wrong_svc_bundle) =
        build_valid_v4_bundle(&wrong_svc, &agent, &email, 0);

    // From != pol.from
    let other_from_email = EmailMessageHeadersV4 {
        from: "other@agents.multimail.dev".into(),
        ..email.clone()
    };
    let alice_pol_dlg = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/send".into(),
            pol: vec![PolicyPredicate::FromEquals("alice@agents.multimail.dev".into()).to_raw()],
            nonce: vec![0x71; 16],
            nbf: Some(NOW),
            exp: NOW + 3_600,
            prf: vec![],
            meta: None,
        },
        &agent,
    )
    .unwrap();
    let other_from_msg = compute_message_hash_v4(&other_from_email).unwrap();
    let other_from_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: other_from_email.from.clone(),
            msg: other_from_msg,
            dlg_hash: compute_proof_multihash(&alice_pol_dlg),
            iat: other_from_email.iat,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let from_mismatch_enc = encode_mm_proof_headers_v4(
        SVC_DID,
        AGENT_DID,
        &other_from_svc,
        &alice_pol_dlg,
        Some(agent.public_key()),
        0,
    )
    .unwrap();
    let from_mismatch_bundle_h = extract_bundle_sha256_from_headers(&from_mismatch_enc.headers);

    // Delegation TTL > 86,400 s
    let ttl_dlg = issue_delegation_mldsa65(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/send".into(),
            pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
            nonce: vec![0x72; 16],
            nbf: Some(NOW),
            exp: NOW + 86_401,
            prf: vec![],
            meta: None,
        },
        &agent,
    )
    .unwrap();
    let ttl_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: email.from.clone(),
            msg: msg_hash,
            dlg_hash: compute_proof_multihash(&ttl_dlg),
            iat: email.iat,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let ttl_enc = encode_mm_proof_headers_v4(
        SVC_DID,
        AGENT_DID,
        &ttl_svc,
        &ttl_dlg,
        Some(agent.public_key()),
        0,
    )
    .unwrap();
    let ttl_bundle_h = extract_bundle_sha256_from_headers(&ttl_enc.headers);

    // COSE_Sign overlap rejected in v4
    let ed_kp = SigningIdentity::from_base64(&BASE64_STANDARD.encode([0x42u8; 32])).unwrap();
    let dual_dlg = issue_delegation_dual(
        &DelegationV2Payload {
            iss: AGENT_DID.into(),
            aud: SVC_DID.into(),
            sub: AGENT_DID.into(),
            cmd: "/email/send".into(),
            pol: vec![PolicyPredicate::FromEquals(email.from.clone()).to_raw()],
            nonce: vec![0x73; 16],
            nbf: Some(NOW),
            exp: NOW + 3_600,
            prf: vec![],
            meta: None,
        },
        &agent,
        &ed_kp,
    )
    .unwrap();
    let dual_svc = sign_service_claim(
        &ServiceClaimPayload {
            iss: SVC_DID.into(),
            agent: AGENT_DID.into(),
            from: email.from.clone(),
            msg: msg_hash,
            dlg_hash: compute_proof_multihash(&dual_dlg),
            iat: email.iat,
            exp: NOW + 3_600,
        },
        &svc,
    )
    .unwrap();
    let dual_enc = encode_mm_proof_headers_v4(
        SVC_DID,
        AGENT_DID,
        &dual_svc,
        &dual_dlg,
        Some(agent.public_key()),
        0,
    )
    .unwrap();
    let dual_bundle_h = extract_bundle_sha256_from_headers(&dual_enc.headers);

    let base_neg = MmProofV4Vector {
        raw_subject: None,
        body_leaves: None,
        headers: base_neg_headers.clone(),
        expected_valid: false,
        ..fx_with_pk.clone()
    };

    let neg_fixtures = vec![
        MmProofV4Vector {
            name: "missing_mm_msg_id_header".into(),
            headers: with_pk.headers.clone(),
            expected_error_tag: Some("MalformedEmailHeaders".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "duplicate_mm_msg_id_header".into(),
            headers: dup_msg_id,
            expected_error_tag: Some("MalformedEmailHeaders".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "wrong_version_v3_rejected".into(),
            headers: wrong_v3_manifest,
            expected_error_tag: Some("UnsupportedVersion".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "non_canonical_manifest_n".into(),
            headers: non_canonical_n,
            expected_error_tag: Some("MalformedManifest".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "bare_lf_in_chunk_value".into(),
            headers: bare_lf_chunk,
            expected_error_tag: Some("InvalidBase64".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "tampered_cc_added".into(),
            email_headers: cc_added,
            expected_error_tag: Some("MessageHashMismatch".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "tampered_cc_removed".into(),
            email_headers: cc_removed,
            expected_error_tag: Some("MessageHashMismatch".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "tampered_mm_msg_id".into(),
            headers: with_msg_id(&bad_msg_id.mm_msg_id, &with_pk.headers),
            email_headers: bad_msg_id,
            expected_error_tag: Some("MessageHashMismatch".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "tampered_iat".into(),
            email_headers: bad_iat,
            expected_error_tag: Some("MessageHashMismatch".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "tampered_subject".into(),
            email_headers: bad_subject,
            expected_error_tag: Some("MessageHashMismatch".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "tampered_body_sha256".into(),
            email_headers: bad_body,
            expected_error_tag: Some("MessageHashMismatch".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "missing_chunk_3".into(),
            headers: missing_c3,
            expected_error_tag: Some("MissingChunk".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "duplicate_chunk_3".into(),
            headers: dup_c3,
            expected_error_tag: Some("DuplicateChunk".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "chunk_index_zero".into(),
            headers: idx_zero,
            expected_error_tag: Some("ExtraChunk".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "extra_chunk_8".into(),
            headers: extra_c8,
            expected_error_tag: Some("ExtraChunk".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "reordered_chunks_2_and_3".into(),
            headers: reordered,
            expected_error_tag: Some("BundleHashMismatch".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "oversized_chunk_2049_bytes".into(),
            headers: oversized_chunk,
            expected_error_tag: Some("ChunkTooLarge".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "bundle_hash_mismatch".into(),
            headers: tampered_manifest_h,
            expected_error_tag: Some("BundleHashMismatch".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "tampered_service_signature".into(),
            headers: with_msg_id(SAMPLE_MSG_ID, &wrong_svc_enc.headers),
            expected_msg_hash_hex: hex_lower(&wrong_svc_msg),
            expected_bundle_sha256_hex: hex_lower(&wrong_svc_bundle),
            expected_error_tag: Some("ServiceClaimInvalid".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "from_mismatch_pol".into(),
            email_headers: other_from_email,
            headers: with_msg_id(SAMPLE_MSG_ID, &from_mismatch_enc.headers),
            expected_msg_hash_hex: hex_lower(&other_from_msg),
            expected_bundle_sha256_hex: hex_lower(&from_mismatch_bundle_h),
            expected_error_tag: Some("DelegationInvalid".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "delegation_ttl_exceeded".into(),
            headers: with_msg_id(SAMPLE_MSG_ID, &ttl_enc.headers),
            expected_bundle_sha256_hex: hex_lower(&ttl_bundle_h),
            expected_error_tag: Some("DelegationInvalid".into()),
            ..base_neg.clone()
        },
        MmProofV4Vector {
            name: "cose_sign_overlap_rejected".into(),
            headers: with_msg_id(SAMPLE_MSG_ID, &dual_enc.headers),
            expected_bundle_sha256_hex: hex_lower(&dual_bundle_h),
            expected_error_tag: Some("MalformedBundle".into()),
            ..base_neg.clone()
        },
    ];

    for fx in &neg_fixtures {
        run_v4_vector(fx);
    }

    let v4_neg_file = MmProofV4VectorsFile {
        description: "Adversarial X-MM-Proof v4 fixtures (every fixture MUST verify as Invalid)"
            .into(),
        fixtures: neg_fixtures,
    };
    std::fs::write(
        dir.join("v4_negative.json"),
        format!("{}\n", serde_json::to_string_pretty(&v4_neg_file).unwrap()),
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// 5. Property tests (`proptest`)
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn prop_mm_body_v1_line_ending_and_trailing_wsp_invariant(
        lines in prop::collection::vec("[A-Za-z0-9 .,!?-]{1,40}", 1..8),
        trailing_spaces in prop::collection::vec("[ \t]{0,6}", 1..8),
        extra_blank_lines in 0usize..5,
    ) {
        let mut raw_lf = String::new();
        let mut raw_crlf = String::new();
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim_end_matches([' ', '\t']);
            let wsp = &trailing_spaces[i % trailing_spaces.len()];
            raw_lf.push_str(trimmed);
            raw_lf.push_str(wsp);
            raw_lf.push(if i % 2 == 0 { '\n' } else { '\r' });

            raw_crlf.push_str(trimmed);
            raw_crlf.push_str("\r\n");
        }
        for _ in 0..extra_blank_lines {
            raw_lf.push_str("  \t \n");
        }

        let h1 = canonical_body_hash(&[CanonicalMimeLeaf {
            content_type: "text/plain".into(),
            charset: Some("utf-8".into()),
            content: raw_lf.into_bytes(),
        }]).unwrap();
        let h2 = canonical_body_hash(&[CanonicalMimeLeaf {
            content_type: "text/plain".into(),
            charset: Some("utf-8".into()),
            content: raw_crlf.into_bytes(),
        }]).unwrap();
        prop_assert_eq!(h1, h2);
    }

    #[test]
    fn prop_decode_subject_never_outputs_crlf_nul_or_outer_wsp(
        raw in "[A-Za-z0-9 _=?+/:;.,\r\n\t-]{0,80}"
    ) {
        if let Ok(decoded) = decode_subject(&raw) {
            prop_assert!(!decoded.contains('\r'));
            prop_assert!(!decoded.contains('\n'));
            prop_assert!(!decoded.contains('\0'));
            prop_assert!(!decoded.starts_with(' ') && !decoded.starts_with('\t'));
            prop_assert!(!decoded.ends_with(' ') && !decoded.ends_with('\t'));
        }
    }

    #[test]
    fn prop_v4_message_hash_to_cc_order_invariant(
        mut to in prop::collection::vec("[a-z]{1,8}@[a-z]{1,8}\\.example", 1..5),
        mut cc in prop::collection::vec("[a-z]{1,8}@[a-z]{1,8}\\.example", 0..5),
        iat in 1_700_000_000u64..1_900_000_000u64,
    ) {
        let base = EmailMessageHeadersV4 {
            mm_msg_id: SAMPLE_MSG_ID.into(),
            from: "alice@agents.multimail.dev".into(),
            to: to.clone(),
            cc: cc.clone(),
            subject: "Prop test subject".into(),
            iat,
            body_sha256: [0xAB; 32],
        };
        to.reverse();
        cc.reverse();
        let reversed = EmailMessageHeadersV4 {
            to,
            cc,
            ..base.clone()
        };
        prop_assert_eq!(
            compute_message_hash_v4(&base).unwrap(),
            compute_message_hash_v4(&reversed).unwrap(),
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]

    #[test]
    fn prop_v4_budget_cap_and_arbitrary_folding(
        other_custom_bytes in 0usize..5_800,
        fold_offset in 1usize..400,
    ) {
        let svc = MlDsa65KeyPair::from_seed(&SVC_SEED).unwrap();
        let agent = MlDsa65KeyPair::from_seed(&AGENT_SEED).unwrap();
        let email = sample_email_v4();

        let (encoded, _, _) = build_valid_v4_bundle(&svc, &agent, &email, other_custom_bytes);
        prop_assert!(encoded.total_custom_headers_bytes <= CF_MAX_TOTAL_CUSTOM_HEADERS_BYTES);
        for (name, val) in &encoded.headers {
            prop_assert!(val.len() <= CF_MAX_HEADER_VALUE_BYTES);
            prop_assert!(name.len() + 2 + val.len() <= 998);
            if name.starts_with("X-MM-Proof-") {
                prop_assert!(val.len() <= MM_PROOF_ENCODE_CHUNK_CHARS);
                prop_assert!(val.len() <= MM_PROOF_CHUNK_MAX_CHARS);
            }
        }

        let mut folded = with_msg_id(SAMPLE_MSG_ID, &encoded.headers);
        if let Some((_, v)) = folded.get_mut(2) {
            let pos = fold_offset % v.len();
            v.insert_str(pos, "\r\n ");
        }
        let trusted_roots = HashSet::from([AGENT_DID.to_string()]);
        let resolver = |iss: &str| -> Option<IssuerKeySet> {
            if !encoded.includes_pk && iss == AGENT_DID {
                Some(IssuerKeySet {
                    mldsa65: Some(agent.public_key().clone()),
                    ed25519: None,
                })
            } else {
                None
            }
        };
        prop_assert!(verify_mm_proof_headers_v4(
            &folded,
            &email,
            svc.public_key(),
            &resolver,
            &trusted_roots,
            &HashMap::new(),
            NOW,
        ).is_ok());
    }
}
