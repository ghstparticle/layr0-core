//! Golden wire-format fixtures — the published `layr0-core` 0.1.0 compat
//! contract (GHST-567).
//!
//! # Why this exists
//!
//! Once `0.1.0` is published, old clients are immortal and nothing else pins the
//! wire format: the per-type tests in the crate are round-trip-only (encode →
//! decode → assert-equal), which is symmetric and so would happily pass even if
//! BOTH sides drifted together (e.g. a CBOR field reorder, a big→little-endian
//! flip, a struct field rename). These tests instead commit **known-good byte
//! vectors** and:
//!
//!   1. **decode** the committed bytes and assert the structural fields, and
//!   2. **byte-compare a fresh encoding against the committed bytes.**
//!
//! Step 2 is the tripwire: any change to byte order, CBOR map keys/ordering,
//! field set, or enum representation changes the fresh encoding and fails the
//! suite — even though a round-trip test would still pass.
//!
//! # Determinism
//!
//! Every fixture is built from fully fixed inputs (fixed Ed25519 seed, fixed
//! timestamps, fixed nonces), so each vector is a single immutable byte string.
//! Ed25519 signing is deterministic (RFC 8032), so the signed-UCAN vector is
//! stable across runs and machines.
//!
//! # Regenerating
//!
//! The committed vectors live in `tests/golden/*.bin`. They are NOT regenerated
//! by the normal test run. If you make a *deliberate, reviewed* protocol change,
//! regenerate them with:
//!
//! ```text
//! cargo test --test golden_wire_format regenerate -- --ignored
//! ```
//!
//! then inspect the byte diff (`git diff`, `xxd tests/golden/*.bin`) and update
//! the deprecation policy in `SECURITY.md`. A regeneration that you did not
//! intend is a protocol break.

use std::path::PathBuf;

use bytes::BytesMut;

use layr0_core::auth::ucan::{SignedUcan, UcanToken};
use layr0_core::crypto::pq::{ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN};
use layr0_core::identity::keypair::SigningIdentity;
use layr0_core::message::envelope::{Envelope, MessageType};
use layr0_core::protocol::wire::{
    CookieChallengePacket, HandshakeInitPQ, HandshakeRespPQ, TypeOneHeader, TypeSixHeader,
    TypeTwoHeader, WireDecode, WireEncode, HANDSHAKE_CONFIRM_BLOCK_SIZE, HANDSHAKE_INIT_PQ_SIZE,
    HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE, HANDSHAKE_RESP_PQ_SIZE, MAX_HANDSHAKE_DATAGRAM_SIZE,
    WIRE_VERSIONS_V1_V2, WIRE_VERSION_2,
};
use layr0_core::types::{Counter, ReceiverIndex, SignalByte};

/// Base64 of the fixed 32-byte Ed25519 seed `[0, 1, 2, .., 31]`. Pins the UCAN
/// issuer identity so the signed token is byte-for-byte reproducible.
const FIXTURE_SEED_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// Fixed expiration timestamp for UCAN fixtures (never `now()`).
const FIXTURE_EXP: u64 = 1_900_000_000;

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
}

fn golden_path(name: &str) -> PathBuf {
    golden_dir().join(name)
}

/// Read a committed vector, failing with an actionable hint if it is missing.
fn committed(name: &str) -> Vec<u8> {
    std::fs::read(golden_path(name)).unwrap_or_else(|e| {
        panic!(
            "missing golden vector `{name}` ({e}). If you intentionally changed \
             the wire format, regenerate with `cargo test --test golden_wire_format \
             regenerate -- --ignored` and review the byte diff; otherwise this is \
             unexpected drift."
        )
    })
}

// ---------------------------------------------------------------------------
// Deterministic fixture constructors (the single source of truth for both the
// regenerator and the assertions).
// ---------------------------------------------------------------------------

fn fixture_identity() -> SigningIdentity {
    SigningIdentity::from_base64(FIXTURE_SEED_B64).expect("valid fixed seed")
}

fn fixture_signed_ucan() -> SignedUcan {
    let identity = fixture_identity();
    let token = UcanToken {
        iss: identity.to_did_key(),
        aud: "did:key:zFixtureAudience".to_string(),
        sub: "did:key:zFixtureSubject".to_string(),
        cmd: "/agent/invoke/papers/search".to_string(),
        pol: vec![],
        exp: FIXTURE_EXP,
        nonce: vec![0xde, 0xad, 0xbe, 0xef],
        prf: vec![],
    };
    token.sign(&identity).expect("sign fixture token")
}

/// CBOR(`Vec<Vec<u8>>`) of a single-element proof chain — the exact shape the
/// SDK stamps into `Envelope.ucan_proof`.
fn fixture_proof_bytes() -> Vec<u8> {
    let chain: Vec<Vec<u8>> = vec![fixture_signed_ucan().to_bytes().to_vec()];
    let mut buf = Vec::new();
    ciborium::into_writer(&chain, &mut buf).expect("encode proof chain");
    buf
}

fn fixture_envelope_no_proof() -> Envelope {
    Envelope {
        version: Envelope::CURRENT_VERSION,
        msg_type: MessageType::TaskCreate,
        ucan_proof: None,
        correlation_id: [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ],
        timestamp: 1_711_500_000,
        payload: b"hello agent".to_vec(),
    }
}

fn fixture_envelope_with_proof() -> Envelope {
    Envelope {
        version: Envelope::CURRENT_VERSION,
        msg_type: MessageType::Invoke,
        ucan_proof: Some(fixture_proof_bytes()),
        correlation_id: [0xAA; 16],
        timestamp: 1_711_500_000,
        payload: b"invoke me".to_vec(),
    }
}

fn fixture_type_one() -> TypeOneHeader {
    TypeOneHeader {
        signal: SignalByte {
            queue_depth: 1,
            loss_rate: 2,
            rtt_class: 3,
            cookie_present: false,
        },
        receiver_index_hint: 0xABCD,
        sender_index: ReceiverIndex(0x1234_5678),
        counter: Counter(0xDEAD_BEEF_CAFE_BABE),
        sender_ephemeral: [0x42; 32],
        sender_mac: [0x77; 16],
    }
}

fn fixture_type_two() -> TypeTwoHeader {
    TypeTwoHeader {
        signal: SignalByte {
            queue_depth: 3,
            loss_rate: 1,
            rtt_class: 2,
            cookie_present: false,
        },
        reserved: 0x0000,
        receiver_index: ReceiverIndex(0xAABB_CCDD),
        counter: Counter(0x0102_0304_0506_0708),
    }
}

fn fixture_type_six() -> TypeSixHeader {
    TypeSixHeader {
        signal: SignalByte {
            queue_depth: 1,
            loss_rate: 0,
            rtt_class: 2,
            cookie_present: false,
        },
        receiver_index: ReceiverIndex(0xAABB_CCDD),
        counter: Counter(0x0102_0304_0506_0708),
        msg_id: 0x1234,
        fragment: 0x0002,
        total: 0x0005,
    }
}

fn fixture_cookie() -> CookieChallengePacket {
    CookieChallengePacket {
        nonce: 0xBEEF,
        cookie: [0x5A; 16],
    }
}

fn encode_wire<T: WireEncode>(header: &T) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(header.encoded_len());
    header.encode_into(&mut buf).expect("encode wire header");
    buf.to_vec()
}

// ---------------------------------------------------------------------------
// Assertions: decode the committed bytes AND byte-compare a fresh encoding.
// ---------------------------------------------------------------------------

#[test]
fn golden_envelope_no_proof() {
    let fresh = fixture_envelope_no_proof().to_cbor().unwrap();
    let committed = committed("envelope_v1_no_proof.bin");
    assert_eq!(
        fresh, committed,
        "envelope (no proof) CBOR wire format drifted from the 0.1.0 contract (GHST-567)"
    );

    let decoded = Envelope::from_cbor(&committed).unwrap();
    assert_eq!(decoded.version, 1, "pinned envelope version must be 1");
    assert_eq!(decoded.msg_type, MessageType::TaskCreate);
    assert!(decoded.ucan_proof.is_none());
    assert_eq!(decoded.timestamp, 1_711_500_000);
    assert_eq!(decoded.payload, b"hello agent");
}

#[test]
fn golden_envelope_with_proof() {
    let fresh = fixture_envelope_with_proof().to_cbor().unwrap();
    let committed = committed("envelope_v1_with_proof.bin");
    assert_eq!(
        fresh, committed,
        "envelope (with UCAN proof) CBOR wire format drifted from the 0.1.0 contract (GHST-567)"
    );

    let decoded = Envelope::from_cbor(&committed).unwrap();
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.msg_type, MessageType::Invoke);
    let proof = decoded.ucan_proof.expect("proof present");
    // The embedded proof must itself round-trip back to the fixture UCAN.
    let chain: Vec<Vec<u8>> = ciborium::from_reader(proof.as_slice()).unwrap();
    assert_eq!(chain.len(), 1);
    let recovered = SignedUcan::from_bytes(&chain[0]).unwrap();
    assert_eq!(recovered.token().cmd, "/agent/invoke/papers/search");
    assert_eq!(recovered.token().nonce, vec![0xde, 0xad, 0xbe, 0xef]);
}

#[test]
fn golden_signed_ucan() {
    let fresh = fixture_signed_ucan().to_bytes().to_vec();
    let committed = committed("signed_ucan_v1.bin");
    assert_eq!(
        fresh, committed,
        "signed UCAN byte layout drifted (CBOR payload + Ed25519 signature) (GHST-567)"
    );

    // Decode the committed bytes and verify the signature with the fixture key —
    // proves the committed vector is a genuinely valid signed token, not noise.
    let parsed = SignedUcan::from_bytes(&committed).unwrap();
    let identity = fixture_identity();
    assert_eq!(parsed.token().iss, identity.to_did_key());
    assert_eq!(parsed.token().exp, FIXTURE_EXP);
    assert!(parsed
        .verify_signature(identity.verifying_key())
        .expect("verify fixture signature"));
}

#[test]
fn golden_wire_type_one() {
    let fresh = encode_wire(&fixture_type_one());
    let committed = committed("wire_type_01.bin");
    assert_eq!(
        fresh, committed,
        "Type 0x01 (Data-With-Ephemeral) header wire layout drifted (GHST-567)"
    );
    assert_eq!(committed[0], 0x01, "type byte must be 0x01");

    // Independent byte-offset grounding (GHST-617): assert the exact 64-byte
    // big-endian layout at fixed offsets, WITHOUT routing through decode_from
    // (whose provenance is shared with the encoder). signal byte =
    // queue_depth(1) | loss_rate(2)<<2 | rtt_class(3)<<4 = 0x39.
    assert_eq!(committed.len(), 64, "Type 0x01 header is exactly 64 bytes");
    assert_eq!(
        committed[1], 0x39,
        "byte 1: signal (queue_depth=1, loss_rate=2, rtt_class=3)"
    );
    assert_eq!(
        &committed[2..4],
        &[0xAB, 0xCD],
        "bytes 2-3: receiver_index_hint = 0xABCD (big-endian)"
    );
    assert_eq!(
        &committed[4..8],
        &[0x12, 0x34, 0x56, 0x78],
        "bytes 4-7: sender_index = 0x1234_5678 (big-endian)"
    );
    assert_eq!(
        &committed[8..16],
        &[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE],
        "bytes 8-15: counter = 0xDEAD_BEEF_CAFE_BABE (big-endian)"
    );
    assert_eq!(
        &committed[16..48],
        &[0x42u8; 32],
        "bytes 16-47: sender_ephemeral"
    );
    assert_eq!(&committed[48..64], &[0x77u8; 16], "bytes 48-63: sender_mac");

    let decoded = TypeOneHeader::decode_from(&committed).unwrap();
    assert_eq!(decoded.receiver_index_hint, 0xABCD);
    assert_eq!(decoded.sender_index, ReceiverIndex(0x1234_5678));
    assert_eq!(decoded.counter, Counter(0xDEAD_BEEF_CAFE_BABE));
    assert_eq!(decoded.sender_ephemeral, [0x42; 32]);
    assert_eq!(decoded.sender_mac, [0x77; 16]);
}

#[test]
fn golden_wire_type_two() {
    let fresh = encode_wire(&fixture_type_two());
    let committed = committed("wire_type_02.bin");
    assert_eq!(
        fresh, committed,
        "Type 0x02 (Data) header wire layout drifted (GHST-567)"
    );
    assert_eq!(committed[0], 0x02, "type byte must be 0x02");

    // Independent byte-offset grounding (GHST-617): exact 16-byte big-endian
    // layout. signal byte = queue_depth(3) | loss_rate(1)<<2 | rtt_class(2)<<4 = 0x27.
    assert_eq!(committed.len(), 16, "Type 0x02 header is exactly 16 bytes");
    assert_eq!(
        committed[1], 0x27,
        "byte 1: signal (queue_depth=3, loss_rate=1, rtt_class=2)"
    );
    assert_eq!(
        &committed[2..4],
        &[0x00, 0x00],
        "bytes 2-3: reserved = 0x0000"
    );
    assert_eq!(
        &committed[4..8],
        &[0xAA, 0xBB, 0xCC, 0xDD],
        "bytes 4-7: receiver_index = 0xAABB_CCDD (big-endian)"
    );
    assert_eq!(
        &committed[8..16],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        "bytes 8-15: counter = 0x0102_0304_0506_0708 (big-endian)"
    );

    let decoded = TypeTwoHeader::decode_from(&committed).unwrap();
    assert_eq!(decoded.reserved, 0x0000);
    assert_eq!(decoded.receiver_index, ReceiverIndex(0xAABB_CCDD));
    assert_eq!(decoded.counter, Counter(0x0102_0304_0506_0708));
}

#[test]
fn golden_wire_type_six() {
    let fresh = encode_wire(&fixture_type_six());
    let committed = committed("wire_type_06.bin");
    assert_eq!(
        fresh, committed,
        "Type 0x06 (ApplicationMessage) header wire layout drifted (GHST-567)"
    );
    assert_eq!(committed[0], 0x06, "type byte must be 0x06");

    // Independent byte-offset grounding (GHST-617): exact 26-byte big-endian
    // layout (msg_id widened to u64, GHST-1166 B1). signal byte =
    // queue_depth(1) | loss_rate(0)<<2 | rtt_class(2)<<4 = 0x21.
    assert_eq!(committed.len(), 26, "Type 0x06 header is exactly 26 bytes");
    assert_eq!(
        committed[1], 0x21,
        "byte 1: signal (queue_depth=1, loss_rate=0, rtt_class=2)"
    );
    assert_eq!(
        &committed[2..6],
        &[0xAA, 0xBB, 0xCC, 0xDD],
        "bytes 2-5: receiver_index = 0xAABB_CCDD (big-endian)"
    );
    assert_eq!(
        &committed[6..14],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        "bytes 6-13: counter = 0x0102_0304_0506_0708 (big-endian)"
    );
    assert_eq!(
        &committed[14..22],
        &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34],
        "bytes 14-21: msg_id = 0x1234 (u64 big-endian)"
    );
    assert_eq!(
        &committed[22..24],
        &[0x00, 0x02],
        "bytes 22-23: fragment = 0x0002 (big-endian)"
    );
    assert_eq!(
        &committed[24..26],
        &[0x00, 0x05],
        "bytes 24-25: total = 0x0005 (big-endian)"
    );

    let decoded = TypeSixHeader::decode_from(&committed).unwrap();
    assert_eq!(decoded.receiver_index, ReceiverIndex(0xAABB_CCDD));
    assert_eq!(decoded.counter, Counter(0x0102_0304_0506_0708));
    assert_eq!(decoded.msg_id, 0x1234);
    assert_eq!(decoded.fragment, 0x0002);
    assert_eq!(decoded.total, 0x0005);
}

#[test]
fn golden_wire_cookie_challenge() {
    let fresh = encode_wire(&fixture_cookie());
    let committed = committed("wire_type_05.bin");
    assert_eq!(
        fresh, committed,
        "Type 0x05 (CookieChallenge) packet wire layout drifted (GHST-567)"
    );
    assert_eq!(committed[0], 0x05, "type byte must be 0x05");

    // Independent byte-offset grounding (GHST-617): exact 20-byte layout. Unlike
    // the data headers, byte 1 is a hardcoded 0x00 reserved (not a signal byte).
    assert_eq!(committed.len(), 20, "Type 0x05 packet is exactly 20 bytes");
    assert_eq!(committed[1], 0x00, "byte 1: reserved = 0x00");
    assert_eq!(
        &committed[2..4],
        &[0xBE, 0xEF],
        "bytes 2-3: nonce = 0xBEEF (big-endian)"
    );
    assert_eq!(&committed[4..20], &[0x5Au8; 16], "bytes 4-19: cookie");

    let decoded = CookieChallengePacket::decode_from(&committed).unwrap();
    assert_eq!(decoded.nonce, 0xBEEF);
    assert_eq!(decoded.cookie, [0x5A; 16]);
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Independent structural grounding for the envelope vector.
///
/// The byte-compare tests pin against the committed file, but the file was
/// produced by the same `ciborium`+`serde` code under test. This test instead
/// asserts the committed bytes match a HAND-DECODED understanding of the CBOR
/// encoding — no `ciborium` involved — so the vector is grounded in the format
/// spec, not just self-consistent. If the on-wire encoding ever changes shape
/// (struct→array, integer enum repr, `serde_bytes`, field reorder), these
/// hand-asserted bytes break.
#[test]
fn envelope_committed_bytes_are_independently_grounded() {
    let bytes = committed("envelope_v1_no_proof.bin");

    // `0xa5` = CBOR major type 5 (map) with exactly 5 entries: version, msg_type,
    // correlation_id, timestamp, payload (ucan_proof is skipped when None).
    assert_eq!(bytes[0], 0xa5, "envelope must be a 5-entry CBOR map");

    // First key/value: text(7) "version" then the uint value 1.
    let mut expect = vec![0x67u8];
    expect.extend_from_slice(b"version");
    expect.push(0x01);
    assert_eq!(
        &bytes[1..10],
        expect.as_slice(),
        "envelope must open with `version` => 1 as CBOR text-key + uint"
    );

    // msg_type serializes as the variant NAME (text), NOT the #[repr(u8)] integer:
    // text(8) "msg_type" => text(10) "TaskCreate".
    let mut msgtype = vec![0x68u8];
    msgtype.extend_from_slice(b"msg_type");
    msgtype.push(0x6a);
    msgtype.extend_from_slice(b"TaskCreate");
    assert!(
        contains_subsequence(&bytes, &msgtype),
        "msg_type must encode as the variant name string \"TaskCreate\""
    );

    // timestamp 1_711_500_000 must encode as CBOR uint32 (0x1a) big-endian.
    let mut ts = vec![0x69u8];
    ts.extend_from_slice(b"timestamp");
    ts.push(0x1a);
    ts.extend_from_slice(&1_711_500_000u32.to_be_bytes());
    assert!(
        contains_subsequence(&bytes, &ts),
        "timestamp must encode as big-endian CBOR uint32"
    );
}

/// Independent structural grounding for the signed-UCAN vector (see the envelope
/// test above for rationale). Hand-decodes the CBOR header and the `exp` field
/// without `ciborium`.
#[test]
fn signed_ucan_committed_bytes_are_independently_grounded() {
    let bytes = committed("signed_ucan_v1.bin");

    // `0xa8` = CBOR map with 8 entries: iss, aud, sub, cmd, pol, exp, nonce, prf.
    assert_eq!(bytes[0], 0xa8, "UCAN payload must be an 8-entry CBOR map");
    // First key: text(3) "iss".
    assert_eq!(&bytes[1..5], b"\x63iss", "first UCAN key must be `iss`");

    // exp 1_900_000_000 must encode as text(3) "exp" => CBOR uint32 big-endian.
    let mut exp = vec![0x63u8];
    exp.extend_from_slice(b"exp");
    exp.push(0x1a);
    exp.extend_from_slice(&1_900_000_000u32.to_be_bytes());
    assert!(
        contains_subsequence(&bytes, &exp),
        "exp must encode as big-endian CBOR uint32"
    );

    // The trailing 64 bytes are the Ed25519 signature; payload is the prefix.
    assert!(
        bytes.len() > 64,
        "signed UCAN must carry a 64-byte signature"
    );
}

/// Regenerate ALL committed vectors. `#[ignore]` so the normal CI run never
/// writes them — it only ever reads + compares. Run explicitly, on purpose:
/// `cargo test --test golden_wire_format regenerate -- --ignored`.
#[test]
#[ignore = "writes committed golden vectors; run only on a deliberate, reviewed wire change"]
fn regenerate() {
    let dir = golden_dir();
    std::fs::create_dir_all(&dir).expect("create golden dir");

    let writes: &[(&str, Vec<u8>)] = &[
        (
            "envelope_v1_no_proof.bin",
            fixture_envelope_no_proof().to_cbor().unwrap(),
        ),
        (
            "envelope_v1_with_proof.bin",
            fixture_envelope_with_proof().to_cbor().unwrap(),
        ),
        (
            "signed_ucan_v1.bin",
            fixture_signed_ucan().to_bytes().to_vec(),
        ),
        ("wire_type_01.bin", encode_wire(&fixture_type_one())),
        ("wire_type_02.bin", encode_wire(&fixture_type_two())),
        ("wire_type_05.bin", encode_wire(&fixture_cookie())),
        ("wire_type_06.bin", encode_wire(&fixture_type_six())),
    ];

    for (name, bytes) in writes {
        std::fs::write(dir.join(name), bytes).expect("write golden vector");
        eprintln!("wrote {name} ({} bytes)", bytes.len());
    }
}

// ---------------------------------------------------------------------------
// Wire v2 golden vectors (R1, R2) — additive only; v1 vectors above are frozen.
// ---------------------------------------------------------------------------

fn committed_hex(name: &str) -> Vec<u8> {
    let raw = std::fs::read_to_string(golden_path(name)).unwrap_or_else(|e| {
        panic!("missing v2 golden vector `{name}` ({e})");
    });
    hex::decode(raw.trim()).unwrap_or_else(|e| panic!("invalid hex in `{name}`: {e}"))
}

fn fixture_handshake_init_pq(with_cookie: bool) -> HandshakeInitPQ {
    let mut mlkem_ek = [0u8; ML_KEM_768_EK_LEN];
    for (i, b) in mlkem_ek.iter_mut().enumerate() {
        *b = ((i * 13 + 7) & 0xFF) as u8;
    }
    HandshakeInitPQ {
        signal: SignalByte {
            queue_depth: 1,
            loss_rate: 2,
            rtt_class: 3,
            cookie_present: with_cookie,
        },
        receiver_index_hint: 0x0000,
        receiver_index: ReceiverIndex::NONE,
        sender_index: ReceiverIndex(0x1234_5678),
        counter: Counter(0x0102_0304_0506_0708),
        offered_versions: WIRE_VERSIONS_V1_V2,
        sender_ephemeral: [0x42; 32],
        mlkem_ek,
        sender_mac: [0x77; 16],
        cookie: if with_cookie { Some([0x5A; 16]) } else { None },
    }
}

fn fixture_handshake_resp_pq() -> HandshakeRespPQ {
    let mut mlkem_ct = [0u8; ML_KEM_768_CT_LEN];
    for (i, b) in mlkem_ct.iter_mut().enumerate() {
        *b = ((i * 17 + 11) & 0xFF) as u8;
    }
    HandshakeRespPQ {
        signal: SignalByte {
            queue_depth: 3,
            loss_rate: 1,
            rtt_class: 2,
            cookie_present: false,
        },
        selected_version: WIRE_VERSION_2,
        receiver_index: ReceiverIndex(0x1234_5678),
        sender_index: ReceiverIndex(0xAABB_CCDD),
        counter: Counter(0x0000_0000_0000_0001),
        sender_ephemeral: [0x24; 32],
        mlkem_ct,
        confirm_block: [0xEE; HANDSHAKE_CONFIRM_BLOCK_SIZE],
    }
}

#[test]
fn golden_wire_v2_handshake_init_pq() {
    let fixture = fixture_handshake_init_pq(false);
    let fresh = encode_wire(&fixture);
    let committed = committed_hex("wire_v2_init.hex");
    assert_eq!(fresh, committed, "Type 0x07 wire v2 layout drifted");
    assert_eq!(committed.len(), HANDSHAKE_INIT_PQ_SIZE);
    assert!(committed.len() <= MAX_HANDSHAKE_DATAGRAM_SIZE);

    // Independent byte-offset grounding
    assert_eq!(committed[0], 0x07);
    assert_eq!(committed[1], 0x39); // q=1, l=2, rtt=3, cookie_present=false
    assert_eq!(&committed[2..4], &[0x00, 0x00]);
    assert_eq!(&committed[4..8], &[0x00, 0x00, 0x00, 0x00]);
    assert_eq!(&committed[8..12], &[0x12, 0x34, 0x56, 0x78]);
    assert_eq!(
        &committed[12..20],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
    assert_eq!(&committed[20..22], &[0x00, 0x03]); // WIRE_VERSIONS_V1_V2
    assert_eq!(&committed[22..54], &[0x42; 32]);
    assert_eq!(&committed[1238..1254], &[0x77; 16]);

    let decoded = HandshakeInitPQ::decode_from(&committed).unwrap();
    assert_eq!(decoded, fixture);
}

#[test]
fn golden_wire_v2_handshake_init_pq_with_cookie() {
    let fixture = fixture_handshake_init_pq(true);
    let fresh = encode_wire(&fixture);
    let committed = committed_hex("wire_v2_init_cookie.hex");
    assert_eq!(
        fresh, committed,
        "Type 0x07 (+cookie) wire v2 layout drifted"
    );
    assert_eq!(committed.len(), HANDSHAKE_INIT_PQ_WITH_COOKIE_SIZE);
    assert!(committed.len() <= MAX_HANDSHAKE_DATAGRAM_SIZE);

    assert_eq!(committed[0], 0x07);
    assert_eq!(committed[1], 0x79); // 0x39 | 0x40 (cookie_present)
    assert_eq!(&committed[1254..1270], &[0x5A; 16]);

    let decoded = HandshakeInitPQ::decode_from(&committed).unwrap();
    assert_eq!(decoded, fixture);
}

#[test]
fn golden_wire_v2_handshake_resp_pq() {
    let fixture = fixture_handshake_resp_pq();
    let fresh = encode_wire(&fixture);
    let committed = committed_hex("wire_v2_resp.hex");
    assert_eq!(fresh, committed, "Type 0x08 wire v2 layout drifted");
    assert_eq!(committed.len(), HANDSHAKE_RESP_PQ_SIZE);
    assert!(committed.len() <= MAX_HANDSHAKE_DATAGRAM_SIZE);

    assert_eq!(committed[0], 0x08);
    assert_eq!(committed[1], 0x27); // q=3, l=1, rtt=2
    assert_eq!(&committed[2..4], &[0x00, 0x02]); // WIRE_VERSION_2
    assert_eq!(&committed[4..8], &[0x12, 0x34, 0x56, 0x78]);
    assert_eq!(&committed[8..12], &[0xAA, 0xBB, 0xCC, 0xDD]);
    assert_eq!(
        &committed[12..20],
        &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]
    );
    assert_eq!(&committed[20..52], &[0x24; 32]);
    assert_eq!(&committed[1140..1188], &[0xEE; 48]);

    let decoded = HandshakeRespPQ::decode_from(&committed).unwrap();
    assert_eq!(decoded, fixture);
}

#[test]
#[ignore = "writes committed v2 golden hex vectors; run only on deliberate v2 wire changes"]
fn regenerate_v2() {
    let dir = golden_dir();
    std::fs::create_dir_all(&dir).expect("create golden dir");
    let writes: &[(&str, Vec<u8>)] = &[
        (
            "wire_v2_init.hex",
            encode_wire(&fixture_handshake_init_pq(false)),
        ),
        (
            "wire_v2_init_cookie.hex",
            encode_wire(&fixture_handshake_init_pq(true)),
        ),
        (
            "wire_v2_resp.hex",
            encode_wire(&fixture_handshake_resp_pq()),
        ),
    ];
    for (name, bytes) in writes {
        std::fs::write(dir.join(name), format!("{}\n", hex::encode(bytes)))
            .expect("write v2 golden hex");
    }
}
