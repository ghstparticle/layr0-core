//! Cross-runtime golden vectors for wire v2 (`0x07`, `0x08`, `0x06`, rekey) and
//! `sealed-pq-v1`, stored in `tests/golden/wire_v2_and_sealed_vectors.json`.
//!
//! Every private value in the fixture is TEST-ONLY: SHA-256 of a public label (see
//! [`test_bytes`]). Private keys use the encodings Cloudflare `workerd` can import: ML-KEM-768
//! as the 64-byte FIPS 203 seed (`d || z`), ML-DSA-65 as the 32-byte seed, X25519 as the raw
//! scalar.
//!
//! The library does not let callers inject encapsulation or ephemeral randomness, so
//! regenerating yields different bytes. Interop is proven by each runtime opening what the
//! other produced. The wire v2 initiator is written here from public primitives, so its
//! ephemeral keys can be published. The responder is a real [`SessionManager`], so every
//! `0x07` in the fixture, including the rekey, was accepted by the production code path.
//!
//! Regenerate:
//! ```sh
//! cargo test --test wire_v2_sealed_vectors -- --ignored --exact regenerate_golden_vectors
//! XRUNTIME_UPDATE_GOLDEN=1 bash tests/xruntime/run.sh   # replaces the workerd-made envelope
//! ```
//!
//! A negative vector's `expect` names the check that must reject it. Where a negative carries
//! a valid signature or MAC, the named check is the only one that catches it.

use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use base64::prelude::*;
use bytes::BytesMut;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use layr0_core::crypto::kdf::{
    compute_v2_transcript_hash, derive_v2_confirm, derive_v2_handshake, derive_v2_rekey,
    dh_or_reject, V2HybridSecrets,
};
use layr0_core::crypto::pq::{
    encapsulate, MlKem768DecapsulationKey, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN,
};
use layr0_core::crypto::sealed::{
    seal_envelope_with_msg_id, SealedEnvelopeV1, SealedRecipient, DEFAULT_SEALED_TTL_SECS,
    MAX_SEALED_CLOCK_SKEW_SECS, MAX_SEALED_TTL_SECS, SEALED_PQ_V1_AAD_PREFIX,
    SEALED_PQ_V1_KDF_DOMAIN,
};
use layr0_core::crypto::{aead, mac};
use layr0_core::error::ProofNetError;
use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, MlDsa65PublicKey};
use layr0_core::protocol::wire::{
    HandshakeInitPQ, HandshakeRespPQ, TypeSixHeader, WireDecode, WireEncode, TYPE_SIX_HEADER_SIZE,
    WIRE_VERSIONS_V1_V2, WIRE_VERSION_2, WIRE_VERSION_BIT_V1,
};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::SessionManager;
use layr0_core::types::{Counter, KeyPair, KeyPhase, OversightMode, ReceiverIndex, SignalByte};

const DESCRIPTION: &str = "TEST-ONLY interop vectors for wire v2 and sealed-pq-v1. Every \
    private value is SHA-256 of a public label. Never use them outside tests.";
const SENDER_DID: &str = "did:webvh:QmTestOnlySender:example.test:agents:alice";
const RECIPIENT_DID: &str = "did:webvh:QmTestOnlyRecipient:example.test:agents:bob";
const OTHER_DID: &str = "did:webvh:QmTestOnlyOther:example.test:agents:carol";
const SEALED_IAT: u64 = 1_800_000_000;
const SEALED_TEXT: &str = "sealed hello from rust";

// --- Fixture schema ---

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    description: String,
    wire_v2: WireVectors,
    sealed_pq_v1: SealedVectors,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireVectors {
    initiator_static_scalar_hex: String,
    initiator_static_pk_hex: String,
    responder_static_scalar_hex: String,
    responder_static_pk_hex: String,
    /// The initial handshake, then a rekey of the same session.
    epochs: Vec<WireEpoch>,
    negatives: Vec<WireNegative>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEpoch {
    name: String,
    /// Selects the `layr0-v2-rekey` HKDF salt instead of `layr0-v2-handshake`.
    is_rekey: bool,
    initiator_ephemeral_scalar_hex: String,
    initiator_mlkem768_seed_hex: String,
    init_packet_b64: String,
    /// The same `0x07` retried with a cookie: same MAC, same transcript.
    #[serde(skip_serializing_if = "Option::is_none")]
    init_with_cookie_packet_b64: Option<String>,
    resp_packet_b64: String,
    /// Expected intermediate value, for debugging another implementation.
    transcript_hash_hex: String,
    data: Vec<DataPacket>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    InitiatorToResponder,
    ResponderToInitiator,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DataPacket {
    direction: Direction,
    packet_b64: String,
    plaintext_utf8: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PacketKind {
    Init,
    Resp,
    Data,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireNegative {
    name: String,
    /// Name of the epoch whose keys apply.
    epoch: String,
    kind: PacketKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    direction: Option<Direction>,
    packet_b64: String,
    /// `malformed`, `mac`, `version`, `replay`, `confirm` or `aead`.
    expect: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedVectors {
    sender_did: String,
    sender_mldsa65_seed_hex: String,
    sender_mldsa65_pk_b64: String,
    recipient_did: String,
    recipient_x25519_scalar_hex: String,
    recipient_x25519_pk_hex: String,
    recipient_mlkem768_seed_hex: String,
    recipient_mlkem768_pk_b64: String,
    positives: Vec<SealedPositive>,
    negatives: Vec<SealedNegative>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedPositive {
    /// `rust` or `workerd`.
    producer: String,
    envelope_cbor_b64: String,
    plaintext_utf8: String,
    /// Clock values (unix seconds) at which the envelope must open.
    valid_at: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedNegative {
    name: String,
    envelope_cbor_b64: String,
    now: u64,
    /// `trailing_bytes`, `version`, `ttl`, `recipient`, `not_yet_valid`, `expired`,
    /// `signature` or `aead`.
    expect: String,
}

// --- Test-only inputs and helpers ---

fn test_bytes(label: &str) -> [u8; 32] {
    Sha256::digest(format!("layr0 TEST-ONLY vector: {label}")).into()
}

fn test_mlkem_seed(label: &str) -> [u8; 64] {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&test_bytes(&format!("{label} d")));
    seed[32..].copy_from_slice(&test_bytes(&format!("{label} z")));
    seed
}

fn b64(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

fn unb64(s: &str) -> Vec<u8> {
    BASE64_STANDARD.decode(s).unwrap()
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn flipped(bytes: &[u8], offset: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[offset] ^= 0x01;
    out
}

fn encode(packet: &impl WireEncode) -> Vec<u8> {
    let mut buf = BytesMut::new();
    packet.encode_into(&mut buf).unwrap();
    buf.to_vec()
}

fn x25519_identity(scalar: &[u8; 32]) -> IdentityKeypair {
    IdentityKeypair::from_base64(&b64(scalar)).unwrap()
}

/// PKCS#8 header of a seed-form ML-KEM-768 private key (RFC 9935); the 64-byte seed follows.
const MLKEM768_SEED_PKCS8_PREFIX: [u8; 22] = [
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x02, 0x04, 0x42, 0x80, 0x40,
];

/// Expand a 64-byte FIPS 203 seed (`d || z`) with AWS-LC, whose PKCS#8 parser accepts the
/// seed form that `aws-lc-rs` does not expose.
fn mlkem_from_seed(seed: &[u8; 64]) -> (MlKem768DecapsulationKey, [u8; ML_KEM_768_EK_LEN]) {
    use aws_lc_sys as sys;
    let pkcs8 = [MLKEM768_SEED_PKCS8_PREFIX.as_slice(), seed].concat();
    let mut dk = [0u8; ML_KEM_768_DK_LEN];
    let mut dk_len = dk.len();
    // SAFETY: `CBS_init` initializes `cbs` over `pkcs8`, which outlives it. `pkey` is checked
    // for null, and `dk_len` is the length of `dk`. `pkey` is freed once (a failed assertion
    // only leaks it).
    unsafe {
        let mut cbs = std::mem::MaybeUninit::<sys::CBS>::uninit();
        sys::CBS_init(cbs.as_mut_ptr(), pkcs8.as_ptr(), pkcs8.len());
        let pkey = sys::EVP_parse_private_key(cbs.as_mut_ptr());
        assert!(!pkey.is_null(), "AWS-LC rejected the ML-KEM-768 seed");
        assert_eq!(
            sys::EVP_PKEY_get_raw_private_key(pkey, dk.as_mut_ptr(), &mut dk_len),
            1
        );
        sys::EVP_PKEY_free(pkey);
    }
    assert_eq!(dk_len, ML_KEM_768_DK_LEN);
    let dk = MlKem768DecapsulationKey::from_bytes(&dk).unwrap();
    let ek = dk.encapsulation_key().unwrap();
    (dk, ek)
}

// --- Wire v2: initiator built from public primitives ---

/// Everything the initiator knows about one epoch before the `0x08` arrives.
struct Initiator {
    static_sk: StaticSecret,
    responder_pk: PublicKey,
    ephemeral_sk: StaticSecret,
    mlkem_dk: MlKem768DecapsulationKey,
    is_rekey: bool,
}

impl Initiator {
    fn from_vectors(wire: &WireVectors, epoch: &WireEpoch) -> Self {
        Self {
            static_sk: StaticSecret::from(unhex::<32>(&wire.initiator_static_scalar_hex)),
            responder_pk: PublicKey::from(unhex::<32>(&wire.responder_static_pk_hex)),
            ephemeral_sk: StaticSecret::from(unhex::<32>(&epoch.initiator_ephemeral_scalar_hex)),
            mlkem_dk: mlkem_from_seed(&unhex(&epoch.initiator_mlkem768_seed_hex)).0,
            is_rekey: epoch.is_rekey,
        }
    }

    fn hint_key(&self) -> [u8; 32] {
        mac::compute_hint_key(&dh_or_reject(&self.static_sk, &self.responder_pk).unwrap())
    }

    fn init(&self, receiver_index: u32, sender_index: u32, counter: u64) -> HandshakeInitPQ {
        let mut init = HandshakeInitPQ {
            signal: SignalByte::default(),
            receiver_index_hint: receiver_index as u16,
            receiver_index: ReceiverIndex(receiver_index),
            sender_index: ReceiverIndex(sender_index),
            counter: Counter(counter),
            offered_versions: WIRE_VERSIONS_V1_V2,
            sender_ephemeral: PublicKey::from(&self.ephemeral_sk).to_bytes(),
            mlkem_ek: self.mlkem_dk.encapsulation_key().unwrap(),
            sender_mac: [0; 16],
            cookie: None,
        };
        init.sender_mac = init.compute_mac(&self.hint_key());
        init
    }

    /// Verify a `0x08` and derive the initiator's session keys and the transcript hash.
    fn open_resp(
        &self,
        init: &HandshakeInitPQ,
        raw: &[u8],
    ) -> Result<(KeyPair, [u8; 32]), &'static str> {
        let resp = HandshakeRespPQ::decode_from(raw).map_err(|_| "malformed")?;
        if resp.selected_version != WIRE_VERSION_2
            || resp.receiver_index != init.sender_index
            || resp.counter != init.counter
        {
            return Err("confirm");
        }
        let responder_eph = PublicKey::from(resp.sender_ephemeral);
        let header = resp.aad_bytes();
        let transcript = compute_v2_transcript_hash(
            &PublicKey::from(&self.static_sk),
            &self.responder_pk,
            &init.transcript_prefix(),
            &header,
            init.offered_versions,
            resp.selected_version,
        );
        let hybrid = V2HybridSecrets {
            ss: &dh_or_reject(&self.static_sk, &self.responder_pk).unwrap(),
            ee: &dh_or_reject(&self.ephemeral_sk, &responder_eph).map_err(|_| "confirm")?,
            es: &dh_or_reject(&self.ephemeral_sk, &self.responder_pk).unwrap(),
            se: &dh_or_reject(&self.static_sk, &responder_eph).map_err(|_| "confirm")?,
            mlkem_ss: &self.mlkem_dk.decapsulate(&resp.mlkem_ct).unwrap(),
        };
        let (confirm_key, confirm_tag) = derive_v2_confirm(&hybrid, &transcript);
        let mut block = BytesMut::from(resp.confirm_block.as_slice());
        aead::decrypt_in_place(&confirm_key, resp.counter, &header, &mut block)
            .map_err(|_| "confirm")?;
        if block[..] != confirm_tag[..] {
            return Err("confirm");
        }
        let (keys, _) = if self.is_rekey {
            derive_v2_rekey(&hybrid, &transcript, true, KeyPhase(1))
        } else {
            derive_v2_handshake(&hybrid, &transcript, true)
        };
        Ok((keys, transcript))
    }
}

/// Check a `0x07` as a responder that knows only the static keys.
fn check_init(raw: &[u8], hint_key: &[u8; 32]) -> Result<HandshakeInitPQ, &'static str> {
    let init = HandshakeInitPQ::decode_from(raw).map_err(|_| "malformed")?;
    if !init.verify_mac(hint_key) {
        return Err("mac");
    }
    Ok(init)
}

fn seal_data(keys: &KeyPair, receiver_index: ReceiverIndex, text: &str) -> Vec<u8> {
    let header = encode(&TypeSixHeader {
        signal: SignalByte::default(),
        receiver_index,
        counter: Counter(0),
        msg_id: 0,
        fragment: 0,
        total: 1,
    });
    let mut body = BytesMut::from(text.as_bytes());
    aead::encrypt_in_place(&keys.send, Counter(0), &header, &mut body).unwrap();
    [header.as_slice(), &body].concat()
}

/// Open a `0x06` with the initiator's keys (its `send` key opens its own packets).
fn open_data(keys: &KeyPair, direction: Direction, raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    let header = TypeSixHeader::decode_from(raw).map_err(|_| "malformed")?;
    if raw[0] != 0x06 || (header.fragment, header.total) != (0, 1) {
        return Err("malformed");
    }
    let key = match direction {
        Direction::InitiatorToResponder => &keys.send,
        Direction::ResponderToInitiator => &keys.recv,
    };
    let (aad, body) = raw.split_at(TYPE_SIX_HEADER_SIZE);
    let mut body = BytesMut::from(body);
    aead::decrypt_in_place(key, header.counter, aad, &mut body).map_err(|_| "aead")?;
    Ok(body.to_vec())
}

fn accept_init(
    responder: &SessionManager,
    raw: &[u8],
    initiator_pk: &PublicKey,
) -> layr0_core::error::Result<Vec<u8>> {
    let mode = OversightMode::Autonomous;
    responder.accept_v2_handshake_init(raw, initiator_pk, PeerId(0), None, mode, None)
}

/// Run a handshake, traffic both ways, a rekey and more traffic against a real
/// [`SessionManager`] responder, recording every packet.
fn generate_wire() -> WireVectors {
    let initiator_scalar = test_bytes("initiator static x25519");
    let responder_scalar = test_bytes("responder static x25519");
    let responder_id = x25519_identity(&responder_scalar);
    let initiator_pk = PublicKey::from(&StaticSecret::from(initiator_scalar));
    let mut wire = WireVectors {
        initiator_static_scalar_hex: hex::encode(initiator_scalar),
        initiator_static_pk_hex: hex::encode(initiator_pk.as_bytes()),
        responder_static_scalar_hex: hex::encode(responder_scalar),
        responder_static_pk_hex: hex::encode(responder_id.public_key().as_bytes()),
        epochs: vec![],
        negatives: vec![],
    };
    let responder = SessionManager::new(responder_id);

    let mut live_index = 0;
    for (n, name) in [(1u32, "initial"), (2, "rekey")] {
        let mut epoch = WireEpoch {
            name: name.into(),
            is_rekey: n == 2,
            initiator_ephemeral_scalar_hex: hex::encode(test_bytes(&format!(
                "{name} ephemeral x25519"
            ))),
            initiator_mlkem768_seed_hex: hex::encode(test_mlkem_seed(&format!(
                "{name} ephemeral ml-kem-768"
            ))),
            init_packet_b64: String::new(),
            init_with_cookie_packet_b64: None,
            resp_packet_b64: String::new(),
            transcript_hash_hex: String::new(),
            data: vec![],
        };
        let initiator = Initiator::from_vectors(&wire, &epoch);
        let init = initiator.init(live_index, 0x1000 + n, u64::from(n));
        let init_raw = encode(&init);
        let resp_raw = accept_init(&responder, &init_raw, &initiator_pk).unwrap();
        let (keys, transcript) = initiator.open_resp(&init, &resp_raw).unwrap();
        live_index = HandshakeRespPQ::decode_from(&resp_raw)
            .unwrap()
            .sender_index
            .0;

        // The first initiator packet also confirms the new epoch to the responder.
        let ping = format!("{name}: initiator to responder");
        let ping_raw = seal_data(&keys, ReceiverIndex(live_index), &ping);
        let (_, opened, _) = responder.process_inbound(&ping_raw).unwrap();
        assert_eq!(opened, ping.as_bytes());
        let pong = format!("{name}: responder to initiator");
        let pong_raw = responder
            .prepare_outbound(PeerId(0), pong.as_bytes())
            .unwrap()
            .as_bytes()
            .to_vec();

        let mut negative = |what: &str, kind, direction, packet: &[u8], expect: &str| {
            wire.negatives.push(WireNegative {
                name: format!("{name}_{what}"),
                epoch: name.into(),
                kind,
                direction,
                packet_b64: b64(packet),
                expect: expect.into(),
            });
        };
        use Direction::{InitiatorToResponder, ResponderToInitiator};
        use PacketKind::{Data, Init, Resp};

        let mut bit7 = init_raw.clone();
        bit7[1] |= 0x80;
        let mut cookie_flag_only = init_raw.clone();
        cookie_flag_only[1] |= 0x40;
        // Correctly MACed, so only the named check rejects these two.
        let mut v1_only = init.clone();
        v1_only.offered_versions = WIRE_VERSION_BIT_V1;
        v1_only.sender_mac = v1_only.compute_mac(&initiator.hint_key());
        let mut zero_counter = init.clone();
        zero_counter.counter = Counter(0);
        zero_counter.sender_mac = zero_counter.compute_mac(&initiator.hint_key());
        negative("init_bad_mac", Init, None, &flipped(&init_raw, 1253), "mac");
        negative(
            "init_bad_kem_pk",
            Init,
            None,
            &flipped(&init_raw, 54),
            "mac",
        );
        negative(
            "init_bad_versions",
            Init,
            None,
            &flipped(&init_raw, 21),
            "mac",
        );
        negative("init_flag_bit7", Init, None, &bit7, "malformed");
        negative(
            "init_cookie_flag_without_cookie",
            Init,
            None,
            &cookie_flag_only,
            "malformed",
        );
        negative("init_truncated", Init, None, &init_raw[..1253], "malformed");
        negative(
            "init_offers_only_v1",
            Init,
            None,
            &encode(&v1_only),
            "version",
        );
        negative(
            "init_zero_counter",
            Init,
            None,
            &encode(&zero_counter),
            "replay",
        );

        let mut bit7 = resp_raw.clone();
        bit7[1] |= 0x80;
        negative(
            "resp_bad_confirm_tag",
            Resp,
            None,
            &flipped(&resp_raw, 1187),
            "confirm",
        );
        negative(
            "resp_bad_confirm_text",
            Resp,
            None,
            &flipped(&resp_raw, 1140),
            "confirm",
        );
        negative(
            "resp_bad_kem_ct",
            Resp,
            None,
            &flipped(&resp_raw, 52),
            "confirm",
        );
        negative(
            "resp_bad_sender_index",
            Resp,
            None,
            &flipped(&resp_raw, 11),
            "confirm",
        );
        negative(
            "resp_bad_version",
            Resp,
            None,
            &flipped(&resp_raw, 3),
            "confirm",
        );
        negative("resp_flag_bit7", Resp, None, &bit7, "malformed");
        negative("resp_truncated", Resp, None, &resp_raw[..1187], "malformed");

        for (tag, direction, raw) in [
            ("i2r", InitiatorToResponder, &ping_raw),
            ("r2i", ResponderToInitiator, &pong_raw),
        ] {
            let mut data = |what: &str, offset| {
                let what = format!("data_{tag}_{what}");
                negative(&what, Data, Some(direction), &flipped(raw, offset), "aead");
            };
            data("bad_aad_flags", 1);
            data("bad_aad_msg_id", 21);
            data("bad_ciphertext", TYPE_SIX_HEADER_SIZE);
            data("bad_tag", raw.len() - 1);
        }

        if n == 1 {
            let mut with_cookie = init.clone();
            with_cookie.cookie = Some(test_bytes("cookie")[..16].try_into().unwrap());
            epoch.init_with_cookie_packet_b64 = Some(b64(&encode(&with_cookie)));
        }
        epoch.init_packet_b64 = b64(&init_raw);
        epoch.resp_packet_b64 = b64(&resp_raw);
        epoch.transcript_hash_hex = hex::encode(transcript);
        epoch.data = vec![
            DataPacket {
                direction: InitiatorToResponder,
                packet_b64: b64(&ping_raw),
                plaintext_utf8: ping,
            },
            DataPacket {
                direction: ResponderToInitiator,
                packet_b64: b64(&pong_raw),
                plaintext_utf8: pong,
            },
        ];
        wire.epochs.push(epoch);
    }
    wire
}

fn verify_wire(wire: &WireVectors) {
    let responder_scalar = unhex::<32>(&wire.responder_static_scalar_hex);
    let initiator_pk = PublicKey::from(unhex::<32>(&wire.initiator_static_pk_hex));
    assert_eq!(
        x25519_identity(&responder_scalar).public_key().as_bytes(),
        &unhex::<32>(&wire.responder_static_pk_hex)
    );
    assert_eq!(
        x25519_identity(&unhex(&wire.initiator_static_scalar_hex)).public_key(),
        &initiator_pk
    );
    // A fresh production responder, holding no state from any other vector.
    let accept_fresh = |raw: &[u8]| {
        let responder = SessionManager::new(x25519_identity(&responder_scalar));
        accept_init(&responder, raw, &initiator_pk)
    };

    let names: Vec<_> = wire.epochs.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["initial", "rekey"]);
    let mut live_index = 0;
    let mut last_counter = 0;
    let mut previous_keys: Option<KeyPair> = None;
    for epoch in &wire.epochs {
        let initiator = Initiator::from_vectors(wire, epoch);
        let init_raw = unb64(&epoch.init_packet_b64);
        let resp_raw = unb64(&epoch.resp_packet_b64);
        assert_eq!((init_raw.len(), resp_raw.len()), (1254, 1188));

        // A rekey 0x07 targets the responder's live index; an initial one targets 0.
        let init = check_init(&init_raw, &initiator.hint_key()).unwrap();
        assert_eq!(epoch.is_rekey, init.receiver_index != ReceiverIndex::NONE);
        assert_eq!(init.receiver_index.0, live_index);
        assert!(init.counter.0 > last_counter);
        last_counter = init.counter.0;
        assert_eq!(
            init.mlkem_ek,
            initiator.mlkem_dk.encapsulation_key().unwrap()
        );

        let (keys, transcript) = initiator.open_resp(&init, &resp_raw).unwrap();
        assert_eq!(hex::encode(transcript), epoch.transcript_hash_hex);
        live_index = HandshakeRespPQ::decode_from(&resp_raw)
            .unwrap()
            .sender_index
            .0;

        if !epoch.is_rekey {
            // Production accepts the committed 0x07, with and without its cookie.
            let with_cookie = unb64(epoch.init_with_cookie_packet_b64.as_ref().unwrap());
            assert_eq!(with_cookie.len(), 1270);
            let cookie_init = check_init(&with_cookie, &initiator.hint_key()).unwrap();
            assert_eq!(cookie_init.transcript_prefix(), init.transcript_prefix());
            for raw in [&init_raw, &with_cookie] {
                let fresh_resp = accept_fresh(raw).unwrap();
                initiator.open_resp(&init, &fresh_resp).unwrap();
            }
        }

        let directions: Vec<_> = epoch.data.iter().map(|d| d.direction).collect();
        assert_eq!(
            directions,
            [
                Direction::InitiatorToResponder,
                Direction::ResponderToInitiator
            ]
        );
        for data in &epoch.data {
            let raw = unb64(&data.packet_b64);
            let expected_index = match data.direction {
                Direction::InitiatorToResponder => live_index,
                Direction::ResponderToInitiator => init.sender_index.0,
            };
            let header = TypeSixHeader::decode_from(&raw).unwrap();
            assert_eq!(header.receiver_index.0, expected_index);
            let opened = open_data(&keys, data.direction, &raw).unwrap();
            assert_eq!(opened, data.plaintext_utf8.as_bytes());
            if let Some(old) = &previous_keys {
                assert_eq!(open_data(old, data.direction, &raw), Err("aead"));
            }
        }

        for negative in wire.negatives.iter().filter(|n| n.epoch == epoch.name) {
            let raw = unb64(&negative.packet_b64);
            let got = match negative.kind {
                PacketKind::Init => {
                    if !epoch.is_rekey {
                        let code = match accept_fresh(&raw).unwrap_err() {
                            ProofNetError::MalformedPacket => "malformed",
                            ProofNetError::InvalidSetupMac(_) => "mac",
                            ProofNetError::DowngradeRejected(_) => "version",
                            ProofNetError::ReplayDetected(_) => "replay",
                            other => panic!("{}: unexpected error {other}", negative.name),
                        };
                        assert_eq!(code, negative.expect, "{}", negative.name);
                    }
                    check_init(&raw, &initiator.hint_key()).and_then(|init| {
                        if init.offered_versions & (1 << 1) == 0 {
                            Err("version")
                        } else if init.counter.0 == 0 {
                            Err("replay")
                        } else {
                            Ok(())
                        }
                    })
                }
                PacketKind::Resp => initiator.open_resp(&init, &raw).map(drop),
                PacketKind::Data => open_data(&keys, negative.direction.unwrap(), &raw).map(drop),
            };
            assert_eq!(got, Err(negative.expect.as_str()), "{}", negative.name);
        }
        previous_keys = Some(keys);
    }
    assert_eq!(wire.negatives.len(), 2 * (8 + 7 + 8));
}

// --- sealed-pq-v1 ---

/// Header fields the independent sealer lets a vector set freely.
#[derive(Clone, Copy)]
struct SealHeader<'a> {
    version: u8,
    recipient_did: &'a str,
    iat: u64,
    exp: u64,
}

struct SealedActors {
    sender: MlDsa65KeyPair,
    recipient_x25519: StaticSecret,
    recipient_x25519_pk: [u8; 32],
    recipient_mlkem: MlKem768DecapsulationKey,
    recipient_mlkem_pk: [u8; ML_KEM_768_EK_LEN],
}

impl SealedActors {
    fn new(sender_seed: &[u8; 32], scalar: [u8; 32], mlkem_seed: &[u8; 64]) -> Self {
        let recipient_x25519 = StaticSecret::from(scalar);
        let (recipient_mlkem, recipient_mlkem_pk) = mlkem_from_seed(mlkem_seed);
        Self {
            sender: MlDsa65KeyPair::from_seed(sender_seed).unwrap(),
            recipient_x25519_pk: PublicKey::from(&recipient_x25519).to_bytes(),
            recipient_x25519,
            recipient_mlkem,
            recipient_mlkem_pk,
        }
    }

    fn sign(&self, env: &mut SealedEnvelopeV1) {
        let signature = self.sender.sign(&env.signature_transcript()).unwrap();
        env.signature = signature.as_bytes().to_vec();
    }

    /// Seal from the format description instead of the library, which refuses to produce an
    /// invalid header. The result decrypts and verifies, so a reader that skips the header
    /// check would accept it.
    fn seal_independently(&self, header: SealHeader<'_>, msg_id: [u8; 16]) -> SealedEnvelopeV1 {
        let lp = |s: &str| [&(s.len() as u32).to_be_bytes(), s.as_bytes()].concat();
        let ephemeral = StaticSecret::from(test_bytes("independent sealer ephemeral"));
        let ephemeral_x25519_pk = PublicKey::from(&ephemeral).to_bytes();
        let recipient_pk = PublicKey::from(self.recipient_x25519_pk);
        let dh = dh_or_reject(&ephemeral, &recipient_pk).unwrap();
        let (mlkem_ct, mlkem_ss) = encapsulate(&self.recipient_mlkem_pk).unwrap();

        let info = [
            SEALED_PQ_V1_KDF_DOMAIN,
            &[0],
            &ephemeral_x25519_pk,
            &mlkem_ct,
            &self.recipient_x25519_pk,
            &self.recipient_mlkem_pk,
            &lp(SENDER_DID),
            &lp(header.recipient_did),
            &msg_id,
            &header.iat.to_be_bytes(),
            &header.exp.to_be_bytes(),
        ]
        .concat();
        let mut okm = [0u8; 44];
        Hkdf::<Sha256>::new(Some(SEALED_PQ_V1_KDF_DOMAIN), &[*mlkem_ss, dh].concat())
            .expand(&info, &mut okm)
            .unwrap();

        let mut env = SealedEnvelopeV1 {
            version: header.version,
            sender_did: SENDER_DID.into(),
            recipient_did: header.recipient_did.into(),
            msg_id,
            iat: header.iat,
            exp: header.exp,
            ephemeral_x25519_pk,
            mlkem_ct: mlkem_ct.to_vec(),
            ciphertext: SEALED_TEXT.as_bytes().to_vec(),
            signature: vec![],
        };
        let aad = [SEALED_PQ_V1_AAD_PREFIX, &env.canonical_header()].concat();
        LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &okm[..32]).unwrap())
            .seal_in_place_append_tag(
                Nonce::try_assume_unique_for_key(&okm[32..]).unwrap(),
                Aad::from(aad),
                &mut env.ciphertext,
            )
            .unwrap();
        self.sign(&mut env);
        env
    }

    fn open(&self, sender_pk: &MlDsa65PublicKey, raw: &[u8], now: u64) -> Result<Vec<u8>, String> {
        SealedEnvelopeV1::from_cbor(raw)
            .and_then(|env| {
                env.open(
                    RECIPIENT_DID,
                    Some(SENDER_DID),
                    &self.recipient_x25519,
                    &self.recipient_mlkem,
                    sender_pk,
                    now,
                )
            })
            .map_err(|e| match e {
                ProofNetError::SealedEnvelopeInvalid(m) if m.starts_with("trailing bytes") => {
                    "trailing_bytes".into()
                }
                ProofNetError::SealedEnvelopeInvalid(m) if m.contains("envelope version") => {
                    "version".into()
                }
                ProofNetError::SealedEnvelopeInvalid(m) if m.contains("maximum allowed TTL") => {
                    "ttl".into()
                }
                ProofNetError::SealedEnvelopeInvalid("recipient DID mismatch") => {
                    "recipient".into()
                }
                ProofNetError::SealedEnvelopeNotYetValid { .. } => "not_yet_valid".into(),
                ProofNetError::SealedEnvelopeExpired { .. } => "expired".into(),
                ProofNetError::MlDsaError(_) => "signature".into(),
                ProofNetError::DecryptionFailed => "aead".into(),
                other => format!("unexpected error {other}"),
            })
    }
}

/// Encode without the structural validation that `to_cbor` applies.
fn raw_cbor(env: &SealedEnvelopeV1) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(env, &mut out).unwrap();
    out
}

fn generate_sealed() -> SealedVectors {
    let sender_seed = test_bytes("sealed sender ml-dsa-65");
    let scalar = test_bytes("sealed recipient x25519");
    let mlkem_seed = test_mlkem_seed("sealed recipient ml-kem-768");
    let actors = SealedActors::new(&sender_seed, scalar, &mlkem_seed);
    let exp = SEALED_IAT + DEFAULT_SEALED_TTL_SECS;
    let msg_id = |n: u8| -> [u8; 16] {
        test_bytes(&format!("sealed msg_id {n}"))[..16]
            .try_into()
            .unwrap()
    };

    let valid = seal_envelope_with_msg_id(
        SENDER_DID,
        SealedRecipient {
            did: RECIPIENT_DID,
            x25519_pk: &actors.recipient_x25519_pk,
            mlkem768_pk: &actors.recipient_mlkem_pk,
        },
        SEALED_TEXT.as_bytes(),
        msg_id(1),
        SEALED_IAT,
        DEFAULT_SEALED_TTL_SECS,
        |transcript| actors.sender.sign(transcript),
    )
    .unwrap();
    let valid_raw = valid.to_cbor().unwrap();

    let good = SealHeader {
        version: 1,
        recipient_did: RECIPIENT_DID,
        iat: SEALED_IAT,
        exp,
    };
    // The independent sealer is only useful if its well-formed output opens.
    let control = raw_cbor(&actors.seal_independently(good, msg_id(2)));
    let sender_pk = actors.sender.public_key();
    assert_eq!(
        actors.open(sender_pk, &control, SEALED_IAT).unwrap(),
        SEALED_TEXT.as_bytes()
    );

    let mut negatives = vec![];
    let mut negative = |name: &str, raw: &[u8], now, expect: &str| {
        negatives.push(SealedNegative {
            name: name.into(),
            envelope_cbor_b64: b64(raw),
            now,
            expect: expect.into(),
        });
    };
    // Each tampering twice: as is (signature must fail), then re-signed (AEAD must fail).
    type Tamper = fn(&mut SealedEnvelopeV1);
    let tamperings: [(&str, Tamper); 4] = [
        ("mlkem_ct", |e| e.mlkem_ct[0] ^= 1),
        ("ciphertext", |e| e.ciphertext[0] ^= 1),
        ("aead_tag", |e| *e.ciphertext.last_mut().unwrap() ^= 1),
        ("header_msg_id", |e| e.msg_id[0] ^= 1),
    ];
    for (name, tamper) in tamperings {
        let mut env = valid.clone();
        tamper(&mut env);
        negative(
            &format!("tampered_{name}"),
            &raw_cbor(&env),
            SEALED_IAT,
            "signature",
        );
        actors.sign(&mut env);
        negative(
            &format!("tampered_{name}_resigned"),
            &raw_cbor(&env),
            SEALED_IAT,
            "aead",
        );
    }
    let mut env = valid.clone();
    env.signature[0] ^= 1;
    negative(
        "tampered_signature",
        &raw_cbor(&env),
        SEALED_IAT,
        "signature",
    );

    let other_recipient = SealHeader {
        recipient_did: OTHER_DID,
        ..good
    };
    let long_ttl = SealHeader {
        exp: SEALED_IAT + MAX_SEALED_TTL_SECS + 1,
        ..good
    };
    let version_2 = SealHeader { version: 2, ..good };
    for (n, name, header, expect) in [
        (3, "wrong_recipient_did", other_recipient, "recipient"),
        (4, "ttl_over_30_days", long_ttl, "ttl"),
        (5, "unsupported_version", version_2, "version"),
    ] {
        let env = actors.seal_independently(header, msg_id(n));
        negative(name, &raw_cbor(&env), SEALED_IAT, expect);
    }

    negative("expired", &valid_raw, exp + 1, "expired");
    let too_early = SEALED_IAT - MAX_SEALED_CLOCK_SKEW_SECS - 1;
    negative("iat_in_future", &valid_raw, too_early, "not_yet_valid");
    let trailing = [valid_raw.as_slice(), &[0]].concat();
    negative(
        "trailing_cbor_bytes",
        &trailing,
        SEALED_IAT,
        "trailing_bytes",
    );

    SealedVectors {
        sender_did: SENDER_DID.into(),
        sender_mldsa65_seed_hex: hex::encode(sender_seed),
        sender_mldsa65_pk_b64: b64(sender_pk.as_bytes()),
        recipient_did: RECIPIENT_DID.into(),
        recipient_x25519_scalar_hex: hex::encode(scalar),
        recipient_x25519_pk_hex: hex::encode(actors.recipient_x25519_pk),
        recipient_mlkem768_seed_hex: hex::encode(mlkem_seed),
        recipient_mlkem768_pk_b64: b64(&actors.recipient_mlkem_pk),
        positives: vec![SealedPositive {
            producer: "rust".into(),
            envelope_cbor_b64: b64(&valid_raw),
            plaintext_utf8: SEALED_TEXT.into(),
            valid_at: vec![SEALED_IAT - MAX_SEALED_CLOCK_SKEW_SECS, SEALED_IAT, exp],
        }],
        negatives,
    }
}

fn verify_sealed(sealed: &SealedVectors) {
    assert_eq!(sealed.sender_did, SENDER_DID);
    assert_eq!(sealed.recipient_did, RECIPIENT_DID);
    let actors = SealedActors::new(
        &unhex(&sealed.sender_mldsa65_seed_hex),
        unhex(&sealed.recipient_x25519_scalar_hex),
        &unhex(&sealed.recipient_mlkem768_seed_hex),
    );
    // The published public keys must be the ones the published seeds produce.
    let sender_pk = MlDsa65PublicKey::from_bytes(&unb64(&sealed.sender_mldsa65_pk_b64)).unwrap();
    assert_eq!(sender_pk.as_bytes(), actors.sender.public_key().as_bytes());
    assert_eq!(
        unhex::<32>(&sealed.recipient_x25519_pk_hex),
        actors.recipient_x25519_pk
    );
    assert_eq!(
        unb64(&sealed.recipient_mlkem768_pk_b64),
        actors.recipient_mlkem_pk
    );

    for positive in &sealed.positives {
        assert!(!positive.valid_at.is_empty());
        for &now in &positive.valid_at {
            let opened = actors.open(&sender_pk, &unb64(&positive.envelope_cbor_b64), now);
            let expected = Ok(positive.plaintext_utf8.clone().into_bytes());
            assert_eq!(opened, expected, "{} at {now}", positive.producer);
        }
    }
    assert_eq!(sealed.negatives.len(), 15);
    for n in &sealed.negatives {
        let opened = actors.open(&sender_pk, &unb64(&n.envelope_cbor_b64), n.now);
        assert_eq!(opened, Err(n.expect.clone()), "{}", n.name);
    }
}

// --- Tests ---

fn golden_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/wire_v2_and_sealed_vectors.json")
}

fn load(path: &Path) -> Vectors {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn assert_has_both_producers(vectors: &Vectors) {
    let positives = &vectors.sealed_pq_v1.positives;
    let producers: Vec<_> = positives.iter().map(|p| p.producer.as_str()).collect();
    assert_eq!(producers, ["rust", "workerd"]);
}

#[test]
fn committed_vectors_verify() {
    let vectors = load(&golden_path());
    assert_has_both_producers(&vectors);
    verify_wire(&vectors.wire_v2);
    verify_sealed(&vectors.sealed_pq_v1);
}

/// Keeps the generator working, and repeats the handshake and rekey against the current
/// production responder.
#[test]
fn freshly_generated_vectors_verify() {
    verify_wire(&generate_wire());
    verify_sealed(&generate_sealed());
}

/// Used by `tests/xruntime/run.sh` to open an envelope `workerd` has just sealed.
#[test]
#[ignore = "needs LAYR0_VECTORS_FILE"]
fn verify_vectors_file_from_env() {
    let vectors = load(Path::new(&std::env::var_os("LAYR0_VECTORS_FILE").unwrap()));
    assert_has_both_producers(&vectors);
    verify_sealed(&vectors.sealed_pq_v1);
}

#[test]
#[ignore = "rewrites the committed fixture"]
fn regenerate_golden_vectors() {
    let path = golden_path();
    let mut vectors = Vectors {
        description: DESCRIPTION.into(),
        wire_v2: generate_wire(),
        sealed_pq_v1: generate_sealed(),
    };
    // The workerd-made envelope stays valid because the test keys are fixed.
    if path.exists() {
        let old = load(&path).sealed_pq_v1.positives;
        let kept = old.into_iter().filter(|p| p.producer == "workerd");
        vectors.sealed_pq_v1.positives.extend(kept);
    }
    let json = serde_json::to_string_pretty(&vectors).unwrap();
    std::fs::write(&path, json + "\n").unwrap();
}
