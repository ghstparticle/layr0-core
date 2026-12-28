//! Shared helpers for the layr0-core fuzz targets. ORCHESTRATOR-OWNED integrity:
//! the differential masks below ARE the correctness oracle — do not relax them.

use std::collections::HashSet;
use std::sync::OnceLock;

use bytes::BytesMut;
use ciborium::value::Value as CborValue;
use serde_json::Value;

use layr0::agent::owner_auth::{
    parse_delegation_bundle_json, parse_strict_approval_json, try_decode_authorized_message_v1,
};
use layr0::verify::{parse_eml_message, parse_single_from_mailbox};
use layr0_core::auth::ucan::UcanToken;
use layr0_core::crypto::sealed::{SealedEnvelopeV1, MAX_SEALED_ENVELOPE_BYTES};
use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, MlDsa65PublicKey};
use layr0_core::message::envelope::Envelope;
use layr0_core::protocol::wire::{TypeOneHeader, TYPE_ONE_HEADER_SIZE, WireDecode, WireEncode};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{decode_setup_payload, SessionManager};
use layr0_core::types::OversightMode;
use layr0_sdk::cose::{parse_cose, ParsedCose};
use layr0_sdk::httpsig::{parse_signature_header, parse_signature_input};
use layr0_sdk::jcs::{parse_json_no_duplicate_keys, MAX_JCS_DEPTH};
use layr0_sdk::webvh::resolve::MAX_FUTURE_SKEW_SECS;
use layr0_sdk::webvh::{verify_did_log, ParsedWebvhDid};

// Canonical size from layr0-core — NOT a local literal, so a header-size
// change in src/ flows into the differential oracle instead of drifting.
const TYPE_ONE_SIZE: usize = TYPE_ONE_HEADER_SIZE;

fn base64_encode(input: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(A[((n >> 18) & 0x3F) as usize] as char);
        out.push(A[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 { A[((n >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { A[(n & 0x3F) as usize] as char } else { '=' });
    }
    out
}

fn keypair_from_secret(secret: &[u8; 32]) -> IdentityKeypair {
    IdentityKeypair::from_base64(&base64_encode(secret)).expect("32-byte X25519 secret")
}

/// Swap session ephemerals between two managers the way `session_setup` does,
/// completing the upgrade that traffic requires (GHST-1393). `None` if either
/// side has no pending ephemeral or the exchange fails.
fn exchange_ephemerals(
    a: &SessionManager,
    a_peer: PeerId,
    b: &SessionManager,
    b_peer: PeerId,
) -> Option<()> {
    let a_eph = decode_setup_payload(&a.session_setup_payload(a_peer)?).ok()?;
    let b_eph = decode_setup_payload(&b.session_setup_payload(b_peer)?).ok()?;
    a.complete_ephemeral_exchange(a_peer, b_eph).ok()?;
    b.complete_ephemeral_exchange(b_peer, a_eph).ok()
}

/// Receiver (peer 1 = sender) and sender (peer 0 = receiver), upgraded, with the
/// sender addressed to the receiver's LIVE index. `add_peer` allocates the index
/// via OsRng, so packets must be sealed against a pair built at run time.
fn upgraded_pair() -> Option<(SessionManager, SessionManager)> {
    let recv = SessionManager::new(keypair_from_secret(&[0x11; 32]));
    let sender = SessionManager::new(keypair_from_secret(&[0x22; 32]));
    let recv_pub = *keypair_from_secret(&[0x11; 32]).public_key();
    let sender_pub = *keypair_from_secret(&[0x22; 32]).public_key();
    recv.add_peer(&sender_pub, PeerId(1), OversightMode::Autonomous)
        .ok()?;
    sender
        .add_peer(&recv_pub, PeerId(0), OversightMode::Autonomous)
        .ok()?;
    let recv_index = recv.receiver_index_for_peer(PeerId(1))?;
    sender.set_peer_receiver_index(PeerId(0), recv_index).ok()?;
    exchange_ephemerals(&recv, PeerId(1), &sender, PeerId(0))?;
    Some((recv, sender))
}

/// A fresh, upgraded receiver SessionManager with one Autonomous peer — for
/// robustness fuzzing of `process_inbound` (each input independent; no
/// replay-state carry). Upgraded so raw inputs reach the index lookup + AEAD
/// path rather than stopping at the not-established gate.
pub fn fresh_session() -> SessionManager {
    upgraded_pair().expect("upgraded pair").0
}

/// Seal `plaintext` with a deterministic sender and deliver it to a fresh
/// receiver via `process_inbound` — so EVERY fuzz input reaches the decrypt +
/// post-decrypt (envelope / fragment / oversight) logic, not just the shallow
/// reject path that raw bytes hit.
pub fn deliver_sealed(plaintext: &[u8]) {
    let Some((recv, sender)) = upgraded_pair() else {
        return;
    };
    let packet = match sender.prepare_outbound(PeerId(0), plaintext) {
        Ok(p) => p,
        Err(_) => return, // seal failed (e.g. too large) — not process_inbound's concern
    };
    let _ = recv.process_inbound(packet.as_bytes());
}

/// Differential oracle for TypeOneHeader (masked strict round-trip).
///
/// Only inputs that DECODE are checked. The decoded header is re-encoded; the
/// re-encoded FIELD bytes [2..64] (hint, sender_index, counter, ephemeral, mac)
/// must equal the input's — a consistent offset/endianness/transposition mis-read
/// changes them and is caught. Byte 0 (packet type, ignored by decode) and byte 1
/// (signal: bit 7 is an unused don't-care that `encode` normalizes to 0) are
/// EXCLUDED from the strict compare — including them would false-flag legitimate
/// normalization as corruption. Returns Err(reason) on a real mismatch.
pub fn wire_one_diff(data: &[u8]) -> Result<(), String> {
    let h = match TypeOneHeader::decode_from(data) {
        Ok(h) => h,
        Err(_) => return Ok(()), // non-decoding input: robustness's job, not ours
    };
    let mut buf = BytesMut::with_capacity(TYPE_ONE_SIZE);
    h.encode_into(&mut buf).map_err(|e| format!("encode_into failed: {e}"))?;
    if buf.len() != TYPE_ONE_SIZE {
        return Err(format!("encoded len {} != {TYPE_ONE_SIZE}", buf.len()));
    }
    // Strict compare of the real field region (don't-cares at [0] and [1] excluded).
    if data[2..TYPE_ONE_SIZE] != buf[2..TYPE_ONE_SIZE] {
        return Err(format!(
            "field round-trip mismatch in [2..{TYPE_ONE_SIZE}]: in={:02x?} out={:02x?}",
            &data[2..TYPE_ONE_SIZE],
            &buf[2..TYPE_ONE_SIZE]
        ));
    }
    Ok(())
}

/// Generic masked strict round-trip for ANY fixed-layout wire header (the same
/// oracle as `wire_one_diff`, parameterized). `decode_from(x)=Ok(h)` =>
/// `encode_into(h)=y`; the field bytes `[2..size]` must equal the input's. Byte 0
/// (packet type, ignored by decode) and byte 1 (signal don't-care bit / cookie
/// reserved) are excluded so normalization isn't flagged as corruption. A
/// consistent field mis-read changes `[2..size]` and is caught.
pub fn wire_diff<T: WireDecode + WireEncode>(data: &[u8], size: usize) -> Result<(), String> {
    let h = match T::decode_from(data) {
        Ok(h) => h,
        Err(_) => return Ok(()),
    };
    let mut buf = BytesMut::with_capacity(size);
    h.encode_into(&mut buf).map_err(|e| format!("encode_into failed: {e}"))?;
    if buf.len() != size {
        return Err(format!("encoded len {} != {size}", buf.len()));
    }
    if data.len() < size {
        return Ok(()); // decode succeeded but input shorter than size shouldn't happen; skip
    }
    if data[2..size] != buf[2..size] {
        return Err(format!(
            "field round-trip mismatch in [2..{size}]: in={:02x?} out={:02x?}",
            &data[2..size],
            &buf[2..size]
        ));
    }
    Ok(())
}

/// Differential oracle for UCAN tokens (CBOR canonical fixed point / idempotence,
/// same form as the envelope). A token whose own canonical CBOR drifts is corrupting.
pub fn ucan_idempotent(data: &[u8]) -> Result<(), String> {
    let t = match UcanToken::from_cbor(data) {
        Ok(t) => t,
        Err(_) => return Ok(()),
    };
    let c1 = t.to_cbor().map_err(|e| format!("to_cbor failed: {e}"))?;
    let t2 = UcanToken::from_cbor(&c1).map_err(|e| format!("re-decode of canonical form failed: {e}"))?;
    let c2 = t2.to_cbor().map_err(|e| format!("to_cbor(2) failed: {e}"))?;
    if c1 != c2 {
        return Err("ucan token canonical form is not a fixed point".to_string());
    }
    Ok(())
}

/// Differential oracle for Envelope CBOR (canonical fixed point / idempotence).
/// ciborium re-encode isn't byte-canonical vs arbitrary input, so we assert the
/// ENCODER's output is a fixed point: from_cbor(x)->v->c1; from_cbor(c1)->v2->c2;
/// c1 must equal c2. A decoder whose own canonical form drifts is corrupting.
pub fn envelope_idempotent(data: &[u8]) -> Result<(), String> {
    let v = match Envelope::from_cbor(data) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let c1 = v.to_cbor().map_err(|e| format!("to_cbor(v) failed: {e}"))?;
    let v2 = Envelope::from_cbor(&c1)
        .map_err(|e| format!("re-decode of canonical form failed: {e}"))?;
    let c2 = v2.to_cbor().map_err(|e| format!("to_cbor(v2) failed: {e}"))?;
    if c1 != c2 {
        return Err("envelope canonical form is not a fixed point".to_string());
    }
    Ok(())
}

/// Oracle for the Wire v2 handshake headers (0x07 / 0x08). These decoders are
/// exact-length, so an accepted input is its own length (0x07 has two), and
/// strict about bytes 0 and 1, so the whole packet must round-trip.
pub fn wire_v2_diff<T: WireDecode + WireEncode>(data: &[u8]) -> Result<(), String> {
    let Ok(h) = T::decode_from(data) else {
        return Ok(());
    };
    let mut buf = BytesMut::with_capacity(data.len());
    h.encode_into(&mut buf).map_err(|e| format!("encode_into failed: {e}"))?;
    if buf.len() != h.encoded_len() {
        return Err(format!("encoded len {} != encoded_len() {}", buf.len(), h.encoded_len()));
    }
    if buf[..] != data[..] {
        let at = buf.iter().zip(data).position(|(a, b)| a != b);
        return Err(format!("round-trip mismatch, first differing byte: {at:?}"));
    }
    Ok(())
}

/// The recipient DID and sender key of the committed `sealed-pq-v1` vectors.
fn sealed_vector_identities() -> &'static (String, MlDsa65PublicKey) {
    static IDS: OnceLock<(String, MlDsa65PublicKey)> = OnceLock::new();
    IDS.get_or_init(|| {
        let raw = include_str!("../../../tests/golden/wire_v2_and_sealed_vectors.json");
        let v: Value = serde_json::from_str(raw).expect("golden JSON");
        let sealed = &v["sealed_pq_v1"];
        let seed_hex = sealed["sender_mldsa65_seed_hex"].as_str().expect("sender seed");
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = u8::from_str_radix(&seed_hex[2 * i..2 * i + 2], 16).expect("hex seed");
        }
        let pk = MlDsa65KeyPair::from_seed(&seed).expect("sender key").public_key().clone();
        (sealed["recipient_did"].as_str().expect("recipient DID").to_string(), pk)
    })
}

/// `sealed-pq-v1`: an accepted envelope re-encodes within the size cap to a value
/// that decodes to the same fields. Then run the header and signature check, with
/// the clock at `iat` so inputs reach the signature.
pub fn sealed_envelope_check(data: &[u8]) -> Result<(), String> {
    let Ok(env) = SealedEnvelopeV1::from_cbor(data) else {
        return Ok(());
    };
    let encoded = env.to_cbor().map_err(|e| format!("accepted envelope does not encode: {e}"))?;
    if encoded.len() > MAX_SEALED_ENVELOPE_BYTES {
        return Err(format!("re-encoded envelope is {} bytes", encoded.len()));
    }
    let again = SealedEnvelopeV1::from_cbor(&encoded).map_err(|e| format!("re-decode failed: {e}"))?;
    if again != env {
        return Err("sealed envelope fields changed across a round trip".to_string());
    }
    let (recipient, sender_pk) = sealed_vector_identities();
    let _ = env.verify_header_and_signature(recipient, None, sender_pk, env.iat);
    Ok(())
}

/// `Signature-Input`: accepted values hold no CR or LF, and each member's own
/// `raw_params` parses back to the same parameters.
pub fn httpsig_input_check(data: &[u8]) -> Result<(), String> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let Ok(members) = parse_signature_input(text) else {
        return Ok(());
    };
    if text.contains(['\r', '\n']) {
        return Err("accepted Signature-Input contains CR or LF".to_string());
    }
    for (label, params) in &members {
        let raw = params.raw_params.as_deref().ok_or("accepted member has no raw_params")?;
        let again = parse_signature_input(&format!("{label}={raw}"))
            .map_err(|e| format!("member '{label}' does not re-parse: {e}"))?;
        if again.len() != 1 || again.get(label) != Some(params) {
            return Err(format!("member '{label}' changed when re-parsed"));
        }
    }
    Ok(())
}

/// `Signature`: accepted values hold no CR or LF, and re-encoding the decoded
/// bytes gives a header that parses to the same map.
pub fn httpsig_signature_check(data: &[u8]) -> Result<(), String> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let Ok(sigs) = parse_signature_header(text) else {
        return Ok(());
    };
    if text.contains(['\r', '\n']) {
        return Err("accepted Signature contains CR or LF".to_string());
    }
    let header: Vec<String> =
        sigs.iter().map(|(label, sig)| format!("{label}=:{}:", base64_encode(sig))).collect();
    match parse_signature_header(&header.join(", ")) {
        Ok(again) if again == sigs => Ok(()),
        Ok(_) => Err("signatures changed when re-encoded".to_string()),
        Err(e) => Err(format!("re-encoded Signature does not parse: {e}")),
    }
}

/// Resolver clock for [`webvh_log_check`]: 2030-01-01T00:00:00Z, after every seed.
const WEBVH_NOW: i64 = 1_893_456_000;
/// Target DID when the input does not name a usable one.
const WEBVH_FALLBACK_DID: &str =
    "did:webvh:QmQ6FJ4fk2xheSSQoEjVpTgx9AQPKhJgtR9hn1nr4EeCrZ:example.com";

/// `did.jsonl`, optionally followed by NUL and a `did-witness.json`. The target
/// DID is the one line 1 claims, because a fixed one would stop at the SCID check.
/// An accepted log belongs to that SCID, has one version per line, and moves forward
/// in time up to the allowed clock skew.
pub fn webvh_log_check(data: &[u8]) -> Result<(), String> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let (log, witness) = match text.split_once('\0') {
        Some((log, witness)) => (log, Some(witness)),
        None => (text, None),
    };
    let claimed = log
        .lines()
        .next()
        .and_then(|line| serde_json::from_str::<Value>(line).ok())
        .and_then(|entry| entry["state"]["id"].as_str().map(str::to_string))
        .filter(|did| ParsedWebvhDid::parse(did).is_ok())
        .unwrap_or_else(|| WEBVH_FALLBACK_DID.to_string());
    let Ok(verified) = verify_did_log(&claimed, log, witness, WEBVH_NOW) else {
        return Ok(());
    };
    let target = ParsedWebvhDid::parse(&claimed).map_err(|e| e.to_string())?;
    let resolved = ParsedWebvhDid::parse(verified.did()).map_err(|e| e.to_string())?;
    if resolved.scid != target.scid {
        return Err(format!("log for {claimed} verified as {}", verified.did()));
    }
    let entries = log.lines().filter(|line| !line.trim().is_empty()).count();
    let times: Vec<i64> = verified.versions().iter().map(|v| v.version_time_unix()).collect();
    if times.len() != entries {
        return Err(format!("{entries} log entries gave {} versions", times.len()));
    }
    if times.windows(2).any(|pair| pair[1] <= pair[0]) {
        return Err(format!("accepted version times do not increase: {times:?}"));
    }
    if times.last().is_some_and(|t| *t > WEBVH_NOW + MAX_FUTURE_SKEW_SECS) {
        return Err("accepted a version from the future".to_string());
    }
    Ok(())
}

/// Deepest nesting and number of object members in valid JSON text, read from the
/// brackets and colons outside strings.
fn json_shape(text: &str) -> (usize, usize) {
    let (mut depth, mut deepest, mut members) = (0usize, 0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for b in text.bytes() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            b'[' | b'{' if !in_string => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b']' | b'}' if !in_string => depth = depth.saturating_sub(1),
            b':' if !in_string => members += 1,
            _ => {}
        }
    }
    (deepest, members)
}

/// Number of object members in a parsed value, at every level.
fn member_count(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(member_count).sum(),
        Value::Object(map) => map.len() + map.values().map(member_count).sum::<usize>(),
        _ => 0,
    }
}

/// Does any object, at any level, have a key that `serde_json` keeps for its own use?
fn has_reserved_key(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(has_reserved_key),
        Value::Object(map) => {
            map.iter().any(|(k, v)| k.starts_with("$serde_json::private::") || has_reserved_key(v))
        }
        _ => false,
    }
}

/// Strict JSON against `serde_json`: whatever the strict parser accepts has the
/// same value in `serde_json`, no duplicate key and bounded nesting. The other way, once `serde_json`
/// has dropped duplicate keys the strict parser must accept the result, unless it holds a
/// key `serde_json` reserves, which the strict parser must reject.
pub fn strict_json_diff(data: &[u8]) -> Result<(), String> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let reference = serde_json::from_str::<Value>(text).ok();
    if let Ok(strict) = parse_json_no_duplicate_keys(text) {
        if reference.as_ref() != Some(&strict) {
            return Err(format!("strict parser gave {strict}, serde_json gave {reference:?}"));
        }
        let (depth, members) = json_shape(text);
        if depth > MAX_JCS_DEPTH {
            return Err(format!("accepted nesting depth {depth}"));
        }
        if members != member_count(&strict) {
            return Err("accepted a duplicate object key".to_string());
        }
    }
    if let Some(reference) = reference {
        let deduplicated = reference.to_string();
        let reserved = has_reserved_key(&reference);
        match parse_json_no_duplicate_keys(&deduplicated) {
            Ok(v) if v == reference && !reserved => {}
            Err(_) if reserved => {}
            other => return Err(format!("strict parser on {deduplicated}: {other:?}")),
        }
    }
    Ok(())
}

/// Integer labels of a COSE header map, decoded without the SDK.
fn cose_labels(map: &CborValue) -> HashSet<i128> {
    let CborValue::Map(entries) = map else {
        return HashSet::new();
    };
    entries.iter().filter_map(|(k, _)| k.as_integer().map(i128::from)).collect()
}

/// Error if `[protected bstr, unprotected map, ..]` repeats a label across the two maps.
fn cose_headers_disjoint(item: &CborValue) -> Result<(), String> {
    let parts = item.as_array().ok_or("accepted COSE item is not an array")?;
    let raw = parts[0].as_bytes().ok_or("protected header is not a byte string")?;
    let protected = match raw.is_empty() {
        true => HashSet::new(),
        false => cose_labels(&ciborium::from_reader(raw.as_slice()).map_err(|e| e.to_string())?),
    };
    match cose_labels(&parts[1]).intersection(&protected).next() {
        Some(label) => Err(format!("label {label} is in both header maps")),
        None => Ok(()),
    }
}

/// `parse_cose`: an accepted `COSE_Sign` holds 1 to 8 signatures, and no label is
/// in both the protected and unprotected headers at any level.
pub fn cose_check(data: &[u8]) -> Result<(), String> {
    let Ok(parsed) = parse_cose(data) else {
        return Ok(());
    };
    let root: CborValue = ciborium::from_reader(data).map_err(|e| e.to_string())?;
    let CborValue::Tag(_, body) = root else {
        return Err("accepted COSE has no tag".to_string());
    };
    cose_headers_disjoint(&body)?;
    if let ParsedCose::Sign(sign) = parsed {
        if !(1..=8).contains(&sign.signatures.len()) {
            return Err(format!("COSE_Sign with {} signatures", sign.signatures.len()));
        }
        let entries = body.as_array().and_then(|b| b[3].as_array()).ok_or("no signatures array")?;
        if entries.len() != sign.signatures.len() {
            return Err("signature count differs from the CBOR".to_string());
        }
        for entry in entries {
            cose_headers_disjoint(entry)?;
        }
    }
    Ok(())
}

/// A parsed address never holds ASCII whitespace, a control byte, a comma or angle brackets.
fn clean_address(addr: &str) -> Result<(), String> {
    if addr.bytes().any(|b| b <= b' ' || b == 0x7f || matches!(b, b',' | b'<' | b'>')) {
        return Err(format!("parser returned address {addr:?}"));
    }
    Ok(())
}

/// `.eml` parser: addresses are clean, and LF against CRLF line endings do not
/// change `body_sha256`.
///
/// The line-ending property is scoped to what `mm-body-v1` promises. Only `text/*`
/// leaves are normalized; others hash their exact bytes. A leaf that decodes to its
/// own CR (`=0D` in quoted-printable) is skipped, since that CR pairs with the
/// line ending. So are inputs with a bare CR, where the conversion is ambiguous.
pub fn eml_check(data: &[u8]) -> Result<(), String> {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(addr) = parse_single_from_mailbox(text) {
            clean_address(&addr)?;
        }
    }
    if let Ok(eml) = parse_eml_message(data) {
        for addr in std::iter::once(&eml.from).chain(&eml.to).chain(&eml.cc) {
            clean_address(addr)?;
        }
    }

    let mut lf = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        if b != b'\r' {
            lf.push(b);
        } else if data.get(i + 1) != Some(&b'\n') {
            return Ok(());
        }
    }
    let mut crlf = Vec::with_capacity(lf.len() + 64);
    for &b in &lf {
        if b == b'\n' {
            crlf.push(b'\r');
        }
        crlf.push(b);
    }
    // Size caps count raw bytes, so only one form may fit. Compare when both parse.
    let (Ok(a), Ok(b)) = (parse_eml_message(&lf), parse_eml_message(&crlf)) else {
        return Ok(());
    };
    let normalized = a
        .leaves
        .iter()
        .all(|leaf| leaf.content_type.starts_with("text/") && !leaf.content.contains(&b'\r'));
    if normalized && a.body_sha256 != b.body_sha256 {
        return Err("body_sha256 depends on LF or CRLF line endings".to_string());
    }
    Ok(())
}

/// Fields `layr0-authorized-message-v1` may carry. Written out here on purpose, so
/// that widening the list in `owner_auth.rs` has to be a decision.
const AUTHORIZED_MESSAGE_FIELDS: [&str; 10] = [
    "layr0_envelope",
    "message",
    "message_b64",
    "owner_delegation",
    "owner_approval",
    "action_kind",
    "action_payload",
    "action_resource",
    "action_amount_minor",
    "action_currency",
];

/// Every decrypted peer payload goes through this decoder. Input that is not a JSON
/// object declaring the v1 envelope is an ordinary message, never an error, and an
/// accepted envelope has only known fields. Also covers the bundle and approval parsers.
pub fn authorized_message_check(data: &[u8]) -> Result<(), String> {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_delegation_bundle_json(text);
        let _ = parse_strict_approval_json(text);
    }
    let object = serde_json::from_slice::<Value>(data.trim_ascii_start()).ok();
    let object = object.as_ref().and_then(Value::as_object);
    let declared = object.and_then(|o| o.get("layr0_envelope")).and_then(Value::as_str)
        == Some("layr0-authorized-message-v1");
    match try_decode_authorized_message_v1(data) {
        Ok(None) => Ok(()),
        // The decoder refuses an oversized envelope from its first field, before parsing.
        Err((code, _)) if code == "RECORD_TOO_LARGE" => Ok(()),
        _ if !declared => Err("ordinary message was not passed through".to_string()),
        Err(_) => Ok(()),
        Ok(Some(_)) => {
            let unknown = object
                .into_iter()
                .flat_map(|o| o.keys())
                .find(|k| !AUTHORIZED_MESSAGE_FIELDS.contains(&k.as_str()));
            match unknown {
                Some(k) => Err(format!("accepted envelope has unknown field {k:?}")),
                None => Ok(()),
            }
        }
    }
}
