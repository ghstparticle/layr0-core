//! Shared helpers for the layr0-core fuzz targets. ORCHESTRATOR-OWNED integrity:
//! the differential masks below ARE the correctness oracle — do not relax them.

use bytes::BytesMut;

use layr0_core::auth::ucan::UcanToken;
use layr0_core::identity::IdentityKeypair;
use layr0_core::message::envelope::Envelope;
use layr0_core::protocol::wire::{TypeOneHeader, TYPE_ONE_HEADER_SIZE, WireDecode, WireEncode};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{decode_setup_payload, SessionManager};
use layr0_core::types::OversightMode;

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
