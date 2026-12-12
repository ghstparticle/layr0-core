use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{ProofNetError, Result};
use crate::protocol::wire::{HANDSHAKE_INIT_PQ_SIZE, HANDSHAKE_RESP_PQ_HEADER_SIZE};
use crate::types::{KeyPair, KeyPhase, SessionKey};

/// X25519 DH that rejects a non-contributory (all-zero) shared secret.
///
/// Low-order and identity peer public keys produce `[0u8; 32]`. Comparing
/// the *output* (not a public-key blocklist) is complete for this property.
/// The compare is constant-time via `subtle::ConstantTimeEq`.
pub fn dh_or_reject(my_private: &StaticSecret, their_public: &PublicKey) -> Result<[u8; 32]> {
    let shared = my_private.diffie_hellman(their_public).to_bytes();
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(ProofNetError::NonContributoryKey);
    }
    Ok(shared)
}

/// Compute an X25519 Diffie-Hellman shared secret, rejecting a zero output.
pub fn compute_static_shared(
    my_private: &StaticSecret,
    their_public: &PublicKey,
) -> Result<[u8; 32]> {
    dh_or_reject(my_private, their_public)
}

/// Determine if `my_public` is the "initiator" (lexicographically smaller public key).
fn is_initiator(my_public: &PublicKey, their_public: &PublicKey) -> bool {
    my_public.as_bytes() < their_public.as_bytes()
}

/// Sort two public keys lexicographically, returning (smaller, larger).
fn sorted_public_keys<'a>(a: &'a PublicKey, b: &'a PublicKey) -> (&'a PublicKey, &'a PublicKey) {
    if a.as_bytes() <= b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    }
}

/// Run HKDF-SHA256 expand to produce 64 bytes, then split into a KeyPair
/// based on whether the caller is the initiator.
fn hkdf_to_keypair(ikm: &[u8], salt: &[u8], info: &[u8], i_am_initiator: bool) -> KeyPair {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 64];
    hk.expand(info, &mut okm)
        .expect("64 bytes is within HKDF-SHA256 limit");

    let mut send_bytes = [0u8; 32];
    let mut recv_bytes = [0u8; 32];

    if i_am_initiator {
        send_bytes.copy_from_slice(&okm[..32]);
        recv_bytes.copy_from_slice(&okm[32..]);
    } else {
        recv_bytes.copy_from_slice(&okm[..32]);
        send_bytes.copy_from_slice(&okm[32..]);
    }

    // Zeroize intermediates (compiler-fence protected)
    okm.zeroize();

    let keys = KeyPair {
        send: SessionKey::new(send_bytes),
        recv: SessionKey::new(recv_bytes),
    };
    send_bytes.zeroize();
    recv_bytes.zeroize();
    keys
}

/// Derive initial session keys from static key pairs only (no ephemeral keys yet).
///
/// Both peers call this with their own keys and the other's public key.
/// The initiator (lexicographically smaller public key) gets send=first 32 bytes,
/// recv=last 32 bytes. The responder gets the opposite.
pub fn derive_initial_keys(
    my_static_private: &StaticSecret,
    my_static_public: &PublicKey,
    their_static_public: &PublicKey,
) -> Result<(KeyPair, KeyPhase)> {
    let mut static_shared = compute_static_shared(my_static_private, their_static_public)?;

    let (first_pub, second_pub) = sorted_public_keys(my_static_public, their_static_public);

    // ikm = static_shared || first_pub || second_pub
    let mut ikm = Vec::with_capacity(32 + 32 + 32);
    ikm.extend_from_slice(&static_shared);
    ikm.extend_from_slice(first_pub.as_bytes());
    ikm.extend_from_slice(second_pub.as_bytes());

    // info = first_pub || second_pub
    let mut info = Vec::with_capacity(32 + 32);
    info.extend_from_slice(first_pub.as_bytes());
    info.extend_from_slice(second_pub.as_bytes());

    let initiator = is_initiator(my_static_public, their_static_public);
    let keys = hkdf_to_keypair(&ikm, b"proofnet-initial-v1", &info, initiator);

    static_shared.zeroize();
    ikm.zeroize();

    Ok((keys, KeyPhase(0)))
}

/// Derive upgraded session keys using all four DH shared secrets plus ephemeral keys.
///
/// Called after ephemeral key exchange completes. This produces stronger keys
/// incorporating forward secrecy from ephemeral keys.
#[allow(clippy::too_many_arguments)]
pub fn derive_upgraded_keys(
    static_shared: &[u8; 32],
    ee_shared: &[u8; 32],
    se_shared: &[u8; 32],
    es_shared: &[u8; 32],
    initiator_static: &PublicKey,
    responder_static: &PublicKey,
    initiator_ephemeral: &PublicKey,
    responder_ephemeral: &PublicKey,
    i_am_initiator: bool,
) -> (KeyPair, KeyPhase) {
    // ikm = static_shared || ee || se || es || initiator_pub || responder_pub
    let mut ikm = Vec::with_capacity(32 * 4 + 32 * 2);
    ikm.extend_from_slice(static_shared);
    ikm.extend_from_slice(ee_shared);
    ikm.extend_from_slice(se_shared);
    ikm.extend_from_slice(es_shared);
    ikm.extend_from_slice(initiator_static.as_bytes());
    ikm.extend_from_slice(responder_static.as_bytes());

    // info = initiator_pub || responder_pub || initiator_eph || responder_eph
    let mut info = Vec::with_capacity(32 * 4);
    info.extend_from_slice(initiator_static.as_bytes());
    info.extend_from_slice(responder_static.as_bytes());
    info.extend_from_slice(initiator_ephemeral.as_bytes());
    info.extend_from_slice(responder_ephemeral.as_bytes());

    let keys = hkdf_to_keypair(&ikm, b"proofnet-upgraded-v1", &info, i_am_initiator);

    ikm.zeroize();

    (keys, KeyPhase(1))
}

/// Derive rekeyed session keys. Same structure as upgraded but with a different salt
/// and an incrementing key phase.
#[allow(clippy::too_many_arguments)]
pub fn derive_rekey(
    static_shared: &[u8; 32],
    ee_shared: &[u8; 32],
    se_shared: &[u8; 32],
    es_shared: &[u8; 32],
    initiator_static: &PublicKey,
    responder_static: &PublicKey,
    initiator_ephemeral: &PublicKey,
    responder_ephemeral: &PublicKey,
    i_am_initiator: bool,
    key_phase: KeyPhase,
) -> (KeyPair, KeyPhase) {
    // ikm = static_shared || ee || se || es || initiator_pub || responder_pub
    let mut ikm = Vec::with_capacity(32 * 4 + 32 * 2);
    ikm.extend_from_slice(static_shared);
    ikm.extend_from_slice(ee_shared);
    ikm.extend_from_slice(se_shared);
    ikm.extend_from_slice(es_shared);
    ikm.extend_from_slice(initiator_static.as_bytes());
    ikm.extend_from_slice(responder_static.as_bytes());

    // info = initiator_pub || responder_pub || initiator_eph || responder_eph
    let mut info = Vec::with_capacity(32 * 4);
    info.extend_from_slice(initiator_static.as_bytes());
    info.extend_from_slice(responder_static.as_bytes());
    info.extend_from_slice(initiator_ephemeral.as_bytes());
    info.extend_from_slice(responder_ephemeral.as_bytes());

    let keys = hkdf_to_keypair(&ikm, b"proofnet-rekey-v1", &info, i_am_initiator);

    ikm.zeroize();

    (keys, KeyPhase(key_phase.0 + 1))
}

// --- Wire v2 Hybrid X25519 + ML-KEM-768 KDF (R3, R20) ---

/// Domain prefix for wire v2 handshake transcript hashing.
pub const V2_TRANSCRIPT_DOMAIN: &[u8] = b"layr0-v2-transcript";

/// HKDF-SHA256 salt for initial wire v2 session key derivation.
pub const V2_HANDSHAKE_SALT: &[u8] = b"layr0-v2-handshake";

/// HKDF-SHA256 salt for wire v2 rekey session key derivation.
pub const V2_REKEY_SALT: &[u8] = b"layr0-v2-rekey";

/// HKDF-SHA256 salt for wire v2 `0x08` AEAD key-confirmation derivation.
pub const V2_CONFIRM_SALT: &[u8] = b"layr0-v2-confirm";

/// Combined X25519 + ML-KEM-768 shared secret inputs to wire v2 HKDF-SHA256.
pub struct V2HybridSecrets<'a> {
    /// Static-static X25519 DH (`initiator_static * responder_static`).
    pub ss: &'a [u8; 32],
    /// Ephemeral-ephemeral X25519 DH (`initiator_eph * responder_eph`).
    pub ee: &'a [u8; 32],
    /// Ephemeral-static X25519 DH (`initiator_eph * responder_static`).
    pub es: &'a [u8; 32],
    /// Static-ephemeral X25519 DH (`initiator_static * responder_eph`).
    pub se: &'a [u8; 32],
    /// ML-KEM-768 shared secret (32 bytes).
    pub mlkem_ss: &'a [u8; 32],
}

/// Concatenate `ss || ee || es || se || mlkem_ss` into a zeroizing 160-byte IKM buffer.
fn build_v2_ikm(secrets: &V2HybridSecrets<'_>) -> Zeroizing<[u8; 160]> {
    let mut ikm = Zeroizing::new([0u8; 160]);
    ikm[0..32].copy_from_slice(secrets.ss);
    ikm[32..64].copy_from_slice(secrets.ee);
    ikm[64..96].copy_from_slice(secrets.es);
    ikm[96..128].copy_from_slice(secrets.se);
    ikm[128..160].copy_from_slice(secrets.mlkem_ss);
    ikm
}

/// Compute the 32-byte SHA-256 transcript hash binding both static X25519 public
/// keys, offered and selected wire versions, all `0x07 HandshakeInitPQ` fields
/// (with transient DoS cookie stripped), and all authenticated `0x08 HandshakeRespPQ`
/// header fields.
pub fn compute_v2_transcript_hash(
    initiator_static: &PublicKey,
    responder_static: &PublicKey,
    init_prefix: &[u8; HANDSHAKE_INIT_PQ_SIZE],
    resp_header: &[u8; HANDSHAKE_RESP_PQ_HEADER_SIZE],
    offered_versions: u16,
    selected_version: u16,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(V2_TRANSCRIPT_DOMAIN);
    hasher.update(initiator_static.as_bytes());
    hasher.update(responder_static.as_bytes());
    hasher.update(offered_versions.to_be_bytes());
    hasher.update(selected_version.to_be_bytes());
    hasher.update(init_prefix);
    hasher.update(resp_header);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Derive directional wire v2 handshake session keys (`KeyPhase(1)`) from
/// `ss || ee || es || se || mlkem_ss` bound to `transcript_hash`.
pub fn derive_v2_handshake(
    secrets: &V2HybridSecrets<'_>,
    transcript_hash: &[u8; 32],
    i_am_initiator: bool,
) -> (KeyPair, KeyPhase) {
    let ikm = build_v2_ikm(secrets);
    let keys = hkdf_to_keypair(
        ikm.as_slice(),
        V2_HANDSHAKE_SALT,
        transcript_hash,
        i_am_initiator,
    );
    (keys, KeyPhase(1))
}

/// Derive directional wire v2 rekey session keys (`KeyPhase(current + 1)`) from
/// fresh `ee`, `es`, `se`, and fresh ML-KEM-768 shared secret bound to `transcript_hash`.
pub fn derive_v2_rekey(
    secrets: &V2HybridSecrets<'_>,
    transcript_hash: &[u8; 32],
    i_am_initiator: bool,
    current_phase: KeyPhase,
) -> (KeyPair, KeyPhase) {
    let ikm = build_v2_ikm(secrets);
    let keys = hkdf_to_keypair(
        ikm.as_slice(),
        V2_REKEY_SALT,
        transcript_hash,
        i_am_initiator,
    );
    (keys, KeyPhase(current_phase.0 + 1))
}

/// Derive the wire v2 key-confirmation AEAD key (`confirm_key`) and expected
/// 32-byte confirmation tag (`confirm_tag`) sealed inside `0x08 HandshakeRespPQ`.
pub fn derive_v2_confirm(
    secrets: &V2HybridSecrets<'_>,
    transcript_hash: &[u8; 32],
) -> (SessionKey, Zeroizing<[u8; 32]>) {
    let ikm = build_v2_ikm(secrets);
    let hk = Hkdf::<Sha256>::new(Some(V2_CONFIRM_SALT), ikm.as_slice());
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(transcript_hash, okm.as_mut())
        .expect("64 bytes is within HKDF-SHA256 limit");

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    let mut tag_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&okm[..32]);
    tag_bytes.copy_from_slice(&okm[32..]);

    (SessionKey::new(*key_bytes), tag_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generate a deterministic keypair from a seed byte (mirrors tests/helpers/keys.rs).
    fn test_keypair(seed: u8) -> (StaticSecret, PublicKey) {
        let mut key_bytes = [0u8; 32];
        key_bytes[0] = seed;
        for (i, byte) in key_bytes.iter_mut().enumerate().skip(1) {
            *byte = seed.wrapping_mul(i as u8).wrapping_add(seed);
        }
        let secret = StaticSecret::from(key_bytes);
        let public = PublicKey::from(&secret);
        (secret, public)
    }

    fn alice() -> (StaticSecret, PublicKey) {
        test_keypair(1)
    }

    fn bob() -> (StaticSecret, PublicKey) {
        test_keypair(2)
    }

    /// Known Curve25519 low-order u-coordinates (libsodium / RFC 7748 torsion).
    fn low_order_points() -> [[u8; 32]; 8] {
        [
            [0u8; 32],
            {
                let mut p = [0u8; 32];
                p[0] = 1;
                p
            },
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xd3, 0x51, 0xc4, 0x15,
                0xc9, 0x47, 0x21, 0x46, 0x4e, 0x16, 0x53, 0xc8, 0x7a, 0xa8, 0xc6, 0x7e, 0x5f, 0x9a,
                0xa3, 0xba, 0x4c, 0x5a,
            ],
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ],
            [
                0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            [
                0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            [
                0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            {
                let mut p = [0xff; 32];
                p[31] = 0x7f;
                p
            },
        ]
    }

    #[test]
    fn dh_or_reject_accepts_valid_peer() {
        let (alice_sk, _) = alice();
        let (_, bob_pk) = bob();
        let shared = dh_or_reject(&alice_sk, &bob_pk).expect("valid peer must contribute");
        assert_ne!(shared, [0u8; 32]);
    }

    #[test]
    fn dh_or_reject_rejects_all_zero_peer() {
        let (alice_sk, _) = alice();
        let zero = PublicKey::from([0u8; 32]);
        let err = dh_or_reject(&alice_sk, &zero).unwrap_err();
        assert!(matches!(err, ProofNetError::NonContributoryKey));
    }

    #[test]
    fn dh_or_reject_rejects_known_low_order_points() {
        let (alice_sk, _) = alice();
        let mut rejected = 0usize;
        for (i, bytes) in low_order_points().iter().enumerate() {
            let pk = PublicKey::from(*bytes);
            let raw = alice_sk.diffie_hellman(&pk).to_bytes();
            if raw != [0u8; 32] {
                continue;
            }
            let err = dh_or_reject(&alice_sk, &pk).unwrap_err();
            assert!(
                matches!(err, ProofNetError::NonContributoryKey),
                "low-order point {i} must be NonContributoryKey, got {err:?}"
            );
            rejected += 1;
        }
        assert!(
            rejected >= 2,
            "expected at least the identity and order-8 points to be non-contributory, rejected {rejected}"
        );
    }

    #[test]
    fn dh_or_reject_error_is_distinct() {
        let (alice_sk, _) = alice();
        let err = dh_or_reject(&alice_sk, &PublicKey::from([0u8; 32])).unwrap_err();
        assert_ne!(err.to_string(), ProofNetError::DecryptionFailed.to_string());
        assert!(err.to_string().contains("non-contributory"));
    }

    #[test]
    fn initial_keys_agree() {
        let (alice_sk, alice_pk) = alice();
        let (bob_sk, bob_pk) = bob();

        let (alice_keys, alice_phase) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();
        let (bob_keys, bob_phase) = derive_initial_keys(&bob_sk, &bob_pk, &alice_pk).unwrap();

        assert_eq!(alice_phase.0, 0);
        assert_eq!(bob_phase.0, 0);

        // Alice's send key == Bob's recv key and vice versa
        assert_eq!(alice_keys.send.as_bytes(), bob_keys.recv.as_bytes());
        assert_eq!(alice_keys.recv.as_bytes(), bob_keys.send.as_bytes());
    }

    #[test]
    fn upgraded_keys_differ_from_initial() {
        let (alice_sk, alice_pk) = alice();
        let (_bob_sk, bob_pk) = bob();

        let (initial_keys, _) = derive_initial_keys(&alice_sk, &alice_pk, &bob_pk).unwrap();

        let static_shared = compute_static_shared(&alice_sk, &bob_pk).unwrap();

        // Generate ephemeral keys
        let (alice_eph_sk, alice_eph_pk) = test_keypair(10);
        let (_bob_eph_sk, bob_eph_pk) = test_keypair(20);

        let ee = alice_eph_sk.diffie_hellman(&bob_eph_pk).to_bytes();
        let se = alice_sk.diffie_hellman(&bob_eph_pk).to_bytes();
        let es = alice_eph_sk.diffie_hellman(&bob_pk).to_bytes();

        // Figure out who is initiator
        let alice_is_initiator = alice_pk.as_bytes() < bob_pk.as_bytes();

        let (initiator_static, responder_static) = if alice_is_initiator {
            (&alice_pk, &bob_pk)
        } else {
            (&bob_pk, &alice_pk)
        };
        let (initiator_eph, responder_eph) = if alice_is_initiator {
            (&alice_eph_pk, &bob_eph_pk)
        } else {
            (&bob_eph_pk, &alice_eph_pk)
        };

        let (upgraded_keys, phase) = derive_upgraded_keys(
            &static_shared,
            &ee,
            &se,
            &es,
            initiator_static,
            responder_static,
            initiator_eph,
            responder_eph,
            alice_is_initiator,
        );

        assert_eq!(phase.0, 1);
        assert_ne!(initial_keys.send.as_bytes(), upgraded_keys.send.as_bytes());
        assert_ne!(initial_keys.recv.as_bytes(), upgraded_keys.recv.as_bytes());
    }

    #[test]
    fn rekey_differs_from_upgraded() {
        let (alice_sk, alice_pk) = alice();
        let (_bob_sk, bob_pk) = bob();

        let static_shared = compute_static_shared(&alice_sk, &bob_pk).unwrap();

        let (alice_eph_sk, alice_eph_pk) = test_keypair(10);
        let (_bob_eph_sk, bob_eph_pk) = test_keypair(20);

        let ee = alice_eph_sk.diffie_hellman(&bob_eph_pk).to_bytes();
        let se = alice_sk.diffie_hellman(&bob_eph_pk).to_bytes();
        let es = alice_eph_sk.diffie_hellman(&bob_pk).to_bytes();

        let alice_is_initiator = alice_pk.as_bytes() < bob_pk.as_bytes();
        let (init_s, resp_s) = if alice_is_initiator {
            (&alice_pk, &bob_pk)
        } else {
            (&bob_pk, &alice_pk)
        };
        let (init_e, resp_e) = if alice_is_initiator {
            (&alice_eph_pk, &bob_eph_pk)
        } else {
            (&bob_eph_pk, &alice_eph_pk)
        };

        let (upgraded_keys, upgraded_phase) = derive_upgraded_keys(
            &static_shared,
            &ee,
            &se,
            &es,
            init_s,
            resp_s,
            init_e,
            resp_e,
            alice_is_initiator,
        );

        let (rekey_keys, rekey_phase) = derive_rekey(
            &static_shared,
            &ee,
            &se,
            &es,
            init_s,
            resp_s,
            init_e,
            resp_e,
            alice_is_initiator,
            upgraded_phase,
        );

        assert_eq!(rekey_phase.0, upgraded_phase.0 + 1);
        assert_ne!(upgraded_keys.send.as_bytes(), rekey_keys.send.as_bytes());
        assert_ne!(upgraded_keys.recv.as_bytes(), rekey_keys.recv.as_bytes());
    }

    #[test]
    fn role_consistency() {
        // Both Alice and Bob should derive the same key pair (with send/recv swapped)
        // regardless of who calls derive_upgraded_keys first.
        let (alice_sk, alice_pk) = alice();
        let (bob_sk, bob_pk) = bob();

        let static_shared_alice = compute_static_shared(&alice_sk, &bob_pk).unwrap();
        let static_shared_bob = compute_static_shared(&bob_sk, &alice_pk).unwrap();
        assert_eq!(static_shared_alice, static_shared_bob);

        let (alice_eph_sk, alice_eph_pk) = test_keypair(10);
        let (bob_eph_sk, bob_eph_pk) = test_keypair(20);

        let alice_is_initiator = alice_pk.as_bytes() < bob_pk.as_bytes();

        // Determine initiator/responder roles
        let (init_s, resp_s) = if alice_is_initiator {
            (&alice_pk, &bob_pk)
        } else {
            (&bob_pk, &alice_pk)
        };
        let (init_e, resp_e) = if alice_is_initiator {
            (&alice_eph_pk, &bob_eph_pk)
        } else {
            (&bob_eph_pk, &alice_eph_pk)
        };

        // DH shared secrets are commutative
        let ee = alice_eph_sk.diffie_hellman(&bob_eph_pk).to_bytes();
        let ee_bob = bob_eph_sk.diffie_hellman(&alice_eph_pk).to_bytes();
        assert_eq!(ee, ee_bob);

        // se and es are defined from the initiator/responder perspective:
        // se = initiator_static x responder_ephemeral
        // es = initiator_ephemeral x responder_static
        // Both sides can compute these via DH commutativity.
        let (se, es) = if alice_is_initiator {
            // Alice is initiator: se = alice_static x bob_eph, es = alice_eph x bob_static
            let se = alice_sk.diffie_hellman(&bob_eph_pk).to_bytes();
            let es = alice_eph_sk.diffie_hellman(&bob_pk).to_bytes();
            (se, es)
        } else {
            // Bob is initiator: se = bob_static x alice_eph, es = bob_eph x alice_static
            let se = bob_sk.diffie_hellman(&alice_eph_pk).to_bytes();
            let es = bob_eph_sk.diffie_hellman(&alice_pk).to_bytes();
            (se, es)
        };

        // Verify Bob computes the same se/es via commutativity
        let (se_bob, es_bob) = if alice_is_initiator {
            let se = bob_eph_sk.diffie_hellman(&alice_pk).to_bytes(); // resp_eph x init_static
            let es = bob_sk.diffie_hellman(&alice_eph_pk).to_bytes(); // resp_static x init_eph
            (se, es)
        } else {
            let se = alice_eph_sk.diffie_hellman(&bob_pk).to_bytes();
            let es = alice_sk.diffie_hellman(&bob_eph_pk).to_bytes();
            (se, es)
        };
        assert_eq!(se, se_bob);
        assert_eq!(es, es_bob);

        // Both peers pass the SAME se and es values (initiator perspective)
        let (alice_keys, _) = derive_upgraded_keys(
            &static_shared_alice,
            &ee,
            &se,
            &es,
            init_s,
            resp_s,
            init_e,
            resp_e,
            alice_is_initiator,
        );

        let (bob_keys, _) = derive_upgraded_keys(
            &static_shared_bob,
            &ee,
            &se,
            &es,
            init_s,
            resp_s,
            init_e,
            resp_e,
            !alice_is_initiator,
        );

        // Alice's send == Bob's recv and vice versa
        assert_eq!(alice_keys.send.as_bytes(), bob_keys.recv.as_bytes());
        assert_eq!(alice_keys.recv.as_bytes(), bob_keys.send.as_bytes());
    }
}
