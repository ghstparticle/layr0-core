use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Derive the hint key from a pairwise static-static DH shared secret.
/// This can be pre-computed at startup for each configured peer.
///
/// ```text
/// hint_key = HKDF-SHA256(
///     salt: b"proofnet-sender-hint-v1",
///     ikm:  pairwise_static_shared,
///     info: b"sender-hint",
///     len:  32
/// )
/// ```
pub fn compute_hint_key(static_shared: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"proofnet-sender-hint-v1"), static_shared);
    let mut key = [0u8; 32];
    hk.expand(b"sender-hint", &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

/// Compute the 16-byte sender MAC over an ephemeral public key.
///
/// ```text
/// mac = HMAC-SHA256(hint_key, sender_ephemeral_public)[0..16]
/// ```
pub fn compute_sender_mac(hint_key: &[u8; 32], sender_ephemeral: &[u8; 32]) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(hint_key).expect("HMAC can take a key of any size");
    mac.update(sender_ephemeral);
    let result = mac.finalize().into_bytes();
    let mut truncated = [0u8; 16];
    truncated.copy_from_slice(&result[..16]);
    truncated
}

/// Verify a sender MAC. Returns true if valid.
///
/// Uses constant-time comparison via the hmac crate.
pub fn verify_sender_mac(hint_key: &[u8; 32], sender_ephemeral: &[u8; 32], mac: &[u8; 16]) -> bool {
    let expected = compute_sender_mac(hint_key, sender_ephemeral);
    // Constant-time comparison.
    subtle_ct_eq(&expected, mac)
}

/// Given a list of pre-computed hint keys (one per configured peer), find which
/// peer sent this packet. Returns the index of the matching peer, or None.
pub fn identify_sender(
    hint_keys: &[[u8; 32]],
    sender_ephemeral: &[u8; 32],
    mac: &[u8; 16],
) -> Option<usize> {
    for (i, key) in hint_keys.iter().enumerate() {
        if verify_sender_mac(key, sender_ephemeral, mac) {
            return Some(i);
        }
    }
    None
}

/// Constant-time equality check for 16-byte MACs.
/// Uses the `subtle` crate to prevent compiler optimizations that could
/// introduce timing side-channels.
#[inline]
fn subtle_ct_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

/// Domain-separation prefix for wire v2 `0x07 HandshakeInitPQ` full-prefix MAC.
/// Keeps v2 init MAC cryptographically distinct from v1 `compute_sender_mac`.
pub const V2_INIT_MAC_DOMAIN: &[u8] = b"layr0-v2-init-mac";

/// Compute the 16-byte wire v2 MAC over the full authenticated `0x07` prefix
/// (type, signal with `cookie_present=false`, `receiver_index_hint`,
/// `receiver_index`, `sender_index`, `counter`, `offered_versions`,
/// `sender_ephemeral`, and `mlkem_ek`).
///
/// ```text
/// mac = HMAC-SHA256(hint_key, b"layr0-v2-init-mac" || init_mac_prefix)[0..16]
/// ```
pub fn compute_v2_init_mac(hint_key: &[u8; 32], init_mac_prefix: &[u8]) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(hint_key).expect("HMAC can take a key of any size");
    mac.update(V2_INIT_MAC_DOMAIN);
    mac.update(init_mac_prefix);
    let result = mac.finalize().into_bytes();
    let mut truncated = [0u8; 16];
    truncated.copy_from_slice(&result[..16]);
    truncated
}

/// Constant-time verification of a wire v2 `0x07` full-prefix MAC.
pub fn verify_v2_init_mac(hint_key: &[u8; 32], init_mac_prefix: &[u8], mac: &[u8; 16]) -> bool {
    let expected = compute_v2_init_mac(hint_key, init_mac_prefix);
    subtle_ct_eq(&expected, mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: generate a deterministic "shared secret" from a seed byte.
    fn test_shared_secret(seed: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        s
    }

    /// Helper: generate a deterministic "ephemeral public key" from a seed byte.
    fn test_ephemeral(seed: u8) -> [u8; 32] {
        let mut e = [0u8; 32];
        for (i, b) in e.iter_mut().enumerate() {
            *b = seed.wrapping_mul(3).wrapping_add(i as u8);
        }
        e
    }

    #[test]
    fn valid_mac_accepted_and_correct_peer_identified() {
        let shared = test_shared_secret(1);
        let ephemeral = test_ephemeral(2);
        let hint_key = compute_hint_key(&shared);
        let mac = compute_sender_mac(&hint_key, &ephemeral);

        assert!(verify_sender_mac(&hint_key, &ephemeral, &mac));

        // identify_sender with a list of keys
        let other_key = compute_hint_key(&test_shared_secret(99));
        let keys = [
            other_key,
            hint_key,
            compute_hint_key(&test_shared_secret(50)),
        ];
        assert_eq!(identify_sender(&keys, &ephemeral, &mac), Some(1));
    }

    #[test]
    fn forged_mac_rejected_for_all_peers() {
        let ephemeral = test_ephemeral(5);
        let forged_key = test_shared_secret(0xFF);
        let forged_hint = compute_hint_key(&forged_key);
        let forged_mac = compute_sender_mac(&forged_hint, &ephemeral);

        // Build a list of legitimate peer keys (none match the forged key).
        let keys: Vec<[u8; 32]> = (0..5)
            .map(|i| compute_hint_key(&test_shared_secret(i)))
            .collect();

        assert_eq!(identify_sender(&keys, &ephemeral, &forged_mac), None);
    }

    #[test]
    fn mac_with_wrong_ephemeral_rejected() {
        let shared = test_shared_secret(10);
        let hint_key = compute_hint_key(&shared);
        let correct_ephemeral = test_ephemeral(20);
        let wrong_ephemeral = test_ephemeral(21);

        let mac = compute_sender_mac(&hint_key, &correct_ephemeral);
        assert!(!verify_sender_mac(&hint_key, &wrong_ephemeral, &mac));
    }

    #[test]
    fn deterministic_output() {
        let shared = test_shared_secret(42);
        let ephemeral = test_ephemeral(7);

        let key1 = compute_hint_key(&shared);
        let key2 = compute_hint_key(&shared);
        assert_eq!(key1, key2);

        let mac1 = compute_sender_mac(&key1, &ephemeral);
        let mac2 = compute_sender_mac(&key2, &ephemeral);
        assert_eq!(mac1, mac2);
    }

    #[test]
    fn precomputed_hint_keys_match_on_demand() {
        let shared = test_shared_secret(33);
        let ephemeral = test_ephemeral(44);

        // Pre-compute
        let precomputed = compute_hint_key(&shared);
        let mac = compute_sender_mac(&precomputed, &ephemeral);

        // On-demand (same inputs)
        let on_demand = compute_hint_key(&shared);
        assert!(verify_sender_mac(&on_demand, &ephemeral, &mac));
    }

    #[test]
    fn identify_sender_with_10_peers() {
        let target_peer = 7usize;
        let keys: Vec<[u8; 32]> = (0..10)
            .map(|i| compute_hint_key(&test_shared_secret(i as u8)))
            .collect();
        let ephemeral = test_ephemeral(55);
        let mac = compute_sender_mac(&keys[target_peer], &ephemeral);

        assert_eq!(identify_sender(&keys, &ephemeral, &mac), Some(target_peer));
    }
}
