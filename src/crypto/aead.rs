use bytes::BytesMut;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

use crate::error::{ProofNetError, Result};
use crate::types::{Counter, SessionKey};

const TAG_LEN: usize = 16;

/// Build a 12-byte nonce: 4 zero bytes || counter (8 bytes big-endian).
fn build_nonce(counter: Counter) -> Nonce {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.0.to_be_bytes());
    Nonce::assume_unique_for_key(nonce_bytes)
}

/// Construct a LessSafeKey from a SessionKey.
fn make_key(key: &SessionKey) -> std::result::Result<LessSafeKey, ProofNetError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key.as_bytes())
        .map_err(|_| ProofNetError::DecryptionFailed)?;
    Ok(LessSafeKey::new(unbound))
}

/// Encrypt plaintext in-place, appending 16-byte Poly1305 tag.
pub fn encrypt_in_place(
    key: &SessionKey,
    counter: Counter,
    aad: &[u8],
    buffer: &mut BytesMut,
) -> Result<()> {
    let cipher = make_key(key)?;
    let nonce = build_nonce(counter);

    let tag = cipher
        .seal_in_place_separate_tag(nonce, Aad::from(aad), buffer)
        .map_err(|_| ProofNetError::DecryptionFailed)?;

    buffer.extend_from_slice(tag.as_ref());
    Ok(())
}

/// Decrypt ciphertext+tag in-place, verifying and removing 16-byte tag.
pub fn decrypt_in_place(
    key: &SessionKey,
    counter: Counter,
    aad: &[u8],
    buffer: &mut BytesMut,
) -> Result<()> {
    if buffer.len() < TAG_LEN {
        return Err(ProofNetError::DecryptionFailed);
    }

    let cipher = make_key(key)?;
    let nonce = build_nonce(counter);

    let plaintext_len = cipher
        .open_in_place(nonce, Aad::from(aad), buffer)
        .map_err(|_| ProofNetError::DecryptionFailed)?
        .len();

    buffer.truncate(plaintext_len);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed: u8) -> SessionKey {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        for (i, byte) in bytes.iter_mut().enumerate().skip(1) {
            *byte = seed.wrapping_mul(i as u8).wrapping_add(seed);
        }
        SessionKey::new(bytes)
    }

    #[test]
    fn round_trip() {
        let key = test_key(1);
        let counter = Counter(42);
        let aad = b"associated data";
        let plaintext = b"hello, proofnet!";

        let mut buf = BytesMut::from(&plaintext[..]);
        encrypt_in_place(&key, counter, aad, &mut buf).unwrap();

        // Buffer should be larger by TAG_LEN
        assert_eq!(buf.len(), plaintext.len() + TAG_LEN);

        decrypt_in_place(&key, counter, aad, &mut buf).unwrap();
        assert_eq!(&buf[..], plaintext);
    }

    #[test]
    fn tampered_aad_fails() {
        let key = test_key(1);
        let counter = Counter(1);
        let aad = b"correct aad";

        let mut buf = BytesMut::from(&b"secret"[..]);
        encrypt_in_place(&key, counter, aad, &mut buf).unwrap();

        let result = decrypt_in_place(&key, counter, b"wrong aad", &mut buf);
        assert!(matches!(result, Err(ProofNetError::DecryptionFailed)));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = test_key(1);
        let counter = Counter(1);
        let aad = b"aad";

        let mut buf = BytesMut::from(&b"secret"[..]);
        encrypt_in_place(&key, counter, aad, &mut buf).unwrap();

        // Flip a bit in the ciphertext (not the tag)
        buf[0] ^= 0xFF;

        let result = decrypt_in_place(&key, counter, aad, &mut buf);
        assert!(matches!(result, Err(ProofNetError::DecryptionFailed)));
    }

    #[test]
    fn different_keys_different_ciphertext() {
        let key_a = test_key(1);
        let key_b = test_key(2);
        let counter = Counter(0);
        let aad = b"aad";
        let plaintext = b"same plaintext";

        let mut buf_a = BytesMut::from(&plaintext[..]);
        encrypt_in_place(&key_a, counter, aad, &mut buf_a).unwrap();

        let mut buf_b = BytesMut::from(&plaintext[..]);
        encrypt_in_place(&key_b, counter, aad, &mut buf_b).unwrap();

        assert_ne!(&buf_a[..], &buf_b[..]);
    }

    #[test]
    fn empty_plaintext_round_trip() {
        let key = test_key(1);
        let counter = Counter(0);
        let aad = b"aad";

        let mut buf = BytesMut::new();
        encrypt_in_place(&key, counter, aad, &mut buf).unwrap();
        assert_eq!(buf.len(), TAG_LEN);

        decrypt_in_place(&key, counter, aad, &mut buf).unwrap();
        assert!(buf.is_empty());
    }
}
