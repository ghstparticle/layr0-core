//! Post-quantum asynchronous sealed envelope format (`sealed-pq-v1`).
//!
//! Provides offline and daemon-restart-durable end-to-end encryption over the
//! untrusted HTTP v2 relay (`layr0-relay` / `relay.layr0.dev`) without requiring
//! an interactive 1-RTT handshake or ephemeral in-memory session state:
//!
//! - **Hybrid PQ KEM:** fresh ephemeral X25519 + fresh ML-KEM-768 encapsulation
//!   against the recipient's persisted static X25519 and ML-KEM-768 public keys.
//! - **Domain-separated HKDF-SHA256:** binds `b"layr0-sealed-pq-v1"`,
//!   `ss_mlkem || ss_x25519`, `ephemeral_x25519_pk`, `mlkem_ct`,
//!   `recipient_x25519_pk`, `recipient_mlkem768_pk`, `sender_did`,
//!   `recipient_did`, `msg_id`, `iat`, and `exp` to derive the ChaCha20-Poly1305
//!   key and 12-byte nonce.
//! - **Authenticated Encryption:** ChaCha20-Poly1305 with canonical AAD covering
//!   `version`, `sender_did`, `recipient_did`, `msg_id`, `iat`, `exp`,
//!   `ephemeral_x25519_pk`, and `SHA-256(mlkem_ct)`.
//! - **Post-quantum Sender Authentication:** Encrypt-then-Sign with sender's
//!   ML-DSA-65 key over `b"layr0-sealed-pq-v1-sig\0" || canonical_header ||
//!   len(ciphertext) || ciphertext`, verified BEFORE KEM decapsulation or AEAD
//!   decryption to resist KCI, unknown-key-share, and decryption-oracle attacks.

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::pq::{
    self, MlKem768DecapsulationKey, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, ML_KEM_768_SS_LEN,
};
use crate::error::{ProofNetError, Result};
use crate::identity::mldsa::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature, ML_DSA_65_SIG_LEN,
};

/// Wire format version for `sealed-pq-v1`.
pub const SEALED_PQ_V1_VERSION: u8 = 1;

/// HTTP v2 relay `type` field value for `sealed-pq-v1` envelopes.
pub const SEALED_PQ_V1_RELAY_TYPE: &str = "sealed_pq_v1";

/// HKDF domain separation label for `sealed-pq-v1`.
pub const SEALED_PQ_V1_KDF_DOMAIN: &[u8] = b"layr0-sealed-pq-v1";

/// Canonical AAD domain prefix for `sealed-pq-v1`.
pub const SEALED_PQ_V1_AAD_PREFIX: &[u8] = b"layr0-sealed-pq-v1-aad\0";

/// Domain-separated ML-DSA-65 signature transcript prefix for `sealed-pq-v1`.
pub const SEALED_PQ_V1_SIG_PREFIX: &[u8] = b"layr0-sealed-pq-v1-sig\0";

/// Fixed length in bytes of a sealed envelope message identifier (128-bit random ID).
pub const SEALED_MSG_ID_LEN: usize = 16;

/// Poly1305 authentication tag length in bytes.
const AEAD_TAG_LEN: usize = 16;

/// Maximum UTF-8 byte length of `sender_did` or `recipient_did` inside a sealed envelope.
pub const MAX_SEALED_DID_LEN: usize = 1_024;

/// Maximum plaintext payload bytes permitted in a `sealed-pq-v1` envelope (`256 KiB`).
///
/// Sized so the full CBOR envelope (~5.6 KiB overhead for ML-KEM-768 ciphertext,
/// ML-DSA-65 signature, ephemeral X25519 pubkey, and DID headers) stays safely
/// below the HTTP v2 relay's `384 KiB` (`393,216` B) base64 payload cap even
/// with maximum-length DIDs.
pub const MAX_SEALED_PLAINTEXT_BYTES: usize = 256 * 1024;

/// Maximum serialized CBOR envelope size accepted before decoding (`288 KiB`).
///
/// Base64 expansion (`4/3 * 288 KiB = 384 KiB`) matches `layr0-relay`'s
/// `DEFAULT_MAX_PAYLOAD_BYTES` (`393,216` B).
pub const MAX_SEALED_ENVELOPE_BYTES: usize = 288 * 1024;

/// Default lifetime of a `sealed-pq-v1` envelope (7 days, matching relay TTL).
pub const DEFAULT_SEALED_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum permitted envelope lifetime (`30` days) so replay cache retention remains bounded.
pub const MAX_SEALED_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Allowed future clock skew for `iat` validation (`5` minutes).
pub const MAX_SEALED_CLOCK_SKEW_SECS: u64 = 300;

/// Recipient public key bundle required to seal a `sealed-pq-v1` envelope.
#[derive(Clone, Copy, Debug)]
pub struct SealedRecipient<'a> {
    pub did: &'a str,
    pub x25519_pk: &'a [u8; 32],
    pub mlkem768_pk: &'a [u8; ML_KEM_768_EK_LEN],
}

/// Self-contained post-quantum sealed envelope (`sealed-pq-v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedEnvelopeV1 {
    pub version: u8,
    pub sender_did: String,
    pub recipient_did: String,
    #[serde(with = "cbor_fixed_16")]
    pub msg_id: [u8; SEALED_MSG_ID_LEN],
    pub iat: u64,
    pub exp: u64,
    #[serde(with = "cbor_fixed_32")]
    pub ephemeral_x25519_pk: [u8; 32],
    #[serde(with = "cbor_bytes")]
    pub mlkem_ct: Vec<u8>,
    #[serde(with = "cbor_bytes")]
    pub ciphertext: Vec<u8>,
    #[serde(with = "cbor_bytes")]
    pub signature: Vec<u8>,
}

impl SealedEnvelopeV1 {
    /// Validate structural invariants (version, DID bounds, field sizes, TTL bounds)
    /// before performing any cryptographic verification or decryption.
    pub fn validate_structure(&self) -> Result<()> {
        if self.version != SEALED_PQ_V1_VERSION {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "unsupported sealed envelope version",
            ));
        }
        if self.sender_did.is_empty() || self.sender_did.len() > MAX_SEALED_DID_LEN {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "invalid sender DID length",
            ));
        }
        if self.recipient_did.is_empty() || self.recipient_did.len() > MAX_SEALED_DID_LEN {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "invalid recipient DID length",
            ));
        }
        if self.exp <= self.iat {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "envelope exp must be strictly greater than iat",
            ));
        }
        if self.exp.saturating_sub(self.iat) > MAX_SEALED_TTL_SECS {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "envelope lifetime exceeds maximum allowed TTL",
            ));
        }
        if self.mlkem_ct.len() != ML_KEM_768_CT_LEN {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "ML-KEM-768 ciphertext length mismatch",
            ));
        }
        if self.ciphertext.len() < AEAD_TAG_LEN {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "ciphertext shorter than Poly1305 tag",
            ));
        }
        let max_ct_len = MAX_SEALED_PLAINTEXT_BYTES + AEAD_TAG_LEN;
        if self.ciphertext.len() > max_ct_len {
            return Err(ProofNetError::MessageTooLarge {
                size: self.ciphertext.len() - AEAD_TAG_LEN,
                max: MAX_SEALED_PLAINTEXT_BYTES,
            });
        }
        if self.signature.len() != ML_DSA_65_SIG_LEN {
            return Err(ProofNetError::InvalidSignatureLength {
                expected: ML_DSA_65_SIG_LEN,
                actual: self.signature.len(),
            });
        }
        Ok(())
    }

    /// Encode this envelope into compact CBOR bytes, failing closed if the encoded
    /// size exceeds [`MAX_SEALED_ENVELOPE_BYTES`].
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        self.validate_structure()?;
        let mut out = Vec::with_capacity(self.ciphertext.len() + 4600);
        ciborium::into_writer(self, &mut out)
            .map_err(|e| ProofNetError::CborEncode(e.to_string()))?;
        if out.len() > MAX_SEALED_ENVELOPE_BYTES {
            return Err(ProofNetError::MessageTooLarge {
                size: out.len(),
                max: MAX_SEALED_ENVELOPE_BYTES,
            });
        }
        Ok(out)
    }

    /// Decode a CBOR-encoded `sealed-pq-v1` envelope with strict pre-decode size
    /// bounding and structural validation.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(ProofNetError::SealedEnvelopeInvalid("empty envelope"));
        }
        if bytes.len() > MAX_SEALED_ENVELOPE_BYTES {
            return Err(ProofNetError::MessageTooLarge {
                size: bytes.len(),
                max: MAX_SEALED_ENVELOPE_BYTES,
            });
        }
        let mut cursor = std::io::Cursor::new(bytes);
        let env: Self = ciborium::from_reader(&mut cursor)
            .map_err(|e| ProofNetError::CborDecode(e.to_string()))?;
        if (cursor.position() as usize) != bytes.len() {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "trailing bytes after CBOR sealed envelope",
            ));
        }
        env.validate_structure()?;
        Ok(env)
    }

    /// Compute the canonical binary header bound by both AEAD AAD and ML-DSA-65 signature.
    pub fn canonical_header(&self) -> Vec<u8> {
        build_canonical_header(
            self.version,
            &self.sender_did,
            &self.recipient_did,
            &self.msg_id,
            self.iat,
            self.exp,
            &self.ephemeral_x25519_pk,
            &self.mlkem_ct,
        )
    }

    /// Compute the exact domain-separated ML-DSA-65 signature transcript for this envelope.
    pub fn signature_transcript(&self) -> Vec<u8> {
        let header = self.canonical_header();
        build_signature_transcript(&header, &self.ciphertext)
    }

    /// Verify envelope structure, recipient/sender DID bindings, `iat`/`exp` clock
    /// validity, and sender ML-DSA-65 signature BEFORE touching replay state or
    /// performing KEM decapsulation / AEAD decryption.
    pub fn verify_header_and_signature(
        &self,
        expected_recipient_did: &str,
        expected_sender_did: Option<&str>,
        sender_mldsa65_pk: &MlDsa65PublicKey,
        now_unix_secs: u64,
    ) -> Result<()> {
        self.validate_structure()?;
        if self.recipient_did != expected_recipient_did {
            return Err(ProofNetError::SealedEnvelopeInvalid(
                "recipient DID mismatch",
            ));
        }
        if let Some(expected_sender) = expected_sender_did {
            if self.sender_did != expected_sender {
                return Err(ProofNetError::SealedEnvelopeInvalid("sender DID mismatch"));
            }
        }
        if self.iat > now_unix_secs.saturating_add(MAX_SEALED_CLOCK_SKEW_SECS) {
            return Err(ProofNetError::SealedEnvelopeNotYetValid {
                iat: self.iat,
                now: now_unix_secs,
            });
        }
        if now_unix_secs > self.exp {
            return Err(ProofNetError::SealedEnvelopeExpired {
                exp: self.exp,
                now: now_unix_secs,
            });
        }
        let transcript = self.signature_transcript();
        sender_mldsa65_pk.verify_slice(&transcript, &self.signature)?;
        Ok(())
    }

    /// Decrypt an envelope whose header, validity window, and ML-DSA-65 signature
    /// have ALREADY been verified via [`Self::verify_header_and_signature`].
    pub fn decrypt_verified(
        &self,
        recipient_x25519: &StaticSecret,
        recipient_mlkem768: &MlKem768DecapsulationKey,
    ) -> Result<Vec<u8>> {
        self.validate_structure()?;

        let recipient_x25519_pk = PublicKey::from(recipient_x25519).to_bytes();
        let recipient_mlkem768_pk = recipient_mlkem768.encapsulation_key()?;

        let dh = recipient_x25519.diffie_hellman(&PublicKey::from(self.ephemeral_x25519_pk));
        if !dh.was_contributory() {
            return Err(ProofNetError::NonContributoryKey);
        }
        let ss_x25519 = Zeroizing::new(*dh.as_bytes());
        let ss_mlkem = recipient_mlkem768.decapsulate_slice(&self.mlkem_ct)?;

        let mlkem_ct_arr: &[u8; ML_KEM_768_CT_LEN] =
            self.mlkem_ct.as_slice().try_into().map_err(|_| {
                ProofNetError::SealedEnvelopeInvalid("ML-KEM-768 ciphertext length mismatch")
            })?;

        let material = derive_aead_key_and_nonce(
            &ss_mlkem,
            &ss_x25519,
            &self.ephemeral_x25519_pk,
            mlkem_ct_arr,
            &recipient_x25519_pk,
            &recipient_mlkem768_pk,
            &self.sender_did,
            &self.recipient_did,
            &self.msg_id,
            self.iat,
            self.exp,
        )?;

        let header = self.canonical_header();
        let aad = build_aad(&header);

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, material.key.as_ref())
            .map_err(|_| ProofNetError::DecryptionFailed)?;
        let cipher = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(*material.nonce);

        let mut buf = self.ciphertext.clone();
        let plaintext_len = cipher
            .open_in_place(nonce, Aad::from(&aad), &mut buf)
            .map_err(|_| ProofNetError::DecryptionFailed)?
            .len();
        buf.truncate(plaintext_len);
        Ok(buf)
    }

    /// Verify sender signature, recipient/sender DID bindings, and time window, then decrypt.
    pub fn open(
        &self,
        expected_recipient_did: &str,
        expected_sender_did: Option<&str>,
        recipient_x25519: &StaticSecret,
        recipient_mlkem768: &MlKem768DecapsulationKey,
        sender_mldsa65_pk: &MlDsa65PublicKey,
        now_unix_secs: u64,
    ) -> Result<Vec<u8>> {
        self.verify_header_and_signature(
            expected_recipient_did,
            expected_sender_did,
            sender_mldsa65_pk,
            now_unix_secs,
        )?;
        self.decrypt_verified(recipient_x25519, recipient_mlkem768)
    }
}

/// Seal `plaintext` into a `sealed-pq-v1` envelope using a software [`MlDsa65KeyPair`].
pub fn seal_envelope(
    sender_did: &str,
    sender_mldsa65: &MlDsa65KeyPair,
    recipient: SealedRecipient<'_>,
    plaintext: &[u8],
    now_unix_secs: u64,
    ttl_secs: u64,
) -> Result<SealedEnvelopeV1> {
    seal_envelope_with_signer(
        sender_did,
        recipient,
        plaintext,
        now_unix_secs,
        ttl_secs,
        |transcript| sender_mldsa65.sign(transcript),
    )
}

/// Seal `plaintext` into a `sealed-pq-v1` envelope using a caller-supplied ML-DSA-65
/// signing closure (supports hardware-backed signers such as macOS Secure Enclave).
pub fn seal_envelope_with_signer<F>(
    sender_did: &str,
    recipient: SealedRecipient<'_>,
    plaintext: &[u8],
    now_unix_secs: u64,
    ttl_secs: u64,
    sign_fn: F,
) -> Result<SealedEnvelopeV1>
where
    F: FnOnce(&[u8]) -> Result<MlDsa65Signature>,
{
    let mut msg_id = [0u8; SEALED_MSG_ID_LEN];
    rand::rngs::OsRng.fill_bytes(&mut msg_id);
    seal_envelope_with_msg_id(
        sender_did,
        recipient,
        plaintext,
        msg_id,
        now_unix_secs,
        ttl_secs,
        sign_fn,
    )
}

/// Seal `plaintext` with an explicit `msg_id` (used internally and by deterministic tests).
pub fn seal_envelope_with_msg_id<F>(
    sender_did: &str,
    recipient: SealedRecipient<'_>,
    plaintext: &[u8],
    msg_id: [u8; SEALED_MSG_ID_LEN],
    now_unix_secs: u64,
    ttl_secs: u64,
    sign_fn: F,
) -> Result<SealedEnvelopeV1>
where
    F: FnOnce(&[u8]) -> Result<MlDsa65Signature>,
{
    if plaintext.len() > MAX_SEALED_PLAINTEXT_BYTES {
        return Err(ProofNetError::MessageTooLarge {
            size: plaintext.len(),
            max: MAX_SEALED_PLAINTEXT_BYTES,
        });
    }
    if sender_did.is_empty() || sender_did.len() > MAX_SEALED_DID_LEN {
        return Err(ProofNetError::SealedEnvelopeInvalid(
            "invalid sender DID length",
        ));
    }
    if recipient.did.is_empty() || recipient.did.len() > MAX_SEALED_DID_LEN {
        return Err(ProofNetError::SealedEnvelopeInvalid(
            "invalid recipient DID length",
        ));
    }
    if ttl_secs == 0 || ttl_secs > MAX_SEALED_TTL_SECS {
        return Err(ProofNetError::SealedEnvelopeInvalid(
            "envelope TTL must be between 1s and 30d",
        ));
    }
    let exp = now_unix_secs
        .checked_add(ttl_secs)
        .ok_or(ProofNetError::SealedEnvelopeInvalid(
            "envelope expiration timestamp overflow",
        ))?;

    // Validate recipient ML-KEM-768 key and encapsulate fresh PQ shared secret.
    pq::validate_encapsulation_key(recipient.mlkem768_pk)?;
    let (mlkem_ct, ss_mlkem) = pq::encapsulate(recipient.mlkem768_pk)?;

    // Fresh ephemeral X25519 keypair + contributory DH against recipient static X25519 key.
    let ephemeral_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let ephemeral_x25519_pk = PublicKey::from(&ephemeral_secret).to_bytes();
    let dh = ephemeral_secret.diffie_hellman(&PublicKey::from(*recipient.x25519_pk));
    if !dh.was_contributory() {
        return Err(ProofNetError::NonContributoryKey);
    }
    let ss_x25519 = Zeroizing::new(*dh.as_bytes());

    let material = derive_aead_key_and_nonce(
        &ss_mlkem,
        &ss_x25519,
        &ephemeral_x25519_pk,
        &mlkem_ct,
        recipient.x25519_pk,
        recipient.mlkem768_pk,
        sender_did,
        recipient.did,
        &msg_id,
        now_unix_secs,
        exp,
    )?;

    let header = build_canonical_header(
        SEALED_PQ_V1_VERSION,
        sender_did,
        recipient.did,
        &msg_id,
        now_unix_secs,
        exp,
        &ephemeral_x25519_pk,
        &mlkem_ct,
    );
    let aad = build_aad(&header);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, material.key.as_ref())
        .map_err(|_| ProofNetError::DecryptionFailed)?;
    let cipher = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*material.nonce);

    let mut ciphertext = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
    ciphertext.extend_from_slice(plaintext);
    let tag = cipher
        .seal_in_place_separate_tag(nonce, Aad::from(&aad), &mut ciphertext)
        .map_err(|_| ProofNetError::DecryptionFailed)?;
    ciphertext.extend_from_slice(tag.as_ref());

    let sig_transcript = build_signature_transcript(&header, &ciphertext);
    let signature = sign_fn(&sig_transcript)?;

    let env = SealedEnvelopeV1 {
        version: SEALED_PQ_V1_VERSION,
        sender_did: sender_did.to_string(),
        recipient_did: recipient.did.to_string(),
        msg_id,
        iat: now_unix_secs,
        exp,
        ephemeral_x25519_pk,
        mlkem_ct: mlkem_ct.to_vec(),
        ciphertext,
        signature: signature.as_bytes().to_vec(),
    };
    env.validate_structure()?;
    Ok(env)
}

#[allow(clippy::too_many_arguments)]
fn build_canonical_header(
    version: u8,
    sender_did: &str,
    recipient_did: &str,
    msg_id: &[u8; SEALED_MSG_ID_LEN],
    iat: u64,
    exp: u64,
    ephemeral_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8],
) -> Vec<u8> {
    let ct_hash = Sha256::digest(mlkem_ct);
    let mut out = Vec::with_capacity(
        1 + 4 + sender_did.len() + 4 + recipient_did.len() + SEALED_MSG_ID_LEN + 8 + 8 + 32 + 32,
    );
    out.push(version);
    append_lp_bytes(&mut out, sender_did.as_bytes());
    append_lp_bytes(&mut out, recipient_did.as_bytes());
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&iat.to_be_bytes());
    out.extend_from_slice(&exp.to_be_bytes());
    out.extend_from_slice(ephemeral_x25519_pk);
    out.extend_from_slice(&ct_hash);
    out
}

fn build_aad(canonical_header: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEALED_PQ_V1_AAD_PREFIX.len() + canonical_header.len());
    out.extend_from_slice(SEALED_PQ_V1_AAD_PREFIX);
    out.extend_from_slice(canonical_header);
    out
}

fn build_signature_transcript(canonical_header: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        SEALED_PQ_V1_SIG_PREFIX.len() + canonical_header.len() + 4 + ciphertext.len(),
    );
    out.extend_from_slice(SEALED_PQ_V1_SIG_PREFIX);
    out.extend_from_slice(canonical_header);
    append_lp_bytes(&mut out, ciphertext);
    out
}

struct SealedAeadMaterial {
    key: Zeroizing<[u8; 32]>,
    nonce: Zeroizing<[u8; 12]>,
}

#[allow(clippy::too_many_arguments)]
fn derive_aead_key_and_nonce(
    ss_mlkem: &[u8; ML_KEM_768_SS_LEN],
    ss_x25519: &[u8; 32],
    ephemeral_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8; ML_KEM_768_CT_LEN],
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem768_pk: &[u8; ML_KEM_768_EK_LEN],
    sender_did: &str,
    recipient_did: &str,
    msg_id: &[u8; SEALED_MSG_ID_LEN],
    iat: u64,
    exp: u64,
) -> Result<SealedAeadMaterial> {
    let mut ikm = Zeroizing::new([0u8; ML_KEM_768_SS_LEN + 32]);
    ikm[..ML_KEM_768_SS_LEN].copy_from_slice(ss_mlkem);
    ikm[ML_KEM_768_SS_LEN..].copy_from_slice(ss_x25519);

    let mut info = Vec::with_capacity(
        SEALED_PQ_V1_KDF_DOMAIN.len()
            + 1
            + 32
            + ML_KEM_768_CT_LEN
            + 32
            + ML_KEM_768_EK_LEN
            + 4
            + sender_did.len()
            + 4
            + recipient_did.len()
            + SEALED_MSG_ID_LEN
            + 8
            + 8,
    );
    info.extend_from_slice(SEALED_PQ_V1_KDF_DOMAIN);
    info.push(0x00);
    info.extend_from_slice(ephemeral_x25519_pk);
    info.extend_from_slice(mlkem_ct);
    info.extend_from_slice(recipient_x25519_pk);
    info.extend_from_slice(recipient_mlkem768_pk);
    append_lp_bytes(&mut info, sender_did.as_bytes());
    append_lp_bytes(&mut info, recipient_did.as_bytes());
    info.extend_from_slice(msg_id);
    info.extend_from_slice(&iat.to_be_bytes());
    info.extend_from_slice(&exp.to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(SEALED_PQ_V1_KDF_DOMAIN), &*ikm);
    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| ProofNetError::DecryptionFailed)?;

    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = Zeroizing::new([0u8; 12]);
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);
    Ok(SealedAeadMaterial { key, nonce })
}

fn append_lp_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("bounded field fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

mod cbor_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BytesVisitor;

        impl<'de> serde::de::Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("CBOR byte string")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> std::result::Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: serde::de::Error>(
                self,
                v: Vec<u8>,
            ) -> std::result::Result<Vec<u8>, E> {
                Ok(v)
            }
        }

        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

mod cbor_fixed_16 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 16], serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<[u8; 16], D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = super::cbor_bytes::deserialize(deserializer)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 16-byte msg_id"))
    }
}

mod cbor_fixed_32 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = super::cbor_bytes::deserialize(deserializer)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 32-byte X25519 public key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestActors {
        alice_did: &'static str,
        alice_mldsa: MlDsa65KeyPair,
        bob_did: &'static str,
        bob_x25519: StaticSecret,
        bob_x25519_pk: [u8; 32],
        bob_mlkem_dk: MlKem768DecapsulationKey,
        bob_mlkem_ek: [u8; ML_KEM_768_EK_LEN],
    }

    fn make_actors() -> TestActors {
        let alice_mldsa = MlDsa65KeyPair::generate().expect("alice mldsa");
        let bob_x25519 = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let bob_x25519_pk = PublicKey::from(&bob_x25519).to_bytes();
        let (bob_mlkem_dk, bob_mlkem_ek) =
            MlKem768DecapsulationKey::generate().expect("bob mlkem768");
        TestActors {
            alice_did: "did:webvh:QmAliceTest:directory.layr0.dev:agents:alice",
            alice_mldsa,
            bob_did: "did:webvh:QmBobTest:directory.layr0.dev:agents:bob",
            bob_x25519,
            bob_x25519_pk,
            bob_mlkem_dk,
            bob_mlkem_ek,
        }
    }

    #[test]
    fn round_trip_seal_cbor_and_open() {
        let a = make_actors();
        let now = 1_750_000_000u64;
        let plaintext = b"hello offline post-quantum bob!";

        let env = seal_envelope(
            a.alice_did,
            &a.alice_mldsa,
            SealedRecipient {
                did: a.bob_did,
                x25519_pk: &a.bob_x25519_pk,
                mlkem768_pk: &a.bob_mlkem_ek,
            },
            plaintext,
            now,
            DEFAULT_SEALED_TTL_SECS,
        )
        .expect("seal");

        let cbor = env.to_cbor().expect("encode cbor");
        assert!(cbor.len() < MAX_SEALED_ENVELOPE_BYTES);
        // Zero plaintext leakage in serialized CBOR envelope.
        assert!(
            !cbor.windows(plaintext.len()).any(|w| w == plaintext),
            "serialized sealed envelope must never contain plaintext"
        );

        let decoded = SealedEnvelopeV1::from_cbor(&cbor).expect("decode cbor");
        assert_eq!(decoded, env);

        // P3-2: Trailing bytes after a valid CBOR envelope MUST be rejected fail-closed.
        let mut with_trailing = cbor.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            SealedEnvelopeV1::from_cbor(&with_trailing),
            Err(ProofNetError::SealedEnvelopeInvalid(_))
        ));

        // Decryption succeeds immediately and 6.9 days later (within 7-day TTL).
        let opened = decoded
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now + DEFAULT_SEALED_TTL_SECS - 1,
            )
            .expect("open within 7-day TTL");
        assert_eq!(opened, plaintext);

        // P3-1: Wrong expected_sender_did MUST fail closed even with valid signature.
        assert!(matches!(
            decoded.open(
                a.bob_did,
                Some("did:webvh:QmOther:directory.layr0.dev:agents:other"),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now,
            ),
            Err(ProofNetError::SealedEnvelopeInvalid(_))
        ));
    }

    #[test]
    fn empty_and_max_size_payloads_succeed_and_oversized_rejected() {
        let a = make_actors();
        let now = 1_750_000_000u64;
        let recip = SealedRecipient {
            did: a.bob_did,
            x25519_pk: &a.bob_x25519_pk,
            mlkem768_pk: &a.bob_mlkem_ek,
        };

        // Empty payload succeeds.
        let empty_env =
            seal_envelope(a.alice_did, &a.alice_mldsa, recip, b"", now, 3600).expect("seal empty");
        let empty_out = empty_env
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now,
            )
            .expect("open empty");
        assert!(empty_out.is_empty());

        // Exact max size (256 KiB) succeeds AND base64 fits under relay 384 KiB cap (393,216 B).
        let max_plain = vec![0xA5u8; MAX_SEALED_PLAINTEXT_BYTES];
        let max_env = seal_envelope(a.alice_did, &a.alice_mldsa, recip, &max_plain, now, 3600)
            .expect("seal max size");
        let cbor = max_env.to_cbor().expect("cbor max size");
        let b64_len = cbor.len().div_ceil(3) * 4;
        assert!(
            b64_len <= 393_216,
            "base64 encoded 256 KiB sealed envelope ({b64_len} B) must fit under 384 KiB relay cap"
        );
        let decoded = SealedEnvelopeV1::from_cbor(&cbor).expect("decode max");
        let opened = decoded
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now,
            )
            .expect("open max");
        assert_eq!(opened, max_plain);

        // Max + 1 byte is rejected fail-closed.
        let too_big = vec![0x42u8; MAX_SEALED_PLAINTEXT_BYTES + 1];
        let err = seal_envelope(a.alice_did, &a.alice_mldsa, recip, &too_big, now, 3600)
            .expect_err("oversized plaintext must fail");
        assert!(matches!(err, ProofNetError::MessageTooLarge { .. }));

        // Oversized CBOR input is rejected before parsing.
        let huge_cbor = vec![0u8; MAX_SEALED_ENVELOPE_BYTES + 1];
        let err = SealedEnvelopeV1::from_cbor(&huge_cbor).expect_err("oversized cbor must fail");
        assert!(matches!(err, ProofNetError::MessageTooLarge { .. }));
    }

    #[test]
    fn bit_flip_in_every_field_fails_closed() {
        let a = make_actors();
        let now = 1_750_000_000u64;
        let base = seal_envelope(
            a.alice_did,
            &a.alice_mldsa,
            SealedRecipient {
                did: a.bob_did,
                x25519_pk: &a.bob_x25519_pk,
                mlkem768_pk: &a.bob_mlkem_ek,
            },
            b"tamper sensitivity check",
            now,
            3600,
        )
        .expect("seal");

        // 1. Bit flip in mlkem_ct
        let mut tampered = base.clone();
        tampered.mlkem_ct[42] ^= 0x01;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        // 2. Bit flip in ephemeral_x25519_pk
        let mut tampered = base.clone();
        tampered.ephemeral_x25519_pk[0] ^= 0x01;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        // 3. Bit flip in ciphertext body and Poly1305 tag
        let mut tampered = base.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());
        let mut tampered = base.clone();
        let last = tampered.ciphertext.len() - 1;
        tampered.ciphertext[last] ^= 0x80;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        // 4. Bit flip in ML-DSA-65 signature
        let mut tampered = base.clone();
        tampered.signature[100] ^= 0x01;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        // 5. Mutated recipient_did
        let mut tampered = base.clone();
        tampered.recipient_did = "did:webvh:QmEve:directory.layr0.dev:agents:eve".to_string();
        assert!(tampered
            .open(
                &tampered.recipient_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());
        // Also wrong expected_recipient_did on unmodified envelope
        assert!(base
            .open(
                "did:webvh:QmEve:directory.layr0.dev:agents:eve",
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        // 6. Mutated sender_did
        let mut tampered = base.clone();
        tampered.sender_did = "did:webvh:QmMallory:directory.layr0.dev:agents:mallory".to_string();
        assert!(tampered
            .open(
                a.bob_did,
                None,
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        // 7. Mutated exp / iat / msg_id / version
        let mut tampered = base.clone();
        tampered.exp += 1;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        let mut tampered = base.clone();
        tampered.iat -= 1;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        let mut tampered = base.clone();
        tampered.msg_id[0] ^= 0x01;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        let mut tampered = base.clone();
        tampered.version = 2;
        assert!(tampered
            .open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            )
            .is_err());

        // 8. Even if a malicious sender re-signs a tampered mlkem_ct or ephemeral_x25519_pk,
        //    hybrid KEM + AEAD decryption MUST still fail closed!
        let mut resigned = base.clone();
        resigned.mlkem_ct[0] ^= 0x01;
        let new_sig = a
            .alice_mldsa
            .sign(&resigned.signature_transcript())
            .expect("re-sign");
        resigned.signature = new_sig.as_bytes().to_vec();
        assert!(matches!(
            resigned.open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            ),
            Err(ProofNetError::DecryptionFailed)
        ));

        let mut resigned_x = base;
        resigned_x.ephemeral_x25519_pk[1] ^= 0x01;
        let new_sig_x = a
            .alice_mldsa
            .sign(&resigned_x.signature_transcript())
            .expect("re-sign");
        resigned_x.signature = new_sig_x.as_bytes().to_vec();
        assert!(matches!(
            resigned_x.open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            ),
            Err(ProofNetError::DecryptionFailed)
        ));
    }

    #[test]
    fn expired_future_wrong_keys_and_non_contributory_rejected() {
        let a = make_actors();
        let now = 1_750_000_000u64;
        let env = seal_envelope(
            a.alice_did,
            &a.alice_mldsa,
            SealedRecipient {
                did: a.bob_did,
                x25519_pk: &a.bob_x25519_pk,
                mlkem768_pk: &a.bob_mlkem_ek,
            },
            b"time-bounded secret",
            now,
            3600,
        )
        .expect("seal");

        // Expired by 1 second
        assert!(matches!(
            env.open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now + 3601
            ),
            Err(ProofNetError::SealedEnvelopeExpired { .. })
        ));

        // Issued too far in the future (> MAX_SEALED_CLOCK_SKEW_SECS)
        assert!(matches!(
            env.open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now - MAX_SEALED_CLOCK_SKEW_SECS - 1
            ),
            Err(ProofNetError::SealedEnvelopeNotYetValid { .. })
        ));

        // Within allowed clock skew succeeds
        assert_eq!(
            env.open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now - MAX_SEALED_CLOCK_SKEW_SECS
            )
            .expect("within clock skew"),
            b"time-bounded secret"
        );

        // Wrong sender ML-DSA-65 public key rejected
        let mallory_mldsa = MlDsa65KeyPair::generate().expect("mallory");
        assert!(matches!(
            env.open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &a.bob_mlkem_dk,
                mallory_mldsa.public_key(),
                now
            ),
            Err(ProofNetError::MlDsaError(_))
        ));

        // Wrong recipient ML-KEM-768 key rejected (even with right X25519 key!)
        let (other_mlkem_dk, _) = MlKem768DecapsulationKey::generate().expect("other mlkem");
        assert!(matches!(
            env.open(
                a.bob_did,
                Some(a.alice_did),
                &a.bob_x25519,
                &other_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            ),
            Err(ProofNetError::DecryptionFailed)
        ));

        // Wrong recipient X25519 key rejected (even with right ML-KEM-768 key!)
        let other_x25519 = StaticSecret::random_from_rng(rand::rngs::OsRng);
        assert!(matches!(
            env.open(
                a.bob_did,
                Some(a.alice_did),
                &other_x25519,
                &a.bob_mlkem_dk,
                a.alice_mldsa.public_key(),
                now
            ),
            Err(ProofNetError::DecryptionFailed)
        ));

        // Non-contributory all-zero X25519 recipient public key rejected at seal time
        let zero_x25519 = [0u8; 32];
        assert!(matches!(
            seal_envelope(
                a.alice_did,
                &a.alice_mldsa,
                SealedRecipient {
                    did: a.bob_did,
                    x25519_pk: &zero_x25519,
                    mlkem768_pk: &a.bob_mlkem_ek,
                },
                b"fail",
                now,
                3600,
            ),
            Err(ProofNetError::NonContributoryKey)
        ));
    }

    #[test]
    fn golden_transcript_and_kdf_determinism() {
        // Verify deterministic canonical header, AAD, signature transcript, and HKDF
        // derivation so any unintended framing drift is caught immediately.
        let msg_id = [0x11u8; SEALED_MSG_ID_LEN];
        let eph_pk = [0x22u8; 32];
        let mlkem_ct = [0x33u8; ML_KEM_768_CT_LEN];
        let recip_x = [0x44u8; 32];
        let recip_mlkem = [0x55u8; ML_KEM_768_EK_LEN];
        let ss_mlkem = [0x66u8; ML_KEM_768_SS_LEN];
        let ss_x25519 = [0x77u8; 32];

        let header = build_canonical_header(
            SEALED_PQ_V1_VERSION,
            "did:webvh:alice",
            "did:webvh:bob",
            &msg_id,
            1_750_000_000,
            1_750_604_800,
            &eph_pk,
            &mlkem_ct,
        );
        let aad = build_aad(&header);
        assert!(aad.starts_with(SEALED_PQ_V1_AAD_PREFIX));
        let transcript = build_signature_transcript(&header, b"ct-bytes");
        assert!(transcript.starts_with(SEALED_PQ_V1_SIG_PREFIX));

        let m1 = derive_aead_key_and_nonce(
            &ss_mlkem,
            &ss_x25519,
            &eph_pk,
            &mlkem_ct,
            &recip_x,
            &recip_mlkem,
            "did:webvh:alice",
            "did:webvh:bob",
            &msg_id,
            1_750_000_000,
            1_750_604_800,
        )
        .expect("kdf 1");
        let m2 = derive_aead_key_and_nonce(
            &ss_mlkem,
            &ss_x25519,
            &eph_pk,
            &mlkem_ct,
            &recip_x,
            &recip_mlkem,
            "did:webvh:alice",
            "did:webvh:bob",
            &msg_id,
            1_750_000_000,
            1_750_604_800,
        )
        .expect("kdf 2");
        assert_eq!(*m1.key, *m2.key);
        assert_eq!(*m1.nonce, *m2.nonce);

        // Changing any single bound context parameter changes BOTH key and nonce.
        let m_diff_recip = derive_aead_key_and_nonce(
            &ss_mlkem,
            &ss_x25519,
            &eph_pk,
            &mlkem_ct,
            &recip_x,
            &recip_mlkem,
            "did:webvh:alice",
            "did:webvh:carol",
            &msg_id,
            1_750_000_000,
            1_750_604_800,
        )
        .expect("kdf diff");
        assert_ne!(*m1.key, *m_diff_recip.key);
        assert_ne!(*m1.nonce, *m_diff_recip.nonce);

        // Independently cross-checked RFC 5869 HKDF-SHA256 + SHA-256 golden vectors.
        assert_eq!(
            hex::encode(Sha256::digest(&header)),
            "00e977fe83c61f7fad5e9688cf3702eb6ceddbb2959cfc43022ea5263133ef05"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&aad)),
            "fd59e8c76a31a2d8882da83c88ad2dc5c2d30e7c02e121d2a9d44a7aa71fb379"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&transcript)),
            "2ef5bb7ced0f76aa16d90b42ff9ab78b1cb137be2268151f4bc37e2cab8be51f"
        );
        assert_eq!(
            hex::encode(*m1.key),
            "6125066aba08a7d4b25304f0448d515ad5ae300318c6cfbfc3039d75c713d0b9"
        );
        assert_eq!(hex::encode(*m1.nonce), "cde0826c8e70ff701f1018ae");
    }

    #[test]
    fn golden_kat_decapsulation_envelope_verification() {
        // Exercises sealed-pq-v1 end-to-end with the read-only FIPS 203 ML-KEM-768 KAT keypair
        // and a deterministic ML-DSA-65 seed.
        #[derive(serde::Deserialize)]
        struct MlKem768Kat {
            dk_hex: String,
            ek_hex: String,
        }

        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/mlkem768_kat.json");
        let kat: MlKem768Kat =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read mlkem768 kat"))
                .expect("parse mlkem768 kat");
        let dk_bytes = hex::decode(&kat.dk_hex).expect("dk hex");
        let ek_bytes: [u8; ML_KEM_768_EK_LEN] = hex::decode(&kat.ek_hex)
            .expect("ek hex")
            .try_into()
            .unwrap();
        let dk = MlKem768DecapsulationKey::from_bytes(&dk_bytes).expect("kat dk");
        assert_eq!(dk.encapsulation_key().expect("kat ek"), ek_bytes);

        let sender = MlDsa65KeyPair::from_seed(&[0x42u8; 32]).expect("deterministic mldsa65");
        let recip_x_sk = StaticSecret::from([0x24u8; 32]);
        let recip_x_pk = PublicKey::from(&recip_x_sk).to_bytes();
        let msg_id = [0x99u8; SEALED_MSG_ID_LEN];
        let now = 1_750_000_000u64;

        let env = seal_envelope_with_msg_id(
            "did:webvh:QmGoldenAlice:directory.layr0.dev:agents:alice",
            SealedRecipient {
                did: "did:webvh:QmGoldenBob:directory.layr0.dev:agents:bob",
                x25519_pk: &recip_x_pk,
                mlkem768_pk: &ek_bytes,
            },
            b"golden vector sealed-pq-v1 payload",
            msg_id,
            now,
            DEFAULT_SEALED_TTL_SECS,
            |t| sender.sign(t),
        )
        .expect("seal golden");

        let cbor = env.to_cbor().expect("cbor");
        let decoded = SealedEnvelopeV1::from_cbor(&cbor).expect("decode");
        let pt = decoded
            .open(
                "did:webvh:QmGoldenBob:directory.layr0.dev:agents:bob",
                Some("did:webvh:QmGoldenAlice:directory.layr0.dev:agents:alice"),
                &recip_x_sk,
                &dk,
                sender.public_key(),
                now + 86_400,
            )
            .expect("open golden");
        assert_eq!(pt, b"golden vector sealed-pq-v1 payload");
    }
}
