//! Hardware-agnostic ML-DSA-65 signing trait for custody backends (U13 / R17 / R18).
//!
//! Allows software keypairs (`MlDsa65KeyPair`) and hardware-backed signers
//! (such as macOS Secure Enclave `SecureEnclave.MLDSA65`) to sign COSE, JWS,
//! Agent Cards, and RFC 9421 HTTP requests without ever exporting raw private
//! key bytes from custody.

use layr0_core::identity::{KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature};

use crate::error::{Result, SdkError};

/// Signer interface for pure ML-DSA-65 (FIPS 204, empty context).
pub trait MlDsa65Signer: Send + Sync {
    /// Return the ML-DSA-65 public key (`1,952 B`).
    fn public_key(&self) -> &MlDsa65PublicKey;

    /// Deterministic offline-anchor multihash `kid`.
    fn key_id(&self) -> KeyIdMultihash {
        self.public_key().key_id()
    }

    /// Produce a pure ML-DSA-65 signature (`3,309 B`, empty context) over `message`.
    fn sign(&self, message: &[u8]) -> Result<MlDsa65Signature>;
}

impl MlDsa65Signer for MlDsa65KeyPair {
    fn public_key(&self) -> &MlDsa65PublicKey {
        MlDsa65KeyPair::public_key(self)
    }

    fn sign(&self, message: &[u8]) -> Result<MlDsa65Signature> {
        MlDsa65KeyPair::sign(self, message)
            .map_err(|e| SdkError::Serialization(format!("ML-DSA-65 sign failed: {e}")))
    }
}

impl<T: MlDsa65Signer + ?Sized> MlDsa65Signer for &T {
    fn public_key(&self) -> &MlDsa65PublicKey {
        (**self).public_key()
    }

    fn key_id(&self) -> KeyIdMultihash {
        (**self).key_id()
    }

    fn sign(&self, message: &[u8]) -> Result<MlDsa65Signature> {
        (**self).sign(message)
    }
}

impl<T: MlDsa65Signer + ?Sized> MlDsa65Signer for Box<T> {
    fn public_key(&self) -> &MlDsa65PublicKey {
        (**self).public_key()
    }

    fn key_id(&self) -> KeyIdMultihash {
        (**self).key_id()
    }

    fn sign(&self, message: &[u8]) -> Result<MlDsa65Signature> {
        (**self).sign(message)
    }
}
