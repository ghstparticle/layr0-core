/// Errors specific to attestation creation, verification, and export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationError {
    /// Issuer DID is invalid or unsupported.
    InvalidIssuer(String),
    /// Ed25519 signature verification failed.
    SignatureVerificationFailed,
    /// CBOR or JSON deserialization failed.
    DeserializationFailed(String),
    /// Parent chain hash does not match expected attestation.
    InvalidParentChain,
    /// Canonical bytes do not match re-serialized attestation.
    CanonicalMismatch,
}

impl std::fmt::Display for AttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidIssuer(msg) => write!(f, "invalid issuer: {msg}"),
            Self::SignatureVerificationFailed => {
                write!(f, "attestation signature verification failed")
            }
            Self::DeserializationFailed(msg) => {
                write!(f, "attestation deserialization failed: {msg}")
            }
            Self::InvalidParentChain => write!(f, "invalid parent chain reference"),
            Self::CanonicalMismatch => {
                write!(f, "canonical bytes do not match re-serialized attestation")
            }
        }
    }
}

impl std::error::Error for AttestationError {}
