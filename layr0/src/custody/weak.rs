//! Typestate consent gate for same-UID software custody (R18 / U13).
//!
//! On single-user systems without hardware Secure Enclave or a dedicated
//! daemon UID, any same-UID process can inspect daemon memory or key files.
//! Making `WeakCustodyConsent` constructible ONLY when `--accept-weak-custody`
//! is explicitly passed ensures unconsented weak custody is unrepresentable.

use crate::custody::CustodyError;

/// Proof that the operator explicitly consented to same-UID software custody
/// (`--accept-weak-custody`).
#[derive(Clone, Copy, Debug)]
pub struct WeakCustodyConsent(());

impl WeakCustodyConsent {
    /// Require explicit `--accept-weak-custody` consent, or fail closed.
    pub fn require(accept_weak_custody: bool) -> Result<Self, CustodyError> {
        if accept_weak_custody {
            Ok(Self(()))
        } else {
            Err(CustodyError::WeakCustodyRefused)
        }
    }
}
