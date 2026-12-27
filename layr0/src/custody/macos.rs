//! macOS Secure Enclave + Keychain custody backend (KTD9 / R18).
//!
//! Linked ONLY on `cfg(target_os = "macos")`. Uses the statically linked
//! `macos-se/LAYR0SE.swift` CryptoKit shim for hardware-backed ML-DSA-65
//! signing (`SecureEnclave.MLDSA65.PrivateKey`), and stores serialized custody
//! bundles in macOS Keychain (`dev.layr0.agent`) with zero plaintext secrets on disk.
//!
//! # Keychain prompts
//!
//! Each item's access list names the code signature that created it. The items sit in the
//! file-based login Keychain, need no entitlement, and are found by service and account, so the
//! signing identifier (`dev.layr0.cli`) is independent of [`KEYCHAIN_SERVICE`].
//!
//! - Ad-hoc signature: it is tied to the exact build, so every new build is a stranger to the
//!   item and macOS asks the user before releasing the secret.
//! - Developer ID signature: it is tied to the identifier and team, which stay the same across
//!   builds, so an approved item keeps opening without a prompt.
//!
//! While macOS shows its dialog, the Security framework call blocks with no time limit. By
//! default that is left alone, because on a desktop the user can answer, and a warning goes to
//! stderr after [`PROMPT_WARN_AFTER`]. [`disable_keychain_prompts`] makes the same call fail
//! instead. Neither one changes an item's access list.

#![cfg(target_os = "macos")]

use std::ffi::CString;
use std::io::Write;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use zeroize::Zeroizing;

use layr0_core::identity::mldsa::{ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use layr0_core::identity::{MlDsa65PublicKey, MlDsa65Signature};
use layr0_sdk::error::{Result as SdkResult, SdkError};
use layr0_sdk::MlDsa65Signer;

use crate::custody::CustodyError;

/// Generous upper bound for CryptoKit `SecureEnclave.MLDSA65.PrivateKey.dataRepresentation`
/// (measured 2,177 bytes on macOS 27.2.1 Apple Silicon).
const MAX_SE_DATA_REP_LEN: usize = 8192;

/// Maximum Keychain bundle blob size (32 KiB).
const MAX_KEYCHAIN_BLOB_LEN: usize = 32 * 1024;

/// Keychain service name for Layr0 agent custody items.
pub const KEYCHAIN_SERVICE: &str = "dev.layr0.agent";

/// How long a Keychain call may block before stderr says what it is probably waiting for.
const PROMPT_WARN_AFTER: Duration = Duration::from_secs(3);

const PROMPT_WARNING: &str = "\
layr0: still waiting for the macOS Keychain. macOS is probably showing a dialog on the desktop, \
usually because this binary's code signature changed after an upgrade, or because the Keychain is \
locked.
layr0: to continue, click \"Always Allow\" in that dialog, on the Mac's own screen.
layr0: to avoid this after later upgrades, use a binary signed with a Developer ID certificate \
and `--identifier dev.layr0.cli`.
layr0: to fail instead of waiting, start the daemon with `layr0 agent --non-interactive`.";

const ERR_SEC_AUTH_FAILED: i32 = -25293;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_USER_CANCELED: i32 = -128;

extern "C" {
    fn layr0_se_is_available() -> i32;
    fn layr0_se_mldsa65_generate(
        pub_out: *mut u8,
        pub_cap: usize,
        data_rep_out: *mut u8,
        data_rep_cap: usize,
        data_rep_len_out: *mut usize,
    ) -> i32;
    fn layr0_se_mldsa65_public_key(
        data_rep_ptr: *const u8,
        data_rep_len: usize,
        pub_out: *mut u8,
        pub_cap: usize,
    ) -> i32;
    fn layr0_se_mldsa65_sign(
        data_rep_ptr: *const u8,
        data_rep_len: usize,
        msg_ptr: *const u8,
        msg_len: usize,
        sig_out: *mut u8,
        sig_cap: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn layr0_keychain_set(
        service_ptr: *const libc::c_char,
        account_ptr: *const libc::c_char,
        data_ptr: *const u8,
        data_len: usize,
    ) -> i32;
    fn layr0_keychain_get(
        service_ptr: *const libc::c_char,
        account_ptr: *const libc::c_char,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn layr0_keychain_delete(
        service_ptr: *const libc::c_char,
        account_ptr: *const libc::c_char,
    ) -> i32;
    /// Security.framework. `Boolean` is an unsigned char.
    fn SecKeychainSetUserInteractionAllowed(state: u8) -> i32;
}

/// Make every later Keychain call in this process fail rather than wait for a dialog.
///
/// Used only for `layr0 agent --non-interactive`; without it, desktop users keep the dialog.
/// `SecKeychainSetUserInteractionAllowed` is deprecated, along with the rest of the file-based
/// Keychain API, but has no replacement for these items. The setting is process-wide, ends with
/// the process, and grants nothing: an item this binary may read still opens, and one that would
/// have needed a dialog, or a locked Keychain, returns `errSecAuthFailed` (-25293, observed on
/// macOS 27.2.1) or `errSecInteractionNotAllowed` (-25308, the documented code).
pub fn disable_keychain_prompts() -> Result<(), CustodyError> {
    match unsafe { SecKeychainSetUserInteractionAllowed(0) } {
        0 => Ok(()),
        rc => Err(CustodyError::Keychain(format!(
            "SecKeychainSetUserInteractionAllowed failed with OSStatus {rc}"
        ))),
    }
}

/// Run a Keychain call, warning on stderr if it blocks for [`PROMPT_WARN_AFTER`].
fn with_prompt_warning<T>(call: impl FnOnce() -> T) -> T {
    warn_if_slow(
        PROMPT_WARN_AFTER,
        || {
            let _ = writeln!(std::io::stderr(), "{PROMPT_WARNING}");
        },
        call,
    )
}

/// Run `call` on this thread, and `warn` once on another if `call` outlasts `limit`.
/// `call` is never interrupted: a dialog may still be answered.
fn warn_if_slow<T>(
    limit: Duration,
    warn: impl FnOnce() + Send + 'static,
    call: impl FnOnce() -> T,
) -> T {
    let (finished, waiting) = mpsc::channel::<()>();
    // Without the thread the call still works, only without the warning.
    let _ = thread::Builder::new()
        .name("keychain-watchdog".into())
        .spawn(move || {
            if waiting.recv_timeout(limit) == Err(RecvTimeoutError::Timeout) {
                warn();
            }
        });
    let result = call();
    drop(finished);
    result
}

fn keychain_error(function: &str, rc: i32) -> CustodyError {
    let mut message = format!("{function} failed with OSStatus {rc}");
    if matches!(
        rc,
        ERR_SEC_AUTH_FAILED | ERR_SEC_INTERACTION_NOT_ALLOWED | ERR_SEC_USER_CANCELED
    ) {
        message.push_str(
            ": macOS did not give this binary access to the layr0 Keychain item. Either the \
             Keychain is locked, or the binary's code signature changed, usually after an \
             upgrade. Run `layr0 agent` without --non-interactive on the Mac's desktop once and \
             click \"Always Allow\". A binary signed with a Developer ID certificate and \
             `--identifier dev.layr0.cli` keeps its access across upgrades",
        );
    }
    CustodyError::Keychain(message)
}

/// Check whether hardware Secure Enclave ML-DSA-65 is available on this Mac.
///
/// Honors `LAYR0_FORCE_NO_SE=1` as a deterministic fallback test seam so CI and
/// local Apple Silicon runs can exercise the `custody=keychain` fallback path.
pub fn is_se_available() -> bool {
    if std::env::var("LAYR0_FORCE_NO_SE").as_deref() == Ok("1") {
        return false;
    }
    unsafe { layr0_se_is_available() == 1 }
}

/// Hardware-backed ML-DSA-65 key handle whose private key resides strictly
/// inside the Apple Silicon Secure Enclave.
///
/// Only the hardware-wrapped `dataRepresentation` blob (useless off-device) and
/// the public key are stored in process memory.
pub struct SecureEnclaveMlDsa65 {
    public_key: MlDsa65PublicKey,
    data_representation: Vec<u8>,
}

impl std::fmt::Debug for SecureEnclaveMlDsa65 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureEnclaveMlDsa65")
            .field("kid", &self.public_key.key_id().to_base58())
            .field("data_rep_len", &self.data_representation.len())
            .finish()
    }
}

impl SecureEnclaveMlDsa65 {
    /// Generate a fresh ML-DSA-65 private key inside the Secure Enclave.
    pub fn generate() -> Result<Self, CustodyError> {
        let mut pub_buf = [0u8; ML_DSA_65_PK_LEN];
        let mut rep_buf = vec![0u8; MAX_SE_DATA_REP_LEN];
        let mut rep_len: usize = 0;

        let rc = unsafe {
            layr0_se_mldsa65_generate(
                pub_buf.as_mut_ptr(),
                pub_buf.len(),
                rep_buf.as_mut_ptr(),
                rep_buf.len(),
                &mut rep_len,
            )
        };
        if rc != 0 {
            return Err(CustodyError::SecureEnclave(format!(
                "SecureEnclave.MLDSA65.PrivateKey() failed (code {rc})"
            )));
        }
        if rep_len == 0 || rep_len > rep_buf.len() {
            return Err(CustodyError::SecureEnclave(format!(
                "invalid SE dataRepresentation length {rep_len} (cap {})",
                rep_buf.len()
            )));
        }
        rep_buf.truncate(rep_len);
        let public_key = MlDsa65PublicKey::from_bytes(&pub_buf)
            .map_err(|e| CustodyError::SecureEnclave(format!("invalid SE public key: {e}")))?;

        Ok(Self {
            public_key,
            data_representation: rep_buf,
        })
    }

    /// Reconstruct a Secure Enclave key handle from its hardware-wrapped `dataRepresentation`.
    pub fn from_data_representation(data_representation: Vec<u8>) -> Result<Self, CustodyError> {
        if data_representation.is_empty() || data_representation.len() > MAX_SE_DATA_REP_LEN {
            return Err(CustodyError::SecureEnclave(
                "invalid Secure Enclave dataRepresentation length".into(),
            ));
        }
        let mut pub_buf = [0u8; ML_DSA_65_PK_LEN];
        let rc = unsafe {
            layr0_se_mldsa65_public_key(
                data_representation.as_ptr(),
                data_representation.len(),
                pub_buf.as_mut_ptr(),
                pub_buf.len(),
            )
        };
        if rc != 0 {
            return Err(CustodyError::SecureEnclave(format!(
                "failed to open Secure Enclave key from dataRepresentation (code {rc})"
            )));
        }
        let public_key = MlDsa65PublicKey::from_bytes(&pub_buf)
            .map_err(|e| CustodyError::SecureEnclave(format!("invalid SE public key: {e}")))?;

        Ok(Self {
            public_key,
            data_representation,
        })
    }

    /// Return the hardware-wrapped `dataRepresentation` blob (opaque, device-bound).
    pub fn data_representation(&self) -> &[u8] {
        &self.data_representation
    }
}

impl MlDsa65Signer for SecureEnclaveMlDsa65 {
    fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public_key
    }

    fn sign(&self, message: &[u8]) -> SdkResult<MlDsa65Signature> {
        let mut sig_buf = [0u8; ML_DSA_65_SIG_LEN];
        let mut sig_len: usize = 0;
        let msg_ptr = if message.is_empty() {
            std::ptr::null()
        } else {
            message.as_ptr()
        };

        let rc = unsafe {
            layr0_se_mldsa65_sign(
                self.data_representation.as_ptr(),
                self.data_representation.len(),
                msg_ptr,
                message.len(),
                sig_buf.as_mut_ptr(),
                sig_buf.len(),
                &mut sig_len,
            )
        };
        if rc != 0 || sig_len != ML_DSA_65_SIG_LEN {
            return Err(SdkError::Serialization(format!(
                "Secure Enclave ML-DSA-65 sign failed (code {rc}, len {sig_len})"
            )));
        }
        MlDsa65Signature::from_bytes(&sig_buf)
            .map_err(|e| SdkError::Serialization(format!("invalid SE signature bytes: {e}")))
    }
}

/// Store a secret blob in macOS Keychain (`AfterFirstUnlockThisDeviceOnly`).
pub fn keychain_set(account: &str, data: &[u8]) -> Result<(), CustodyError> {
    if data.len() > MAX_KEYCHAIN_BLOB_LEN {
        return Err(CustodyError::Keychain(format!(
            "keychain blob length {} exceeds cap {}",
            data.len(),
            MAX_KEYCHAIN_BLOB_LEN
        )));
    }
    let svc = CString::new(KEYCHAIN_SERVICE)
        .map_err(|_| CustodyError::Keychain("invalid keychain service".into()))?;
    let acct = CString::new(account)
        .map_err(|_| CustodyError::Keychain("invalid keychain account".into()))?;
    let rc = with_prompt_warning(|| unsafe {
        layr0_keychain_set(svc.as_ptr(), acct.as_ptr(), data.as_ptr(), data.len())
    });
    if rc == 0 {
        Ok(())
    } else {
        Err(keychain_error("SecItemUpdate/SecItemAdd", rc))
    }
}

/// Fetch a secret blob from macOS Keychain into a `Zeroizing<Vec<u8>>`.
/// Returns `Ok(None)` if not found.
pub fn keychain_get(account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CustodyError> {
    let svc = CString::new(KEYCHAIN_SERVICE)
        .map_err(|_| CustodyError::Keychain("invalid keychain service".into()))?;
    let acct = CString::new(account)
        .map_err(|_| CustodyError::Keychain("invalid keychain account".into()))?;
    let mut buf = Zeroizing::new(vec![0u8; MAX_KEYCHAIN_BLOB_LEN]);
    let mut out_len: usize = 0;
    let rc = with_prompt_warning(|| unsafe {
        layr0_keychain_get(
            svc.as_ptr(),
            acct.as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut out_len,
        )
    });
    if rc == 0 {
        if out_len > buf.len() {
            return Err(CustodyError::Keychain(format!(
                "keychain returned invalid length {out_len} > {}",
                buf.len()
            )));
        }
        buf.truncate(out_len);
        Ok(Some(buf))
    } else if rc == 1 {
        Ok(None)
    } else {
        Err(keychain_error("SecItemCopyMatching", rc))
    }
}

/// Delete a secret blob from macOS Keychain (useful for cleanup / `--force` overwrite).
pub fn keychain_delete(account: &str) -> Result<(), CustodyError> {
    let svc = CString::new(KEYCHAIN_SERVICE)
        .map_err(|_| CustodyError::Keychain("invalid keychain service".into()))?;
    let acct = CString::new(account)
        .map_err(|_| CustodyError::Keychain("invalid keychain account".into()))?;
    let rc = with_prompt_warning(|| unsafe { layr0_keychain_delete(svc.as_ptr(), acct.as_ptr()) });
    if rc == 0 {
        Ok(())
    } else {
        Err(keychain_error("SecItemDelete", rc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_call_warns_while_still_blocked_and_keeps_its_result() {
        let (warned, warning) = mpsc::channel();
        let result = warn_if_slow(
            Duration::from_millis(10),
            move || warned.send(()).unwrap(),
            // Returns only once the warning has been given, as a pending dialog would.
            || warning.recv_timeout(Duration::from_secs(10)).map(|()| 7),
        );
        assert_eq!(result, Ok(7));
    }

    #[test]
    fn fast_call_never_warns() {
        let (warned, warning) = mpsc::channel::<()>();
        let result = warn_if_slow(
            Duration::from_secs(60),
            move || warned.send(()).unwrap(),
            || 7,
        );
        assert_eq!(result, 7);
        // The watchdog ends as soon as the call does, dropping its sender unused.
        assert_eq!(
            warning.recv_timeout(Duration::from_secs(10)),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn only_access_errors_explain_the_signature() {
        for rc in [
            ERR_SEC_AUTH_FAILED,
            ERR_SEC_INTERACTION_NOT_ALLOWED,
            ERR_SEC_USER_CANCELED,
        ] {
            let text = keychain_error("SecItemCopyMatching", rc).to_string();
            assert!(text.contains(&rc.to_string()), "{text}");
            assert!(text.contains("--identifier dev.layr0.cli"), "{text}");
            assert!(!text.contains('\n'), "{text}");
        }
        let other = keychain_error("SecItemCopyMatching", -50).to_string();
        assert!(!other.contains("signature"), "{other}");
    }
}
