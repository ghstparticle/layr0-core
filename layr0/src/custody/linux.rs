//! Linux custody backend (R18 / U13).
//!
//! Enforces dedicated-UID isolation (`/var/lib/layr0` mode `0700`, key files
//! mode `0600`, socket mode `0660` for `layr0-clients` group or `0600`), and
//! requires explicit `WeakCustodyConsent` (`--accept-weak-custody`) when
//! running in same-UID mode.
//!
//! Dedicated-UID detection uses OS-authenticated `geteuid()` + `getpwuid()`
//! (never spoofable `USER` or env var overrides).

use std::path::Path;

use crate::custody::weak::WeakCustodyConsent;
use crate::custody::{CustodyError, CustodyLevel};

/// Determine whether the current process is operating under dedicated-UID
/// isolation (e.g., systemd `User=layr0` or explicit client-UID separation)
/// vs same-UID mode.
pub fn detect_linux_custody_level(
    allowed_client_uids: &[u32],
    accept_weak_custody: bool,
) -> Result<CustodyLevel, CustodyError> {
    if is_dedicated_uid_environment(allowed_client_uids) {
        return Ok(CustodyLevel::DedicatedUid);
    }
    let _consent = WeakCustodyConsent::require(accept_weak_custody)?;
    Ok(CustodyLevel::WeakSameUid)
}

/// True if the effective UID's passwd entry (`getpwuid(geteuid())`) is `"layr0"`
/// OR `allowed_client_uids` is non-empty and strictly disjoint from `geteuid()`.
///
/// Never trusts environment variables (`USER`, `LAYR0_DEDICATED_UID`, etc.).
pub fn is_dedicated_uid_environment(allowed_client_uids: &[u32]) -> bool {
    #[cfg(unix)]
    {
        let my_uid = unsafe { libc::geteuid() };
        if !allowed_client_uids.is_empty() && allowed_client_uids.iter().all(|&u| u != my_uid) {
            return true;
        }
        // OS-verified passwd lookup via getpwuid(my_uid).
        let pw = unsafe { libc::getpwuid(my_uid) };
        if !pw.is_null() {
            let name_ptr = unsafe { (*pw).pw_name };
            if !name_ptr.is_null() {
                if let Ok(name) = unsafe { std::ffi::CStr::from_ptr(name_ptr) }.to_str() {
                    if name == "layr0" {
                        return true;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = allowed_client_uids;
    false
}

/// Enforce strict owner-only directory (`0700`) permissions on Unix.
pub fn enforce_dir_permissions(state_dir: &Path) -> Result<(), CustodyError> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| CustodyError::Io(format!("create {}: {e}", state_dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| CustodyError::Io(format!("chmod 0700 {}: {e}", state_dir.display())))?;
    }
    Ok(())
}

/// Verify that a sensitive key file is NOT readable by group or other (`mode & 0o077 == 0`).
pub fn verify_key_file_permissions(path: &Path) -> Result<(), CustodyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| CustodyError::Io(format!("stat {}: {e}", path.display())))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CustodyError::InsecurePermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
