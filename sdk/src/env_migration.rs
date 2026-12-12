//! Safe, fail-closed environment variable migration from `PROOFNET_*` to `LAYR0_*` (R20 / U14).
//!
//! Contract:
//! - Only `new_name` set -> returns `MigratedEnv::New(val)` silently.
//! - Only `legacy_name` set -> emits a deprecation warning and returns `MigratedEnv::Legacy(val)`.
//! - Both set and equal -> returns `MigratedEnv::BothEqual(val)` silently (new wins, no warning).
//! - Both set and DIFFERENT -> returns `Err(EnvMigrationError::Conflict)` (**fail closed**!).
//! - Either set to non-UTF-8 -> returns `Err(EnvMigrationError::NotUnicode)` (**fail closed**!).

use std::ffi::OsString;
use std::fmt;

/// Resolved state of a migrated (`LAYR0_*`, `PROOFNET_*`) environment variable pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MigratedEnv {
    /// Neither variable is set.
    Unset,
    /// Only the canonical `LAYR0_*` variable is set.
    New(String),
    /// Only the legacy `PROOFNET_*` variable is set (deprecation warning emitted).
    Legacy(String),
    /// Both variables are set to the exact same value; canonical wins silently.
    BothEqual(String),
}

impl MigratedEnv {
    /// Return the resolved string value if present.
    pub fn value(&self) -> Option<&str> {
        match self {
            Self::Unset => None,
            Self::New(v) | Self::Legacy(v) | Self::BothEqual(v) => Some(v.as_str()),
        }
    }

    /// Consume and return the resolved `String` if present.
    pub fn into_value(self) -> Option<String> {
        match self {
            Self::Unset => None,
            Self::New(v) | Self::Legacy(v) | Self::BothEqual(v) => Some(v),
        }
    }

    /// True if the value came solely from the deprecated legacy variable.
    pub fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy(_))
    }
}

/// Fail-closed error returned when a migrated env pair is malformed or conflicting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvMigrationError {
    /// Both `new_name` and `legacy_name` are set with differing values.
    Conflict {
        new_name: &'static str,
        legacy_name: &'static str,
    },
    /// One of the variables is set to non-UTF-8 bytes.
    NotUnicode { var_name: &'static str },
}

impl fmt::Display for EnvMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict {
                new_name,
                legacy_name,
            } => write!(
                f,
                "conflicting environment variables: both {new_name} and legacy {legacy_name} \
                 are set with different values; unset {legacy_name} or make them equal"
            ),
            Self::NotUnicode { var_name } => {
                write!(f, "{var_name} is set but not valid UTF-8")
            }
        }
    }
}

impl std::error::Error for EnvMigrationError {}

/// Pure resolution function over raw `Option<OsString>` values (testable without
/// mutating process-wide environment variables).
pub fn resolve_migrated_env_raw(
    new_name: &'static str,
    new_val: Option<OsString>,
    legacy_name: &'static str,
    legacy_val: Option<OsString>,
) -> std::result::Result<MigratedEnv, EnvMigrationError> {
    let parsed_new = match new_val {
        None => None,
        Some(os) => match os.into_string() {
            Ok(s) => Some(s),
            Err(_) => return Err(EnvMigrationError::NotUnicode { var_name: new_name }),
        },
    };
    let parsed_legacy = match legacy_val {
        None => None,
        Some(os) => match os.into_string() {
            Ok(s) => Some(s),
            Err(_) => {
                return Err(EnvMigrationError::NotUnicode {
                    var_name: legacy_name,
                })
            }
        },
    };

    match (parsed_new, parsed_legacy) {
        (None, None) => Ok(MigratedEnv::Unset),
        (Some(n), None) => Ok(MigratedEnv::New(n)),
        (None, Some(l)) => Ok(MigratedEnv::Legacy(l)),
        (Some(n), Some(l)) if n == l => Ok(MigratedEnv::BothEqual(n)),
        (Some(_), Some(_)) => Err(EnvMigrationError::Conflict {
            new_name,
            legacy_name,
        }),
    }
}

/// Resolve `(new_name, legacy_name)` from the process environment, emitting a
/// deprecation warning when only `legacy_name` is set, and failing closed on
/// conflict or non-UTF-8 bytes.
pub fn resolve_migrated_env(
    new_name: &'static str,
    legacy_name: &'static str,
) -> std::result::Result<MigratedEnv, EnvMigrationError> {
    let resolved = resolve_migrated_env_raw(
        new_name,
        std::env::var_os(new_name),
        legacy_name,
        std::env::var_os(legacy_name),
    )?;
    if resolved.is_legacy() {
        tracing::warn!(
            legacy = legacy_name,
            canonical = new_name,
            "deprecated environment variable {legacy_name} is set; migrate to {new_name}"
        );
    }
    Ok(resolved)
}

/// Resolve `LAYR0_ALLOW_INSECURE` / legacy `PROOFNET_ALLOW_INSECURE` (R20).
/// Fails closed if both are set and differ.
pub fn resolve_allow_insecure() -> std::result::Result<bool, EnvMigrationError> {
    let resolved = resolve_migrated_env("LAYR0_ALLOW_INSECURE", "PROOFNET_ALLOW_INSECURE")?;
    Ok(resolved.value() == Some("1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_returns_unset() {
        assert_eq!(
            resolve_migrated_env_raw("LAYR0_SIGNING_KEY", None, "PROOFNET_SIGNING_KEY", None)
                .unwrap(),
            MigratedEnv::Unset
        );
    }

    #[test]
    fn new_only_returns_new() {
        assert_eq!(
            resolve_migrated_env_raw(
                "LAYR0_SIGNING_KEY",
                Some(OsString::from("abc")),
                "PROOFNET_SIGNING_KEY",
                None
            )
            .unwrap(),
            MigratedEnv::New("abc".to_string())
        );
    }

    #[test]
    fn legacy_only_returns_legacy() {
        let res = resolve_migrated_env_raw(
            "LAYR0_SIGNING_KEY",
            None,
            "PROOFNET_SIGNING_KEY",
            Some(OsString::from("abc")),
        )
        .unwrap();
        assert_eq!(res, MigratedEnv::Legacy("abc".to_string()));
        assert!(res.is_legacy());
    }

    #[test]
    fn both_equal_returns_both_equal_silently() {
        let res = resolve_migrated_env_raw(
            "LAYR0_SIGNING_KEY",
            Some(OsString::from("same")),
            "PROOFNET_SIGNING_KEY",
            Some(OsString::from("same")),
        )
        .unwrap();
        assert_eq!(res, MigratedEnv::BothEqual("same".to_string()));
        assert!(!res.is_legacy());
    }

    #[test]
    fn both_different_fails_closed() {
        let err = resolve_migrated_env_raw(
            "LAYR0_SIGNING_KEY",
            Some(OsString::from("one")),
            "PROOFNET_SIGNING_KEY",
            Some(OsString::from("two")),
        )
        .unwrap_err();
        assert_eq!(
            err,
            EnvMigrationError::Conflict {
                new_name: "LAYR0_SIGNING_KEY",
                legacy_name: "PROOFNET_SIGNING_KEY",
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_fails_closed() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        assert_eq!(
            resolve_migrated_env_raw("LAYR0_SIGNING_KEY", Some(bad), "PROOFNET_SIGNING_KEY", None)
                .unwrap_err(),
            EnvMigrationError::NotUnicode {
                var_name: "LAYR0_SIGNING_KEY"
            }
        );
    }
}
