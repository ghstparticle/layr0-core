//! Rotating, revoking, and recovering an identity.
//!
//! A change has three steps, because the DID log and the private keys live in different places:
//!
//! 1. **Stage.** Write the new log entry and the new keys to `<state_dir>/pending/`. The active
//!    identity is not touched.
//! 2. **Publish.** The caller posts the staged log to the directory.
//! 3. **Commit.** Make the staged identity the active one, and erase what it replaces.
//!
//! An update key may sign one entry only. Once an entry could have been published it must never
//! be replaced by another with the same number, so an interrupted change is resumed and not
//! built again: [`CustodyIdentity`] refuses every other log update while `pending/` exists.
//!
//! Every function here takes the [`StateDirLock`], so there is one writer. A commit first writes
//! `pending/commit`. If the process dies after that, the next [`CustodyIdentity::load`] repeats
//! the copy from `pending/`, which has the same result however far the first one got.

use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use layr0_sdk::webvh::{create_deactivation_entry, PreRotatedUpdateKey, UpdateKeyAlgorithm};

use super::*;

const PENDING_DIR: &str = "pending";
/// Being written. Never read back.
const PENDING_NEW_DIR: &str = "pending.new";
/// Committed or discarded, and being erased.
const PENDING_OLD_DIR: &str = "pending.old";
const COMMIT_MARKER: &str = "commit";

/// Default time for which a replaced encryption key still opens sealed mail: the default lifetime
/// of a sealed message.
pub const DEFAULT_KEM_GRACE_DAYS: u64 = 7;
/// Longest grace period: the longest lifetime a sealed message can have.
pub const MAX_KEM_GRACE_DAYS: u64 = 30;
/// Most replaced encryption keys that are kept, whatever their grace periods. Each takes about
/// 3.3 KiB of a key bundle that must fit in one Keychain item.
pub const MAX_PREVIOUS_KEM: usize = 4;
/// Hard byte cap on `did.jsonl` (`1 MiB`), matching `layr0-sdk`, `layr0-relay`, and directory.
pub const MAX_DID_LOG_BYTES: usize = layr0_sdk::webvh::MAX_DID_LOG_BYTES;
/// Emergency byte headroom reserved inside [`MAX_DID_LOG_BYTES`] (`48 KiB`) so `layr0 recover`
/// (~19 KiB) and `layr0 revoke` (~19 KiB) remain publishable even after rotations fill capacity.
pub const EMERGENCY_DID_LOG_HEADROOM_BYTES: usize = 48 * 1024;
/// Maximum projected `did.jsonl` size permitted for routine rotations (`MAX_DID_LOG_BYTES - 48 KiB`).
pub const MAX_ROTATION_DID_LOG_BYTES: usize = MAX_DID_LOG_BYTES - EMERGENCY_DID_LOG_HEADROOM_BYTES;
/// Hard entry-count cap on `did.jsonl` (`100`), matching `layr0-sdk`, `layr0-relay`, and directory.
pub const MAX_DID_LOG_ENTRIES: usize = layr0_sdk::webvh::MAX_DID_LOG_ENTRIES;
/// Emergency entry headroom reserved inside [`MAX_DID_LOG_ENTRIES`] (`2`: one recovery + one
/// deactivation) so `layr0 recover` and `layr0 revoke` remain publishable even for compact
/// Ed25519 logs that reach the entry limit before the byte limit.
pub const EMERGENCY_DID_LOG_HEADROOM_ENTRIES: usize = 2;
/// Maximum projected `did.jsonl` entry count permitted for routine rotations (`MAX_DID_LOG_ENTRIES - 2` = `98`).
pub const MAX_ROTATION_DID_LOG_ENTRIES: usize =
    MAX_DID_LOG_ENTRIES - EMERGENCY_DID_LOG_HEADROOM_ENTRIES;
/// Percentage of rotation byte or entry capacity at which `layr0 rotate` warns the operator.
pub const ROTATION_CAPACITY_WARN_PCT: usize = 80;
const SECS_PER_DAY: u64 = 24 * 60 * 60;

const RECOVERY_KEY_TYPE_V1: &str = "layr0-recovery-key-v1";
const RECOVERY_KEY_TYPE_MLDSA65_V1: &str = "layr0-recovery-key-mldsa65-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Rotate,
    Revoke,
    Recover,
}

impl ChangeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rotate => "rotate",
            Self::Revoke => "revoke",
            Self::Recover => "recover",
        }
    }
}

/// What `pending/identity.cbor` records on top of the identity itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StagedMarker {
    pub kind: ChangeKind,
    /// Keychain item of the keys that the change replaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supersedes_account: Option<String>,
}

/// A change that is staged and not committed yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedChange {
    pub kind: ChangeKind,
    pub did: String,
    pub version_id: String,
    pub kid: String,
    pub did_jsonl: String,
    /// True if this staged change uses or commits ML-DSA-65 `did:webvh` update keys.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pq_update_keys: bool,
}

/// Which keys `layr0 rotate` replaces. The update key is always replaced, since signing the entry
/// uses it up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateOptions {
    pub signing: bool,
    pub kem: bool,
    /// How long the replaced encryption keys still open sealed mail.
    pub kem_grace_days: u64,
    /// Commit to this recovery key instead of the current one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key_hash: Option<String>,
    /// Upgrade or keep pre-rotated `did:webvh` update keys on ML-DSA-65 (`mldsa65-jcs-2026`).
    /// Identities already using ML-DSA-65 stay on ML-DSA-65 even when this is `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pq_update_keys: bool,
    /// Explicitly drop any carried recovery key hash instead of replacing or preserving it.
    /// Required if upgrading Ed25519 -> ML-DSA-65 without `--recovery-key-out` when an existing
    /// Ed25519 recovery key is committed in the log.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop_recovery_key: bool,
}

pub struct RecoverOptions<'a> {
    pub did: &'a str,
    /// The log to continue. Normally the published one.
    pub base_did_jsonl: &'a str,
    pub recovery_key: PreRotatedUpdateKey,
    /// Commitment to the recovery key that replaces the one being used up.
    pub next_recovery_key_hash: &'a str,
    /// Requested algorithm for the newly generated next update key (automatically forced to
    /// `UpdateKeyAlgorithm::MlDsa65` if the recovered log or recovery key already uses ML-DSA-65).
    pub next_update_key_alg: UpdateKeyAlgorithm,
    pub kem_grace_days: u64,
    pub accept_weak_custody: bool,
    pub allowed_client_uids: &'a [u32],
}

/// The offline recovery key as `--recovery-key-out` writes it.
///
/// Supports both legacy `layr0-recovery-key-v1` (32-byte Ed25519 seed) and post-quantum
/// `layr0-recovery-key-mldsa65-v1` (32-byte FIPS 204 ML-DSA-65 seed). Zeroized on drop
/// and redacted in `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKeyFile {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
    created: String,
    /// The `nextKeyHashes` element that commits to this key.
    pub next_key_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ed25519_seed_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa65_seed_b64: Option<String>,
}

impl fmt::Debug for RecoveryKeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryKeyFile")
            .field("type", &self.kind)
            .field("did", &self.did)
            .field("created", &self.created)
            .field("next_key_hash", &self.next_key_hash)
            .field("has_ed25519_seed", &self.ed25519_seed_b64.is_some())
            .field("has_mldsa65_seed", &self.mldsa65_seed_b64.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for RecoveryKeyFile {
    fn drop(&mut self) {
        if let Some(s) = &mut self.ed25519_seed_b64 {
            s.zeroize();
        }
        if let Some(s) = &mut self.mldsa65_seed_b64 {
            s.zeroize();
        }
    }
}

impl RecoveryKeyFile {
    /// Generate an offline recovery key file using [`DEFAULT_INIT_UPDATE_KEY_ALG`]
    /// (`layr0-recovery-key-mldsa65-v1` by default), matching
    /// [`CustodyIdentity::create_with_recovery`].
    pub fn generate(did: Option<&str>) -> Self {
        Self::generate_for(did, DEFAULT_INIT_UPDATE_KEY_ALG)
            .expect("default recovery key generation failed")
    }

    /// Generate an offline recovery key file for `alg` (`Ed25519` or `MlDsa65`).
    pub fn generate_for(did: Option<&str>, alg: UpdateKeyAlgorithm) -> Result<Self, CustodyError> {
        match alg {
            UpdateKeyAlgorithm::Ed25519 => {
                let key = SigningIdentity::generate();
                let hash =
                    PreRotatedUpdateKey::from_signing_identity(clone_signing_identity(&key)?)
                        .next_key_hash();
                Ok(Self {
                    kind: RECOVERY_KEY_TYPE_V1.to_string(),
                    did: did.map(str::to_string),
                    created: Utc::now().to_rfc3339(),
                    next_key_hash: hash,
                    ed25519_seed_b64: Some(key.signing_key_base64()),
                    mldsa65_seed_b64: None,
                })
            }
            UpdateKeyAlgorithm::MlDsa65 => {
                let kp = MlDsa65KeyPair::generate()
                    .map_err(|e| CustodyError::Crypto(format!("ML-DSA-65 recovery keygen: {e}")))?;
                let seed = kp.seed_bytes();
                let hash = PreRotatedUpdateKey::from_mldsa65(kp).next_key_hash();
                Ok(Self {
                    kind: RECOVERY_KEY_TYPE_MLDSA65_V1.to_string(),
                    did: did.map(str::to_string),
                    created: Utc::now().to_rfc3339(),
                    next_key_hash: hash,
                    ed25519_seed_b64: None,
                    mldsa65_seed_b64: Some(BASE64_STANDARD.encode(*seed)),
                })
            }
        }
    }

    pub fn read(path: &Path) -> Result<Self, CustodyError> {
        let raw = Zeroizing::new(
            fs::read_to_string(path)
                .map_err(|e| CustodyError::Io(format!("read {}: {e}", path.display())))?,
        );
        // The parser's message could quote the file, which holds a secret.
        let invalid = || {
            CustodyError::Codec(format!(
                "{} is not a layr0 recovery key file",
                path.display()
            ))
        };
        let file: Self = serde_json::from_str(&raw).map_err(|_| invalid())?;
        let key = file.key().map_err(|_| invalid())?;
        if key.next_key_hash() != file.next_key_hash {
            return Err(invalid());
        }
        Ok(file)
    }

    /// Write to a path that does not exist yet, readable by the owner only.
    pub fn write_new(&self, path: &Path) -> Result<(), CustodyError> {
        if fs::symlink_metadata(path).is_ok() {
            return Err(CustodyError::Io(format!(
                "{} already exists; a recovery key is never overwritten",
                path.display()
            )));
        }
        self.write(path)
    }

    /// Add the DID to a file that [`Self::write_new`] wrote before the DID was known.
    pub fn record_did(&mut self, path: &Path, did: &str) -> Result<(), CustodyError> {
        self.did = Some(did.to_string());
        self.write(path)
    }

    fn write(&self, path: &Path) -> Result<(), CustodyError> {
        let json = Zeroizing::new(
            serde_json::to_vec_pretty(self)
                .map_err(|e| CustodyError::Codec(format!("encode recovery key: {e}")))?,
        );
        // A bare file name has the empty path as its parent.
        let path = std::path::absolute(path)
            .map_err(|e| CustodyError::Io(format!("resolve {}: {e}", path.display())))?;
        atomic_write_bytes(&path, &json, 0o600)
    }

    /// Return the validated update-key algorithm encoded in this recovery key file.
    pub fn algorithm(&self) -> Result<UpdateKeyAlgorithm, CustodyError> {
        match (
            self.kind.as_str(),
            self.ed25519_seed_b64.is_some(),
            self.mldsa65_seed_b64.is_some(),
        ) {
            (RECOVERY_KEY_TYPE_V1, true, false) => Ok(UpdateKeyAlgorithm::Ed25519),
            (RECOVERY_KEY_TYPE_MLDSA65_V1, false, true) => Ok(UpdateKeyAlgorithm::MlDsa65),
            _ => Err(CustodyError::Crypto("invalid recovery key file".into())),
        }
    }

    pub fn key(&self) -> Result<PreRotatedUpdateKey, CustodyError> {
        let alg = self.algorithm()?;
        recovery_key_from_seed(self.seed_b64()?, alg)
    }

    pub fn seed_b64(&self) -> Result<&str, CustodyError> {
        match self.algorithm()? {
            UpdateKeyAlgorithm::Ed25519 => self
                .ed25519_seed_b64
                .as_deref()
                .ok_or_else(|| CustodyError::Crypto("invalid recovery key".into())),
            UpdateKeyAlgorithm::MlDsa65 => self
                .mldsa65_seed_b64
                .as_deref()
                .ok_or_else(|| CustodyError::Crypto("invalid recovery key".into())),
        }
    }
}

pub fn recovery_key_from_seed(
    seed_b64: &str,
    alg: UpdateKeyAlgorithm,
) -> Result<PreRotatedUpdateKey, CustodyError> {
    match alg {
        UpdateKeyAlgorithm::Ed25519 => SigningIdentity::from_base64(seed_b64)
            .map(PreRotatedUpdateKey::from_signing_identity)
            .map_err(|_| CustodyError::Crypto("invalid recovery key".into())),
        UpdateKeyAlgorithm::MlDsa65 => {
            let seed = Zeroizing::new(
                BASE64_STANDARD
                    .decode(seed_b64.trim())
                    .map_err(|_| CustodyError::Crypto("invalid recovery key".into()))?,
            );
            MlDsa65KeyPair::from_seed_slice(&seed)
                .map(PreRotatedUpdateKey::from_mldsa65)
                .map_err(|_| CustodyError::Crypto("invalid recovery key".into()))
        }
    }
}

pub(super) fn validated_key_hash(hash: &str) -> Result<String, CustodyError> {
    layr0_sdk::webvh::scid::validate_sha256_multihash_b58(hash)
        .map_err(|e| CustodyError::Crypto(format!("invalid recovery key hash: {e}")))?;
    Ok(hash.to_string())
}

/// Inspect a `did.jsonl` log without secret keys to detect whether any entry has already
/// activated ML-DSA-65 (`mldsa65-jcs-2026`) update keys.
pub(crate) fn did_jsonl_uses_pq_update_keys(did_jsonl: &str) -> bool {
    did_jsonl
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .any(|line| {
            let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) else {
                return false;
            };
            let pq_proof = entry
                .get("proof")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|proofs| {
                    proofs.iter().any(|p| {
                        p.get("cryptosuite").and_then(serde_json::Value::as_str)
                            == Some(layr0_sdk::webvh::DI_CRYPTOSUITE_MLDSA65_JCS_2026)
                    })
                });
            if pq_proof {
                return true;
            }
            entry
                .get("parameters")
                .and_then(|p| p.get("updateKeys"))
                .and_then(serde_json::Value::as_array)
                .is_some_and(|keys| {
                    keys.iter().any(|k| {
                        k.as_str().is_some_and(|mb| {
                            matches!(
                                layr0_core::identity::VerifyingKeyAny::from_multibase(mb),
                                Ok(layr0_core::identity::VerifyingKeyAny::MlDsa65(_))
                            )
                        })
                    })
                })
        })
}

fn grace_until(days: u64) -> Result<Option<u64>, CustodyError> {
    match days {
        0 => Ok(None),
        1..=MAX_KEM_GRACE_DAYS => Ok(Some(now_unix() + days * SECS_PER_DAY)),
        _ => Err(CustodyError::Crypto(format!(
            "the encryption key grace period is at most {MAX_KEM_GRACE_DAYS} days"
        ))),
    }
}

/// Where a change is staged in `state_dir`, if one is.
pub(super) fn pending_path(state_dir: &Path) -> Option<String> {
    let dir = state_dir.join(PENDING_DIR);
    dir.exists().then(|| dir.display().to_string())
}

/// The change staged in `state_dir`, if any. Takes no lock: `pending/` appears in one rename and
/// is not modified after that, except for the commit marker.
pub fn staged_change(state_dir: &Path) -> Result<Option<StagedChange>, CustodyError> {
    let dir = state_dir.join(PENDING_DIR);
    if !dir.exists() {
        return Ok(None);
    }
    let record = CustodyIdentity::read_public_record(&dir)?;
    describe(record).map(Some)
}

fn describe(record: PublicIdentityRecord) -> Result<StagedChange, CustodyError> {
    let marker = record.staged.as_ref().ok_or_else(|| {
        CustodyError::Codec("pending/identity.cbor does not describe a staged change".into())
    })?;
    let last = record.did_jsonl.lines().rfind(|l| !l.trim().is_empty());
    let last: WebvhLogEntry = serde_json::from_str(last.unwrap_or_default())
        .map_err(|e| CustodyError::Codec(format!("parse staged did.jsonl: {e}")))?;
    let pq_update_keys = record.next_update_key_alg == Some(UpdateKeyAlgorithm::MlDsa65)
        || did_jsonl_uses_pq_update_keys(&record.did_jsonl);
    Ok(StagedChange {
        kind: marker.kind,
        did: record.did,
        version_id: last.version_id,
        kid: record.kid,
        did_jsonl: record.did_jsonl,
        pq_update_keys,
    })
}

impl CustodyIdentity {
    /// Commitments in the latest entry other than the one to our own next update key.
    pub(super) fn recovery_key_hashes(&self) -> Result<Vec<String>, CustodyError> {
        let own = self
            .next_update_identity
            .as_ref()
            .map(NextUpdateKey::next_key_hash)
            .ok_or_else(|| CustodyError::Crypto("no pre-rotated update key available".into()))?;
        Ok(self
            .verified_log
            .latest()
            .next_key_hashes()
            .iter()
            .filter(|hash| **hash != own)
            .cloned()
            .collect())
    }

    /// Whether the log commits to a recovery key.
    pub fn has_recovery_key(&self) -> bool {
        self.recovery_key_hashes().is_ok_and(|h| !h.is_empty())
    }

    /// Stage new keys and the log entry that announces them.
    pub fn stage_rotation(
        &self,
        lock: &StateDirLock,
        opts: &RotateOptions,
        accept_weak_custody: bool,
        allowed_client_uids: &[u32],
    ) -> Result<StagedChange, CustodyError> {
        if !opts.signing && !opts.kem {
            return Err(CustodyError::Crypto("no keys selected to rotate".into()));
        }
        let grace_until = grace_until(opts.kem_grace_days)?;
        if let Some(path) = pending_path(&self.state_dir) {
            return Err(CustodyError::ChangePending { path });
        }

        let new_signer = opts
            .signing
            .then(|| {
                generate_mldsa65_for_platform(&platform_options(
                    accept_weak_custody,
                    allowed_client_uids,
                ))
            })
            .transpose()?;
        let (level, signer) = match &new_signer {
            Some((level, signer)) => (*level, signer),
            None => (self.custody_level, &self.mldsa65),
        };
        let new_kem = opts.kem.then(generate_kem).transpose()?;
        let (x25519, mlkem768, mlkem768_pub) = match &new_kem {
            Some((x, dk, ek)) => (x, dk, ek),
            None => (&self.x25519, &self.mlkem768, &self.mlkem768_pub),
        };
        let previous_kem = self.previous_kem_after(opts.kem.then_some(grace_until).flatten())?;

        let alias = self.legacy_ed25519.as_ref().map(|legacy| {
            let sig = legacy.sign(&alias_proof_message(&self.did));
            (
                legacy.to_did_key(),
                BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes()),
            )
        });
        let state = build_v2_did_document_from_pubkeys_with_mlkem(
            &self.did,
            signer.public_key(),
            x25519.public_key().as_bytes(),
            Some(mlkem768_pub),
            alias.as_ref().map(|(did, _)| did.as_str()),
            alias
                .as_ref()
                .map(|(did, sig)| (did.as_str(), sig.as_str())),
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );
        let (entries, _, next_update) = self.build_state_update_with_recovery(
            state,
            &next_strict_version_time(&self.entries),
            opts.recovery_key_hash.as_deref(),
            opts.pq_update_keys,
            opts.drop_recovery_key,
        )?;
        let account = self.active_keychain_account();
        stage(
            lock,
            IdentityParts {
                requested_level: level,
                mldsa65: signer,
                x25519,
                mlkem768,
                mlkem768_pub,
                previous_kem: &previous_kem,
                next_update_identity: Some(&next_update),
                entries: &entries,
                ..self.parts(account.as_deref())
            },
            ChangeKind::Rotate,
            accept_weak_custody,
        )
    }

    /// Stage the entry that deactivates this DID for good.
    pub fn stage_revocation(&self, lock: &StateDirLock) -> Result<StagedChange, CustodyError> {
        if let Some(path) = pending_path(&self.state_dir) {
            return Err(CustodyError::ChangePending { path });
        }
        let update_key = self
            .next_update_identity
            .as_ref()
            .ok_or_else(|| CustodyError::Crypto("no pre-rotated update key available".into()))?;
        let last = self
            .entries
            .last()
            .ok_or_else(|| CustodyError::Crypto("empty did:webvh log".into()))?;
        let version_time = next_strict_version_time(&self.entries);
        let entry = create_deactivation_entry(
            &last.version_id,
            &last.state,
            update_key.to_prerotated()?,
            &version_time,
        )
        .map_err(|e| CustodyError::Crypto(format!("create deactivation entry: {e}")))?;
        let mut entries = self.entries.clone();
        entries.push(entry);
        if entries.len() > MAX_DID_LOG_ENTRIES {
            return Err(CustodyError::Crypto(format!(
                "deactivation did.jsonl ({} entries) exceeds hard {MAX_DID_LOG_ENTRIES} entry limit",
                entries.len()
            )));
        }
        let did_jsonl = verified_jsonl(&self.did, &entries, &version_time)?;
        if did_jsonl.len() > MAX_DID_LOG_BYTES {
            return Err(CustodyError::Crypto(format!(
                "deactivation did.jsonl ({} bytes) exceeds hard {MAX_DID_LOG_BYTES} byte limit",
                did_jsonl.len()
            )));
        }

        let record = PublicIdentityRecord {
            did_jsonl,
            keychain_account: None,
            revoked: true,
            staged: Some(StagedMarker {
                kind: ChangeKind::Revoke,
                supersedes_account: self.active_keychain_account(),
            }),
            next_update_key_alg: None,
            ..Self::read_public_record(&self.state_dir)?
        };
        let dir = new_pending_dir(lock)?;
        write_public_record(&dir, &record)?;
        publish_pending_dir(lock)?;
        describe(record)
    }

    fn previous_kem_after(
        &self,
        keep_current_until: Option<u64>,
    ) -> Result<Vec<PreviousKem>, CustodyError> {
        let now = now_unix();
        let mut kept = self
            .previous_kem
            .iter()
            .filter(|k| k.expires_at > now)
            .map(PreviousKem::to_persisted)
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(expires_at) = keep_current_until {
            kept.push(PersistedPreviousKem {
                x25519_priv_b64: self.x25519.private_key_base64(),
                mlkem768_dk_b64: encode_mlkem768_dk(&self.mlkem768)?,
                expires_at,
            });
        }
        // Oldest first.
        kept.drain(..kept.len().saturating_sub(MAX_PREVIOUS_KEM));
        kept.iter().map(PreviousKem::from_persisted).collect()
    }

    /// Erase the private keys from memory. Every later signature or decryption fails.
    pub(crate) fn destroy_keys(&mut self) -> Result<(), CustodyError> {
        self.mldsa65 = MlDsa65CustodySigner::Destroyed(self.mldsa65.public_key().clone());
        self.previous_kem.clear();
        self.legacy_ed25519 = None;
        self.next_update_identity = None;
        // Nothing was ever encrypted to these, so they open nothing. The step that can fail is
        // last. Without the old X25519 key, the old ML-KEM key alone opens nothing either.
        self.x25519 = IdentityKeypair::generate();
        self.mlkem768 = generate_kem()?.1;
        Ok(())
    }
}

/// Stage fresh keys for `opts.did`, authorized by its offline recovery key. Works in an empty
/// state directory, and replaces a change that was staged before.
pub fn stage_recovery(
    lock: &StateDirLock,
    opts: RecoverOptions<'_>,
) -> Result<StagedChange, CustodyError> {
    let state_dir = lock.state_dir();
    let grace_until = grace_until(opts.kem_grace_days)?;
    let local = match CustodyIdentity::read_public_record(state_dir) {
        Ok(record) if record.did != opts.did => {
            return Err(CustodyError::Crypto(format!(
                "{} holds a different identity ({}); recover into another --state-dir",
                state_dir.display(),
                record.did
            )));
        }
        Ok(record) if record.revoked => return Err(CustodyError::Revoked { did: record.did }),
        Ok(record) => Some(record),
        Err(CustodyError::NotInitialized { .. }) => None,
        Err(e) => return Err(e),
    };
    // A revocation past this point has begun to erase the keys, and is only ever completed.
    let committing = state_dir.join(PENDING_DIR).join(COMMIT_MARKER).exists();
    if committing && staged_change(state_dir)?.is_some_and(|s| s.kind == ChangeKind::Revoke) {
        return Err(CustodyError::Revoked {
            did: opts.did.to_string(),
        });
    }
    let base = verify_did_log(opts.did, opts.base_did_jsonl, None, Utc::now().timestamp())
        .map_err(|e| CustodyError::Crypto(format!("verify the log to recover: {e}")))?;
    if base.is_deactivated() {
        return Err(CustodyError::Revoked {
            did: opts.did.to_string(),
        });
    }
    if base.uses_pq_update_keys() && opts.recovery_key.algorithm() != UpdateKeyAlgorithm::MlDsa65 {
        return Err(CustodyError::Crypto(
            "this DID uses ML-DSA-65 update keys and cannot be recovered with an Ed25519 recovery key"
                .into(),
        ));
    }
    let hash = opts.recovery_key.next_key_hash();
    if !base.latest().next_key_hashes().contains(&hash) {
        return Err(CustodyError::Crypto(format!(
            "entry {} of the DID log does not commit to this recovery key. Either a newer \
             recovery key replaced it, or whoever holds the update key removed it, and then \
             this DID cannot be recovered",
            base.latest_version_num()
        )));
    }

    // The old keys are only of use for mail that is on its way, so failing to read them is no
    // reason to stop.
    let previous_kem = match (&local, grace_until) {
        (Some(_), Some(until)) => CustodyIdentity::load_from(
            lock,
            state_dir,
            opts.accept_weak_custody,
            opts.allowed_client_uids,
        )
        .and_then(|old| old.previous_kem_after(Some(until)))
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "cannot keep the previous encryption keys");
            Vec::new()
        }),
        _ => Vec::new(),
    };

    let (level, signer) = generate_mldsa65_for_platform(&platform_options(
        opts.accept_weak_custody,
        opts.allowed_client_uids,
    ))?;
    let (x25519, mlkem768, mlkem768_pub) = generate_kem()?;
    let local_committed_pq = local
        .as_ref()
        .is_some_and(|r| r.next_update_key_alg == Some(UpdateKeyAlgorithm::MlDsa65));
    let effective_next_alg = if base.uses_pq_update_keys()
        || opts.recovery_key.algorithm() == UpdateKeyAlgorithm::MlDsa65
        || opts.next_update_key_alg == UpdateKeyAlgorithm::MlDsa65
        || local_committed_pq
    {
        UpdateKeyAlgorithm::MlDsa65
    } else {
        UpdateKeyAlgorithm::Ed25519
    };
    let next_update = NextUpdateKey::generate(effective_next_alg)?;
    // No legacy Ed25519 alias: that key was on the same host as the keys being replaced.
    let state = build_v2_did_document_from_pubkeys_with_mlkem(
        opts.did,
        signer.public_key(),
        x25519.public_key().as_bytes(),
        Some(&mlkem768_pub),
        None,
        None,
        AgentCard::DEFAULT_WIRE_VERSIONS,
    );
    let mut entries = base.raw_entries().to_vec();
    let version_time = next_strict_version_time(&entries);
    let entry = create_update_entry_with_hashes(
        base.latest_version_id(),
        &state,
        opts.recovery_key,
        &[
            next_update.next_key_hash(),
            validated_key_hash(opts.next_recovery_key_hash)?,
        ],
        &version_time,
    )
    .map_err(|e| CustodyError::Crypto(format!("create recovery entry: {e}")))?;
    entries.push(entry);
    if entries.len() > MAX_DID_LOG_ENTRIES {
        return Err(CustodyError::Crypto(format!(
            "recovery did.jsonl ({} entries) exceeds hard {MAX_DID_LOG_ENTRIES} entry limit",
            entries.len()
        )));
    }
    let recovered_jsonl = verified_jsonl(opts.did, &entries, &version_time)?;
    if recovered_jsonl.len() > MAX_DID_LOG_BYTES {
        return Err(CustodyError::Crypto(format!(
            "recovery did.jsonl ({} bytes) exceeds hard {MAX_DID_LOG_BYTES} byte limit",
            recovered_jsonl.len()
        )));
    }

    let created_at = entries[0].version_time.clone();
    let replaced_account = local.as_ref().and_then(|r| {
        resolved_keychain_account(r.custody_level, &r.did, r.keychain_account.as_deref())
    });
    discard_pending(lock)?;
    stage(
        lock,
        IdentityParts {
            state_dir,
            did: opts.did,
            requested_level: level,
            mldsa65: &signer,
            x25519: &x25519,
            mlkem768: &mlkem768,
            mlkem768_pub: &mlkem768_pub,
            previous_kem: &previous_kem,
            legacy_ed25519: None,
            next_update_identity: Some(&next_update),
            entries: &entries,
            created_at: &created_at,
            existing_keychain_account: replaced_account.as_deref(),
            staged: None,
        },
        ChangeKind::Recover,
        opts.accept_weak_custody,
    )
}

/// Make the staged change the active identity. `version_id` must name it, so that a caller can
/// never commit a change other than the one it published.
///
/// Returns the new identity, or `None` if the change was a revocation.
pub fn commit_staged(
    lock: &StateDirLock,
    version_id: &str,
    accept_weak_custody: bool,
    allowed_client_uids: &[u32],
) -> Result<Option<CustodyIdentity>, CustodyError> {
    let dir = lock.state_dir().join(PENDING_DIR);
    let staged = staged_change(lock.state_dir())?
        .ok_or_else(|| CustodyError::Crypto("no identity change is staged".into()))?;
    if staged.version_id != version_id {
        return Err(CustodyError::Crypto(format!(
            "the staged change is {}, not {version_id}",
            staged.version_id
        )));
    }
    if staged.kind != ChangeKind::Revoke {
        match CustodyIdentity::read_public_record(lock.state_dir()) {
            Ok(active) if active.revoked => {
                return Err(CustodyError::Revoked { did: active.did });
            }
            Ok(_) | Err(CustodyError::NotInitialized { .. }) => {}
            Err(e) => return Err(e),
        }
        // Before anything is replaced, prove that the staged keys can be loaded and match the log.
        CustodyIdentity::load_from(lock, &dir, accept_weak_custody, allowed_client_uids)?;
    }
    atomic_write_bytes(&dir.join(COMMIT_MARKER), b"", 0o600)?;
    promote(lock)?;
    if staged.kind == ChangeKind::Revoke {
        return Ok(None);
    }
    CustodyIdentity::load(lock, accept_weak_custody, allowed_client_uids).map(Some)
}

/// Repeat a commit that was cut short, and erase what an interrupted change left behind.
pub(super) fn finish_interrupted_commit(lock: &StateDirLock) -> Result<(), CustodyError> {
    let state_dir = lock.state_dir();
    if state_dir.join(PENDING_DIR).join(COMMIT_MARKER).exists() {
        promote(lock)?;
    }
    for leftover in [PENDING_NEW_DIR, PENDING_OLD_DIR] {
        erase_change_dir(state_dir, &state_dir.join(leftover))?;
    }
    Ok(())
}

/// Copy `pending/` over the active identity. Safe to repeat.
fn promote(lock: &StateDirLock) -> Result<(), CustodyError> {
    let state_dir = lock.state_dir();
    let dir = state_dir.join(PENDING_DIR);
    let mut record = CustodyIdentity::read_public_record(&dir)?;
    let marker = record
        .staged
        .take()
        .ok_or_else(|| CustodyError::Codec("pending/identity.cbor has no marker".into()))?;

    let keys_path = state_dir.join("keys.cbor");
    let superseded = marker
        .supersedes_account
        .filter(|a| record.keychain_account.as_ref() != Some(a));
    if record.revoked {
        // Keys first: the record must not say "revoked" while they can still be there. Try both
        // places before giving up. `pending/` stays until all of this has worked.
        let file = erase_file(&keys_path);
        let item = superseded.as_deref().map_or(Ok(()), delete_keychain_item);
        file.and(item)?;
        write_public_record(state_dir, &record)?;
        return retire_pending(state_dir);
    }
    let keys_in_file = record.keychain_account.is_none();
    if keys_in_file {
        let staged_keys = dir.join("keys.cbor");
        let bytes = Zeroizing::new(
            fs::read(&staged_keys)
                .map_err(|e| CustodyError::Io(format!("read {}: {e}", staged_keys.display())))?,
        );
        atomic_write_bytes(&keys_path, &bytes, 0o600)?;
    }
    write_public_record(state_dir, &record)?;
    if !keys_in_file {
        erase_file(&keys_path)?;
    }
    if let Some(account) = superseded {
        if let Err(e) = delete_keychain_item(&account) {
            tracing::warn!(error = %e, "failed to delete the replaced Keychain item");
        }
    }
    retire_pending(state_dir)
}

/// Drop a staged change without committing it.
pub(super) fn discard_pending(lock: &StateDirLock) -> Result<(), CustodyError> {
    if pending_path(lock.state_dir()).is_some() {
        retire_pending(lock.state_dir())?;
    }
    Ok(())
}

/// Rename first, so that a half-erased directory can never be taken for a staged change.
fn retire_pending(state_dir: &Path) -> Result<(), CustodyError> {
    let old = state_dir.join(PENDING_OLD_DIR);
    erase_change_dir(state_dir, &old)?;
    rename_synced(state_dir, &state_dir.join(PENDING_DIR), &old)?;
    erase_change_dir(state_dir, &old)
}

fn erase_change_dir(state_dir: &Path, dir: &Path) -> Result<(), CustodyError> {
    if !dir.exists() {
        return Ok(());
    }
    // The keys may be the active ones by now.
    let account = |dir: &Path| {
        CustodyIdentity::read_public_record(dir)
            .ok()
            .and_then(|r| r.keychain_account)
    };
    if let Some(unused) = account(dir).filter(|a| account(state_dir).as_ref() != Some(a)) {
        if let Err(e) = delete_keychain_item(&unused) {
            tracing::warn!(error = %e, "failed to delete an unused Keychain item");
        }
    }
    erase_file(&dir.join("keys.cbor"))?;
    fs::remove_dir_all(dir).map_err(|e| CustodyError::Io(format!("remove {}: {e}", dir.display())))
}

/// Overwrite a key file and delete it. The overwrite is best effort: copy-on-write filesystems
/// and flash storage may keep the old blocks. A symbolic link is deleted and not followed.
fn erase_file(path: &Path) -> Result<(), CustodyError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CustodyError::Io(format!("stat {}: {e}", path.display()))),
    };
    if meta.is_file() {
        if let Err(e) = overwrite_with_zeros(path, meta.len()) {
            tracing::warn!(path = %path.display(), error = %e, "failed to overwrite a key file");
        }
    }
    fs::remove_file(path).map_err(|e| CustodyError::Io(format!("remove {}: {e}", path.display())))
}

fn overwrite_with_zeros(path: &Path, len: u64) -> std::io::Result<()> {
    const ZEROS: [u8; 4096] = [0; 4096];
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut left = len;
    while left > 0 {
        let chunk = left.min(ZEROS.len() as u64);
        file.write_all(&ZEROS[..chunk as usize])?;
        left -= chunk;
    }
    file.sync_all()
}

fn delete_keychain_item(account: &str) -> Result<(), CustodyError> {
    #[cfg(target_os = "macos")]
    return macos::keychain_delete(account);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        Ok(())
    }
}

fn stage(
    lock: &StateDirLock,
    parts: IdentityParts<'_>,
    kind: ChangeKind,
    accept_weak_custody: bool,
) -> Result<StagedChange, CustodyError> {
    let marker = StagedMarker {
        kind,
        supersedes_account: parts.existing_keychain_account.map(str::to_string),
    };
    let dir = new_pending_dir(lock)?;
    persist_parts(
        lock,
        &IdentityParts {
            state_dir: &dir,
            // The active item stays until the commit.
            existing_keychain_account: None,
            staged: Some(&marker),
            ..parts
        },
        accept_weak_custody,
    )?;
    let record = CustodyIdentity::read_public_record(&dir)?;
    publish_pending_dir(lock)?;
    describe(record)
}

fn new_pending_dir(lock: &StateDirLock) -> Result<PathBuf, CustodyError> {
    let dir = lock.state_dir().join(PENDING_NEW_DIR);
    erase_change_dir(lock.state_dir(), &dir)?;
    linux::enforce_dir_permissions(&dir)?;
    Ok(dir)
}

fn publish_pending_dir(lock: &StateDirLock) -> Result<(), CustodyError> {
    let state_dir = lock.state_dir();
    rename_synced(
        state_dir,
        &state_dir.join(PENDING_NEW_DIR),
        &state_dir.join(PENDING_DIR),
    )
}

fn rename_synced(parent: &Path, from: &Path, to: &Path) -> Result<(), CustodyError> {
    fs::rename(from, to)
        .and_then(|()| File::open(parent)?.sync_all())
        .map_err(|e| {
            CustodyError::Io(format!(
                "rename {} -> {}: {e}",
                from.display(),
                to.display()
            ))
        })
}

fn write_public_record(dir: &Path, record: &PublicIdentityRecord) -> Result<(), CustodyError> {
    let mut cbor = Vec::new();
    ciborium::into_writer(record, &mut cbor)
        .map_err(|e| CustodyError::Codec(format!("encode identity.cbor: {e}")))?;
    atomic_write_bytes(&dir.join("identity.cbor"), &cbor, 0o644)?;
    atomic_write_bytes(&dir.join("did.jsonl"), record.did_jsonl.as_bytes(), 0o644)
}

fn verified_jsonl(
    did: &str,
    entries: &[WebvhLogEntry],
    version_time: &str,
) -> Result<String, CustodyError> {
    let jsonl = serialize_did_jsonl(entries)
        .map_err(|e| CustodyError::Codec(format!("serialize did.jsonl: {e}")))?;
    let ts = parse_utc_iso8601(version_time)
        .map_err(|e| CustodyError::Crypto(format!("parse versionTime: {e}")))?;
    verify_did_log(did, &jsonl, None, ts)
        .map_err(|e| CustodyError::Crypto(format!("verify updated did.jsonl: {e}")))?;
    Ok(jsonl)
}

type Kem = (
    IdentityKeypair,
    MlKem768DecapsulationKey,
    [u8; ML_KEM_768_EK_LEN],
);

fn generate_kem() -> Result<Kem, CustodyError> {
    let (dk, ek) = MlKem768DecapsulationKey::generate()
        .map_err(|e| CustodyError::Crypto(format!("ML-KEM-768 keygen: {e}")))?;
    Ok((IdentityKeypair::generate(), dk, ek))
}

fn platform_options(accept_weak_custody: bool, allowed_client_uids: &[u32]) -> InitIdentityOptions {
    InitIdentityOptions {
        host: String::new(),
        path_segments: Vec::new(),
        with_legacy_ed25519: false,
        accept_weak_custody,
        force: true,
        allowed_client_uids: allowed_client_uids.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_core::crypto::sealed::{SealedEnvelopeV1, SealedRecipient};
    use tempfile::TempDir;

    const FULL: RotateOptions = RotateOptions {
        signing: true,
        kem: true,
        kem_grace_days: 1,
        recovery_key_hash: None,
        pq_update_keys: false,
        drop_recovery_key: false,
    };

    struct Home {
        dir: TempDir,
        lock: StateDirLock,
    }

    impl Home {
        fn new() -> (Self, CustodyIdentity) {
            std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
            let dir = TempDir::new().unwrap();
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            let opts = InitIdentityOptions {
                host: "example.com".into(),
                path_segments: vec!["agents".into(), "a".into()],
                with_legacy_ed25519: true,
                ..platform_options(true, &[])
            };
            let id = CustodyIdentity::create_and_persist(&lock, &opts).unwrap();
            (Self { dir, lock }, id)
        }

        fn new_with_alg(alg: UpdateKeyAlgorithm) -> (Self, CustodyIdentity) {
            std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
            let dir = TempDir::new().unwrap();
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            let opts = InitIdentityOptions {
                host: "example.com".into(),
                path_segments: vec!["agents".into(), "a".into()],
                with_legacy_ed25519: true,
                ..platform_options(true, &[])
            };
            let id =
                CustodyIdentity::create_with_recovery_and_alg(&lock, &opts, None, alg).unwrap();
            (Self { dir, lock }, id)
        }

        fn load(&self) -> Result<CustodyIdentity, CustodyError> {
            CustodyIdentity::load(&self.lock, true, &[])
        }

        fn commit(&self, staged: &StagedChange) -> Option<CustodyIdentity> {
            commit_staged(&self.lock, &staged.version_id, true, &[]).unwrap()
        }

        fn rotate(&self, id: &CustodyIdentity, opts: &RotateOptions) -> CustodyIdentity {
            let staged = id.stage_rotation(&self.lock, opts, true, &[]).unwrap();
            self.commit(&staged).unwrap()
        }

        fn files(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(self.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    fn seal(to: &CustodyIdentity) -> SealedEnvelopeV1 {
        let recipient = SealedRecipient {
            did: to.did(),
            x25519_pk: &to.x25519_public_bytes(),
            mlkem768_pk: &to.mlkem768_public_bytes(),
        };
        let sender = MlDsa65KeyPair::generate().unwrap();
        layr0_core::crypto::sealed::seal_envelope(
            "did:webvh:x:example.com",
            &sender,
            recipient,
            b"mail",
            now_unix(),
            3600,
        )
        .unwrap()
    }

    #[test]
    fn replaced_encryption_keys_work_until_their_grace_period_ends() {
        let (home, first) = Home::new();
        let mail = seal(&first);
        let mut id = home.rotate(&first, &FULL);
        // A rotation of the signing key only keeps them too.
        let sign_only = RotateOptions { kem: false, ..FULL };
        id = home.rotate(&id, &sign_only);
        assert_eq!(id.decrypt_verified_sealed_pq_v1(&mail).unwrap(), b"mail");
        assert!(!id.has_expired_kem());

        id.previous_kem[0].expires_at = now_unix();
        assert!(id.decrypt_verified_sealed_pq_v1(&mail).is_err());
        let secret = id.previous_kem[0].x25519.private_key_base64();
        let on_disk = |secret: &str| {
            let keys = fs::read(home.dir.path().join("keys.cbor")).unwrap();
            keys.windows(secret.len()).any(|w| w == secret.as_bytes())
        };
        assert!(on_disk(&secret));
        id.erase_expired_kem(&home.lock, true).unwrap();
        assert!(!on_disk(&secret));
        assert!(home.load().unwrap().previous_kem.is_empty());

        // No grace period, no copy.
        let mail = seal(&id);
        let none = RotateOptions {
            kem_grace_days: 0,
            ..FULL
        };
        let id = home.rotate(&id, &none);
        assert!(id.previous_kem.is_empty());
        assert!(id.decrypt_verified_sealed_pq_v1(&mail).is_err());
    }

    #[test]
    fn invalid_rotations_are_refused() {
        let (home, id) = Home::new();
        let refuse = |opts: RotateOptions| {
            assert!(id.stage_rotation(&home.lock, &opts, true, &[]).is_err());
            assert!(!home.dir.path().join(PENDING_DIR).exists());
        };
        refuse(RotateOptions {
            signing: false,
            kem: false,
            ..FULL
        });
        refuse(RotateOptions {
            kem_grace_days: MAX_KEM_GRACE_DAYS + 1,
            ..FULL
        });
        refuse(RotateOptions {
            recovery_key_hash: Some("nonsense".into()),
            ..FULL
        });
    }

    #[test]
    fn a_staged_change_blocks_every_other_change() {
        let (home, mut id) = Home::new();
        let staged = id.stage_rotation(&home.lock, &FULL, true, &[]).unwrap();
        assert!(matches!(
            id.stage_rotation(&home.lock, &FULL, true, &[]),
            Err(CustodyError::ChangePending { .. })
        ));
        assert!(matches!(
            id.stage_revocation(&home.lock),
            Err(CustodyError::ChangePending { .. })
        ));
        assert!(id.rotate_mldsa65(&home.lock, true, &[]).is_err());
        assert!(commit_staged(&home.lock, "2-other", true, &[]).is_err());
        assert_eq!(home.load().unwrap().key_id(), id.key_id());
        assert_eq!(
            home.commit(&staged).unwrap().key_id().to_base58(),
            staged.kid
        );
    }

    /// The process dies at each point of a commit. The next start has either the old identity,
    /// with the change still staged, or the new one.
    #[test]
    fn an_interrupted_commit_is_finished_at_the_next_start() {
        for died_after in 0..=3 {
            let (home, id) = Home::new();
            let clean = home.files();
            let staged = id.stage_rotation(&home.lock, &FULL, true, &[]).unwrap();
            let (dir, pending) = (home.dir.path(), home.dir.path().join(PENDING_DIR));
            if died_after >= 1 {
                fs::write(pending.join(COMMIT_MARKER), b"").unwrap();
            }
            if died_after >= 2 {
                fs::copy(pending.join("keys.cbor"), dir.join("keys.cbor")).unwrap();
            }
            if died_after >= 3 {
                fs::copy(pending.join("identity.cbor"), dir.join("identity.cbor")).unwrap();
            }
            // Something that was cut short while it was written.
            fs::create_dir(dir.join(PENDING_NEW_DIR)).unwrap();
            fs::write(dir.join(PENDING_NEW_DIR).join("keys.cbor"), b"partial").unwrap();

            let loaded = home.load().unwrap();
            if died_after == 0 {
                assert_eq!(loaded.key_id(), id.key_id());
                assert_eq!(staged_change(dir).unwrap(), Some(staged));
                continue;
            }
            assert_eq!(loaded.key_id().to_base58(), staged.kid);
            assert_eq!(loaded.did_jsonl().unwrap(), staged.did_jsonl);
            assert_eq!(home.files(), clean, "died after step {died_after}");
        }
    }

    #[test]
    fn a_revoked_identity_keeps_no_key() {
        let (home, mut id) = Home::new();
        let mail = seal(&id);
        let staged = id.stage_revocation(&home.lock).unwrap();
        assert!(home.commit(&staged).is_none());
        assert!(!home.dir.path().join("keys.cbor").exists());
        assert!(matches!(home.load(), Err(CustodyError::Revoked { .. })));

        id.destroy_keys().unwrap();
        assert!(id.decrypt_verified_sealed_pq_v1(&mail).is_err());
        let to = seal(&id);
        let recipient = SealedRecipient {
            did: &to.recipient_did,
            x25519_pk: &id.x25519_public_bytes(),
            mlkem768_pk: &id.mlkem768_public_bytes(),
        };
        assert!(id
            .seal_pq_v1_envelope(recipient, b"no", now_unix(), 60)
            .is_err());
        assert!(id.stage_rotation(&home.lock, &FULL, true, &[]).is_err());
    }

    /// The process dies at each point of a revocation, or an older order of the steps left the
    /// record revoked and the keys in place. Committing again erases them.
    #[test]
    fn an_interrupted_revocation_still_erases_the_keys() {
        for (keys_left, record_written) in
            [(true, false), (false, false), (false, true), (true, true)]
        {
            for restart in [false, true] {
                let (home, id) = Home::new();
                let mut clean = home.files();
                clean.retain(|name| name != "keys.cbor");
                let staged = id.stage_revocation(&home.lock).unwrap();
                let (dir, pending) = (home.dir.path(), home.dir.path().join(PENDING_DIR));
                fs::write(pending.join(COMMIT_MARKER), b"").unwrap();
                if !keys_left {
                    fs::remove_file(dir.join("keys.cbor")).unwrap();
                }
                if record_written {
                    fs::copy(pending.join("identity.cbor"), dir.join("identity.cbor")).unwrap();
                }
                if restart {
                    assert!(matches!(home.load(), Err(CustodyError::Revoked { .. })));
                } else {
                    assert!(home.commit(&staged).is_none());
                }
                assert_eq!(home.files(), clean);
                assert!(CustodyIdentity::read_public_record(dir).unwrap().revoked);
            }
        }
    }

    #[test]
    fn a_revocation_that_cannot_erase_the_keys_stays_unfinished() {
        let (home, id) = Home::new();
        let staged = id.stage_revocation(&home.lock).unwrap();
        // A directory in place of the file makes the deletion fail.
        let keys = home.dir.path().join("keys.cbor");
        fs::remove_file(&keys).unwrap();
        fs::create_dir(&keys).unwrap();
        let commit = || commit_staged(&home.lock, &staged.version_id, true, &[]);
        assert!(commit().is_err());
        let active = || CustodyIdentity::read_public_record(home.dir.path()).unwrap();
        assert!(!active().revoked);
        assert_eq!(
            staged_change(home.dir.path()).unwrap().as_ref(),
            Some(&staged)
        );
        fs::remove_dir(&keys).unwrap();
        assert!(commit().unwrap().is_none());
        assert!(active().revoked);
        assert_eq!(staged_change(home.dir.path()).unwrap(), None);
    }

    #[test]
    fn a_revoked_state_directory_cannot_be_recovered() {
        let (home, id) = Home::new();
        let key = RecoveryKeyFile::generate(Some(id.did()));
        let with_key = RotateOptions {
            recovery_key_hash: Some(key.next_key_hash.clone()),
            ..FULL
        };
        let id = home.rotate(&id, &with_key);
        // Revoked with --offline: the published log still ends here.
        let (did, log) = (id.did().to_string(), id.did_jsonl().unwrap());
        let next = RecoveryKeyFile::generate(None);
        let recover = || {
            let opts = RecoverOptions {
                did: &did,
                base_did_jsonl: &log,
                recovery_key: key.key().unwrap(),
                next_recovery_key_hash: &next.next_key_hash,
                next_update_key_alg: DEFAULT_INIT_UPDATE_KEY_ALG,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            };
            stage_recovery(&home.lock, opts)
        };
        let recovery = recover().unwrap();
        discard_pending(&home.lock).unwrap();

        let staged = id.stage_revocation(&home.lock).unwrap();
        let marker = home.dir.path().join(PENDING_DIR).join(COMMIT_MARKER);
        fs::write(marker, b"").unwrap();
        assert!(matches!(recover(), Err(CustodyError::Revoked { .. })));
        assert!(home.commit(&staged).is_none());
        assert!(matches!(recover(), Err(CustodyError::Revoked { .. })));
        assert_eq!(staged_change(home.dir.path()).unwrap(), None);

        // Nor can a change that was staged some other way replace the revoked record.
        let revoked = fs::read(home.dir.path().join("identity.cbor")).unwrap();
        let (other, other_id) = Home::new();
        let change = other_id
            .stage_rotation(&other.lock, &FULL, true, &[])
            .unwrap();
        fs::write(other.dir.path().join("identity.cbor"), revoked).unwrap();
        assert!(matches!(
            commit_staged(&other.lock, &change.version_id, true, &[]),
            Err(CustodyError::Revoked { .. })
        ));
        assert_eq!(recovery.kind, ChangeKind::Recover);
    }

    #[test]
    fn only_the_newest_replaced_encryption_keys_are_kept() {
        let (home, mut id) = Home::new();
        let kem_only = RotateOptions {
            signing: false,
            ..FULL
        };
        let mut mail = Vec::new();
        for _ in 0..MAX_PREVIOUS_KEM + 3 {
            mail.push(seal(&id));
            id = home.rotate(&id, &kem_only);
        }
        let id = home.load().unwrap();
        assert_eq!(id.previous_kem.len(), MAX_PREVIOUS_KEM);
        for (i, mail) in mail.iter().enumerate() {
            assert_eq!(
                id.decrypt_verified_sealed_pq_v1(mail).is_ok(),
                i >= 3,
                "{i}"
            );
        }
        // A Secure Enclave key blob takes the place of the 32-byte seed. It has about 2.2 KiB
        // before Base64; allow for twice that.
        let bundle = fs::metadata(home.dir.path().join("keys.cbor"))
            .unwrap()
            .len() as usize;
        assert!(bundle + 6 * 1024 < MAX_KEYCHAIN_BLOB_LEN, "{bundle}");
    }

    /// Records from before `keychain_account` existed name no Keychain item.
    #[test]
    fn an_unnamed_keychain_item_is_superseded_by_every_change() {
        let supersedes = |home: &Home| {
            let pending = home.dir.path().join(PENDING_DIR);
            let record = CustodyIdentity::read_public_record(&pending).unwrap();
            discard_pending(&home.lock).unwrap();
            record.staged.unwrap().supersedes_account
        };
        for level in [CustodyLevel::Keychain, CustodyLevel::SecureEnclave] {
            let (home, id) = Home::new();
            let key = RecoveryKeyFile::generate(None);
            let with_key = RotateOptions {
                recovery_key_hash: Some(key.next_key_hash.clone()),
                ..FULL
            };
            let mut id = home.rotate(&id, &with_key);
            id.stage_revocation(&home.lock).unwrap();
            assert_eq!(supersedes(&home), None);

            id.custody_level = level;
            let item = Some(format!("bundle:{}", id.did()));
            id.stage_revocation(&home.lock).unwrap();
            assert_eq!(supersedes(&home), item);
            // The new signing key gets weak custody in this test.
            id.stage_rotation(&home.lock, &FULL, true, &[]).unwrap();
            assert_eq!(supersedes(&home), item);
            assert_eq!(
                id.parts(id.active_keychain_account().as_deref())
                    .existing_keychain_account,
                item.as_deref()
            );

            let mut record = CustodyIdentity::read_public_record(home.dir.path()).unwrap();
            record.custody_level = level;
            write_public_record(home.dir.path(), &record).unwrap();
            let next_rec = RecoveryKeyFile::generate(None);
            let opts = RecoverOptions {
                did: &record.did,
                base_did_jsonl: &record.did_jsonl,
                recovery_key: key.key().unwrap(),
                next_recovery_key_hash: &next_rec.next_key_hash,
                next_update_key_alg: DEFAULT_INIT_UPDATE_KEY_ALG,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            };
            stage_recovery(&home.lock, opts).unwrap();
            assert_eq!(supersedes(&home), item);
        }
        let named = |level| resolved_keychain_account(level, "did", Some("named"));
        assert_eq!(named(CustodyLevel::Keychain).as_deref(), Some("named"));
    }

    #[test]
    fn erasing_a_key_file_does_not_follow_a_link() {
        let dir = TempDir::new().unwrap();
        let (target, link) = (dir.path().join("target"), dir.path().join("link"));
        fs::write(&target, vec![7u8; 10_000]).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        erase_file(&link).unwrap();
        assert!(fs::symlink_metadata(&link).is_err());
        assert_eq!(fs::read(&target).unwrap(), vec![7u8; 10_000]);

        // The overwrite reaches the end of the file: a second name shows what is left.
        let second = dir.path().join("second");
        fs::hard_link(&target, &second).unwrap();
        erase_file(&target).unwrap();
        assert_eq!(fs::read(&second).unwrap(), vec![0u8; 10_000]);
        erase_file(&target).unwrap();
    }

    #[test]
    fn recovery_files_are_checked() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("key");
        let key = RecoveryKeyFile::generate(Some("did:webvh:x:example.com"));
        key.write_new(&path).unwrap();
        assert!(key.write_new(&path).is_err());
        assert_eq!(
            RecoveryKeyFile::read(&path).unwrap().next_key_hash,
            key.next_key_hash
        );
        let other = RecoveryKeyFile::generate(None);
        let raw = fs::read_to_string(&path).unwrap();
        fs::write(&path, raw.replace(&key.next_key_hash, &other.next_key_hash)).unwrap();
        let error = RecoveryKeyFile::read(&path).err().unwrap().to_string();
        assert!(!error.contains(key.seed_b64().unwrap()));
    }

    #[test]
    fn mldsa65_update_key_bundle_with_max_previous_kem_fits_under_keychain_limit() {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let opts = InitIdentityOptions {
            host: "example.com".into(),
            path_segments: vec!["agents".into(), "pq-size".into()],
            with_legacy_ed25519: true,
            ..platform_options(true, &[])
        };
        let mut id = CustodyIdentity::create_with_recovery_and_alg(
            &lock,
            &opts,
            None,
            UpdateKeyAlgorithm::MlDsa65,
        )
        .unwrap();
        assert!(id.uses_pq_update_keys());
        assert!(id.verified_log().uses_pq_update_keys());

        let kem_only = RotateOptions {
            signing: false,
            kem: true,
            kem_grace_days: 7,
            recovery_key_hash: None,
            pq_update_keys: false, // must stay on ML-DSA-65 automatically
            drop_recovery_key: false,
        };
        for _ in 0..MAX_PREVIOUS_KEM + 2 {
            let staged = id.stage_rotation(&lock, &kem_only, true, &[]).unwrap();
            id = commit_staged(&lock, &staged.version_id, true, &[])
                .unwrap()
                .unwrap();
            assert!(id.verified_log().uses_pq_update_keys());
            assert_eq!(
                id.next_update_key_algorithm(),
                Some(UpdateKeyAlgorithm::MlDsa65)
            );
        }
        let loaded = CustodyIdentity::load(&lock, true, &[]).unwrap();
        assert_eq!(loaded.previous_kem.len(), MAX_PREVIOUS_KEM);
        assert!(loaded.verified_log().uses_pq_update_keys());

        // Stored as 32-byte FIPS 204 seed (NOT 4,032-byte expanded SK), so even with
        // MAX_PREVIOUS_KEM (4) + full 8,192-byte MAX_SE_DATA_REP_LEN base64 expansion
        // (10,924 B), PersistedKeyBundle stays comfortably under 32 KiB.
        let bundle_len = fs::metadata(dir.path().join("keys.cbor")).unwrap().len() as usize;
        const FULL_SE_DATA_REP_B64_MAX_LEN: usize = 8192_usize.div_ceil(3) * 4;
        assert!(
            bundle_len + FULL_SE_DATA_REP_B64_MAX_LEN < MAX_KEYCHAIN_BLOB_LEN,
            "ML-DSA-65 PersistedKeyBundle ({bundle_len} B) + {FULL_SE_DATA_REP_B64_MAX_LEN} B full SE headroom must fit under {MAX_KEYCHAIN_BLOB_LEN} B"
        );
    }

    #[test]
    fn default_init_uses_mldsa65_update_keys_and_rejects_ed25519_downgrade() {
        let (home, id) = Home::new();
        assert!(
            id.verified_log().uses_pq_update_keys(),
            "default CustodyIdentity::create_and_persist must activate ML-DSA-65 update keys"
        );
        assert!(id.uses_pq_update_keys());
        assert_eq!(
            id.next_update_key_algorithm(),
            Some(UpdateKeyAlgorithm::MlDsa65)
        );
        let first_line = id
            .did_jsonl()
            .unwrap()
            .lines()
            .next()
            .expect("genesis line")
            .to_string();
        let genesis: serde_json::Value = serde_json::from_str(&first_line).unwrap();
        assert_eq!(
            genesis["proof"][0]["cryptosuite"],
            layr0_sdk::webvh::DI_CRYPTOSUITE_MLDSA65_JCS_2026
        );

        // Subsequent rotation without --pq-update-keys stays on ML-DSA-65.
        let rotated = home.rotate(&id, &FULL);
        assert!(rotated.verified_log().uses_pq_update_keys());
        assert_eq!(
            rotated.next_update_key_algorithm(),
            Some(UpdateKeyAlgorithm::MlDsa65)
        );

        // Attempting recovery with a legacy Ed25519 recovery key fails closed (no-downgrade).
        let legacy_rec =
            RecoveryKeyFile::generate_for(Some(rotated.did()), UpdateKeyAlgorithm::Ed25519)
                .unwrap();
        let pq_rec = RecoveryKeyFile::generate(Some(rotated.did()));
        let err = stage_recovery(
            &home.lock,
            RecoverOptions {
                did: rotated.did(),
                base_did_jsonl: &rotated.did_jsonl().unwrap(),
                recovery_key: legacy_rec.key().unwrap(),
                next_recovery_key_hash: &pq_rec.next_key_hash,
                next_update_key_alg: UpdateKeyAlgorithm::Ed25519,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            },
        )
        .expect_err("Ed25519 recovery key must be rejected on default ML-DSA-65 log");
        assert!(err.to_string().contains("ML-DSA-65"), "{err}");
    }

    #[test]
    fn default_recovery_key_generate_works_with_create_with_recovery_and_stage_recovery() {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let opts = InitIdentityOptions {
            host: "example.com".into(),
            path_segments: vec!["agents".into(), "default-rec-e2e".into()],
            with_legacy_ed25519: false,
            ..platform_options(true, &[])
        };

        let rec = RecoveryKeyFile::generate(None);
        assert_eq!(rec.algorithm().unwrap(), UpdateKeyAlgorithm::MlDsa65);
        let id =
            CustodyIdentity::create_with_recovery(&lock, &opts, Some(&rec.next_key_hash)).unwrap();
        assert!(id.verified_log().uses_pq_update_keys());
        assert!(id.has_recovery_key());

        let next_rec = RecoveryKeyFile::generate(Some(id.did()));
        assert_eq!(next_rec.algorithm().unwrap(), UpdateKeyAlgorithm::MlDsa65);
        let staged = stage_recovery(
            &lock,
            RecoverOptions {
                did: id.did(),
                base_did_jsonl: &id.did_jsonl().unwrap(),
                recovery_key: rec.key().unwrap(),
                next_recovery_key_hash: &next_rec.next_key_hash,
                next_update_key_alg: DEFAULT_INIT_UPDATE_KEY_ALG,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            },
        )
        .expect(
            "RecoveryKeyFile::generate() must work with CustodyIdentity::create_with_recovery()",
        );
        let recovered = commit_staged(&lock, &staged.version_id, true, &[])
            .unwrap()
            .unwrap();
        assert!(recovered.verified_log().uses_pq_update_keys());
        assert_eq!(
            recovered.next_update_key_algorithm(),
            Some(UpdateKeyAlgorithm::MlDsa65)
        );
    }

    #[test]
    fn ed25519_to_mldsa65_upgrade_rotation_and_mldsa65_recovery_and_revocation() {
        let (home, ed_id) = Home::new_with_alg(UpdateKeyAlgorithm::Ed25519);
        assert!(!ed_id.verified_log().uses_pq_update_keys());
        assert!(!ed_id.uses_pq_update_keys());

        // Step 1: Ed25519 entry commits ML-DSA-65 next update key + ML-DSA-65 recovery key.
        let pq_rec1 =
            RecoveryKeyFile::generate_for(Some(ed_id.did()), UpdateKeyAlgorithm::MlDsa65).unwrap();
        assert_eq!(pq_rec1.algorithm().unwrap(), UpdateKeyAlgorithm::MlDsa65);
        let debug_str = format!("{pq_rec1:?}");
        assert!(
            !debug_str.contains(pq_rec1.seed_b64().unwrap()),
            "RecoveryKeyFile Debug must redact ML-DSA-65 seed"
        );
        let rec1_path = home.dir.path().join("pq-recovery-1.json");
        pq_rec1.write_new(&rec1_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&rec1_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let rec1_loaded = RecoveryKeyFile::read(&rec1_path).unwrap();
        assert_eq!(rec1_loaded.next_key_hash, pq_rec1.next_key_hash);

        let upgrade_step1 = home.rotate(
            &ed_id,
            &RotateOptions {
                pq_update_keys: true,
                recovery_key_hash: Some(pq_rec1.next_key_hash.clone()),
                ..FULL
            },
        );
        // Step 1 was signed by the pre-existing Ed25519 update key, while committing PQ next key.
        assert!(!upgrade_step1.verified_log().uses_pq_update_keys());
        assert!(upgrade_step1.uses_pq_update_keys());
        assert_eq!(
            upgrade_step1.next_update_key_algorithm(),
            Some(UpdateKeyAlgorithm::MlDsa65)
        );

        // Step 2: Subsequent rotate (even with pq_update_keys: false!) signs with ML-DSA-65
        // and stays on ML-DSA-65 unconditionally.
        let upgrade_step2 = home.rotate(&upgrade_step1, &FULL);
        assert!(upgrade_step2.verified_log().uses_pq_update_keys());
        assert_eq!(
            upgrade_step2.next_update_key_algorithm(),
            Some(UpdateKeyAlgorithm::MlDsa65)
        );

        // Ed25519 recovery key MUST be rejected against an ML-DSA-65 log (no-downgrade).
        let legacy_rec =
            RecoveryKeyFile::generate_for(Some(upgrade_step2.did()), UpdateKeyAlgorithm::Ed25519)
                .unwrap();
        let pq_rec2 =
            RecoveryKeyFile::generate_for(Some(upgrade_step2.did()), UpdateKeyAlgorithm::MlDsa65)
                .unwrap();
        assert!(stage_recovery(
            &home.lock,
            RecoverOptions {
                did: upgrade_step2.did(),
                base_did_jsonl: &upgrade_step2.did_jsonl().unwrap(),
                recovery_key: legacy_rec.key().unwrap(),
                next_recovery_key_hash: &pq_rec2.next_key_hash,
                next_update_key_alg: UpdateKeyAlgorithm::Ed25519,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            },
        )
        .is_err());

        // ML-DSA-65 recovery succeeds and keeps next update key on ML-DSA-65 even if Ed25519 was requested.
        let staged_rec = stage_recovery(
            &home.lock,
            RecoverOptions {
                did: upgrade_step2.did(),
                base_did_jsonl: &upgrade_step2.did_jsonl().unwrap(),
                recovery_key: rec1_loaded.key().unwrap(),
                next_recovery_key_hash: &pq_rec2.next_key_hash,
                next_update_key_alg: UpdateKeyAlgorithm::Ed25519,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            },
        )
        .unwrap();
        let recovered = home.commit(&staged_rec).unwrap();
        assert!(recovered.verified_log().uses_pq_update_keys());
        assert_eq!(
            recovered.next_update_key_algorithm(),
            Some(UpdateKeyAlgorithm::MlDsa65)
        );

        // Revocation signs deactivation entry with mldsa65-jcs-2026.
        let staged_rev = recovered.stage_revocation(&home.lock).unwrap();
        assert!(home.commit(&staged_rev).is_none());
        let final_record = CustodyIdentity::read_public_record(home.dir.path()).unwrap();
        assert!(final_record.revoked);
        let final_log = verify_did_log(
            &final_record.did,
            &final_record.did_jsonl,
            None,
            Utc::now().timestamp() + 10,
        )
        .unwrap();
        assert!(final_log.is_deactivated());
        assert!(final_log.uses_pq_update_keys());
    }

    #[test]
    fn pq_upgrade_with_existing_ed25519_recovery_key_requires_replacement_or_drop() {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let make_with_ed_recovery = || {
            let dir = TempDir::new().unwrap();
            let lock = StateDirLock::acquire(dir.path()).unwrap();
            let opts = InitIdentityOptions {
                host: "example.com".into(),
                path_segments: vec!["agents".into(), "pq-upg-rec".into()],
                with_legacy_ed25519: false,
                ..platform_options(true, &[])
            };
            let ed_rec = RecoveryKeyFile::generate_for(None, UpdateKeyAlgorithm::Ed25519).unwrap();
            let id = CustodyIdentity::create_with_recovery_and_alg(
                &lock,
                &opts,
                Some(&ed_rec.next_key_hash),
                UpdateKeyAlgorithm::Ed25519,
            )
            .unwrap();
            assert!(id.has_recovery_key());
            (Home { dir, lock }, id, ed_rec)
        };

        // 1. Upgrading Ed25519 -> ML-DSA-65 without replacing or dropping the existing Ed25519
        //    recovery key MUST fail closed.
        let (home1, id1, _ed_rec1) = make_with_ed_recovery();
        let err = id1
            .stage_rotation(
                &home1.lock,
                &RotateOptions {
                    pq_update_keys: true,
                    ..FULL
                },
                true,
                &[],
            )
            .expect_err("must refuse silent carry of Ed25519 recovery key across PQ upgrade");
        let msg = err.to_string();
        assert!(msg.contains("--recovery-key-out"), "{msg}");
        assert!(msg.contains("--drop-recovery-key"), "{msg}");
        assert!(!home1.dir.path().join(PENDING_DIR).exists());

        // 2. Explicit `--drop-recovery-key` succeeds and clears `has_recovery_key()`.
        let dropped = home1.rotate(
            &id1,
            &RotateOptions {
                pq_update_keys: true,
                drop_recovery_key: true,
                ..FULL
            },
        );
        assert!(!dropped.has_recovery_key());
        assert_eq!(
            dropped.next_update_key_algorithm(),
            Some(UpdateKeyAlgorithm::MlDsa65)
        );

        // 3. Passing `--recovery-key-out` (ML-DSA-65 replacement) -> next rotate -> recover works!
        let (home2, id2, _ed_rec2) = make_with_ed_recovery();
        let pq_rec =
            RecoveryKeyFile::generate_for(Some(id2.did()), UpdateKeyAlgorithm::MlDsa65).unwrap();
        let step1 = home2.rotate(
            &id2,
            &RotateOptions {
                pq_update_keys: true,
                recovery_key_hash: Some(pq_rec.next_key_hash.clone()),
                ..FULL
            },
        );
        let step2 = home2.rotate(&step1, &FULL);
        assert!(step2.verified_log().uses_pq_update_keys());
        assert!(step2.has_recovery_key());

        let pq_rec_next =
            RecoveryKeyFile::generate_for(Some(step2.did()), UpdateKeyAlgorithm::MlDsa65).unwrap();
        let staged = stage_recovery(
            &home2.lock,
            RecoverOptions {
                did: step2.did(),
                base_did_jsonl: &step2.did_jsonl().unwrap(),
                recovery_key: pq_rec.key().unwrap(),
                next_recovery_key_hash: &pq_rec_next.next_key_hash,
                next_update_key_alg: UpdateKeyAlgorithm::MlDsa65,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            },
        )
        .unwrap();
        let recovered = home2.commit(&staged).unwrap();
        assert!(recovered.verified_log().uses_pq_update_keys());
    }

    #[test]
    fn recover_preserves_pq_update_keys_when_local_identity_already_committed_pq() {
        let (home, ed_id) = Home::new_with_alg(UpdateKeyAlgorithm::Ed25519);
        // Step 1 commits an ML-DSA-65 next update key while keeping an Ed25519 recovery key
        // (simulating recovery before Step 2 activates ML-DSA-65 in the log).
        let ed_rec =
            RecoveryKeyFile::generate_for(Some(ed_id.did()), UpdateKeyAlgorithm::Ed25519).unwrap();
        let step1 = home.rotate(
            &ed_id,
            &RotateOptions {
                pq_update_keys: true,
                recovery_key_hash: Some(ed_rec.next_key_hash.clone()),
                ..FULL
            },
        );
        assert!(!step1.verified_log().uses_pq_update_keys());
        assert!(step1.uses_pq_update_keys());

        let next_rec =
            RecoveryKeyFile::generate_for(Some(step1.did()), UpdateKeyAlgorithm::MlDsa65).unwrap();
        let staged = stage_recovery(
            &home.lock,
            RecoverOptions {
                did: step1.did(),
                base_did_jsonl: &step1.did_jsonl().unwrap(),
                recovery_key: ed_rec.key().unwrap(),
                next_recovery_key_hash: &next_rec.next_key_hash,
                // Caller did not pass --pq-update-keys, but local identity already committed PQ!
                next_update_key_alg: UpdateKeyAlgorithm::Ed25519,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            },
        )
        .unwrap();
        let recovered = home.commit(&staged).unwrap();
        assert_eq!(
            recovered.next_update_key_algorithm(),
            Some(UpdateKeyAlgorithm::MlDsa65),
            "recover must preserve ML-DSA-65 next update key when local identity committed PQ"
        );
    }

    #[test]
    fn custody_load_rejects_ed25519_next_update_key_on_mldsa65_log() {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let opts = InitIdentityOptions {
            host: "example.com".into(),
            path_segments: vec!["agents".into(), "m8-custody-guard".into()],
            with_legacy_ed25519: false,
            ..platform_options(true, &[])
        };
        let _id = CustodyIdentity::create_with_recovery_and_alg(
            &lock,
            &opts,
            None,
            UpdateKeyAlgorithm::MlDsa65,
        )
        .unwrap();

        // Corrupt keys.cbor so the ML-DSA-65 log claims an Ed25519 next_update_key_b64.
        let keys_path = dir.path().join("keys.cbor");
        let raw = fs::read(&keys_path).unwrap();
        let mut bundle: PersistedKeyBundle = ciborium::from_reader(raw.as_slice()).unwrap();
        assert!(bundle.next_update_mldsa65_seed_b64.is_some());
        bundle.next_update_mldsa65_seed_b64 = None;
        bundle.next_update_key_b64 = Some(SigningIdentity::generate().signing_key_base64());
        let mut encoded = Vec::new();
        ciborium::into_writer(&bundle, &mut encoded).unwrap();
        atomic_write_bytes(&keys_path, &encoded, 0o600).unwrap();

        let err = CustodyIdentity::load(&lock, true, &[])
            .expect_err("loading an Ed25519 next_update_key for an ML-DSA-65 log must fail closed");
        assert!(
            err.to_string().contains("no-downgrade"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rotation_reserves_emergency_headroom_so_revoke_and_recover_still_fit() {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let opts = InitIdentityOptions {
            host: "example.com".into(),
            path_segments: vec!["agents".into(), "headroom".into()],
            with_legacy_ed25519: false,
            ..platform_options(true, &[])
        };
        let rec = RecoveryKeyFile::generate_for(None, UpdateKeyAlgorithm::MlDsa65).unwrap();
        let mut id = CustodyIdentity::create_with_recovery_and_alg(
            &lock,
            &opts,
            Some(&rec.next_key_hash),
            UpdateKeyAlgorithm::MlDsa65,
        )
        .unwrap();

        // Build a real ML-DSA-65 pre-rotated chain in O(N) starting 600s ago until right
        // below the rotation ceiling (leaving < 1 entry of rotation room while preserving
        // the 48 KiB emergency headroom for revoke/recover). Doing O(N) construction avoids
        // quadratic debug-mode re-verification during test setup while exercising a real
        // ~980 KiB ML-DSA-65 log.
        let base_ts = Utc::now().timestamp() - 600;
        let mut ts = base_ts;
        let t0 = chrono::DateTime::from_timestamp(ts, 0)
            .unwrap()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        ts += 1;
        let init_u = PreRotatedUpdateKey::generate_mldsa65().unwrap();
        let mut cur_u = NextUpdateKey::generate(UpdateKeyAlgorithm::MlDsa65).unwrap();
        let did_placeholder = format!("did:webvh:{SCID_PLACEHOLDER}:example.com:agents:headroom");
        let prelim_state = build_v2_did_document_from_pubkeys_with_mlkem(
            &did_placeholder,
            id.mldsa65.public_key(),
            id.x25519.public_key().as_bytes(),
            Some(&id.mlkem768_pub),
            None,
            None,
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );
        let (did, first_entry, _) = create_initial_entry_with_hashes(
            &prelim_state,
            init_u,
            &[cur_u.next_key_hash(), rec.next_key_hash.clone()],
            &t0,
            true,
            None,
        )
        .unwrap();
        let mut chain = vec![first_entry];
        let mut chain_bytes = chain[0].to_json_line().unwrap().len() + 1;
        let entry_est = chain_bytes;
        // Fill right up to within 1 entry of MAX_ROTATION_DID_LOG_BYTES.
        while chain_bytes + entry_est <= MAX_ROTATION_DID_LOG_BYTES {
            let next_u = NextUpdateKey::generate(UpdateKeyAlgorithm::MlDsa65).unwrap();
            let vtime = chrono::DateTime::from_timestamp(ts, 0)
                .unwrap()
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            ts += 1;
            let e = create_update_entry_with_hashes(
                &chain.last().unwrap().version_id,
                &chain[0].state,
                cur_u.to_prerotated().unwrap(),
                &[next_u.next_key_hash(), rec.next_key_hash.clone()],
                &vtime,
            )
            .unwrap();
            chain_bytes += e.to_json_line().unwrap().len() + 1;
            chain.push(e);
            cur_u = next_u;
        }
        assert!(
            chain.len() >= 45,
            "expected >= 45 real ML-DSA-65 entries under 1 MiB cap, got {}",
            chain.len()
        );
        let chain_jsonl = serialize_did_jsonl(&chain).unwrap();
        assert_eq!(chain_jsonl.len(), chain_bytes);
        let verified = verify_did_log(&did, &chain_jsonl, None, Utc::now().timestamp()).unwrap();
        id.did = did;
        id.entries = chain;
        id.verified_log = verified;
        id.next_update_identity = Some(cur_u);
        id.persist(&lock, true).unwrap();

        let rotate_opts = RotateOptions {
            signing: false,
            kem: true,
            kem_grace_days: 0,
            recovery_key_hash: None,
            pq_update_keys: false,
            drop_recovery_key: false,
        };
        // Next rotation MUST refuse cleanly before consuming the 48 KiB emergency headroom.
        let err = id
            .stage_rotation(&lock, &rotate_opts, true, &[])
            .expect_err(
                "rotation must refuse once projected size crosses MAX_ROTATION_DID_LOG_BYTES",
            );
        assert!(
            err.to_string().contains("rotation ceiling"),
            "expected rotation ceiling refusal, got: {err}"
        );
        let at_ceiling_len = id.did_jsonl().unwrap().len();
        assert!(at_ceiling_len <= MAX_ROTATION_DID_LOG_BYTES);

        // Even at the rotation ceiling, BOTH `recover` AND `revoke` fit inside the 48 KiB
        // reserved emergency headroom under MAX_DID_LOG_BYTES (1 MiB)!
        let rec_next =
            RecoveryKeyFile::generate_for(Some(id.did()), UpdateKeyAlgorithm::MlDsa65).unwrap();
        let staged_rec = stage_recovery(
            &lock,
            RecoverOptions {
                did: id.did(),
                base_did_jsonl: &id.did_jsonl().unwrap(),
                recovery_key: rec.key().unwrap(),
                next_recovery_key_hash: &rec_next.next_key_hash,
                next_update_key_alg: UpdateKeyAlgorithm::MlDsa65,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            },
        )
        .expect("emergency recover must succeed inside reserved 48 KiB headroom");
        assert!(staged_rec.did_jsonl.len() <= MAX_DID_LOG_BYTES);
        let recovered = commit_staged(&lock, &staged_rec.version_id, true, &[])
            .unwrap()
            .unwrap();

        let staged_rev = recovered
            .stage_revocation(&lock)
            .expect("emergency revoke after recover must STILL fit inside 1 MiB cap");
        assert!(staged_rev.did_jsonl.len() <= MAX_DID_LOG_BYTES);
        assert!(commit_staged(&lock, &staged_rev.version_id, true, &[])
            .unwrap()
            .is_none());
    }

    #[test]
    fn ed25519_rotation_reserves_emergency_entry_headroom_so_revoke_and_recover_still_fit() {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let opts = InitIdentityOptions {
            host: "example.com".into(),
            path_segments: vec!["agents".into(), "ed-headroom".into()],
            with_legacy_ed25519: false,
            ..platform_options(true, &[])
        };
        let rec = RecoveryKeyFile::generate_for(None, UpdateKeyAlgorithm::Ed25519).unwrap();
        let mut id = CustodyIdentity::create_with_recovery_and_alg(
            &lock,
            &opts,
            Some(&rec.next_key_hash),
            UpdateKeyAlgorithm::Ed25519,
        )
        .unwrap();

        // Build a real 98-entry Ed25519 pre-rotated chain in O(N). Each Ed25519 entry is ~5-7 KiB,
        // so 98 entries stays well below MAX_ROTATION_DID_LOG_BYTES (~976 KiB) while reaching
        // MAX_ROTATION_DID_LOG_ENTRIES (98 = 100 - 2).
        let base_ts = Utc::now().timestamp() - 600;
        let mut ts = base_ts;
        let t0 = chrono::DateTime::from_timestamp(ts, 0)
            .unwrap()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        ts += 1;
        let init_u = PreRotatedUpdateKey::generate();
        let mut cur_u = NextUpdateKey::generate(UpdateKeyAlgorithm::Ed25519).unwrap();
        let did_placeholder =
            format!("did:webvh:{SCID_PLACEHOLDER}:example.com:agents:ed-headroom");
        let prelim_state = build_v2_did_document_from_pubkeys_with_mlkem(
            &did_placeholder,
            id.mldsa65.public_key(),
            id.x25519.public_key().as_bytes(),
            Some(&id.mlkem768_pub),
            None,
            None,
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );
        let (did, first_entry, _) = create_initial_entry_with_hashes(
            &prelim_state,
            init_u,
            &[cur_u.next_key_hash(), rec.next_key_hash.clone()],
            &t0,
            true,
            None,
        )
        .unwrap();
        let mut chain = vec![first_entry];
        while chain.len() < MAX_ROTATION_DID_LOG_ENTRIES {
            let next_u = NextUpdateKey::generate(UpdateKeyAlgorithm::Ed25519).unwrap();
            let vtime = chrono::DateTime::from_timestamp(ts, 0)
                .unwrap()
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            ts += 1;
            let e = create_update_entry_with_hashes(
                &chain.last().unwrap().version_id,
                &chain[0].state,
                cur_u.to_prerotated().unwrap(),
                &[next_u.next_key_hash(), rec.next_key_hash.clone()],
                &vtime,
            )
            .unwrap();
            chain.push(e);
            cur_u = next_u;
        }
        assert_eq!(chain.len(), MAX_ROTATION_DID_LOG_ENTRIES);
        let chain_jsonl = serialize_did_jsonl(&chain).unwrap();
        assert!(
            chain_jsonl.len() + 20_000 < MAX_ROTATION_DID_LOG_BYTES,
            "Ed25519 98-entry log ({} B) must be well below byte ceiling so the entry guard is isolated",
            chain_jsonl.len()
        );
        let verified = verify_did_log(&did, &chain_jsonl, None, Utc::now().timestamp()).unwrap();
        id.did = did;
        id.entries = chain;
        id.verified_log = verified;
        id.next_update_identity = Some(cur_u);
        id.persist(&lock, true).unwrap();

        let rotate_opts = RotateOptions {
            signing: false,
            kem: true,
            kem_grace_days: 0,
            recovery_key_hash: None,
            pq_update_keys: false,
            drop_recovery_key: false,
        };
        // Entry 99 MUST refuse cleanly before consuming the 2 reserved emergency entries.
        let err = id
            .stage_rotation(&lock, &rotate_opts, true, &[])
            .expect_err(
                "Ed25519 rotation 99 must refuse once projected entries exceed MAX_ROTATION_DID_LOG_ENTRIES",
            );
        assert!(
            err.to_string().contains("entry rotation ceiling"),
            "expected entry rotation ceiling refusal, got: {err}"
        );

        // Even at 98 entries, BOTH `recover` (entry 99) AND `revoke` (entry 100) still fit
        // within MAX_DID_LOG_ENTRIES (100) and succeed cleanly!
        let rec_next =
            RecoveryKeyFile::generate_for(Some(id.did()), UpdateKeyAlgorithm::Ed25519).unwrap();
        let staged_rec = stage_recovery(
            &lock,
            RecoverOptions {
                did: id.did(),
                base_did_jsonl: &id.did_jsonl().unwrap(),
                recovery_key: rec.key().unwrap(),
                next_recovery_key_hash: &rec_next.next_key_hash,
                next_update_key_alg: UpdateKeyAlgorithm::Ed25519,
                kem_grace_days: 0,
                accept_weak_custody: true,
                allowed_client_uids: &[],
            },
        )
        .expect("emergency recover (entry 99) must succeed inside 2-entry emergency headroom");
        let rec_entries = staged_rec
            .did_jsonl
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count();
        assert_eq!(rec_entries, MAX_DID_LOG_ENTRIES - 1);
        let recovered = commit_staged(&lock, &staged_rec.version_id, true, &[])
            .unwrap()
            .unwrap();

        let staged_rev = recovered.stage_revocation(&lock).expect(
            "emergency revoke (entry 100) after recover must STILL fit inside 100-entry cap",
        );
        let rev_entries = staged_rev
            .did_jsonl
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count();
        assert_eq!(rev_entries, MAX_DID_LOG_ENTRIES);
        assert!(staged_rev.did_jsonl.len() <= MAX_DID_LOG_BYTES);
        assert!(commit_staged(&lock, &staged_rev.version_id, true, &[])
            .unwrap()
            .is_none());
    }
}
