//! Key custody backends and exclusive state-directory ownership (U13 / R17 / R18).
//!
//! Only `layr0 agent` loads private keys via [`CustodyIdentity`].
//! - macOS: hardware Secure Enclave (`SecureEnclave.MLDSA65`) when available
//!   (`custody=secure-enclave`), falling back to Keychain (`custody=keychain`).
//!   In BOTH macOS modes, the serialized secret key bundle lives exclusively in
//!   macOS Keychain (`dev.layr0.agent`) — ZERO plaintext secrets on disk!
//!   If Keychain is unavailable (e.g. headless CI / `LAYR0_SKIP_KEYCHAIN=1`),
//!   plain file storage (`keys.cbor`) requires explicit `--accept-weak-custody`
//!   and is honestly labeled `custody=weak`.
//! - Linux: dedicated UID (`custody=dedicated-uid`, verified via `getpwuid`) with
//!   `0700`/`0600` permissions, or same-UID mode (`custody=weak`) ONLY with
//!   explicit `--accept-weak-custody` ([`weak::WeakCustodyConsent`]).
//! - Exclusive `flock` on `<state_dir>/lock` prevents two daemons on one state dir
//!   and blocks `layr0 init` from overwriting a live identity.

pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod weak;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::prelude::*;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use layr0_core::crypto::pq::{MlKem768DecapsulationKey, ML_KEM_768_EK_LEN};
use layr0_core::crypto::sealed::{seal_envelope_with_signer, SealedEnvelopeV1, SealedRecipient};
use layr0_core::error::ProofNetError;
use layr0_core::identity::{
    IdentityKeypair, KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature,
    SigningIdentity,
};
use layr0_sdk::agent_card::AgentCard;
use layr0_sdk::delegation_v2::{
    issue_delegation_dual_with_signer, issue_delegation_mldsa65_with_signer, DelegationV2Payload,
};
use layr0_sdk::error::Result as SdkResult;
use layr0_sdk::httpsig::{
    sign_http_request_with_extra_headers, sign_http_request_with_signer, HttpSigHeaders,
};
use layr0_sdk::identity_v2::{
    build_v2_did_document_from_pubkeys_with_mlkem, encode_x25519_multibase,
};
use layr0_sdk::webvh::{
    alias_proof_message, create_initial_entry, create_update_entry, parse_utc_iso8601,
    serialize_did_jsonl, verify_did_log, PreRotatedUpdateKey, VerifiedDidLog, WebvhLogEntry,
    SCID_PLACEHOLDER,
};
use layr0_sdk::MlDsa65Signer;

use crate::custody::weak::WeakCustodyConsent;

/// Custody assurance level surfaced in `layr0 status` and audit records (R18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustodyLevel {
    #[serde(rename = "secure-enclave")]
    SecureEnclave,
    #[serde(rename = "keychain")]
    Keychain,
    #[serde(rename = "dedicated-uid")]
    DedicatedUid,
    #[serde(rename = "weak")]
    WeakSameUid,
}

impl CustodyLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecureEnclave => "secure-enclave",
            Self::Keychain => "keychain",
            Self::DedicatedUid => "dedicated-uid",
            Self::WeakSameUid => "weak",
        }
    }
}

impl fmt::Display for CustodyLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error(
        "refusing weak same-UID file custody without --accept-weak-custody; \
         run under a dedicated `layr0` UID (Linux), use macOS Secure Enclave / Keychain, \
         or pass --accept-weak-custody explicitly"
    )]
    WeakCustodyRefused,

    #[error("state directory {path} is already locked by another process ({holder})")]
    StateDirLocked { path: String, holder: String },

    #[error("identity already exists at {path}; pass --force to overwrite")]
    AlreadyExists { path: String },

    #[error("no identity found in {path}; run `layr0 init` first")]
    NotInitialized { path: String },

    #[error("insecure file permissions on {path} (mode {mode:04o}; expected 0600)")]
    InsecurePermissions { path: String, mode: u32 },

    #[error("Secure Enclave error: {0}")]
    SecureEnclave(String),

    #[error("Keychain error: {0}")]
    Keychain(String),

    #[error("cryptographic/DID error: {0}")]
    Crypto(String),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("serialization error: {0}")]
    Codec(String),
}

/// Exclusive advisory `flock` on `<state_dir>/lock` (Concurrency Topology table).
///
/// Held for the daemon's entire lifetime and required as a typestate witness by
/// `CustodyIdentity::create_and_persist`, `load`, and `webvh` mutations so two
/// daemons or a concurrent `init` can never race on identity/pin files.
#[derive(Debug)]
pub struct StateDirLock {
    _file: File,
    state_dir: PathBuf,
}

impl StateDirLock {
    /// Acquire `LOCK_EX | LOCK_NB` on `<state_dir>/lock`. Never unlinks the lock file.
    pub fn acquire(state_dir: &Path) -> Result<Self, CustodyError> {
        linux::enforce_dir_permissions(state_dir)?;
        let lock_path = state_dir.join("lock");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| CustodyError::Io(format!("open {}: {e}", lock_path.display())))?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let mut holder = String::new();
                let _ = file.read_to_string(&mut holder);
                let holder = holder.trim();
                return Err(CustodyError::StateDirLocked {
                    path: state_dir.display().to_string(),
                    holder: if holder.is_empty() {
                        "unknown".to_string()
                    } else {
                        holder.to_string()
                    },
                });
            }
        }

        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(
            file,
            "pid={} started={}",
            std::process::id(),
            Utc::now().to_rfc3339()
        );
        let _ = file.flush();

        Ok(Self {
            _file: file,
            state_dir: state_dir.to_path_buf(),
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
}

#[cfg(unix)]
impl Drop for StateDirLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // Explicitly unlock the open file description on Drop so the lock is released
        // immediately even if another thread is mid-fork/posix_spawn with a transient dup.
        unsafe {
            libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Internal ML-DSA-65 signer held exclusively inside `CustodyIdentity`.
pub enum MlDsa65CustodySigner {
    #[cfg(target_os = "macos")]
    SecureEnclave(macos::SecureEnclaveMlDsa65),
    Software(MlDsa65KeyPair),
}

impl MlDsa65Signer for MlDsa65CustodySigner {
    fn public_key(&self) -> &MlDsa65PublicKey {
        match self {
            #[cfg(target_os = "macos")]
            Self::SecureEnclave(se) => se.public_key(),
            Self::Software(kp) => kp.public_key(),
        }
    }

    fn sign(&self, message: &[u8]) -> SdkResult<MlDsa65Signature> {
        match self {
            #[cfg(target_os = "macos")]
            Self::SecureEnclave(se) => se.sign(message),
            Self::Software(kp) => MlDsa65Signer::sign(kp, message),
        }
    }
}

/// Public identity metadata persisted in `<state_dir>/identity.cbor`.
/// Contains ZERO secret key bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicIdentityRecord {
    pub version: u8,
    pub did: String,
    pub kid: String,
    pub custody_level: CustodyLevel,
    pub mldsa65_pub_b64: String,
    pub x25519_pub_b64: String,
    /// Base64-encoded 1,184-byte ML-KEM-768 encapsulation key for `sealed-pq-v1` offline delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlkem768_pub_b64: Option<String>,
    pub legacy_did: Option<String>,
    pub wire_versions: Vec<u16>,
    pub did_jsonl: String,
    pub created_at: String,
    /// macOS Keychain account holding the serialized `PersistedKeyBundle` when
    /// `custody_level` is `SecureEnclave` or `Keychain` (zero plaintext keys on disk).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_account: Option<String>,
}

/// Secret key material persisted either in macOS Keychain (`dev.layr0.agent`, zero
/// secrets on disk) OR in `<state_dir>/keys.cbor` (mode `0600`) for Linux dedicated-UID
/// or explicitly opted-in weak custody. Zeroized on drop.
#[derive(Serialize, Deserialize)]
struct PersistedKeyBundle {
    version: u8,
    /// Present for `SecureEnclave` custody (hardware-wrapped 2,177 B SE blob, useless off-device).
    se_data_rep_b64: Option<String>,
    /// Present for `Keychain`, `DedicatedUid`, and `WeakSameUid` software custody.
    mldsa65_seed_b64: Option<String>,
    /// Independent static X25519 key (R8 — never derived from Ed25519).
    x25519_priv_b64: String,
    /// Persisted static ML-KEM-768 decapsulation key (2,400 bytes base64) for `sealed-pq-v1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mlkem768_dk_b64: Option<String>,
    /// Optional legacy Ed25519 seed (overlap only).
    legacy_ed25519_b64: Option<String>,
    /// Single-use pre-rotated Ed25519 `did:webvh` next update key seed.
    next_update_key_b64: Option<String>,
}

impl Drop for PersistedKeyBundle {
    fn drop(&mut self) {
        if let Some(s) = &mut self.se_data_rep_b64 {
            s.zeroize();
        }
        if let Some(s) = &mut self.mldsa65_seed_b64 {
            s.zeroize();
        }
        self.x25519_priv_b64.zeroize();
        if let Some(s) = &mut self.mlkem768_dk_b64 {
            s.zeroize();
        }
        if let Some(s) = &mut self.legacy_ed25519_b64 {
            s.zeroize();
        }
        if let Some(s) = &mut self.next_update_key_b64 {
            s.zeroize();
        }
    }
}

/// Options for initializing a new v2 custody identity.
#[derive(Clone, Debug)]
pub struct InitIdentityOptions {
    pub host: String,
    pub path_segments: Vec<String>,
    pub with_legacy_ed25519: bool,
    pub accept_weak_custody: bool,
    pub force: bool,
    pub allowed_client_uids: Vec<u32>,
}

/// The daemon's sole owner of all private key material (R8, R17, R18).
///
/// Exposes ONLY typed cryptographic operations — zero key-export methods and
/// zero generic `sign(bytes)` oracle!
pub struct CustodyIdentity {
    state_dir: PathBuf,
    did: String,
    custody_level: CustodyLevel,
    mldsa65: MlDsa65CustodySigner,
    x25519: IdentityKeypair,
    mlkem768: MlKem768DecapsulationKey,
    mlkem768_pub: [u8; ML_KEM_768_EK_LEN],
    legacy_ed25519: Option<SigningIdentity>,
    next_update_identity: Option<SigningIdentity>,
    entries: Vec<WebvhLogEntry>,
    verified_log: VerifiedDidLog,
    created_at: String,
    keychain_account: Option<String>,
}

impl fmt::Debug for CustodyIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustodyIdentity")
            .field("did", &self.did)
            .field("kid", &self.key_id().to_base58())
            .field("custody_level", &self.custody_level)
            .field("has_legacy_ed25519", &self.legacy_ed25519.is_some())
            .finish_non_exhaustive()
    }
}

impl CustodyIdentity {
    /// Reject paths containing unexpanded template placeholders such as
    /// `${user_config.state_dir}` or `${HOME}` so an unconfigured manifest/client
    /// can never divert `layr0` away from `~/.config/layr0` and bypass fail-closed
    /// custody checks.
    pub fn reject_unexpanded_template_path(source: &str, path: &Path) -> Result<(), CustodyError> {
        let rendered = path.to_string_lossy();
        if rendered.contains("${") {
            return Err(CustodyError::Io(format!(
                "{source} contains an unexpanded template placeholder ({rendered}); \
                 refusing to treat it as a literal path — unset {source} to use ~/.config/layr0 \
                 or pass a real directory path"
            )));
        }
        Ok(())
    }

    /// Resolve the default state directory (`$LAYR0_STATE_DIR` > `$LAYR0_CONFIG_DIR` > `$HOME/.config/layr0`).
    pub fn default_state_dir() -> Result<PathBuf, CustodyError> {
        if let Ok(dir) = std::env::var("LAYR0_STATE_DIR") {
            if !dir.trim().is_empty() {
                let path = PathBuf::from(dir);
                Self::reject_unexpanded_template_path("LAYR0_STATE_DIR", &path)?;
                return Ok(path);
            }
        }
        if let Ok(dir) = std::env::var("LAYR0_CONFIG_DIR") {
            if !dir.trim().is_empty() {
                let path = PathBuf::from(dir);
                Self::reject_unexpanded_template_path("LAYR0_CONFIG_DIR", &path)?;
                return Ok(path);
            }
        }
        let home = std::env::var("HOME")
            .map_err(|_| CustodyError::Io("HOME environment variable not set".into()))?;
        let home_path = PathBuf::from(home);
        Self::reject_unexpanded_template_path("HOME", &home_path)?;
        Ok(home_path.join(".config").join("layr0"))
    }

    /// Read public identity metadata from `<state_dir>/identity.cbor` without
    /// touching private keys (used by `layr0 status` when daemon is offline).
    pub fn read_public_record(state_dir: &Path) -> Result<PublicIdentityRecord, CustodyError> {
        let path = state_dir.join("identity.cbor");
        if !path.exists() {
            return Err(CustodyError::NotInitialized {
                path: state_dir.display().to_string(),
            });
        }
        let bytes = fs::read(&path)
            .map_err(|e| CustodyError::Io(format!("read {}: {e}", path.display())))?;
        ciborium::from_reader(bytes.as_slice())
            .map_err(|e| CustodyError::Codec(format!("decode identity.cbor: {e}")))
    }

    /// Generate a fresh v2 identity, build and verify its initial `did:webvh` log
    /// (with pre-rotation enabled), and persist atomically under `lock`.
    pub fn create_and_persist(
        lock: &StateDirLock,
        opts: &InitIdentityOptions,
    ) -> Result<Self, CustodyError> {
        let state_dir = lock.state_dir();
        let pub_path = state_dir.join("identity.cbor");
        if pub_path.exists() && !opts.force {
            return Err(CustodyError::AlreadyExists {
                path: pub_path.display().to_string(),
            });
        }

        let (custody_level, mldsa65) = generate_mldsa65_for_platform(opts)?;
        let x25519 = IdentityKeypair::generate();
        let (mlkem768, mlkem768_pub) = MlKem768DecapsulationKey::generate()
            .map_err(|e| CustodyError::Crypto(format!("ML-KEM-768 keygen: {e}")))?;
        let legacy_ed25519 = if opts.with_legacy_ed25519 {
            Some(SigningIdentity::generate())
        } else {
            None
        };
        let initial_update_si = SigningIdentity::generate();
        let next_update_si = SigningIdentity::generate();
        let initial_update = PreRotatedUpdateKey::from_signing_identity(initial_update_si);
        let next_update =
            PreRotatedUpdateKey::from_signing_identity(clone_signing_identity(&next_update_si)?);

        // P2 #8: When binding a legacy Ed25519 alias immediately (entry 2), timestamp
        // entry 1 at `now - 1s` and entry 2 at `now` so entry 2 is never in the future
        // on immediate `load()`.
        let now = Utc::now();
        let entry1_time = if opts.with_legacy_ed25519 {
            (now - chrono::Duration::seconds(1))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        } else {
            now.format("%Y-%m-%dT%H:%M:%SZ").to_string()
        };
        let entry2_time = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();

        let did_placeholder = if opts.path_segments.is_empty() {
            format!("did:webvh:{SCID_PLACEHOLDER}:{}", opts.host)
        } else {
            format!(
                "did:webvh:{SCID_PLACEHOLDER}:{}:{}",
                opts.host,
                opts.path_segments.join(":")
            )
        };

        let legacy_did = legacy_ed25519.as_ref().map(SigningIdentity::to_did_key);
        let preliminary_state = build_v2_did_document_from_pubkeys_with_mlkem(
            &did_placeholder,
            mldsa65.public_key(),
            x25519.public_key().as_bytes(),
            Some(&mlkem768_pub),
            legacy_did.as_deref(),
            None,
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );

        let (resolved_did, entry1, _scid) = create_initial_entry(
            &preliminary_state,
            initial_update,
            &next_update,
            &entry1_time,
            true,
            None,
        )
        .map_err(|e| CustodyError::Crypto(format!("create did:webvh initial entry: {e}")))?;

        let entries = vec![entry1];
        let jsonl = serialize_did_jsonl(&entries)
            .map_err(|e| CustodyError::Codec(format!("serialize did.jsonl: {e}")))?;
        let ts = parse_utc_iso8601(&entry1_time)
            .map_err(|e| CustodyError::Crypto(format!("parse versionTime: {e}")))?;
        let verified_log = verify_did_log(&resolved_did, &jsonl, None, ts)
            .map_err(|e| CustodyError::Crypto(format!("verify new did:webvh log: {e}")))?;

        let mut identity = Self {
            state_dir: state_dir.to_path_buf(),
            did: resolved_did,
            custody_level,
            mldsa65,
            x25519,
            mlkem768,
            mlkem768_pub,
            legacy_ed25519,
            next_update_identity: Some(next_update_si),
            entries,
            verified_log,
            created_at: entry1_time,
            keychain_account: None,
        };

        if identity.legacy_ed25519.is_some() {
            let (cand_entries, cand_log, fresh_next) =
                identity.build_legacy_alias_update(&entry2_time)?;
            identity.entries = cand_entries;
            identity.verified_log = cand_log;
            identity.next_update_identity = Some(fresh_next);
        }

        identity.persist(lock, opts.accept_weak_custody)?;
        Ok(identity)
    }

    /// Load an existing v2 identity under `lock`, enforcing custody policy,
    /// verifying the full `did:webvh` log chain, and cross-checking loaded public
    /// keys against both `identity.cbor` and the verified DID document (P1 #3).
    pub fn load(
        lock: &StateDirLock,
        accept_weak_custody: bool,
        allowed_client_uids: &[u32],
    ) -> Result<Self, CustodyError> {
        let state_dir = lock.state_dir();
        let pub_record = Self::read_public_record(state_dir)?;

        // Enforce custody consent: weak same-UID custody requires explicit opt-in
        // unless running in a dedicated-UID environment.
        if pub_record.custody_level == CustodyLevel::WeakSameUid
            && !linux::is_dedicated_uid_environment(allowed_client_uids)
        {
            let _consent = WeakCustodyConsent::require(accept_weak_custody)?;
        }

        let bundle = load_key_bundle(state_dir, &pub_record)?;
        let mldsa65 = load_mldsa65_from_bundle(&pub_record, &bundle)?;
        let x25519 = IdentityKeypair::from_base64(&bundle.x25519_priv_b64)
            .map_err(|e| CustodyError::Crypto(format!("invalid x25519 key: {e}")))?;
        let legacy_ed25519 =
            match &bundle.legacy_ed25519_b64 {
                Some(b64) => Some(SigningIdentity::from_base64(b64).map_err(|e| {
                    CustodyError::Crypto(format!("invalid legacy ed25519 key: {e}"))
                })?),
                None => None,
            };
        let next_update_identity = match &bundle.next_update_key_b64 {
            Some(b64) => Some(
                SigningIdentity::from_base64(b64)
                    .map_err(|e| CustodyError::Crypto(format!("invalid update key: {e}")))?,
            ),
            None => None,
        };

        let entries: Vec<WebvhLogEntry> = pub_record
            .did_jsonl
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                serde_json::from_str(l)
                    .map_err(|e| CustodyError::Codec(format!("parse did.jsonl entry: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let now_ts = Utc::now().timestamp();
        let verified_log = verify_did_log(&pub_record.did, &pub_record.did_jsonl, None, now_ts)
            .map_err(|e| CustodyError::Crypto(format!("verify stored did.jsonl: {e}")))?;

        let (mlkem768, mlkem768_pub, needs_mlkem_migration) = match &bundle.mlkem768_dk_b64 {
            Some(b64) => {
                let dk_bytes =
                    Zeroizing::new(BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
                        CustodyError::Codec(format!("decode mlkem768_dk_b64: {e}"))
                    })?);
                let dk = MlKem768DecapsulationKey::from_bytes(&dk_bytes)
                    .map_err(|e| CustodyError::Crypto(format!("invalid mlkem768 key: {e}")))?;
                let ek = dk
                    .encapsulation_key()
                    .map_err(|e| CustodyError::Crypto(format!("extract mlkem768 pubkey: {e}")))?;
                (dk, ek, false)
            }
            None => {
                // Backward-compatible migration for legacy state directories created before
                // `sealed-pq-v1` persisted an ML-KEM-768 keypair. Fail closed if public metadata
                // or did.jsonl already advertised an ML-KEM-768 key whose secret is missing.
                if pub_record.mlkem768_pub_b64.is_some()
                    || !verified_log.current_mlkem768_keys().is_empty()
                {
                    return Err(CustodyError::Crypto(
                        "missing ML-KEM-768 decapsulation key in key bundle for identity advertising ML-KEM-768".into(),
                    ));
                }
                let (dk, ek) = MlKem768DecapsulationKey::generate().map_err(|e| {
                    CustodyError::Crypto(format!("ML-KEM-768 migration keygen: {e}"))
                })?;
                (dk, ek, true)
            }
        };

        // Fail-closed consistency verification (P1 #3): loaded private keys MUST match
        // BOTH `identity.cbor` metadata AND the active verified DID document!
        verify_loaded_key_consistency(
            &pub_record,
            &verified_log,
            mldsa65.public_key(),
            &x25519,
            &mlkem768_pub,
            needs_mlkem_migration,
        )?;

        let mut identity = Self {
            state_dir: state_dir.to_path_buf(),
            did: pub_record.did,
            custody_level: pub_record.custody_level,
            mldsa65,
            x25519,
            mlkem768,
            mlkem768_pub,
            legacy_ed25519,
            next_update_identity,
            entries,
            verified_log,
            created_at: pub_record.created_at,
            keychain_account: pub_record.keychain_account,
        };
        if needs_mlkem_migration {
            identity.persist(lock, accept_weak_custody)?;
        }
        Ok(identity)
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn key_id(&self) -> KeyIdMultihash {
        self.mldsa65.key_id()
    }

    pub fn mldsa65_public_key(&self) -> &MlDsa65PublicKey {
        self.mldsa65.public_key()
    }

    pub fn x25519_public_bytes(&self) -> [u8; 32] {
        *self.x25519.public_key().as_bytes()
    }

    pub fn mlkem768_public_bytes(&self) -> [u8; ML_KEM_768_EK_LEN] {
        self.mlkem768_pub
    }

    /// Typed op: seal a `sealed-pq-v1` offline envelope to `recipient` using hybrid
    /// ephemeral X25519 + ML-KEM-768 KEM, ChaCha20-Poly1305 AEAD, and this identity's
    /// ML-DSA-65 custody signer (hardware Secure Enclave or software).
    pub fn seal_pq_v1_envelope(
        &self,
        recipient: SealedRecipient<'_>,
        plaintext: &[u8],
        now_unix_secs: u64,
        ttl_secs: u64,
    ) -> Result<SealedEnvelopeV1, CustodyError> {
        seal_envelope_with_signer(
            &self.did,
            recipient,
            plaintext,
            now_unix_secs,
            ttl_secs,
            |transcript| {
                self.mldsa65
                    .sign(transcript)
                    .map_err(|_| ProofNetError::MlDsaError("custody ML-DSA-65 signing failed"))
            },
        )
        .map_err(|e| CustodyError::Crypto(format!("seal_pq_v1_envelope: {e}")))
    }

    /// Typed op: decrypt a `sealed-pq-v1` envelope whose header, validity window, and
    /// ML-DSA-65 signature have already been verified, using this identity's persisted
    /// X25519 and ML-KEM-768 private keys (keys never leave custody).
    pub fn decrypt_verified_sealed_pq_v1(
        &self,
        envelope: &SealedEnvelopeV1,
    ) -> Result<Vec<u8>, CustodyError> {
        envelope
            .decrypt_verified(self.x25519.secret(), &self.mlkem768)
            .map_err(|e| CustodyError::Crypto(format!("decrypt_verified_sealed_pq_v1: {e}")))
    }

    pub fn legacy_did(&self) -> Option<String> {
        self.legacy_ed25519
            .as_ref()
            .map(SigningIdentity::to_did_key)
    }

    pub fn legacy_ed25519_public_bytes(&self) -> Option<[u8; 32]> {
        self.legacy_ed25519
            .as_ref()
            .map(|ed| *ed.verifying_key_bytes())
    }

    pub fn custody_level(&self) -> CustodyLevel {
        self.custody_level
    }

    pub fn keychain_account(&self) -> Option<&str> {
        self.keychain_account.as_deref()
    }

    pub fn verified_log(&self) -> &VerifiedDidLog {
        &self.verified_log
    }

    pub fn did_jsonl(&self) -> Result<String, CustodyError> {
        serialize_did_jsonl(&self.entries)
            .map_err(|e| CustodyError::Codec(format!("serialize did.jsonl: {e}")))
    }

    /// Crate-internal helper to construct the daemon's `SessionManager` static X25519 key.
    /// Never exported outside the daemon crate.
    pub(crate) fn clone_x25519_for_session_manager(&self) -> Result<IdentityKeypair, CustodyError> {
        let b64 = Zeroizing::new(self.x25519.private_key_base64());
        IdentityKeypair::from_base64(&b64)
            .map_err(|e| CustodyError::Crypto(format!("clone x25519 keypair: {e}")))
    }

    /// Typed op: sign an outbound HTTP request per RFC 9421 (`sig2` ML-DSA-65 + optional `sig1` Ed25519).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_http_request(
        &self,
        method: &str,
        target_uri: &str,
        body: &[u8],
        created: u64,
        ttl_secs: u64,
        nonce: &str,
        signature_agent_url: Option<&str>,
    ) -> Result<HttpSigHeaders, CustodyError> {
        sign_http_request_with_signer(
            method,
            target_uri,
            body,
            created,
            ttl_secs,
            nonce,
            self.legacy_ed25519.as_ref(),
            Some(&self.mldsa65),
            signature_agent_url,
        )
        .map_err(|e| CustodyError::Crypto(format!("sign_http_request: {e}")))
    }

    /// Typed op: sign an outbound HTTP request per RFC 9421 covering extra headers
    /// (e.g. `layr0-did` and `layr0-session` for MultiMail v2 R-O1).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_http_request_with_extra_headers(
        &self,
        method: &str,
        target_uri: &str,
        body: &[u8],
        created: u64,
        ttl_secs: u64,
        nonce: &str,
        signature_agent_url: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> Result<HttpSigHeaders, CustodyError> {
        sign_http_request_with_extra_headers(
            method,
            target_uri,
            body,
            created,
            ttl_secs,
            nonce,
            self.legacy_ed25519.as_ref(),
            Some(&self.mldsa65),
            signature_agent_url,
            extra_headers,
        )
        .map_err(|e| CustodyError::Crypto(format!("sign_http_request: {e}")))
    }

    /// Typed op: sign an outbound Layr0 Wire v2 HTTP relay request using pure ML-DSA-65
    /// RFC 9421 `sig2` covering `@method`, `@target-uri`, `content-digest`, `date`, and `layr0-did`.
    pub fn sign_relay_http_request(
        &self,
        method: &str,
        target_uri: &str,
        body: &[u8],
        created: u64,
        ttl_secs: u64,
        nonce: &str,
    ) -> Result<HttpSigHeaders, CustodyError> {
        sign_http_request_with_extra_headers(
            method,
            target_uri,
            body,
            created,
            ttl_secs,
            nonce,
            None,
            Some(&self.mldsa65),
            None,
            &[(layr0_sdk::httpsig::HEADER_LAYR0_DID, self.did())],
        )
        .map_err(|e| CustodyError::Crypto(format!("sign_relay_http_request: {e}")))
    }

    /// Typed op: sign a strictly scoped `GET <directory_origin>/search[?<query>]` request
    /// using pure ML-DSA-65 RFC 9421 `sig2` covering `@method`, `@target-uri`,
    /// `content-digest`, `date`, `layr0-did`, and `x-layr0-did`.
    ///
    /// Fail-closed: rejects non-`/search` paths, embedded credentials, fragments, control
    /// characters, and unknown query parameters so this method can never act as a general
    /// signing oracle.
    pub fn sign_directory_search_request(
        &self,
        target_uri: &str,
        created: u64,
        ttl_secs: u64,
        nonce: &str,
    ) -> Result<HttpSigHeaders, CustodyError> {
        validate_directory_search_uri(target_uri).map_err(CustodyError::Crypto)?;
        sign_http_request_with_extra_headers(
            "GET",
            target_uri,
            b"",
            created,
            ttl_secs,
            nonce,
            None,
            Some(&self.mldsa65),
            None,
            &[
                (layr0_sdk::httpsig::HEADER_LAYR0_DID, self.did()),
                (layr0_sdk::directory::HEADER_X_LAYR0_DID, self.did()),
            ],
        )
        .map_err(|e| CustodyError::Crypto(format!("sign_directory_search_request: {e}")))
    }

    /// Typed op: sign a relay WebSocket re-authentication challenge (`layr0-ws-reauth-v2`)
    /// using pure FIPS 204 ML-DSA-65 (empty context).
    ///
    /// Strictly validates `challenge_nonce` (1..=128 visible ASCII bytes, no whitespace or
    /// control characters) and `timestamp_ms` (1..=20 ASCII digits) so a hostile relay cannot
    /// turn re-auth into an arbitrary signing oracle.
    pub fn sign_relay_ws_reauth(
        &self,
        challenge_nonce: &str,
        timestamp_ms: &str,
    ) -> Result<String, CustodyError> {
        if challenge_nonce.is_empty()
            || challenge_nonce.len() > 128
            || !challenge_nonce.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(CustodyError::Crypto(
                "invalid relay WS reauth challenge nonce".into(),
            ));
        }
        if timestamp_ms.is_empty()
            || timestamp_ms.len() > 20
            || !timestamp_ms.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(CustodyError::Crypto(
                "invalid relay WS reauth timestamp".into(),
            ));
        }
        let message = format!(
            "layr0-ws-reauth-v2\ndid={}\nnonce={challenge_nonce}\ntimestamp={timestamp_ms}",
            self.did()
        );
        let sig = MlDsa65Signer::sign(&self.mldsa65, message.as_bytes())
            .map_err(|e| CustodyError::Crypto(format!("sign_relay_ws_reauth: {e}")))?;
        Ok(BASE64_STANDARD.encode(sig.as_bytes()))
    }

    /// Typed op: issue a COSE delegation (`COSE_Sign1` or overlap dual `COSE_Sign`).
    pub fn issue_delegation(
        &self,
        payload: &DelegationV2Payload,
        dual_sign: bool,
    ) -> Result<Vec<u8>, CustodyError> {
        if dual_sign {
            let ed = self.legacy_ed25519.as_ref().ok_or_else(|| {
                CustodyError::Crypto(
                    "dual_sign requested but no legacy Ed25519 key is configured".into(),
                )
            })?;
            issue_delegation_dual_with_signer(payload, &self.mldsa65, ed)
                .map_err(|e| CustodyError::Crypto(format!("issue_delegation_dual: {e}")))
        } else {
            issue_delegation_mldsa65_with_signer(payload, &self.mldsa65)
                .map_err(|e| CustodyError::Crypto(format!("issue_delegation: {e}")))
        }
    }

    /// Typed op: sign an A2A Agent Card using RFC 8785 JCS + detached JWS (`ML-DSA-65` + optional `Ed25519`).
    pub fn sign_card(&self, card: &mut AgentCard) -> Result<(), CustodyError> {
        card.identity = self.did.clone();
        if card.wire_versions.is_empty() {
            card.wire_versions = AgentCard::DEFAULT_WIRE_VERSIONS.to_vec();
        }
        card.sign_v2_with_signer(&self.mldsa65, self.legacy_ed25519.as_ref())
            .map_err(|e| CustodyError::Crypto(format!("sign_card: {e}")))
    }

    /// Typed op: rotate the primary ML-DSA-65 signing key via a pre-rotated `did:webvh` log entry.
    ///
    /// Atomic rollback (P2 #7): `next_update_identity`, `mldsa65`, `entries`, and
    /// `verified_log` are mutated ONLY after the new entry verifies AND persists!
    pub fn rotate_mldsa65(
        &mut self,
        lock: &StateDirLock,
        accept_weak_custody: bool,
        allowed_client_uids: &[u32],
    ) -> Result<(String, String), CustodyError> {
        let opts = InitIdentityOptions {
            host: String::new(),
            path_segments: Vec::new(),
            with_legacy_ed25519: self.legacy_ed25519.is_some(),
            accept_weak_custody,
            force: true,
            allowed_client_uids: allowed_client_uids.to_vec(),
        };
        let (new_level, new_signer) = generate_mldsa65_for_platform(&opts)?;
        let version_time = next_strict_version_time(&self.entries);
        let alias_binding = self.legacy_ed25519.as_ref().map(|legacy| {
            let sig = legacy.sign(&alias_proof_message(&self.did));
            (
                legacy.to_did_key(),
                BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes()),
            )
        });
        let alias_ref = alias_binding
            .as_ref()
            .map(|(d, s)| (d.as_str(), s.as_str()));
        let legacy_did = self.legacy_did();
        let new_state = build_v2_did_document_from_pubkeys_with_mlkem(
            &self.did,
            new_signer.public_key(),
            self.x25519.public_key().as_bytes(),
            Some(&self.mlkem768_pub),
            legacy_did.as_deref(),
            alias_ref,
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );

        let (cand_entries, cand_log, fresh_next) =
            self.build_state_update(new_state, &version_time)?;

        // Persist candidate state BEFORE committing in-memory mutation so any I/O or
        // Keychain failure leaves `self.next_update_identity` completely intact!
        let (effective_level, effective_account) = persist_parts(
            lock,
            &self.state_dir,
            &self.did,
            new_level,
            &new_signer,
            &self.x25519,
            &self.mlkem768,
            &self.mlkem768_pub,
            self.legacy_ed25519.as_ref(),
            Some(&fresh_next),
            &cand_entries,
            &self.created_at,
            self.keychain_account.as_deref(),
            accept_weak_custody,
        )?;

        self.entries = cand_entries;
        self.verified_log = cand_log;
        self.mldsa65 = new_signer;
        self.custody_level = effective_level;
        self.keychain_account = effective_account;
        self.next_update_identity = Some(fresh_next);

        let vid = self
            .entries
            .last()
            .map(|e| e.version_id.clone())
            .unwrap_or_default();
        Ok((vid, self.did_jsonl()?))
    }

    /// Typed op: bind legacy alias proof via a pre-rotated `did:webvh` log entry
    /// with atomic rollback on error (P2 #7).
    pub fn bind_legacy_alias(
        &mut self,
        lock: &StateDirLock,
        accept_weak_custody: bool,
    ) -> Result<(String, String), CustodyError> {
        let version_time = next_strict_version_time(&self.entries);
        let (cand_entries, cand_log, fresh_next) = self.build_legacy_alias_update(&version_time)?;

        let (effective_level, effective_account) = persist_parts(
            lock,
            &self.state_dir,
            &self.did,
            self.custody_level,
            &self.mldsa65,
            &self.x25519,
            &self.mlkem768,
            &self.mlkem768_pub,
            self.legacy_ed25519.as_ref(),
            Some(&fresh_next),
            &cand_entries,
            &self.created_at,
            self.keychain_account.as_deref(),
            accept_weak_custody,
        )?;

        self.entries = cand_entries;
        self.verified_log = cand_log;
        self.custody_level = effective_level;
        self.keychain_account = effective_account;
        self.next_update_identity = Some(fresh_next);

        let vid = self
            .entries
            .last()
            .map(|e| e.version_id.clone())
            .unwrap_or_default();
        Ok((vid, self.did_jsonl()?))
    }

    fn build_legacy_alias_update(
        &self,
        version_time: &str,
    ) -> Result<(Vec<WebvhLogEntry>, VerifiedDidLog, SigningIdentity), CustodyError> {
        let legacy = self.legacy_ed25519.as_ref().ok_or_else(|| {
            CustodyError::Crypto("no legacy Ed25519 key configured on this identity".into())
        })?;
        let legacy_did = legacy.to_did_key();
        let sig = legacy.sign(&alias_proof_message(&self.did));
        let sig_b64 = BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes());
        let new_state = build_v2_did_document_from_pubkeys_with_mlkem(
            &self.did,
            self.mldsa65.public_key(),
            self.x25519.public_key().as_bytes(),
            Some(&self.mlkem768_pub),
            Some(&legacy_did),
            Some((&legacy_did, &sig_b64)),
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );
        self.build_state_update(new_state, version_time)
    }

    /// Build and verify a candidate `did:webvh` log update WITHOUT consuming `self.next_update_identity`
    /// (atomic rollback on failure, P2 #7).
    fn build_state_update(
        &self,
        new_state: serde_json::Value,
        version_time: &str,
    ) -> Result<(Vec<WebvhLogEntry>, VerifiedDidLog, SigningIdentity), CustodyError> {
        let current_update_ref = self
            .next_update_identity
            .as_ref()
            .ok_or_else(|| CustodyError::Crypto("no pre-rotated update key available".into()))?;
        let current_update_si = clone_signing_identity(current_update_ref)?;
        let fresh_next_si = SigningIdentity::generate();
        let fresh_next_key =
            PreRotatedUpdateKey::from_signing_identity(clone_signing_identity(&fresh_next_si)?);
        let prev_vid = self
            .entries
            .last()
            .ok_or_else(|| CustodyError::Crypto("empty did:webvh log".into()))?
            .version_id
            .clone();

        let new_entry = create_update_entry(
            &prev_vid,
            &new_state,
            PreRotatedUpdateKey::from_signing_identity(current_update_si),
            &fresh_next_key,
            version_time,
        )
        .map_err(|e| CustodyError::Crypto(format!("create did:webvh update: {e}")))?;

        let mut candidate = self.entries.clone();
        candidate.push(new_entry);
        let jsonl = serialize_did_jsonl(&candidate)
            .map_err(|e| CustodyError::Codec(format!("serialize did.jsonl: {e}")))?;
        let ts = parse_utc_iso8601(version_time)
            .map_err(|e| CustodyError::Crypto(format!("parse versionTime: {e}")))?;
        let verified = verify_did_log(&self.did, &jsonl, None, ts)
            .map_err(|e| CustodyError::Crypto(format!("verify updated did.jsonl: {e}")))?;

        Ok((candidate, verified, fresh_next_si))
    }

    fn persist(
        &mut self,
        lock: &StateDirLock,
        accept_weak_custody: bool,
    ) -> Result<(), CustodyError> {
        let (effective_level, effective_account) = persist_parts(
            lock,
            &self.state_dir,
            &self.did,
            self.custody_level,
            &self.mldsa65,
            &self.x25519,
            &self.mlkem768,
            &self.mlkem768_pub,
            self.legacy_ed25519.as_ref(),
            self.next_update_identity.as_ref(),
            &self.entries,
            &self.created_at,
            self.keychain_account.as_deref(),
            accept_weak_custody,
        )?;
        self.custody_level = effective_level;
        self.keychain_account = effective_account;
        Ok(())
    }
}

fn clone_signing_identity(si: &SigningIdentity) -> Result<SigningIdentity, CustodyError> {
    let b64 = Zeroizing::new(si.signing_key_base64());
    SigningIdentity::from_base64(&b64)
        .map_err(|e| CustodyError::Crypto(format!("clone signing identity: {e}")))
}

#[allow(clippy::too_many_arguments)]
fn persist_parts(
    _lock: &StateDirLock,
    state_dir: &Path,
    did: &str,
    requested_level: CustodyLevel,
    mldsa65: &MlDsa65CustodySigner,
    x25519: &IdentityKeypair,
    mlkem768: &MlKem768DecapsulationKey,
    mlkem768_pub: &[u8; ML_KEM_768_EK_LEN],
    legacy_ed25519: Option<&SigningIdentity>,
    next_update_identity: Option<&SigningIdentity>,
    entries: &[WebvhLogEntry],
    created_at: &str,
    existing_keychain_account: Option<&str>,
    accept_weak_custody: bool,
) -> Result<(CustodyLevel, Option<String>), CustodyError> {
    let did_jsonl = serialize_did_jsonl(entries)
        .map_err(|e| CustodyError::Codec(format!("serialize did.jsonl: {e}")))?;
    let kid = mldsa65.key_id().to_base58();

    let (se_data_rep_b64, mldsa65_seed_b64) = match mldsa65 {
        #[cfg(target_os = "macos")]
        MlDsa65CustodySigner::SecureEnclave(se) => {
            (Some(BASE64_STANDARD.encode(se.data_representation())), None)
        }
        MlDsa65CustodySigner::Software(kp) => {
            let seed = kp.seed_bytes();
            (None, Some(BASE64_STANDARD.encode(*seed)))
        }
    };

    let mlkem768_dk_raw = mlkem768
        .key_bytes()
        .map_err(|e| CustodyError::Crypto(format!("export mlkem768 dk: {e}")))?;
    let mlkem768_dk_b64 = Some(BASE64_STANDARD.encode(mlkem768_dk_raw.as_ref()));

    let bundle = PersistedKeyBundle {
        version: 1,
        se_data_rep_b64,
        mldsa65_seed_b64,
        x25519_priv_b64: x25519.private_key_base64(),
        mlkem768_dk_b64,
        legacy_ed25519_b64: legacy_ed25519.map(|k| k.signing_key_base64()),
        next_update_key_b64: next_update_identity.map(|k| k.signing_key_base64()),
    };

    let mut keys_cbor = Zeroizing::new(Vec::new());
    ciborium::into_writer(&bundle, &mut *keys_cbor)
        .map_err(|e| CustodyError::Codec(format!("encode key bundle: {e}")))?;

    // Decide honest storage target (P1 #3, Round-2 P2-2, & P1-1 non-destructive migration):
    // On macOS, `SecureEnclave` and `Keychain` store the serialized bundle EXCLUSIVELY in
    // macOS Keychain (`dev.layr0.agent`) under a guaranteed non-colliding account name.
    // Order of operations:
    //   1. Pick `new_account != existing_keychain_account` and snapshot any pre-existing bytes
    //      at `new_account` before writing, so rollback can NEVER destroy live identity keys.
    //   2. Atomically write `identity.cbor` (referencing `new_account`) and `did.jsonl`.
    //   3. On disk failure, restore any pre-existing Keychain / `keys.cbor` bytes (never
    //      deleting a live account). ONLY AFTER disk commit succeeds do we delete any
    //      superseded Keychain account or stale `keys.cbor`.
    let keys_path = state_dir.join("keys.cbor");
    let build_and_write_public = |effective_level: CustodyLevel,
                                  keychain_account: Option<String>|
     -> Result<(), CustodyError> {
        let pub_record = PublicIdentityRecord {
            version: 1,
            did: did.to_string(),
            kid: kid.clone(),
            custody_level: effective_level,
            mldsa65_pub_b64: BASE64_STANDARD.encode(mldsa65.public_key().as_bytes()),
            x25519_pub_b64: BASE64_STANDARD.encode(x25519.public_key().as_bytes()),
            mlkem768_pub_b64: Some(BASE64_STANDARD.encode(mlkem768_pub)),
            legacy_did: legacy_ed25519.map(SigningIdentity::to_did_key),
            wire_versions: AgentCard::DEFAULT_WIRE_VERSIONS.to_vec(),
            did_jsonl: did_jsonl.clone(),
            created_at: created_at.to_string(),
            keychain_account,
        };
        let mut pub_cbor = Vec::new();
        ciborium::into_writer(&pub_record, &mut pub_cbor)
            .map_err(|e| CustodyError::Codec(format!("encode identity.cbor: {e}")))?;
        atomic_write_bytes(&state_dir.join("identity.cbor"), &pub_cbor, 0o644)?;
        atomic_write_bytes(&state_dir.join("did.jsonl"), did_jsonl.as_bytes(), 0o644)?;
        Ok(())
    };

    let write_file_custody_with_rollback =
        |level: CustodyLevel| -> Result<(CustodyLevel, Option<String>), CustodyError> {
            let prior_keys_cbor = if keys_path.exists() {
                fs::read(&keys_path).ok().map(Zeroizing::new)
            } else {
                None
            };
            atomic_write_bytes(&keys_path, &keys_cbor, 0o600)?;
            if let Err(err) = build_and_write_public(level, None) {
                if let Some(orig) = prior_keys_cbor {
                    let _ = atomic_write_bytes(&keys_path, &orig, 0o600);
                } else {
                    let _ = fs::remove_file(&keys_path);
                }
                return Err(err);
            }
            Ok((level, None))
        };

    match requested_level {
        #[cfg(target_os = "macos")]
        CustodyLevel::SecureEnclave | CustodyLevel::Keychain => {
            let skip_kc = std::env::var("LAYR0_SKIP_KEYCHAIN").as_deref() == Ok("1");
            if !skip_kc {
                let store = MacosKeychainStore;
                let base_account = format!("bundle:{did}:{kid}:v{}", entries.len());
                match commit_keychain_bundle_and_public_files(
                    &store,
                    &base_account,
                    existing_keychain_account,
                    &keys_cbor,
                    |new_acct| build_and_write_public(requested_level, Some(new_acct.to_string())),
                ) {
                    Ok(committed_account) => {
                        if keys_path.exists() {
                            let _ = fs::remove_file(&keys_path);
                        }
                        Ok((requested_level, Some(committed_account)))
                    }
                    Err(KeychainCommitError::KeychainUnavailable(kc_err)) => {
                        if !accept_weak_custody {
                            return Err(CustodyError::Keychain(format!(
                                "{kc_err}; refusing to fall back to plaintext keys.cbor without --accept-weak-custody"
                            )));
                        }
                        let _consent = WeakCustodyConsent::require(accept_weak_custody)?;
                        tracing::warn!(
                            error = %kc_err,
                            "macOS Keychain unavailable; falling back to plaintext keys.cbor (custody=weak)"
                        );
                        write_file_custody_with_rollback(CustodyLevel::WeakSameUid)
                    }
                    Err(KeychainCommitError::CommitFailed(err)) => Err(err),
                }
            } else {
                // LAYR0_SKIP_KEYCHAIN=1 (headless CI/sandbox): NEVER claim SecureEnclave or
                // Keychain custody while writing plaintext keys to disk!
                let _consent = WeakCustodyConsent::require(accept_weak_custody)?;
                write_file_custody_with_rollback(CustodyLevel::WeakSameUid)
            }
        }
        #[cfg(not(target_os = "macos"))]
        CustodyLevel::SecureEnclave | CustodyLevel::Keychain => {
            let _ = (
                existing_keychain_account,
                accept_weak_custody,
                &keys_path,
                &write_file_custody_with_rollback,
            );
            Err(CustodyError::Keychain(
                "macOS Secure Enclave / Keychain custody is unavailable on this OS".into(),
            ))
        }
        CustodyLevel::DedicatedUid => {
            let _ = (existing_keychain_account, accept_weak_custody);
            write_file_custody_with_rollback(CustodyLevel::DedicatedUid)
        }
        CustodyLevel::WeakSameUid => {
            let _ = existing_keychain_account;
            let _consent = WeakCustodyConsent::require(accept_weak_custody)?;
            write_file_custody_with_rollback(CustodyLevel::WeakSameUid)
        }
    }
}

/// Abstract Keychain store enabling platform-independent crash/rollback testing of
/// Keychain custody mutations and legacy ML-KEM-768 migrations (P1-1).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
trait KeychainStore {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CustodyError>;
    fn set(&self, account: &str, data: &[u8]) -> Result<(), CustodyError>;
    fn delete(&self, account: &str) -> Result<(), CustodyError>;
}

#[cfg(target_os = "macos")]
struct MacosKeychainStore;

#[cfg(target_os = "macos")]
impl KeychainStore for MacosKeychainStore {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CustodyError> {
        macos::keychain_get(account)
    }

    fn set(&self, account: &str, data: &[u8]) -> Result<(), CustodyError> {
        macos::keychain_set(account, data)
    }

    fn delete(&self, account: &str) -> Result<(), CustodyError> {
        macos::keychain_delete(account)
    }
}

#[derive(Debug)]
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
enum KeychainCommitError {
    KeychainUnavailable(CustodyError),
    CommitFailed(CustodyError),
}

/// Choose a Keychain account name strictly distinct from `existing_account` so
/// in-place upgrades (such as legacy ML-KEM-768 migration where `kid` and `entries.len()`
/// do not change) never overwrite the live Keychain item before disk commit succeeds.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn select_non_colliding_keychain_account(
    base_account: &str,
    existing_account: Option<&str>,
) -> String {
    if existing_account != Some(base_account) {
        return base_account.to_string();
    }
    let migrated = format!("{base_account}:mlkem");
    if existing_account != Some(migrated.as_str()) {
        return migrated;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{base_account}:r{seq}")
}

/// Crash-safe two-phase Keychain + public-file commit with non-destructive rollback (P1-1):
/// 1. Select a distinct `new_account != existing_account`.
/// 2. Snapshot any pre-existing secret at `new_account` BEFORE calling `store.set`.
/// 3. Write `new_account` to Keychain, then run `write_public_files(&new_account)`.
/// 4. If `write_public_files` fails:
///    - If `new_account` previously held bytes, **restore** those exact bytes (NEVER delete!).
///    - Otherwise delete only the newly staged `new_account`, leaving `existing_account` intact.
/// 5. ONLY AFTER `write_public_files` succeeds, best-effort delete `existing_account` (if different).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn commit_keychain_bundle_and_public_files<K, W>(
    store: &K,
    base_account: &str,
    existing_account: Option<&str>,
    keys_cbor: &[u8],
    write_public_files: W,
) -> Result<String, KeychainCommitError>
where
    K: KeychainStore,
    W: FnOnce(&str) -> Result<(), CustodyError>,
{
    let new_account = select_non_colliding_keychain_account(base_account, existing_account);
    let prior_at_target = store.get(&new_account).ok().flatten();

    if let Err(kc_err) = store.set(&new_account, keys_cbor) {
        return Err(KeychainCommitError::KeychainUnavailable(kc_err));
    }

    if let Err(disk_err) = write_public_files(&new_account) {
        if let Some(original_bytes) = prior_at_target {
            let _ = store.set(&new_account, &original_bytes);
        } else {
            let _ = store.delete(&new_account);
        }
        return Err(KeychainCommitError::CommitFailed(disk_err));
    }

    if let Some(old_acct) = existing_account {
        if old_acct != new_account {
            let _ = store.delete(old_acct);
        }
    }
    Ok(new_account)
}

fn load_key_bundle(
    state_dir: &Path,
    pub_record: &PublicIdentityRecord,
) -> Result<PersistedKeyBundle, CustodyError> {
    match pub_record.custody_level {
        #[cfg(target_os = "macos")]
        CustodyLevel::SecureEnclave | CustodyLevel::Keychain => {
            if std::env::var("LAYR0_SKIP_KEYCHAIN").as_deref() == Ok("1") {
                return Err(CustodyError::Keychain(format!(
                    "identity uses {} custody in macOS Keychain, but LAYR0_SKIP_KEYCHAIN=1 is set",
                    pub_record.custody_level
                )));
            }
            let account = pub_record
                .keychain_account
                .clone()
                .unwrap_or_else(|| format!("bundle:{}", pub_record.did));
            let raw = macos::keychain_get(&account)?.ok_or_else(|| {
                CustodyError::Keychain(format!(
                    "missing macOS Keychain item for account '{account}'"
                ))
            })?;
            ciborium::from_reader(raw.as_slice())
                .map_err(|e| CustodyError::Codec(format!("decode Keychain key bundle: {e}")))
        }
        #[cfg(not(target_os = "macos"))]
        CustodyLevel::SecureEnclave | CustodyLevel::Keychain => {
            Err(CustodyError::Keychain(format!(
                "identity requires macOS {} custody which is unavailable on this platform",
                pub_record.custody_level
            )))
        }
        CustodyLevel::DedicatedUid | CustodyLevel::WeakSameUid => {
            let keys_path = state_dir.join("keys.cbor");
            linux::verify_key_file_permissions(&keys_path)?;
            let key_bytes = Zeroizing::new(
                fs::read(&keys_path)
                    .map_err(|e| CustodyError::Io(format!("read {}: {e}", keys_path.display())))?,
            );
            ciborium::from_reader(key_bytes.as_slice())
                .map_err(|e| CustodyError::Codec(format!("decode keys.cbor: {e}")))
        }
    }
}

/// Fail-closed check verifying loaded private keys match BOTH `identity.cbor`
/// public metadata AND the active `did:webvh` DID Document (P1 #3).
fn verify_loaded_key_consistency(
    pub_record: &PublicIdentityRecord,
    verified_log: &VerifiedDidLog,
    loaded_mldsa_pub: &MlDsa65PublicKey,
    loaded_x25519: &IdentityKeypair,
    loaded_mlkem768_pub: &[u8; ML_KEM_768_EK_LEN],
    is_legacy_mlkem_migration: bool,
) -> Result<(), CustodyError> {
    let expected_mldsa_b64 = BASE64_STANDARD.encode(loaded_mldsa_pub.as_bytes());
    if pub_record.mldsa65_pub_b64 != expected_mldsa_b64 {
        return Err(CustodyError::Crypto(
            "loaded ML-DSA-65 public key does not match identity.cbor".into(),
        ));
    }
    if pub_record.kid != loaded_mldsa_pub.key_id().to_base58() {
        return Err(CustodyError::Crypto(
            "loaded ML-DSA-65 kid does not match identity.cbor".into(),
        ));
    }
    let expected_x25519_b64 = BASE64_STANDARD.encode(loaded_x25519.public_key().as_bytes());
    if pub_record.x25519_pub_b64 != expected_x25519_b64 {
        return Err(CustodyError::Crypto(
            "loaded X25519 public key does not match identity.cbor".into(),
        ));
    }
    if !is_legacy_mlkem_migration {
        if let Some(ref record_mlkem_b64) = pub_record.mlkem768_pub_b64 {
            let expected_mlkem_b64 = BASE64_STANDARD.encode(loaded_mlkem768_pub);
            if record_mlkem_b64 != &expected_mlkem_b64 {
                return Err(CustodyError::Crypto(
                    "loaded ML-KEM-768 public key does not match identity.cbor".into(),
                ));
            }
        }
    }

    // Cross-check against active verified DID Document.
    let active_mldsa = verified_log.current_mldsa65_keys();
    if !active_mldsa.iter().any(|k| k == loaded_mldsa_pub) {
        return Err(CustodyError::Crypto(
            "loaded ML-DSA-65 public key is not an active assertionMethod in verified did.jsonl"
                .into(),
        ));
    }

    let expected_x25519_mb = encode_x25519_multibase(loaded_x25519.public_key().as_bytes());
    let has_matching_x25519 = verified_log
        .latest()
        .state()
        .get("verificationMethod")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|vms| {
            vms.iter().any(|vm| {
                vm.get("publicKeyMultibase")
                    .and_then(serde_json::Value::as_str)
                    == Some(expected_x25519_mb.as_str())
            })
        });
    if !has_matching_x25519 {
        return Err(CustodyError::Crypto(
            "loaded X25519 public key is not present in verified did.jsonl".into(),
        ));
    }

    let active_mlkem = verified_log.current_mlkem768_keys();
    if !active_mlkem.is_empty() && !active_mlkem.iter().any(|k| k == loaded_mlkem768_pub) {
        return Err(CustodyError::Crypto(
            "loaded ML-KEM-768 public key is not present in verified did.jsonl".into(),
        ));
    }

    Ok(())
}

fn generate_mldsa65_for_platform(
    opts: &InitIdentityOptions,
) -> Result<(CustodyLevel, MlDsa65CustodySigner), CustodyError> {
    if std::env::var("LAYR0_FORCE_WEAK_CUSTODY").as_deref() == Ok("1") {
        let _consent = WeakCustodyConsent::require(opts.accept_weak_custody)?;
        let kp = MlDsa65KeyPair::generate()
            .map_err(|e| CustodyError::Crypto(format!("ML-DSA-65 keygen: {e}")))?;
        return Ok((
            CustodyLevel::WeakSameUid,
            MlDsa65CustodySigner::Software(kp),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        if std::env::var("LAYR0_SKIP_KEYCHAIN").as_deref() == Ok("1") {
            let _consent = WeakCustodyConsent::require(opts.accept_weak_custody)?;
            let kp = MlDsa65KeyPair::generate()
                .map_err(|e| CustodyError::Crypto(format!("ML-DSA-65 keygen: {e}")))?;
            return Ok((
                CustodyLevel::WeakSameUid,
                MlDsa65CustodySigner::Software(kp),
            ));
        }
        if macos::is_se_available() {
            match macos::SecureEnclaveMlDsa65::generate() {
                Ok(se) => {
                    return Ok((
                        CustodyLevel::SecureEnclave,
                        MlDsa65CustodySigner::SecureEnclave(se),
                    ));
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "Secure Enclave ML-DSA-65 generation failed; falling back to Keychain custody"
                    );
                }
            }
        }
        // macOS fallback when SE is unavailable -> Keychain custody (R18 / KTD9).
        let kp = MlDsa65KeyPair::generate()
            .map_err(|e| CustodyError::Crypto(format!("ML-DSA-65 keygen: {e}")))?;
        Ok((CustodyLevel::Keychain, MlDsa65CustodySigner::Software(kp)))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let level =
            linux::detect_linux_custody_level(&opts.allowed_client_uids, opts.accept_weak_custody)?;
        let kp = MlDsa65KeyPair::generate()
            .map_err(|e| CustodyError::Crypto(format!("ML-DSA-65 keygen: {e}")))?;
        Ok((level, MlDsa65CustodySigner::Software(kp)))
    }
}

fn load_mldsa65_from_bundle(
    pub_record: &PublicIdentityRecord,
    bundle: &PersistedKeyBundle,
) -> Result<MlDsa65CustodySigner, CustodyError> {
    // Round-2 SE-to-weak reload fix: load SE dataRepresentation whenever present on macOS
    // (including when SE keygen succeeded but Keychain fallback wrote `keys.cbor` with
    // `custody_level = WeakSameUid`), while still failing closed if `SecureEnclave` is
    // claimed without `se_data_rep_b64`!
    #[cfg(target_os = "macos")]
    if let Some(b64) = bundle.se_data_rep_b64.as_deref() {
        let rep_bytes = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|e| CustodyError::Codec(format!("decode se_data_rep_b64: {e}")))?;
        let se = macos::SecureEnclaveMlDsa65::from_data_representation(rep_bytes)?;
        return Ok(MlDsa65CustodySigner::SecureEnclave(se));
    }
    #[cfg(target_os = "macos")]
    if pub_record.custody_level == CustodyLevel::SecureEnclave {
        return Err(CustodyError::SecureEnclave(
            "missing se_data_rep_b64 in bundle".into(),
        ));
    }

    let seed_b64 = bundle
        .mldsa65_seed_b64
        .as_deref()
        .ok_or_else(|| CustodyError::Crypto("missing ML-DSA-65 seed in key bundle".into()))?;
    let seed_bytes = Zeroizing::new(
        BASE64_STANDARD
            .decode(seed_b64.trim())
            .map_err(|e| CustodyError::Codec(format!("decode mldsa65_seed_b64: {e}")))?,
    );
    let kp = MlDsa65KeyPair::from_seed_slice(&seed_bytes)
        .map_err(|e| CustodyError::Crypto(format!("load ML-DSA-65 seed: {e}")))?;
    let _ = pub_record;
    Ok(MlDsa65CustodySigner::Software(kp))
}

fn next_strict_version_time(entries: &[WebvhLogEntry]) -> String {
    let now = Utc::now().timestamp();
    let last_ts = entries
        .last()
        .and_then(|e| parse_utc_iso8601(&e.version_time).ok())
        .unwrap_or(0);
    let next = (now.max(last_ts + 1)).max(1);
    chrono::DateTime::from_timestamp(next, 0)
        .unwrap_or_else(Utc::now)
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Outcome of [`atomic_write_bytes_checked`], distinguishing failures that occurred
/// *before* `rename()` (disk untouched) from post-rename parent-directory `sync_all()`
/// failures (disk already mutated; callers must freeze/quarantine affected state rather than
/// retrying from stale in-memory state).
#[derive(Debug)]
pub enum AtomicWriteError {
    BeforeRename(CustodyError),
    AfterRenameSync(CustodyError),
}

impl std::fmt::Display for AtomicWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforeRename(e) | Self::AfterRenameSync(e) => write!(f, "{e}"),
        }
    }
}

impl From<AtomicWriteError> for CustodyError {
    fn from(e: AtomicWriteError) -> Self {
        match e {
            AtomicWriteError::BeforeRename(err) | AtomicWriteError::AfterRenameSync(err) => err,
        }
    }
}

/// Atomic write with `O_EXCL` temp file, explicit mode (`0600` for secrets),
/// `sync_all`, parent-directory handle opened **before** `rename()` (so unreadable
/// directories like `0300` fail before mutating disk), atomic rename, and
/// parent-directory fsync.
pub fn atomic_write_bytes_checked(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), AtomicWriteError> {
    let dir = path.parent().ok_or_else(|| {
        AtomicWriteError::BeforeRename(CustodyError::Io(format!(
            "no parent dir for {}",
            path.display()
        )))
    })?;
    fs::create_dir_all(dir).map_err(|e| {
        AtomicWriteError::BeforeRename(CustodyError::Io(format!("create {}: {e}", dir.display())))
    })?;
    let fname = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        AtomicWriteError::BeforeRename(CustodyError::Io(format!(
            "invalid filename {}",
            path.display()
        )))
    })?;

    // Open the parent directory BEFORE creating/renaming so write/search-only dirs (e.g. 0300)
    // fail closed BEFORE `rename()` can mutate on-disk state.
    #[cfg(unix)]
    let dir_handle = File::open(dir).map_err(|e| {
        AtomicWriteError::BeforeRename(CustodyError::Io(format!(
            "open parent dir {}: {e}",
            dir.display()
        )))
    })?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".{fname}.{}.{seq}.{nanos}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = opts.open(&tmp).map_err(|e| {
        AtomicWriteError::BeforeRename(CustodyError::Io(format!(
            "create temp {}: {e}",
            tmp.display()
        )))
    })?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(AtomicWriteError::BeforeRename(CustodyError::Io(format!(
            "write temp {}: {e}",
            tmp.display()
        ))));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(AtomicWriteError::BeforeRename(CustodyError::Io(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        ))));
    }
    #[cfg(unix)]
    dir_handle.sync_all().map_err(|e| {
        AtomicWriteError::AfterRenameSync(CustodyError::Io(format!(
            "fsync parent dir {}: {e}",
            dir.display()
        )))
    })?;
    Ok(())
}

/// Atomic write with `O_EXCL` temp file, explicit mode (`0600` for secrets),
/// `sync_all`, atomic rename, and parent-directory fsync.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CustodyError> {
    atomic_write_bytes_checked(path, bytes, mode).map_err(Into::into)
}

/// Strictly validate a directory search target URI before signing with pure ML-DSA-65
/// RFC 9421 `sig2` (`AgentOp::SignDirectorySearch`).
///
/// Enforces fail-closed anti-signing-oracle guards:
/// - Printable ASCII with no whitespace, control chars, or backslashes (`<= 4096` bytes)
/// - `https://` or `http://` scheme (caller enforces policy/loopback)
/// - No embedded username/password or fragment
/// - Both the raw authority-to-query path AND parsed path MUST be literally `"/search"`
///   (rejects `/./search`, `/a/../search`, `//search`, `/search/`, `/cards`, etc.)
/// - Every query key MUST belong to the known directory search parameter allowlist
///
/// Returns `(parsed_url, normalized_origin)`.
pub fn validate_directory_search_uri(target_uri: &str) -> Result<(reqwest::Url, String), String> {
    const MAX_TARGET_URI_LEN: usize = 4096;
    const ALLOWED_QUERY_KEYS: [&str; 8] = [
        "q",
        "name",
        "capability",
        "domain",
        "min_trust",
        "legacy_did",
        "cursor",
        "limit",
    ];

    if target_uri.is_empty() || target_uri.len() > MAX_TARGET_URI_LEN {
        return Err(format!(
            "directory search target_uri must be 1..={MAX_TARGET_URI_LEN} bytes"
        ));
    }
    if target_uri
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'\\')
    {
        return Err(
            "directory search target_uri contains forbidden control, whitespace, or backslash characters"
                .to_string(),
        );
    }

    let parsed = reqwest::Url::parse(target_uri)
        .map_err(|e| format!("invalid directory search target_uri: {e}"))?;
    if parsed.as_str() != target_uri {
        return Err(format!(
            "directory search target_uri must be in canonical normalized URL form (expected '{}', got '{target_uri}')",
            parsed.as_str()
        ));
    }
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(format!(
            "unsupported directory search scheme '{}'",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "directory search target_uri must not contain embedded credentials".to_string(),
        );
    }
    if parsed.fragment().is_some() {
        return Err("directory search target_uri must not contain a fragment".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "directory search target_uri missing host".to_string())?
        .to_ascii_lowercase();

    // Verify raw path literally equals "/search" before any dot-segment normalization.
    let after_scheme = target_uri
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| "directory search target_uri missing scheme separator".to_string())?;
    let path_start = after_scheme
        .find('/')
        .ok_or_else(|| "directory search target_uri missing '/search' path".to_string())?;
    let raw_path_and_query = &after_scheme[path_start..];
    let raw_path = raw_path_and_query
        .split_once('?')
        .map_or(raw_path_and_query, |(p, _)| p);
    if raw_path != "/search" || parsed.path() != "/search" {
        return Err(format!(
            "directory search target_uri path must be exactly '/search' (got '{raw_path}')"
        ));
    }

    if let Some(raw_query) = parsed.query() {
        if !raw_query.is_empty() {
            for pair in raw_query.split('&') {
                let (key, _val) = pair.split_once('=').ok_or_else(|| {
                    format!("malformed directory search query parameter '{pair}'")
                })?;
                if !ALLOWED_QUERY_KEYS.contains(&key) {
                    return Err(format!(
                        "disallowed directory search query parameter '{key}'"
                    ));
                }
            }
        }
    }

    let origin = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Ok((parsed, origin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::collections::HashMap;

    #[derive(Default)]
    struct MockKeychainStore {
        items: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl KeychainStore for MockKeychainStore {
        fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CustodyError> {
            Ok(self.items.lock().get(account).cloned().map(Zeroizing::new))
        }

        fn set(&self, account: &str, data: &[u8]) -> Result<(), CustodyError> {
            self.items.lock().insert(account.to_string(), data.to_vec());
            Ok(())
        }

        fn delete(&self, account: &str) -> Result<(), CustodyError> {
            self.items.lock().remove(account);
            Ok(())
        }
    }

    #[test]
    fn p1_1_keychain_migration_rollback_preserves_original_identity_on_disk_failure() {
        let store = MockKeychainStore::default();
        let base_acct = "bundle:did:webvh:abc:example.test:QmKid:v1";
        let orig_secret = b"ORIGINAL_LEGACY_KEYCHAIN_BUNDLE_NEVER_DELETE".to_vec();
        let migrated_secret = b"MIGRATED_WITH_MLKEM768_BUNDLE".to_vec();

        store.set(base_acct, &orig_secret).unwrap();

        // 1. Legacy migration where `base_acct == existing_account` and disk write FAILS:
        //    must stage under a distinct account, clean up ONLY the staged account, and
        //    leave the original live Keychain identity 100% intact!
        let err = commit_keychain_bundle_and_public_files(
            &store,
            base_acct,
            Some(base_acct),
            &migrated_secret,
            |staged_acct| {
                assert_ne!(
                    staged_acct, base_acct,
                    "migration must stage under a non-colliding Keychain account"
                );
                Err(CustodyError::Io("simulated ENOSPC on identity.cbor".into()))
            },
        );
        assert!(matches!(err, Err(KeychainCommitError::CommitFailed(_))));
        assert_eq!(
            store.get(base_acct).unwrap().as_deref().map(Vec::as_slice),
            Some(orig_secret.as_slice()),
            "original pre-migration Keychain identity MUST remain intact after rollback"
        );
        assert_eq!(
            store.items.lock().len(),
            1,
            "failed staged account must be cleaned up without touching original"
        );

        // 2. Even if a pre-existing blob ALREADY exists at the target account name (collision)
        //    and disk write FAILS, rollback MUST restore the exact pre-existing bytes (never delete!).
        let target_acct = select_non_colliding_keychain_account(base_acct, Some(base_acct));
        let pre_existing_target = b"PRE_EXISTING_COLLIDING_ITEM".to_vec();
        store.set(&target_acct, &pre_existing_target).unwrap();
        let err2 = commit_keychain_bundle_and_public_files(
            &store,
            base_acct,
            Some(base_acct),
            &migrated_secret,
            |_| Err(CustodyError::Io("simulated EACCES on did.jsonl".into())),
        );
        assert!(matches!(err2, Err(KeychainCommitError::CommitFailed(_))));
        assert_eq!(
            store
                .get(&target_acct)
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(pre_existing_target.as_slice()),
            "rollback must restore pre-existing bytes instead of deleting colliding Keychain item"
        );
        assert_eq!(
            store.get(base_acct).unwrap().as_deref().map(Vec::as_slice),
            Some(orig_secret.as_slice()),
            "original account must still be intact"
        );

        // 3. When disk write SUCCEEDS, the migrated bundle commits to the new account and
        //    the superseded original account is removed post-commit.
        let committed = commit_keychain_bundle_and_public_files(
            &store,
            base_acct,
            Some(base_acct),
            &migrated_secret,
            |_| Ok(()),
        )
        .expect("commit succeeds when disk write succeeds");
        assert_ne!(committed, base_acct);
        assert_eq!(
            store.get(&committed).unwrap().as_deref().map(Vec::as_slice),
            Some(migrated_secret.as_slice())
        );
        assert!(
            store.get(base_acct).unwrap().is_none(),
            "superseded account should be deleted only AFTER disk commit succeeds"
        );
    }

    #[test]
    fn sign_relay_ws_reauth_verifies_under_mldsa65_and_rejects_malformed_inputs() {
        std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
        let dir = tempfile::TempDir::new().unwrap();
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let id = CustodyIdentity::create_and_persist(
            &lock,
            &InitIdentityOptions {
                host: "example.test".to_string(),
                path_segments: vec!["agents".to_string(), "ws-reauth".to_string()],
                with_legacy_ed25519: true,
                accept_weak_custody: true,
                force: true,
                allowed_client_uids: Vec::new(),
            },
        )
        .unwrap();

        let nonce = "AbCdEf0123456789+/==";
        let ts_ms = "1767000000123";
        let sig_b64 = id.sign_relay_ws_reauth(nonce, ts_ms).unwrap();
        let sig_bytes = BASE64_STANDARD.decode(&sig_b64).unwrap();
        let sig = MlDsa65Signature::from_bytes(&sig_bytes).unwrap();
        let expected_msg = format!(
            "layr0-ws-reauth-v2\ndid={}\nnonce={nonce}\ntimestamp={ts_ms}",
            id.did()
        );
        assert!(
            id.mldsa65_public_key()
                .verify(expected_msg.as_bytes(), &sig),
            "ML-DSA-65 signature over layr0-ws-reauth-v2 must verify"
        );

        // Must NOT verify under legacy v1 label.
        let wrong_label = format!(
            "layr0-ws-reauth-v1\ndid={}\nnonce={nonce}\ntimestamp={ts_ms}",
            id.did()
        );
        assert!(!id.mldsa65_public_key().verify(wrong_label.as_bytes(), &sig));

        // Reject hostile / malformed nonces and timestamps (anti-signing-oracle guard).
        for bad_nonce in ["", "has space", "line1\nline2", "cr\r", &"a".repeat(129)] {
            assert!(
                id.sign_relay_ws_reauth(bad_nonce, ts_ms).is_err(),
                "expected rejection for nonce {bad_nonce:?}"
            );
        }
        for bad_ts in ["", "123abc", "123\n456", &"9".repeat(21)] {
            assert!(
                id.sign_relay_ws_reauth(nonce, bad_ts).is_err(),
                "expected rejection for timestamp {bad_ts:?}"
            );
        }
    }
}
