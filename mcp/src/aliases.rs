//! Local peer nicknames / aliases stored in `<state_dir>/aliases.toml`.
//!
//! Aliases map a short, human-readable nickname (e.g. `partner-bot`) to a
//! syntactically valid `did:webvh:...` or `did:key:z...` peer identifier.
//! Resolution is fail-closed:
//! - Any input starting with `did:` (case-insensitive) is parsed strictly as a DID
//!   via [`ValidatedPeerDid::parse`] and is never looked up as an alias.
//! - Any other input must match `^[a-z0-9][a-z0-9_-]{0,63}$` and exist in
//!   `<state_dir>/aliases.toml`; unknown aliases fail closed. (Dots are
//!   reserved for bare-domain addressing so local aliases and domain lookups
//!   remain unambiguous.)
//! - Canonical DIDs are always preserved in wire/RPC calls and JSON outputs;
//!   reverse lookup (`alias_for_did`) is deterministic (lexicographically smallest
//!   alias when multiple aliases point to the same DID).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use layr0_sdk::peer_did::ValidatedPeerDid;

/// Filename inside `<state_dir>` holding local peer aliases.
pub const ALIASES_FILE_NAME: &str = "aliases.toml";

/// Sidecar advisory lock file serializing load-modify-save updates to `aliases.toml`.
const ALIASES_LOCK_FILE_NAME: &str = ".aliases.lock";

/// Maximum alias length in bytes (`^[a-z0-9][a-z0-9_-]{0,63}$`).
pub const MAX_ALIAS_LEN: usize = 64;

/// Maximum readable size of `aliases.toml` (256 KiB).
pub const MAX_ALIASES_FILE_BYTES: u64 = 256 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasesFile {
    #[serde(default)]
    aliases: BTreeMap<String, String>,
}

/// Validated peer alias table loaded from `<state_dir>/aliases.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeerAliases {
    aliases: BTreeMap<String, String>,
}

/// Exclusive advisory lock on `<state_dir>/.aliases.lock`.
/// Never unlinked so concurrent writers always lock the same inode.
struct AliasesLock {
    _file: File,
}

impl AliasesLock {
    fn acquire(state_dir: &Path) -> Result<Self, String> {
        ensure_state_dir_no_chmod_existing(state_dir)?;
        let lock_path = state_dir.join(ALIASES_LOCK_FILE_NAME);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| format!("cannot open alias lock {}: {e}", lock_path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat alias lock {}: {e}", lock_path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "alias lock {} is not a regular file",
                lock_path.display()
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(format!(
                    "failed to lock {}: {}",
                    lock_path.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(Self { _file: file })
    }
}

/// Escape and bound untrusted input for error messages (keeps control chars out of logs/terminals).
fn safe_preview(input: &str) -> String {
    input
        .chars()
        .take(64)
        .flat_map(char::escape_debug)
        .collect()
}

/// Returns `true` when `input` begins with `did:` (ASCII case-insensitive).
pub fn has_did_prefix(input: &str) -> bool {
    input
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"did:"))
}

/// Strictly validate an alias name against `^[a-z0-9][a-z0-9_-]{0,63}$`,
/// explicitly rejecting `did:` prefixes (case-insensitive), dots (reserved for
/// bare-domain addressing), whitespace, and control characters.
pub fn validate_alias_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("invalid peer alias '': alias must not be empty".to_string());
    }
    if has_did_prefix(name) {
        return Err(format!(
            "invalid peer alias '{}': alias names must not start with 'did:'",
            safe_preview(name)
        ));
    }
    if name.len() > MAX_ALIAS_LEN {
        return Err(format!(
            "invalid peer alias '{}': alias exceeds maximum length of {MAX_ALIAS_LEN} characters",
            safe_preview(name)
        ));
    }
    if name
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || !c.is_ascii())
    {
        return Err(format!(
            "invalid peer alias '{}': whitespace, control, and non-ASCII characters are forbidden",
            safe_preview(name)
        ));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "invalid peer alias '{}': must start with a lowercase ASCII letter or digit ([a-z0-9])",
            safe_preview(name)
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(format!(
            "invalid peer alias '{}': must match ^[a-z0-9][a-z0-9_-]{{0,63}}$",
            safe_preview(name)
        ));
    }
    Ok(())
}

/// Validate a target DID (`did:webvh:...` or `did:key:z...`).
pub fn validate_target_did(did: &str) -> Result<ValidatedPeerDid, String> {
    ValidatedPeerDid::parse(did).map_err(|e| e.to_string())
}

/// Safe-open a regular file (`O_NOFOLLOW | O_NONBLOCK` on Unix, rejecting symlinks/FIFOs/dirs)
/// and read at most `MAX_ALIASES_FILE_BYTES`. Returns `Ok(None)` only when the file does not exist.
fn read_aliases_file_bounded(path: &Path) -> Result<Option<String>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("failed to open {}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing to read {}: not a regular file",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_ALIASES_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_ALIASES_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum size of {MAX_ALIASES_FILE_BYTES} bytes",
            path.display()
        ));
    }
    let text =
        String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))?;
    Ok(Some(text))
}

impl PeerAliases {
    /// Canonical path to `<state_dir>/aliases.toml`.
    pub fn path_in(state_dir: &Path) -> PathBuf {
        state_dir.join(ALIASES_FILE_NAME)
    }

    /// Load and validate `<state_dir>/aliases.toml`.
    ///
    /// A missing file returns an empty alias map. Symlinks, non-regular files (FIFOs/dirs),
    /// oversized files (`> 256 KiB`), malformed TOML, or any invalid alias name or target DID
    /// fail closed.
    pub fn load(state_dir: &Path) -> Result<Self, String> {
        let path = Self::path_in(state_dir);
        let Some(text) = read_aliases_file_bounded(&path)? else {
            return Ok(Self::default());
        };
        let parsed: AliasesFile =
            toml::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))?;
        for (name, did) in &parsed.aliases {
            validate_alias_name(name)
                .map_err(|e| format!("invalid {} entry: {e}", path.display()))?;
            validate_target_did(did).map_err(|e| {
                format!(
                    "invalid {} target for alias '{}': {e}",
                    path.display(),
                    safe_preview(name)
                )
            })?;
        }
        Ok(Self {
            aliases: parsed.aliases,
        })
    }

    /// Atomically write `<state_dir>/aliases.toml` with mode `0600` (temp file + fsync + rename).
    /// Does NOT alter permissions on a pre-existing `state_dir`.
    pub fn save(&self, state_dir: &Path) -> Result<PathBuf, String> {
        for (name, did) in &self.aliases {
            validate_alias_name(name)?;
            validate_target_did(did)?;
        }

        ensure_state_dir_no_chmod_existing(state_dir)?;
        let path = Self::path_in(state_dir);
        let rendered = self.render_toml()?;
        atomic_write_private(&path, rendered.as_bytes())?;
        Ok(path)
    }

    /// Serialize load -> mutate -> save under an exclusive advisory `flock` on
    /// `<state_dir>/.aliases.lock` so concurrent `set`/`rm` updates never lose writes.
    pub fn update_locked<F, R>(state_dir: &Path, mutate: F) -> Result<(R, PathBuf), String>
    where
        F: FnOnce(&mut Self) -> Result<R, String>,
    {
        let _lock = AliasesLock::acquire(state_dir)?;
        let mut aliases = Self::load(state_dir)?;
        let result = mutate(&mut aliases)?;
        let path = aliases.save(state_dir)?;
        Ok((result, path))
    }

    /// Render clean TOML with a `[aliases]` table.
    pub fn render_toml(&self) -> Result<String, String> {
        if self.aliases.is_empty() {
            return Ok("[aliases]\n".to_string());
        }
        let file = AliasesFile {
            aliases: self.aliases.clone(),
        };
        toml::to_string_pretty(&file).map_err(|e| format!("serialize aliases.toml: {e}"))
    }

    /// Insert or update an alias after validating both name and DID.
    /// Returns the previous target DID if the alias already existed.
    pub fn set(&mut self, name: &str, did: &str) -> Result<Option<String>, String> {
        validate_alias_name(name)?;
        let validated = validate_target_did(did)?;
        Ok(self
            .aliases
            .insert(name.to_string(), validated.as_str().to_string()))
    }

    /// Remove an alias by name. Returns the removed DID if it existed.
    pub fn remove(&mut self, name: &str) -> Result<Option<String>, String> {
        validate_alias_name(name)?;
        Ok(self.aliases.remove(name))
    }

    /// Look up the DID bound to `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.aliases.get(name).map(String::as_str)
    }

    /// All configured aliases in deterministic lexicographical order.
    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.aliases
    }

    /// Deterministic reverse lookup: returns the lexicographically smallest alias pointing to `did`.
    pub fn alias_for_did(&self, did: &str) -> Option<&str> {
        self.aliases
            .iter()
            .find_map(|(alias, target)| (target == did).then_some(alias.as_str()))
    }

    /// Resolve a peer identifier (`did:...` or alias) fail-closed.
    pub fn resolve_peer_ref(
        &self,
        input: &str,
        state_dir: &Path,
    ) -> Result<ValidatedPeerDid, String> {
        if has_did_prefix(input) {
            return validate_target_did(input);
        }
        if let Err(reason) = validate_alias_name(input) {
            return Err(format!(
                "invalid DID or peer alias '{}': {reason}; expected 'did:webvh:...', 'did:key:z...', or a configured alias",
                safe_preview(input)
            ));
        }
        match self.aliases.get(input) {
            Some(did) => validate_target_did(did),
            None => Err(format!(
                "unknown peer alias '{input}' (not found in {})",
                Self::path_in(state_dir).display()
            )),
        }
    }
}

/// Resolve a peer input (`did:...` or alias) using `<state_dir>/aliases.toml`, fail-closed.
///
/// Inputs starting with `did:` (case-insensitive) are validated strictly as DIDs without
/// consulting `aliases.toml`. Non-DID inputs must match the alias grammar and exist in
/// `<state_dir>/aliases.toml`.
pub fn resolve_peer_in_dir(input: &str, state_dir: &Path) -> Result<ValidatedPeerDid, String> {
    if has_did_prefix(input) {
        return validate_target_did(input);
    }
    if let Err(reason) = validate_alias_name(input) {
        return Err(format!(
            "invalid DID or peer alias '{}': {reason}; expected 'did:webvh:...', 'did:key:z...', or a configured alias",
            safe_preview(input)
        ));
    }
    let aliases = PeerAliases::load(state_dir)?;
    aliases.resolve_peer_ref(input, state_dir)
}

/// Best-effort reverse lookup for JSON output annotation (`peer_alias`).
/// Logs a warning and returns `None` if `aliases.toml` cannot be read or parsed.
pub fn alias_for_did_in_dir(did: &str, state_dir: &Path) -> Option<String> {
    match PeerAliases::load(state_dir) {
        Ok(aliases) => aliases.alias_for_did(did).map(str::to_string),
        Err(e) => {
            tracing::warn!(error = %e, "ignoring unreadable aliases.toml during peer_alias lookup");
            None
        }
    }
}

/// Ensure `dir` exists WITHOUT mutating permissions on any pre-existing directory
/// (e.g. a group-accessible `0750` or `0755` socket directory). Only newly created
/// directories receive mode `0700`.
fn ensure_state_dir_no_chmod_existing(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(parent).map_err(|e| {
                format!(
                    "failed to create parent directory {}: {e}",
                    parent.display()
                )
            })?;
        }
    }
    match fs::create_dir(dir) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    format!(
                        "failed to set 0700 on newly created state directory {}: {e}",
                        dir.display()
                    )
                })?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!(
            "failed to create state directory {}: {e}",
            dir.display()
        )),
    }
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("no parent directory for {}", path.display()))?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(ALIASES_FILE_NAME),
        std::process::id(),
        seq
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp file {}: {e}", tmp_path.display()));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("chmod temp file {}: {e}", tmp_path.display()));
        }
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }

    #[cfg(unix)]
    {
        if let Ok(dir_file) = fs::File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_sdk::webvh::sha256_multihash_b58;

    fn sample_webvh(name: &str) -> String {
        format!(
            "did:webvh:{}:directory.example.com:agents:{name}",
            sha256_multihash_b58(name.as_bytes())
        )
    }

    fn sample_did_key() -> String {
        layr0_core::identity::SigningIdentity::generate().to_did_key()
    }

    fn temp_state_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "layr0-aliases-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn alias_name_validation_strict() {
        for good in ["a", "0", "partner-bot", "bot_1-prod", &"a".repeat(64)] {
            assert!(validate_alias_name(good).is_ok(), "should accept {good:?}");
        }
        for bad in [
            "",
            "did:key:z6MkTest",
            "DID:webvh:abc:example.com",
            "Did:foo",
            "Upper",
            "-leading-dash",
            "_leading_underscore",
            ".leading.dot",
            "bot.1",
            "bot_1.prod",
            "bugs.example.com",
            "has space",
            "tab\there",
            "newline\n",
            "ctrl\x00char",
            "slash/bad",
            "colon:bad",
            "café",
            &"a".repeat(65),
        ] {
            assert!(validate_alias_name(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn set_save_load_remove_and_permissions() {
        let dir = temp_state_dir("roundtrip");
        let did1 = sample_webvh("alpha");
        let did2 = sample_did_key();

        let mut aliases = PeerAliases::load(&dir).unwrap();
        assert!(aliases.entries().is_empty());

        assert_eq!(aliases.set("z-peer", &did1).unwrap(), None);
        assert_eq!(aliases.set("a-peer", &did1).unwrap(), None);
        assert_eq!(aliases.set("key-peer", &did2).unwrap(), None);
        let path = aliases.save(&dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "aliases.toml must be mode 0600");
        }

        let raw = fs::read_to_string(&path).unwrap();
        assert!(
            raw.starts_with("[aliases]\n"),
            "clean [aliases] table: {raw}"
        );

        let loaded = PeerAliases::load(&dir).unwrap();
        assert_eq!(loaded, aliases);
        // Deterministic reverse lookup: lexicographically smallest alias wins.
        assert_eq!(loaded.alias_for_did(&did1), Some("a-peer"));
        assert_eq!(loaded.alias_for_did(&did2), Some("key-peer"));

        // Resolution accepts DIDs directly and resolves aliases fail-closed.
        assert_eq!(
            resolve_peer_in_dir(&did1, &dir).unwrap().as_str(),
            did1.as_str()
        );
        assert_eq!(
            resolve_peer_in_dir("z-peer", &dir).unwrap().as_str(),
            did1.as_str()
        );
        let unknown_err = resolve_peer_in_dir("missing-peer", &dir).unwrap_err();
        assert!(unknown_err.contains("unknown peer alias 'missing-peer'"));

        // DID-prefixed invalid inputs never fall back to alias lookup.
        let bad_did = resolve_peer_in_dir("did:web:example.com", &dir).unwrap_err();
        assert!(bad_did.contains("invalid DID format"));
        let bad_did_upper = resolve_peer_in_dir("DID:webvh:bad", &dir).unwrap_err();
        assert!(bad_did_upper.contains("invalid DID format"));

        let mut loaded = loaded;
        assert_eq!(loaded.remove("a-peer").unwrap(), Some(did1.clone()));
        loaded.save(&dir).unwrap();
        let reloaded = PeerAliases::load(&dir).unwrap();
        assert_eq!(reloaded.alias_for_did(&did1), Some("z-peer"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_fails_closed_on_malformed_or_invalid_entries() {
        let dir = temp_state_dir("malformed");
        let path = PeerAliases::path_in(&dir);

        fs::write(&path, "[aliases\nbroken = true\n").unwrap();
        assert!(PeerAliases::load(&dir).is_err());

        fs::write(&path, "[unknown_table]\nfoo = \"bar\"\n").unwrap();
        assert!(PeerAliases::load(&dir).is_err());

        fs::write(
            &path,
            "[aliases]\n\"BadUpper\" = \"did:key:z6MkAAAAAAAAAAAAAAAAAAAA\"\n",
        )
        .unwrap();
        assert!(PeerAliases::load(&dir).is_err());

        fs::write(&path, "[aliases]\ngood = \"not-a-did\"\n").unwrap();
        assert!(PeerAliases::load(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_preserves_existing_directory_permissions_and_sets_0700_on_new_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_state_dir("preserve-perms");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let did = sample_webvh("perm-check");
        PeerAliases::update_locked(&dir, |a| a.set("peer-a", &did)).unwrap();

        // Pre-existing 0755 directory MUST stay 0755 (never chmodded to 0700).
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755
        );

        // Newly created subdirectory receives 0700.
        let fresh_sub = dir.join("brand-new-state");
        PeerAliases::update_locked(&fresh_sub, |a| a.set("peer-b", &did)).unwrap();
        assert_eq!(
            fs::metadata(&fresh_sub).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_symlink_directory_and_oversized_aliases_file() {
        let dir = temp_state_dir("safe-open");
        let target = dir.join("real-target.toml");
        let did = sample_webvh("sym-target");
        fs::write(&target, format!("[aliases]\npeer = \"{did}\"\n")).unwrap();

        // Symlink MUST fail closed (O_NOFOLLOW).
        let aliases_path = PeerAliases::path_in(&dir);
        std::os::unix::fs::symlink(&target, &aliases_path).unwrap();
        assert!(
            PeerAliases::load(&dir).is_err(),
            "symlink aliases.toml must fail closed"
        );
        fs::remove_file(&aliases_path).unwrap();

        // Directory at aliases.toml MUST fail closed (not a regular file).
        fs::create_dir(&aliases_path).unwrap();
        assert!(
            PeerAliases::load(&dir).is_err(),
            "directory aliases.toml must fail closed"
        );
        fs::remove_dir(&aliases_path).unwrap();

        // Oversized (> 256 KiB) aliases.toml MUST fail closed.
        let huge = format!(
            "[aliases]\n# {}\n",
            "x".repeat(MAX_ALIASES_FILE_BYTES as usize + 64)
        );
        fs::write(&aliases_path, huge).unwrap();
        let err = PeerAliases::load(&dir).unwrap_err();
        assert!(err.contains("exceeds maximum size"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_20_thread_alias_updates_lose_zero_writes() {
        let dir = temp_state_dir("concurrent");
        let mut handles = Vec::new();
        for i in 0..20usize {
            let dir = dir.clone();
            let did = sample_webvh(&format!("peer-{i:02}"));
            let name = format!("peer-{i:02}");
            handles.push(std::thread::spawn(move || {
                PeerAliases::update_locked(&dir, |a| a.set(&name, &did)).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let loaded = PeerAliases::load(&dir).unwrap();
        assert_eq!(
            loaded.entries().len(),
            20,
            "all 20 concurrent alias writes must survive"
        );
        for i in 0..20usize {
            let name = format!("peer-{i:02}");
            let expected = sample_webvh(&name);
            assert_eq!(loaded.get(&name), Some(expected.as_str()));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
