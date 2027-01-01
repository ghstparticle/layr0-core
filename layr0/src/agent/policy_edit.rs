//! Edits to the peers in `<state_dir>/policy.toml`, made by `layr0 peer` and by the daemon when an
//! invite is redeemed.
//!
//! People edit this file too, so an edit keeps their comments and layout, and it is refused if the
//! file changed after it was read. Layr0's own writers also take turns with an advisory lock.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use toml_edit::{value, Array, DocumentMut, Item, RawString, Table, Value};

use layr0_mcp::leases::PeerLease;

use super::policy::{PeerMode, PolicyConfig};

const LOCK_FILE_NAME: &str = ".policy.lock";

/// Refusal to overwrite a `policy.toml` that someone else changed.
#[derive(Debug)]
pub enum PolicyEditError {
    /// The file on disk is not the one that was read. Nothing was written.
    Conflict(PathBuf),
    Other(String),
}

impl std::fmt::Display for PolicyEditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(path) => write!(
                f,
                "{} changed while this command was running, so nothing was written; save or close \
                 it in your editor and run the command again",
                path.display()
            ),
            Self::Other(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for PolicyEditError {}

/// One change to the peers in `policy.toml`.
#[derive(Clone, Debug)]
pub enum PeerEdit<'a> {
    /// Admit a peer. In open mode every peer is admitted already, so this only sets the lease,
    /// unless `pin` switches the file to an allowlist.
    Add {
        did: &'a str,
        pin: bool,
        lease: Option<PeerLease>,
    },
    /// Remove a peer and its lease. Never changes the mode, so an allowlist that loses its last
    /// entry admits nobody.
    Remove { did: &'a str },
    /// Replace or clear the lease of a peer.
    SetLease {
        did: &'a str,
        lease: Option<PeerLease>,
    },
}

/// `policy.toml` as it was read, before any edit.
#[derive(Clone, Debug)]
pub struct PolicyFile {
    path: PathBuf,
    /// SHA-256 of the bytes on disk, or `None` if there was no file.
    sha256: Option<[u8; 32]>,
    text: String,
    pub config: PolicyConfig,
}

impl PolicyFile {
    /// Read `<state_dir>/policy.toml`. A missing file counts as the default policy.
    pub fn read(state_dir: &Path) -> Result<Self, String> {
        let path = state_dir.join("policy.toml");
        // An edit replaces the file a symlink points to, not the symlink.
        let path = fs::canonicalize(&path).unwrap_or(path);
        let bytes = read_if_present(&path)?;
        let sha256 = bytes.as_deref().map(|b| Sha256::digest(b).into());
        let text = match bytes {
            Some(bytes) => String::from_utf8(bytes)
                .map_err(|_| format!("invalid {}: not UTF-8", path.display()))?,
            None => PolicyConfig::default().render_new()?,
        };
        let (config, _) = PolicyConfig::from_toml(&text)
            .map_err(|e| format!("invalid {}: {e}", path.display()))?;
        Ok(Self {
            path,
            sha256,
            text,
            config,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write `edit` to disk. Returns whether it changed anything.
    pub fn apply(&self, edit: &PeerEdit<'_>) -> Result<bool, PolicyEditError> {
        let edited = edit_text(&self.text, &self.config, edit).map_err(PolicyEditError::Other)?;
        if edited == self.text {
            return Ok(false);
        }
        self.replace(&edited)?;
        Ok(true)
    }

    fn replace(&self, text: &str) -> Result<(), PolicyEditError> {
        let fail = |what: &str, e: &dyn std::fmt::Display| {
            PolicyEditError::Other(format!("{what} {}: {e}", self.path.display()))
        };
        let dir = self
            .path
            .parent()
            .ok_or_else(|| fail("no directory for", &"no parent"))?;
        let _lock = lock(dir).map_err(|e| fail("cannot lock", &e))?;
        self.check_unchanged()?;

        let mut temp = tempfile::Builder::new()
            .prefix(".policy.toml.")
            .tempfile_in(dir)
            .map_err(|e| fail("cannot create a temporary file for", &e))?;
        temp.write_all(text.as_bytes())
            .map_err(|e| fail("cannot write", &e))?;
        #[cfg(unix)]
        self.copy_owner_and_mode(temp.as_file())
            .map_err(|e| fail("cannot keep the owner and mode of", &e))?;
        temp.as_file()
            .sync_all()
            .map_err(|e| fail("cannot sync", &e))?;

        // Editors ignore the lock, so look again as late as possible. A save that lands between
        // this check and the rename cannot be detected.
        self.check_unchanged()?;
        temp.persist(&self.path)
            .map_err(|e| fail("cannot replace", &e.error))?;
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| fail("cannot sync the directory of", &e))
    }

    fn check_unchanged(&self) -> Result<(), PolicyEditError> {
        let bytes = read_if_present(&self.path).map_err(PolicyEditError::Other)?;
        if bytes.map(|b| <[u8; 32]>::from(Sha256::digest(b))) == self.sha256 {
            Ok(())
        } else {
            Err(PolicyEditError::Conflict(self.path.clone()))
        }
    }

    /// The daemon may run as another user than the operator, and must still be able to read the
    /// file afterwards. A new file keeps the temporary file's 0600.
    #[cfg(unix)]
    fn copy_owner_and_mode(&self, temp: &File) -> std::io::Result<()> {
        use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
        if self.sha256.is_none() {
            return Ok(());
        }
        let old = fs::metadata(&self.path)?;
        let new = temp.metadata()?;
        if (old.uid(), old.gid()) != (new.uid(), new.gid()) {
            fchown(temp, Some(old.uid()), Some(old.gid()))?;
        }
        // Whoever can write this file decides who may talk to the agent: never group or others.
        temp.set_permissions(fs::Permissions::from_mode(old.mode() & 0o755))
    }
}

fn read_if_present(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to read {}: {e}", path.display())),
    }
}

/// Released when the file is closed. The lock file stays, so that all writers lock the same inode.
fn lock(dir: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(dir.join(LOCK_FILE_NAME))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(file)
}

/// The policy that `edit` must produce.
fn expected(config: &PolicyConfig, edit: &PeerEdit<'_>) -> PolicyConfig {
    let mut config = config.clone();
    match *edit {
        PeerEdit::Add { did, pin, lease } => {
            if pin {
                config.peer_mode = PeerMode::Allowlist;
            }
            if config.peer_mode == PeerMode::Allowlist
                && !config.allowed_peers.iter().any(|p| p == did)
            {
                config.allowed_peers.push(did.to_string());
            }
            if let Some(lease) = lease {
                config.peer_leases.insert(did.to_string(), lease);
            }
        }
        PeerEdit::Remove { did } => {
            config.allowed_peers.retain(|p| p != did);
            config.peer_leases.remove(did);
        }
        PeerEdit::SetLease { did, lease } => {
            match lease {
                Some(lease) => config.peer_leases.insert(did.to_string(), lease),
                None => config.peer_leases.remove(did),
            };
        }
    }
    config
}

fn edit_text(text: &str, config: &PolicyConfig, edit: &PeerEdit<'_>) -> Result<String, String> {
    let want = expected(config, edit);
    let same = |a: &PolicyConfig, b: &PolicyConfig| -> Result<bool, String> {
        let toml = |c| toml::to_string(c).map_err(|e| e.to_string());
        Ok(toml(a)? == toml(b)?)
    };
    if same(config, &want)? {
        return Ok(text.to_string());
    }

    let mut doc: DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
    // Files from before `peer_mode` have it inferred from the list. Write it down, or removing
    // the last peer would turn an allowlist into an open door.
    if doc.get("peer_mode").and_then(Item::as_str) != Some(want.peer_mode.as_str()) {
        set_value(&mut doc, "peer_mode", want.peer_mode.as_str().into());
    }

    if want.allowed_peers != config.allowed_peers {
        if !doc.contains_key("allowed_peers") {
            doc["allowed_peers"] = value(Array::new());
        }
        let list = doc["allowed_peers"]
            .as_array_mut()
            .ok_or("allowed_peers is not an array")?;
        for index in (0..list.len()).rev() {
            let entry = list.get(index).and_then(Value::as_str);
            if !want.allowed_peers.iter().any(|p| Some(p.as_str()) == entry) {
                remove_entry(list, index);
            }
        }
        for did in &want.allowed_peers {
            if !list.iter().any(|p| p.as_str() == Some(did)) {
                push_entry(list, did);
            }
        }
    }

    if want.peer_leases != config.peer_leases {
        if !doc.contains_key("peer_leases") {
            let mut leases = Table::new();
            leases.set_implicit(true);
            doc["peer_leases"] = Item::Table(leases);
        }
        let leases = doc["peer_leases"]
            .as_table_like_mut()
            .ok_or("peer_leases is not a table")?;
        for did in config.peer_leases.keys() {
            if !want.peer_leases.contains_key(did) {
                leases.remove(did);
            }
        }
        for (did, lease) in &want.peer_leases {
            if config.peer_leases.get(did) == Some(lease) {
                continue;
            }
            if !leases.contains_key(did) {
                leases.insert(did, Item::Table(Table::new()));
            }
            let entry = leases
                .get_mut(did)
                .and_then(Item::as_table_like_mut)
                .ok_or("a peer_leases entry is not a table")?;
            for (key, text) in [
                ("expires_at", lease.expires_at.to_string()),
                ("on_expiry", lease.on_expiry.to_string()),
            ] {
                match entry.get_mut(key).and_then(Item::as_value_mut) {
                    Some(old) => replace_value(old, text.into()),
                    None => {
                        entry.insert(key, value(text));
                    }
                }
            }
        }
    }

    let mut edited = doc.to_string();
    // `toml_edit` writes line feeds only.
    if text.contains('\n') && text.matches('\n').count() == text.matches("\r\n").count() {
        edited = edited.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    // Whatever layout the file had, never write one that means something else.
    let (parsed, _) = PolicyConfig::from_toml(&edited)
        .map_err(|e| format!("cannot edit policy.toml automatically ({e}); edit it by hand"))?;
    if !same(&parsed, &want)? {
        return Err("cannot edit this policy.toml automatically; edit it by hand".to_string());
    }
    Ok(edited)
}

fn set_value(doc: &mut DocumentMut, key: &str, new: Value) {
    match doc.get_mut(key).and_then(Item::as_value_mut) {
        Some(old) => replace_value(old, new),
        None => doc[key] = value(new),
    }
}

/// Replace a value and keep the spacing and comments around it.
fn replace_value(old: &mut Value, new: Value) {
    let decor = old.decor().clone();
    *old = new;
    *old.decor_mut() = decor;
}

fn raw(text: Option<&RawString>) -> String {
    text.and_then(RawString::as_str)
        .unwrap_or_default()
        .to_string()
}

/// Append to an array, on a line of its own if the array has one entry per line.
fn push_entry(list: &mut Array, did: &str) {
    let trailing = raw(Some(list.trailing()));
    let first_prefix = list.get(0).map(|v| raw(v.decor().prefix()));
    let one_per_line = first_prefix.as_deref().unwrap_or(&trailing).contains('\n');
    if !one_per_line {
        list.push(did);
        return;
    }
    let indent = first_prefix
        .as_deref()
        .and_then(|prefix| prefix.rsplit('\n').next())
        .unwrap_or("  ")
        .to_string();
    // Text after the last entry, including a comment on its line, stays before the new entry.
    let mut before = String::new();
    if let Some(last) = list.len().checked_sub(1).and_then(|i| list.get_mut(i)) {
        before = raw(last.decor().suffix());
        last.decor_mut().set_suffix("");
    }
    before.push_str(&trailing);
    let prefix = format!("{}\n{indent}", before.trim_end());
    list.push_formatted(Value::from(did).decorated(prefix, ""));
    list.set_trailing("\n");
    list.set_trailing_comma(true);
}

/// Remove an array entry together with the comment on its own line. In TOML that comment belongs
/// to whatever follows the entry, and the entry's prefix holds the comment of the line before.
fn remove_entry(list: &mut Array, index: usize) {
    let removed = list.remove(index);
    let before = raw(removed.decor().prefix());
    let next = list.get(index).map(|v| raw(v.decor().prefix()));
    let after = next.clone().unwrap_or_else(|| raw(Some(list.trailing())));
    let kept = match (before.rfind('\n'), after.find('\n')) {
        (Some(end), Some(start)) => format!("{}{}", &before[..end], &after[start..]),
        _ if index == 0 && next.is_some() => before,
        _ => after,
    };
    match list.get_mut(index) {
        Some(value) => value.decor_mut().set_prefix(kept),
        None => list.set_trailing(kept),
    }
    if list.is_empty() {
        list.set_trailing_comma(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_mcp::leases::{OnExpiry, Timestamp};

    const LEASE: PeerLease = PeerLease {
        expires_at: Timestamp(1_800_000_000),
        on_expiry: OnExpiry::Demote,
    };

    fn edit(text: &str, edit: PeerEdit<'_>) -> String {
        let (config, _) = PolicyConfig::from_toml(text).unwrap();
        edit_text(text, &config, &edit).unwrap()
    }

    fn add(did: &str) -> PeerEdit<'_> {
        PeerEdit::Add {
            did,
            pin: false,
            lease: None,
        }
    }

    #[test]
    fn edits_keep_comments_and_layout() {
        let text = "\
# Who may talk to us.
peer_mode   =   \"allowlist\" # keep closed
allowed_peers = [
    # Work
    \"did:a\", # Alice
    \"did:b\", # Bob
]
max_ttl_secs = 60
";
        let added = edit(text, add("did:c"));
        assert_eq!(
            added,
            text.replace("# Bob\n", "# Bob\n    \"did:c\",\n"),
            "{added}"
        );
        assert_eq!(edit(&added, PeerEdit::Remove { did: "did:c" }), text);
        assert_eq!(
            edit(text, PeerEdit::Remove { did: "did:b" }),
            text.replace("    \"did:b\", # Bob\n", "")
        );
        assert_eq!(
            edit(text, PeerEdit::Remove { did: "did:a" }),
            text.replace("    \"did:a\", # Alice\n", "")
        );
        // A second `add` changes nothing at all.
        assert_eq!(edit(text, add("did:a")), text);
    }

    #[test]
    fn unusual_layouts_still_mean_the_right_thing() {
        for list in [
            "[]",
            "[ ]",
            "[\n]",
            "[\n  # nobody yet\n]",
            "[\"did:a\"]",
            "[ \"did:a\", \"did:b\" ]",
            "[\"did:a\",\n \"did:b\"]",
            "[\n  \"did:a\",\n  \"did:b\" # no comma\n]",
            "[\n  'did:a' # x\n  , 'did:b'\n]",
            "[\"did:a\", \"did:a\",]",
        ] {
            let text = format!("peer_mode = \"allowlist\"\nallowed_peers = {list}\n");
            let before = PolicyConfig::from_toml(&text).unwrap().0.allowed_peers;
            for did in ["did:a", "did:b", "did:c"] {
                // `edit_text` itself verifies the result.
                let added = edit(&text, add(did));
                let removed = edit(&added, PeerEdit::Remove { did });
                let left = PolicyConfig::from_toml(&removed).unwrap().0;
                assert_eq!(left.peer_mode, PeerMode::Allowlist);
                let want: Vec<_> = before.iter().filter(|p| *p != did).cloned().collect();
                assert_eq!(left.allowed_peers, want, "{removed}");
            }
        }
    }

    #[test]
    fn removing_the_last_peer_never_opens_an_older_file() {
        let left = edit(
            "allowed_peers = [\"did:a\"]\n",
            PeerEdit::Remove { did: "did:a" },
        );
        let (config, mode_was_set) = PolicyConfig::from_toml(&left).unwrap();
        assert!(mode_was_set, "{left}");
        assert_eq!(config.peer_mode, PeerMode::Allowlist);
        assert!(config.allowed_peers.is_empty());
    }

    #[test]
    fn open_mode_changes_only_with_pin() {
        let text = "peer_mode = \"open\"\nallowed_peers = []\n";
        assert_eq!(edit(text, add("did:a")), text);
        let leased = edit(
            text,
            PeerEdit::Add {
                did: "did:a",
                pin: false,
                lease: Some(LEASE),
            },
        );
        assert_eq!(
            leased,
            format!(
                "{text}\n[peer_leases.\"did:a\"]\nexpires_at = \"2027-01-15T08:00:00Z\"\n\
                 on_expiry = \"demote\"\n"
            )
        );
        let pinned = edit(
            &leased,
            PeerEdit::Add {
                did: "did:b",
                pin: true,
                lease: None,
            },
        );
        let config = PolicyConfig::from_toml(&pinned).unwrap().0;
        assert_eq!(config.peer_mode, PeerMode::Allowlist);
        assert_eq!(config.allowed_peers, ["did:b"]);
        assert_eq!(config.peer_leases["did:a"], LEASE);
        let cleared = edit(
            &leased,
            PeerEdit::SetLease {
                did: "did:a",
                lease: None,
            },
        );
        assert_eq!(cleared, text);
    }

    #[test]
    fn windows_line_endings_are_kept() {
        let text = "peer_mode = \"allowlist\"\r\nallowed_peers = [\r\n  \"did:a\",\r\n]\r\n";
        assert_eq!(
            edit(text, add("did:b")),
            text.replace("\"did:a\",\r\n", "\"did:a\",\r\n  \"did:b\",\r\n")
        );
    }

    #[test]
    fn a_change_by_someone_else_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let missing = PolicyFile::read(dir.path()).unwrap();
        fs::write(&path, "peer_mode = \"allowlist\"\n").unwrap();
        let read = PolicyFile::read(dir.path()).unwrap();
        let by_hand = "peer_mode = \"allowlist\"\nallowed_peers = [\"did:x\"]\n";
        fs::write(&path, by_hand).unwrap();
        for stale in [missing, read] {
            let pin = PeerEdit::Add {
                did: "did:a",
                pin: true,
                lease: None,
            };
            let result = stale.apply(&pin);
            assert!(matches!(result, Err(PolicyEditError::Conflict(_))));
            assert_eq!(fs::read_to_string(&path).unwrap(), by_hand);
        }
        let leftovers = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(leftovers, 2, "policy.toml and its lock");
    }

    #[test]
    fn peer_edit_preserves_wake_table_intact() {
        let dir = tempfile::TempDir::new().unwrap();
        let policy_path = dir.path().join("policy.toml");
        fs::write(
            &policy_path,
            r#"peer_mode = "open"
allowed_peers = []

[wake]
enabled = true
mode = "command"
debounce_ms = 250
timeout_ms = 5000
command = ["/usr/bin/true"]
"#,
        )
        .unwrap();

        let file = PolicyFile::read(dir.path()).unwrap();
        assert!(file
            .apply(&PeerEdit::Add {
                did: "did:webvh:abc:example.com:agents:bob",
                pin: true,
                lease: None,
            })
            .unwrap());

        let reloaded = PolicyFile::read(dir.path()).unwrap();
        assert_eq!(reloaded.config.peer_mode, PeerMode::Allowlist);
        assert_eq!(
            reloaded.config.allowed_peers,
            vec!["did:webvh:abc:example.com:agents:bob"]
        );
        let wake = reloaded.config.wake.expect("wake table preserved");
        assert!(wake.enabled);
        assert_eq!(wake.debounce_ms, 250);
        assert_eq!(wake.command, vec!["/usr/bin/true"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_file_is_private_and_an_old_one_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let pin = |did| {
            let edit = PeerEdit::Add {
                did,
                pin: true,
                lease: None,
            };
            PolicyFile::read(dir.path()).unwrap().apply(&edit).unwrap()
        };
        assert!(pin("did:a"));
        assert_eq!(mode(), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(pin("did:b"));
        assert_eq!(mode(), 0o644);
        assert!(!pin("did:b"));
    }
}
