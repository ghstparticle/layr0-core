//! Per-profile capability token for `agent.sock` (`ipc_auth = "token"`).
//!
//! The token stops a client that was given one profile from using another profile's socket. It is
//! checked in addition to the peer UID, never instead of it. A process that runs under the same
//! UID and may read the token file can still use the token, so confine such a process with a
//! sandbox or a separate UID.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rand::RngCore;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Raw token length. The file and `LAYR0_IPC_TOKEN` hold it as 64 hexadecimal characters.
pub const IPC_TOKEN_LEN: usize = 32;
pub const IPC_TOKEN_ENV: &str = "LAYR0_IPC_TOKEN";
pub const IPC_TOKEN_FILE_ENV: &str = "LAYR0_IPC_TOKEN_FILE";

/// 256-bit capability token. `Debug` never prints it, and `==` runs in constant time.
#[derive(Clone)]
pub struct IpcToken(Zeroizing<[u8; IPC_TOKEN_LEN]>);

impl std::fmt::Debug for IpcToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IpcToken(..)")
    }
}

impl PartialEq for IpcToken {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&*other.0))
    }
}

impl Eq for IpcToken {}

impl IpcToken {
    pub(crate) fn from_bytes(bytes: [u8; IPC_TOKEN_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; IPC_TOKEN_LEN] {
        &self.0
    }

    /// The error never contains the text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut bytes = Zeroizing::new([0u8; IPC_TOKEN_LEN]);
        hex::decode_to_slice(text.trim(), &mut *bytes)
            .map_err(|_| "an IPC token must be 64 hexadecimal characters".to_string())?;
        Ok(Self(bytes))
    }

    /// Read a token file. It must be a regular file that only its owner can access.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = Zeroizing::new(read_owned_file(path, 0o077)?);
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Read a token file, or create it with a random token and mode `0600` if there is none.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.symlink_metadata().is_err() {
            Self::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
        }
        Self::load(path)
    }

    fn create(path: &Path) -> std::io::Result<()> {
        let mut raw = Zeroizing::new([0u8; IPC_TOKEN_LEN]);
        rand::rngs::OsRng.fill_bytes(&mut *raw);
        let text = Zeroizing::new(hex::encode(*raw));
        let dir = path.parent().unwrap_or(Path::new("."));
        // Mode 0600. Linked into place complete, so that no reader sees half a token.
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(text.as_bytes())?;
        file.as_file().sync_all()?;
        match file.persist_noclobber(path) {
            Ok(_) => File::open(dir)?.sync_all(),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e.error),
        }
    }
}

/// Read a small UTF-8 file that belongs to this user or root and has none of the mode bits in
/// `forbidden_mode`. Refuses a symlink and anything else that is not a regular file.
pub(crate) fn read_owned_file(path: &Path, forbidden_mode: u32) -> Result<String, String> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let shown = path.display();
    // O_NONBLOCK, so that opening a FIFO cannot hang.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => format!("{shown} must not be a symbolic link"),
            _ => format!("open {shown}: {e}"),
        })?;
    let meta = file.metadata().map_err(|e| format!("stat {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(format!("{shown} must belong to this user or root"));
    }
    if meta.mode() & forbidden_mode != 0 {
        return Err(format!(
            "{shown} has insecure permissions {:04o}; remove {:04o}",
            meta.mode() & 0o7777,
            meta.mode() & forbidden_mode
        ));
    }
    if meta.len() > MAX_BYTES {
        return Err(format!("{shown} is too large"));
    }
    let mut text = String::new();
    file.take(MAX_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| format!("read {shown}: {e}"))?;
    Ok(text)
}

/// Where this client process gets its token. `Debug` never prints a token value.
#[derive(Clone)]
pub enum IpcTokenSource {
    Value(Zeroizing<String>),
    File(PathBuf),
}

impl std::fmt::Debug for IpcTokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Value(_) => f.write_str("Value(..)"),
            Self::File(path) => f.debug_tuple("File").field(path).finish(),
        }
    }
}

impl IpcTokenSource {
    /// `--ipc-token-file` wins over `LAYR0_IPC_TOKEN`, which wins over `LAYR0_IPC_TOKEN_FILE`.
    /// Empty variables count as unset.
    pub fn select(
        flag: Option<PathBuf>,
        env_value: Option<Zeroizing<String>>,
        env_file: Option<PathBuf>,
    ) -> Option<Self> {
        flag.map(Self::File)
            .or_else(|| env_value.filter(|v| !v.trim().is_empty()).map(Self::Value))
            .or_else(|| {
                env_file
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Self::File)
            })
    }

    fn resolve(&self) -> Result<IpcToken, String> {
        match self {
            Self::Value(text) => IpcToken::parse(text).map_err(|e| format!("{IPC_TOKEN_ENV}: {e}")),
            Self::File(path) => IpcToken::load(path),
        }
    }
}

/// Set once by the `layr0` binary before it runs a command. The daemon never reads it.
static CLIENT_SOURCE: OnceLock<IpcTokenSource> = OnceLock::new();

pub fn set_client_source(source: IpcTokenSource) {
    let _ = CLIENT_SOURCE.set(source);
}

/// Resolved when a client connects, so commands that need no daemon ignore a bad setting.
pub(crate) fn client_token() -> Result<Option<IpcToken>, String> {
    CLIENT_SOURCE.get().map(IpcTokenSource::resolve).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn created_token_is_private_random_and_stable() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        let token = IpcToken::load_or_create(&a).unwrap();
        assert_eq!(a.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(IpcToken::load_or_create(&a).unwrap(), token);
        assert_ne!(IpcToken::load_or_create(&b).unwrap(), token);
        assert_eq!(format!("{token:?}"), "IpcToken(..)");
    }

    #[test]
    fn unsafe_or_malformed_token_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t");
        IpcToken::load_or_create(&path).unwrap();
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(IpcToken::load(&link).unwrap_err().contains("symbolic link"));
        assert!(IpcToken::load(dir.path()).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(IpcToken::load(&path).unwrap_err().contains("permissions"));

        let bad = dir.path().join("bad");
        std::fs::write(&bad, "not-a-token").unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).unwrap();
        // An existing file is never replaced, and the error does not repeat its text.
        let error = IpcToken::load_or_create(&bad).unwrap_err();
        assert!(!error.contains("not-a-token"), "{error}");
        assert_eq!(std::fs::read_to_string(&bad).unwrap(), "not-a-token");
    }

    #[test]
    fn client_source_debug_hides_the_token() {
        let secret = "5a".repeat(IPC_TOKEN_LEN);
        let value = IpcTokenSource::Value(Zeroizing::new(secret.clone()));
        let shown = format!("{value:?} {:?}", Some(&value));
        assert!(!shown.contains(&secret), "{shown}");
        assert_eq!(format!("{value:?}"), "Value(..)");
        let file = IpcTokenSource::File(PathBuf::from("/run/t"));
        assert_eq!(format!("{file:?}"), "File(\"/run/t\")");
    }

    #[test]
    fn client_source_precedence() {
        let path = |s: &str| Some(PathBuf::from(s));
        let value = |s: &str| Some(Zeroizing::new(s.to_string()));
        let pick = |flag, value, file| match IpcTokenSource::select(flag, value, file) {
            Some(IpcTokenSource::File(p)) => p.display().to_string(),
            Some(IpcTokenSource::Value(v)) => format!("value:{}", *v),
            None => "none".into(),
        };
        assert_eq!(pick(path("flag"), value("v"), path("env")), "flag");
        assert_eq!(pick(None, value("v"), path("env")), "value:v");
        assert_eq!(pick(None, value(" "), path("env")), "env");
        assert_eq!(pick(None, value(""), path("")), "none");
    }
}
