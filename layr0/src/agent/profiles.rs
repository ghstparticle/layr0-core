//! Several identities in one `layr0 agent` process (`--profiles-config`).
//!
//! Each profile is a complete [`AgentDaemon`] with its own state directory, lock, keys, policy,
//! sessions, sockets, and relay connection. A client connection holds only the `AgentDaemon` of
//! the socket it arrived on, so it has no path to another profile. The table of all profiles
//! belongs to [`ProfileHost`] and to the read-only control socket.
//!
//! Guide: `docs/multi-profile-daemon.md`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::agent::ipc_token::{read_owned_file, IpcToken};
use crate::agent::socket::{extract_peer_credentials, read_cbor_frame, write_cbor_frame};
use crate::agent::{
    bind_unix_socket_safely, socket_inode, AgentDaemon, AgentDaemonConfig, DaemonHandle,
};
use crate::custody::CustodyIdentity;

/// How long a stopping profile lets open requests finish.
const REQUEST_GRACE: Duration = Duration::from_secs(2);
/// How long to wait for a profile to stop. Only a pending Keychain dialog takes longer.
const STOP_DEADLINE: Duration = Duration::from_secs(10);
const RETRY_INITIAL: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// Control connections served at once. More wait in the socket's backlog.
const MAX_CONTROL_CONNECTIONS: usize = 16;

// ---------------------------------------------------------------------------------------------
// Configuration file
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    version: u32,
    #[serde(default)]
    daemon: DaemonSection,
    #[serde(default)]
    profiles: Vec<ProfileSection>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DaemonSection {
    control_socket: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum IpcAuth {
    #[default]
    PeerCred,
    Token,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileSection {
    name: String,
    state_dir: PathBuf,
    relay_url: Option<String>,
    require_pq: Option<bool>,
    #[serde(default)]
    ipc_auth: IpcAuth,
    ipc_token_file: Option<PathBuf>,
    #[serde(default)]
    allowed_uids: Vec<u32>,
}

/// One validated `[[profiles]]` entry. A reload restarts a profile if any field changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileSpec {
    pub name: String,
    /// Canonical path.
    pub state_dir: PathBuf,
    /// `None` uses the daemon's `--relay-url`.
    pub relay_url: Option<String>,
    /// `None` uses the daemon's `--require-pq`.
    pub require_pq: Option<bool>,
    /// Set when `ipc_auth = "token"`.
    pub ipc_token_file: Option<PathBuf>,
    pub allowed_uids: Vec<u32>,
}

/// A validated `profiles.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfilesConfig {
    pub control_socket: PathBuf,
    pub profiles: Vec<ProfileSpec>,
}

impl ProfilesConfig {
    /// Read and validate the whole file. Any problem in it refuses all of it.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = read_owned_file(path, 0o022)?;
        let parent = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let config_dir = parent
            .canonicalize()
            .map_err(|e| format!("{}: {e}", parent.display()))?;
        Self::parse(&text, &config_dir).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn parse(text: &str, config_dir: &Path) -> Result<Self, String> {
        let file: ConfigFile = toml::from_str(text).map_err(|e| e.to_string())?;
        if file.version != 1 {
            return Err(format!("unsupported version {}; expected 1", file.version));
        }
        if file.profiles.is_empty() {
            return Err("no [[profiles]] entry".to_string());
        }

        let mut names = HashSet::new();
        let mut state_dirs = HashSet::new();
        let mut dids = HashSet::new();
        // Every path this process creates. No two of them may be the same.
        let mut files = HashSet::new();
        let mut profiles = Vec::with_capacity(file.profiles.len());
        for section in file.profiles {
            let name = section.name.clone();
            let spec = section
                .validate()
                .map_err(|e| format!("profile {name:?}: {e}"))?;
            let fail = |what: &str| Err(format!("profile {name:?}: {what}"));

            if !names.insert(spec.name.clone()) {
                return fail("another profile has this name");
            }
            // Device and inode also match symlinks, bind mounts, and other spellings of a path on
            // a file system that ignores case.
            let meta = fs::metadata(&spec.state_dir)
                .map_err(|e| format!("{}: {e}", spec.state_dir.display()))?;
            if !state_dirs.insert((meta.dev(), meta.ino())) {
                return fail("another profile has this state_dir");
            }
            // A state directory without a readable identity is that profile's own failure.
            if let Ok(record) = CustodyIdentity::read_public_record(&spec.state_dir) {
                if !dids.insert(record.did) {
                    return fail("another profile has this DID; is state_dir a copy?");
                }
            }
            files.insert(spec.state_dir.join("agent.sock"));
            files.insert(spec.state_dir.join("operator.sock"));
            if let Some(token) = &spec.ipc_token_file {
                if !files.insert(token.clone()) {
                    return fail("another profile or socket uses this ipc_token_file");
                }
            }
            profiles.push(spec);
        }

        let control_socket = match file.daemon.control_socket {
            Some(path) => {
                resolve_file_path(&path).map_err(|e| format!("daemon.control_socket: {e}"))?
            }
            None => config_dir.join("daemon.sock"),
        };
        for path in [control_socket.clone(), control_lock_path(&control_socket)] {
            if !files.insert(path.clone()) {
                return Err(format!(
                    "daemon.control_socket needs {}, which a profile uses",
                    path.display()
                ));
            }
        }
        Ok(Self {
            control_socket,
            profiles,
        })
    }
}

impl ProfileSection {
    fn validate(self) -> Result<ProfileSpec, String> {
        if !is_slug(&self.name) {
            return Err("name must match [a-z0-9][a-z0-9_-]{0,63}".to_string());
        }
        let state_dir = expand_absolute(&self.state_dir)
            .and_then(|dir| {
                dir.canonicalize()
                    .map_err(|e| format!("{}: {e}", dir.display()))
            })
            .map_err(|e| format!("state_dir: {e}"))?;
        if !state_dir.is_dir() {
            return Err("state_dir is not a directory".to_string());
        }
        if let Some(url) = &self.relay_url {
            let url = reqwest::Url::parse(url).map_err(|e| format!("relay_url: {e}"))?;
            if !url.username().is_empty() || url.password().is_some() {
                return Err("relay_url must not contain credentials".to_string());
            }
        }
        let ipc_token_file = match (self.ipc_auth, self.ipc_token_file) {
            (IpcAuth::PeerCred, None) => None,
            (IpcAuth::PeerCred, Some(_)) => {
                return Err("ipc_token_file needs ipc_auth = \"token\"".to_string());
            }
            (IpcAuth::Token, None) => Some(state_dir.join("ipc.token")),
            (IpcAuth::Token, Some(path)) => {
                Some(resolve_file_path(&path).map_err(|e| format!("ipc_token_file: {e}"))?)
            }
        };
        // Naming only the daemon's own UID is the default, not a separate client UID.
        let mut allowed_uids = self.allowed_uids;
        if allowed_uids == [unsafe { libc::geteuid() }] {
            allowed_uids.clear();
        }
        Ok(ProfileSpec {
            name: self.name,
            state_dir,
            relay_url: self.relay_url,
            require_pq: self.require_pq,
            ipc_token_file,
            allowed_uids,
        })
    }
}

fn is_slug(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && !matches!(bytes[0], b'_' | b'-')
        && bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Expand a leading `~/` and require an absolute path.
fn expand_absolute(path: &Path) -> Result<PathBuf, String> {
    let path = match path.strip_prefix("~") {
        Ok(rest) => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?).join(rest),
        Err(_) => path.to_path_buf(),
    };
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(format!("{} is not an absolute path", path.display()))
    }
}

/// Like [`expand_absolute`], with the directory made canonical. The file need not exist.
fn resolve_file_path(path: &Path) -> Result<PathBuf, String> {
    let path = expand_absolute(path)?;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(format!("{} is not a file path", path.display()));
    };
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir.join(name))
}

// ---------------------------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProfileState {
    Starting,
    Running,
    /// Not running. The daemon tries again, at most a minute apart.
    Failed,
}

/// Health of one profile. Holds no secrets, no peer DIDs, and no message data.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileStatus {
    pub name: String,
    pub state: ProfileState,
    pub did: Option<String>,
    pub daemon_boot_id: Option<String>,
    pub relay_url: Option<String>,
    pub relay_transport: Option<String>,
    pub relay_ws_connected: bool,
    pub peer_count: usize,
    /// Why the profile is not running.
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostStatus {
    pub pid: u32,
    pub profiles: Vec<ProfileStatus>,
}

/// The only request the control socket knows.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum ControlRequest {
    DaemonStatus,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum ControlResponse {
    DaemonStatus(HostStatus),
    Error { message: String },
}

enum Phase {
    Starting,
    /// `Weak`, so that a status request cannot keep a stopped profile and its lock alive.
    Running {
        did: String,
        daemon: Weak<AgentDaemon>,
    },
    Failed(String),
}

type SharedPhase = Arc<Mutex<Phase>>;
type PhaseTable = Arc<Mutex<BTreeMap<String, SharedPhase>>>;

fn profile_status(name: &str, phase: &Mutex<Phase>) -> ProfileStatus {
    let mut status = ProfileStatus {
        name: name.to_string(),
        state: ProfileState::Starting,
        did: None,
        daemon_boot_id: None,
        relay_url: None,
        relay_transport: None,
        relay_ws_connected: false,
        peer_count: 0,
        error: None,
    };
    match &*phase.lock() {
        Phase::Starting => {}
        Phase::Failed(error) => {
            status.state = ProfileState::Failed;
            status.error = Some(error.clone());
        }
        Phase::Running { did, daemon } => {
            status.did = Some(did.clone());
            if let Some(daemon) = daemon.upgrade() {
                status.state = ProfileState::Running;
                status.daemon_boot_id = Some(daemon.boot_id().to_string());
                status.relay_url = daemon.current_relay_url();
                status.relay_transport = daemon.current_relay_transport();
                status.relay_ws_connected = daemon.is_relay_ws_connected();
                status.peer_count = daemon.peer_count();
            }
        }
    }
    status
}

fn host_status(phases: &PhaseTable) -> HostStatus {
    HostStatus {
        pid: std::process::id(),
        profiles: phases
            .lock()
            .iter()
            .map(|(name, phase)| profile_status(name, phase))
            .collect(),
    }
}

/// Ask a running daemon for the health of its profiles.
pub async fn query_status(control_socket: &Path) -> Result<HostStatus, String> {
    let exchange = async {
        let mut stream = UnixStream::connect(control_socket).await?;
        write_cbor_frame(&mut stream, &to_cbor(&ControlRequest::DaemonStatus)?).await?;
        read_cbor_frame(&mut stream).await
    };
    let shown = control_socket.display();
    let answer = tokio::time::timeout(CONTROL_TIMEOUT, exchange)
        .await
        .map_err(|_| format!("{shown} did not answer"))?
        .map_err(|e| format!("{shown}: {e}"))?;
    match ciborium::from_reader(answer.as_slice()) {
        Ok(ControlResponse::DaemonStatus(status)) => Ok(status),
        Ok(ControlResponse::Error { message }) => Err(format!("{shown}: {message}")),
        Err(e) => Err(format!("{shown}: {e}")),
    }
}

fn to_cbor<T: Serialize>(value: &T) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).map_err(std::io::Error::other)?;
    Ok(bytes)
}

async fn serve_control(listener: UnixListener, phases: PhaseTable) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONNECTIONS));
    loop {
        let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((stream, _)) => {
                let phases = Arc::clone(&phases);
                tokio::spawn(async move {
                    let _slot = slot;
                    let _ =
                        tokio::time::timeout(CONTROL_TIMEOUT, answer_control(stream, phases)).await;
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "control socket accept error");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn answer_control(mut stream: UnixStream, phases: PhaseTable) -> std::io::Result<()> {
    let creds = extract_peer_credentials(&stream)?;
    let request = read_cbor_frame(&mut stream).await?;
    let response = if creds.uid != unsafe { libc::geteuid() } {
        ControlResponse::Error {
            message: "unauthorized".to_string(),
        }
    } else {
        match ciborium::from_reader(request.as_slice()) {
            Ok(ControlRequest::DaemonStatus) => ControlResponse::DaemonStatus(host_status(&phases)),
            Err(_) => ControlResponse::Error {
                message: "unknown request".to_string(),
            },
        }
    };
    write_cbor_frame(&mut stream, &to_cbor(&response)?).await
}

// ---------------------------------------------------------------------------------------------
// One profile
// ---------------------------------------------------------------------------------------------

/// DIDs and tokens of the profiles that run now. The configuration check sees only what was on
/// disk then; this also covers an identity or a token file that was copied in later.
#[derive(Clone, Default)]
struct Claims(Arc<Mutex<Vec<Claim>>>);

struct Claim {
    profile: String,
    did: String,
    token: Option<IpcToken>,
}

/// Gives the claim back when dropped.
struct ClaimGuard {
    claims: Claims,
    did: String,
}

impl Claims {
    fn claim(
        &self,
        profile: &str,
        did: &str,
        token: Option<IpcToken>,
    ) -> Result<ClaimGuard, String> {
        let mut held = self.0.lock();
        for other in held.iter() {
            if other.did == did {
                return Err(format!("profile {:?} already runs this DID", other.profile));
            }
            if token.is_some() && other.token == token {
                return Err(format!(
                    "profile {:?} has the same IPC token",
                    other.profile
                ));
            }
        }
        held.push(Claim {
            profile: profile.to_string(),
            did: did.to_string(),
            token,
        });
        Ok(ClaimGuard {
            claims: self.clone(),
            did: did.to_string(),
        })
    }
}

impl Drop for ClaimGuard {
    fn drop(&mut self) {
        self.claims.0.lock().retain(|claim| claim.did != self.did);
    }
}

/// Settings that every profile shares.
#[derive(Clone)]
struct Shared {
    template: AgentDaemonConfig,
    claims: Claims,
}

struct RunningProfile {
    handle: DaemonHandle,
    did: String,
    _claim: ClaimGuard,
}

async fn start_profile(spec: &ProfileSpec, shared: &Shared) -> Result<RunningProfile, String> {
    let did = CustodyIdentity::read_public_record(&spec.state_dir)
        .map_err(|e| e.to_string())?
        .did;
    let token = spec
        .ipc_token_file
        .as_deref()
        .map(IpcToken::load_or_create)
        .transpose()?;
    let claim = shared.claims.claim(&spec.name, &did, token.clone())?;

    let mut config = shared.template.clone();
    config.state_dir = spec.state_dir.clone();
    config.socket_path = spec.state_dir.join("agent.sock");
    config.operator_socket_path = spec.state_dir.join("operator.sock");
    config.allowed_uids = spec.allowed_uids.clone();
    config.ipc_token = token;
    if spec.relay_url.is_some() {
        config.relay_url = spec.relay_url.clone();
    }
    if let Some(require_pq) = spec.require_pq {
        config.require_pq = require_pq;
    }
    let daemon = AgentDaemon::start(config)
        .await
        .map_err(|e| e.to_string())?;
    // `start` read the identity again, now under the lock.
    if daemon.did().await != did {
        return Err("the identity changed during startup".to_string());
    }
    let handle = daemon.spawn_serving().await.map_err(|e| e.to_string())?;
    Ok(RunningProfile {
        handle,
        did,
        _claim: claim,
    })
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    // An error means that the host is gone, which also means stop.
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Keep one profile running until `stop`. Its failures stay here.
async fn supervise(
    spec: ProfileSpec,
    shared: Shared,
    phase: SharedPhase,
    mut stop: watch::Receiver<bool>,
) {
    let name = spec.name.clone();
    let mut delay = RETRY_INITIAL;
    let mut reported = None;
    loop {
        // On its own thread: reading keys can block for as long as a Keychain dialog is open.
        let attempt = {
            let (spec, shared, mut stop) = (spec.clone(), shared.clone(), stop.clone());
            let runtime = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = stopped(&mut stop) => None,
                        result = start_profile(&spec, &shared) => Some(result),
                    }
                })
            })
        };
        let error = match attempt.await {
            Ok(None) => return,
            Ok(Some(Ok(mut running))) => {
                *phase.lock() = Phase::Running {
                    did: running.did.clone(),
                    daemon: Arc::downgrade(&running.handle.daemon),
                };
                eprintln!(
                    "layr0 agent: profile {name} listening on {} (udp {})",
                    running.handle.socket_path().display(),
                    running.handle.listen_addr()
                );
                reported = None;
                let started = tokio::time::Instant::now();
                let stopping = tokio::select! {
                    _ = stopped(&mut stop) => true,
                    _ = running.handle.task_ended() => false,
                };
                running.handle.shutdown_and_release(REQUEST_GRACE).await;
                if stopping {
                    eprintln!("layr0 agent: profile {name} stopped");
                    return;
                }
                if started.elapsed() > RETRY_MAX {
                    delay = RETRY_INITIAL;
                }
                "a background task failed".to_string()
            }
            Ok(Some(Err(error))) => error,
            Err(_) => "startup failed unexpectedly".to_string(),
        };
        if reported.as_ref() != Some(&error) {
            eprintln!(
                "layr0 agent: profile {name} is not running, will retry: {}",
                crate::verify::sanitize_terminal_str(&error)
            );
            reported = Some(error.clone());
        }
        *phase.lock() = Phase::Failed(error);
        tokio::select! {
            _ = stopped(&mut stop) => return,
            _ = tokio::time::sleep(delay) => {}
        }
        delay = (delay * 2).min(RETRY_MAX);
    }
}

struct Profile {
    spec: ProfileSpec,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Stop profiles, all at the same time.
async fn stop_profiles(profiles: Vec<Profile>) {
    for profile in &profiles {
        let _ = profile.stop.send(true);
    }
    let deadline = tokio::time::Instant::now() + STOP_DEADLINE;
    for profile in profiles {
        if tokio::time::timeout_at(deadline, profile.task)
            .await
            .is_err()
        {
            // It stops by itself once the call that blocks it returns.
            eprintln!(
                "layr0 agent: profile {} is still stopping",
                profile.spec.name
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// All profiles
// ---------------------------------------------------------------------------------------------

/// Names of the profiles that a reload touched.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reload {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub restarted: Vec<String>,
}

/// A running multi-profile daemon.
pub struct ProfileHost {
    config_path: PathBuf,
    control_socket: PathBuf,
    control_inode: Option<(u64, u64)>,
    control_task: JoinHandle<()>,
    /// Held for the life of the daemon, so that a second one cannot take over the socket.
    _control_lock: File,
    shared: Shared,
    profiles: BTreeMap<String, Profile>,
    phases: PhaseTable,
}

impl ProfileHost {
    /// Validate the configuration, then start every profile in the background. `template` holds
    /// the settings that profiles share; each profile replaces its paths and its own settings.
    /// A profile that cannot start is reported and retried, and does not affect the others.
    pub async fn start(config_path: PathBuf, template: AgentDaemonConfig) -> Result<Self, String> {
        let config = ProfilesConfig::load(&config_path)?;
        let control_lock = lock_control_socket(&config.control_socket)?;
        let listener = bind_unix_socket_safely(&config.control_socket, 0o600, &[])
            .map_err(|e| format!("control socket: {e}"))?;
        let phases = PhaseTable::default();
        let mut host = Self {
            config_path,
            control_inode: socket_inode(&config.control_socket),
            control_socket: config.control_socket,
            control_task: tokio::spawn(serve_control(listener, Arc::clone(&phases))),
            _control_lock: control_lock,
            shared: Shared {
                template,
                claims: Claims::default(),
            },
            profiles: BTreeMap::new(),
            phases,
        };
        for spec in config.profiles {
            host.add(spec);
        }
        Ok(host)
    }

    pub fn control_socket(&self) -> &Path {
        &self.control_socket
    }

    fn add(&mut self, spec: ProfileSpec) {
        let phase = Arc::new(Mutex::new(Phase::Starting));
        self.phases
            .lock()
            .insert(spec.name.clone(), Arc::clone(&phase));
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(supervise(spec.clone(), self.shared.clone(), phase, stop_rx));
        self.profiles
            .insert(spec.name.clone(), Profile { spec, stop, task });
    }

    /// Read the configuration again. An invalid file changes nothing. Profiles whose entry is
    /// unchanged keep their sessions and connections.
    pub async fn reload(&mut self) -> Result<Reload, String> {
        let config = ProfilesConfig::load(&self.config_path)?;
        if config.control_socket != self.control_socket {
            return Err("daemon.control_socket cannot change while the daemon runs".to_string());
        }
        let mut wanted: BTreeMap<String, ProfileSpec> = config
            .profiles
            .into_iter()
            .map(|spec| (spec.name.clone(), spec))
            .collect();

        let mut report = Reload::default();
        let mut stopping = Vec::new();
        for (name, profile) in std::mem::take(&mut self.profiles) {
            match wanted.get(&name) {
                Some(spec) if *spec == profile.spec => {
                    wanted.remove(&name);
                    self.profiles.insert(name, profile);
                    continue;
                }
                Some(_) => report.restarted.push(name.clone()),
                None => report.removed.push(name.clone()),
            }
            self.phases.lock().remove(&name);
            stopping.push(profile);
        }
        // First, because a new entry may use the state directory of a removed one.
        stop_profiles(stopping).await;
        for (name, spec) in wanted {
            if !report.restarted.contains(&name) {
                report.added.push(name);
            }
            self.add(spec);
        }
        Ok(report)
    }

    pub async fn shutdown(self) {
        self.control_task.abort();
        let _ = self.control_task.await;
        if self.control_inode.is_some() && socket_inode(&self.control_socket) == self.control_inode
        {
            let _ = fs::remove_file(&self.control_socket);
        }
        stop_profiles(self.profiles.into_values().collect()).await;
    }
}

fn control_lock_path(socket: &Path) -> PathBuf {
    let mut path = socket.as_os_str().to_owned();
    path.push(".lock");
    PathBuf::from(path)
}

fn lock_control_socket(socket: &Path) -> Result<File, String> {
    let path = control_lock_path(socket);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| {
            format!(
                "open {}: {e}; set daemon.control_socket to a path this user can write",
                path.display()
            )
        })?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "another layr0 agent already serves {}",
            socket.display()
        ));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn parse(dir: &Path, body: &str) -> Result<ProfilesConfig, String> {
        ProfilesConfig::parse(
            &body.replace("DIR", dir.to_str().unwrap()),
            &dir.canonicalize().unwrap(),
        )
    }

    fn dirs() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        symlink(dir.path().join("a"), dir.path().join("link")).unwrap();
        dir
    }

    const TWO: &str = "version = 1\n\
        [[profiles]]\nname = \"alpha\"\nstate_dir = \"DIR/a\"\n\
        [[profiles]]\nname = \"beta\"\nstate_dir = \"DIR/b\"\n";

    #[test]
    fn defaults() {
        let dir = dirs();
        let root = dir.path().canonicalize().unwrap();
        let config = parse(dir.path(), &format!("{TWO}ipc_auth = \"token\"\n")).unwrap();
        assert_eq!(config.control_socket, root.join("daemon.sock"));
        assert_eq!(config.profiles[0].state_dir, root.join("a"));
        assert_eq!(config.profiles[0].ipc_token_file, None);
        assert_eq!(
            config.profiles[1].ipc_token_file,
            Some(root.join("b/ipc.token"))
        );
        // The daemon's own UID is what an empty list means.
        let own = format!("{TWO}allowed_uids = [{}]\n", unsafe { libc::geteuid() });
        assert!(parse(dir.path(), &own).unwrap().profiles[1]
            .allowed_uids
            .is_empty());
    }

    #[test]
    fn invalid_configurations_are_refused() {
        let dir = dirs();
        let cases = [
            (String::new(), "version"),
            ("version = 1\n".into(), "no [[profiles]]"),
            (TWO.replace("version = 1", "version = 2"), "version 2"),
            (TWO.replace("version = 1\n", ""), "version"),
            (format!("{TWO}surprise = 1\n"), "surprise"),
            (format!("typo = 1\n{TWO}"), "typo"),
            (TWO.replace("beta", "alpha"), "this name"),
            (TWO.replace("beta", "Beta"), "name must match"),
            (TWO.replace("beta", "-beta"), "name must match"),
            (TWO.replace("beta", &"b".repeat(65)), "name must match"),
            (TWO.replace("DIR/b", "DIR/a"), "this state_dir"),
            (TWO.replace("DIR/b", "DIR/link"), "this state_dir"),
            (TWO.replace("DIR/b", "DIR/b/../a"), "this state_dir"),
            (TWO.replace("DIR/b", "DIR/missing"), "state_dir"),
            (TWO.replace("DIR/b", "relative"), "absolute"),
            (format!("{TWO}ipc_auth = \"none\"\n"), "ipc_auth"),
            (
                format!("{TWO}ipc_token_file = \"DIR/t\"\n"),
                "needs ipc_auth",
            ),
            (
                format!("{TWO}ipc_auth = \"token\"\nipc_token_file = \"DIR/link/agent.sock\"\n"),
                "ipc_token_file",
            ),
            (
                format!("{TWO}relay_url = \"https://user:pw@relay.example\"\n"),
                "credentials",
            ),
            (
                format!("{TWO}[daemon]\ncontrol_socket = \"DIR/link/agent.sock\"\n"),
                "control_socket",
            ),
            (
                format!("{TWO}ipc_auth = \"token\"\nipc_token_file = \"DIR/daemon.sock.lock\"\n"),
                "daemon.sock.lock, which a profile uses",
            ),
            (
                format!(
                    "{TWO}ipc_auth = \"token\"\nipc_token_file = \"DIR/link/c.lock\"\n\
                     [daemon]\ncontrol_socket = \"DIR/a/c\"\n"
                ),
                "c.lock, which a profile uses",
            ),
        ];
        for (text, expected) in cases {
            let error = parse(dir.path(), &text).expect_err(&text);
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
    }

    #[test]
    fn config_file_must_be_private_and_not_a_symlink() {
        let dir = dirs();
        let path = dir.path().join("profiles.toml");
        fs::write(&path, TWO.replace("DIR", dir.path().to_str().unwrap())).unwrap();
        for (mode, ok) in [
            (0o600, true),
            (0o644, true),
            (0o664, false),
            (0o646, false),
            (0o666, false),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(ProfilesConfig::load(&path).is_ok(), ok, "{mode:o}");
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("profiles-link.toml");
        symlink(&path, &link).unwrap();
        assert!(ProfilesConfig::load(&link)
            .unwrap_err()
            .contains("symbolic link"));
    }

    #[test]
    fn a_did_or_token_can_be_claimed_once_at_a_time() {
        let claims = Claims::default();
        let token = |byte| Some(IpcToken::from_bytes([byte; 32]));
        let alpha = claims.claim("alpha", "did:a", token(1)).unwrap();
        assert!(claims.claim("beta", "did:a", token(2)).is_err());
        assert!(claims.claim("beta", "did:b", token(1)).is_err());
        let _beta = claims.claim("beta", "did:b", None).unwrap();
        let _gamma = claims.claim("gamma", "did:c", None).unwrap();
        drop(alpha);
        assert!(claims.claim("delta", "did:a", token(1)).is_ok());
    }
}
