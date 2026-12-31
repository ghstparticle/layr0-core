//! Unix domain socket transport and peer credential extraction for `layr0 agent` (U13 / KTD8).
//!
//! Framing: `[1B protocol_version = 1][4B big-endian length][CBOR payload]`.
//! A client with an IPC token sends its request as
//! `[1B protocol_version = 2][4B big-endian length of the CBOR payload][32B token][CBOR payload]`.
//! Only a daemon that requires a token accepts version 2. Responses are always version 1.
//! Peer identity:
//! - Linux: `SO_PEERCRED` (`libc::ucred`)
//! - macOS: `getpeereid` + `LOCAL_PEERPID` (`SOL_LOCAL`)

use std::io;
use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use crate::agent::ipc_token::{client_token, IpcToken, IPC_TOKEN_LEN};
use crate::agent::ops::{AgentOp, AgentResponse, MAX_RPC_FRAME_BYTES, SOCKET_PROTOCOL_VERSION};

/// OS-authenticated credentials of the process connected to the Unix domain socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Extract OS-verified `(pid, uid, gid)` from an accepted Unix domain socket.
#[cfg(target_os = "linux")]
pub fn extract_peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCredentials {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Extract OS-verified `(pid, uid, gid)` on macOS via `getpeereid` + `LOCAL_PEERPID`.
#[cfg(target_os = "macos")]
pub fn extract_peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut pid: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let pid_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        )
    };
    if pid_rc != 0 {
        pid = -1;
    }

    Ok(PeerCredentials { pid, uid, gid })
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn extract_peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let cred = stream.peer_cred()?;
    Ok(PeerCredentials {
        pid: cred.pid().unwrap_or(-1),
        uid: cred.uid(),
        gid: cred.gid(),
    })
}

/// Frame version of a request that carries an IPC token.
const TOKEN_FRAME_VERSION: u8 = 2;

/// Read one versioned, length-prefixed CBOR frame.
pub async fn read_cbor_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let (_, mut payload) = read_request_frame(reader, false).await?;
    Ok(std::mem::take(&mut *payload))
}

/// Read one request frame and the IPC token in it, if any. Unless `accept_token` is set, a frame
/// with a token is refused like any other unknown version. The request can hold a secret.
pub(crate) async fn read_request_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    accept_token: bool,
) -> io::Result<(Option<IpcToken>, Zeroizing<Vec<u8>>)> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let proto_ver = header[0];
    let has_token = accept_token && proto_ver == TOKEN_FRAME_VERSION;
    if proto_ver != SOCKET_PROTOCOL_VERSION && !has_token {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported socket protocol version {proto_ver} (expected {SOCKET_PROTOCOL_VERSION})"),
        ));
    }
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid CBOR frame length {len}"),
        ));
    }
    let token = if has_token {
        let mut raw = Zeroizing::new([0u8; IPC_TOKEN_LEN]);
        reader.read_exact(&mut *raw).await?;
        Some(IpcToken::from_bytes(*raw))
    } else {
        None
    };
    let mut payload = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut payload).await?;
    Ok((token, payload))
}

/// Write one versioned, length-prefixed CBOR frame.
pub async fn write_cbor_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    write_request_frame(writer, None, payload).await
}

async fn write_request_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    token: Option<&IpcToken>,
    payload: &[u8],
) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("CBOR frame length {} out of bounds", payload.len()),
        ));
    }
    let mut header = [0u8; 5];
    header[0] = match token {
        Some(_) => TOKEN_FRAME_VERSION,
        None => SOCKET_PROTOCOL_VERSION,
    };
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header).await?;
    if let Some(token) = token {
        writer.write_all(token.as_bytes()).await?;
    }
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Async client for sending typed [`AgentOp`] RPCs to `layr0 agent` over its Unix socket.
#[derive(Clone, Debug)]
pub struct AgentClient {
    socket_path: PathBuf,
    token: Option<IpcToken>,
}

/// Classified error from [`AgentClient::call_classified`] separating "daemon not running"
/// (`NotFound` / `ConnectionRefused` on connect) from permission, I/O, or protocol errors.
#[derive(Debug)]
pub enum AgentCallError {
    /// Socket path does not exist or nothing is listening on it.
    NotRunning(String),
    /// Socket connect/read/write failed for another reason (e.g. `PermissionDenied`, timeout, broken pipe).
    Transport(String),
    /// CBOR framing or encode/decode error.
    Protocol(String),
}

impl std::fmt::Display for AgentCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRunning(m) | Self::Transport(m) | Self::Protocol(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AgentCallError {}

impl AgentClient {
    /// A client that sends no IPC token. Always use this one for `operator.sock`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            token: None,
        }
    }

    pub fn with_token(mut self, token: IpcToken) -> Self {
        self.token = Some(token);
        self
    }

    /// A client for `agent.sock` with the token from `--ipc-token-file`, `LAYR0_IPC_TOKEN`, or
    /// `LAYR0_IPC_TOKEN_FILE`, if one is set.
    pub fn for_agent_socket(socket_path: impl Into<PathBuf>) -> Result<Self, String> {
        Ok(Self {
            socket_path: socket_path.into(),
            token: client_token()?,
        })
    }

    /// Resolve socket path from explicit `--socket`, explicit `--state-dir` (`<state_dir>/agent.sock`),
    /// `$LAYR0_AGENT_SOCKET`, or `<default_state_dir>/agent.sock`.
    pub fn resolve_socket_path(
        explicit: Option<&Path>,
        state_dir: Option<&Path>,
    ) -> Result<PathBuf, String> {
        if let Some(p) = explicit {
            return Ok(p.to_path_buf());
        }
        if let Some(d) = state_dir {
            return Ok(d.join("agent.sock"));
        }
        if let Some(env_val) = std::env::var_os("LAYR0_AGENT_SOCKET") {
            if !env_val.is_empty() {
                return Ok(PathBuf::from(env_val));
            }
        }
        let dir =
            crate::custody::CustodyIdentity::default_state_dir().map_err(|e| e.to_string())?;
        Ok(dir.join("agent.sock"))
    }

    /// Resolve operator-only socket path (`--operator-socket` > `$LAYR0_OPERATOR_SOCKET` > `<state_dir>/operator.sock`).
    pub fn resolve_operator_socket_path(
        explicit: Option<&Path>,
        state_dir: Option<&Path>,
    ) -> Result<PathBuf, String> {
        if let Some(p) = explicit {
            return Ok(p.to_path_buf());
        }
        if let Some(env_val) = std::env::var_os("LAYR0_OPERATOR_SOCKET") {
            if !env_val.is_empty() {
                return Ok(PathBuf::from(env_val));
            }
        }
        let dir = match state_dir {
            Some(d) => d.to_path_buf(),
            None => {
                crate::custody::CustodyIdentity::default_state_dir().map_err(|e| e.to_string())?
            }
        };
        Ok(dir.join("operator.sock"))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Send one typed [`AgentOp`] over a fresh Unix socket connection and return [`AgentResponse`].
    pub async fn call(&self, op: &AgentOp) -> Result<AgentResponse, String> {
        self.call_classified(op).await.map_err(|e| e.to_string())
    }

    /// Send one typed [`AgentOp`] and classify connection failures so callers can distinguish
    /// a stopped daemon from permission, I/O, or protocol errors.
    pub async fn call_classified(&self, op: &AgentOp) -> Result<AgentResponse, AgentCallError> {
        let mut req_bytes = Zeroizing::new(Vec::new());
        ciborium::into_writer(op, &mut *req_bytes)
            .map_err(|e| AgentCallError::Protocol(format!("encode AgentOp CBOR: {e}")))?;
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            let msg = format!(
                "failed to connect to layr0 agent socket {}: {e}",
                self.socket_path.display()
            );
            match e.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    AgentCallError::NotRunning(msg)
                }
                _ => AgentCallError::Transport(msg),
            }
        })?;
        write_request_frame(&mut stream, self.token.as_ref(), &req_bytes)
            .await
            .map_err(|e| AgentCallError::Transport(format!("write socket frame: {e}")))?;
        let resp_bytes = read_cbor_frame(&mut stream)
            .await
            .map_err(|e| AgentCallError::Transport(format!("read socket frame: {e}")))?;
        let resp = ciborium::from_reader(resp_bytes.as_slice())
            .map_err(|e| AgentCallError::Protocol(format!("decode AgentResponse CBOR: {e}")))?;
        match resp {
            AgentResponse::Error { code, message }
                if self.token.is_some() && code == "bad_frame" =>
            {
                Err(AgentCallError::Protocol(format!(
                    "the daemon at {} does not use IPC tokens, but one is set \
                     (--ipc-token-file, LAYR0_IPC_TOKEN or LAYR0_IPC_TOKEN_FILE): {message}",
                    self.socket_path.display()
                )))
            }
            resp => Ok(resp),
        }
    }

    /// Low-level helper sending raw CBOR bytes (also used by fuzz/property tests).
    pub async fn call_raw_cbor(&self, cbor_payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            format!(
                "failed to connect to layr0 agent socket {}: {e}",
                self.socket_path.display()
            )
        })?;
        write_request_frame(&mut stream, self.token.as_ref(), cbor_payload)
            .await
            .map_err(|e| format!("write socket frame: {e}"))?;
        read_cbor_frame(&mut stream)
            .await
            .map_err(|e| format!("read socket frame: {e}"))
    }
}
