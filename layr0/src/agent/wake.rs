//! Operator-configured native `[wake]` dispatcher for `layr0 agent`.
//!
//! When enabled in `<state_dir>/policy.toml`, wakes a local runtime command or HTTP(S) webhook
//! whenever new encrypted mail arrives from a policy-allowed peer, without needing an external
//! polling watcher process.
//!
//! Security invariants (fail-closed):
//! - Strictly operator-configured in `<state_dir>/policy.toml` (never editable over `agent.sock`,
//!   `operator.sock`, or MCP; refuses group/world-writable `policy.toml` when enabled).
//! - Default-off (`enabled = false` or `[wake]` omitted): spawns no task, child, or HTTP client.
//! - Zero untrusted peer data in command argv, environment, stdin JSON, webhook body, or audit
//!   logs: only bounded metadata (`event`, `count`, `seq`, `daemon_boot_id`) is ever emitted.
//! - `mode = "command"` executes `argv` directly without a shell (`sh -c` is never used), strips
//!   sensitive Layr0 secrets from the child environment, discards child stdout/stderr, isolates
//!   the child in its own process group on Unix, and kills/reaps the entire group on timeout or
//!   daemon shutdown.
//! - `mode = "webhook"` enforces DNS-pinned SSRF checks (`http://` only for loopback; `https://`
//!   only for globally routable or `allow_private_dns_endpoints`-listed hosts, or loopback),
//!   disables HTTP redirects (`Policy::none()`), and reads optional Bearer tokens only from an
//!   operator-named environment variable.
//! - Coalescing/debounce (`debounce_ms`), optional cooldown (`cooldown_ms`), and strict
//!   max-concurrency = 1 prevent bursts from fork-bombing the host.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use zeroize::Zeroizing;

use layr0_sdk::egress::{EgressPolicy, EndpointTrust};
use layr0_sdk::webvh::fetch::is_forbidden_hostname;

use super::AgentDaemon;

/// Default coalescing/debounce window before firing a wake after new mail arrives.
pub const DEFAULT_WAKE_DEBOUNCE_MS: u64 = 500;
/// Maximum allowed `debounce_ms` (5 minutes).
pub const MAX_WAKE_DEBOUNCE_MS: u64 = 300_000;
/// Maximum allowed `cooldown_ms` (1 hour).
pub const MAX_WAKE_COOLDOWN_MS: u64 = 3_600_000;
/// Default execution/HTTP timeout per wake dispatch (10 seconds).
pub const DEFAULT_WAKE_TIMEOUT_MS: u64 = 10_000;
/// Minimum allowed `timeout_ms` (100 ms).
pub const MIN_WAKE_TIMEOUT_MS: u64 = 100;
/// Maximum allowed `timeout_ms` (5 minutes).
pub const MAX_WAKE_TIMEOUT_MS: u64 = 300_000;
/// Default initial retry backoff after a failed wake dispatch (1 second).
pub const DEFAULT_WAKE_RETRY_BASE_MS: u64 = 1_000;
/// Minimum allowed `retry_base_ms` (50 ms — guarantees a non-zero floor even when `cooldown_ms == 0`).
pub const MIN_WAKE_RETRY_BASE_MS: u64 = 50;
/// Maximum allowed `retry_base_ms` (1 minute).
pub const MAX_WAKE_RETRY_BASE_MS: u64 = 60_000;
/// Ceiling for exponential retry backoff (5 minutes, or `cooldown_ms` if larger).
pub const MAX_WAKE_RETRY_CAP_MS: u64 = 300_000;
/// Maximum accepted webhook URL length.
const MAX_WAKE_URL_BYTES: usize = 2048;
/// Bounded DNS lookup timeout for webhook dispatch.
const MAX_DNS_TIMEOUT: Duration = Duration::from_secs(3);
/// Fixed event name emitted in wake metadata (parity with `examples/exec-wake`).
pub const WAKE_EVENT_NAME: &str = "layr0_mail_waiting";

/// Sensitive environment variables stripped from every wake command child process.
const STRIPPED_SECRET_ENV_VARS: &[&str] = &[
    "LAYR0_SIGNING_KEY",
    "PROOFNET_SIGNING_KEY",
    "LAYR0_PROXY_AUTH_TOKEN",
    "LAYR0_WEBHOOK_SECRET",
    "PROOFNET_WEBHOOK_SECRET",
    "LAYR0_WAKE_WEBHOOK_TOKEN",
    "LAYR0_IPC_TOKEN",
    "LAYR0_IPC_TOKEN_FILE",
    "LAYR0_OPERATOR_SECRET",
];

fn default_debounce_ms() -> u64 {
    DEFAULT_WAKE_DEBOUNCE_MS
}

fn default_timeout_ms() -> u64 {
    DEFAULT_WAKE_TIMEOUT_MS
}

fn default_retry_base_ms() -> u64 {
    DEFAULT_WAKE_RETRY_BASE_MS
}

fn default_stdin_json() -> bool {
    true
}

/// Dispatch mechanism for `[wake]` in `<state_dir>/policy.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeMode {
    /// Execute a fixed argv directly without a shell, passing bounded metadata via safe
    /// `LAYR0_WAKE_*` environment variables and optional JSON on stdin.
    Command,
    /// Send an HTTP(S) `POST` with bounded JSON metadata (`{event, count, seq, daemon_boot_id}`),
    /// DNS-pinned SSRF enforcement, and redirects disabled.
    Webhook,
}

impl WakeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::Webhook => "webhook",
        }
    }
}

/// Operator-configured `[wake]` section in `<state_dir>/policy.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeConfig {
    /// Opt-in flag (**default `false`**). When `false`, no wake dispatcher task is started.
    #[serde(default)]
    pub enabled: bool,
    /// Wake dispatch mode (`"command"` or `"webhook"`). Required when `enabled = true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<WakeMode>,
    /// Bounded coalescing window (ms) after new mail arrives before dispatching a wake.
    #[serde(default = "default_debounce_ms")]
    pub debounce_ms: u64,
    /// Minimum quiet gap (ms) after one wake dispatch finishes before the next may start.
    #[serde(default)]
    pub cooldown_ms: u64,
    /// Hard timeout (ms) for each wake command or webhook HTTP call.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Initial retry backoff (ms) after a failed wake while mail remains unread.
    /// Retries double exponentially up to 5 minutes (`max(300_000, cooldown_ms)`).
    #[serde(default = "default_retry_base_ms")]
    pub retry_base_ms: u64,
    /// Direct argv for `mode = "command"` (never passed through a shell).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Write one bounded metadata JSON line to child stdin and close stdin (`mode = "command"`).
    #[serde(default = "default_stdin_json")]
    pub stdin_json: bool,
    /// Target URL for `mode = "webhook"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Environment variable name holding an optional Bearer token for `mode = "webhook"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token_env: Option<String>,
}

impl Default for WakeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: None,
            debounce_ms: DEFAULT_WAKE_DEBOUNCE_MS,
            cooldown_ms: 0,
            timeout_ms: DEFAULT_WAKE_TIMEOUT_MS,
            retry_base_ms: DEFAULT_WAKE_RETRY_BASE_MS,
            command: Vec::new(),
            stdin_json: true,
            url: None,
            bearer_token_env: None,
        }
    }
}

impl WakeConfig {
    /// Validate `[wake]` configuration fail-closed.
    ///
    /// When `enabled = false`, configuration stays inert (default-off). When `enabled = true`,
    /// every bound, mode-specific field, URL syntax/scheme rule, and env-var name is verified.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.debounce_ms > MAX_WAKE_DEBOUNCE_MS {
            return Err(format!(
                "wake.debounce_ms ({}) exceeds maximum {MAX_WAKE_DEBOUNCE_MS}",
                self.debounce_ms
            ));
        }
        if self.cooldown_ms > MAX_WAKE_COOLDOWN_MS {
            return Err(format!(
                "wake.cooldown_ms ({}) exceeds maximum {MAX_WAKE_COOLDOWN_MS}",
                self.cooldown_ms
            ));
        }
        if !(MIN_WAKE_TIMEOUT_MS..=MAX_WAKE_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(format!(
                "wake.timeout_ms ({}) must be in {MIN_WAKE_TIMEOUT_MS}..={MAX_WAKE_TIMEOUT_MS}",
                self.timeout_ms
            ));
        }
        if !(MIN_WAKE_RETRY_BASE_MS..=MAX_WAKE_RETRY_BASE_MS).contains(&self.retry_base_ms) {
            return Err(format!(
                "wake.retry_base_ms ({}) must be in {MIN_WAKE_RETRY_BASE_MS}..={MAX_WAKE_RETRY_BASE_MS}",
                self.retry_base_ms
            ));
        }
        let mode = self
            .mode
            .ok_or_else(|| "wake.mode is required when wake.enabled = true".to_string())?;
        match mode {
            WakeMode::Command => {
                if self.command.is_empty() {
                    return Err(
                        "wake.command must contain at least one executable argument when wake.mode = \"command\""
                            .to_string(),
                    );
                }
                if self.command[0].trim().is_empty() {
                    return Err("wake.command[0] must not be empty or whitespace".to_string());
                }
                if self.command.iter().any(|arg| arg.contains('\0')) {
                    return Err("wake.command arguments must not contain NUL bytes".to_string());
                }
                if self.url.is_some() || self.bearer_token_env.is_some() {
                    return Err(
                        "wake.url and wake.bearer_token_env cannot be set when wake.mode = \"command\""
                            .to_string(),
                    );
                }
            }
            WakeMode::Webhook => {
                if !self.command.is_empty() {
                    return Err(
                        "wake.command cannot be set when wake.mode = \"webhook\"".to_string()
                    );
                }
                let raw_url = self.url.as_deref().ok_or_else(|| {
                    "wake.url is required when wake.mode = \"webhook\"".to_string()
                })?;
                let _ = parse_webhook_url(raw_url)?;
                if let Some(env_name) = self.bearer_token_env.as_deref() {
                    if !is_valid_env_var_name(env_name) {
                        return Err(
                            "wake.bearer_token_env must be an environment variable name matching ^[A-Za-z_][A-Za-z0-9_]{0,127}$, not a raw secret"
                                .to_string(),
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

/// Strictly bounded metadata emitted to wake commands (stdin JSON) and webhooks (POST body).
///
/// Never contains peer message bodies, subjects, or sender-controlled strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeMetadata {
    pub event: String,
    pub count: usize,
    pub seq: u64,
    pub daemon_boot_id: String,
}

impl WakeMetadata {
    pub fn new(count: usize, seq: u64, daemon_boot_id: String) -> Self {
        Self {
            event: WAKE_EVENT_NAME.to_string(),
            count,
            seq,
            daemon_boot_id,
        }
    }
}

/// Parsed and syntax-validated webhook target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedWebhookTarget {
    pub url: reqwest::Url,
    pub host: String,
    pub port: u16,
    pub is_https: bool,
    pub is_explicit_loopback: bool,
}

/// Validate webhook URL syntax and scheme/literal-IP policy fail-closed.
///
/// Plain `http://` is permitted ONLY for loopback (`127.0.0.1`, `::1`, or `localhost`).
/// `https://` is permitted for loopback or valid non-private hostnames/globally routable IPs
/// (DNS resolution is checked again and pinned at dispatch time).
pub(crate) fn parse_webhook_url(raw: &str) -> Result<ParsedWebhookTarget, String> {
    if raw.is_empty() || raw.len() > MAX_WAKE_URL_BYTES {
        return Err(format!(
            "wake.url must be non-empty and at most {MAX_WAKE_URL_BYTES} bytes"
        ));
    }
    if raw
        .bytes()
        .any(|b| !(0x21..=0x7e).contains(&b) || b == b'\\')
    {
        return Err("wake.url must be printable ASCII without whitespace or backslashes".into());
    }
    let url = reqwest::Url::parse(raw).map_err(|e| format!("invalid wake.url: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("wake.url must not contain credentials".into());
    }
    if url.fragment().is_some() {
        return Err("wake.url must not contain a #fragment".into());
    }
    let host_raw = url
        .host_str()
        .ok_or_else(|| "wake.url must include a host".to_string())?;
    let host = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        return Err("wake.url must include a non-empty host".into());
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "wake.url has no known port".to_string())?;
    if port == 0 {
        return Err("wake.url port must be non-zero".into());
    }

    let is_explicit_loopback = is_loopback_host(&host);
    let is_https = match url.scheme() {
        "https" => true,
        "http" => {
            if !is_explicit_loopback {
                return Err(
                    "wake.url with plain http:// is permitted only for loopback (127.0.0.1, ::1, localhost)"
                        .into(),
                );
            }
            false
        }
        other => {
            return Err(format!(
                "wake.url scheme '{other}' is unsupported; use https:// or loopback http://"
            ));
        }
    };

    // Reject obvious non-loopback private/link-local/metadata IP literals immediately at parse time.
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !ip.is_loopback() && !layr0_sdk::webvh::fetch::is_globally_routable_ip(ip) {
            return Err(format!(
                "wake.url IP address {ip} is blocked by SSRF policy"
            ));
        }
    }

    Ok(ParsedWebhookTarget {
        url,
        host,
        port,
        is_https,
        is_explicit_loopback,
    })
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_valid_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Validate resolved IPs for a webhook target against SSRF + `EgressPolicy`.
pub(crate) fn validate_resolved_webhook_addrs(
    target: &ParsedWebhookTarget,
    addrs: &[SocketAddr],
    egress: &EgressPolicy,
) -> Result<(), String> {
    if addrs.is_empty() {
        return Err("DNS returned no addresses".into());
    }
    if !target.is_https || target.is_explicit_loopback {
        // Plain HTTP and explicit loopback targets MUST resolve exclusively to loopback IPs.
        for addr in addrs {
            if !addr.ip().is_loopback() {
                return Err(format!(
                    "loopback webhook host resolved to non-loopback address {}",
                    addr.ip()
                ));
            }
        }
        return Ok(());
    }

    let trust = egress.trust_for(&target.host, target.port);
    if matches!(trust, EndpointTrust::UntrustedPeer) && is_forbidden_hostname(&target.host) {
        return Err(format!(
            "webhook host '{}' is blocked by SSRF policy",
            target.host
        ));
    }
    for addr in addrs {
        if !trust.permits_ip(addr.ip()) {
            return Err(format!(
                "webhook host resolved to non-public address {}",
                addr.ip()
            ));
        }
    }
    Ok(())
}

/// Outcome of one wake dispatch attempt, mapped cleanly to `audit.jsonl` (`op: "wake"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WakeOutcome {
    Allowed {
        detail: String,
    },
    Timeout {
        detail: String,
    },
    DeniedSsrf {
        detail: String,
    },
    Error {
        detail: String,
    },
    /// Interrupted because the daemon is shutting down.
    Shutdown,
}

impl WakeOutcome {
    fn audit_fields(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::Allowed { detail } => Some(("allowed", detail.as_str())),
            Self::Timeout { detail } => Some(("timeout", detail.as_str())),
            Self::DeniedSsrf { detail } => Some(("denied_ssrf", detail.as_str())),
            Self::Error { detail } => Some(("error", detail.as_str())),
            Self::Shutdown => None,
        }
    }
}

/// RAII child guard that kills the entire Unix process group on drop unless already reaped.
struct ManagedChild {
    child: Child,
    #[cfg(unix)]
    pgid: Option<i32>,
}

impl ManagedChild {
    fn new(child: Child) -> Self {
        #[cfg(unix)]
        let pgid = child.id().and_then(|id| i32::try_from(id).ok());
        Self {
            child,
            #[cfg(unix)]
            pgid,
        }
    }

    #[cfg(unix)]
    fn kill_process_group(&self) {
        if let Some(pgid) = self.pgid {
            if pgid > 0 {
                // SAFETY: sending SIGKILL to the child's own dedicated process group (`process_group(0)`).
                unsafe {
                    let _ = libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
    }

    async fn kill_and_reap(&mut self) {
        #[cfg(unix)]
        self.kill_process_group();
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        #[cfg(unix)]
        self.kill_process_group();
    }
}

/// Build the sanitized environment for a wake command child process.
pub(crate) fn build_child_env(
    base_env: impl IntoIterator<Item = (OsString, OsString)>,
    extra_strip: Option<&str>,
    meta: &WakeMetadata,
    state_dir: &Path,
    socket_path: &Path,
) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = base_env
        .into_iter()
        .filter(|(k, _)| {
            let Some(name) = k.to_str() else {
                return true;
            };
            if STRIPPED_SECRET_ENV_VARS
                .iter()
                .any(|s| s.eq_ignore_ascii_case(name))
            {
                return false;
            }
            if extra_strip.is_some_and(|s| s.eq_ignore_ascii_case(name)) {
                return false;
            }
            // Strip any inherited LAYR0_WAKE_* vars so only fresh daemon metadata is visible.
            if name.starts_with("LAYR0_WAKE_") {
                return false;
            }
            true
        })
        .collect();

    env.push((
        OsString::from("LAYR0_WAKE_EVENT"),
        OsString::from(&meta.event),
    ));
    env.push((
        OsString::from("LAYR0_WAKE_COUNT"),
        OsString::from(meta.count.to_string()),
    ));
    env.push((
        OsString::from("LAYR0_WAKE_SEQ"),
        OsString::from(meta.seq.to_string()),
    ));
    env.push((
        OsString::from("LAYR0_WAKE_BOOT_ID"),
        OsString::from(&meta.daemon_boot_id),
    ));
    env.push((
        OsString::from("LAYR0_WAKE_STATE_DIR"),
        state_dir.as_os_str().to_os_string(),
    ));
    env.push((
        OsString::from("LAYR0_WAKE_AGENT_SOCKET"),
        socket_path.as_os_str().to_os_string(),
    ));
    env
}

/// Dispatch one `mode = "command"` wake directly without a shell.
pub(crate) async fn dispatch_command(
    config: &WakeConfig,
    meta: &WakeMetadata,
    state_dir: &Path,
    socket_path: &Path,
    shutdown: &mut watch::Receiver<bool>,
) -> WakeOutcome {
    let Some((program, args)) = config.command.split_first() else {
        return WakeOutcome::Error {
            detail: format!(
                "mode=command seq={} count={} reason=empty_command",
                meta.seq, meta.count
            ),
        };
    };

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(build_child_env(
            std::env::vars_os(),
            config.bearer_token_env.as_deref(),
            meta,
            state_dir,
            socket_path,
        ))
        .stdin(if config.stdin_json {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        // Isolate child into its own process group so timeout/shutdown kills the whole tree.
        cmd.process_group(0);
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "wake command failed to spawn");
            return WakeOutcome::Error {
                detail: format!(
                    "mode=command seq={} count={} reason=spawn_failed",
                    meta.seq, meta.count
                ),
            };
        }
    };
    let mut managed = ManagedChild::new(child);

    if config.stdin_json {
        if let Some(mut stdin) = managed.child.stdin.take() {
            if let Ok(mut json_line) = serde_json::to_vec(meta) {
                json_line.push(b'\n');
                // Ignore BrokenPipe: commands like `orca orchestration send` ignore stdin.
                let _ = stdin.write_all(&json_line).await;
                let _ = stdin.shutdown().await;
            }
            drop(stdin);
        }
    }

    let timeout = Duration::from_millis(config.timeout_ms);
    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);

    tokio::select! {
        biased;
        _ = shutdown.changed() => {
            managed.kill_and_reap().await;
            WakeOutcome::Shutdown
        }
        status = managed.child.wait() => {
            #[cfg(unix)]
            {
                managed.pgid = None;
            }
            match status {
                Ok(exit) if exit.success() => WakeOutcome::Allowed {
                    detail: format!(
                        "mode=command seq={} count={} exit=0",
                        meta.seq, meta.count
                    ),
                },
                Ok(exit) => WakeOutcome::Error {
                    detail: format!(
                        "mode=command seq={} count={} exit={}",
                        meta.seq,
                        meta.count,
                        exit.code().map_or_else(|| "signal".to_string(), |c| c.to_string())
                    ),
                },
                Err(e) => {
                    tracing::warn!(error = %e, "wake command wait failed");
                    WakeOutcome::Error {
                        detail: format!(
                            "mode=command seq={} count={} reason=wait_failed",
                            meta.seq, meta.count
                        ),
                    }
                }
            }
        }
        () = &mut sleep => {
            managed.kill_and_reap().await;
            WakeOutcome::Timeout {
                detail: format!(
                    "mode=command seq={} count={} timeout_ms={}",
                    meta.seq, meta.count, config.timeout_ms
                ),
            }
        }
    }
}

/// Read and validate an optional Bearer token from `bearer_token_env` (never echoed in errors).
fn read_bearer_token(env_name: &str) -> Result<Zeroizing<String>, &'static str> {
    let raw = std::env::var(env_name).map_err(|_| "bearer_token_env_unset")?;
    if raw.is_empty() || raw.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err("bearer_token_invalid");
    }
    Ok(Zeroizing::new(raw))
}

/// Dispatch one `mode = "webhook"` wake with DNS-pinned SSRF enforcement and no redirects.
pub(crate) async fn dispatch_webhook(
    config: &WakeConfig,
    meta: &WakeMetadata,
    egress: &EgressPolicy,
    shutdown: &mut watch::Receiver<bool>,
) -> WakeOutcome {
    let Some(raw_url) = config.url.as_deref() else {
        return WakeOutcome::Error {
            detail: format!(
                "mode=webhook seq={} count={} reason=missing_url",
                meta.seq, meta.count
            ),
        };
    };
    let target = match parse_webhook_url(raw_url) {
        Ok(t) => t,
        Err(reason) => {
            tracing::warn!(reason = %reason, "wake webhook URL rejected");
            return WakeOutcome::DeniedSsrf {
                detail: format!(
                    "mode=webhook seq={} count={} reason=invalid_url",
                    meta.seq, meta.count
                ),
            };
        }
    };

    let bearer = match config.bearer_token_env.as_deref() {
        Some(env_name) => match read_bearer_token(env_name) {
            Ok(tok) => Some(tok),
            Err(code) => {
                return WakeOutcome::Error {
                    detail: format!(
                        "mode=webhook seq={} count={} reason={code}",
                        meta.seq, meta.count
                    ),
                };
            }
        },
        None => None,
    };

    let timeout = Duration::from_millis(config.timeout_ms);
    let dns_timeout = timeout.min(MAX_DNS_TIMEOUT);

    // Resolve DNS (or parse IP literal) and validate EVERY resolved IP before dialing.
    let resolved_addrs: Vec<SocketAddr> = if let Ok(ip) = target.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, target.port)]
    } else {
        let lookup = tokio::net::lookup_host((target.host.as_str(), target.port));
        match tokio::time::timeout(dns_timeout, lookup).await {
            Ok(Ok(iter)) => iter.collect(),
            Ok(Err(_)) => {
                return WakeOutcome::Error {
                    detail: format!(
                        "mode=webhook seq={} count={} reason=dns_failed",
                        meta.seq, meta.count
                    ),
                };
            }
            Err(_) => {
                return WakeOutcome::Timeout {
                    detail: format!(
                        "mode=webhook seq={} count={} reason=dns_timeout",
                        meta.seq, meta.count
                    ),
                };
            }
        }
    };

    dispatch_webhook_with_addrs(
        &target,
        &resolved_addrs,
        bearer.as_deref().map(String::as_str),
        meta,
        egress,
        timeout,
        shutdown,
    )
    .await
}

/// Core webhook HTTP dispatch using pre-resolved addresses (enables deterministic SSRF tests).
pub(crate) async fn dispatch_webhook_with_addrs(
    target: &ParsedWebhookTarget,
    resolved_addrs: &[SocketAddr],
    bearer_token: Option<&str>,
    meta: &WakeMetadata,
    egress: &EgressPolicy,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> WakeOutcome {
    if let Err(reason) = validate_resolved_webhook_addrs(target, resolved_addrs, egress) {
        tracing::warn!(reason = %reason, "wake webhook blocked by SSRF policy");
        return WakeOutcome::DeniedSsrf {
            detail: format!(
                "mode=webhook seq={} count={} reason=ssrf_blocked",
                meta.seq, meta.count
            ),
        };
    }

    layr0_sdk::install_pq_tls_provider();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .resolve_to_addrs(&target.host, resolved_addrs);
    if target.is_https {
        builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_2);
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "wake webhook HTTP client build failed");
            return WakeOutcome::Error {
                detail: format!(
                    "mode=webhook seq={} count={} reason=client_build_failed",
                    meta.seq, meta.count
                ),
            };
        }
    };

    let mut req = client.post(target.url.clone()).json(meta);
    if let Some(token) = bearer_token {
        req = req.bearer_auth(token);
    }

    let send_fut = req.send();
    tokio::pin!(send_fut);

    tokio::select! {
        biased;
        _ = shutdown.changed() => WakeOutcome::Shutdown,
        res = &mut send_fut => match res {
            Ok(resp) => {
                let status = resp.status();
                if status.is_redirection() {
                    WakeOutcome::DeniedSsrf {
                        detail: format!(
                            "mode=webhook seq={} count={} reason=redirect_blocked status={}",
                            meta.seq, meta.count, status.as_u16()
                        ),
                    }
                } else if status.is_success() {
                    WakeOutcome::Allowed {
                        detail: format!(
                            "mode=webhook seq={} count={} status={}",
                            meta.seq, meta.count, status.as_u16()
                        ),
                    }
                } else {
                    WakeOutcome::Error {
                        detail: format!(
                            "mode=webhook seq={} count={} status={}",
                            meta.seq, meta.count, status.as_u16()
                        ),
                    }
                }
            }
            Err(e) if e.is_timeout() => WakeOutcome::Timeout {
                detail: format!(
                    "mode=webhook seq={} count={} timeout_ms={}",
                    meta.seq, meta.count, timeout.as_millis()
                ),
            },
            Err(e) => {
                let sanitized = e.without_url();
                tracing::warn!(error = %sanitized, "wake webhook request failed");
                WakeOutcome::Error {
                    detail: format!(
                        "mode=webhook seq={} count={} reason=request_failed",
                        meta.seq, meta.count
                    ),
                }
            }
        }
    }
}

/// Compute capped exponential retry backoff after `consecutive_failures` (`>= 1`).
///
/// Guarantees a non-zero minimum delay even when `cooldown_ms == 0`.
pub(crate) fn retry_backoff_delay(
    consecutive_failures: u32,
    retry_base_ms: u64,
    cooldown_ms: u64,
) -> Duration {
    let base = retry_base_ms.max(cooldown_ms).max(MIN_WAKE_RETRY_BASE_MS);
    let cap = MAX_WAKE_RETRY_CAP_MS.max(cooldown_ms);
    let shift = consecutive_failures.saturating_sub(1).min(16);
    let factor = 1u64 << shift;
    Duration::from_millis(base.saturating_mul(factor).min(cap))
}

/// Long-running native `[wake]` background loop inside `layr0 agent`.
///
/// Guarantees:
/// - Race-free notification registration (`inbox_notify.notified()` enabled before checking).
/// - Leading-edge bounded coalescing (`debounce_ms`) + optional quiet cooldown (`cooldown_ms`).
/// - Strict concurrency = 1 (single dispatcher loop awaits each wake to completion).
/// - Capped exponential retry backoff on failed wakes while mail remains unread (`last_woken_seq`
///   advances ONLY on `WakeOutcome::Allowed`; backoff resets on success or when inbox drains).
/// - Clean interruptible shutdown on `shutdown` watch channel.
pub(super) async fn run_wake_dispatcher(
    daemon: Arc<AgentDaemon>,
    config: WakeConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    let Some(mode) = config.mode else {
        return;
    };
    let debounce = Duration::from_millis(config.debounce_ms);
    let cooldown = Duration::from_millis(config.cooldown_ms);
    let mut last_woken_seq: u64 = 0;
    let mut last_finished_at: Option<Instant> = None;
    let mut consecutive_failures: u32 = 0;
    let mut next_retry_at: Option<Instant> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }

        // Register for wakeups before inspecting pending mail so arrivals in between are never lost.
        let arrived = daemon.inbox_notify.notified();
        tokio::pin!(arrived);
        arrived.as_mut().enable();

        let (max_pending_seq, total_count) = wake_inbox_snapshot(&daemon);
        if total_count == 0 || max_pending_seq <= last_woken_seq {
            consecutive_failures = 0;
            next_retry_at = None;
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                () = arrived => continue,
            }
        }

        if let Some(retry_at) = next_retry_at {
            let now = Instant::now();
            if retry_at > now {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    () = tokio::time::sleep(retry_at - now) => {}
                }
            }
        } else {
            // Bounded leading-edge debounce window: coalesces bursts without starving under trickle.
            if !debounce.is_zero() {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    () = tokio::time::sleep(debounce) => {}
                }
            }

            // Optional cooldown between consecutive wake dispatches.
            if !cooldown.is_zero() {
                if let Some(prev) = last_finished_at {
                    let elapsed = prev.elapsed();
                    if elapsed < cooldown {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            () = tokio::time::sleep(cooldown - elapsed) => {}
                        }
                    }
                }
            }
        }

        // Re-snapshot after debounce/cooldown/retry-backoff: skip if mail was already consumed.
        let (seq, count) = wake_inbox_snapshot(&daemon);
        if count == 0 || seq <= last_woken_seq {
            consecutive_failures = 0;
            next_retry_at = None;
            continue;
        }

        let meta = WakeMetadata::new(count, seq, daemon.boot_id().to_string());
        let outcome = match mode {
            WakeMode::Command => {
                dispatch_command(
                    &config,
                    &meta,
                    daemon.state_dir(),
                    daemon.socket_path(),
                    &mut shutdown,
                )
                .await
            }
            WakeMode::Webhook => {
                dispatch_webhook(&config, &meta, &daemon.egress, &mut shutdown).await
            }
        };

        if matches!(outcome, WakeOutcome::Shutdown) {
            break;
        }

        if let Some((decision, detail)) = outcome.audit_fields() {
            let _ = daemon
                .audit
                .record(0, daemon.daemon_uid, "wake", decision, Some(detail));
        }

        let now = Instant::now();
        last_finished_at = Some(now);
        match outcome {
            WakeOutcome::Allowed { .. } => {
                last_woken_seq = seq;
                consecutive_failures = 0;
                next_retry_at = None;
            }
            WakeOutcome::Timeout { .. }
            | WakeOutcome::DeniedSsrf { .. }
            | WakeOutcome::Error { .. } => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                let delay = retry_backoff_delay(
                    consecutive_failures,
                    config.retry_base_ms,
                    config.cooldown_ms,
                );
                next_retry_at = Some(now + delay);
            }
            WakeOutcome::Shutdown => break,
        }
    }
}

/// Read `(max_pending_seq, total_waiting_count)` across policy-allowed senders only.
fn wake_inbox_snapshot(daemon: &AgentDaemon) -> (u64, usize) {
    let (_seq, pending) = daemon.pending_senders(None);
    let total_count: usize = pending.iter().map(|p| p.count).sum();
    let max_pending_seq = pending.iter().map(|p| p.last_seq).max().unwrap_or(0);
    (max_pending_seq, total_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn default_config_is_disabled_and_valid() {
        let cfg = WakeConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn enabled_config_validation_enforces_modes_and_bounds() {
        // Missing mode
        let cfg = WakeConfig {
            enabled: true,
            ..WakeConfig::default()
        };
        assert!(cfg.validate().is_err());

        // Command mode empty argv
        let cfg = WakeConfig {
            enabled: true,
            mode: Some(WakeMode::Command),
            ..WakeConfig::default()
        };
        assert!(cfg.validate().is_err());

        // Command mode with NUL byte
        let cfg = WakeConfig {
            enabled: true,
            mode: Some(WakeMode::Command),
            command: vec!["/bin/true".into(), "bad\0arg".into()],
            ..WakeConfig::default()
        };
        assert!(cfg.validate().is_err());

        // Command mode mixed with url
        let cfg = WakeConfig {
            enabled: true,
            mode: Some(WakeMode::Command),
            command: vec!["/bin/true".into()],
            url: Some("https://example.com/wake".into()),
            ..WakeConfig::default()
        };
        assert!(cfg.validate().is_err());

        // Timeout out of bounds
        let cfg = WakeConfig {
            enabled: true,
            mode: Some(WakeMode::Command),
            command: vec!["/bin/true".into()],
            timeout_ms: 50,
            ..WakeConfig::default()
        };
        assert!(cfg.validate().is_err());

        // Webhook mode valid loopback http and public https
        let cfg = WakeConfig {
            enabled: true,
            mode: Some(WakeMode::Webhook),
            url: Some("http://127.0.0.1:18789/hooks/layr0".into()),
            bearer_token_env: Some("LAYR0_WAKE_WEBHOOK_TOKEN".into()),
            ..WakeConfig::default()
        };
        assert!(cfg.validate().is_ok());

        // Webhook mode rejects raw secret in bearer_token_env
        let cfg = WakeConfig {
            enabled: true,
            mode: Some(WakeMode::Webhook),
            url: Some("https://hooks.example.com/wake".into()),
            bearer_token_env: Some("sk-live-secret-token-value".into()),
            ..WakeConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn webhook_url_rejects_non_loopback_http_and_private_ip_literals() {
        assert!(parse_webhook_url("http://127.0.0.1:9000/wake").is_ok());
        assert!(parse_webhook_url("http://[::1]:9000/wake").is_ok());
        assert!(parse_webhook_url("http://localhost:9000/wake").is_ok());
        assert!(parse_webhook_url("https://hooks.example.com/wake").is_ok());

        for bad in [
            "http://example.com/wake",
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/wake",
            "https://192.168.1.1/wake",
            "https://user:pass@hooks.example.com/wake",
            "https://hooks.example.com/wake#frag",
            "file:///etc/passwd",
            "ftp://hooks.example.com/wake",
        ] {
            assert!(parse_webhook_url(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn resolved_addrs_block_dns_rebinding_and_metadata_ips() {
        let egress = EgressPolicy::default();
        let target = parse_webhook_url("https://hooks.example.com/wake").unwrap();
        let public = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        assert!(validate_resolved_webhook_addrs(&target, &[public], &egress).is_ok());

        for bad_ip in [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let bad = SocketAddr::new(bad_ip, 443);
            assert!(
                validate_resolved_webhook_addrs(&target, &[bad], &egress).is_err(),
                "expected SSRF block for {bad_ip}"
            );
            // Mixed public + private MUST still fail closed.
            assert!(
                validate_resolved_webhook_addrs(&target, &[public, bad], &egress).is_err(),
                "expected SSRF block for mixed public + {bad_ip}"
            );
        }

        // Loopback http://localhost resolving to non-loopback MUST fail closed.
        let local = parse_webhook_url("http://localhost:9000/wake").unwrap();
        assert!(validate_resolved_webhook_addrs(
            &local,
            &[SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000)],
            &egress
        )
        .is_ok());
        assert!(validate_resolved_webhook_addrs(&local, &[public], &egress).is_err());
    }

    #[tokio::test]
    async fn webhook_dispatch_blocks_dns_rebound_private_and_metadata_addrs() {
        let egress = EgressPolicy::default();
        let target = parse_webhook_url("https://hooks.example.com/wake").unwrap();
        let meta = WakeMetadata::new(1, 1, "boot-ssrf".into());
        let (_tx, mut rx) = watch::channel(false);

        for bad_ip in [
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ] {
            let outcome = dispatch_webhook_with_addrs(
                &target,
                &[SocketAddr::new(bad_ip, 443)],
                None,
                &meta,
                &egress,
                Duration::from_secs(2),
                &mut rx,
            )
            .await;
            assert!(
                matches!(outcome, WakeOutcome::DeniedSsrf { .. }),
                "expected DeniedSsrf for {bad_ip}, got {outcome:?}"
            );
        }
    }

    #[test]
    fn child_env_strips_secrets_and_injects_only_bounded_metadata() {
        let meta = WakeMetadata::new(3, 9, "boot1234".into());
        let base = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin")),
            (
                OsString::from("LAYR0_SIGNING_KEY"),
                OsString::from("secret-signing-key"),
            ),
            (
                OsString::from("LAYR0_IPC_TOKEN"),
                OsString::from("secret-ipc-token"),
            ),
            (
                OsString::from("LAYR0_OPERATOR_SECRET"),
                OsString::from("secret-op"),
            ),
            (
                OsString::from("LAYR0_WAKE_WEBHOOK_TOKEN"),
                OsString::from("secret-wh"),
            ),
            (
                OsString::from("PROOFNET_WEBHOOK_SECRET"),
                OsString::from("secret-legacy-wh"),
            ),
            (
                OsString::from("MY_CUSTOM_TOKEN"),
                OsString::from("secret-custom"),
            ),
            (
                OsString::from("LAYR0_WAKE_COUNT"),
                OsString::from("spoofed-999"),
            ),
        ];
        let env = build_child_env(
            base,
            Some("MY_CUSTOM_TOKEN"),
            &meta,
            Path::new("/tmp/state"),
            Path::new("/tmp/state/agent.sock"),
        );
        let map: std::collections::HashMap<String, String> = env
            .into_iter()
            .map(|(k, v)| (k.to_string_lossy().into(), v.to_string_lossy().into()))
            .collect();
        assert_eq!(map.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert!(!map.contains_key("LAYR0_SIGNING_KEY"));
        assert!(!map.contains_key("LAYR0_IPC_TOKEN"));
        assert!(!map.contains_key("LAYR0_OPERATOR_SECRET"));
        assert!(!map.contains_key("LAYR0_WAKE_WEBHOOK_TOKEN"));
        assert!(!map.contains_key("PROOFNET_WEBHOOK_SECRET"));
        assert!(!map.contains_key("MY_CUSTOM_TOKEN"));
        assert_eq!(
            map.get("LAYR0_WAKE_EVENT").map(String::as_str),
            Some(WAKE_EVENT_NAME)
        );
        assert_eq!(map.get("LAYR0_WAKE_COUNT").map(String::as_str), Some("3"));
        assert_eq!(map.get("LAYR0_WAKE_SEQ").map(String::as_str), Some("9"));
        assert_eq!(
            map.get("LAYR0_WAKE_BOOT_ID").map(String::as_str),
            Some("boot1234")
        );
        assert_eq!(
            map.get("LAYR0_WAKE_STATE_DIR").map(String::as_str),
            Some("/tmp/state")
        );
        assert_eq!(
            map.get("LAYR0_WAKE_AGENT_SOCKET").map(String::as_str),
            Some("/tmp/state/agent.sock")
        );
    }

    #[test]
    fn retry_backoff_has_nonzero_floor_and_exponential_cap() {
        assert_eq!(
            retry_backoff_delay(1, 0, 0),
            Duration::from_millis(MIN_WAKE_RETRY_BASE_MS)
        );
        assert_eq!(retry_backoff_delay(1, 1000, 0), Duration::from_secs(1));
        assert_eq!(retry_backoff_delay(2, 1000, 0), Duration::from_secs(2));
        assert_eq!(retry_backoff_delay(3, 1000, 0), Duration::from_secs(4));
        assert_eq!(
            retry_backoff_delay(20, 1000, 0),
            Duration::from_millis(MAX_WAKE_RETRY_CAP_MS)
        );
        // When cooldown_ms exceeds retry_base_ms, cooldown_ms acts as floor.
        assert_eq!(retry_backoff_delay(1, 500, 5000), Duration::from_secs(5));
        // When cooldown_ms exceeds default cap, cap extends to cooldown_ms.
        assert_eq!(
            retry_backoff_delay(20, 1000, 600_000),
            Duration::from_secs(600)
        );
    }
}
