//! Configuration and CLI definitions for `layr0-relay`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use layr0_sdk::webvh::ParsedWebvhDid;

/// Hard maximum UTF-8 byte length for any `did:webvh` identifier (R2-P2-E).
pub const MAX_DID_LEN: usize = 1_024;

/// Default maximum opaque payload size in UTF-8 bytes (`384 KiB`).
/// Sized so 256 KiB SDK Wire v2 fragments (~350 KiB base64) fit without `413`.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 393_216;

/// Default maximum unread messages queued per recipient inbox.
pub const DEFAULT_MAX_INBOX_DEPTH: usize = 1_000;

/// Default global maximum queued messages across all recipients.
pub const DEFAULT_MAX_TOTAL_MESSAGES: usize = 50_000;

/// Default global maximum stored row bytes across all recipients (`512 MiB`).
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 512 * 1024 * 1024;

/// Default maximum live un-acked stored row bytes per sender DID (`16 MiB`, R2-P2-F).
pub const DEFAULT_MAX_SENDER_BYTES: usize = 16 * 1024 * 1024;

/// Default per-sender `POST /v2/send` sliding-window limit per 60 seconds.
pub const DEFAULT_MAX_SENDS_PER_MINUTE: usize = 120;

/// Default per-caller `GET /v2/messages` read limit per 60 seconds (R2-P2-E).
pub const DEFAULT_MAX_READS_PER_MINUTE: usize = 300;

/// Default per-caller `POST /v2/messages/{id}/ack` + `POST /v2/messages/ack-batch`
/// limit per 60 seconds (decoupled from `DEFAULT_MAX_READS_PER_MINUTE`).
pub const DEFAULT_MAX_ACKS_PER_MINUTE: usize = 600;

/// Maximum message IDs accepted in a single `POST /v2/messages/ack-batch` request.
pub const MAX_ACK_BATCH_SIZE: usize = 100;

/// Default maximum simultaneous in-flight `GET /v2/messages` polls per DID (R2-P1-B).
pub const DEFAULT_MAX_CONCURRENT_POLLS_PER_DID: usize = 4;

/// Default maximum response bytes per `GET /v2/messages` page (`4 MiB`, R2-P1-B).
pub const DEFAULT_MAX_MESSAGES_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Default message TTL in seconds (7 days).
pub const DEFAULT_MESSAGE_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Default `did:webvh` resolution cache TTL in seconds (5 minutes).
pub const DEFAULT_DID_CACHE_TTL_SECS: u64 = 300;

/// Default `did:webvh` resolution cache maximum entries.
pub const DEFAULT_DID_CACHE_CAPACITY: usize = 1_024;

/// Default `did:webvh` resolution cache maximum estimated memory (`16 MiB`).
pub const DEFAULT_DID_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Default wait timeout when acquiring DID fetch/verify concurrency semaphores (R2-P2-D).
pub const DEFAULT_DID_SEMAPHORE_TIMEOUT_SECS: u64 = 2;

/// Default background expiry sweep interval in seconds.
pub const DEFAULT_SWEEP_INTERVAL_SECS: u64 = 60;

/// Default HTTP/1 header read timeout (Slowloris protection).
pub const DEFAULT_HTTP_HEADER_TIMEOUT_SECS: u64 = 10;

/// Default HTTP request body read timeout.
pub const DEFAULT_HTTP_BODY_TIMEOUT_SECS: u64 = 15;

/// Default per-connection TCP read/write idle timeout to evict stalled readers (R2-P1-B).
pub const DEFAULT_HTTP_IO_TIMEOUT_SECS: u64 = 30;

/// Default graceful shutdown drain timeout before dropping stalled connections.
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_SECS: u64 = 10;

/// Default maximum simultaneous active TCP connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 1_024;

/// Maximum messages returned in a single `GET /v2/messages` page.
pub const MAX_MESSAGES_PAGE_LIMIT: usize = 100;

/// Clock abstraction for deterministic testing of TTL, skew, rate limits, and cache expiry.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Current Unix timestamp in seconds.
    fn now_unix_secs(&self) -> u64;
}

/// Real wall-clock implementation backed by [`SystemTime`].
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

/// Validate that a `did:webvh` string fits within [`MAX_DID_LEN`] and parses cleanly.
pub fn validate_did_length_and_syntax(did: &str) -> Result<ParsedWebvhDid, String> {
    if did.len() > MAX_DID_LEN {
        return Err(format!("did:webvh exceeds {MAX_DID_LEN}-byte maximum"));
    }
    ParsedWebvhDid::parse(did).map_err(|e| e.to_string())
}

/// Command-line arguments for the `layr0-relay` binary.
#[derive(Debug, Parser)]
#[command(
    name = "layr0-relay",
    version,
    about = "Minimal, spec-compliant, self-hostable Layr0 Wire v2 HTTP relay server"
)]
pub struct Cli {
    /// Address and port to bind the HTTP server to.
    #[arg(long, env = "LAYR0_RELAY_BIND", default_value = "127.0.0.1:8787")]
    pub bind: SocketAddr,

    /// Path to SQLite database file (or `:memory:` for ephemeral storage).
    #[arg(long, env = "LAYR0_RELAY_DB", default_value = "./layr0-relay.db")]
    pub db: String,

    /// Canonical public origin (e.g. `https://relay.example.com`) used when reconstructing
    /// RFC 9421 `@target-uri` behind a TLS-terminating reverse proxy. REQUIRED whenever
    /// `--bind` is not a loopback address.
    #[arg(long, env = "LAYR0_RELAY_PUBLIC_URL")]
    pub public_url: Option<String>,

    /// Maximum accepted opaque payload length in UTF-8 bytes.
    #[arg(
        long,
        env = "LAYR0_RELAY_MAX_PAYLOAD_BYTES",
        default_value_t = DEFAULT_MAX_PAYLOAD_BYTES
    )]
    pub max_payload_bytes: usize,

    /// Maximum queued unread messages allowed per recipient inbox.
    #[arg(
        long,
        env = "LAYR0_RELAY_MAX_INBOX_DEPTH",
        default_value_t = DEFAULT_MAX_INBOX_DEPTH
    )]
    pub max_inbox_depth: usize,

    /// Maximum queued unread messages allowed globally across all recipients.
    #[arg(
        long,
        env = "LAYR0_RELAY_MAX_TOTAL_MESSAGES",
        default_value_t = DEFAULT_MAX_TOTAL_MESSAGES
    )]
    pub max_total_messages: usize,

    /// Maximum total stored row bytes allowed globally across all recipients.
    #[arg(
        long,
        env = "LAYR0_RELAY_MAX_TOTAL_BYTES",
        default_value_t = DEFAULT_MAX_TOTAL_BYTES
    )]
    pub max_total_bytes: usize,

    /// Maximum live un-acked stored row bytes allowed per sender DID.
    #[arg(
        long,
        env = "LAYR0_RELAY_MAX_SENDER_BYTES",
        default_value_t = DEFAULT_MAX_SENDER_BYTES
    )]
    pub max_sender_bytes: usize,

    /// Maximum `POST /v2/send` requests allowed per authenticated sender DID per 60s window.
    #[arg(
        long,
        env = "LAYR0_RELAY_MAX_SENDS_PER_MINUTE",
        default_value_t = DEFAULT_MAX_SENDS_PER_MINUTE
    )]
    pub max_sends_per_minute: usize,

    /// Maximum `GET /v2/messages` requests allowed per authenticated DID per 60s window.
    #[arg(
        long,
        env = "LAYR0_RELAY_MAX_READS_PER_MINUTE",
        default_value_t = DEFAULT_MAX_READS_PER_MINUTE
    )]
    pub max_reads_per_minute: usize,

    /// Maximum `POST /v2/messages/{id}/ack` + `POST /v2/messages/ack-batch` requests allowed
    /// per authenticated DID per 60s window (decoupled from `max_reads_per_minute`).
    #[arg(
        long,
        env = "LAYR0_RELAY_MAX_ACKS_PER_MINUTE",
        default_value_t = DEFAULT_MAX_ACKS_PER_MINUTE
    )]
    pub max_acks_per_minute: usize,

    /// Default message retention TTL in seconds before automatic purge.
    #[arg(
        long,
        env = "LAYR0_RELAY_MESSAGE_TTL_SECS",
        default_value_t = DEFAULT_MESSAGE_TTL_SECS
    )]
    pub message_ttl_secs: u64,

    /// Cache TTL in seconds for verified `did:webvh` key sets (0 disables caching).
    #[arg(
        long,
        env = "LAYR0_RELAY_DID_CACHE_TTL_SECS",
        default_value_t = DEFAULT_DID_CACHE_TTL_SECS
    )]
    pub did_cache_ttl_secs: u64,

    /// Maximum entries kept in the in-memory `did:webvh` LRU cache.
    #[arg(
        long,
        env = "LAYR0_RELAY_DID_CACHE_CAPACITY",
        default_value_t = DEFAULT_DID_CACHE_CAPACITY
    )]
    pub did_cache_capacity: usize,

    /// Maximum total estimated bytes kept in the in-memory `did:webvh` LRU cache.
    #[arg(
        long,
        env = "LAYR0_RELAY_DID_CACHE_MAX_BYTES",
        default_value_t = DEFAULT_DID_CACHE_MAX_BYTES
    )]
    pub did_cache_max_bytes: usize,

    /// Restrict relay access (both callers and recipients) to the specified `did:webvh`
    /// identifier(s). May be repeated.
    #[arg(
        long = "allow-did",
        env = "LAYR0_RELAY_ALLOW_DIDS",
        value_delimiter = ','
    )]
    pub allow_dids: Vec<String>,

    /// Path to a newline-delimited allowlist file of `did:webvh` identifiers (`#` comments ignored).
    #[arg(long, env = "LAYR0_RELAY_ALLOWLIST_FILE")]
    pub allowlist_file: Option<PathBuf>,

    /// Allow plaintext HTTP `did:webvh` resolution strictly on loopback hosts
    /// (`127.0.0.1`, `[::1]`, `localhost`) for local development and tests ONLY.
    /// NEVER enable in production.
    #[arg(
        long,
        env = "LAYR0_RELAY_ALLOW_INSECURE_LOCAL_DID",
        default_value_t = false
    )]
    pub allow_insecure_local_did: bool,
}

/// Validated runtime configuration for [`crate::RelayServer`].
#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub bind: SocketAddr,
    pub db_path: String,
    pub public_url: Option<String>,
    pub max_payload_bytes: usize,
    pub max_inbox_depth: usize,
    pub max_total_messages: usize,
    pub max_total_bytes: usize,
    pub max_sender_bytes: usize,
    pub max_sends_per_minute: usize,
    pub max_reads_per_minute: usize,
    pub max_acks_per_minute: usize,
    pub max_concurrent_polls_per_did: usize,
    pub max_messages_page_bytes: usize,
    pub message_ttl_secs: u64,
    pub did_cache_ttl_secs: u64,
    pub did_cache_capacity: usize,
    pub did_cache_max_bytes: usize,
    pub did_semaphore_timeout: Duration,
    pub sweep_interval_secs: u64,
    pub http_header_timeout: Duration,
    pub http_body_timeout: Duration,
    pub http_io_timeout: Duration,
    pub shutdown_drain_timeout: Duration,
    pub max_connections: usize,
    pub allowlist: HashSet<String>,
    pub allow_insecure_local_did: bool,
    pub clock: Arc<dyn Clock>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".parse().expect("valid default bind"),
            db_path: ":memory:".to_string(),
            public_url: None,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_inbox_depth: DEFAULT_MAX_INBOX_DEPTH,
            max_total_messages: DEFAULT_MAX_TOTAL_MESSAGES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_sender_bytes: DEFAULT_MAX_SENDER_BYTES,
            max_sends_per_minute: DEFAULT_MAX_SENDS_PER_MINUTE,
            max_reads_per_minute: DEFAULT_MAX_READS_PER_MINUTE,
            max_acks_per_minute: DEFAULT_MAX_ACKS_PER_MINUTE,
            max_concurrent_polls_per_did: DEFAULT_MAX_CONCURRENT_POLLS_PER_DID,
            max_messages_page_bytes: DEFAULT_MAX_MESSAGES_PAGE_BYTES,
            message_ttl_secs: DEFAULT_MESSAGE_TTL_SECS,
            did_cache_ttl_secs: DEFAULT_DID_CACHE_TTL_SECS,
            did_cache_capacity: DEFAULT_DID_CACHE_CAPACITY,
            did_cache_max_bytes: DEFAULT_DID_CACHE_MAX_BYTES,
            did_semaphore_timeout: Duration::from_secs(DEFAULT_DID_SEMAPHORE_TIMEOUT_SECS),
            sweep_interval_secs: DEFAULT_SWEEP_INTERVAL_SECS,
            http_header_timeout: Duration::from_secs(DEFAULT_HTTP_HEADER_TIMEOUT_SECS),
            http_body_timeout: Duration::from_secs(DEFAULT_HTTP_BODY_TIMEOUT_SECS),
            http_io_timeout: Duration::from_secs(DEFAULT_HTTP_IO_TIMEOUT_SECS),
            shutdown_drain_timeout: Duration::from_secs(DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_SECS),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            allowlist: HashSet::new(),
            allow_insecure_local_did: false,
            clock: Arc::new(SystemClock),
        }
    }
}

impl RelayConfig {
    /// Build and validate a [`RelayConfig`] from parsed CLI flags.
    pub fn from_cli(cli: Cli) -> Result<Self, String> {
        let mut allowlist = HashSet::new();
        for did in cli.allow_dids {
            let trimmed = did.trim();
            if trimmed.is_empty() {
                continue;
            }
            validate_did_length_and_syntax(trimmed)
                .map_err(|e| format!("invalid --allow-did '{trimmed}': {e}"))?;
            allowlist.insert(trimmed.to_string());
        }
        if let Some(ref path) = cli.allowlist_file {
            load_allowlist_file(path, &mut allowlist)?;
        }

        let public_url = match cli.public_url {
            Some(raw) => Some(normalize_public_url(&raw)?),
            None => None,
        };

        let cfg = Self {
            bind: cli.bind,
            db_path: cli.db,
            public_url,
            max_payload_bytes: cli.max_payload_bytes,
            max_inbox_depth: cli.max_inbox_depth,
            max_total_messages: cli.max_total_messages,
            max_total_bytes: cli.max_total_bytes,
            max_sender_bytes: cli.max_sender_bytes,
            max_sends_per_minute: cli.max_sends_per_minute,
            max_reads_per_minute: cli.max_reads_per_minute,
            max_acks_per_minute: cli.max_acks_per_minute,
            message_ttl_secs: cli.message_ttl_secs,
            did_cache_ttl_secs: cli.did_cache_ttl_secs,
            did_cache_capacity: cli.did_cache_capacity,
            did_cache_max_bytes: cli.did_cache_max_bytes,
            allowlist,
            allow_insecure_local_did: cli.allow_insecure_local_did,
            ..Self::default()
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate invariants on configuration fields.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_payload_bytes == 0 {
            return Err("max_payload_bytes must be greater than 0".to_string());
        }
        if self.max_inbox_depth == 0 {
            return Err("max_inbox_depth must be greater than 0".to_string());
        }
        if self.max_total_messages == 0 {
            return Err("max_total_messages must be greater than 0".to_string());
        }
        if self.max_total_bytes == 0 {
            return Err("max_total_bytes must be greater than 0".to_string());
        }
        if self.max_sender_bytes == 0 {
            return Err("max_sender_bytes must be greater than 0".to_string());
        }
        if self.max_sends_per_minute == 0 {
            return Err("max_sends_per_minute must be greater than 0".to_string());
        }
        if self.max_reads_per_minute == 0 {
            return Err("max_reads_per_minute must be greater than 0".to_string());
        }
        if self.max_acks_per_minute == 0 {
            return Err("max_acks_per_minute must be greater than 0".to_string());
        }
        if self.max_concurrent_polls_per_did == 0 {
            return Err("max_concurrent_polls_per_did must be greater than 0".to_string());
        }
        if self.max_messages_page_bytes == 0 {
            return Err("max_messages_page_bytes must be greater than 0".to_string());
        }
        if self.message_ttl_secs == 0 {
            return Err("message_ttl_secs must be greater than 0".to_string());
        }
        if self.max_connections == 0 {
            return Err("max_connections must be greater than 0".to_string());
        }
        if self.db_path.trim().is_empty() {
            return Err("db_path must not be empty".to_string());
        }
        if !self.bind.ip().is_loopback() && self.public_url.is_none() {
            return Err(
                "--public-url is required when --bind is not a loopback address \
                 (prevents Host-header cross-relay replay)"
                    .to_string(),
            );
        }
        if let Some(ref url) = self.public_url {
            normalize_public_url(url)?;
        }
        for did in &self.allowlist {
            validate_did_length_and_syntax(did)
                .map_err(|e| format!("invalid allowlisted DID '{did}': {e}"))?;
        }
        Ok(())
    }

    /// Check whether a DID is permitted by the optional allowlist.
    /// An empty allowlist means open access to any valid active `did:webvh`.
    pub fn is_did_allowed(&self, did: &str) -> bool {
        self.allowlist.is_empty() || self.allowlist.contains(did)
    }
}

/// Load newline-delimited `did:webvh` entries from `path`, skipping blank lines and `#` comments.
pub fn load_allowlist_file(path: &Path, out: &mut HashSet<String>) -> Result<(), String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read allowlist file '{}': {e}", path.display()))?;
    for (idx, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        validate_did_length_and_syntax(trimmed).map_err(|e| {
            format!(
                "invalid DID on line {} of '{}': {e}",
                idx + 1,
                path.display()
            )
        })?;
        out.insert(trimmed.to_string());
    }
    Ok(())
}

/// Normalize and validate `--public-url` to a canonical lowercase `scheme://host[:port]` origin
/// with default ports stripped.
pub fn normalize_public_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url =
        reqwest::Url::parse(trimmed).map_err(|e| format!("invalid --public-url '{raw}': {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "--public-url must use http or https scheme, got '{}'",
            url.scheme()
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("--public-url must not contain credentials".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("--public-url must not contain query or fragment".to_string());
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err("--public-url must be an origin without a path prefix".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "--public-url missing host".to_string())?
        .to_ascii_lowercase();
    match url.port() {
        Some(port) => Ok(format!("{}://{host}:{port}", url.scheme())),
        None => Ok(format!("{}://{host}", url.scheme())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_bind_requires_public_url() {
        let cfg = RelayConfig {
            bind: "0.0.0.0:8787".parse().unwrap(),
            public_url: None,
            ..RelayConfig::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(
            err.contains("--public-url"),
            "expected --public-url error, got: {err}"
        );

        let cfg_v6_any = RelayConfig {
            bind: "[::]:8787".parse().unwrap(),
            public_url: None,
            ..RelayConfig::default()
        };
        assert!(cfg_v6_any.validate().is_err());

        let cfg_with_public = RelayConfig {
            bind: "0.0.0.0:8787".parse().unwrap(),
            public_url: Some("https://relay.example.com".to_string()),
            ..RelayConfig::default()
        };
        assert!(cfg_with_public.validate().is_ok());

        let cfg_loopback = RelayConfig {
            bind: "127.0.0.1:8787".parse().unwrap(),
            public_url: None,
            ..RelayConfig::default()
        };
        assert!(cfg_loopback.validate().is_ok());
    }
}
