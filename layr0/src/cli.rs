//! Clap CLI surface for the single `layr0` binary (U14 / U17 / R19).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use layr0_core::message::contract::MessageId;
use layr0_mcp::leases::{parse_duration_secs, OnExpiry, Timestamp};
use layr0_sdk::blob::{
    DEFAULT_BLOB_TTL_SECS, MAX_BLOB_CIPHERTEXT_BYTES, MAX_BLOB_TTL_SECS, MIN_BLOB_TTL_SECS,
};
use layr0_sdk::WakeMode;

use crate::agent::inbox_store::{MAX_LEASE_SECS, MIN_LEASE_SECS};
use crate::custody::lifecycle::{DEFAULT_KEM_GRACE_DAYS, MAX_KEM_GRACE_DAYS};

/// Compile-time CLI version string (`<semver> (<short-sha>)`, or `<semver>` when no git SHA is available).
pub const CLI_VERSION: &str = env!("LAYR0_CLI_VERSION");

#[derive(Parser, Debug)]
#[command(
    name = "layr0",
    version = CLI_VERSION,
    about = "Layr0 PQC v2 single static binary: custody daemon, stdio MCP server, RFC 9421 proxy, and DID/delegation CLI",
    after_help = "Bug reports (opt-in, locally scrubbed, sealed-pq-v1 encrypted): inspect with `layr0 report-bug --dry-run` or submit with `layr0 report-bug`."
)]
pub struct Cli {
    /// File holding the IPC token for agent.sock, for a profile with ipc_auth = "token" (default: $LAYR0_IPC_TOKEN, then the file in $LAYR0_IPC_TOKEN_FILE)
    #[arg(long, global = true, value_name = "PATH")]
    pub ipc_token_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the key-custody and session-manager daemon (the sole process holding private keys)
    #[command(args_conflicts_with_subcommands = true)]
    Agent {
        #[command(subcommand)]
        action: Option<AgentSubcommand>,
        /// Host every profile in this TOML file in one daemon. SIGHUP reloads it. See docs/multi-profile-daemon.md
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["state_dir", "socket", "operator_socket", "listen", "allow_uid", "allow_gid"]
        )]
        profiles_config: Option<PathBuf>,
        /// State directory holding lock, identity.cbor, peers.cbor, policy.toml, audit.jsonl
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Agent Unix domain socket path (default: <state_dir>/agent.sock)
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Operator-only Unix domain socket path (default: <state_dir>/operator.sock, mode 0600)
        #[arg(long)]
        operator_socket: Option<PathBuf>,
        /// UDP bind address for direct wire-v2 handshakes and transport
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        /// Fail closed on wire v1 handshakes (require hybrid ML-KEM-768 wire v2)
        #[arg(long, env = "LAYR0_REQUIRE_PQ", default_value_t = false)]
        require_pq: bool,
        /// Explicitly opt in to same-UID software custody (custody=weak)
        #[arg(long, default_value_t = false)]
        accept_weak_custody: bool,
        /// Additional Unix UIDs authorized to connect via SO_PEERCRED / getpeereid
        #[arg(long = "allow-uid")]
        allow_uid: Vec<u32>,
        /// Additional Unix GIDs authorized to connect (sets socket mode 0660)
        #[arg(long = "allow-gid")]
        allow_gid: Vec<u32>,
        /// Optional Layr0 Wire v2 HTTP relay origin URL (e.g. https://relay.layr0.dev)
        #[arg(long, env = "LAYR0_RELAY_URL")]
        relay_url: Option<String>,
        /// Maximum idle interval in seconds between background relay polls (1..=300; values >2 may miss a peer's 3s Wire v2 handshake wait and fall back to sealed_pq_v1)
        #[arg(
            long = "relay-idle-poll-secs",
            env = "LAYR0_RELAY_IDLE_POLL_SECS",
            default_value_t = crate::agent::DEFAULT_RELAY_IDLE_POLL_SECS,
            value_parser = clap::value_parser!(u64).range(1..=crate::agent::MAX_RELAY_IDLE_POLL_SECS)
        )]
        relay_idle_poll_secs: u64,
        /// Enable WebSocket `/v2/inbox` push notifications with automatic HTTP polling fallback (`LAYR0_RELAY_WS=0` disables WS)
        #[arg(
            long = "relay-ws",
            env = "LAYR0_RELAY_WS",
            default_value_t = true,
            value_parser = clap::builder::BoolishValueParser::new(),
            action = clap::ArgAction::Set
        )]
        relay_ws: bool,
        /// Safety-net background HTTP reconciliation interval in seconds while relay WebSocket push is healthy (1..=3600)
        #[arg(
            long = "relay-ws-reconcile-secs",
            env = "LAYR0_RELAY_WS_RECONCILE_SECS",
            default_value_t = crate::agent::DEFAULT_RELAY_WS_RECONCILE_SECS,
            value_parser = clap::value_parser!(u64).range(1..=crate::agent::MAX_RELAY_WS_RECONCILE_SECS)
        )]
        relay_ws_reconcile_secs: u64,
        /// Allow plaintext http:// relay URLs strictly on loopback (127.0.0.1 / [::1]) for local dev/tests ONLY
        #[arg(
            long,
            env = "LAYR0_ALLOW_INSECURE_LOCAL_RELAY",
            default_value_t = false
        )]
        allow_insecure_local_relay: bool,
        /// Trusted human-owner root `did:webvh` DID for `layr0-delegation-v1` / `layr0-approval-v1` verification (repeatable; empty = fail-closed)
        #[arg(
            long = "trusted-owner-root",
            env = "LAYR0_TRUSTED_OWNER_ROOTS",
            value_delimiter = ','
        )]
        trusted_owner_roots: Vec<String>,
        /// Exit with an error if the macOS Keychain would need a dialog, instead of waiting for it (for LaunchAgents and SSH; no effect on other systems)
        #[arg(long, default_value_t = false)]
        non_interactive: bool,
    },

    /// Initialize a persistent PQC v2 identity, did:webvh log, and default policy.toml
    Init {
        /// State directory (default: $LAYR0_STATE_DIR / $LAYR0_CONFIG_DIR / ~/.config/layr0)
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Agent display name / directory slug (default: "agent" unless --directory without --name or --scid-path is set)
        #[arg(long)]
        name: Option<String>,
        /// Host domain for did:webvh (default: directory.layr0.dev; pass --host for self-hosting)
        #[arg(long)]
        host: Option<String>,
        /// Directory base URL for did:webvh hosting (e.g. https://directory.layr0.dev; defaults to content-addressed /dids/<scid> when --name is omitted)
        #[arg(long)]
        directory: Option<String>,
        /// Create a content-addressed anti-squatting `did:webvh:<scid>:<host>:dids:<scid>` identity
        #[arg(long, default_value_t = false)]
        scid_path: bool,
        /// Optional slash-separated path under host (default: agents/<name> on directory, or dids/<scid> with --scid-path)
        #[arg(long)]
        path: Option<String>,
        /// Bind a MultiMail mailbox address (enforces pol.from in policy.toml)
        #[arg(long)]
        multimail: Option<String>,
        /// Also generate a legacy Ed25519 key for dual-sign overlap & reciprocal alsoKnownAs alias
        #[arg(long, default_value_t = true)]
        with_legacy_ed25519: bool,
        /// Explicitly opt in to same-UID software custody (required on Linux without dedicated UID)
        #[arg(long, default_value_t = false)]
        accept_weak_custody: bool,
        /// Also create an offline recovery key and write it to this new file (see `layr0 recover`)
        #[arg(long, value_name = "FILE")]
        recovery_key_out: Option<PathBuf>,
        /// Use post-quantum ML-DSA-65 (`mldsa65-jcs-2026`) `did:webvh` update and recovery keys (default; kept for compatibility)
        #[arg(long, default_value_t = false)]
        pq_update_keys: bool,
        /// Overwrite an existing identity (still refused while a daemon holds <state_dir>/lock)
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Print machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Show identity, custody level, wire versions, and running daemon status
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        operator_socket: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Run the MCP server (stdio by default; --http opt-in; wraps peer data as untrusted_peer_data)
    Mcp {
        /// Serve MCP over HTTP instead of the default stdio transport
        #[arg(long, default_value_t = false)]
        http: bool,
        /// HTTP port when --http is passed (0 = auto-assign free port)
        #[arg(long, default_value = "0")]
        port: u16,
        /// Relay server URL
        #[arg(long)]
        relay: Option<String>,
        /// Agent name
        #[arg(long)]
        name: Option<String>,
        /// Protocol operating mode ("dual" or "stateless")
        #[arg(long)]
        mcp_protocol: Option<String>,
        /// Explicit layr0 agent Unix socket (defaults to <state_dir>/agent.sock or $LAYR0_AGENT_SOCKET)
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        /// State directory holding agent.sock and aliases.toml (defaults --socket to <state_dir>/agent.sock)
        #[arg(long, global = true)]
        state_dir: Option<PathBuf>,
        /// With --http: replace the static token with OAuth 2.1, for a remote connector that
        /// reaches this server through your own HTTPS tunnel. Still listens on 127.0.0.1 only
        #[arg(long, requires = "http", requires = "public_url")]
        oauth: bool,
        /// With --oauth: the https:// origin your tunnel serves, e.g. https://mcp.example.com
        #[arg(long, requires = "oauth", value_name = "ORIGIN")]
        public_url: Option<String>,
        /// With --oauth: also accept requests that carry this Origin header (repeatable)
        #[arg(long, requires = "oauth", value_name = "ORIGIN")]
        oauth_allowed_origin: Vec<String>,
        /// Development only: accept an http:// loopback --public-url
        #[arg(long, requires = "oauth")]
        allow_insecure_local_oauth: bool,
        #[command(subcommand)]
        action: Option<McpAction>,
    },

    /// Run the RFC 9421 outbound signing forward proxy (CONNECT tunnels pass through unsigned)
    Proxy {
        /// Local address to listen for HTTP proxy requests
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// Unix socket path for `layr0 agent`
        #[arg(long)]
        socket: Option<PathBuf>,
        /// State directory used to locate default agent.sock if --socket / LAYR0_AGENT_SOCKET unset
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Upgrade plain http:// client proxy requests to https:// upstream after signing
        #[arg(long, default_value_t = false)]
        upgrade_https: bool,
        /// Optional Signature-Agent JWKS URL header value
        #[arg(long)]
        signature_agent_url: Option<String>,
        /// Optional Proxy-Authorization token (>= 64 ASCII token chars; prefer LAYR0_PROXY_AUTH_TOKEN env var over CLI argv to avoid `ps` leakage; random 256-bit hex generated if omitted)
        #[arg(long, env = "LAYR0_PROXY_AUTH_TOKEN", hide_env_values = true)]
        auth_token: Option<String>,
    },

    /// Send one end-to-end encrypted message (or `--file` blob) to a peer, by DID or alias
    Send(Box<SendArgs>),

    /// Encrypt, upload, and fetch `layr0-blob-v1` E2E-encrypted files over `/v2/blobs/*`
    Blob {
        #[command(subcommand)]
        action: BlobSubcommand,
    },

    /// Send one message to a peer and print its reply (exit 3 if none arrives in time)
    Ask(Box<AskArgs>),

    /// Block until a message arrives, then print it (exit 3 if --timeout passes first)
    Wait(WaitArgs),

    /// Print the messages that are here now and exit. With --lease or --peek they are not lost if this process fails. See docs/message-contract.md
    Receive(ReceiveArgs),

    /// Remove a leased or waiting message for good, and tell the sender if it asked for a receipt
    Complete(CompleteArgs),

    /// Give a leased message back at once, or put a dead letter back into the inbox
    Nack(NackArgs),

    /// Show messages this agent sent and the verified receipts for them
    Receipts(ReceiptsArgs),

    /// Manage local peer nicknames in `<state_dir>/aliases.toml`
    Alias {
        #[command(subcommand)]
        action: AliasSubcommand,
    },

    /// Search the Layr0 Directory for agents (authenticated /search via daemon, or --browse public curated feed)
    Search(SearchArgs),

    /// Check identity files, daemon, published keys, relay, directory card, and MCP binary
    Doctor(DoctorArgs),

    /// File an opt-in, locally scrubbed, sealed-pq-v1 encrypted bug report or check a report's status
    #[command(name = "report-bug")]
    ReportBug(Box<ReportBugArgs>),

    /// Manage who may message this agent, for how long, and invite new peers
    ///
    /// Edits `peer_mode`, `allowed_peers`, and `peer_leases` in policy.toml and applies them to
    /// the running agent at once. To give a peer a nickname only, use `layr0 alias`.
    Peer {
        #[command(subcommand)]
        action: PeerSubcommand,
    },

    /// Have the relay call a URL when a message arrives, to wake an agent that is not running
    Webhook {
        #[command(subcommand)]
        action: WebhookSubcommand,
    },

    /// Replace this binary with the latest release, after checking its SHA-256
    Upgrade(UpgradeArgs),

    /// Typed signing operations delegated to `layr0 agent` (never exposes a generic sign(bytes) oracle)
    Sign {
        #[command(subcommand)]
        kind: SignSubcommand,
    },

    /// Verify v2 COSE delegations, JCS A2A Agent Cards, and MultiMail v2 X-MM-Proof `.eml` files
    Verify {
        #[command(subcommand)]
        kind: VerifySubcommand,
    },

    /// Produce a JCS-canonicalized A2A Agent Card signed via `layr0 agent`
    Card {
        #[arg(long, default_value = "layr0-agent")]
        name: String,
        #[arg(long, default_value = "Layr0 PQC v2 agent")]
        description: String,
        /// How this agent is woken: always-on, webhook, or scheduled:<seconds> (omitted from the card by default)
        #[arg(long)]
        wake_mode: Option<WakeMode>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },

    /// Operator approval or denial for a parked out-of-policy daemon request (requires dedicated-UID operator isolation, interactive TTY, & operator.sock)
    Approve {
        /// Approval ID printed by `layr0 status` on operator.sock
        approval_id: String,
        /// Deny instead of approving
        #[arg(long, default_value_t = false)]
        deny: bool,
        /// Operator Unix socket path (default: <state_dir>/operator.sock)
        #[arg(long)]
        operator_socket: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },

    /// Verify and publish `<state_dir>/did.jsonl` to its Layr0 directory (`POST https://<host>/dids/<scid>/did.jsonl` or `/agents/<name>/did.jsonl`)
    Publish {
        /// State directory holding `did.jsonl` (default: $LAYR0_STATE_DIR / $LAYR0_CONFIG_DIR / ~/.config/layr0)
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional directory base URL override (default: derived from did:webvh host)
        #[arg(long)]
        directory: Option<String>,
        /// Allow --directory host to differ from the did:webvh host (e.g. local staging/mock testing)
        #[arg(long, default_value_t = false)]
        allow_directory_mismatch: bool,
        /// Print machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Replace this agent's keys without changing its DID, and have a running agent use them at once
    Rotate(RotateArgs),

    /// Deactivate this agent's DID forever and destroy its keys
    Revoke(RevokeArgs),

    /// Replace all keys of a DID with its offline recovery key, after a host was lost or compromised
    Recover(RecoverArgs),

    /// Inspect `<state_dir>/audit.jsonl` entries
    Audit {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Show only the last N entries
        #[arg(long, default_value = "50")]
        tail: usize,
    },
}

#[derive(Subcommand, Debug)]
pub enum McpAction {
    /// Print the owner secret that approves a connection on the --oauth consent page
    #[command(name = "oauth-secret")]
    OauthSecret {
        /// Replace the secret, which disconnects every app at once
        #[arg(long)]
        rotate: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum AgentSubcommand {
    /// Print a hardened Linux systemd system unit that restarts the daemon after a reboot
    #[command(name = "print-systemd")]
    PrintSystemd(PrintSystemdArgs),
    /// Print a macOS launchd LaunchAgent XML property list (.plist) that runs the daemon in the background
    #[command(name = "print-launchd")]
    PrintLaunchd(PrintLaunchdArgs),
    /// Show the health of every profile in a daemon started with --profiles-config
    Status(HostStatusArgs),
}

#[derive(Args, Debug)]
pub struct HostStatusArgs {
    /// Configuration file of the daemon, which names its control socket
    #[arg(long, value_name = "PATH", required_unless_present = "control_socket")]
    pub profiles_config: Option<PathBuf>,
    /// Control socket of the daemon
    #[arg(long, value_name = "PATH", conflicts_with = "profiles_config")]
    pub control_socket: Option<PathBuf>,
    /// Print machine-readable JSON output
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Every value is checked against an allowlist before it is written into the unit.
#[derive(Args, Debug)]
pub struct PrintSystemdArgs {
    /// Absolute state directory, outside /home, /root, /run and /tmp
    #[arg(long, default_value = "/var/lib/layr0")]
    pub state_dir: PathBuf,
    /// Relay origin URL (https only)
    #[arg(long, default_value = "https://relay.layr0.dev")]
    pub relay_url: String,
    /// Dedicated account that runs the daemon, with a group of the same name. For any name but "layr0", set allowed_uids in policy.toml first
    #[arg(long, default_value = "layr0")]
    pub user: String,
    /// Absolute path of the installed binary, outside /home, /root, /run and /tmp
    #[arg(long, default_value = "/usr/local/bin/layr0")]
    pub binary: PathBuf,
    /// Add --require-pq to the daemon's command line
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,
}

/// Arguments for `layr0 agent print-launchd`.
#[derive(Args, Debug)]
pub struct PrintLaunchdArgs {
    /// Reverse-DNS launchd job label
    #[arg(long, default_value = "dev.layr0.agent")]
    pub label: String,
    /// Absolute path of the installed `layr0` binary (defaults to the current executable)
    #[arg(long)]
    pub binary: Option<PathBuf>,
    /// Optional absolute state directory for a dedicated profile (omitted uses default state dir)
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Relay origin URL (https only)
    #[arg(long, default_value = "https://relay.layr0.dev")]
    pub relay_url: String,
    /// Directory for stdout/stderr log files (default: ~/Library/Logs/layr0)
    #[arg(long)]
    pub log_dir: Option<PathBuf>,
    /// Add --require-pq to the daemon's command line
    #[arg(long, default_value_t = false)]
    pub require_pq: bool,
}

/// How the messaging commands reach the custody daemon and its relay.
#[derive(Args, Debug)]
pub struct DaemonArgs {
    /// Relay origin URL. Switches the daemon to this relay if it is on another one
    #[arg(long)]
    pub relay: Option<String>,
    /// Explicit `layr0 agent` Unix socket (default: <state_dir>/agent.sock when --state-dir is set, else $LAYR0_AGENT_SOCKET, else <default_state_dir>/agent.sock)
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// State directory used to locate agent.sock and blocklist.json
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Print machine-readable JSON output
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Shared arguments of `send` and `ask`.
#[derive(Args, Debug)]
pub struct SendArgs {
    /// Peer DID (`did:webvh:...` or `did:key:...`) or configured alias from aliases.toml
    pub peer_did: String,
    /// Message text (required unless `--file` is supplied)
    #[arg(required_unless_present = "file")]
    pub message: Option<String>,
    /// Encrypt and upload a local file as a `layr0-blob-v1` pointer instead of plain text
    #[arg(long, value_name = "PATH")]
    pub file: Option<PathBuf>,
    /// Optional short caption carried inside the `layr0-blob-v1` pointer (requires `--file`)
    #[arg(long, requires = "file", conflicts_with = "message")]
    pub caption: Option<String>,
    /// Blob retention TTL in seconds on the relay (60..=259200, default 86400; requires `--file`)
    #[arg(
        long = "ttl-secs",
        requires = "file",
        default_value_t = DEFAULT_BLOB_TTL_SECS,
        value_parser = clap::value_parser!(u64).range(MIN_BLOB_TTL_SECS..=MAX_BLOB_TTL_SECS)
    )]
    pub ttl_secs: u64,
    /// MIME media type advertised in the `layr0-blob-v1` pointer (requires `--file`)
    #[arg(long, requires = "file", default_value = "application/octet-stream")]
    pub media_type: String,
    /// Allow plaintext http:// blob relay URLs strictly on loopback for local dev/tests ONLY
    #[arg(long, requires = "file", default_value_t = false)]
    pub allow_insecure_local_relay: bool,
    /// Send a sealed-pq-v1 envelope the peer can open later, instead of a live Wire v2 session
    #[arg(long, default_value_t = false)]
    pub sealed: bool,
    /// Id of the message this one answers
    #[arg(long, value_name = "MESSAGE_ID")]
    pub in_reply_to: Option<MessageId>,
    /// Ask the peer for a signed receipt. Read it with `layr0 receipts`
    #[arg(long, default_value_t = false)]
    pub request_receipt: bool,
    /// Pin the peer's base64 X25519 public key instead of taking it from its DID
    #[arg(long)]
    pub pin_x25519: Option<String>,
    /// Pin the peer's base64 ML-KEM-768 public key
    #[arg(long)]
    pub pin_mlkem768: Option<String>,
    /// Pin the peer's base64 ML-DSA-65 public key
    #[arg(long)]
    pub pin_mldsa65: Option<String>,
    /// Resolve did:webvh logs over plain http:// strictly on loopback, for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_did: bool,
    #[command(flatten)]
    pub daemon: DaemonArgs,
}

#[derive(Subcommand, Debug)]
pub enum BlobSubcommand {
    /// Encrypt, upload, and send a `layr0-blob-v1` file pointer to a peer
    Send(Box<BlobSendArgs>),
    /// Fetch, verify, and decrypt a `layr0-blob-v1` blob into a receiver-chosen directory
    Fetch(BlobFetchArgs),
}

#[derive(Args, Debug)]
pub struct BlobSendArgs {
    /// Peer DID (`did:webvh:...` or `did:key:...`) or configured alias from aliases.toml
    pub peer_did: String,
    /// Local file to encrypt and upload via `/v2/blobs/*`
    #[arg(long, value_name = "PATH")]
    pub file: PathBuf,
    /// Optional short caption carried inside the `layr0-blob-v1` pointer
    #[arg(long)]
    pub caption: Option<String>,
    /// Blob retention TTL in seconds on the relay (60..=259200, default 86400)
    #[arg(
        long = "ttl-secs",
        default_value_t = DEFAULT_BLOB_TTL_SECS,
        value_parser = clap::value_parser!(u64).range(MIN_BLOB_TTL_SECS..=MAX_BLOB_TTL_SECS)
    )]
    pub ttl_secs: u64,
    /// MIME media type advertised in the `layr0-blob-v1` pointer
    #[arg(long, default_value = "application/octet-stream")]
    pub media_type: String,
    /// Allow plaintext http:// blob relay URLs strictly on loopback for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_relay: bool,
    /// Send a sealed-pq-v1 envelope the peer can open later, instead of a live Wire v2 session
    #[arg(long, default_value_t = false)]
    pub sealed: bool,
    /// Id of the message this one answers
    #[arg(long, value_name = "MESSAGE_ID")]
    pub in_reply_to: Option<MessageId>,
    /// Ask the peer for a signed receipt. Read it with `layr0 receipts`
    #[arg(long, default_value_t = false)]
    pub request_receipt: bool,
    /// Pin the peer's base64 X25519 public key instead of taking it from its DID
    #[arg(long)]
    pub pin_x25519: Option<String>,
    /// Pin the peer's base64 ML-KEM-768 public key
    #[arg(long)]
    pub pin_mlkem768: Option<String>,
    /// Pin the peer's base64 ML-DSA-65 public key
    #[arg(long)]
    pub pin_mldsa65: Option<String>,
    /// Resolve did:webvh logs over plain http:// strictly on loopback, for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_did: bool,
    #[command(flatten)]
    pub daemon: DaemonArgs,
}

#[derive(Args, Debug)]
pub struct BlobFetchArgs {
    /// Path to a `layr0-blob-v1` JSON pointer file or `layr0 receive --json` output (or `-` for stdin)
    #[arg(long = "pointer-file", value_name = "PATH")]
    pub pointer_file: PathBuf,
    /// Receiver-controlled output directory (e.g. a quarantine directory; sender never chooses paths)
    #[arg(long = "out-dir", value_name = "DIR")]
    pub out_dir: PathBuf,
    /// Maximum accepted ciphertext size in bytes before downloading (default 100 MiB)
    #[arg(long = "max-bytes", default_value_t = MAX_BLOB_CIPHERTEXT_BYTES)]
    pub max_bytes: u64,
    /// Keep the encrypted blob on the relay instead of calling DELETE /v2/blobs/<id> after disk sync
    #[arg(long = "no-delete", default_value_t = false)]
    pub no_delete: bool,
    /// Allow plaintext http:// loopback relay URLs strictly for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_relay: bool,
    /// Explicit `layr0 agent` Unix socket
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// State directory used to locate agent.sock and policy.toml
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Print machine-readable JSON output
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct AskArgs {
    #[command(flatten)]
    pub send: SendArgs,
    /// Seconds to wait for the reply after the message is sent
    #[arg(long, default_value_t = 30)]
    pub timeout: u64,
}

#[derive(Args, Debug)]
pub struct WaitArgs {
    /// Only accept messages from this peer (DID or alias); others stay queued
    #[arg(long)]
    pub from: Option<String>,
    /// Give up after this many seconds (default: wait forever)
    #[arg(long)]
    pub timeout: Option<u64>,
    /// Exit after one message (this is the default)
    #[arg(long, default_value_t = false, conflicts_with = "follow")]
    pub once: bool,
    /// Keep going and print every message as one JSON line
    #[arg(long, default_value_t = false)]
    pub follow: bool,
    /// Only report who has mail and how much. Prints no message text and leaves the messages queued
    #[arg(long, default_value_t = false, conflicts_with_all = ["follow", "once"])]
    pub peek: bool,
    /// With --peek, ignore mail up to this `seq` from an earlier `--peek --json`
    #[arg(long, default_value_t = 0, requires = "peek")]
    pub after_seq: u64,
    /// With --peek, reset `--after-seq` to 0 when the daemon's `daemon_boot_id` differs from this value
    #[arg(long, requires = "peek")]
    pub after_boot_id: Option<String>,
    /// Lease the message for this many seconds instead of taking it. It comes back unless `layr0 complete` follows in time
    #[arg(long, value_name = "SECS", conflicts_with = "peek", value_parser = lease_secs())]
    pub lease: Option<u64>,
    #[command(flatten)]
    pub daemon: DaemonArgs,
}

fn lease_secs() -> clap::builder::RangedU64ValueParser {
    clap::value_parser!(u64).range(MIN_LEASE_SECS..=MAX_LEASE_SECS)
}

#[derive(Args, Debug)]
pub struct ReceiveArgs {
    /// Only messages from this peer (DID or alias); others stay queued
    #[arg(long)]
    pub from: Option<String>,
    /// At most this many messages
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=1000))]
    pub max: u16,
    /// Lease the messages for this many seconds instead of taking them. They come back unless `layr0 complete` follows in time
    #[arg(long, value_name = "SECS", conflicts_with = "peek", value_parser = lease_secs())]
    pub lease: Option<u64>,
    /// Print the messages and leave them queued
    #[arg(long, default_value_t = false)]
    pub peek: bool,
    /// With --peek, print the messages that were leased too often without being completed
    #[arg(long, default_value_t = false, requires = "peek")]
    pub dead_letters: bool,
    #[command(flatten)]
    pub daemon: DaemonArgs,
}

#[derive(Args, Debug)]
pub struct CompleteArgs {
    /// `message_id` of the message
    pub message_id: MessageId,
    /// `lease_token` of the lease. With it, a message that somebody else leased meanwhile is left alone
    #[arg(long)]
    pub lease_token: Option<String>,
    /// Report the message as rejected instead of completed
    #[arg(long, default_value_t = false)]
    pub reject: bool,
    /// Send a signed receipt even if the sender did not ask for one
    #[arg(long, default_value_t = false, conflicts_with = "no_receipt")]
    pub receipt: bool,
    /// Send no receipt even if the sender asked for one
    #[arg(long, default_value_t = false)]
    pub no_receipt: bool,
    #[command(flatten)]
    pub daemon: DaemonArgs,
}

#[derive(Args, Debug)]
pub struct NackArgs {
    /// `message_id` of the message
    pub message_id: MessageId,
    /// `lease_token` of the lease. Leave it out to put a dead letter back
    #[arg(long)]
    pub lease_token: Option<String>,
    #[command(flatten)]
    pub daemon: DaemonArgs,
}

#[derive(Args, Debug)]
pub struct ReceiptsArgs {
    /// Only this message
    pub message_id: Option<MessageId>,
    #[command(flatten)]
    pub daemon: DaemonArgs,
}

#[derive(Subcommand, Debug)]
pub enum AliasSubcommand {
    /// Bind a peer nickname to a `did:webvh:...` or `did:key:z...` in `<state_dir>/aliases.toml`
    Set {
        /// Peer nickname (`^[a-z0-9][a-z0-9_-]{0,63}$`, no dots, must not start with `did:`)
        name: String,
        /// Target peer DID (`did:webvh:...` or `did:key:z...`)
        did: String,
        /// State directory holding aliases.toml (default: $LAYR0_STATE_DIR / $LAYR0_CONFIG_DIR / ~/.config/layr0)
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Print machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List configured peer aliases from `<state_dir>/aliases.toml`
    List {
        /// State directory holding aliases.toml (default: $LAYR0_STATE_DIR / $LAYR0_CONFIG_DIR / ~/.config/layr0)
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Print machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Remove a peer alias from `<state_dir>/aliases.toml`
    Rm {
        /// Peer nickname to remove
        name: String,
        /// State directory holding aliases.toml (default: $LAYR0_STATE_DIR / $LAYR0_CONFIG_DIR / ~/.config/layr0)
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Print machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Args, Debug)]
pub struct SearchArgs {
    /// Free-text search query (sent as `q`)
    pub query: Option<String>,
    /// Filter by agent name
    #[arg(long)]
    pub name: Option<String>,
    /// Filter by advertised capability command
    #[arg(long)]
    pub capability: Option<String>,
    /// Filter by verified domain
    #[arg(long)]
    pub domain: Option<String>,
    /// Minimum trust score filter
    #[arg(long)]
    pub min_trust: Option<f64>,
    /// Filter by legacy Ed25519 did:key alias
    #[arg(long)]
    pub legacy_did: Option<String>,
    /// Maximum results per page (1..=50; defaults to 25 when omitted)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=50))]
    pub limit: Option<u32>,
    /// Pagination cursor from a previous search response
    #[arg(long)]
    pub cursor: Option<String>,
    /// Query the unauthenticated public curated feed (GET /api/v1/browse) instead of authenticated /search
    #[arg(long, default_value_t = false)]
    pub browse: bool,
    /// Directory base URL (default: $LAYR0_DIRECTORY_URL, then https://directory.layr0.dev)
    #[arg(long, env = "LAYR0_DIRECTORY_URL")]
    pub directory: Option<String>,
    /// Explicit `layr0 agent` Unix socket (default: <state_dir>/agent.sock, $LAYR0_AGENT_SOCKET, or ~/.config/layr0/agent.sock)
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// State directory used to locate agent.sock
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Resolve did:webvh logs over plain http:// strictly on loopback, for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_did: bool,
    /// Print machine-readable JSON output (wraps untrusted directory results in untrusted_peer_data)
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    /// Relay origin URL to probe (default: the daemon's relay, then the public one)
    #[arg(long)]
    pub relay: Option<String>,
    /// Directory base URL to look the Agent Card up in (default: $LAYR0_DIRECTORY_URL, then the public one)
    #[arg(long)]
    pub directory: Option<String>,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Allow a plaintext http:// relay strictly on loopback, for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_relay: bool,
    /// Resolve did:webvh logs over plain http:// strictly on loopback, for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_did: bool,
    /// Print machine-readable JSON output
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Public target repository enum for `layr0 report-bug`.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum BugReportRepo {
    #[value(name = "layr0-core")]
    Layr0Core,
    #[value(name = "layr9")]
    Layr9,
    #[value(name = "other")]
    Other,
}

impl BugReportRepo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Layr0Core => "layr0-core",
            Self::Layr9 => "layr9",
            Self::Other => "other",
        }
    }
}

#[derive(Args, Debug)]
pub struct ReportBugArgs {
    /// Check the status of a previously submitted report by ID (RFC 9421 sig2 signed GET)
    #[arg(
        long,
        value_name = "REPORT_ID",
        conflicts_with_all = [
            "title",
            "summary",
            "summary_file",
            "repro",
            "repro_file",
            "diagnostics",
            "include_doctor",
            "dry_run",
            "allow_redacted"
        ]
    )]
    pub status: Option<String>,

    /// Status pull origin URL for `--status` (default: https://bugs.ghstparticle.com)
    #[arg(
        long,
        env = "LAYR0_BUGS_STATUS_URL",
        default_value = crate::report_bug::DEFAULT_BUGS_STATUS_URL
    )]
    pub status_url: String,

    /// Target repository for this bug report
    #[arg(long, value_enum, default_value_t = BugReportRepo::Layr0Core)]
    pub repo: BugReportRepo,

    /// Single-line bug report title (1..=200 chars, no control characters)
    #[arg(long)]
    pub title: Option<String>,

    /// Problem description (1..=4000 chars)
    #[arg(long, conflicts_with = "summary_file")]
    pub summary: Option<String>,

    /// Read problem description from a UTF-8 file (1..=4000 chars)
    #[arg(long, conflicts_with = "summary")]
    pub summary_file: Option<PathBuf>,

    /// Minimal reproduction steps (1..=8000 chars; defaults to "Not provided." if omitted)
    #[arg(long, conflicts_with = "repro_file")]
    pub repro: Option<String>,

    /// Read minimal reproduction steps from a UTF-8 file (1..=8000 chars)
    #[arg(long, conflicts_with = "repro")]
    pub repro_file: Option<PathBuf>,

    /// Optional JSON object of diagnostic fields (depth <= 3, <= 32 keys, <= 8 KiB)
    #[arg(long, value_name = "JSON")]
    pub diagnostics: Option<String>,

    /// Attach a strictly sanitized `layr0 doctor` health subset (never includes paths, tokens, keys, peer DIDs, or hostnames)
    #[arg(long, default_value_t = false)]
    pub include_doctor: bool,

    /// Recipient bug-intake DID or local alias (required when sending; configurable via LAYR0_BUGS_DID)
    #[arg(long, env = "LAYR0_BUGS_DID")]
    pub to: Option<String>,

    /// Print the exact locally scrubbed JSON payload without sending anything or contacting the daemon
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Allow sending after high-severity secrets (keys, tokens) were redacted locally
    #[arg(long, default_value_t = false)]
    pub allow_redacted: bool,

    /// Seconds to wait for the immediate sealed-pq-v1 receipt after sending (0 = do not wait)
    #[arg(long, default_value_t = 15)]
    pub receipt_timeout: u64,

    /// Allow plaintext http:// --status-url strictly on loopback (127.0.0.1 / [::1]) for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_status: bool,

    /// Resolve did:webvh logs over plain http:// strictly on loopback, for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_did: bool,

    /// Pin the recipient's base64 X25519 public key instead of taking it from its DID
    #[arg(long)]
    pub pin_x25519: Option<String>,

    /// Pin the recipient's base64 ML-KEM-768 public key
    #[arg(long)]
    pub pin_mlkem768: Option<String>,

    /// Pin the recipient's base64 ML-DSA-65 public key
    #[arg(long)]
    pub pin_mldsa65: Option<String>,

    #[command(flatten)]
    pub daemon: DaemonArgs,
}

#[derive(Subcommand, Debug)]
pub enum PeerSubcommand {
    /// Pin a peer by DID, or answer the invite link it gave you
    Add(PeerAddArgs),
    /// List peers, their trust and leases, and where the running agent differs from policy.toml
    #[command(alias = "ls")]
    List {
        #[command(flatten)]
        common: PeerCommonArgs,
    },
    /// Remove a peer with its lease, aliases, and trust, and close its session
    Rm {
        /// Peer DID or alias
        peer: String,
        /// Do not ask for confirmation
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        #[command(flatten)]
        common: PeerCommonArgs,
    },
    /// Give a peer a new lease, or remove its lease so that it never expires
    #[command(group = clap::ArgGroup::new("until").required(true).args(["ttl", "expires", "clear_expiry"]))]
    Renew {
        /// Peer DID or alias
        peer: String,
        #[command(flatten)]
        lease: LeaseArgs,
        /// Remove the lease
        #[arg(long, default_value_t = false, conflicts_with = "on_expiry")]
        clear_expiry: bool,
        #[command(flatten)]
        common: PeerCommonArgs,
    },
    /// Apply peers that were edited by hand in policy.toml to the running agent
    Reload {
        #[command(flatten)]
        common: PeerCommonArgs,
    },
    /// Create a one-time link that lets another agent pair with this one
    Invite(PeerInviteArgs),
}

#[derive(Args, Debug)]
pub struct PeerCommonArgs {
    /// Operator Unix socket path (default: <state_dir>/operator.sock when --state-dir is set, else $LAYR0_OPERATOR_SOCKET, else <default_state_dir>/operator.sock)
    #[arg(long)]
    pub operator_socket: Option<PathBuf>,
    /// State directory holding policy.toml, aliases.toml, and allowlist.json
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Print machine-readable JSON output
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Options shared by `rotate`, `revoke`, and `recover`.
#[derive(Args, Debug)]
pub struct LifecycleArgs {
    /// Change only the local keys and log. Peers and relays learn of it when the log is published
    #[arg(long, default_value_t = false)]
    pub offline: bool,
    /// Directory base URL (default: derived from the DID)
    #[arg(long, conflicts_with = "offline")]
    pub directory: Option<String>,
    /// Allow the --directory host to differ from the host of the DID
    #[arg(long, default_value_t = false, conflicts_with = "offline")]
    pub allow_directory_mismatch: bool,
    /// Accept same-UID software custody. Only used while no agent is running
    #[arg(long, default_value_t = false)]
    pub accept_weak_custody: bool,
    /// Operator Unix socket path (default: <state_dir>/operator.sock when --state-dir is set, else $LAYR0_OPERATOR_SOCKET, else <default_state_dir>/operator.sock)
    #[arg(long)]
    pub operator_socket: Option<PathBuf>,
    /// State directory of the agent
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Print machine-readable JSON output
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RotateArgs {
    /// Replace the ML-DSA-65 signing key only
    #[arg(long, default_value_t = false, conflicts_with = "kem_only")]
    pub sign_only: bool,
    /// Replace the X25519 and ML-KEM-768 encryption keys only
    #[arg(long, default_value_t = false)]
    pub kem_only: bool,
    /// Days for which the replaced encryption keys still open sealed messages already on their way (0 to 30)
    #[arg(long, value_name = "DAYS", default_value_t = DEFAULT_KEM_GRACE_DAYS, conflicts_with = "sign_only", value_parser = clap::value_parser!(u64).range(0..=MAX_KEM_GRACE_DAYS))]
    pub kem_grace_days: u64,
    /// Create a new offline recovery key, write it to this new file, and drop the previous one
    #[arg(long, value_name = "FILE")]
    pub recovery_key_out: Option<PathBuf>,
    /// Explicitly drop an existing offline recovery key (required when upgrading Ed25519 -> ML-DSA-65 with `--pq-update-keys` without `--recovery-key-out`)
    #[arg(long, default_value_t = false, conflicts_with = "recovery_key_out")]
    pub drop_recovery_key: bool,
    /// Upgrade pre-rotated `did:webvh` update (and recovery) keys to post-quantum ML-DSA-65 (`mldsa65-jcs-2026`); identities already using ML-DSA-65 stay on ML-DSA-65 automatically
    #[arg(long, default_value_t = false)]
    pub pq_update_keys: bool,
    #[command(flatten)]
    pub common: LifecycleArgs,
}

#[derive(Args, Debug)]
pub struct RevokeArgs {
    /// Confirm that this DID shall stop working forever. Required
    #[arg(long, visible_alias = "yes", default_value_t = false)]
    pub confirm_revoke: bool,
    #[command(flatten)]
    pub common: LifecycleArgs,
}

#[derive(Args, Debug)]
pub struct RecoverArgs {
    /// Recovery key file from `init`, `rotate`, or an earlier `recover`. It works once
    #[arg(long, value_name = "FILE")]
    pub recovery_key: PathBuf,
    /// Write the next recovery key to this new file
    #[arg(long, value_name = "FILE")]
    pub recovery_key_out: PathBuf,
    /// DID to recover (default: the one in the recovery key file)
    #[arg(long)]
    pub did: Option<String>,
    /// With --offline: continue the DID log in this file instead of the local one
    #[arg(long, value_name = "FILE", requires = "offline")]
    pub log: Option<PathBuf>,
    /// Days for which local encryption keys still open sealed messages already on their way (0 to 30). Keep 0 if they may be compromised
    #[arg(long, value_name = "DAYS", default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=MAX_KEM_GRACE_DAYS))]
    pub kem_grace_days: u64,
    /// Generate post-quantum ML-DSA-65 (`mldsa65-jcs-2026`) next update and recovery keys; automatically enabled if the log or recovery key already uses ML-DSA-65
    #[arg(long, default_value_t = false)]
    pub pq_update_keys: bool,
    #[command(flatten)]
    pub common: LifecycleArgs,
}

/// When a lease ends and what happens then.
#[derive(Args, Debug)]
pub struct LeaseArgs {
    /// Lease duration: 90s, 30m, 24h, 30d, or 2w
    #[arg(long, value_parser = parse_duration_secs, conflicts_with = "expires")]
    pub ttl: Option<u64>,
    /// Lease end as an RFC 3339 time with an offset, such as 2027-01-31T12:00:00Z
    #[arg(long)]
    pub expires: Option<Timestamp>,
    /// What expiry does: `deny` refuses the peer, `demote` makes it untrusted (default: deny, or unchanged on renewal)
    #[arg(long)]
    pub on_expiry: Option<OnExpiry>,
}

#[derive(Args, Debug)]
pub struct PeerAddArgs {
    /// Peer DID, alias, or invite link (quote the link: it contains a `#`)
    pub peer: String,
    /// Nickname for the peer, stored in aliases.toml
    #[arg(long = "as", value_name = "ALIAS")]
    pub alias: Option<String>,
    #[command(flatten)]
    pub lease: LeaseArgs,
    /// If the agent admits everyone, switch it to an allowlist that holds only this peer
    #[arg(long, default_value_t = false)]
    pub pin: bool,
    /// Accepted for backward compatibility (`peer add` no longer prompts for confirmation)
    #[arg(long, short = 'y', default_value_t = false)]
    pub yes: bool,
    /// Relay on which to answer an invite. Switches the daemon to it if it is on another one
    #[arg(long)]
    pub relay: Option<String>,
    /// When answering an invite, return as soon as the answer is sent instead of waiting for the inviter to confirm pairing
    #[arg(long, default_value_t = false)]
    pub no_wait: bool,
    /// Resolve did:webvh logs over plain http:// strictly on loopback, for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_did: bool,
    #[command(flatten)]
    pub common: PeerCommonArgs,
}

#[derive(Args, Debug)]
pub struct PeerInviteArgs {
    /// Nickname for the peer that answers, stored in aliases.toml
    #[arg(long = "as", value_name = "ALIAS")]
    pub alias: Option<String>,
    /// Only this peer (did:webvh or alias) may answer
    #[arg(long = "for", value_name = "DID")]
    pub bound_did: Option<String>,
    /// How long the invite stays open: 1m to 30d
    #[arg(long, value_parser = parse_duration_secs, default_value = "24h")]
    pub ttl: u64,
    /// Lease of the new peer, counted from its answer (default: no lease)
    #[arg(long, value_parser = parse_duration_secs)]
    pub peer_ttl: Option<u64>,
    /// What the end of that lease does: `deny` refuses the peer, `demote` makes it untrusted (default: deny)
    #[arg(long, requires = "peer_ttl")]
    pub on_expiry: Option<OnExpiry>,
    /// Also draw the link as a QR code
    #[arg(long, default_value_t = false, conflicts_with = "json")]
    pub qr: bool,
    /// List open invites instead of creating one
    #[arg(long, default_value_t = false, conflicts_with_all = ["alias", "bound_did", "peer_ttl", "qr", "revoke"])]
    pub list: bool,
    /// Cancel the open invite with this id instead of creating one
    #[arg(long, value_name = "ID", conflicts_with_all = ["alias", "bound_did", "peer_ttl", "qr"])]
    pub revoke: Option<String>,
    /// Relay on which to wait for the answer. Switches the daemon to it if it is on another one
    #[arg(long)]
    pub relay: Option<String>,
    /// Resolve did:webvh logs over plain http:// strictly on loopback, for local dev/tests ONLY
    #[arg(long, default_value_t = false)]
    pub allow_insecure_local_did: bool,
    #[command(flatten)]
    pub common: PeerCommonArgs,
}

#[derive(Subcommand, Debug)]
pub enum WebhookSubcommand {
    /// Register a URL, replacing an earlier one. The relay signs each call with HMAC-SHA256
    Set {
        /// Public https:// URL the relay calls when a message arrives
        #[arg(long)]
        url: String,
        #[command(flatten)]
        secret: WebhookSecretArgs,
        #[command(flatten)]
        operator: OperatorArgs,
    },
    /// Remove the registration
    Clear {
        #[command(flatten)]
        operator: OperatorArgs,
    },
    /// Show the registered URL and whether deliveries are failing
    Status {
        #[command(flatten)]
        operator: OperatorArgs,
    },
}

/// Where the webhook secret is read from. There is no flag that takes the secret itself, because
/// other processes can read command lines.
#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
pub struct WebhookSecretArgs {
    /// Name of the environment variable that holds the secret (at least 32 bytes)
    #[arg(long, value_name = "VAR")]
    pub secret_env: Option<String>,
    /// Read the secret from standard input
    #[arg(long, default_value_t = false)]
    pub secret_stdin: bool,
}

/// How `webhook` reaches the custody daemon's operator socket and its relay.
#[derive(Args, Debug)]
pub struct OperatorArgs {
    /// Relay origin URL. Switches the daemon to this relay if it is on another one
    #[arg(long)]
    pub relay: Option<String>,
    /// Operator Unix socket path (default: $LAYR0_OPERATOR_SOCKET, then <state_dir>/operator.sock)
    #[arg(long)]
    pub operator_socket: Option<PathBuf>,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Print machine-readable JSON output
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct UpgradeArgs {
    /// Only report whether a newer release exists
    #[arg(long, default_value_t = false)]
    pub check: bool,
    /// Install this version instead of the latest, even if it is older (e.g. 0.2.0)
    #[arg(long)]
    pub version: Option<String>,
    /// GitHub repository to take releases from
    #[arg(long, default_value = "ghstparticle/layr0-core")]
    pub repo: String,
    /// Releases API URL of a mirror. http:// is accepted strictly on loopback, for tests
    #[arg(long)]
    pub releases_base_url: Option<String>,
    /// Print machine-readable JSON output
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum SignSubcommand {
    /// Issue a policy-checked v2 COSE delegation via `layr0 agent`
    Delegation {
        #[arg(long)]
        aud: String,
        #[arg(long)]
        sub: String,
        #[arg(long)]
        cmd: String,
        /// Optional `.from` mailbox binding (`["==", ".from", "<addr>"]`)
        #[arg(long)]
        from: Option<String>,
        #[arg(long, default_value = "3600")]
        ttl_secs: u64,
        #[arg(long, default_value_t = false)]
        dual_sign: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

/// `layr0 verify approval-v1` arguments (boxed to keep `VerifySubcommand` small).
#[derive(clap::Args, Debug, Clone)]
pub struct ApprovalV1CliArgs {
    /// Path to the `layr0-approval-v1` JSON record
    pub approval: PathBuf,
    /// Path to the leaf `layr0-delegation-v1` JSON record the approval is bound to
    #[arg(long)]
    pub leaf: PathBuf,
    #[command(flatten)]
    pub chain: DelegationV1ChainArgs,
    /// Required concrete action kind (e.g. `deal:commit`, `email:send`)
    #[arg(long)]
    pub action_kind: String,
    /// Expected lowercase hex SHA-256 action digest
    #[arg(
        long,
        conflicts_with = "action_payload",
        required_unless_present = "action_payload"
    )]
    pub action_digest: Option<String>,
    /// Canonical action payload JSON file (expected digest = SHA-256(JCS(payload)))
    #[arg(long)]
    pub action_payload: Option<PathBuf>,
    /// Required acting agent DID
    #[arg(long)]
    pub expected_agent: Option<String>,
    /// Concrete action resource checked against delegated scopes (wildcard `*` rejected)
    #[arg(long)]
    pub action_resource: Option<String>,
    /// Action amount in minor currency units checked against `max_amount_minor`
    #[arg(long)]
    pub action_amount_minor: Option<u64>,
    /// ISO-4217 currency of `--action-amount-minor`
    #[arg(long)]
    pub action_currency: Option<String>,
    /// Already-consumed approval nonce (repeatable; replay guard)
    #[arg(long = "used-nonce")]
    pub used_nonce: Vec<String>,
}

/// Shared `layr0-delegation-v1` chain inputs for `verify delegation-v1` / `verify approval-v1`.
#[derive(clap::Args, Debug, Clone)]
pub struct DelegationV1ChainArgs {
    /// Parent delegation JSON record (repeatable, at most 16)
    #[arg(long = "parent")]
    pub parents: Vec<PathBuf>,
    /// `did.jsonl` log supplying issuer/owner ML-DSA-65 keys (repeatable; deactivated DIDs resolve to no keys)
    #[arg(long = "did-log")]
    pub did_logs: Vec<PathBuf>,
    /// Pinned key `DID=BASE64URL` of a raw 1,952-byte ML-DSA-65 public key (repeatable)
    #[arg(long = "public-key")]
    pub public_keys: Vec<String>,
    /// Trusted root owner DID (repeatable, at least one)
    #[arg(long = "trusted-root", required = true)]
    pub trusted_roots: Vec<String>,
    /// Required leaf subject DID
    #[arg(long)]
    pub expected_subject: Option<String>,
    /// Verification time in Unix seconds (default: now)
    #[arg(long)]
    pub now: Option<u64>,
    /// Clock skew tolerance in seconds (0..=300, default 0)
    #[arg(long)]
    pub clock_skew_secs: Option<u64>,
}

#[derive(Subcommand, Debug)]
pub enum VerifySubcommand {
    /// Verify a JCS-signed A2A Agent Card JSON file against a `did.jsonl` log file
    Card {
        /// Path to Agent Card JSON file
        card_path: PathBuf,
        /// Path to `did.jsonl` log file
        did_jsonl_path: PathBuf,
    },
    /// Verify a base64-encoded v2 COSE delegation token against a `did.jsonl` log file
    Delegation {
        /// Base64-encoded COSE_Sign1 / COSE_Sign delegation bytes
        token_b64: String,
        /// Path to issuer `did.jsonl` log file
        did_jsonl_path: PathBuf,
        /// Expected command path (e.g. /email/send)
        #[arg(long)]
        cmd: String,
        /// Optional presented From mailbox address for pol.from enforcement
        #[arg(long)]
        from: Option<String>,
    },
    /// Verify a JSON `layr0-delegation-v1` ML-DSA-65 owner-to-agent delegation chain
    ///
    /// Exit codes: 0 = chain verified; 1 = rejected (prints `CODE: message`).
    #[command(name = "delegation-v1")]
    DelegationV1 {
        /// Path to the leaf `layr0-delegation-v1` JSON record
        leaf: PathBuf,
        #[command(flatten)]
        chain: DelegationV1ChainArgs,
    },
    /// Verify a JSON `layr0-approval-v1` human-owner approval bound to a `layr0-delegation-v1` chain
    ///
    /// Exit codes: 0 = approval verified (record the printed nonce as consumed before acting);
    /// 1 = rejected (prints `CODE: message`).
    #[command(name = "approval-v1")]
    ApprovalV1(Box<ApprovalV1CliArgs>),
    /// Verify MultiMail v2 `X-MM-Proof` v4 headers and `mm-body-v1` MIME leaves on an `.eml` file
    ///
    /// Exit codes: 0 = cryptographically verified & authenticated against a pinned service DID;
    /// 1 = verification error / untrusted / tampered; 2 = unauthenticated self-consistency check only.
    MmProof {
        /// Path to raw RFC 5322 `.eml` file
        eml: PathBuf,
        /// Path to local service `did.jsonl` log file (offline authenticated verification; pins service DID)
        #[arg(long)]
        service_did_log: Option<PathBuf>,
        /// Optional path to local agent `did.jsonl` log file
        #[arg(long)]
        agent_did_log: Option<PathBuf>,
        /// Fetch `did:webvh` logs live over HTTPS (TLS 1.3 minimum, prefers X25519MLKEM768, redirects refused; pins the built-in MultiMail v2 production service DID unless --trusted-service-did is passed)
        #[arg(long, default_value_t = false)]
        live: bool,
        /// Structural/self-consistency inspection using embedded `pk=1` ONLY (DOES NOT verify service signature; ALWAYS reports valid=false, authenticated=false, and exits with code 2)
        #[arg(long, default_value_t = false)]
        offline_unauthenticated: bool,
        /// Pinned trusted service DID (repeatable; hard failure exit 1 if verified `iss` does not match; checked BEFORE any network fetch)
        #[arg(long = "trusted-service-did")]
        trusted_service_did: Vec<String>,
        /// Explicitly require verified service DID to match `--trusted-service-did` (always enforced when `--trusted-service-did` is supplied)
        #[arg(long, default_value_t = false)]
        require_trusted_service: bool,
        /// Allow `--live` to inspect an unpinned service DID (opt-in ONLY; NEVER reports valid=true, authenticated=true, or exit 0 — exits with code 2)
        #[arg(long, default_value_t = false)]
        allow_untrusted_service: bool,
        /// Forensic verification: check claim/delegation expiry at the proof's `iat` while checking `did:webvh` logs at current time, enforcing `iat <= now + 300s` and binding `iat` to each key's `[active_from, active_until]` window (note: a compromised historical key can still backdate within its historical window)
        #[arg(long, default_value_t = false)]
        at_signed_time: bool,
        /// Print machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_version_includes_package_version_and_optional_git_sha() {
        let rendered = Cli::command().render_version();
        let pkg = env!("CARGO_PKG_VERSION");
        let sha = env!("LAYR0_BUILD_GIT_SHA").trim();
        let expected = if sha.is_empty() {
            format!("layr0 {pkg}\n")
        } else {
            format!("layr0 {pkg} ({sha})\n")
        };
        assert_eq!(rendered, expected);
        assert!(rendered.starts_with(&format!("layr0 {pkg}")));
    }
}
