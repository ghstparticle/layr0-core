//! `layr0-mcp` library modules, shared between the `layr0 mcp` subcommand (KTD10)
//! and the backwards-compatible `layr0-mcp` binary.

// `tools::tool_list` is one `json!` literal; the default limit of 128 is too low for 28 tools.
#![recursion_limit = "512"]

pub mod aliases;
pub mod idempotency;
pub mod inbox;
pub mod leases;
pub mod ownership;
pub mod persistence;
pub mod protocol;
pub mod push;
pub mod relay_bridge;
pub mod tools;
pub mod transport;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::prelude::*;
use serde_json::json;

use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::SetupRole;

use crate::tools::{AgentState, AppState, DaemonBridge};
use crate::transport::oauth::{OAuthOptions, OAuthServer};

/// Configuration for running the MCP server (used by both `layr0 mcp` and compat `layr0-mcp`).
pub struct McpServerOptions {
    pub stdio: bool,
    pub port: u16,
    pub relay: Option<String>,
    pub name: Option<String>,
    pub mcp_protocol: Option<String>,
    /// Wrap peer-originated tool results in `{provenance: "untrusted_peer_data", data}` (R19).
    pub wrap_untrusted_peer_data: bool,
    /// Optional custody-daemon socket bridge (`layr0 agent` via `LAYR0_AGENT_SOCKET`).
    pub daemon_bridge: Option<Arc<dyn DaemonBridge>>,
    /// Identity DID fetched from the custody daemon (when `daemon_bridge` is set).
    pub daemon_did: Option<String>,
    /// Tell a stdio client that completed the 2025-03-26 handshake when a peer message arrives.
    /// Adds the logging capability to the `initialize` result.
    pub inbound_notifications: bool,
    /// Label used in startup stderr banner (`"layr0 mcp"` or `"layr0-mcp"`).
    pub binary_label: &'static str,
    /// Optional explicit state directory (overrides `$LAYR0_STATE_DIR` / `$LAYR0_CONFIG_DIR`
    /// for ownership lock, idempotency ledger, allowlist/blocklist, peers, and `aliases.toml`).
    pub state_dir: Option<PathBuf>,
    /// Additional read-only directories whose `blocklist.json` entries are honored at
    /// runtime without ever writing back to them (used when `state_dir` is inferred solely
    /// from `--socket` / `LAYR0_AGENT_SOCKET` so pre-upgrade blocks in default `config_dir()`
    /// remain enforced).
    pub extra_read_only_blocklist_dirs: Vec<PathBuf>,
    /// Serve HTTP behind OAuth 2.1 instead of the static bearer token. Needs `stdio: false` and a
    /// `daemon_bridge`, so that this process, which a tunnel exposes, never holds a private key.
    pub oauth: Option<OAuthOptions>,
}

/// Resolve the protocol operating mode: CLI flag > `LAYR0_MCP_PROTOCOL` > default `dual`.
pub fn resolve_protocol_mode(
    cli_value: Option<&str>,
    env_value: Option<&str>,
) -> Result<protocol::ProtocolMode, String> {
    match cli_value.or(env_value) {
        Some(value) => protocol::ProtocolMode::parse(value),
        None => Ok(protocol::ProtocolMode::Dual),
    }
}

/// Run the MCP server (stdio or HTTP) with owner locking, durable idempotency,
/// optional daemon custody bridge, and fail-closed env-var migration checks.
pub async fn run_mcp_server(opts: McpServerOptions) -> Result<(), Box<dyn std::error::Error>> {
    layr0_sdk::install_pq_tls_provider();

    if opts.oauth.is_some() && (opts.stdio || opts.daemon_bridge.is_none()) {
        return Err(
            "--oauth needs --http and a running `layr0 agent`, which keeps the private \
                    keys out of this process"
                .into(),
        );
    }

    let protocol_mode = match resolve_protocol_mode(
        opts.mcp_protocol.as_deref(),
        std::env::var("LAYR0_MCP_PROTOCOL").ok().as_deref(),
    ) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!(
                "{}: {err} (--mcp-protocol / $LAYR0_MCP_PROTOCOL)",
                opts.binary_label
            );
            std::process::exit(2);
        }
    };

    let mode_label = match protocol_mode {
        protocol::ProtocolMode::Dual => "dual",
        protocol::ProtocolMode::Stateless => "stateless",
    };
    let transport_label = if opts.stdio { "stdio" } else { "http" };
    protocol::telemetry::set_startup(mode_label, transport_label);
    eprintln!(
        "{}: protocol mode {mode_label} (transport {transport_label})",
        opts.binary_label
    );

    let state_dir = match opts.state_dir {
        Some(dir) => dir,
        None => match tools::config_dir() {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!(
                    "{}: cannot determine state directory: {e}",
                    opts.binary_label
                );
                std::process::exit(3);
            }
        },
    };
    if opts.oauth.is_some() {
        transport::oauth::create_state_dir(&state_dir)?;
    }
    let _owner_lock = match ownership::acquire(&state_dir) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("{}: {e}", opts.binary_label);
            std::process::exit(3);
        }
    };

    let oauth = match &opts.oauth {
        Some(options) => Some(Arc::new(OAuthServer::open(options, &state_dir)?)),
        None => None,
    };

    let idempotency = match idempotency::Ledger::open(&state_dir) {
        Ok(ledger) => ledger,
        Err(e) => {
            eprintln!("{}: {e}", opts.binary_label);
            std::process::exit(3);
        }
    };

    let relay_url = opts.relay.clone();
    let watched_daemon = opts.daemon_bridge.clone();
    let mut agent_state = match AgentState::new_with_options_and_blocklist_dirs(
        opts.relay,
        opts.name,
        opts.wrap_untrusted_peer_data,
        opts.daemon_bridge,
        opts.daemon_did,
        Some(state_dir.clone()),
        &opts.extra_read_only_blocklist_dirs,
    ) {
        Ok(state) => state,
        Err(e) => {
            eprintln!("{}: {e}", opts.binary_label);
            std::process::exit(3);
        }
    };

    let push_enabled =
        opts.stdio && opts.inbound_notifications && protocol_mode == protocol::ProtocolMode::Dual;
    let push = push_enabled.then(|| {
        let (notices, receiver) = push::channel();
        match watched_daemon {
            Some(bridge) => push::spawn_daemon_watcher(bridge, notices),
            None => agent_state.inbound_notices = Some(notices),
        }
        push::StdioPush::new(receiver)
    });

    let api_token = if opts.stdio || oauth.is_some() {
        None
    } else {
        Some(load_or_generate_api_token_in(&state_dir))
    };
    let daemon_mode = agent_state.daemon_bridge.is_some();
    let app_state = Arc::new(AppState {
        agent_state: tokio::sync::Mutex::new(agent_state),
        invoke_lock: tokio::sync::Mutex::new(()),
        api_token,
        protocol_mode,
        idempotency,
        daemon_mode,
    });

    {
        let state = app_state.agent_state.lock().await;
        if let Some(did) = &state.identity_did {
            let name = &state.agent_name;
            let relay_display = relay_url.as_deref().unwrap_or("none");
            eprintln!("┌──────────────────────────────────────────────────────┐");
            eprintln!("│ layr0 MCP v{:<42}│", env!("CARGO_PKG_VERSION"));
            let did_display = if did.len() > 42 { &did[..42] } else { did };
            eprintln!("│ DID:   {:<43}│", did_display);
            eprintln!("│ Name:  {:<43}│", name);
            let relay_short = if relay_display.len() > 42 {
                &relay_display[..42]
            } else {
                relay_display
            };
            eprintln!("│ Relay: {:<43}│", relay_short);
            eprintln!("└──────────────────────────────────────────────────────┘");
        }
    }

    if let Some(relay_url) = relay_url {
        let mut state = app_state.agent_state.lock().await;
        if state.daemon_bridge.is_some() {
            tracing::info!("auto-connecting daemon to relay: {relay_url}");
            let args = json!({ "relay_url": relay_url });
            match tools::handle_tool_call("layr0_connect_relay", args, &mut state).await {
                Ok(result) => tracing::info!("daemon relay connected: {result}"),
                Err(e) => tracing::warn!("daemon auto-connect to relay failed: {e}"),
            }
        } else if state.identity.is_some() {
            tracing::info!("auto-connecting to relay: {relay_url}");
            let args = json!({ "relay_url": relay_url });
            match tools::handle_tool_call("layr0_connect_relay", args, &mut state).await {
                Ok(result) => {
                    tracing::info!("relay connected: {result}");
                    let saved_peers: Vec<_> = persistence::load_peers_in(&state_dir)
                        .into_iter()
                        .filter(|peer| !state.is_blocked(&peer.did))
                        .collect();
                    if !saved_peers.is_empty() {
                        for peer in &saved_peers {
                            if !state.peers.iter().any(|p| p.did == peer.did) {
                                let mut entry = tools::PeerEntry::new(
                                    peer.did.clone(),
                                    peer.name.clone(),
                                    None,
                                );
                                entry.reset_handshake();
                                state.peers.push(entry);
                            }
                        }
                        tracing::info!(
                            count = saved_peers.len(),
                            "restored peer DIDs from disk (sessions establish on demand via WS)"
                        );
                        // Look up all keys at once: a did:webvh peer takes a network fetch, and
                        // one unreachable host must not delay the others.
                        let egress = Arc::new(state.egress_policy());
                        let mut lookups = tokio::task::JoinSet::new();
                        for peer in &saved_peers {
                            let did = peer.did.clone();
                            let allow_local = state.allow_insecure_local_did;
                            let egress = Arc::clone(&egress);
                            lookups.spawn(async move {
                                let key =
                                    tools::resolve_peer_x25519(&did, allow_local, &egress).await;
                                (did, key)
                            });
                        }
                        let mut resolved = std::collections::HashMap::new();
                        while let Some(joined) = lookups.join_next().await {
                            let Ok((did, key)) = joined else { continue };
                            match key {
                                Ok(key) => {
                                    resolved.insert(did, key);
                                }
                                Err(e) => {
                                    tracing::warn!(peer_did = %did, error = %e, "saved peer not restored")
                                }
                            }
                        }
                        for peer in &saved_peers {
                            let peer_id = match state
                                .peers
                                .iter()
                                .find(|p| p.did == peer.did)
                                .and_then(|p| p.peer_id)
                                .map(PeerId)
                            {
                                Some(peer_id) => peer_id,
                                None => {
                                    let Some(agent) = state.agent.as_ref() else {
                                        continue;
                                    };
                                    let peer_public_key = match resolved.get(&peer.did) {
                                        Some(key) => key,
                                        None => continue,
                                    };
                                    let peer_id =
                                        match agent.add_relay_peer(peer_public_key, &peer.did) {
                                            Ok(peer_id) => peer_id,
                                            Err(_) => continue,
                                        };
                                    if let Some(entry) =
                                        state.peers.iter_mut().find(|p| p.did == peer.did)
                                    {
                                        entry.peer_id = Some(peer_id.0);
                                    }
                                    peer_id
                                }
                            };
                            let Some(agent) = state.agent.as_ref() else {
                                continue;
                            };
                            let recv_idx = agent
                                .session_manager()
                                .receiver_index_for_peer(peer_id)
                                .map(|idx| idx.0)
                                .unwrap_or(0);
                            let Some(setup_mac) = agent.session_manager().session_setup_mac(
                                peer_id,
                                SetupRole::Initiator,
                                recv_idx,
                            ) else {
                                continue;
                            };
                            let setup_mac_b64 = BASE64_STANDARD.encode(&setup_mac);
                            let Some(setup_payload) =
                                agent.session_manager().session_setup_payload(peer_id)
                            else {
                                continue;
                            };
                            if let Some(relay) = state.relay.as_ref() {
                                let cached_ticket = state.session_tickets.get(&peer.did).cloned();
                                match relay
                                    .send_session_setup(
                                        &peer.did,
                                        recv_idx,
                                        &setup_mac_b64,
                                        &setup_payload,
                                        cached_ticket.as_deref(),
                                    )
                                    .await
                                {
                                    Ok(resp) => {
                                        if let Some(ticket) = resp.session_ticket {
                                            state.session_tickets.insert(peer.did.clone(), ticket);
                                        }
                                        if let Some(entry) =
                                            state.peers.iter_mut().find(|p| p.did == peer.did)
                                        {
                                            entry.mark_setup_delivered();
                                        }
                                    }
                                    Err(e) => {
                                        if let Some(entry) =
                                            state.peers.iter_mut().find(|p| p.did == peer.did)
                                        {
                                            entry.mark_setup_failed();
                                        }
                                        tracing::debug!(
                                            to = %peer.did,
                                            error = %e,
                                            "reconnect hint failed (non-fatal)"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) => tracing::warn!("auto-connect to relay failed: {e}"),
            }
        }
    }

    relay_bridge::spawn_relay_bridge(Arc::clone(&app_state));

    if opts.stdio {
        return transport::stdio::run(app_state, push).await;
    }

    let bind_addr = format!("127.0.0.1:{}", opts.port);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let actual_port = listener.local_addr()?.port();

    if let Some(oauth) = oauth {
        eprintln!(
            "{}: OAuth mode on 127.0.0.1:{actual_port}. Point your HTTPS tunnel at this port.",
            opts.binary_label
        );
        eprintln!("  Connector URL: {}", oauth.resource());
        eprintln!(
            "  Owner secret:  {} (print it with `layr0 mcp oauth-secret`)",
            state_dir
                .join(transport::oauth::OWNER_SECRET_FILE)
                .display()
        );
        spawn_telemetry_summary();
        // No port file: `layr0-mcp status` reads it to find a static-token server.
        axum::serve(
            listener,
            transport::oauth::build_oauth_router(app_state, oauth),
        )
        .await?;
        return Ok(());
    }
    let router = transport::http::build_router(app_state);

    if let Err(e) = fs::create_dir_all(&state_dir) {
        tracing::warn!("failed to create state dir {}: {e}", state_dir.display());
    }
    if let Err(e) = atomic_write(&state_dir.join("port"), actual_port.to_string().as_bytes()) {
        tracing::warn!(
            "failed to write port file: {e} — `layr0-mcp status` won't auto-discover this instance"
        );
    }

    tracing::info!(
        "{} HTTP server listening on 127.0.0.1:{actual_port}",
        opts.binary_label
    );
    tracing::info!("MCP endpoint: http://localhost:{actual_port}/mcp");
    tracing::info!(
        "auth: Bearer token required on /mcp and /webhook (token in {})",
        state_dir.join("api-token").display()
    );

    spawn_telemetry_summary();

    axum::serve(listener, router).await?;
    Ok(())
}

fn spawn_telemetry_summary() {
    tokio::spawn(async {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(15 * 60));
        interval.tick().await;
        loop {
            interval.tick().await;
            protocol::telemetry::log_summary();
        }
    });
}

pub fn load_or_generate_api_token() -> String {
    match tools::config_dir() {
        Ok(dir) => load_or_generate_api_token_in(&dir),
        Err(e) => {
            tracing::warn!("cannot determine config dir for api-token: {e}");
            generate_random_api_token()
        }
    }
}

pub fn load_or_generate_api_token_in(dir: &Path) -> String {
    let token_path = dir.join("api-token");
    if token_path.exists() {
        if let Ok(existing) = fs::read_to_string(&token_path) {
            let trimmed = existing.trim().to_string();
            if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                tracing::info!("reusing existing api token from {}", token_path.display());
                return trimmed;
            }
            tracing::warn!(
                "existing api-token file has invalid format (expected 64 hex chars, got {} chars) — regenerating",
                trimmed.len()
            );
        }
    }
    let token = generate_random_api_token();
    if let Err(e) = fs::create_dir_all(dir) {
        tracing::warn!("failed to create state dir {}: {e}", dir.display());
        return token;
    }
    write_or_adopt_api_token(dir, token, false)
}

pub fn atomic_write(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, contents)?;
    fs::rename(&tmp, path)
}

fn generate_random_api_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("failed to generate random bytes for api token");
    hex::encode(bytes)
}

fn write_or_adopt_api_token(dir: &Path, candidate: String, force: bool) -> String {
    let token_path = dir.join("api-token");
    #[cfg(unix)]
    let _lock = {
        use std::os::unix::io::AsRawFd;
        let lock_path = dir.join("api-token.lock");
        match fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
        {
            Ok(f) => {
                unsafe {
                    libc::flock(f.as_raw_fd(), libc::LOCK_EX);
                }
                Some(f)
            }
            Err(e) => {
                tracing::warn!("cannot lock {}: {e}", lock_path.display());
                None
            }
        }
    };

    if !force && token_path.exists() {
        if let Ok(existing) = fs::read_to_string(&token_path) {
            let trimmed = existing.trim().to_string();
            if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                return trimmed;
            }
        }
    }

    let tmp_path = dir.join(format!("api-token.tmp.{}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&tmp_path) {
        use std::io::Write;
        if f.write_all(candidate.as_bytes()).is_ok() && f.sync_all().is_ok() {
            let _ = fs::rename(&tmp_path, &token_path);
        } else {
            let _ = fs::remove_file(&tmp_path);
        }
    }
    candidate
}
