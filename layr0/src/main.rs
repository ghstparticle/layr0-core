use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;

use base64::prelude::*;
use chrono::Utc;
use clap::Parser;
use serde_json::json;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use layr0::agent::audit::AuditLog;
use layr0::agent::ipc_token::{
    set_client_source, IpcTokenSource, IPC_TOKEN_ENV, IPC_TOKEN_FILE_ENV,
};
use layr0::agent::ops::{AgentOp, AgentResponse};
use layr0::agent::profiles::{query_status, ProfileHost, ProfilesConfig};
use layr0::agent::socket::AgentClient;
use layr0::agent::{AgentDaemon, AgentDaemonConfig};
use layr0::alias::run_alias;
use layr0::blob::run_blob;
use layr0::cli::{
    AgentSubcommand, Cli, Command, HostStatusArgs, McpAction, SignSubcommand, VerifySubcommand,
};
use layr0::custody::lifecycle::staged_change;
use layr0::custody::CustodyIdentity;
use layr0::doctor::run_doctor;
use layr0::init::{run_init, InitArgs};
use layr0::launchd::run_print_launchd;
use layr0::lifecycle::{run_recover, run_revoke, run_rotate};
use layr0::mcp::{oauth_secret, run_mcp, McpSubcommandArgs, OAuthOptions};
use layr0::messaging::{
    run_ask, run_complete, run_nack, run_receipts, run_receive, run_send, run_wait,
};
use layr0::peer::run_peer;
use layr0::proxy::{spawn_proxy, ProxyConfig};
use layr0::publish::{run_publish, PublishArgs};
use layr0::report_bug::run_report_bug;
use layr0::search::run_search;
use layr0::shutdown::ShutdownWaiter;
use layr0::systemd::run_print_systemd;
use layr0::upgrade::run_upgrade;
use layr0::verify::{
    run_verify_mm_proof, sanitize_terminal_str, VerifyMmProofArgs, EXIT_CODE_UNAUTHENTICATED,
};
use layr0::verify_delegation_v1::{
    run_verify_approval_v1, run_verify_delegation_v1, DelegationV1ChainSource, VerifyApprovalV1Args,
};
use layr0::webhook::run_webhook;

use layr0_sdk::agent_card::AgentCard;
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::delegation_v2::{verify_delegation_chain_v2, PolicyContext};
use layr0_sdk::webvh::verify_did_log;

fn main() {
    // Before the runtime starts its threads. No child process may inherit the token.
    let env_token = std::env::var(IPC_TOKEN_ENV).ok().map(Zeroizing::new);
    std::env::remove_var(IPC_TOKEN_ENV);
    let env_token_file = std::env::var_os(IPC_TOKEN_FILE_ENV).map(PathBuf::from);
    std::env::remove_var(IPC_TOKEN_FILE_ENV);
    run(env_token, env_token_file)
}

#[tokio::main]
async fn run(env_token: Option<Zeroizing<String>>, env_token_file: Option<PathBuf>) {
    layr0_sdk::install_pq_tls_provider();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let mut cli = Cli::parse();
    if let Some(source) =
        IpcTokenSource::select(cli.ipc_token_file.take(), env_token, env_token_file)
    {
        set_client_source(source);
    }
    match dispatch(cli).await {
        Ok(exit_code) => {
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Err(err) => {
            eprintln!("layr0: {}", sanitize_terminal_str(&err.to_string()));
            std::process::exit(1);
        }
    }
}

async fn dispatch(cli: Cli) -> Result<i32, Box<dyn std::error::Error>> {
    match cli.command {
        Command::Init {
            state_dir,
            name,
            host,
            directory,
            scid_path,
            path,
            multimail,
            with_legacy_ed25519,
            accept_weak_custody,
            recovery_key_out,
            pq_update_keys,
            force,
            json,
        } => {
            run_init(InitArgs {
                state_dir,
                name,
                host,
                directory,
                scid_path,
                path,
                multimail,
                with_legacy_ed25519,
                accept_weak_custody,
                recovery_key_out,
                pq_update_keys,
                force,
                json,
            })?;
            Ok(0)
        }

        Command::Agent {
            action: Some(AgentSubcommand::PrintSystemd(args)),
            ..
        } => run_print_systemd(&args),

        Command::Agent {
            action: Some(AgentSubcommand::PrintLaunchd(args)),
            ..
        } => run_print_launchd(&args),

        Command::Agent {
            action: Some(AgentSubcommand::Status(args)),
            ..
        } => run_host_status(args).await,

        Command::Agent {
            action: None,
            profiles_config,
            state_dir,
            socket,
            operator_socket,
            listen,
            require_pq,
            accept_weak_custody,
            allow_uid,
            allow_gid,
            relay_url,
            relay_idle_poll_secs,
            relay_ws,
            relay_ws_reconcile_secs,
            allow_insecure_local_relay,
            trusted_owner_roots,
            non_interactive,
        } => {
            // Before anything can touch the Keychain. Only macOS has one.
            #[cfg(target_os = "macos")]
            if non_interactive {
                layr0::custody::macos::disable_keychain_prompts()?;
            }
            #[cfg(not(target_os = "macos"))]
            let _ = non_interactive;

            let dir = match (state_dir, &profiles_config) {
                (Some(d), _) => d,
                // Each profile sets its own.
                (None, Some(_)) => PathBuf::new(),
                (None, None) => CustodyIdentity::default_state_dir()?,
            };
            let socket_path = socket.unwrap_or_else(|| dir.join("agent.sock"));
            let operator_socket_path = operator_socket.unwrap_or_else(|| dir.join("operator.sock"));
            let mut cfg = AgentDaemonConfig::for_state_dir(dir);
            cfg.socket_path = socket_path;
            cfg.operator_socket_path = operator_socket_path;
            cfg.listen_addr = listen;
            cfg.require_pq = require_pq;
            cfg.accept_weak_custody = accept_weak_custody;
            cfg.allowed_uids = allow_uid;
            cfg.allowed_gids = allow_gid;
            cfg.relay_url = relay_url;
            cfg.relay_idle_poll_interval = std::time::Duration::from_secs(relay_idle_poll_secs);
            cfg.relay_ws_enabled = relay_ws;
            cfg.relay_ws_reconcile_interval =
                std::time::Duration::from_secs(relay_ws_reconcile_secs);
            cfg.allow_insecure_local_relay = allow_insecure_local_relay;
            cfg.trusted_owner_roots = trusted_owner_roots
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            if let Some(path) = profiles_config {
                return run_profile_host(path, cfg).await;
            }

            let mut shutdown = ShutdownWaiter::register()?;
            let daemon = AgentDaemon::start(cfg).await?;
            let handle = daemon.spawn_serving().await?;
            eprintln!(
                "layr0 agent listening on agent={} operator={} (udp {})",
                handle.socket_path().display(),
                handle.operator_socket_path().display(),
                handle.listen_addr()
            );

            let wait_res = shutdown.wait().await;
            handle.shutdown().await;
            wait_res?;
            Ok(0)
        }

        Command::Status {
            state_dir,
            socket,
            operator_socket,
            json: as_json,
        } => {
            // Prefer operator.sock (surfaces pending approvals) when present and caller
            // did not explicitly specify --socket, falling back to agent.sock.
            let (candidate_sock, is_agent_sock) = if socket.is_some() {
                let sock =
                    AgentClient::resolve_socket_path(socket.as_deref(), state_dir.as_deref())?;
                (sock, true)
            } else {
                let op_sock = AgentClient::resolve_operator_socket_path(
                    operator_socket.as_deref(),
                    state_dir.as_deref(),
                )?;
                if op_sock.exists() {
                    (op_sock, false)
                } else {
                    let sock = AgentClient::resolve_socket_path(None, state_dir.as_deref())?;
                    (sock, true)
                }
            };
            if candidate_sock.exists() {
                // operator.sock never takes an IPC token.
                let client = if is_agent_sock {
                    AgentClient::for_agent_socket(&candidate_sock)?
                } else {
                    AgentClient::new(&candidate_sock)
                };
                let answer = client.call(&AgentOp::Status).await;
                // After a token mismatch the daemon runs, so do not report it as stopped below.
                match &answer {
                    Ok(AgentResponse::Error { code, message })
                        if code == "unauthorized" && message.contains("IPC token") =>
                    {
                        return Err(format!("{}: {message}", candidate_sock.display()).into());
                    }
                    Err(e) if e.contains("does not use IPC tokens") => {
                        return Err(e.clone().into());
                    }
                    _ => {}
                }
                if let Ok(AgentResponse::Status {
                    did,
                    kid,
                    legacy_did,
                    mldsa65_pub_b64,
                    x25519_pub_b64,
                    mlkem768_pub_b64,
                    custody_level,
                    wire_versions,
                    require_pq,
                    listen_addr,
                    peer_count,
                    pinned_v2_peers,
                    pending_approvals,
                    protocol_version,
                    peer_mode,
                    relay_url,
                    relay_transport,
                    daemon_boot_id,
                    owner_notices,
                    ..
                }) = answer
                {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "running": true,
                                "socket": candidate_sock.display().to_string(),
                                "did": did,
                                "kid": kid,
                                "legacy_did": legacy_did,
                                "mldsa65_pub_b64": mldsa65_pub_b64,
                                "x25519_pub_b64": x25519_pub_b64,
                                "mlkem768_pub_b64": mlkem768_pub_b64,
                                "custody": custody_level.as_str(),
                                "wire_versions": wire_versions,
                                "require_pq": require_pq,
                                "listen_addr": listen_addr,
                                "peer_count": peer_count,
                                "pinned_v2_peers": pinned_v2_peers,
                                "pending_approvals": pending_approvals,
                                "protocol_version": protocol_version,
                                "peer_mode": peer_mode,
                                "relay_url": relay_url,
                                "relay_transport": relay_transport,
                                "daemon_boot_id": daemon_boot_id,
                                "owner_notices": owner_notices,
                            }))?
                        );
                    } else {
                        println!("status=running");
                        println!("did={did}");
                        println!("kid={kid}");
                        if let Some(legacy) = legacy_did {
                            println!("legacy_did={legacy}");
                        }
                        println!("custody={custody_level}");
                        println!("wire_versions={wire_versions:?}");
                        println!("require_pq={require_pq}");
                        println!("socket={}", candidate_sock.display());
                        println!("listen_addr={listen_addr}");
                        if let Some(mode) = peer_mode {
                            println!("peer_mode={mode}");
                        }
                        if let Some(ref url) = relay_url {
                            println!("relay_url={url}");
                        }
                        if let Some(ref transport) = relay_transport {
                            println!("relay_transport={transport}");
                        }
                        println!("peers={peer_count} pinned_v2={pinned_v2_peers}");
                        if !pending_approvals.is_empty() {
                            println!("pending_approvals={}", pending_approvals.join(", "));
                        }
                        for notice in &owner_notices {
                            println!("notice={}", sanitize_terminal_str(notice));
                        }
                    }
                    return Ok(0);
                }
            }

            let dir = match state_dir {
                Some(d) => d,
                None => CustodyIdentity::default_state_dir()?,
            };
            let record = CustodyIdentity::read_public_record(&dir)?;
            let staged = staged_change(&dir)?.map(|staged| staged.kind.as_str());
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "running": false,
                        "did": record.did,
                        "kid": record.kid,
                        "legacy_did": record.legacy_did,
                        "mldsa65_pub_b64": record.mldsa65_pub_b64,
                        "x25519_pub_b64": record.x25519_pub_b64,
                        "mlkem768_pub_b64": record.mlkem768_pub_b64,
                        "custody": record.custody_level.as_str(),
                        "wire_versions": record.wire_versions,
                        "revoked": record.revoked,
                        "unfinished_change": staged,
                    }))?
                );
            } else {
                println!("status=stopped");
                println!("did={}", record.did);
                println!("kid={}", record.kid);
                println!("custody={}", record.custody_level);
                println!("wire_versions={:?}", record.wire_versions);
                if record.revoked {
                    println!("revoked=true");
                }
                if let Some(kind) = staged {
                    println!("unfinished_change={kind}");
                }
            }
            Ok(0)
        }

        Command::Rotate(args) => run_rotate(args).await,
        Command::Revoke(args) => run_revoke(args).await,
        Command::Recover(args) => run_recover(args).await,

        Command::Mcp {
            http,
            port,
            relay,
            name,
            mcp_protocol,
            socket,
            state_dir,
            oauth: _,
            public_url,
            oauth_allowed_origin,
            allow_insecure_local_oauth,
            action,
        } => {
            if let Some(McpAction::OauthSecret { rotate }) = action {
                println!("{}", oauth_secret(state_dir, socket, rotate)?);
                if rotate {
                    eprintln!("All OAuth sessions have ended. Connect your apps again.");
                }
                return Ok(0);
            }
            run_mcp(McpSubcommandArgs {
                http,
                port,
                relay,
                name,
                mcp_protocol,
                socket,
                state_dir,
                // clap accepts --public-url only together with --oauth.
                oauth: public_url.map(|public_url| OAuthOptions {
                    public_url,
                    allow_insecure_local: allow_insecure_local_oauth,
                    allowed_origins: oauth_allowed_origin,
                }),
            })
            .await?;
            Ok(0)
        }

        Command::Proxy {
            listen,
            socket,
            state_dir,
            upgrade_https,
            signature_agent_url,
            auth_token,
        } => {
            let mut shutdown = ShutdownWaiter::register()?;
            let sock = AgentClient::resolve_socket_path(socket.as_deref(), state_dir.as_deref())?;
            let handle = spawn_proxy(ProxyConfig {
                listen_addr: listen,
                client: AgentClient::for_agent_socket(sock)?,
                upgrade_to_https: upgrade_https,
                signature_agent_url,
                auth_token,
            })
            .await?;
            eprintln!(
                "layr0 proxy listening on {} (RFC 9421 forward proxy; CONNECT tunnels pass through unsigned)",
                handle.listen_addr
            );
            eprintln!("HTTP_PROXY={}", handle.proxy_url());
            let wait_res = shutdown.wait().await;
            handle.shutdown().await;
            wait_res?;
            Ok(0)
        }

        Command::Sign { kind } => match kind {
            SignSubcommand::Delegation {
                aud,
                sub,
                cmd,
                from,
                ttl_secs,
                dual_sign,
                socket,
                state_dir,
            } => {
                let sock =
                    AgentClient::resolve_socket_path(socket.as_deref(), state_dir.as_deref())?;
                let client = AgentClient::for_agent_socket(sock)?;
                let pol = match from {
                    Some(addr) => vec![vec!["==".to_string(), ".from".to_string(), addr]],
                    None => Vec::new(),
                };
                match client
                    .call(&AgentOp::IssueDelegation {
                        aud,
                        sub,
                        cmd,
                        pol,
                        ttl_secs,
                        prf: Vec::new(),
                        meta: None,
                        dual_sign,
                    })
                    .await?
                {
                    AgentResponse::DelegationIssued {
                        cose_bytes,
                        dual_signed,
                    } => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "cose_b64": BASE64_STANDARD.encode(&cose_bytes),
                                "bytes": cose_bytes.len(),
                                "dual_signed": dual_signed,
                            }))?
                        );
                        Ok(0)
                    }
                    AgentResponse::Error { code, message } => {
                        Err(format!("delegation refused ({code}): {message}").into())
                    }
                    other => Err(format!("unexpected daemon response: {other:?}").into()),
                }
            }
        },

        Command::Verify { kind } => match kind {
            VerifySubcommand::Card {
                card_path,
                did_jsonl_path,
            } => {
                let raw_card = fs::read_to_string(&card_path)?;
                let parsed: serde_json::Value = serde_json::from_str(&raw_card)?;
                let did = parsed
                    .get("identity")
                    .and_then(|v| v.as_str())
                    .ok_or("card missing identity field")?;
                let did_jsonl = fs::read_to_string(&did_jsonl_path)?;
                let log = verify_did_log(did, &did_jsonl, None, Utc::now().timestamp())?;
                let card = AgentCard::verify_v2_json_with_did_log(&raw_card, &log)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "valid": true,
                        "did": card.identity,
                        "name": card.name,
                        "wire_versions": card.wire_versions,
                    }))?
                );
                Ok(0)
            }
            VerifySubcommand::Delegation {
                token_b64,
                did_jsonl_path,
                cmd,
                from,
            } => {
                let token = BASE64_STANDARD.decode(token_b64.trim())?;
                let did_jsonl = fs::read_to_string(&did_jsonl_path)?;
                let first_line = did_jsonl
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .ok_or("empty did.jsonl")?;
                let first_val: serde_json::Value = serde_json::from_str(first_line)?;
                let did = first_val
                    .get("state")
                    .and_then(|s| s.get("id"))
                    .and_then(|v| v.as_str())
                    .ok_or("did.jsonl missing state.id")?;
                let log = verify_did_log(did, &did_jsonl, None, Utc::now().timestamp())?;
                let keys = IssuerKeySet {
                    mldsa65: log.current_mldsa65_keys().into_iter().next(),
                    ed25519: log.current_ed25519_keys().into_iter().next(),
                };
                let ctx = PolicyContext { from };
                let mut trusted_roots = HashSet::new();
                trusted_roots.insert(did.to_string());
                let verified = verify_delegation_chain_v2(
                    &token,
                    &HashMap::new(),
                    &|_iss| Some(keys.clone()),
                    &trusted_roots,
                    None,
                    None,
                    &ctx,
                    Utc::now().timestamp().max(0) as u64,
                    None,
                )?;
                if verified.payload().cmd != cmd {
                    return Err(format!(
                        "delegation cmd '{}' does not match expected '{cmd}'",
                        verified.payload().cmd
                    )
                    .into());
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "valid": true,
                        "iss": verified.payload().iss,
                        "aud": verified.payload().aud,
                        "cmd": verified.payload().cmd,
                        "enforced_from": verified.enforced_from(),
                    }))?
                );
                Ok(0)
            }
            VerifySubcommand::DelegationV1 { leaf, chain } => {
                let summary = run_verify_delegation_v1(&chain_source(leaf, chain))?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
                Ok(0)
            }
            VerifySubcommand::ApprovalV1(args) => {
                let args = *args;
                let summary = run_verify_approval_v1(&VerifyApprovalV1Args {
                    approval: args.approval,
                    chain: chain_source(args.leaf, args.chain),
                    action_kind: args.action_kind,
                    action_digest: args.action_digest,
                    action_payload: args.action_payload,
                    expected_agent: args.expected_agent,
                    action_resource: args.action_resource,
                    action_amount_minor: args.action_amount_minor,
                    action_currency: args.action_currency,
                    used_nonces: args.used_nonce,
                })?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
                Ok(0)
            }
            VerifySubcommand::MmProof {
                eml,
                service_did_log,
                agent_did_log,
                live,
                offline_unauthenticated,
                trusted_service_did,
                require_trusted_service,
                allow_untrusted_service,
                at_signed_time,
                json,
            } => {
                let res = run_verify_mm_proof(VerifyMmProofArgs {
                    eml,
                    service_did_log,
                    agent_did_log,
                    live,
                    offline_unauthenticated,
                    trusted_service_dids: trusted_service_did,
                    require_trusted_service,
                    allow_untrusted_service,
                    at_signed_time,
                    json,
                })
                .await?;
                if res.valid && res.authenticated {
                    Ok(0)
                } else {
                    Ok(EXIT_CODE_UNAUTHENTICATED)
                }
            }
        },

        Command::Send(args) => run_send(*args).await,
        Command::Blob { action } => run_blob(action).await,
        Command::Ask(args) => run_ask(*args).await,
        Command::Wait(args) => run_wait(args).await,
        Command::Receive(args) => run_receive(args).await,
        Command::Complete(args) => run_complete(args).await,
        Command::Nack(args) => run_nack(args).await,
        Command::Receipts(args) => run_receipts(args).await,
        Command::Alias { action } => run_alias(action),
        Command::Search(args) => run_search(args).await,
        Command::Doctor(args) => run_doctor(args).await,
        Command::ReportBug(args) => run_report_bug(*args).await,
        Command::Peer { action } => run_peer(action).await,
        Command::Webhook { action } => run_webhook(action).await,
        Command::Upgrade(args) => run_upgrade(args).await,

        Command::Card {
            name,
            description,
            wake_mode,
            socket,
            state_dir,
        } => {
            let sock = AgentClient::resolve_socket_path(socket.as_deref(), state_dir.as_deref())?;
            let client = AgentClient::for_agent_socket(sock)?;
            match client
                .call(&AgentOp::SignCard {
                    name,
                    description,
                    capabilities: Vec::new(),
                    oversight_mode: None,
                    supported_message_types: Vec::new(),
                    groups: Vec::new(),
                    wake_mode,
                })
                .await?
            {
                AgentResponse::CardSigned { card_json } => {
                    println!("{card_json}");
                    Ok(0)
                }
                AgentResponse::Error { code, message } => {
                    Err(format!("card signing failed ({code}): {message}").into())
                }
                other => Err(format!("unexpected daemon response: {other:?}").into()),
            }
        }

        Command::Approve {
            approval_id,
            deny,
            operator_socket,
            state_dir,
        } => {
            // P0 #1: Require an interactive TTY so a non-TTY prompt-injected agent subprocess
            // cannot invoke `layr0 approve`!
            if !std::io::stdin().is_terminal() {
                return Err(
                    "layr0 approve requires an interactive terminal (TTY) on stdin; \
                     non-interactive subprocess approval is refused"
                        .into(),
                );
            }
            let sock = AgentClient::resolve_operator_socket_path(
                operator_socket.as_deref(),
                state_dir.as_deref(),
            )?;
            let client = AgentClient::new(sock);
            match client
                .call(&AgentOp::Approve {
                    approval_id,
                    allow: !deny,
                    operator_secret: None,
                })
                .await?
            {
                AgentResponse::Approved { approval_id, allow } => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "approval_id": approval_id,
                            "allow": allow,
                        }))?
                    );
                    Ok(0)
                }
                AgentResponse::Error { code, message } => {
                    Err(format!("approve failed ({code}): {message}").into())
                }
                other => Err(format!("unexpected daemon response: {other:?}").into()),
            }
        }

        Command::Publish {
            state_dir,
            directory,
            allow_directory_mismatch,
            json,
        } => {
            run_publish(PublishArgs {
                state_dir,
                directory,
                allow_directory_mismatch,
                json,
            })
            .await?;
            Ok(0)
        }

        Command::Audit { state_dir, tail } => {
            let dir: PathBuf = match state_dir {
                Some(d) => d,
                None => CustodyIdentity::default_state_dir()?,
            };
            let entries = AuditLog::read_all(&dir.join("audit.jsonl"))?;
            let start = entries.len().saturating_sub(tail);
            for entry in &entries[start..] {
                println!("{}", serde_json::to_string(entry)?);
            }
            Ok(0)
        }
    }
}

/// `layr0 agent --profiles-config`: SIGHUP reloads, SIGTERM and SIGINT stop.
async fn run_profile_host(
    config_path: PathBuf,
    template: AgentDaemonConfig,
) -> Result<i32, Box<dyn std::error::Error>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut shutdown = ShutdownWaiter::register()?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut host = ProfileHost::start(config_path, template).await?;
    eprintln!(
        "layr0 agent control socket {}",
        host.control_socket().display()
    );
    let wait_res = loop {
        tokio::select! {
            res = shutdown.wait() => break res,
            _ = hangup.recv() => match host.reload().await {
                Ok(done) => eprintln!(
                    "layr0 agent: reloaded; added {:?}, removed {:?}, restarted {:?}",
                    done.added, done.removed, done.restarted
                ),
                Err(e) => eprintln!(
                    "layr0 agent: reload refused, nothing changed: {}",
                    sanitize_terminal_str(&e)
                ),
            },
        }
    };
    host.shutdown().await;
    wait_res?;
    // Not `Ok(0)`: that waits for a profile whose start is blocked by a Keychain dialog.
    std::process::exit(0);
}

/// `layr0 agent status`. Exits 1 if the daemon does not answer.
async fn run_host_status(args: HostStatusArgs) -> Result<i32, Box<dyn std::error::Error>> {
    let socket = match (args.control_socket, args.profiles_config) {
        (Some(socket), _) => socket,
        (None, Some(config)) => ProfilesConfig::load(&config)?.control_socket,
        (None, None) => return Err("pass --profiles-config or --control-socket".into()),
    };
    let status = match query_status(&socket).await {
        Ok(status) => status,
        Err(e) if args.json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "running": false, "error": e }))?
            );
            return Ok(1);
        }
        Err(e) => return Err(format!("no answer from the daemon: {e}").into()),
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "running": true,
                "pid": status.pid,
                "profiles": status.profiles,
            }))?
        );
        return Ok(0);
    }
    for profile in &status.profiles {
        println!(
            "{} state={} did={} relay={} transport={} peers={}",
            profile.name,
            serde_json::to_value(profile.state)?.as_str().unwrap_or("?"),
            profile.did.as_deref().unwrap_or("-"),
            profile.relay_url.as_deref().unwrap_or("-"),
            profile.relay_transport.as_deref().unwrap_or("-"),
            profile.peer_count,
        );
        if let Some(error) = &profile.error {
            println!("  error={}", sanitize_terminal_str(error));
        }
    }
    Ok(0)
}

fn chain_source(
    leaf: PathBuf,
    chain: layr0::cli::DelegationV1ChainArgs,
) -> DelegationV1ChainSource {
    DelegationV1ChainSource {
        leaf,
        parents: chain.parents,
        did_logs: chain.did_logs,
        public_keys: chain.public_keys,
        trusted_roots: chain.trusted_roots,
        expected_subject: chain.expected_subject,
        now_unix_secs: chain.now,
        clock_skew_secs: chain.clock_skew_secs,
    }
}
