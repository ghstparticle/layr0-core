//! `layr0 peer`: who may message this agent, for how long, and how new peers get in.
//!
//! `policy.toml` is the only list of peers. These commands edit it and then tell the running
//! daemon to read it again over `operator.sock`. Invites live in the daemon, which sees only the
//! hash of a token; the token exists in the link and in the sealed message that answers it.

use std::collections::BTreeSet;
use std::error::Error;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use base64::prelude::*;
use qrcodegen::{QrCode, QrCodeEcc};
use rand::RngCore;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use layr0_mcp::aliases::{alias_for_did_in_dir, resolve_peer_in_dir, PeerAliases};
use layr0_mcp::leases::{load_egress_policy, OnExpiry, PeerLease, Timestamp};
use layr0_mcp::tools::{forget_trust_in, stored_trust_level_in};
use layr0_sdk::egress::EgressPolicy;
use layr0_sdk::peer_did::ValidatedPeerDid;
use layr0_sdk::webvh::{fetch_verified_did_log_with_egress, DID_LOG_FETCH_TIMEOUT};

use crate::agent::invites::{did_host, token_hash};
use crate::agent::ops::{AgentOp, AgentResponse, InviteInfo, LivePeer, SecretString};
use crate::agent::policy::{PeerMode, PolicyConfig, PolicyDecision};
use crate::agent::policy_edit::{PeerEdit, PolicyFile};
use crate::agent::relay_http::DEFAULT_MANAGED_RELAY_URL;
use crate::agent::socket::{AgentCallError, AgentClient};
use crate::cli::{
    DaemonArgs, LeaseArgs, PeerAddArgs, PeerCommonArgs, PeerInviteArgs, PeerSubcommand,
};
use crate::custody::CustodyIdentity;
use crate::init::DEFAULT_DIRECTORY_HOST;
use crate::messaging::{print_line, unexpected, Daemon};
use crate::verify::sanitize_terminal_str;

type CliResult<T> = Result<T, Box<dyn Error>>;

pub async fn run_peer(action: PeerSubcommand) -> CliResult<i32> {
    match action {
        PeerSubcommand::Add(args) => run_add(args).await,
        PeerSubcommand::List { common } => run_list(&common).await,
        PeerSubcommand::Rm { peer, yes, common } => run_rm(&peer, yes, &common).await,
        PeerSubcommand::Renew {
            peer,
            lease,
            clear_expiry: _,
            common,
        } => run_renew(&peer, &lease, &common).await,
        PeerSubcommand::Reload { common } => run_reload(&common).await,
        PeerSubcommand::Invite(args) => run_invite(args).await,
    }
}

/// The agent whose peers are managed.
struct Target {
    client: AgentClient,
    state_dir: PathBuf,
    /// `None` if the daemon is not running.
    live: Option<LivePeers>,
}

struct LivePeers {
    peer_mode: PeerMode,
    peers: Vec<LivePeer>,
    disconnected: Vec<String>,
    owner_notices: Vec<String>,
}

impl Target {
    /// Ask the daemon for its peers first. That finds a daemon that is too old, or that belongs to
    /// another state directory, before anything is written.
    async fn open(args: &PeerCommonArgs) -> CliResult<Self> {
        let socket = match (&args.operator_socket, &args.state_dir) {
            (None, Some(dir)) => dir.join("operator.sock"),
            (socket, dir) => {
                AgentClient::resolve_operator_socket_path(socket.as_deref(), dir.as_deref())?
            }
        };
        let client = AgentClient::new(&socket);
        let Some((live_dir, live)) = call_peers(&client, &AgentOp::ListPeers).await? else {
            let state_dir = match &args.state_dir {
                Some(dir) => dir.clone(),
                None if args.operator_socket.is_some() => {
                    socket.parent().unwrap_or(Path::new(".")).to_path_buf()
                }
                None => CustodyIdentity::default_state_dir()?,
            };
            return Ok(Self {
                client,
                state_dir,
                live: None,
            });
        };
        if let Some(dir) = &args.state_dir {
            let real = |dir: &Path| dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
            if real(dir) != real(&live_dir) {
                return Err(format!(
                    "the agent at {} uses {}, not {}",
                    socket.display(),
                    live_dir.display(),
                    dir.display()
                )
                .into());
            }
        }
        Ok(Self {
            client,
            state_dir: live_dir,
            live: Some(live),
        })
    }

    fn policy(&self) -> CliResult<PolicyFile> {
        if !self.state_dir.is_dir() {
            return Err(format!("{} does not exist", self.state_dir.display()).into());
        }
        Ok(PolicyFile::read(&self.state_dir)?)
    }

    fn resolve(&self, peer: &str) -> CliResult<String> {
        Ok(resolve_peer_in_dir(peer, &self.state_dir)?
            .as_str()
            .to_string())
    }

    fn alias(&self, did: &str) -> Option<String> {
        alias_for_did_in_dir(did, &self.state_dir)
    }

    /// Have the running daemon adopt `policy.toml`. Returns what it reports, or `None` if there is
    /// no daemon to tell.
    async fn reload(&self, disconnect: Option<&str>) -> CliResult<Option<LivePeers>> {
        if self.live.is_none() {
            return Ok(None);
        }
        let op = AgentOp::ReloadPeers {
            disconnect: disconnect.map(str::to_string),
        };
        match call_peers(&self.client, &op).await {
            Ok(answer) => Ok(answer.map(|(_, live)| live)),
            Err(e) => Err(format!(
                "policy.toml was changed, but the running agent did not apply it: {e}. Fix that \
                 and run `layr0 peer reload`"
            )
            .into()),
        }
    }
}

/// `None` means that no daemon is running.
async fn call_peers(client: &AgentClient, op: &AgentOp) -> CliResult<Option<(PathBuf, LivePeers)>> {
    match client.call_classified(op).await {
        Ok(AgentResponse::Peers {
            state_dir,
            peer_mode,
            peers,
            disconnected,
            owner_notices,
        }) => Ok(Some((
            PathBuf::from(state_dir),
            LivePeers {
                peer_mode,
                peers,
                disconnected,
                owner_notices,
            },
        ))),
        Ok(AgentResponse::Error { code, message }) if code == "invalid_op" => {
            Err(format!("{message}. If layr0 was upgraded, restart `layr0 agent`").into())
        }
        Ok(AgentResponse::Error { message, .. }) => Err(message.into()),
        Ok(other) => Err(unexpected(&other)),
        Err(AgentCallError::NotRunning(_)) => Ok(None),
        Err(e) => Err(e.to_string().into()),
    }
}

/// Everything except the result goes to stderr.
fn say(text: &str) {
    eprintln!("{}", sanitize_terminal_str(text));
}

/// Warnings for people now, and for `--json` in the report.
#[derive(Default)]
struct Warnings(Vec<String>);

impl Warnings {
    fn add(&mut self, text: String) {
        say(&format!("warning: {text}"));
        self.0.push(text);
    }
}

fn require_terminal_or_yes_for_rm(yes: bool) -> CliResult<()> {
    if yes || std::io::stdin().is_terminal() {
        return Ok(());
    }
    Err(
        "removing a peer asks for confirmation, and stdin is not a terminal; pass --yes to confirm removal"
            .into(),
    )
}

fn confirm(question: &str) -> CliResult<bool> {
    eprint!("{} [y/N] ", sanitize_terminal_str(question));
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The lease that `args` ask for, if any. `previous` supplies `on_expiry` if it was not given.
fn requested_lease(
    args: &LeaseArgs,
    previous: Option<&PeerLease>,
    now: i64,
) -> CliResult<Option<PeerLease>> {
    let expires_at = match (args.ttl, args.expires) {
        (Some(ttl), _) => Timestamp(now + ttl as i64),
        (None, Some(at)) if at.0 <= now => return Err(format!("{at} is in the past").into()),
        (None, Some(at)) => at,
        (None, None) if args.on_expiry.is_some() => {
            return Err("--on-expiry needs --ttl or --expires".into())
        }
        (None, None) => return Ok(None),
    };
    let on_expiry = args.on_expiry.or(previous.map(|lease| lease.on_expiry));
    Ok(Some(PeerLease {
        expires_at,
        on_expiry: on_expiry.unwrap_or_default(),
    }))
}

fn describe_lease(lease: &PeerLease, now: i64) -> String {
    if lease.is_expired(now) {
        let effect = match lease.on_expiry {
            OnExpiry::Deny => "refused",
            OnExpiry::Demote => "untrusted",
        };
        return format!("expired {} ({effect})", lease.expires_at);
    }
    let left = lease.expires_at.0 - now;
    let left = match left {
        s if s >= 2 * 86_400 => format!("{}d", s / 86_400),
        s if s >= 2 * 3_600 => format!("{}h", s / 3_600),
        s if s >= 120 => format!("{}m", s / 60),
        s => format!("{s}s"),
    };
    format!(
        "until {} ({left} left, then {})",
        lease.expires_at, lease.on_expiry
    )
}

fn lease_json(lease: Option<&PeerLease>, now: i64) -> Value {
    lease.map_or(Value::Null, |lease| {
        json!({
            "expires_at": lease.expires_at,
            "remaining_secs": (lease.expires_at.0 - now).max(0),
            "on_expiry": lease.on_expiry,
            "expired": lease.is_expired(now),
        })
    })
}

/// Fetch and verify the log of a `did:webvh`, and check that it belongs to an agent that can be
/// messaged. A `did:key` proves itself and was checked when it was parsed.
async fn verify_peer(
    did: &str,
    allow_insecure_local_did: bool,
    egress: &EgressPolicy,
) -> CliResult<()> {
    let parsed = ValidatedPeerDid::parse(did)?;
    if !parsed.is_webvh() {
        return Ok(());
    }
    let log = fetch_verified_did_log_with_egress(
        &parsed,
        allow_insecure_local_did,
        egress,
        DID_LOG_FETCH_TIMEOUT,
    )
    .await
    .map_err(|e| format!("cannot verify {did}: {e}"))?
    .log;
    if log.is_deactivated() {
        return Err(format!("{did} is deactivated").into());
    }
    if log.latest_document()["id"].as_str() != Some(did) {
        return Err(format!("{did} has moved to another DID").into());
    }
    if log.current_mldsa65_keys().is_empty() || log.current_x25519_keys().is_empty() {
        return Err(format!("{did} publishes no usable keys").into());
    }
    Ok(())
}

/// Print the verified peer details for the operator.
fn show_peer(did: &str, alias: Option<&str>) {
    if let Some(alias) = alias {
        say(&format!("  Alias  {alias}"));
    }
    if let Some(webvh) = ValidatedPeerDid::parse(did)
        .ok()
        .and_then(|d| d.as_webvh().cloned())
    {
        if let [.., kind, name] = webvh.path_segments.as_slice() {
            if kind == "agents" {
                say(&format!("  Name   {name} (chosen by the peer)"));
            }
        }
        say(&format!("  Host   {}", did_host(did).unwrap_or_default()));
        let short: String = webvh.scid.chars().take(12).collect();
        say(&format!("  SCID   {short}…"));
    }
    say(&format!("  DID    {did}"));
}

async fn run_add(args: PeerAddArgs) -> CliResult<i32> {
    // Accepted for backward compatibility; `peer add` verifies the peer's DID log, prints the
    // verified details, and proceeds without blocking on an interactive `[y/N]` prompt. New peers
    // start as `untrusted`; in allowlist mode, or with `--pin`, they are also pinned.
    let _ = args.yes;
    let target = Target::open(&args.common).await?;
    let link = match looks_like_link(&args.peer) {
        true => Some(InviteLink::parse(&args.peer)?),
        false => None,
    };
    if link.is_some() && target.live.is_none() {
        return Err("answering an invite needs a running agent; start `layr0 agent` first".into());
    }
    let did = match &link {
        Some(link) => link.did.clone(),
        None => target.resolve(&args.peer)?,
    };
    if CustodyIdentity::read_public_record(&target.state_dir).is_ok_and(|own| own.did == did) {
        return Err(match link {
            Some(_) => "this is your own invite; open the link on the other agent",
            None => "this is the DID of this agent itself",
        }
        .into());
    }
    Daemon::new(&DaemonArgs {
        relay: None,
        socket: None,
        state_dir: Some(target.state_dir.clone()),
        json: args.common.json,
    })?
    .refuse_blocked(&did)?;
    let aliases = PeerAliases::load(&target.state_dir)?;
    if let Some(alias) = &args.alias {
        layr0_mcp::aliases::validate_alias_name(alias)?;
        if let Some(other) = aliases.get(alias).filter(|other| *other != did) {
            return Err(format!("the alias {alias} already belongs to {other}").into());
        }
    }

    // Read policy.toml before verifying and applying the edit, so concurrent edits fail closed.
    let policy = target.policy()?;
    let config = &policy.config;
    let now = now();
    let old_lease = config.peer_leases.get(&did);
    let lease = requested_lease(&args.lease, old_lease, now)?;
    let was_open = config.peer_mode == PeerMode::Open;
    let was_pinned = config.allowed_peers.contains(&did);
    let egress = load_egress_policy(&target.state_dir);
    verify_peer(&did, args.allow_insecure_local_did, &egress).await?;

    let mut warnings = Warnings::default();
    show_peer(&did, args.alias.as_deref().or(aliases.alias_for_did(&did)));
    if let Some(lease) = lease.as_ref().or(old_lease) {
        say(&format!("  Lease  {}", describe_lease(lease, now)));
    }
    if was_open && args.pin {
        warnings.add(cut_off_warning(&did, target.live.as_ref()));
    } else if was_open {
        warnings.add(
            "peer_mode is \"open\", so every other peer stays admitted too. Use --pin to admit \
             only the peers you list"
                .to_string(),
        );
    }
    if lease.is_none() && old_lease.is_some_and(|l| l.is_expired(now)) {
        warnings
            .add("the lease of this peer stays expired; renew it with `layr0 peer renew`".into());
    }

    // Find out that the agent cannot answer before the peer is admitted, not after.
    let operator = Daemon::operator(target.client.socket_path().to_path_buf());
    if link.is_some() {
        if operator
            .select_relay(args.relay.as_deref())
            .await?
            .is_none()
        {
            operator.connect_relay(DEFAULT_MANAGED_RELAY_URL).await?;
        }
        answer_invite(&operator, &did, None, None)
            .await
            .map_err(|e| format!("the invite cannot be answered: {e}. The peer was not added"))?;
    }

    let mut changed = policy.apply(&PeerEdit::Add {
        did: &did,
        pin: args.pin,
        lease,
    })?;
    if let Some(alias) = &args.alias {
        if aliases.get(alias).is_none() {
            PeerAliases::update_locked(&target.state_dir, |aliases| match aliases.get(alias) {
                Some(other) if other != did => {
                    Err(format!("the alias {alias} now belongs to {other}"))
                }
                _ => aliases.set(alias, &did),
            })?;
            changed = true;
        }
    }
    let live = target.reload(None).await?;

    let mut invite_session_ready = None;
    if let Some(link) = &link {
        let wait_timeout_ms = if args.no_wait {
            Some(0)
        } else {
            Some(crate::agent::invites::DEFAULT_INVITE_ACK_WAIT_MS)
        };
        let ready = answer_invite(&operator, &did, Some(link), wait_timeout_ms)
            .await
            .map_err(|e| {
                format!(
                    "the peer is admitted here, but the invite could not be answered: {e}. The \
                     link still works; run the same command again"
                )
            })?;
        invite_session_ready = Some(ready);
    }
    let status = match (&link, changed) {
        (Some(_), _) => "answered",
        (None, true) => "added",
        (None, false) => "unchanged",
    };
    let label = target.alias(&did).unwrap_or_else(|| did.clone());
    let mode = PolicyFile::read(&target.state_dir)?.config.peer_mode;
    if link.is_some() {
        if invite_session_ready == Some(true) {
            say(&format!(
                "answered the invite; {label} confirmed pairing and the Wire v2 session is ready"
            ));
        } else {
            say(&format!(
                "answered the invite; {label} admits this agent once its own agent has read the answer"
            ));
        }
    } else if changed && !was_pinned && mode == PeerMode::Allowlist {
        say(&format!("{label} is admitted"));
    }
    report(
        &target,
        &args.common,
        status,
        &did,
        live,
        warnings,
        invite_session_ready,
    )
}

fn cut_off_warning(did: &str, live: Option<&LivePeers>) -> String {
    let others = live
        .iter()
        .flat_map(|live| &live.peers)
        .filter(|p| p.did != did)
        .count();
    let known = match others {
        0 => String::new(),
        1 => ", including 1 peer this agent has been in contact with".to_string(),
        n => format!(", including {n} peers this agent has been in contact with"),
    };
    format!("--pin switches to an allowlist: every peer not on it is refused from now on{known}")
}

/// Print the outcome of a change.
fn report(
    target: &Target,
    common: &PeerCommonArgs,
    status: &str,
    did: &str,
    live: Option<LivePeers>,
    warnings: Warnings,
    session_ready: Option<bool>,
) -> CliResult<i32> {
    if live.is_none() {
        say("layr0 agent is not running; policy.toml applies when it starts");
    }
    let config = PolicyFile::read(&target.state_dir)?.config;
    let lease = config.peer_leases.get(did);
    if common.json {
        let mut report = json!({
            "status": status,
            "did": did,
            "alias": target.alias(did),
            "peer_mode": config.peer_mode,
            "pinned": config.allowed_peers.iter().any(|p| p == did),
            "lease": lease_json(lease, now()),
            "applied": if live.is_some() { "now" } else { "at_next_start" },
            "disconnected": live.map(|l| l.disconnected).unwrap_or_default(),
            "warnings": warnings.0,
        });
        if let Some(ready) = session_ready {
            report["session_ready"] = json!(ready);
        }
        print_line(&report.to_string())?;
    } else {
        print_line(&format!("{status} {did}"))?;
    }
    Ok(0)
}

async fn run_rm(peer: &str, yes: bool, common: &PeerCommonArgs) -> CliResult<i32> {
    require_terminal_or_yes_for_rm(yes)?;
    let target = Target::open(common).await?;
    let policy = target.policy()?;
    let config = &policy.config;
    // An entry that is no valid DID can still be removed by its exact text.
    let did = match config.allowed_peers.iter().find(|p| *p == peer) {
        Some(entry) => entry.clone(),
        None => target.resolve(peer)?,
    };
    let aliases: Vec<String> = PeerAliases::load(&target.state_dir)?
        .entries()
        .iter()
        .filter(|(_, target)| **target == did)
        .map(|(name, _)| name.clone())
        .collect();
    let live_peers = target.live.iter().flat_map(|live| &live.peers);
    let known = config.allowed_peers.contains(&did)
        || config.peer_leases.contains_key(&did)
        || !aliases.is_empty()
        || live_peers.into_iter().any(|p| p.did == did);
    if !known {
        return Err(format!("{did} is not a peer of this agent").into());
    }

    let mut warnings = Warnings::default();
    show_peer(&did, aliases.first().map(String::as_str));
    if config.peer_mode == PeerMode::Open {
        warnings.add(
            "peer_mode is \"open\", so this peer can still connect again. To admit only listed \
             peers, use `layr0 peer add --pin`"
                .to_string(),
        );
    } else if config.allowed_peers == [did.as_str()] {
        warnings.add("this is the last peer; afterwards nobody can message this agent".into());
    }
    if !yes && !confirm("Remove this peer?")? {
        say("nothing was changed");
        return Ok(1);
    }

    policy.apply(&PeerEdit::Remove { did: &did })?;
    let live = target.reload(Some(&did)).await?;
    if !aliases.is_empty() {
        PeerAliases::update_locked(&target.state_dir, |file| {
            aliases.iter().try_for_each(|name| {
                if file.get(name) == Some(did.as_str()) {
                    file.remove(name)?;
                }
                Ok(())
            })
        })?;
    }
    forget_trust_in(&target.state_dir, &did)?;
    report(&target, common, "removed", &did, live, warnings, None)
}

async fn run_renew(peer: &str, args: &LeaseArgs, common: &PeerCommonArgs) -> CliResult<i32> {
    let target = Target::open(common).await?;
    let policy = target.policy()?;
    let config = &policy.config;
    let did = target.resolve(peer)?;
    if config.peer_mode == PeerMode::Allowlist && !config.allowed_peers.contains(&did) {
        return Err(format!("{did} is not a peer of this agent; use `layr0 peer add`").into());
    }
    let lease = requested_lease(args, config.peer_leases.get(&did), now())?;
    let changed = policy.apply(&PeerEdit::SetLease { did: &did, lease })?;
    let live = target.reload(None).await?;
    let status = if changed { "renewed" } else { "unchanged" };
    report(
        &target,
        common,
        status,
        &did,
        live,
        Warnings::default(),
        None,
    )
}

async fn run_reload(common: &PeerCommonArgs) -> CliResult<i32> {
    let target = Target::open(common).await?;
    let config = target.policy()?.config;
    let Some(live) = target.reload(None).await? else {
        return Err("layr0 agent is not running; policy.toml applies when it starts".into());
    };
    if common.json {
        let report = json!({
            "status": "reloaded",
            "peer_mode": live.peer_mode,
            "allowed_peers": config.allowed_peers,
            "disconnected": live.disconnected,
        });
        print_line(&report.to_string())?;
    } else {
        print_line(&format!(
            "reloaded: peer_mode={} allowed_peers={} disconnected={}",
            live.peer_mode,
            config.allowed_peers.len(),
            live.disconnected.len()
        ))?;
    }
    Ok(0)
}

/// How the running daemon differs from `policy.toml` for one peer.
fn peer_drift(did: &str, config: &PolicyConfig, live: &LivePeers) -> Option<&'static str> {
    let live = live.peers.iter().find(|p| p.did == did);
    let on_disk = config.allowed_peers.iter().any(|p| p == did);
    let in_force = live.is_some_and(|p| p.pinned);
    match (on_disk, in_force) {
        (true, false) => Some("in policy.toml, not yet in the running agent"),
        (false, true) => Some("in the running agent, no longer in policy.toml"),
        _ if config.peer_leases.get(did) != live.and_then(|p| p.lease.as_ref()) => {
            Some("the running agent has another lease than policy.toml")
        }
        _ => None,
    }
}

async fn run_list(common: &PeerCommonArgs) -> CliResult<i32> {
    let target = Target::open(common).await?;
    let now = now();
    let mut drift: Vec<String> = Vec::new();
    let config = match (target.policy(), &target.live) {
        (Ok(policy), _) => policy.config,
        // Show what is in force even though the file is broken.
        (Err(e), Some(live)) => {
            drift.push(e.to_string());
            live_config(live)
        }
        (Err(e), None) => return Err(e),
    };
    let mut dids: BTreeSet<&str> = config.allowed_peers.iter().map(String::as_str).collect();
    dids.extend(config.peer_leases.keys().map(String::as_str));
    if let Some(live) = &target.live {
        dids.extend(live.peers.iter().map(|p| p.did.as_str()));
        if live.peer_mode != config.peer_mode {
            drift.push(format!(
                "policy.toml says peer_mode = \"{}\", the running agent uses \"{}\"",
                config.peer_mode, live.peer_mode
            ));
        }
    }

    let in_force = target
        .live
        .as_ref()
        .map_or_else(|| config.clone(), live_config);
    let mut rows = Vec::new();
    for did in dids {
        let live = target
            .live
            .as_ref()
            .and_then(|live| live.peers.iter().find(|p| p.did == did));
        let peer_drift = target
            .live
            .as_ref()
            .and_then(|live| peer_drift(did, &config, live));
        if let Some(text) = peer_drift {
            drift.push(format!("{did}: {text}"));
        }
        let lease = config.peer_leases.get(did);
        let admitted = matches!(in_force.evaluate_peer_at(did, now), PolicyDecision::Allowed);
        rows.push(json!({
            "did": did,
            "alias": target.alias(did),
            "trust": stored_trust_level_in(&target.state_dir, did),
            "pinned": config.allowed_peers.iter().any(|p| p == did),
            "admitted": admitted,
            "session": live.is_some_and(|p| p.session),
            "lease": lease_json(lease, now),
            "drift": peer_drift,
        }));
    }
    let notices = target.live.as_ref().map(|live| &live.owner_notices);

    if common.json {
        let report = json!({
            "running": target.live.is_some(),
            "policy_path": target.state_dir.join("policy.toml").display().to_string(),
            "peer_mode": config.peer_mode,
            "live_peer_mode": target.live.as_ref().map(|live| live.peer_mode),
            "peers": rows,
            "drift": drift,
            "owner_notices": notices,
        });
        print_line(&report.to_string())?;
        return Ok(0);
    }

    let who = match config.peer_mode {
        PeerMode::Open => "every peer is admitted",
        PeerMode::Allowlist => "only pinned peers are admitted",
    };
    print_line(&format!("peer_mode={} ({who})", config.peer_mode))?;
    for row in &rows {
        let did = row["did"].as_str().unwrap_or_default();
        let mut fields = vec![
            row["alias"].as_str().unwrap_or("-").to_string(),
            row["trust"].as_str().unwrap_or_default().to_string(),
        ];
        for (key, yes) in [("pinned", "pinned"), ("session", "session")] {
            if row[key] == true {
                fields.push(yes.to_string());
            }
        }
        if row["admitted"] == false {
            fields.push("refused".to_string());
        }
        if let Some(lease) = config.peer_leases.get(did) {
            fields.push(describe_lease(lease, now));
        }
        print_line(&sanitize_terminal_str(&format!(
            "{did}\n  {}",
            fields.join("  ")
        )))?;
    }
    if rows.is_empty() {
        print_line("no peers")?;
    }
    if target.live.is_none() {
        say("layr0 agent is not running; this is what policy.toml says");
    }
    for notice in notices.into_iter().flatten() {
        say(&format!("notice: {notice}"));
    }
    for line in &drift {
        say(&format!("drift: {line}"));
    }
    if !drift.is_empty() {
        say("run `layr0 peer reload` to apply policy.toml to the running agent");
    }
    Ok(0)
}

fn live_config(live: &LivePeers) -> PolicyConfig {
    let pinned = live.peers.iter().filter(|p| p.pinned);
    let leases = live.peers.iter();
    PolicyConfig {
        peer_mode: live.peer_mode,
        allowed_peers: pinned.map(|p| p.did.clone()).collect(),
        peer_leases: leases
            .filter_map(|p| Some((p.did.clone(), p.lease?)))
            .collect(),
        ..PolicyConfig::default()
    }
}

// Invites

/// What precedes the fragment. The fragment never reaches the web server.
const INVITE_LINK_PREFIX: &str = "https://layr0.dev/pair#";
const TOKEN_LEN: usize = 43;

fn looks_like_link(text: &str) -> bool {
    text.contains('#') || text.contains("://")
}

/// `https://layr0.dev/pair#<ref>.<token>`
///
/// `<token>` is 32 random bytes in unpadded base64url. `<ref>` names the inviter:
/// `<scid>/<name>` for `did:webvh:<scid>:directory.layr0.dev:agents:<name>`, `<scid>` for
/// `did:webvh:<scid>:directory.layr0.dev:dids:<scid>`, and the full DID for any other. The token
/// holds no `.`, so the last one separates the two.
struct InviteLink {
    did: String,
    token: Zeroizing<String>,
}

impl InviteLink {
    fn new(did: &str) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *bytes);
        Self {
            did: did.to_string(),
            token: Zeroizing::new(BASE64_URL_SAFE_NO_PAD.encode(*bytes)),
        }
    }

    /// Errors never repeat the link: it holds a secret.
    fn parse(link: &str) -> CliResult<Self> {
        let bad = |what: &str| -> Box<dyn Error> {
            format!(
                "{what}; an invite link starts with {INVITE_LINK_PREFIX} and has to be complete \
                 and in quotes"
            )
            .into()
        };
        let fragment = link
            .trim()
            .strip_prefix(INVITE_LINK_PREFIX)
            .ok_or_else(|| bad("this is not a layr0 invite link"))?;
        let (reference, token) = fragment
            .rsplit_once('.')
            .ok_or_else(|| bad("the invite link is cut off"))?;
        let complete = token.len() == TOKEN_LEN
            && BASE64_URL_SAFE_NO_PAD
                .decode(token)
                .is_ok_and(|bytes| bytes.len() == 32);
        if !complete {
            return Err(bad("the invite link is cut off or damaged"));
        }
        let did = expand_reference(reference)
            .filter(|did| ValidatedPeerDid::parse(did).is_ok_and(|did| did.is_webvh()))
            .filter(|did| reference.starts_with("did:") || compact_reference(did) == reference)
            .ok_or_else(|| bad("the invite link does not name a did:webvh agent"))?;
        Ok(Self {
            did,
            token: Zeroizing::new(token.to_string()),
        })
    }

    fn url(&self) -> Zeroizing<String> {
        let reference = compact_reference(&self.did);
        Zeroizing::new(format!(
            "{INVITE_LINK_PREFIX}{reference}.{}",
            self.token.as_str()
        ))
    }
}

fn compact_reference(did: &str) -> String {
    let short = || {
        let (scid, rest) = did.strip_prefix("did:webvh:")?.split_once(':')?;
        let path = rest
            .strip_prefix(DEFAULT_DIRECTORY_HOST)?
            .strip_prefix(':')?;
        match path.split_once(':')? {
            ("dids", id) if id == scid => Some(scid.to_string()),
            ("agents", name) => Some(format!("{scid}/{name}")),
            _ => None,
        }
    };
    short()
        .filter(|reference| expand_reference(reference).as_deref() == Some(did))
        .unwrap_or_else(|| did.to_string())
}

/// The DID that `reference` stands for. A short reference must not contain `:`, which separates
/// the parts of a DID: `<scid>:evil.example/alice` would name an agent on another host.
fn expand_reference(reference: &str) -> Option<String> {
    if reference.starts_with("did:") {
        return Some(reference.to_string());
    }
    if reference.contains(':') {
        return None;
    }
    Some(match reference.split_once('/') {
        Some((scid, name)) => format!("did:webvh:{scid}:{DEFAULT_DIRECTORY_HOST}:agents:{name}"),
        None => format!("did:webvh:{reference}:{DEFAULT_DIRECTORY_HOST}:dids:{reference}"),
    })
}

/// Have the daemon answer the invite, or with `link: None` only check that it can.
///
/// The daemon resolves the keys and sends, because an operator may not be allowed on `agent.sock`.
/// Returns `true` if the inviter confirmed pairing and Wire v2 readiness before returning.
async fn answer_invite(
    daemon: &Daemon,
    did: &str,
    link: Option<&InviteLink>,
    wait_timeout_ms: Option<u64>,
) -> CliResult<bool> {
    let op = AgentOp::AnswerInvite {
        peer_did: did.to_string(),
        token: link.map(|link| SecretString::new(link.token.to_string())),
        wait_timeout_ms,
    };
    match daemon.call(&op).await? {
        AgentResponse::InviteAnswer {
            sent,
            session_ready,
            ..
        } if sent == link.is_some() => Ok(session_ready),
        other => Err(unexpected(&other)),
    }
}

fn describe_invite(invite: &InviteInfo) -> String {
    let mut text = format!("{} open until {}", invite.id, invite.expires_at);
    if let Some(alias) = &invite.alias {
        text.push_str(&format!(", alias {alias}"));
    }
    if let Some(did) = &invite.bound_did {
        text.push_str(&format!(", only for {did}"));
    }
    if let Some(ttl) = invite.peer_ttl_secs {
        let ttl = match ttl {
            s if s % 86_400 == 0 => format!("{}d", s / 86_400),
            s if s % 3_600 == 0 => format!("{}h", s / 3_600),
            s => format!("{s}s"),
        };
        text.push_str(&format!(", {ttl} lease, then {}", invite.on_expiry));
    }
    text
}

async fn run_invite(args: PeerInviteArgs) -> CliResult<i32> {
    let target = Target::open(&args.common).await?;
    let Some(live) = &target.live else {
        return Err("invites need a running agent; start `layr0 agent` first".into());
    };
    let daemon = Daemon::operator(target.client.socket_path().to_path_buf());
    let call = |op: AgentOp| {
        let daemon = &daemon;
        async move {
            match daemon.call(&op).await? {
                AgentResponse::Invites { invites } => Ok(invites),
                other => Err(unexpected(&other)),
            }
        }
    };

    if args.list || args.revoke.is_some() {
        let (status, invites) = match args.revoke {
            Some(id) => ("revoked", call(AgentOp::RevokeInvite { id }).await?),
            None => ("open", call(AgentOp::ListInvites).await?),
        };
        if args.common.json {
            print_line(&json!({ "status": status, "invites": invites }).to_string())?;
        } else if invites.is_empty() {
            print_line("no open invites")?;
        } else if status == "revoked" {
            print_line(&format!("revoked {}", invites[0].id))?;
        } else {
            for invite in &invites {
                print_line(&describe_invite(invite))?;
            }
        }
        return Ok(0);
    }

    let own_did = match daemon.call(&AgentOp::Status).await? {
        AgentResponse::Status { did, .. } => did,
        other => return Err(unexpected(&other)),
    };
    let bound_did = match &args.bound_did {
        Some(peer) => Some(target.resolve(peer)?),
        None => None,
    };
    let mut warnings = Warnings::default();
    if live.peer_mode == PeerMode::Open {
        warnings.add(
            "peer_mode is \"open\", so any peer can message this agent without an invite. \
             To restrict messaging to paired peers only, set `peer_mode = \"allowlist\"` in \
             policy.toml and run `layr0 peer reload` (or pin a peer with \
             `layr0 peer add --pin <did>`)."
                .into(),
        );
    }
    let egress = load_egress_policy(&target.state_dir);
    if let Err(e) = verify_peer(&own_did, args.allow_insecure_local_did, &egress).await {
        warnings.add(format!(
            "nobody can answer the invite until this agent's DID is published with `layr0 \
             publish`: {e}"
        ));
    }
    if daemon.select_relay(args.relay.as_deref()).await?.is_none() {
        daemon.connect_relay(DEFAULT_MANAGED_RELAY_URL).await?;
    }

    let link = InviteLink::new(&own_did);
    let created = call(AgentOp::CreateInvite {
        token_sha256: token_hash(&link.token),
        ttl_secs: args.ttl,
        alias: args.alias,
        bound_did,
        peer_ttl_secs: args.peer_ttl,
        on_expiry: args.on_expiry.unwrap_or_default(),
    })
    .await?;
    let invite = created.first().ok_or("the agent created no invite")?;
    let url = link.url();
    if args.common.json {
        let mut report = serde_json::to_value(invite)?;
        report["status"] = json!("created");
        report["link"] = json!(url.as_str());
        report["warnings"] = json!(warnings.0);
        print_line(&report.to_string())?;
        return Ok(0);
    }
    if args.qr {
        let code = QrCode::encode_text(&url, QrCodeEcc::Medium)
            .map_err(|_| "this agent's DID is too long for a QR code")?;
        print_line(&render_qr(&code, std::io::stdout().is_terminal()))?;
    }
    print_line(&url)?;
    say(&describe_invite(invite));
    say(
        "The link works once and is shown only now. Whoever has it can pair with this agent, so \
         send it privately. The other side runs: layr0 peer add '<link>'",
    );
    Ok(0)
}

const QUIET_ZONE: i32 = 4;

/// Draw `code` with two modules per character cell and the quiet zone of four modules that
/// scanners need. On a terminal the colours are set to black on white, because many use a dark
/// background and some scanners refuse inverted codes.
fn render_qr(code: &QrCode, colours: bool) -> String {
    let dark = |x, y| code.get_module(x, y);
    let span = -QUIET_ZONE..code.size() + QUIET_ZONE;
    let lines: Vec<String> = span
        .clone()
        .step_by(2)
        .map(|y| {
            let cells: String = span
                .clone()
                .map(|x| match (dark(x, y), dark(x, y + 1)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                })
                .collect();
            match colours {
                true => format!("\x1b[30;107m{cells}\x1b[0m"),
                false => cells,
            }
        })
        .collect();
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCID: &str = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";

    #[test]
    fn invite_links_round_trip_in_their_shortest_form() {
        for (did, reference) in [
            (
                format!("did:webvh:{SCID}:directory.layr0.dev:agents:alice"),
                format!("{SCID}/alice"),
            ),
            (
                format!("did:webvh:{SCID}:directory.layr0.dev:dids:{SCID}"),
                SCID.to_string(),
            ),
            (
                format!("did:webvh:{SCID}:example.com:agents:alice"),
                format!("did:webvh:{SCID}:example.com:agents:alice"),
            ),
            (
                format!("did:webvh:{SCID}:localhost%3A8080"),
                format!("did:webvh:{SCID}:localhost%3A8080"),
            ),
        ] {
            let link = InviteLink::new(&did);
            let url = link.url();
            assert_eq!(
                *url,
                format!("https://layr0.dev/pair#{reference}.{}", link.token.as_str())
            );
            let parsed = InviteLink::parse(&url).unwrap();
            assert_eq!((parsed.did, parsed.token), (did, link.token));
        }
    }

    #[test]
    fn a_short_reference_cannot_name_another_host_or_path() {
        let token = "A".repeat(TOKEN_LEN);
        for reference in [
            format!("{SCID}:evil.example/alice"),
            format!("{SCID}:127.0.0.1:8080/alice"),
            format!("{SCID}/foo:bar:baz"),
            format!("{SCID}:evil.example"),
            format!("{SCID}/alice/bob"),
            format!("{SCID}/"),
            format!("webvh:{SCID}:evil.example"),
        ] {
            let link = format!("{INVITE_LINK_PREFIX}{reference}.{token}");
            assert!(InviteLink::parse(&link).is_err(), "{reference}");
        }
        let link = format!("{INVITE_LINK_PREFIX}{SCID}/alice.{token}");
        assert!(InviteLink::parse(&link).is_ok());

        // A DID that has no short form keeps its full one.
        let did = format!("did:webvh:{SCID}:directory.layr0.dev:agents:foo:bar");
        assert_eq!(compact_reference(&did), did);
        assert_eq!(
            InviteLink::parse(&InviteLink::new(&did).url()).unwrap().did,
            did
        );
    }

    #[test]
    fn damaged_links_are_refused_without_repeating_them() {
        let url = InviteLink::new(&format!("did:webvh:{SCID}:example.com")).url();
        let token = url.rsplit_once('.').unwrap().1;
        for bad in [
            url[..url.len() - 1].to_string(),
            format!("{}A", *url),
            url.replace("layr0.dev", "layr0.example"),
            url.replace("https:", "http:"),
            format!("https://layr0.dev/pair#{token}"),
            format!("https://layr0.dev/pair#did:key:z6Mk.{token}"),
            format!("https://layr0.dev/pair#.{token}"),
        ] {
            assert!(looks_like_link(&bad));
            let error = InviteLink::parse(&bad).err().expect(&bad).to_string();
            assert!(!error.contains(&token[..20]), "{error}");
        }
    }

    /// Reads the drawing back as modules and compares it with what the encoder produced for the
    /// exact link, so a wrong glyph, a lost row, or a thin margin fails.
    #[test]
    fn qr_code_shows_the_exact_link_inside_a_full_quiet_zone() {
        let did = format!("did:webvh:{SCID}:directory.layr0.dev:agents:alice");
        let url = InviteLink::new(&did).url();
        let code = QrCode::encode_text(&url, QrCodeEcc::Medium).unwrap();
        assert!(code.version().value() <= 8, "{}", code.version().value());

        let mut modules: Vec<Vec<bool>> = Vec::new();
        for line in render_qr(&code, false).lines() {
            let half = |glyphs: [char; 2]| line.chars().map(|c| glyphs.contains(&c)).collect();
            modules.push(half(['█', '▀']));
            modules.push(half(['█', '▄']));
        }
        let size = code.size();
        assert_eq!(modules.len() as i32, (size + 2 * QUIET_ZONE + 1) / 2 * 2);
        for (y, row) in modules.iter().enumerate() {
            assert_eq!(row.len() as i32, size + 2 * QUIET_ZONE);
            for (x, dark) in row.iter().enumerate() {
                let (x, y) = (x as i32 - 4, y as i32 - 4);
                let inside = (0..size).contains(&x) && (0..size).contains(&y);
                assert_eq!(*dark, inside && code.get_module(x, y), "module {x},{y}");
            }
        }

        let coloured = render_qr(&code, true);
        for (line, plain) in coloured.lines().zip(render_qr(&code, false).lines()) {
            assert_eq!(line, format!("\x1b[30;107m{plain}\x1b[0m"));
        }
    }

    #[test]
    fn a_requested_lease_must_end_in_the_future() {
        let args = |ttl, expires, on_expiry| LeaseArgs {
            ttl,
            expires,
            on_expiry,
        };
        let old = PeerLease {
            expires_at: Timestamp(50),
            on_expiry: OnExpiry::Demote,
        };
        let lease = requested_lease(&args(Some(60), None, None), None, 100).unwrap();
        assert_eq!(
            lease,
            Some(PeerLease {
                expires_at: Timestamp(160),
                on_expiry: OnExpiry::Deny
            })
        );
        let renewed = requested_lease(&args(Some(60), None, None), Some(&old), 100).unwrap();
        assert_eq!(renewed.unwrap().on_expiry, OnExpiry::Demote);
        assert!(requested_lease(&args(None, Some(Timestamp(100)), None), None, 100).is_err());
        assert!(requested_lease(&args(None, None, Some(OnExpiry::Deny)), None, 100).is_err());
        assert_eq!(
            requested_lease(&args(None, None, None), None, 100).unwrap(),
            None
        );
    }
}
