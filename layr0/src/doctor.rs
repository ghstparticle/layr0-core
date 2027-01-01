//! `layr0 doctor`: find out why messaging does not work, and what to do about it.
//!
//! Inspired by `tincan doctor` in Matt Van Horn's
//! [`mvanhorn/agent-tincan`](https://github.com/mvanhorn/agent-tincan).

use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::prelude::*;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use layr0_mcp::leases::load_egress_policy;
use layr0_mcp::tools::resolve_directory_url;
use layr0_sdk::directory::DirectoryClient;
use layr0_sdk::egress::EgressPolicy;
use layr0_sdk::error::SdkError;
use layr0_sdk::peer_did::ValidatedPeerDid;
use layr0_sdk::webvh::fetch_active_did_log_with_egress;
use layr0_sdk::WakeMode;

use crate::agent::ops::{AgentOp, AgentResponse};
use crate::agent::relay_http::{
    normalize_relay_origin, DaemonRelayClient, DEFAULT_MANAGED_RELAY_URL,
};
use crate::agent::socket::AgentClient;
use crate::cli::DoctorArgs;
use crate::custody::lifecycle::staged_change;
use crate::custody::linux::verify_key_file_permissions;
use crate::custody::CustodyIdentity;
use crate::verify::sanitize_terminal_str;

const DAEMON_TIMEOUT: Duration = Duration::from_secs(5);
/// The public directory removes cards that have not been refreshed for this long.
const CARD_MAX_AGE_DAYS: i64 = 7;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    Warn,
    Fail,
    Skip,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skip => "skip",
        }
    }
}

struct Check {
    name: &'static str,
    status: Status,
    detail: String,
    remediation: Option<String>,
}

impl Check {
    fn new(name: &'static str, status: Status, detail: impl Into<String>, fix: &str) -> Self {
        Self {
            name,
            status,
            detail: detail.into(),
            remediation: (!fix.is_empty()).then(|| fix.to_string()),
        }
    }

    fn ok(name: &'static str, detail: impl Into<String>) -> Self {
        Self::new(name, Status::Ok, detail, "")
    }
}

/// The agent's own DID and base64 public keys.
struct OwnKeys {
    did: String,
    x25519: String,
    mldsa65: String,
    mlkem768: Option<String>,
}

/// Run every check and print the report. Exit code 1 if any check failed; warnings do not count.
pub async fn run_doctor(args: DoctorArgs) -> Result<i32, Box<dyn Error>> {
    let state_dir = match &args.state_dir {
        Some(dir) => dir.clone(),
        None => CustodyIdentity::default_state_dir()?,
    };
    let socket =
        AgentClient::resolve_socket_path(args.socket.as_deref(), args.state_dir.as_deref())?;

    let on_disk = CustodyIdentity::read_public_record(&state_dir).map(|r| OwnKeys {
        did: r.did,
        x25519: r.x25519_pub_b64,
        mldsa65: r.mldsa65_pub_b64,
        mlkem768: r.mlkem768_pub_b64,
    });
    let (daemon_check, running, daemon_relay) = check_daemon(&socket, on_disk.as_ref().ok()).await;
    let mut checks = vec![
        check_identity(
            &state_dir,
            on_disk.as_ref().map_err(|e| e.to_string()),
            running.is_some(),
        ),
        daemon_check,
    ];
    let own = running.or(on_disk.ok());

    let egress = load_egress_policy(&state_dir);
    let (published, relay, (card, wake_mode)) = tokio::join!(
        check_published_keys(own.as_ref(), args.allow_insecure_local_did, &egress),
        check_relay(&args, daemon_relay.as_deref(), &egress),
        check_card(own.as_ref(), &args, &egress),
    );
    checks.extend([published, relay, card, check_mcp_binary()]);

    let healthy = checks.iter().all(|c| c.status != Status::Fail);
    if args.json {
        let checks: Vec<Value> = checks
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "status": c.status.as_str(),
                    "detail": c.detail,
                    "remediation": c.remediation,
                })
            })
            .collect();
        let report = json!({
            "healthy": healthy,
            "did": own.map(|o| o.did),
            "wake_mode": wake_mode.map(|mode| mode.to_string()),
            "checks": checks,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for c in &checks {
            println!(
                "{:<5} {:<15} {}",
                c.status.as_str(),
                c.name,
                sanitize_terminal_str(&c.detail)
            );
            if let Some(fix) = &c.remediation {
                println!("      fix: {}", sanitize_terminal_str(fix));
            }
        }
        println!("{}", if healthy { "healthy" } else { "not healthy" });
        println!(
            "Tip: pair with another agent via `layr0 peer invite` (link) or `layr0 peer invite --qr` (QR code), then `layr0 peer add '<link>'` on the receiving agent."
        );
        println!(
            "Tip: file an opt-in, locally scrubbed, sealed-pq-v1 bug report with `layr0 report-bug --dry-run` (or `layr0 report-bug`)."
        );
    }
    Ok(if healthy { 0 } else { 1 })
}

/// Collect a strictly sanitized `layr0 doctor` health subset for `layr0 report-bug --include-doctor`.
///
/// Emits ONLY enum statuses, booleans, and wire version integers — NEVER filesystem paths,
/// sockets, tokens, keys, DIDs, or hostnames.
///
/// When `offline_dry_run` is `true`, performs ZERO daemon socket connections and ZERO HTTP /
/// directory / relay network calls, inspecting only local static files and `PATH`.
pub(crate) async fn collect_sanitized_doctor_diagnostics(
    explicit_state_dir: Option<&Path>,
    explicit_socket: Option<&Path>,
    explicit_relay: Option<&str>,
    allow_insecure_local_did: bool,
    offline_dry_run: bool,
) -> Result<Value, Box<dyn Error>> {
    let state_dir = match explicit_state_dir {
        Some(dir) => dir.to_path_buf(),
        None => CustodyIdentity::default_state_dir()?,
    };

    let on_disk_record = CustodyIdentity::read_public_record(&state_dir);
    let on_disk = on_disk_record.as_ref().ok().map(|r| OwnKeys {
        did: r.did.clone(),
        x25519: r.x25519_pub_b64.clone(),
        mldsa65: r.mldsa65_pub_b64.clone(),
        mlkem768: r.mlkem768_pub_b64.clone(),
    });

    if offline_dry_run {
        let identity_check = check_identity(
            &state_dir,
            on_disk
                .as_ref()
                .ok_or_else(|| "missing identity".to_string()),
            false,
        );
        let mcp_binary = check_mcp_binary();
        let healthy = [&identity_check, &mcp_binary]
            .iter()
            .all(|c| c.status != Status::Fail);
        let custody = on_disk_record
            .as_ref()
            .ok()
            .map(|r| r.custody_level.as_str().to_string());
        let wire_versions = on_disk_record
            .as_ref()
            .ok()
            .map(|r| r.wire_versions.clone())
            .unwrap_or_default();

        return Ok(json!({
            "dry_run_offline": true,
            "healthy": healthy,
            "daemon_running": Value::Null,
            "custody": custody,
            "require_pq": Value::Null,
            "wire_versions": wire_versions,
            "relay_connected": Value::Null,
            "checks": {
                "identity": identity_check.status.as_str(),
                "daemon": Status::Skip.as_str(),
                "published_keys": Status::Skip.as_str(),
                "relay": Status::Skip.as_str(),
                "directory_card": Status::Skip.as_str(),
                "mcp_binary": mcp_binary.status.as_str(),
            }
        }));
    }

    let socket = AgentClient::resolve_socket_path(explicit_socket, explicit_state_dir)?;
    let client = AgentClient::for_agent_socket(&socket)?;
    let answer = tokio::time::timeout(DAEMON_TIMEOUT, client.call(&AgentOp::Status)).await;

    let (daemon_check, running, daemon_relay, daemon_running, custody, require_pq, wire_versions) =
        match answer {
            Ok(Ok(AgentResponse::Status {
                did,
                x25519_pub_b64,
                mldsa65_pub_b64,
                mlkem768_pub_b64,
                custody_level,
                require_pq,
                wire_versions,
                relay_url,
                ..
            })) => {
                if on_disk.as_ref().is_some_and(|own| own.did != did) {
                    (
                        Check::new("daemon", Status::Fail, "identity mismatch", ""),
                        None,
                        None,
                        true,
                        Some(custody_level.as_str().to_string()),
                        Some(require_pq),
                        wire_versions,
                    )
                } else {
                    let own = OwnKeys {
                        did,
                        x25519: x25519_pub_b64,
                        mldsa65: mldsa65_pub_b64,
                        mlkem768: Some(mlkem768_pub_b64).filter(|k| !k.is_empty()),
                    };
                    (
                        Check::ok("daemon", "running"),
                        Some(own),
                        relay_url,
                        true,
                        Some(custody_level.as_str().to_string()),
                        Some(require_pq),
                        wire_versions,
                    )
                }
            }
            _ => (
                Check::new("daemon", Status::Fail, "unavailable", ""),
                None,
                None,
                false,
                on_disk_record
                    .as_ref()
                    .ok()
                    .map(|r| r.custody_level.as_str().to_string()),
                None,
                on_disk_record
                    .as_ref()
                    .ok()
                    .map(|r| r.wire_versions.clone())
                    .unwrap_or_default(),
            ),
        };
    let relay_connected = daemon_relay.is_some();

    let identity_check = check_identity(
        &state_dir,
        on_disk
            .as_ref()
            .ok_or_else(|| "missing identity".to_string()),
        running.is_some(),
    );
    let own = running.or(on_disk);

    let probe_args = DoctorArgs {
        relay: explicit_relay.map(str::to_string),
        directory: None,
        socket: explicit_socket.map(Path::to_path_buf),
        state_dir: explicit_state_dir.map(Path::to_path_buf),
        allow_insecure_local_relay: false,
        allow_insecure_local_did,
        json: true,
    };
    let egress = load_egress_policy(&state_dir);
    let (published, relay, (card, _wake_mode)) = tokio::join!(
        check_published_keys(own.as_ref(), allow_insecure_local_did, &egress),
        check_relay(&probe_args, daemon_relay.as_deref(), &egress),
        check_card(own.as_ref(), &probe_args, &egress),
    );
    let mcp_binary = check_mcp_binary();
    let healthy = [
        &identity_check,
        &daemon_check,
        &published,
        &relay,
        &card,
        &mcp_binary,
    ]
    .iter()
    .all(|c| c.status != Status::Fail);

    Ok(json!({
        "healthy": healthy,
        "daemon_running": daemon_running,
        "custody": custody,
        "require_pq": require_pq,
        "wire_versions": wire_versions,
        "relay_connected": relay_connected,
        "checks": {
            "identity": identity_check.status.as_str(),
            "daemon": daemon_check.status.as_str(),
            "published_keys": published.status.as_str(),
            "relay": relay.status.as_str(),
            "directory_card": card.status.as_str(),
            "mcp_binary": mcp_binary.status.as_str(),
        }
    }))
}

fn check_identity(
    state_dir: &Path,
    record: Result<&OwnKeys, String>,
    daemon_running: bool,
) -> Check {
    const NAME: &str = "identity";
    let own = match record {
        Ok(own) => own,
        // With dedicated-UID custody the files belong to another user.
        Err(e) if daemon_running => {
            return Check::new(
                NAME,
                Status::Warn,
                format!("cannot read identity files, but the daemon is running: {e}"),
                "expected if the daemon runs as another user; otherwise pass its --state-dir",
            );
        }
        Err(e) => {
            return Check::new(
                NAME,
                Status::Fail,
                e,
                "run `layr0 init`, or pass the right --state-dir",
            );
        }
    };
    // Absent when the keys live in the macOS Keychain.
    let key_file = state_dir.join("keys.cbor");
    if key_file.exists() {
        if let Err(e) = verify_key_file_permissions(&key_file) {
            return Check::new(
                NAME,
                Status::Fail,
                e.to_string(),
                &format!("chmod 600 {}", key_file.display()),
            );
        }
    }
    if others_can_write(state_dir) {
        return Check::new(
            NAME,
            Status::Fail,
            format!("{} is writable by other users", state_dir.display()),
            &format!("chmod go-w {}", state_dir.display()),
        );
    }
    if CustodyIdentity::read_public_record(state_dir).is_ok_and(|r| r.revoked) {
        return Check::new(
            NAME,
            Status::Fail,
            format!("{} has been revoked and can never be used again", own.did),
            "create another identity with `layr0 init` in a new --state-dir",
        );
    }
    match staged_change(state_dir) {
        Ok(None) => Check::ok(NAME, format!("{} in {}", own.did, state_dir.display())),
        Ok(Some(staged)) => Check::new(
            NAME,
            Status::Warn,
            format!(
                "`layr0 {}` was started and not finished",
                staged.kind.as_str()
            ),
            &format!("run `layr0 {}` again", staged.kind.as_str()),
        ),
        Err(e) => Check::new(
            NAME,
            Status::Fail,
            format!("the staged identity change cannot be read: {e}"),
            "check the permissions of <state_dir>/pending",
        ),
    }
}

#[cfg(unix)]
fn others_can_write(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(dir).is_ok_and(|m| m.permissions().mode() & 0o022 != 0)
}

#[cfg(not(unix))]
fn others_can_write(_dir: &Path) -> bool {
    false
}

/// Returns the check, the keys the daemon reports, and its relay.
async fn check_daemon(
    socket: &Path,
    on_disk: Option<&OwnKeys>,
) -> (Check, Option<OwnKeys>, Option<String>) {
    const NAME: &str = "daemon";
    let fail =
        |detail: String, fix: &str| (Check::new(NAME, Status::Fail, detail, fix), None, None);
    let client = match AgentClient::for_agent_socket(socket) {
        Ok(client) => client,
        Err(e) => return fail(e, "correct the IPC token setting"),
    };
    let answer = tokio::time::timeout(DAEMON_TIMEOUT, client.call(&AgentOp::Status)).await;
    match answer {
        Ok(Ok(AgentResponse::Status {
            did,
            x25519_pub_b64,
            mldsa65_pub_b64,
            mlkem768_pub_b64,
            relay_url,
            ..
        })) => {
            if on_disk.is_some_and(|own| own.did != did) {
                return fail(
                    format!("{} serves another identity: {did}", socket.display()),
                    "restart `layr0 agent`, or pass the matching --state-dir and --socket",
                );
            }
            let own = OwnKeys {
                did,
                x25519: x25519_pub_b64,
                mldsa65: mldsa65_pub_b64,
                mlkem768: Some(mlkem768_pub_b64).filter(|k| !k.is_empty()),
            };
            let check = Check::ok(NAME, format!("answering on {}", socket.display()));
            (check, Some(own), relay_url)
        }
        Ok(Ok(AgentResponse::Error { code, message })) => fail(
            format!("daemon refused the request ({code}): {message}"),
            "run as a user listed in the daemon's allowed_uids",
        ),
        Ok(Ok(_)) => fail(
            "daemon sent an unexpected answer".to_string(),
            "use the same layr0 version for the daemon and this command",
        ),
        Ok(Err(e)) => fail(
            format!("no daemon at {}: {e}", socket.display()),
            "start it with `layr0 agent`",
        ),
        Err(_) => fail(
            format!("daemon at {} did not answer", socket.display()),
            "restart `layr0 agent`",
        ),
    }
}

/// Peers resolve this agent through its live log, so it must serve the keys the daemon holds.
async fn check_published_keys(
    own: Option<&OwnKeys>,
    allow_insecure_local_did: bool,
    egress: &EgressPolicy,
) -> Check {
    const NAME: &str = "published-keys";
    const PUBLISH: &str = "run `layr0 publish`";
    let Some(own) = own else {
        return Check::new(NAME, Status::Skip, "no identity to look up", "");
    };
    let peer = match ValidatedPeerDid::parse(&own.did) {
        Ok(peer) => peer,
        Err(e) => return Check::new(NAME, Status::Fail, e.to_string(), "run `layr0 init`"),
    };
    let log = match fetch_active_did_log_with_egress(&peer, allow_insecure_local_did, egress).await
    {
        Ok(log) => log,
        Err(e) => {
            return Check::new(
                NAME,
                Status::Fail,
                e.to_string(),
                "run `layr0 publish`, and check that the DID's host is reachable",
            );
        }
    };
    let holds = |b64: &str, active: Vec<&[u8]>| {
        BASE64_STANDARD
            .decode(b64)
            .is_ok_and(|key| active.contains(&key.as_slice()))
    };
    let (x25519, mldsa65, mlkem768) = (
        log.current_x25519_keys(),
        log.current_mldsa65_keys(),
        log.current_mlkem768_keys(),
    );
    let mut stale = Vec::new();
    if !holds(&own.x25519, x25519.iter().map(|k| &k[..]).collect()) {
        stale.push("X25519");
    }
    if !holds(
        &own.mldsa65,
        mldsa65.iter().map(|k| &k.as_bytes()[..]).collect(),
    ) {
        stale.push("ML-DSA-65");
    }
    if let Some(key) = &own.mlkem768 {
        if !holds(key, mlkem768.iter().map(|k| &k[..]).collect()) {
            stale.push("ML-KEM-768");
        }
    }
    if stale.is_empty() {
        Check::ok(NAME, "live did.jsonl matches the local keys")
    } else {
        let detail = format!("live did.jsonl lacks the local {} key", stale.join(" and "));
        Check::new(NAME, Status::Fail, detail, PUBLISH)
    }
}

async fn check_relay(
    args: &DoctorArgs,
    daemon_relay: Option<&str>,
    egress: &EgressPolicy,
) -> Check {
    const NAME: &str = "relay";
    let url = args
        .relay
        .as_deref()
        .or(daemon_relay)
        .unwrap_or(DEFAULT_MANAGED_RELAY_URL);
    if let Err(e) = DaemonRelayClient::connect(url, args.allow_insecure_local_relay, egress).await {
        return Check::new(
            NAME,
            Status::Fail,
            format!("{url}/health: {e}"),
            "check the network and the relay URL",
        );
    }
    if daemon_relay.map(str::to_string) == normalize_relay_origin(url).ok() {
        Check::ok(NAME, format!("{url} is up and the daemon uses it"))
    } else {
        Check::new(
            NAME,
            Status::Warn,
            format!("{url} is up, but the daemon is not connected to it"),
            &format!("start the daemon with `layr0 agent --relay-url {url}`"),
        )
    }
}

/// Returns the check, and the wake mode that the published card advertises to senders.
async fn check_card(
    own: Option<&OwnKeys>,
    args: &DoctorArgs,
    egress: &EgressPolicy,
) -> (Check, Option<WakeMode>) {
    const NAME: &str = "directory-card";
    let Some(own) = own else {
        let skipped = Check::new(NAME, Status::Skip, "no identity to look up", "");
        return (skipped, None);
    };
    let env = std::env::var("LAYR0_DIRECTORY_URL").ok();
    let url = resolve_directory_url(args.directory.as_deref(), env.as_deref());
    let register =
        format!("sign a card with `layr0 card` and POST it to {url}/cards through `layr0 proxy`");
    let client = DirectoryClient::new(url)
        .with_insecure_local_did(args.allow_insecure_local_did)
        .with_egress_policy(egress.clone());
    let entry = client.get_card(&own.did).await;
    let wake_mode = entry
        .as_ref()
        .ok()
        .and_then(DirectoryClient::card_wake_mode);
    let check = match entry {
        Ok(entry) => match card_age_days(&entry) {
            Some(days) if days >= CARD_MAX_AGE_DAYS => Check::new(
                NAME,
                Status::Warn,
                format!("card at {url} was last refreshed {days} days ago"),
                &register,
            ),
            _ => {
                let wakes = wake_mode.map_or(String::new(), |m| format!(", wake mode {m}"));
                Check::ok(NAME, format!("card at {url} verifies{wakes}"))
            }
        },
        Err(SdkError::DaemonError(e)) if e.starts_with("directory get_card returned 404") => Check::new(
            NAME,
            Status::Warn,
            format!("no card at {url}: never registered, or removed after {CARD_MAX_AGE_DAYS} days without a refresh"),
            &register,
        ),
        Err(e) => Check::new(
            NAME,
            Status::Fail,
            format!("card lookup at {url} failed: {e}"),
            "check the network and the directory URL; if the card does not verify, register it again",
        ),
    };
    (check, wake_mode)
}

/// Age by the directory's own timestamp, for directories that publish one. The public directory
/// does not; there, a card that is present was refreshed recently enough.
fn card_age_days(entry: &Value) -> Option<i64> {
    let seen = ["last_seen", "updated_at", "registered_at"]
        .iter()
        .find_map(|field| entry.get(field).filter(|v| !v.is_null()))?;
    let seen = match seen {
        Value::String(s) => DateTime::parse_from_rfc3339(s).ok()?.with_timezone(&Utc),
        // Seconds or milliseconds since the epoch.
        other => match other.as_i64()? {
            ms if ms > 100_000_000_000 => DateTime::from_timestamp_millis(ms)?,
            secs => DateTime::from_timestamp(secs, 0)?,
        },
    };
    Some((Utc::now() - seen).num_days())
}

/// MCP client configurations start the server as `layr0 mcp`, so `layr0` must be on `PATH`.
fn check_mcp_binary() -> Check {
    const NAME: &str = "mcp-binary";
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = std::env::split_paths(&path)
        .map(|dir| dir.join(format!("layr0{}", std::env::consts::EXE_SUFFIX)))
        .find(|p| is_executable(p));
    match found {
        Some(p) => Check::ok(NAME, format!("`layr0 mcp` runs {}", p.display())),
        None => {
            let this = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("layr0"));
            Check::new(
                NAME,
                Status::Warn,
                "layr0 is not on PATH, so MCP clients cannot start `layr0 mcp` by name",
                &format!(
                    "add it to PATH, or use {} in the MCP client configuration",
                    this.display()
                ),
            )
        }
    }
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_age_reads_every_timestamp_form() {
        let ten_days_ago = Utc::now() - chrono::Duration::days(10);
        for seen in [
            json!(ten_days_ago.to_rfc3339()),
            json!(ten_days_ago.timestamp()),
            json!(ten_days_ago.timestamp_millis()),
        ] {
            assert_eq!(card_age_days(&json!({ "last_seen": seen })), Some(10));
        }
        assert_eq!(card_age_days(&json!({ "card": {} })), None);
    }
}
