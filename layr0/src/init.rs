//! `layr0 init` — initialize a PQC v2 identity + `did:webvh` log + default `policy.toml` (U14 / U17 / R19).
//!
//! Defaults to directory-hosted DID logs (`directory.layr0.dev`, path `agents/<name>`) per U17,
//! with `--host <domain>` for self-hosting. Always acquires `<state_dir>/lock` first so `init`
//! cannot overwrite an identity under a running `layr0 agent` daemon.

use std::path::PathBuf;

use serde_json::json;

use layr0_sdk::webvh::SCID_PLACEHOLDER;

use crate::agent::policy::PolicyConfig;
use crate::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};

/// Default directory host for hosted `did:webvh` logs (U17).
pub const DEFAULT_DIRECTORY_HOST: &str = "directory.layr0.dev";

#[derive(Clone, Debug)]
pub struct InitArgs {
    pub state_dir: Option<PathBuf>,
    pub name: Option<String>,
    pub host: Option<String>,
    pub directory: Option<String>,
    pub scid_path: bool,
    pub path: Option<String>,
    pub multimail: Option<String>,
    pub with_legacy_ed25519: bool,
    pub accept_weak_custody: bool,
    pub force: bool,
    pub json: bool,
}

#[derive(Clone, Debug)]
pub struct InitResult {
    pub did: String,
    pub kid: String,
    pub legacy_did: Option<String>,
    pub custody_level: String,
    pub state_dir: PathBuf,
    pub did_jsonl_path: PathBuf,
    pub policy_path: PathBuf,
    pub multimail_bound: Option<String>,
}

pub fn run_init(args: InitArgs) -> Result<InitResult, String> {
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => CustodyIdentity::default_state_dir().map_err(|e| e.to_string())?,
    };

    // Exclusive flock on `<state_dir>/lock`: refuses to run if a daemon holds the lock!
    let lock = StateDirLock::acquire(&state_dir).map_err(|e| e.to_string())?;

    let (host, path_segments) = resolve_init_host_and_path(
        args.name.as_deref(),
        args.host.as_deref(),
        args.directory.as_deref(),
        args.path.as_deref(),
        args.scid_path,
    )?;

    let init_opts = InitIdentityOptions {
        host,
        path_segments,
        with_legacy_ed25519: args.with_legacy_ed25519,
        accept_weak_custody: args.accept_weak_custody,
        force: args.force,
        allowed_client_uids: Vec::new(),
    };

    let identity =
        CustodyIdentity::create_and_persist(&lock, &init_opts).map_err(|e| e.to_string())?;

    // Write default policy.toml (binding `bound_from` and `allowed_mailboxes` if `--multimail` was supplied).
    let mut policy = PolicyConfig::default();
    if let Some(ref addr) = args.multimail {
        policy.bound_from = Some(addr.clone());
        policy.allowed_mailboxes = vec![addr.clone()];
    }
    policy.write_default_if_missing(&state_dir)?;

    let res = InitResult {
        did: identity.did().to_string(),
        kid: identity.key_id().to_base58(),
        legacy_did: identity.legacy_did(),
        custody_level: identity.custody_level().to_string(),
        did_jsonl_path: state_dir.join("did.jsonl"),
        policy_path: state_dir.join("policy.toml"),
        state_dir,
        multimail_bound: args.multimail,
    };

    if args.json {
        let out = json!({
            "did": res.did,
            "kid": res.kid,
            "legacy_did": res.legacy_did,
            "custody": res.custody_level,
            "state_dir": res.state_dir.display().to_string(),
            "did_jsonl": res.did_jsonl_path.display().to_string(),
            "policy_toml": res.policy_path.display().to_string(),
            "multimail_bound": res.multimail_bound,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        eprintln!("Initialized Layr0 PQC v2 identity");
        eprintln!("  DID:       {}", res.did);
        eprintln!("  KID:       {}", res.kid);
        if let Some(ref legacy) = res.legacy_did {
            eprintln!("  Legacy:    {legacy}");
        }
        eprintln!("  Custody:   custody={}", res.custody_level);
        eprintln!("  State dir: {}", res.state_dir.display());
        eprintln!("  DID log:   {}", res.did_jsonl_path.display());
        eprintln!("  Policy:    {}", res.policy_path.display());
        if let Some(ref mm) = res.multimail_bound {
            eprintln!("  MultiMail: bound pol.from = {mm} in policy.toml");
        }
    }

    Ok(res)
}

/// Resolve `(host, path_segments)` for `layr0 init`, supporting both legacy `/agents/<name>`
/// and content-addressed anti-squatting `/dids/{SCID}` identities.
pub fn resolve_init_host_and_path(
    name: Option<&str>,
    host: Option<&str>,
    directory: Option<&str>,
    path: Option<&str>,
    scid_path: bool,
) -> Result<(String, Vec<String>), String> {
    if host.is_some() && directory.is_some() {
        return Err("--directory cannot be combined with --host".to_string());
    }
    if scid_path && path.is_some() {
        return Err("--scid-path cannot be combined with --path".to_string());
    }
    if scid_path && name.is_some() {
        return Err("--scid-path cannot be combined with --name".to_string());
    }

    let directory_host = match directory {
        Some(raw) => Some(parse_directory_host(raw)?),
        None => None,
    };
    let normalized_host = match host {
        Some(raw) => Some(normalize_did_webvh_host(raw)?),
        None => None,
    };

    if scid_path {
        let resolved_host = directory_host
            .or(normalized_host)
            .unwrap_or_else(|| DEFAULT_DIRECTORY_HOST.to_string());
        return Ok((
            resolved_host,
            vec!["dids".to_string(), SCID_PLACEHOLDER.to_string()],
        ));
    }

    if let Some(dir_host) = directory_host {
        let segs = if let Some(custom_path) = path {
            split_path_segments(custom_path)
        } else if let Some(explicit_name) = name {
            vec!["agents".to_string(), sanitize_agent_slug(explicit_name)]
        } else {
            vec!["dids".to_string(), SCID_PLACEHOLDER.to_string()]
        };
        return Ok((dir_host, segs));
    }

    match (normalized_host, path) {
        (Some(custom_host), Some(custom_path)) => {
            Ok((custom_host, split_path_segments(custom_path)))
        }
        (Some(custom_host), None) => Ok((custom_host, Vec::new())),
        (None, Some(custom_path)) => Ok((
            DEFAULT_DIRECTORY_HOST.to_string(),
            split_path_segments(custom_path),
        )),
        (None, None) => Ok((
            DEFAULT_DIRECTORY_HOST.to_string(),
            vec![
                "agents".to_string(),
                sanitize_agent_slug(name.unwrap_or("agent")),
            ],
        )),
    }
}

/// Normalize a `--host` value for `did:webvh` v1.0, percent-encoding `host:port` as
/// `host%3Aport` and rejecting invalid characters or credentials.
fn normalize_did_webvh_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return Err(format!("invalid --host '{raw}'"));
    }
    if let Some((host_part, port_part)) = trimmed.split_once(':') {
        if host_part.is_empty() || port_part.contains(':') {
            return Err(format!("invalid --host '{raw}'"));
        }
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("invalid port in --host '{raw}'"))?;
        if port == 0 {
            return Err(format!("invalid port 0 in --host '{raw}'"));
        }
        return Ok(format!("{}%3A{port}", host_part.to_ascii_lowercase()));
    }
    Ok(trimmed.to_ascii_lowercase().replace("%3a", "%3A"))
}

fn split_path_segments(custom_path: &str) -> Vec<String> {
    custom_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_directory_host(raw: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|e| format!("invalid --directory URL '{raw}': {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("--directory URL must not contain embedded credentials".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("--directory URL must not contain query or fragment components".to_string());
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err(format!(
            "--directory URL '{raw}' must be an origin without a base path (use --path for custom paths)"
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| format!("--directory URL '{raw}' missing host"))?
        .to_ascii_lowercase();
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");
    let allow_insecure =
        layr0_sdk::env_migration::resolve_allow_insecure().map_err(|e| e.to_string())?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback || allow_insecure => {}
        "http" => {
            return Err(format!(
                "refusing plaintext http:// --directory URL '{raw}' for non-loopback host '{host}'"
            ));
        }
        other => {
            return Err(format!(
                "unsupported --directory scheme '{other}' (expected https://)"
            ));
        }
    }
    match url.port() {
        Some(port) => Ok(format!("{host}%3A{port}")),
        None => Ok(host),
    }
}

fn sanitize_agent_slug(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "agent".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_init_host_and_path_preserves_defaults_and_supports_scid_paths() {
        // Default (no flags): directory.layr0.dev / agents/agent
        assert_eq!(
            resolve_init_host_and_path(None, None, None, None, false).unwrap(),
            (
                DEFAULT_DIRECTORY_HOST.to_string(),
                vec!["agents".to_string(), "agent".to_string()]
            )
        );
        // --name alice: directory.layr0.dev / agents/alice
        assert_eq!(
            resolve_init_host_and_path(Some("Alice"), None, None, None, false).unwrap(),
            (
                DEFAULT_DIRECTORY_HOST.to_string(),
                vec!["agents".to_string(), "alice".to_string()]
            )
        );
        // --host example.test: self-hosted root
        assert_eq!(
            resolve_init_host_and_path(None, Some("example.test"), None, None, false).unwrap(),
            ("example.test".to_string(), Vec::new())
        );
        // --scid-path alone: directory.layr0.dev / dids/{SCID}
        assert_eq!(
            resolve_init_host_and_path(None, None, None, None, true).unwrap(),
            (
                DEFAULT_DIRECTORY_HOST.to_string(),
                vec!["dids".to_string(), SCID_PLACEHOLDER.to_string()]
            )
        );
        // --directory without --name: content-addressed dids/{SCID}
        assert_eq!(
            resolve_init_host_and_path(
                None,
                None,
                Some("https://directory.layr0.dev"),
                None,
                false
            )
            .unwrap(),
            (
                "directory.layr0.dev".to_string(),
                vec!["dids".to_string(), SCID_PLACEHOLDER.to_string()]
            )
        );
        // --directory with --scid-path (no --name): content-addressed dids/{SCID}
        assert_eq!(
            resolve_init_host_and_path(None, None, Some("https://directory.layr0.dev"), None, true)
                .unwrap(),
            (
                "directory.layr0.dev".to_string(),
                vec!["dids".to_string(), SCID_PLACEHOLDER.to_string()]
            )
        );
        // --scid-path --host h.example:8443 percent-encodes port as %3A per did:webvh v1.0
        assert_eq!(
            resolve_init_host_and_path(None, Some("h.example:8443"), None, None, true).unwrap(),
            (
                "h.example%3A8443".to_string(),
                vec!["dids".to_string(), SCID_PLACEHOLDER.to_string()]
            )
        );
        // --directory with --name alice: agents/alice
        assert_eq!(
            resolve_init_host_and_path(
                Some("alice"),
                None,
                Some("https://directory.layr0.dev"),
                None,
                false
            )
            .unwrap(),
            (
                "directory.layr0.dev".to_string(),
                vec!["agents".to_string(), "alice".to_string()]
            )
        );
        // Conflicts rejected (including --scid-path + --name)
        assert!(resolve_init_host_and_path(
            None,
            Some("a.example"),
            Some("https://b.example"),
            None,
            false
        )
        .is_err());
        assert!(resolve_init_host_and_path(None, None, None, Some("custom/path"), true).is_err());
        assert!(resolve_init_host_and_path(
            Some("alice"),
            None,
            Some("https://directory.layr0.dev"),
            None,
            true
        )
        .is_err());
        assert!(resolve_init_host_and_path(Some("alice"), None, None, None, true).is_err());
        assert!(resolve_init_host_and_path(
            None,
            None,
            Some("http://directory.layr0.dev"),
            None,
            true
        )
        .is_err());
    }
}
