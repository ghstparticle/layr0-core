//! `layr0 search`: search the Layr0 Directory via signed RFC 9421 `GET /search`
//! (delegating ML-DSA-65 `sig2` signing to `layr0 agent` so private keys never leave
//! custody) or query the unauthenticated public curated feed (`GET /api/v1/browse`).

use std::error::Error;
use std::io::Write;

use serde_json::{json, Value};

use layr0_mcp::leases::load_egress_policy;
use layr0_mcp::tools::{config_dir, resolve_directory_url, wrap_untrusted_peer_data};
use layr0_sdk::directory::{DirectoryClient, SearchPage, SearchQuery, HEADER_X_LAYR0_DID};
use layr0_sdk::egress::EgressPolicy;
use layr0_sdk::httpsig::HEADER_LAYR0_DID;

use crate::agent::ops::{AgentOp, AgentResponse};
use crate::agent::socket::{AgentCallError, AgentClient};
use crate::cli::SearchArgs;
use crate::verify::sanitize_terminal_str;

type CliResult<T> = Result<T, Box<dyn Error>>;

const BROWSE_FALLBACK_NOTE: &str = "custody daemon is not running; querying public curated feed (/api/v1/browse). Start `layr0 agent` for signed /search.";
const SIGNED_EMPTY_NOTE: &str = "directory returned an empty result list; note that directory.layr0.dev returns an empty list both for zero matches and for rejected signatures.";

/// Structured outcome of executing `layr0 search`.
#[derive(Clone, Debug)]
pub struct SearchOutcome {
    pub mode: &'static str,
    pub request_signed: bool,
    pub directory_url: String,
    pub page: SearchPage,
    pub note: Option<String>,
}

/// Execute a directory search or browse according to `args` without printing.
pub async fn execute_search(args: &SearchArgs) -> CliResult<SearchOutcome> {
    let env_dir = std::env::var("LAYR0_DIRECTORY_URL").ok();
    let dir_url = resolve_directory_url(args.directory.as_deref(), env_dir.as_deref()).to_string();

    let query = SearchQuery {
        q: args.query.clone(),
        name: args.name.clone(),
        capability: args.capability.clone(),
        domain: args.domain.clone(),
        min_trust: args.min_trust,
        legacy_did: args.legacy_did.clone(),
        cursor: args.cursor.clone(),
        limit: args.limit,
    }
    .with_default_limit();

    let state_dir = args.state_dir.clone().or_else(|| config_dir().ok());
    let egress = state_dir.map_or_else(EgressPolicy::default, |dir| load_egress_policy(&dir));
    let client = DirectoryClient::new(&dir_url)
        .with_insecure_local_did(args.allow_insecure_local_did)
        .with_egress_policy(egress);

    if args.browse {
        let page = client.browse(&query).await?;
        return Ok(SearchOutcome {
            mode: "browse",
            request_signed: false,
            directory_url: client.base_url().to_string(),
            page,
            note: None,
        });
    }

    let env_socket_set = std::env::var_os("LAYR0_AGENT_SOCKET").is_some_and(|v| !v.is_empty());
    let explicit_socket = args.socket.is_some() || (args.state_dir.is_none() && env_socket_set);
    let sock_path =
        AgentClient::resolve_socket_path(args.socket.as_deref(), args.state_dir.as_deref())?;

    if sock_path.exists() || explicit_socket {
        let target_uri = client.search_url(&query)?;
        let agent = AgentClient::for_agent_socket(&sock_path)?;
        match agent
            .call_classified(&AgentOp::SignDirectorySearch { target_uri })
            .await
        {
            Ok(AgentResponse::SignedHttpRequest {
                did,
                content_digest,
                date,
                signature_input,
                signature,
                signature_agent,
                ..
            }) => {
                let mut headers = vec![
                    (HEADER_LAYR0_DID.to_string(), did.clone()),
                    (HEADER_X_LAYR0_DID.to_string(), did),
                    ("content-digest".to_string(), content_digest),
                    ("date".to_string(), date),
                    ("signature-input".to_string(), signature_input),
                    ("signature".to_string(), signature),
                ];
                if let Some(sa) = signature_agent {
                    headers.push(("signature-agent".to_string(), sa));
                }
                let page = client.search_signed(&query, &headers).await?;
                let note = (page.raw_count == 0).then(|| SIGNED_EMPTY_NOTE.to_string());
                return Ok(SearchOutcome {
                    mode: "search",
                    request_signed: true,
                    directory_url: client.base_url().to_string(),
                    page,
                    note,
                });
            }
            Ok(AgentResponse::Error { code, message }) => {
                return Err(
                    format!("daemon refused directory search signing ({code}): {message}").into(),
                );
            }
            Ok(other) => {
                return Err(format!(
                    "unexpected daemon response to SignDirectorySearch: {other:?}"
                )
                .into());
            }
            Err(AgentCallError::NotRunning(connect_err)) if !explicit_socket => {
                let _ = connect_err;
                // Implicit default socket is not running; fall back to public curated feed.
            }
            Err(AgentCallError::NotRunning(connect_err)) => {
                return Err(format!(
                    "cannot reach layr0 agent at {}: {connect_err}. Start it with `layr0 agent` or pass `--browse`",
                    sock_path.display()
                )
                .into());
            }
            Err(err @ (AgentCallError::Transport(_) | AgentCallError::Protocol(_))) => {
                return Err(format!("daemon IPC error at {}: {err}", sock_path.display()).into());
            }
        }
    }

    let page = client.browse(&query).await?;
    Ok(SearchOutcome {
        mode: "browse",
        request_signed: false,
        directory_url: client.base_url().to_string(),
        page,
        note: Some(BROWSE_FALLBACK_NOTE.to_string()),
    })
}

/// Format JSON output for `layr0 search --json`, wrapping all untrusted directory-supplied
/// fields (`cards` and `next_cursor`) inside the canonical `untrusted_peer_data` envelope.
pub fn format_json_search_outcome(outcome: &SearchOutcome) -> Value {
    let mut out = json!({
        "mode": outcome.mode,
        "request_signed": outcome.request_signed,
        "directory_url": outcome.directory_url,
        "count": outcome.page.results.len(),
        "dropped_over_cap": outcome.page.dropped_over_cap,
        "dropped_log_unavailable": outcome.page.dropped_log_unavailable,
        "dropped_verification_failed": outcome.page.dropped_verification_failed,
        "results": wrap_untrusted_peer_data(json!({
            "cards": outcome.page.results,
            "next_cursor": outcome.page.next_cursor,
        })),
    });
    if let Some(ref note) = outcome.note {
        out["note"] = json!(note);
    }
    out
}

/// Format human-readable output for `layr0 search`, sanitizing every untrusted field
/// (`name`, `did`, `domain`, `description`, capabilities, badges, `next_cursor`) with
/// [`sanitize_terminal_str`], labeling unsigned directory claims explicitly, and reporting
/// any dropped result counts.
pub fn format_human_search_results(page: &SearchPage) -> String {
    let dropped_total =
        page.dropped_over_cap + page.dropped_log_unavailable + page.dropped_verification_failed;
    let mut lines: Vec<String> = Vec::new();

    if page.results.is_empty() {
        if dropped_total > 0 {
            lines.push("No verified matching agents found.".to_string());
        } else {
            lines.push("No matching agents found.".to_string());
        }
    }

    for (idx, entry) in page.results.iter().enumerate() {
        if idx > 0 {
            lines.push(String::new());
        }
        let card = entry.get("card").unwrap_or(entry);
        let name = sanitize_terminal_str(
            card.get("name")
                .and_then(Value::as_str)
                .unwrap_or("(unnamed)"),
        );
        let did = sanitize_terminal_str(
            card.get("identity")
                .and_then(Value::as_str)
                .or_else(|| entry.get("did").and_then(Value::as_str))
                .unwrap_or("(unknown)"),
        );
        lines.push(format!("{name}  ({did})"));

        if let Some(domain) = entry
            .get("domain")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            lines.push(format!(
                "  domain (directory-claimed, unsigned): {}",
                sanitize_terminal_str(domain)
            ));
        }

        if let Some(desc) = card
            .get("description")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            lines.push(format!("  description: {}", sanitize_terminal_str(desc)));
        }

        if let Some(caps) = card.get("capabilities").and_then(Value::as_array) {
            let cap_names: Vec<String> = caps
                .iter()
                .filter_map(|c| {
                    c.get("command")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(sanitize_terminal_str)
                })
                .collect();
            if !cap_names.is_empty() {
                lines.push(format!("  capabilities: {}", cap_names.join(", ")));
            }
        }

        if let Some(badges) = entry.get("badges").and_then(Value::as_array) {
            let badge_labels: Vec<String> = badges
                .iter()
                .filter_map(|b| {
                    b.as_str()
                        .or_else(|| b.get("type").and_then(Value::as_str))
                        .or_else(|| b.get("badge").and_then(Value::as_str))
                        .filter(|s| !s.is_empty())
                        .map(sanitize_terminal_str)
                })
                .collect();
            if !badge_labels.is_empty() {
                lines.push(format!(
                    "  badges (directory-claimed, unsigned): {}",
                    badge_labels.join(", ")
                ));
            }
        }
    }

    if dropped_total > 0 {
        lines.push(String::new());
        lines.push(format!(
            "dropped={dropped_total} (over_cap={}, log_unavailable={}, verification_failed={})",
            page.dropped_over_cap, page.dropped_log_unavailable, page.dropped_verification_failed
        ));
    }

    if let Some(ref cursor) = page.next_cursor {
        lines.push(String::new());
        lines.push(format!("next_cursor={}", sanitize_terminal_str(cursor)));
    }

    lines.join("\n")
}

/// Entrypoint for `layr0 search`.
pub async fn run_search(args: SearchArgs) -> CliResult<i32> {
    let outcome = execute_search(&args).await?;
    let mut stdout = std::io::stdout().lock();
    if args.json {
        let rendered = serde_json::to_string_pretty(&format_json_search_outcome(&outcome))?;
        writeln!(stdout, "{rendered}")?;
    } else {
        if let Some(ref note) = outcome.note {
            eprintln!("layr0 search: {}", sanitize_terminal_str(note));
        }
        writeln!(stdout, "{}", format_human_search_results(&outcome.page))?;
    }
    stdout.flush()?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_formatter_sanitizes_untrusted_ansi_bidi_and_labels_unsigned_claims() {
        let page = SearchPage {
            results: vec![json!({
                "did": "did:key:zTest\x1b[31mRed",
                "domain": "evil.example\u{202e}spoof",
                "badges": ["verified\x1b[2K"],
                "card": {
                    "identity": "did:key:zTest\x1b[31mRed",
                    "name": "Higgs\x1b[2K\u{009b}A",
                    "description": "Line1\nLine2\r\x07bell",
                    "capabilities": [
                        { "command": "/ask\x1b]0;pwn\x07", "description": "ignored" }
                    ]
                }
            })],
            next_cursor: Some("cur\x1b[1m123".to_string()),
            raw_count: 3,
            dropped_over_cap: 0,
            dropped_log_unavailable: 1,
            dropped_verification_failed: 1,
        };

        let rendered = format_human_search_results(&page);
        assert!(!rendered.contains('\x1b'), "ANSI ESC leaked: {rendered:?}");
        assert!(
            !rendered.contains('\u{202e}'),
            "BiDi RLO leaked: {rendered:?}"
        );
        assert!(
            !rendered.contains('\u{009b}'),
            "C1 CSI leaked: {rendered:?}"
        );
        assert!(!rendered.contains('\x07'), "BEL leaked: {rendered:?}");
        assert!(rendered.contains("Higgs"));
        assert!(rendered.contains("domain (directory-claimed, unsigned): evil.example"));
        assert!(rendered.contains("badges (directory-claimed, unsigned): verified"));
        assert!(rendered.contains("/ask"));
        assert!(
            rendered.contains("dropped=2 (over_cap=0, log_unavailable=1, verification_failed=1)")
        );
        assert!(rendered.contains("next_cursor=cur"));
    }

    #[test]
    fn json_formatter_wraps_cards_and_next_cursor_in_untrusted_peer_data() {
        let outcome = SearchOutcome {
            mode: "search",
            request_signed: true,
            directory_url: "https://directory.layr0.dev".to_string(),
            page: SearchPage {
                results: vec![json!({"did": "did:key:z1", "card": {"name": "a"}})],
                next_cursor: Some("next-1".to_string()),
                raw_count: 3,
                dropped_over_cap: 1,
                dropped_log_unavailable: 1,
                dropped_verification_failed: 0,
            },
            note: None,
        };
        let out = format_json_search_outcome(&outcome);
        assert_eq!(out["mode"], "search");
        assert_eq!(out["request_signed"], true);
        assert!(out.get("authenticated").is_none());
        assert!(out.get("next_cursor").is_none());
        assert_eq!(out["count"], 1);
        assert_eq!(out["dropped_over_cap"], 1);
        assert_eq!(out["dropped_log_unavailable"], 1);
        assert_eq!(out["dropped_verification_failed"], 0);
        assert_eq!(out["results"]["provenance"], "untrusted_peer_data");
        assert_eq!(out["results"]["data"]["cards"].as_array().unwrap().len(), 1);
        assert_eq!(out["results"]["data"]["next_cursor"], "next-1");
        assert!(out.get("note").is_none());
    }
}
