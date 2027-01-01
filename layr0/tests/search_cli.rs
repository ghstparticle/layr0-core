//! End-to-end integration tests for `AgentOp::SignDirectorySearch` custody scoping
//! and the `layr0 search` CLI (`--browse`, signed `/search`, filtering, fallback,
//! `--json` provenance wrapping, `did:webvh` card verification, and F1–F8 guarantees).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use layr0::agent::ops::{AgentOp, AgentResponse};
use layr0::agent::socket::AgentClient;
use layr0::agent::{AgentDaemon, AgentDaemonConfig};
use layr0::cli::SearchArgs;
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};
use layr0::search::{execute_search, format_json_search_outcome};
use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::httpsig::{
    parse_signature_input, verify_http_request, HttpRequestComponents, HEADER_LAYR0_DID,
};
use layr0_sdk::identity_v2::IdentityV2;
use layr0_sdk::webvh::PreRotatedUpdateKey;
use layr0_sdk::{AgentCard, Capability};

#[derive(Clone, Default)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
}

/// Filtering mock directory + `did.jsonl` server.
///
/// Serves static `did.jsonl` logs from `static_routes` and dynamically filters
/// `catalog` on `GET /search` and `GET /api/v1/browse` using `q`, `name`,
/// `capability`, `domain`, and `limit` (matching live directory behavior — F1).
#[derive(Clone, Default)]
struct MockDirectory {
    addr: String,
    static_routes: Arc<Mutex<HashMap<String, (u16, String)>>>,
    catalog: Arc<Mutex<Vec<Value>>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl MockDirectory {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = Self {
            addr: listener.local_addr().unwrap().to_string(),
            ..Self::default()
        };
        let server = mock.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(&mut stream);
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path_and_query = parts.next().unwrap_or_default().to_string();
                let mut headers = HashMap::new();
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 2 {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                    line.clear();
                }
                server.requests.lock().unwrap().push(RecordedRequest {
                    method,
                    path: path_and_query.clone(),
                    headers,
                });

                let parsed = reqwest::Url::parse(&format!("http://127.0.0.1{path_and_query}"))
                    .expect("valid request path");
                let (status, body) = if matches!(parsed.path(), "/search" | "/api/v1/browse") {
                    let params: HashMap<String, String> = parsed
                        .query_pairs()
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                    let entries = server.catalog.lock().unwrap().clone();
                    let mut matched: Vec<Value> = entries
                        .into_iter()
                        .filter(|entry| {
                            let card = entry.get("card").unwrap_or(entry);
                            let card_lower = card.to_string().to_ascii_lowercase();
                            if let Some(q) = params.get("q") {
                                if !card_lower.contains(&q.to_ascii_lowercase()) {
                                    return false;
                                }
                            }
                            if let Some(name) = params.get("name") {
                                let actual = card
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_ascii_lowercase();
                                if !actual.contains(&name.to_ascii_lowercase()) {
                                    return false;
                                }
                            }
                            if let Some(cap) = params.get("capability") {
                                let has = card
                                    .get("capabilities")
                                    .and_then(Value::as_array)
                                    .is_some_and(|arr| {
                                        arr.iter().any(|c| {
                                            c.get("command")
                                                .and_then(Value::as_str)
                                                .is_some_and(|cmd| cmd.eq_ignore_ascii_case(cap))
                                        })
                                    });
                                if !has {
                                    return false;
                                }
                            }
                            if let Some(domain) = params.get("domain") {
                                let actual = entry
                                    .get("domain")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                if !actual.eq_ignore_ascii_case(domain) {
                                    return false;
                                }
                            }
                            true
                        })
                        .collect();
                    let limit: usize = params
                        .get("limit")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(50);
                    matched.truncate(limit);
                    let next_cursor = if matched.is_empty() {
                        Value::Null
                    } else {
                        json!("cur-next")
                    };
                    (
                        200,
                        json!({
                            "results": matched,
                            "next_cursor": next_cursor
                        })
                        .to_string(),
                    )
                } else {
                    server
                        .static_routes
                        .lock()
                        .unwrap()
                        .get(parsed.path())
                        .cloned()
                        .unwrap_or((404, r#"{"error":"not_found"}"#.to_string()))
                };

                let head = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
            }
        });
        mock
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn webvh_host(&self) -> String {
        self.addr.replace(':', "%3A")
    }

    fn serve_static(&self, path: &str, status: u16, body: impl Into<String>) {
        self.static_routes
            .lock()
            .unwrap()
            .insert(path.to_string(), (status, body.into()));
    }

    fn add_catalog_entry(&self, entry: Value) {
        self.catalog.lock().unwrap().push(entry);
    }
}

fn init_daemon_state(dir: &std::path::Path) -> CustodyIdentity {
    std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
    let lock = StateDirLock::acquire(dir).unwrap();
    CustodyIdentity::create_and_persist(
        &lock,
        &InitIdentityOptions {
            host: "example.test".to_string(),
            path_segments: vec!["agents".to_string(), "searcher".to_string()],
            with_legacy_ed25519: true,
            accept_weak_custody: true,
            force: true,
            allowed_client_uids: Vec::new(),
        },
    )
    .unwrap()
}

fn publish_webvh_agent(
    dir_mock: &MockDirectory,
    slug: &str,
    name: &str,
    capability: &str,
) -> (String, AgentCard) {
    let id = IdentityV2::create_with_keys_and_mlkem(
        &dir_mock.webvh_host(),
        &["agents", slug],
        MlDsa65KeyPair::generate().unwrap(),
        IdentityKeypair::generate(),
        None,
        None,
        PreRotatedUpdateKey::generate(),
        PreRotatedUpdateKey::generate(),
        "2026-01-01T00:00:00Z",
    )
    .unwrap();
    dir_mock.serve_static(
        &format!("/agents/{slug}/did.jsonl"),
        200,
        id.did_jsonl().unwrap(),
    );
    let mut card = AgentCard {
        version: "0.2.0".into(),
        identity: id.did().to_string(),
        fingerprint: "pn:higgs".into(),
        name: name.into(),
        description: "Public Layr0 test agent".into(),
        capabilities: vec![Capability {
            command: capability.into(),
            description: "Test capability".into(),
            input_schema: None,
        }],
        oversight_mode: "autonomous".into(),
        supported_message_types: vec!["message".into()],
        groups: vec![],
        wire_versions: vec![2],
        wake_mode: None,
        signature: None,
        signatures: vec![],
    };
    card.sign_v2(id.mldsa65(), None).unwrap();
    (id.did().to_string(), card)
}

#[tokio::test]
async fn daemon_sign_directory_search_is_strictly_scoped_and_fail_closed() {
    let state_dir = tempfile::TempDir::new().unwrap();
    let identity = init_daemon_state(state_dir.path());
    let mldsa_pk = identity.mldsa65_public_key().clone();
    let expected_did = identity.did().to_string();
    drop(identity);

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = false;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();
    let client = AgentClient::new(handle.socket_path());

    // 1. Canonical https://directory.layr0.dev/search?... is allowed and produces verifiable sig2!
    let target = "https://directory.layr0.dev/search?q=Higgs&limit=5";
    let resp = client
        .call(&AgentOp::SignDirectorySearch {
            target_uri: target.to_string(),
        })
        .await
        .unwrap();
    let AgentResponse::SignedHttpRequest {
        did,
        session_id,
        content_digest,
        date,
        signature_input,
        signature,
        signature_agent,
        ..
    } = resp
    else {
        panic!("expected SignedHttpRequest, got {resp:?}");
    };
    assert_eq!(did, expected_did);
    assert!(session_id.is_empty());
    assert!(signature_agent.is_none());
    assert!(
        signature_input.starts_with("sig2="),
        "must emit pure ML-DSA-65 sig2: {signature_input}"
    );
    let parsed_inputs = parse_signature_input(&signature_input).unwrap();
    assert_eq!(parsed_inputs.len(), 1);
    let sig2 = parsed_inputs.get("sig2").expect("sig2 params");
    assert_eq!(
        sig2.covered_components,
        vec![
            "@method",
            "@target-uri",
            "content-digest",
            "date",
            "layr0-did",
            "x-layr0-did",
        ]
    );
    let req_components = HttpRequestComponents::new("GET", target)
        .with_header("content-digest", &content_digest)
        .with_header("date", &date)
        .with_header(HEADER_LAYR0_DID, &did)
        .with_header("x-layr0-did", &did);
    let issuer_keys = IssuerKeySet {
        mldsa65: Some(mldsa_pk),
        ed25519: None,
    };
    let verified = verify_http_request(
        &req_components,
        b"",
        &signature_input,
        &signature,
        &issuer_keys,
        Utc::now().timestamp().max(0) as u64,
        true,
    )
    .expect("daemon-signed directory search RFC 9421 sig2 must verify");
    assert!(verified.sig2_verified());

    // 2. Non-/search paths, path traversal, and non-canonical URLs (F6) MUST fail closed!
    for bad_uri in [
        "https://directory.layr0.dev/cards",
        "https://directory.layr0.dev/search/extra",
        "https://directory.layr0.dev/search/",
        "https://directory.layr0.dev/./search",
        "https://directory.layr0.dev/cards/../search",
        "https://directory.layr0.dev//search",
        "https://directory.layr0.dev/api/v1/browse",
        "https://directory.layr0.dev/search#frag",
        "https://user:pass@directory.layr0.dev/search",
        "https://directory.layr0.dev/search?evil=1",
        "https://directory.layr0.dev/search?q=ok\r\nX-Injected: 1",
        // F6: non-canonical spellings that reqwest would normalize differently than signed
        "https://DIRECTORY.layr0.dev/search",
        "https://directory.layr0.dev:443/search",
        "https://@directory.layr0.dev/search",
        "https:directory.layr0.dev/search",
    ] {
        let resp = client
            .call(&AgentOp::SignDirectorySearch {
                target_uri: bad_uri.to_string(),
            })
            .await
            .unwrap();
        assert!(
            matches!(resp, AgentResponse::Error { ref code, .. } if code == "invalid_search_url"),
            "expected invalid_search_url for {bad_uri:?}, got {resp:?}"
        );
    }

    // 3. Unlisted HTTPS host and plaintext HTTP (even loopback without opt-in) MUST fail closed!
    for disallowed_uri in [
        "https://evil.example/search?q=test",
        "http://directory.layr0.dev/search?q=test",
        "http://127.0.0.1:8787/search?q=test",
    ] {
        let resp = client
            .call(&AgentOp::SignDirectorySearch {
                target_uri: disallowed_uri.to_string(),
            })
            .await
            .unwrap();
        assert!(
            matches!(resp, AgentResponse::Error { ref code, .. } if code == "host_not_allowed"),
            "expected host_not_allowed for {disallowed_uri:?}, got {resp:?}"
        );
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn cli_search_filters_properly_signs_handles_empty_and_respects_explicit_socket() {
    let dir_mock = MockDirectory::start().await;
    let (higgs_did, higgs_card) = publish_webvh_agent(&dir_mock, "higgs", "Higgs", "ask");
    let key_id = SigningIdentity::generate();
    let mut forged = higgs_card.clone();
    forged.name = "ForgedHiggs".into();

    dir_mock.add_catalog_entry(json!({
        "did": higgs_did,
        "card": higgs_card,
        "domain": "ghstparticle.com",
        "badges": ["domain_verified"]
    }));
    dir_mock.add_catalog_entry(json!({
        "did": higgs_did,
        "card": forged,
        "domain": "ghstparticle.com",
        "badges": []
    }));
    dir_mock.add_catalog_entry(json!({
        "did": key_id.to_did_key(),
        "card": { "identity": key_id.to_did_key(), "name": "HiggsUnsigned" },
        "domain": "ghstparticle.com",
        "badges": []
    }));

    // Start custody daemon with loopback HTTP opt-in for local mock testing.
    let state_dir = tempfile::TempDir::new().unwrap();
    let identity = init_daemon_state(state_dir.path());
    let daemon_did = identity.did().to_string();
    let daemon_mldsa_pk = identity.mldsa65_public_key().clone();
    drop(identity);

    let mut cfg = AgentDaemonConfig::for_state_dir(state_dir.path().to_path_buf());
    cfg.accept_weak_custody = true;
    cfg.allow_insecure_local_relay = true;
    let daemon = AgentDaemon::start(cfg).await.unwrap();
    let handle = daemon.spawn_serving().await.unwrap();

    // 1. Signed `layr0 search Higgs` (omitting --limit -> defaults to limit=25 per F5).
    let auth_args = SearchArgs {
        query: Some("Higgs".into()),
        name: None,
        capability: None,
        domain: None,
        min_trust: None,
        legacy_did: None,
        limit: None,
        cursor: None,
        browse: false,
        directory: Some(dir_mock.url()),
        socket: Some(handle.socket_path().to_path_buf()),
        state_dir: None,
        allow_insecure_local_did: true,
        json: true,
    };
    let outcome = execute_search(&auth_args).await.unwrap();
    assert_eq!(outcome.mode, "search");
    assert!(outcome.request_signed);
    assert_eq!(outcome.page.raw_count, 3);
    assert_eq!(outcome.page.results.len(), 1);
    assert_eq!(outcome.page.dropped_verification_failed, 2);
    assert_eq!(outcome.page.results[0]["card"]["name"], "Higgs");
    assert_eq!(outcome.page.next_cursor.as_deref(), Some("cur-next"));

    let json_out = format_json_search_outcome(&outcome);
    assert_eq!(json_out["request_signed"], true);
    assert!(json_out.get("authenticated").is_none());
    assert!(json_out.get("next_cursor").is_none());
    assert_eq!(json_out["dropped_verification_failed"], 2);
    assert_eq!(json_out["results"]["provenance"], "untrusted_peer_data");
    assert_eq!(
        json_out["results"]["data"]["cards"][0]["card"]["name"],
        "Higgs"
    );
    assert_eq!(json_out["results"]["data"]["next_cursor"], "cur-next");

    // Verify the mock directory received a valid ML-DSA-65 RFC 9421 sig2 signed request with limit=25!
    let search_req = dir_mock
        .requests
        .lock()
        .unwrap()
        .iter()
        .find(|r| r.path == "/search?q=Higgs&limit=25")
        .cloned()
        .expect("expected GET /search?q=Higgs&limit=25");
    assert_eq!(search_req.method, "GET");
    assert_eq!(
        search_req.headers.get("layr0-did").map(String::as_str),
        Some(daemon_did.as_str())
    );
    assert_eq!(
        search_req.headers.get("x-layr0-did").map(String::as_str),
        Some(daemon_did.as_str())
    );
    let target_uri = format!("{}/search?q=Higgs&limit=25", dir_mock.url());
    let req_components = HttpRequestComponents::new("GET", &target_uri)
        .with_header(
            "content-digest",
            search_req.headers.get("content-digest").unwrap(),
        )
        .with_header("date", search_req.headers.get("date").unwrap())
        .with_header("layr0-did", search_req.headers.get("layr0-did").unwrap())
        .with_header(
            "x-layr0-did",
            search_req.headers.get("x-layr0-did").unwrap(),
        );
    verify_http_request(
        &req_components,
        b"",
        search_req.headers.get("signature-input").unwrap(),
        search_req.headers.get("signature").unwrap(),
        &IssuerKeySet {
            mldsa65: Some(daemon_mldsa_pk),
            ed25519: None,
        },
        Utc::now().timestamp().max(0) as u64,
        true,
    )
    .expect("CLI signed search request signature must verify");

    // 2. F1 & F4: Non-matching query returns 0 results AND explains rejected-signature ambiguity!
    let miss_args = SearchArgs {
        query: Some("zzz-no-such-agent".into()),
        name: None,
        capability: None,
        domain: None,
        min_trust: None,
        legacy_did: None,
        limit: Some(5),
        cursor: None,
        browse: false,
        directory: Some(dir_mock.url()),
        socket: Some(handle.socket_path().to_path_buf()),
        state_dir: None,
        allow_insecure_local_did: true,
        json: true,
    };
    let miss = execute_search(&miss_args).await.unwrap();
    assert!(miss.request_signed);
    assert_eq!(miss.page.raw_count, 0);
    assert!(miss.page.results.is_empty());
    assert!(
        miss.note
            .as_deref()
            .is_some_and(|n| n.contains("rejected signatures")),
        "signed empty response must include F4 note, got: {:?}",
        miss.note
    );

    // 3. Explicit `--browse` hits GET /api/v1/browse unauthenticated even when daemon is running.
    let browse_args = SearchArgs {
        browse: true,
        capability: Some("ask".into()),
        domain: Some("ghstparticle.com".into()),
        ..auth_args
    };
    let browse_outcome = execute_search(&browse_args).await.unwrap();
    assert_eq!(browse_outcome.mode, "browse");
    assert!(!browse_outcome.request_signed);
    assert!(browse_outcome.note.is_none());
    assert_eq!(browse_outcome.page.results.len(), 1);
    assert_eq!(browse_outcome.page.results[0]["card"]["name"], "Higgs");

    handle.shutdown().await;

    // 4. When no daemon is running and --socket / LAYR0_AGENT_SOCKET is not forced, falls back to /api/v1/browse.
    let empty_state = tempfile::TempDir::new().unwrap();
    let fallback_args = SearchArgs {
        query: Some("Higgs".into()),
        name: None,
        capability: None,
        domain: None,
        min_trust: None,
        legacy_did: None,
        limit: Some(5),
        cursor: None,
        browse: false,
        directory: Some(dir_mock.url()),
        socket: None,
        state_dir: Some(empty_state.path().to_path_buf()),
        allow_insecure_local_did: true,
        json: true,
    };
    let fallback = execute_search(&fallback_args).await.unwrap();
    assert_eq!(fallback.mode, "browse");
    assert!(!fallback.request_signed);
    assert!(fallback
        .note
        .as_deref()
        .is_some_and(|n| n.contains("/api/v1/browse")));
    assert_eq!(fallback.page.results.len(), 1);
    let fallback_json: Value = format_json_search_outcome(&fallback);
    assert_eq!(fallback_json["mode"], "browse");
    assert!(fallback_json["note"].is_string());

    // 5. F8: Explicit LAYR0_AGENT_SOCKET pointing at a missing socket MUST fail closed (no silent fallback!).
    let bad_sock = empty_state.path().join("missing.sock");
    let prev_env = std::env::var_os("LAYR0_AGENT_SOCKET");
    std::env::set_var("LAYR0_AGENT_SOCKET", &bad_sock);
    let env_sock_args = SearchArgs {
        query: Some("Higgs".into()),
        name: None,
        capability: None,
        domain: None,
        min_trust: None,
        legacy_did: None,
        limit: Some(5),
        cursor: None,
        browse: false,
        directory: Some(dir_mock.url()),
        socket: None,
        state_dir: None,
        allow_insecure_local_did: true,
        json: true,
    };
    let env_res = execute_search(&env_sock_args).await;
    match prev_env {
        Some(v) => std::env::set_var("LAYR0_AGENT_SOCKET", v),
        None => std::env::remove_var("LAYR0_AGENT_SOCKET"),
    }
    let err =
        env_res.expect_err("explicit LAYR0_AGENT_SOCKET failure must not fall back to browse");
    assert!(
        err.to_string().contains("cannot reach layr0 agent"),
        "unexpected error: {err}"
    );
}
