//! `DirectoryClient::get_card` / `verify_agent` for `did:webvh` and `did:key` identities, against
//! a loopback server that plays both the directory and the DID's own host.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use layr0_core::identity::{IdentityKeypair, MlDsa65KeyPair, SigningIdentity};
use layr0_sdk::identity_v2::IdentityV2;
use layr0_sdk::jws::sign_detached_ed25519;
use layr0_sdk::webvh::{
    compute_jcs_entry_hash, create_update_entry, serialize_did_jsonl, PreRotatedUpdateKey,
};
use layr0_sdk::{AgentCard, DirectoryClient, SearchQuery};

const T0: &str = "2026-01-01T00:00:00Z";
const T1: &str = "2026-01-01T00:00:01Z";

#[derive(Clone, Default)]
struct Host {
    addr: String,
    routes: Arc<Mutex<HashMap<String, (u16, String)>>>,
    hits: Arc<Mutex<Vec<String>>>,
    last_headers: Arc<Mutex<HashMap<String, String>>>,
}

impl Host {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = Self {
            addr: listener.local_addr().unwrap().to_string(),
            ..Self::default()
        };
        let server = host.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(&mut stream);
                let mut request = String::new();
                reader.read_line(&mut request).await.unwrap();
                let mut line = String::new();
                let mut hdrs = HashMap::new();
                while reader.read_line(&mut line).await.unwrap() > 2 {
                    if let Some((k, v)) = line.split_once(':') {
                        hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                    line.clear();
                }
                *server.last_headers.lock().unwrap() = hdrs;
                let path = request.split(' ').nth(1).unwrap().to_string();
                let (status, body) = server
                    .routes
                    .lock()
                    .unwrap()
                    .get(&path)
                    .cloned()
                    .unwrap_or((404, "{\"error\":\"not found\"}".into()));
                server.hits.lock().unwrap().push(path);
                let head = format!(
                    "HTTP/1.1 {status} Test\r\nLocation: http://{}/elsewhere\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    server.addr,
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
            }
        });
        host
    }

    fn serve(&self, path: &str, status: u16, body: impl Into<String>) {
        let route = (status, body.into());
        self.routes.lock().unwrap().insert(path.into(), route);
    }

    fn serve_card(&self, did: &str, body: impl Into<String>) {
        self.serve(&format!("/cards/{}", did.replace('%', "%25")), 200, body);
    }

    fn client(&self) -> DirectoryClient {
        DirectoryClient::new(&format!("http://{}", self.addr)).with_insecure_local_did(true)
    }

    fn webvh_host(&self) -> String {
        self.addr.replace(':', "%3A")
    }
}

struct Peer {
    id: IdentityV2,
    ed25519: SigningIdentity,
    log: String,
}

impl Peer {
    /// Create an identity hosted at `/agents/alice` and serve its log.
    fn publish(host: &Host) -> Self {
        let ed25519 = SigningIdentity::generate();
        let id = IdentityV2::create_with_keys_and_mlkem(
            &host.webvh_host(),
            &["agents", "alice"],
            MlDsa65KeyPair::generate().unwrap(),
            IdentityKeypair::generate(),
            None,
            Some(SigningIdentity::from_base64(&ed25519.signing_key_base64()).unwrap()),
            PreRotatedUpdateKey::generate(),
            PreRotatedUpdateKey::generate(),
            T0,
        )
        .unwrap();
        let log = id.did_jsonl().unwrap();
        host.serve("/agents/alice/did.jsonl", 200, log.clone());
        Self { id, ed25519, log }
    }

    fn did(&self) -> &str {
        self.id.did()
    }

    fn card(&self) -> AgentCard {
        let mut card = unsigned_card(self.did());
        card.sign_v2(self.id.mldsa65(), Some(&self.ed25519))
            .unwrap();
        card
    }
}

fn unsigned_card(did: &str) -> AgentCard {
    AgentCard {
        version: "1.0".into(),
        identity: did.into(),
        fingerprint: "pn:test".into(),
        name: "alice".into(),
        description: "test agent".into(),
        capabilities: vec![],
        oversight_mode: "autonomous".into(),
        supported_message_types: vec![],
        groups: vec![],
        wire_versions: vec![2, 1],
        wake_mode: None,
        signature: None,
        signatures: vec![],
    }
}

fn wrapped(did: &str, card: &AgentCard) -> Value {
    json!({ "did": did, "card": card, "badges": [], "domain": null, "reachable": true })
}

/// Serve `body` as the card for `did` and return the resulting error text.
async fn rejected(host: &Host, did: &str, body: String) -> String {
    host.serve_card(did, body);
    let err = host.client().get_card(did).await.unwrap_err().to_string();
    assert!(host.client().verify_agent(did).await.is_err());
    err
}

#[tokio::test]
async fn webvh_card_verifies_wrapped_and_bare() {
    let host = Host::start().await;
    let peer = Peer::publish(&host);
    let card = peer.card();

    host.serve_card(peer.did(), wrapped(peer.did(), &card).to_string());
    let value = host.client().get_card(peer.did()).await.unwrap();
    assert_eq!(value["card"]["identity"], peer.did());
    assert_eq!(value["reachable"], true);
    // The DID's own `%3A` reaches the directory as `%253A`, so one decode restores the DID.
    let hits = host.hits.lock().unwrap().clone();
    assert!(hits[0].contains("%253A"), "{hits:?}");
    assert_eq!(hits[1], "/agents/alice/did.jsonl");

    host.serve_card(peer.did(), serde_json::to_string(&card).unwrap());
    let verified = host.client().verify_agent(peer.did()).await.unwrap();
    assert_eq!(verified.identity, peer.did());
}

#[tokio::test]
async fn loopback_log_is_refused_without_the_test_flag() {
    let host = Host::start().await;
    let peer = Peer::publish(&host);
    host.serve_card(peer.did(), wrapped(peer.did(), &peer.card()).to_string());
    let client = DirectoryClient::new(&format!("http://{}", host.addr));
    let err = client.get_card(peer.did()).await.unwrap_err().to_string();
    assert!(err.contains("refused"), "{err}");
    let hits = host.hits.lock().unwrap().clone();
    assert!(hits.iter().all(|p| p.starts_with("/cards/")), "{hits:?}");
}

#[tokio::test]
async fn tampered_unsigned_and_stripped_cards_are_rejected() {
    let host = Host::start().await;
    let peer = Peer::publish(&host);
    let did = peer.did();
    let good = peer.card();

    let mut tampered = good.clone();
    tampered.name = "mallory".into();
    let mut unsigned = good.clone();
    unsigned.signatures.clear();
    let mut v1_only = unsigned.clone();
    v1_only.sign(&peer.ed25519).unwrap();
    // Dropping the ML-DSA-65 entry from an overlap-signed card.
    let mut stripped = good.clone();
    stripped.signatures.remove(0);
    // An Ed25519 signature that never mentioned a PQ companion, by a key the log does list.
    let mut classical = unsigned.clone();
    classical.signatures = vec![sign_detached_ed25519(
        &peer.ed25519,
        &unsigned.jcs_signing_bytes().unwrap(),
        Some("application/a2a-card+json"),
        None,
    )
    .unwrap()];
    // Signed properly, by somebody else.
    let mut wrong_key = unsigned.clone();
    let stranger = MlDsa65KeyPair::generate().unwrap();
    wrong_key.sign_v2(&stranger, None).unwrap();

    for (label, card) in [
        ("tampered", &tampered),
        ("unsigned", &unsigned),
        ("v1 only", &v1_only),
        ("ML-DSA-65 stripped", &stripped),
        ("Ed25519 only", &classical),
        ("wrong key", &wrong_key),
    ] {
        host.serve_card(did, wrapped(did, card).to_string());
        assert!(host.client().get_card(did).await.is_err(), "{label}");
        host.serve_card(did, serde_json::to_string(card).unwrap());
        assert!(host.client().get_card(did).await.is_err(), "bare {label}");
    }
}

#[tokio::test]
async fn unsigned_fields_and_duplicate_keys_inside_the_card_are_rejected() {
    let host = Host::start().await;
    let peer = Peer::publish(&host);
    let did = peer.did();

    let mut extra = wrapped(did, &peer.card());
    extra["card"]["admin"] = json!(true);
    rejected(&host, did, extra.to_string()).await;

    let good = wrapped(did, &peer.card()).to_string();
    let duplicate = good.replacen("\"name\":", "\"name\":\"mallory\",\"name\":", 1);
    assert_ne!(good, duplicate);
    let err = rejected(&host, did, duplicate).await;
    assert!(err.contains("duplicate"), "{err}");

    let two_cards = good.replacen("\"card\":", "\"card\":{},\"card\":", 1);
    let err = rejected(&host, did, two_cards).await;
    assert!(err.contains("duplicate"), "{err}");
}

#[tokio::test]
async fn identity_and_envelope_mismatches_are_rejected_before_any_log_fetch() {
    let host = Host::start().await;
    let peer = Peer::publish(&host);
    let did = peer.did();
    let other = SigningIdentity::generate();
    let mut foreign = unsigned_card(&other.to_did_key());
    foreign.sign(&other).unwrap();

    let mut mixed = wrapped(did, &peer.card());
    mixed["identity"] = json!(did);
    for body in [
        wrapped(did, &foreign),
        wrapped("did:key:zSomebodyELse", &peer.card()),
        mixed,
        json!({ "did": did }),
        json!({ "did": did, "card": null }),
        json!([peer.card()]),
    ] {
        rejected(&host, did, body.to_string()).await;
    }
    let hits = host.hits.lock().unwrap().clone();
    assert!(hits.iter().all(|p| p.starts_with("/cards/")), "{hits:?}");
}

#[tokio::test]
async fn bad_logs_are_rejected() {
    let host = Host::start().await;
    let peer = Peer::publish(&host);
    let did = peer.did();
    host.serve_card(did, wrapped(did, &peer.card()).to_string());
    host.client().get_card(did).await.unwrap();

    let mut entry: Value = serde_json::from_str(peer.log.trim()).unwrap();
    let proof = entry["proof"][0]["proofValue"].as_str().unwrap();
    let flipped = if proof.ends_with('2') { "3" } else { "2" };
    let forged = format!("{}{flipped}", &proof[..proof.len() - 1]);
    entry["proof"][0]["proofValue"] = json!(forged);
    let tampered_proof = entry.to_string();
    let tampered_state = peer
        .log
        .replacen("\"portable\":true", "\"portable\":false", 1);
    assert_ne!(tampered_state, peer.log);

    // Another DID's valid log, served from this DID's address.
    let elsewhere = Host::start().await;
    let stranger = Peer::publish(&elsewhere);

    let path = "/agents/alice/did.jsonl";
    for (label, status, body) in [
        ("tampered proof", 200, tampered_proof),
        ("tampered parameters", 200, tampered_state),
        ("another DID's log", 200, stranger.log.clone()),
        ("empty", 200, String::new()),
        (
            "oversized",
            200,
            "x".repeat(layr0_sdk::webvh::MAX_DID_LOG_BYTES + 1),
        ),
        ("too many entries", 200, "{}\n".repeat(101)),
        ("missing", 404, peer.log.clone()),
        ("redirect", 302, peer.log.clone()),
        ("server error", 503, peer.log.clone()),
    ] {
        host.serve(path, status, body);
        assert!(host.client().get_card(did).await.is_err(), "{label}");
    }
    assert!(!host
        .hits
        .lock()
        .unwrap()
        .contains(&"/elsewhere".to_string()));
}

#[tokio::test]
async fn deactivated_did_is_rejected() {
    let host = Host::start().await;
    let (update, next) = (SigningIdentity::generate(), SigningIdentity::generate());
    let next_copy = SigningIdentity::from_base64(&next.signing_key_base64()).unwrap();
    let id = IdentityV2::create_with_keys_and_mlkem(
        &host.webvh_host(),
        &["agents", "alice"],
        MlDsa65KeyPair::generate().unwrap(),
        IdentityKeypair::generate(),
        None,
        None,
        PreRotatedUpdateKey::from_signing_identity(update),
        PreRotatedUpdateKey::from_signing_identity(next),
        T0,
    )
    .unwrap();
    let log = id.did_jsonl().unwrap();
    let first: Value = serde_json::from_str(log.trim()).unwrap();
    let key = PreRotatedUpdateKey::from_signing_identity(next_copy);
    let mut last = json!({
        "versionId": first["versionId"],
        "versionTime": T1,
        "parameters": { "updateKeys": [key.multikey()], "deactivated": true },
        "state": first["state"],
    });
    last["versionId"] = json!(format!("2-{}", compute_jcs_entry_hash(&last).unwrap()));
    let proof = key.consume_to_sign(&last, T1).unwrap();
    last["proof"] = json!([proof]);

    let mut card = unsigned_card(id.did());
    card.sign_v2(id.mldsa65(), None).unwrap();
    host.serve_card(id.did(), wrapped(id.did(), &card).to_string());

    host.serve("/agents/alice/did.jsonl", 200, log.clone());
    host.client().get_card(id.did()).await.unwrap();
    host.serve("/agents/alice/did.jsonl", 200, format!("{log}{last}\n"));
    let err = host.client().get_card(id.did()).await.unwrap_err();
    assert!(err.to_string().contains("deactivated"), "{err}");
}

#[tokio::test]
async fn did_that_moved_to_another_host_is_rejected() {
    let host = Host::start().await;
    let next = SigningIdentity::generate();
    let next_copy = SigningIdentity::from_base64(&next.signing_key_base64()).unwrap();
    let id = IdentityV2::create_with_keys_and_mlkem(
        &host.webvh_host(),
        &["agents", "alice"],
        MlDsa65KeyPair::generate().unwrap(),
        IdentityKeypair::generate(),
        None,
        None,
        PreRotatedUpdateKey::generate(),
        PreRotatedUpdateKey::from_signing_identity(next),
        T0,
    )
    .unwrap();
    let first = id.verified_log().raw_entries()[0].clone();
    let moved_did = id.did().replace("agents:alice", "agents:moved");
    let state = first.state.to_string().replace(id.did(), &moved_did);
    let second = create_update_entry(
        &first.version_id,
        &serde_json::from_str(&state).unwrap(),
        PreRotatedUpdateKey::from_signing_identity(next_copy),
        &PreRotatedUpdateKey::generate(),
        T1,
    )
    .unwrap();
    let log = serialize_did_jsonl(&[first, second]).unwrap();
    host.serve("/agents/alice/did.jsonl", 200, log);

    let mut card = unsigned_card(id.did());
    card.sign_v2(id.mldsa65(), None).unwrap();
    let err = rejected(&host, id.did(), wrapped(id.did(), &card).to_string()).await;
    assert!(err.contains("has moved"), "{err}");
}

#[tokio::test]
async fn did_key_cards_keep_v1_and_cannot_downgrade_mldsa() {
    let host = Host::start().await;
    let ed = SigningIdentity::generate();
    let did = ed.to_did_key();

    let mut v1 = unsigned_card(&did);
    v1.sign(&ed).unwrap();
    host.serve_card(&did, wrapped(&did, &v1).to_string());
    host.client().get_card(&did).await.unwrap();

    let mut v2 = unsigned_card(&did);
    let jcs = v2.jcs_signing_bytes().unwrap();
    v2.signatures = vec![sign_detached_ed25519(&ed, &jcs, None, None).unwrap()];
    host.serve_card(&did, wrapped(&did, &v2).to_string());
    host.client().get_card(&did).await.unwrap();

    let mldsa = MlDsa65KeyPair::generate().unwrap();
    let pq_did = format!("did:key:{}", mldsa.public_key().to_multibase());
    let mut pq = unsigned_card(&pq_did);
    pq.sign_v2(&mldsa, None).unwrap();
    host.serve_card(&pq_did, wrapped(&pq_did, &pq).to_string());
    host.client().get_card(&pq_did).await.unwrap();

    let mut downgraded = unsigned_card(&pq_did);
    downgraded.sign(&ed).unwrap();
    let jcs = downgraded.jcs_signing_bytes().unwrap();
    downgraded.signatures = vec![sign_detached_ed25519(&ed, &jcs, None, None).unwrap()];
    rejected(&host, &pq_did, wrapped(&pq_did, &downgraded).to_string()).await;
}

#[tokio::test]
async fn malformed_dids_never_reach_the_network() {
    let host = Host::start().await;
    let peer = Peer::publish(&host);
    for did in [
        "did:webvh:x:example.com".to_string(),
        format!("{}/../../search", peer.did()),
        format!("{}?x=1", peer.did()),
        format!("{}#frag", peer.did()),
        format!("{}:%2e%2e", peer.did()),
        format!("{}\r\nHost: evil", peer.did()),
        "test".to_string(),
    ] {
        assert!(host.client().get_card(&did).await.is_err(), "{did:?}");
    }
    assert!(host.hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn search_and_browse_filter_properly_parse_envelopes_and_verify_webvh_cards() {
    use layr0_sdk::Capability;

    let host = Host::start().await;
    let webvh_peer = Peer::publish(&host);
    let mut higgs_card = unsigned_card(webvh_peer.did());
    higgs_card.name = "Higgs".into();
    higgs_card.description = "Public Layr0 question-answering agent".into();
    higgs_card.capabilities = vec![Capability {
        command: "ask".into(),
        description: "Answer Layr0 questions".into(),
        input_schema: None,
    }];
    higgs_card.wire_versions = vec![2];
    higgs_card.sign_v2(webvh_peer.id.mldsa65(), None).unwrap();

    let key_id = SigningIdentity::generate();
    let mut key_card = unsigned_card(&key_id.to_did_key());
    key_card.name = "KeyAgent".into();
    key_card.description = "Billing helper".into();
    key_card.capabilities = vec![Capability {
        command: "invoice".into(),
        description: "Create invoice".into(),
        input_schema: None,
    }];
    key_card.sign(&key_id).unwrap();

    // Tampered did:webvh card must be dropped and counted in dropped_verification_failed.
    let mut tampered_webvh = higgs_card.clone();
    tampered_webvh.name = "TamperedHiggs".into();

    let catalog = vec![
        json!({
            "did": webvh_peer.did(),
            "card": higgs_card,
            "domain": "ghstparticle.com",
            "badges": ["domain_verified"],
            "relay_endpoint": "https://relay.layr0.dev"
        }),
        wrapped(webvh_peer.did(), &tampered_webvh),
        json!({
            "did": key_id.to_did_key(),
            "card": key_card,
            "domain": "billing.example",
            "badges": [],
        }),
    ];

    // Start a real filtering mock directory server (F1) that filters on q, name, capability, domain, limit.
    let filter_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let filter_addr = filter_listener.local_addr().unwrap();
    let seen_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_paths_srv = Arc::clone(&seen_paths);
    let catalog_srv = catalog.clone();
    let _filter_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = filter_listener.accept().await {
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let mut hdr = String::new();
            while reader.read_line(&mut hdr).await.unwrap_or(0) > 2 {
                hdr.clear();
            }
            let path_and_query = req_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            seen_paths_srv.lock().unwrap().push(path_and_query.clone());
            let parsed = reqwest::Url::parse(&format!("http://127.0.0.1{path_and_query}")).unwrap();
            let params: HashMap<String, String> = parsed
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();

            let mut matched: Vec<Value> = catalog_srv
                .iter()
                .filter(|entry| {
                    let card = entry.get("card").unwrap_or(entry);
                    let card_str = card.to_string().to_ascii_lowercase();
                    if let Some(q) = params.get("q") {
                        if !card_str.contains(&q.to_ascii_lowercase()) {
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
                        let has_cap = card
                            .get("capabilities")
                            .and_then(Value::as_array)
                            .is_some_and(|arr| {
                                arr.iter().any(|c| {
                                    c.get("command")
                                        .and_then(Value::as_str)
                                        .is_some_and(|cmd| cmd.eq_ignore_ascii_case(cap))
                                })
                            });
                        if !has_cap {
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
                .cloned()
                .collect();

            let limit: usize = params
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(50);
            matched.truncate(limit);

            let body = json!({
                "results": matched,
                "next_cursor": if matched.is_empty() { Value::Null } else { json!("cursor-page-2") }
            })
            .to_string();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
        }
    });

    let filter_client =
        DirectoryClient::new(&format!("http://{filter_addr}")).with_insecure_local_did(true);

    // 1. Live envelope on GET /search via search_signed with q=Higgs (returns valid Higgs, drops tampered).
    let page = filter_client
        .search_signed(
            &SearchQuery {
                q: Some("Higgs".into()),
                ..SearchQuery::default()
            },
            &[
                ("layr0-did".into(), webvh_peer.did().into()),
                ("x-layr0-did".into(), webvh_peer.did().into()),
                ("signature-input".into(), "sig2=(\"test\")".into()),
                ("signature".into(), "sig2=:AAAA:".into()),
            ],
        )
        .await
        .unwrap();
    assert_eq!(page.raw_count, 2);
    assert_eq!(page.results.len(), 1);
    assert_eq!(page.dropped_verification_failed, 1);
    assert_eq!(page.dropped_over_cap, 0);
    assert_eq!(page.dropped_log_unavailable, 0);
    assert_eq!(page.results[0]["card"]["name"], "Higgs");
    assert_eq!(page.next_cursor.as_deref(), Some("cursor-page-2"));

    // Verify F5: omitted limit automatically sends limit=25!
    assert_eq!(seen_paths.lock().unwrap()[0], "/search?q=Higgs&limit=25");

    // 2. F1: Non-matching q, name, capability, domain queries MUST return 0 results!
    for (label, query) in [
        (
            "non-matching q",
            SearchQuery {
                q: Some("zzz-no-such-agent".into()),
                ..SearchQuery::default()
            },
        ),
        (
            "non-matching name",
            SearchQuery {
                name: Some("zzz-no-such-agent".into()),
                ..SearchQuery::default()
            },
        ),
        (
            "non-matching capability",
            SearchQuery {
                capability: Some("nonexistent-cap".into()),
                ..SearchQuery::default()
            },
        ),
        (
            "non-matching domain",
            SearchQuery {
                domain: Some("no-such-domain.example".into()),
                ..SearchQuery::default()
            },
        ),
    ] {
        let empty = filter_client.browse(&query).await.unwrap();
        assert_eq!(empty.raw_count, 0, "{label}");
        assert!(empty.results.is_empty(), "{label}");
    }

    // 3. Matching capability & domain filters return the right verified cards!
    let by_cap = filter_client
        .browse(&SearchQuery {
            capability: Some("invoice".into()),
            limit: Some(5),
            ..SearchQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(by_cap.results.len(), 1);
    assert_eq!(by_cap.results[0]["card"]["name"], "KeyAgent");

    let by_domain = filter_client
        .browse(&SearchQuery {
            domain: Some("ghstparticle.com".into()),
            limit: Some(5),
            ..SearchQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(by_domain.results.len(), 1);
    assert_eq!(by_domain.results[0]["card"]["name"], "Higgs");

    // 4. Backwards-compatible legacy bare JSON array on DirectoryClient::search().
    let legacy_array = json!([
        wrapped(webvh_peer.did(), &higgs_card),
        wrapped(&key_id.to_did_key(), &key_card),
    ]);
    host.serve(
        "/search?name=Higgs&limit=25",
        200,
        serde_json::to_string(&legacy_array).unwrap(),
    );
    let legacy_results = host
        .client()
        .search(None, None, None, Some("Higgs"))
        .await
        .unwrap();
    assert_eq!(legacy_results.len(), 2);
    assert_eq!(legacy_results[0]["card"]["name"], "Higgs");

    // 5. Bare non-envelope object without "results" must fail closed (never wrapped as fake card).
    host.serve(
        "/search?name=Broken&limit=25",
        200,
        r#"{"unexpected":true}"#,
    );
    assert!(host
        .client()
        .search(None, None, None, Some("Broken"))
        .await
        .is_err());

    // 6. search_signed refuses insecure non-loopback http:// directory URLs and limit > 50.
    let insecure = DirectoryClient::new("http://directory.layr0.dev");
    let err = insecure
        .search_signed(&SearchQuery::default(), &[])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("refusing to send signed request"));

    assert!(filter_client
        .browse(&SearchQuery {
            limit: Some(51),
            ..SearchQuery::default()
        })
        .await
        .is_err());
}

#[tokio::test]
async fn search_verification_enforces_deadline_on_stalled_did_hosts_and_counts_drops() {
    use std::time::{Duration, Instant};

    let host = Host::start().await;
    let fast_peer = Peer::publish(&host);
    let mut fast_card = unsigned_card(fast_peer.did());
    fast_card.name = "FastAgent".into();
    fast_card.sign_v2(fast_peer.id.mldsa65(), None).unwrap();

    // Start a blackhole TCP listener that accepts connections and never sends any bytes!
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_webvh_host = stall_addr.to_string().replace(':', "%3A");
    let _stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stall_listener.accept().await {
            held.push(stream);
        }
    });

    // Build 10 valid did:webvh cards pointing at the stalled host.
    let mut entries = vec![wrapped(fast_peer.did(), &fast_card)];
    for i in 0..10 {
        let slug = format!("stalled{i}");
        let id = IdentityV2::create_with_keys_and_mlkem(
            &stall_webvh_host,
            &["agents", &slug],
            MlDsa65KeyPair::generate().unwrap(),
            IdentityKeypair::generate(),
            None,
            None,
            PreRotatedUpdateKey::generate(),
            PreRotatedUpdateKey::generate(),
            T0,
        )
        .unwrap();
        let mut card = unsigned_card(id.did());
        card.name = slug;
        card.sign_v2(id.mldsa65(), None).unwrap();
        entries.push(wrapped(id.did(), &card));
    }

    host.serve(
        "/api/v1/browse?limit=25",
        200,
        json!({ "results": entries, "next_cursor": null }).to_string(),
    );

    let client = host
        .client()
        .with_search_verify_timeout(Duration::from_millis(400));
    let start = Instant::now();
    let page = client.browse(&SearchQuery::default()).await.unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(3),
        "stalled DID host must be bounded by verification deadline, took {elapsed:?}"
    );
    assert_eq!(page.raw_count, 11);
    assert_eq!(page.results.len(), 1);
    assert_eq!(page.results[0]["card"]["name"], "FastAgent");
    assert_eq!(page.dropped_log_unavailable, 10);
    assert_eq!(page.dropped_over_cap, 0);
    assert_eq!(page.dropped_verification_failed, 0);
}

#[tokio::test]
async fn search_reports_dropped_over_cap_when_hostile_directory_exceeds_50_webvh_cards() {
    let host = Host::start().await;
    let mut entries = Vec::new();
    for i in 0..55 {
        let slug = format!("agent{i}");
        let id = IdentityV2::create_with_keys_and_mlkem(
            &host.webvh_host(),
            &["agents", &slug],
            MlDsa65KeyPair::generate().unwrap(),
            IdentityKeypair::generate(),
            None,
            None,
            PreRotatedUpdateKey::generate(),
            PreRotatedUpdateKey::generate(),
            T0,
        )
        .unwrap();
        host.serve(
            &format!("/agents/{slug}/did.jsonl"),
            200,
            id.did_jsonl().unwrap(),
        );
        let mut card = unsigned_card(id.did());
        card.name = slug;
        card.sign_v2(id.mldsa65(), None).unwrap();
        entries.push(wrapped(id.did(), &card));
    }

    host.serve(
        "/api/v1/browse?limit=25",
        200,
        json!({ "results": entries, "next_cursor": "after-55" }).to_string(),
    );

    let page = host.client().browse(&SearchQuery::default()).await.unwrap();
    assert_eq!(page.raw_count, 55);
    assert_eq!(page.results.len(), 50);
    assert_eq!(page.dropped_over_cap, 5);
    assert_eq!(page.dropped_log_unavailable, 0);
    assert_eq!(page.dropped_verification_failed, 0);
}

#[tokio::test]
async fn search_drops_deactivated_webvh_and_rejects_duplicate_keys() {
    let host = Host::start().await;
    let (update, next) = (SigningIdentity::generate(), SigningIdentity::generate());
    let next_copy = SigningIdentity::from_base64(&next.signing_key_base64()).unwrap();
    let id = IdentityV2::create_with_keys_and_mlkem(
        &host.webvh_host(),
        &["agents", "retired"],
        MlDsa65KeyPair::generate().unwrap(),
        IdentityKeypair::generate(),
        None,
        None,
        PreRotatedUpdateKey::from_signing_identity(update),
        PreRotatedUpdateKey::from_signing_identity(next),
        T0,
    )
    .unwrap();
    let log = id.did_jsonl().unwrap();
    let first: Value = serde_json::from_str(log.trim()).unwrap();
    let key = PreRotatedUpdateKey::from_signing_identity(next_copy);
    let mut last = json!({
        "versionId": first["versionId"],
        "versionTime": T1,
        "parameters": { "updateKeys": [key.multikey()], "deactivated": true },
        "state": first["state"],
    });
    last["versionId"] = json!(format!("2-{}", compute_jcs_entry_hash(&last).unwrap()));
    let proof = key.consume_to_sign(&last, T1).unwrap();
    last["proof"] = json!([proof]);
    host.serve("/agents/retired/did.jsonl", 200, format!("{log}{last}\n"));

    let mut card = unsigned_card(id.did());
    card.sign_v2(id.mldsa65(), None).unwrap();
    let env = json!({ "results": [wrapped(id.did(), &card)], "next_cursor": null });
    host.serve("/api/v1/browse?limit=25", 200, env.to_string());

    let page = host.client().browse(&SearchQuery::default()).await.unwrap();
    assert!(
        page.results.is_empty(),
        "deactivated did:webvh card must be dropped from browse/search"
    );
    assert_eq!(page.dropped_verification_failed, 1);

    // Duplicate keys inside response JSON must be rejected fail-closed.
    let dup = env
        .to_string()
        .replacen("\"name\":", "\"name\":\"spoof\",\"name\":", 1);
    host.serve("/api/v1/browse?q=dup&limit=25", 200, dup);
    let err = host
        .client()
        .browse(&SearchQuery {
            q: Some("dup".into()),
            ..SearchQuery::default()
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("duplicate"), "{err}");
}
