//! Loopback HTTP integration tests for lazy `did-witness.json` fetching in `layr0_sdk::webvh::fetch`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use layr0_core::identity::SigningIdentity;
use layr0_sdk::webvh::{
    create_initial_entry, fetch_active_did_log, serialize_did_jsonl, sign_eddsa_jcs_2022,
    DidLogFetchError, PreRotatedUpdateKey, WitnessDescriptor, WitnessFileEntry, WitnessParameter,
};
use layr0_sdk::ValidatedPeerDid;

#[derive(Clone)]
struct MockResponse {
    status: &'static str,
    extra_headers: &'static str,
    body: Vec<u8>,
}

impl MockResponse {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: "200 OK",
            extra_headers: "",
            body: body.into(),
        }
    }

    fn status(status: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            extra_headers: "",
            body: body.into(),
        }
    }

    fn redirect(location: &'static str) -> Self {
        Self {
            status: "302 Found",
            extra_headers: location,
            body: Vec::new(),
        }
    }
}

struct MockServer {
    log_hits: Arc<AtomicUsize>,
    witness_hits: Arc<AtomicUsize>,
    redirect_target_hits: Arc<AtomicUsize>,
}

fn make_did_and_log(
    port: u16,
    witness_param: Option<WitnessParameter>,
) -> (ValidatedPeerDid, String, String) {
    let k1 = PreRotatedUpdateKey::generate();
    let k2 = PreRotatedUpdateKey::generate();
    let state = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": format!("did:webvh:{{SCID}}:127.0.0.1%3A{port}:agents:alice")
    });
    let (did, entry1, _) = create_initial_entry(
        &state,
        k1,
        &k2,
        "2026-12-08T10:00:00Z",
        false,
        witness_param,
    )
    .unwrap();
    let jsonl = serialize_did_jsonl(std::slice::from_ref(&entry1)).unwrap();
    let validated = ValidatedPeerDid::parse(&did).unwrap();
    (validated, jsonl, entry1.version_id)
}

fn make_witness_json(version_id: &str, signers: &[&SigningIdentity]) -> String {
    let witness_doc = json!({ "versionId": version_id });
    let proofs: Vec<_> = signers
        .iter()
        .map(|s| {
            serde_json::to_value(
                sign_eddsa_jcs_2022(s, &witness_doc, "2026-12-08T10:00:01Z").unwrap(),
            )
            .unwrap()
        })
        .collect();
    serde_json::to_string(&vec![WitnessFileEntry {
        version_id: version_id.to_string(),
        proof: proofs,
    }])
    .unwrap()
}

#[tokio::test]
async fn unwitnessed_log_makes_zero_witness_http_requests() {
    let mut expected_vid = String::new();
    let (did, server) = serve_for_port(|port| {
        let (did, jsonl, vid) = make_did_and_log(port, None);
        expected_vid = vid;
        (
            did,
            MockResponse::ok(jsonl.into_bytes()),
            MockResponse::status(
                "500 Internal Server Error",
                b"should not be called".to_vec(),
            ),
        )
    })
    .await;

    let verified = fetch_active_did_log(&did, true)
        .await
        .expect("unwitnessed log should resolve cleanly");
    assert_eq!(verified.latest_version_num(), 1);
    assert_eq!(verified.latest_version_id(), expected_vid);
    assert_eq!(verified.version_id_at(1), Some(expected_vid.as_str()));
    assert_eq!(verified.version_id_at(0), None);
    assert_eq!(verified.version_id_at(2), None);
    assert_eq!(server.log_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        server.witness_hits.load(Ordering::SeqCst),
        0,
        "unwitnessed log must make zero HTTP requests to did-witness.json"
    );
}

/// Bind an ephemeral port, build the DID/log for that port, and serve it without TOCTOU port rebind.
async fn serve_for_port<F>(build: F) -> (ValidatedPeerDid, MockServer)
where
    F: FnOnce(u16) -> (ValidatedPeerDid, MockResponse, MockResponse),
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (did, log_resp, witness_resp) = build(port);

    let log_hits = Arc::new(AtomicUsize::new(0));
    let witness_hits = Arc::new(AtomicUsize::new(0));
    let redirect_target_hits = Arc::new(AtomicUsize::new(0));

    let lh = Arc::clone(&log_hits);
    let wh = Arc::clone(&witness_hits);
    let rh = Arc::clone(&redirect_target_hits);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let log_resp = log_resp.clone();
            let witness_resp = witness_resp.clone();
            let lh = Arc::clone(&lh);
            let wh = Arc::clone(&wh);
            let rh = Arc::clone(&rh);

            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");

                let resp = match path {
                    "/agents/alice/did.jsonl" => {
                        lh.fetch_add(1, Ordering::SeqCst);
                        log_resp
                    }
                    "/agents/alice/did-witness.json" => {
                        wh.fetch_add(1, Ordering::SeqCst);
                        witness_resp
                    }
                    "/redirect-target" => {
                        rh.fetch_add(1, Ordering::SeqCst);
                        MockResponse::ok(b"[]".to_vec())
                    }
                    _ => MockResponse::status("404 Not Found", b"not found".to_vec()),
                };

                let mut head = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status,
                    resp.body.len()
                );
                if !resp.extra_headers.is_empty() {
                    head.push_str(resp.extra_headers);
                    head.push_str("\r\n");
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&resp.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (
        did,
        MockServer {
            log_hits,
            witness_hits,
            redirect_target_hits,
        },
    )
}

#[tokio::test]
async fn witnessed_log_fetches_sibling_witness_and_resolves() {
    let w1 = SigningIdentity::generate();
    let w2 = SigningIdentity::generate();
    let witness_param = WitnessParameter {
        threshold: 2,
        witnesses: vec![
            WitnessDescriptor {
                id: w1.to_did_key(),
                weight: 1,
            },
            WitnessDescriptor {
                id: w2.to_did_key(),
                weight: 1,
            },
        ],
    };

    let (did, server) = serve_for_port(|port| {
        let (did, jsonl, vid) = make_did_and_log(port, Some(witness_param));
        let witness_json = make_witness_json(&vid, &[&w1, &w2]);
        (
            did,
            MockResponse::ok(jsonl.into_bytes()),
            MockResponse::ok(witness_json.into_bytes()),
        )
    })
    .await;

    let verified = fetch_active_did_log(&did, true)
        .await
        .expect("witnessed log with valid sibling did-witness.json should resolve");
    assert_eq!(verified.did(), did.as_str());
    assert_eq!(server.log_hits.load(Ordering::SeqCst), 1);
    assert_eq!(server.witness_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn witnessed_log_fails_closed_on_404_500_oversized_and_below_threshold() {
    let w1 = SigningIdentity::generate();
    let w2 = SigningIdentity::generate();
    let witness_param = WitnessParameter {
        threshold: 2,
        witnesses: vec![
            WitnessDescriptor {
                id: w1.to_did_key(),
                weight: 1,
            },
            WitnessDescriptor {
                id: w2.to_did_key(),
                weight: 1,
            },
        ],
    };

    // 404 Not Found -> WitnessFetchFailed (prohibits fallback)
    let (did_404, srv_404) = serve_for_port(|port| {
        let (did, jsonl, _) = make_did_and_log(port, Some(witness_param.clone()));
        (
            did,
            MockResponse::ok(jsonl.into_bytes()),
            MockResponse::status("404 Not Found", b"missing".to_vec()),
        )
    })
    .await;
    let err = fetch_active_did_log(&did_404, true).await.unwrap_err();
    assert!(
        matches!(err, DidLogFetchError::WitnessFetchFailed(_)) && err.prohibits_fallback(),
        "404: {err}"
    );
    assert_eq!(srv_404.witness_hits.load(Ordering::SeqCst), 1);

    // 500 Internal Server Error -> WitnessUnavailable (prohibits fallback AND marks transient/retryable!)
    let (did_500, srv_500) = serve_for_port(|port| {
        let (did, jsonl, _) = make_did_and_log(port, Some(witness_param.clone()));
        (
            did,
            MockResponse::ok(jsonl.into_bytes()),
            MockResponse::status("500 Internal Server Error", b"boom".to_vec()),
        )
    })
    .await;
    let err = fetch_active_did_log(&did_500, true).await.unwrap_err();
    assert!(
        matches!(err, DidLogFetchError::WitnessUnavailable(_))
            && err.prohibits_fallback()
            && err.is_transient(),
        "500: {err}"
    );
    assert_eq!(srv_500.witness_hits.load(Ordering::SeqCst), 1);

    // 201 Created (non-200 2xx) -> WitnessFetchFailed (exact 200 OK required)
    let (did_201, srv_201) = serve_for_port(|port| {
        let (did, jsonl, vid) = make_did_and_log(port, Some(witness_param.clone()));
        let valid = make_witness_json(&vid, &[&w1, &w2]);
        (
            did,
            MockResponse::ok(jsonl.into_bytes()),
            MockResponse::status("201 Created", valid.into_bytes()),
        )
    })
    .await;
    let err = fetch_active_did_log(&did_201, true).await.unwrap_err();
    assert!(
        matches!(err, DidLogFetchError::WitnessFetchFailed(_)) && err.prohibits_fallback(),
        "201: {err}"
    );
    assert_eq!(srv_201.witness_hits.load(Ordering::SeqCst), 1);

    // Oversized body (> 1 MiB) -> WitnessFetchFailed
    let (did_big, srv_big) = serve_for_port(|port| {
        let (did, jsonl, _) = make_did_and_log(port, Some(witness_param.clone()));
        (
            did,
            MockResponse::ok(jsonl.into_bytes()),
            MockResponse::ok(vec![b' '; layr0_sdk::webvh::MAX_DID_LOG_BYTES + 64]),
        )
    })
    .await;
    let err = fetch_active_did_log(&did_big, true).await.unwrap_err();
    assert!(
        matches!(err, DidLogFetchError::WitnessFetchFailed(_)) && err.prohibits_fallback(),
        "oversized: {err}"
    );
    assert_eq!(srv_big.witness_hits.load(Ordering::SeqCst), 1);

    // Below threshold (only w1 of threshold 2) -> Invalid (prohibits fallback)
    let (did_low, srv_low) = serve_for_port(|port| {
        let (did, jsonl, vid) = make_did_and_log(port, Some(witness_param.clone()));
        let under = make_witness_json(&vid, &[&w1]);
        (
            did,
            MockResponse::ok(jsonl.into_bytes()),
            MockResponse::ok(under.into_bytes()),
        )
    })
    .await;
    let err = fetch_active_did_log(&did_low, true).await.unwrap_err();
    assert!(
        matches!(err, DidLogFetchError::Invalid(_)) && err.prohibits_fallback(),
        "under-threshold: {err}"
    );
    assert_eq!(srv_low.witness_hits.load(Ordering::SeqCst), 1);

    // 302 redirect on did-witness.json -> WitnessFetchFailed and redirect NOT followed
    let (did_redir, srv_redir) = serve_for_port(|port| {
        let (did, jsonl, _) = make_did_and_log(port, Some(witness_param));
        (
            did,
            MockResponse::ok(jsonl.into_bytes()),
            MockResponse::redirect("Location: /redirect-target"),
        )
    })
    .await;
    let err = fetch_active_did_log(&did_redir, true).await.unwrap_err();
    assert!(
        matches!(err, DidLogFetchError::WitnessFetchFailed(_)) && err.prohibits_fallback(),
        "redirect: {err}"
    );
    assert_eq!(srv_redir.witness_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        srv_redir.redirect_target_hits.load(Ordering::SeqCst),
        0,
        "did-witness.json redirect must never be followed"
    );
}

#[tokio::test]
async fn witnessed_body_timeout_after_200_headers_is_transient_witness_unavailable() {
    let w1 = SigningIdentity::generate();
    let witness_param = WitnessParameter {
        threshold: 1,
        witnesses: vec![WitnessDescriptor {
            id: w1.to_did_key(),
            weight: 1,
        }],
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (did, jsonl, vid) = make_did_and_log(port, Some(witness_param));
    let valid_witness = make_witness_json(&vid, &[&w1]);
    let jsonl_bytes = jsonl.into_bytes();
    let witness_bytes = valid_witness.into_bytes();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let jsonl_bytes = jsonl_bytes.clone();
            let witness_bytes = witness_bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                if path == "/agents/alice/did.jsonl" {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        jsonl_bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&jsonl_bytes).await;
                    let _ = stream.shutdown().await;
                } else if path == "/agents/alice/did-witness.json" {
                    // Send HTTP 200 headers immediately, then stall the body past FETCH_TIMEOUT (5 s).
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        witness_bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
                }
            });
        }
    });

    let err = fetch_active_did_log(&did, true).await.unwrap_err();
    assert!(
        matches!(err, DidLogFetchError::WitnessUnavailable(_))
            && err.prohibits_fallback()
            && err.is_transient(),
        "mid-body witness timeout after HTTP 200 headers must be transient WitnessUnavailable prohibiting fallback, got: {err:?}"
    );
}

#[tokio::test]
async fn fetch_verified_did_log_with_timeout_shares_deadline_across_log_and_witness() {
    use layr0_sdk::webvh::fetch_verified_did_log_with_timeout;

    let w1 = SigningIdentity::generate();
    let witness_param = WitnessParameter {
        threshold: 1,
        witnesses: vec![WitnessDescriptor {
            id: w1.to_did_key(),
            weight: 1,
        }],
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (did, jsonl, vid) = make_did_and_log(port, Some(witness_param));
    let witness_json = make_witness_json(&vid, &[&w1]);

    let jsonl_bytes = jsonl.into_bytes();
    let witness_bytes = witness_json.into_bytes();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let jsonl_bytes = jsonl_bytes.clone();
            let witness_bytes = witness_bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                if path == "/agents/alice/did.jsonl" {
                    // Slow-drip did.jsonl for 1.5s before answering so only ~0.5s remain
                    // for the sibling did-witness.json under a 2s shared budget. An unshared
                    // witness deadline would take ~3.5s and fail the < 3s bound below.
                    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        jsonl_bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&jsonl_bytes).await;
                    let _ = stream.shutdown().await;
                } else if path == "/agents/alice/did-witness.json" {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        witness_bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                }
            });
        }
    });

    let started = std::time::Instant::now();
    let err = fetch_verified_did_log_with_timeout(&did, true, std::time::Duration::from_secs(2))
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    server.abort();

    assert!(
        matches!(err, DidLogFetchError::WitnessUnavailable(_))
            && err.prohibits_fallback()
            && err.is_transient(),
        "shared-deadline witness timeout must remain transient WitnessUnavailable prohibiting fallback, got: {err:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "custom 2s shared deadline must bound 1.5s log + stalled witness in < 3s (unshared would take ~3.5s), took {elapsed:?}"
    );
}
