//! End-to-end integration tests for `layr0 report-bug`:
//! - `--dry-run` exact schema v1 JSON with zero daemon/network calls (including `--include-doctor`)
//! - Client-side secret & PII scrubber parity (fail-closed on high-severity unless `--allow-redacted`)
//! - Fail-closed on missing `--to` / `LAYR0_BUGS_DID`
//! - `sealed-pq-v1` offline delivery + pre-send inbox drain + `bug_report_receipt` parsing
//! - Post-send receipt disconnect still reports `"status": "sent"` with `"receipt_error"`
//! - End-to-end `--status <report_id>` RFC 9421 `sig2` ML-DSA-65 verification, mismatch fail-closed, & `404` handling

mod common;

use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::prelude::*;
use clap::ValueEnum;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;

use common::{daemon, relay, Host};
use layr0::agent::ops::{AgentOp, AgentResponse};
use layr0::agent::socket::{read_cbor_frame, write_cbor_frame, AgentClient};
use layr0::agent::DaemonHandle;
use layr0::cli::BugReportRepo;
use layr0::custody::{CustodyIdentity, CustodyLevel};
use layr0_core::identity::{MlDsa65PublicKey, MlDsa65Signature};
use layr0_sdk::httpsig::{
    build_signature_base, compute_content_digest, parse_signature_header, parse_signature_input,
    HttpRequestComponents,
};

const LOCAL_DID: &str = "--allow-insecure-local-did";

struct Agent {
    dir: TempDir,
    did: String,
    daemon: DaemonHandle,
}

impl Agent {
    fn run(&self, args: &[&str]) -> Command {
        layr0(self.dir.path(), args)
    }

    async fn output(&self, args: &[&str]) -> Output {
        self.run(args).output().await.unwrap()
    }

    async fn call(&self, op: AgentOp) -> AgentResponse {
        let client = AgentClient::new(self.daemon.socket_path());
        client.call(&op).await.unwrap()
    }
}

fn layr0(state_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_layr0"));
    cmd.args(args)
        .env("LAYR0_STATE_DIR", state_dir)
        .env("HOME", state_dir)
        .env_remove("LAYR0_CONFIG_DIR")
        .env_remove("LAYR0_AGENT_SOCKET")
        .env_remove("LAYR0_BUGS_DID")
        .env_remove("LAYR0_BUGS_STATUS_URL")
        .env("LAYR0_DIRECTORY_URL", "http://127.0.0.1:9")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("process terminated by signal")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test]
async fn dry_run_produces_exact_schema_v1_json_with_zero_daemon_or_network_calls() {
    let empty_dir = TempDir::new().unwrap();
    let summary_file = empty_dir.path().join("summary.txt");
    let repro_file = empty_dir.path().join("repro.txt");
    std::fs::write(&summary_file, "Timeout when waiting on sealed reply.").unwrap();
    std::fs::write(&repro_file, "1. Start agent\n2. Run layr0 send --sealed").unwrap();

    // Point socket at a guaranteed nonexistent path; --dry-run must never touch it.
    let out = layr0(
        empty_dir.path(),
        &[
            "report-bug",
            "--dry-run",
            "--repo",
            "layr0-core",
            "--title",
            "Sealed send retry error",
            "--summary-file",
            summary_file.to_str().unwrap(),
            "--repro-file",
            repro_file.to_str().unwrap(),
            "--diagnostics",
            r#"{"subcommand":"recv","exit_code":1}"#,
            "--socket",
            "/nonexistent-dir-for-dry-run/agent.sock",
        ],
    )
    .output()
    .await
    .unwrap();

    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let payload: Value = serde_json::from_str(&stdout(&out)).expect("stdout must be valid JSON");
    let obj = payload.as_object().unwrap();

    // Exact schema v1 keys only (no unknown keys).
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "diagnostics",
            "os_arch",
            "repo",
            "repro",
            "schema_version",
            "summary",
            "title",
            "type",
            "version"
        ]
    );
    assert_eq!(payload["type"], "bug_report");
    assert_eq!(payload["schema_version"], 1);
    assert_eq!(payload["repo"], "layr0-core");
    assert_eq!(payload["title"], "Sealed send retry error");
    assert_eq!(payload["summary"], "Timeout when waiting on sealed reply.");
    assert_eq!(
        payload["repro"],
        "1. Start agent\n2. Run layr0 send --sealed"
    );
    assert_eq!(payload["diagnostics"]["subcommand"], "recv");
    assert_eq!(payload["diagnostics"]["exit_code"], 1);

    // Omitting --repro still emits a non-empty schema v1 compliant repro string, and --json wraps cleanly.
    let out_json = layr0(
        empty_dir.path(),
        &[
            "report-bug",
            "--dry-run",
            "--json",
            "--repo",
            "layr9",
            "--title",
            "Brief title",
            "--summary",
            "Brief summary without repro",
        ],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&out_json), 0, "stderr: {}", stderr(&out_json));
    let wrapped: Value = serde_json::from_str(&stdout(&out_json)).unwrap();
    assert_eq!(wrapped["status"], "dry_run");
    assert_eq!(wrapped["mode"], "sealed-pq-v1");
    assert_eq!(wrapped["redactions"], 0);
    assert_eq!(wrapped["blocked"], false);
    assert_eq!(wrapped["payload"]["repo"], "layr9");
    assert_eq!(wrapped["payload"]["repro"], "Not provided.");
    assert!(wrapped["payload"].get("diagnostics").is_none());
}

#[tokio::test]
async fn missing_to_and_env_fails_closed_cleanly() {
    let empty_dir = TempDir::new().unwrap();
    let out = layr0(
        empty_dir.path(),
        &[
            "report-bug",
            "--title",
            "Missing recipient test",
            "--summary",
            "Should fail closed without --to or LAYR0_BUGS_DID.",
        ],
    )
    .output()
    .await
    .unwrap();

    assert_ne!(code(&out), 0);
    let err = stderr(&out);
    assert!(err.contains("--to"), "stderr missing --to hint: {err}");
    assert!(
        err.contains("LAYR0_BUGS_DID"),
        "stderr missing LAYR0_BUGS_DID hint: {err}"
    );
}

#[tokio::test]
async fn dry_run_scrubs_secrets_and_send_blocks_without_allow_redacted() {
    let empty_dir = TempDir::new().unwrap();
    let fake_pem = format!(
        "-----{} EC {}-----\nMHcCAQEEIExample\n-----{} EC {}-----",
        "BEGIN", "PRIVATE KEY", "END", "PRIVATE KEY"
    );
    let fake_gh = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let fake_sk = format!("{}-ant-{}", "sk", "AbCdEfGhIjKlMnOpQrStUvWxYz012345");
    let fake_aws = format!("{}{}", "AKIA", "ABCDEF0123456789");

    let dirty_summary = format!(
        "Key:\n{fake_pem}\nTokens: {fake_gh} {fake_sk} {fake_aws}\n\
         Paths: /Users/alice/dev/app and C:\\Users\\bob\\work\n\
         Host: box.tail9999.ts.net at 10.20.30.40 contact dev@example.org"
    );

    // Dry-run redacts, prints warning, sets blocked=true, and exits 0.
    let dry = layr0(
        empty_dir.path(),
        &[
            "report-bug",
            "--dry-run",
            "--json",
            "--title",
            "Failure on /Users/alice/project",
            "--summary",
            &dirty_summary,
        ],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&dry), 0, "stderr: {}", stderr(&dry));
    let dry_json: Value = serde_json::from_str(&stdout(&dry)).unwrap();
    assert_eq!(dry_json["blocked"], true);
    assert!(dry_json["redactions"].as_u64().unwrap() >= 9);
    assert!(dry_json["warning"]
        .as_str()
        .unwrap()
        .contains("--allow-redacted"));

    let rendered = serde_json::to_string(&dry_json["payload"]).unwrap();
    assert!(!rendered.contains("MHcCAQEEIExample"));
    assert!(!rendered.contains(&fake_gh));
    assert!(!rendered.contains(&fake_sk));
    assert!(!rendered.contains(&fake_aws));
    assert!(!rendered.contains("/Users/alice"));
    assert!(!rendered.contains("Users\\\\bob"));
    assert!(!rendered.contains("tail9999.ts.net"));
    assert!(!rendered.contains("10.20.30.40"));
    assert!(!rendered.contains("dev@example.org"));

    // Actual send without --allow-redacted MUST fail closed before touching any daemon.
    let blocked_send = layr0(
        empty_dir.path(),
        &[
            "report-bug",
            "--to",
            "bugs-alias",
            "--title",
            "Failure with secret",
            "--summary",
            &dirty_summary,
            "--socket",
            "/nonexistent-dir-blocked/agent.sock",
        ],
    )
    .output()
    .await
    .unwrap();
    assert_ne!(code(&blocked_send), 0);
    let err = stderr(&blocked_send);
    assert!(
        err.contains("--allow-redacted"),
        "expected --allow-redacted guidance, got: {err}"
    );
}

#[tokio::test]
async fn help_surfaces_opt_in_pointer_and_hides_private_repo_names() {
    let empty_dir = TempDir::new().unwrap();
    let root_help = layr0(empty_dir.path(), &["--help"]).output().await.unwrap();
    assert_eq!(code(&root_help), 0);
    let root_text = stdout(&root_help);
    assert!(root_text.contains("report-bug --dry-run"));
    assert!(root_text.contains("sealed-pq-v1"));

    let sub_help = layr0(empty_dir.path(), &["report-bug", "--help"])
        .output()
        .await
        .unwrap();
    assert_eq!(code(&sub_help), 0);
    let sub_text = stdout(&sub_help);
    let variants: Vec<&str> = BugReportRepo::value_variants()
        .iter()
        .map(|v| v.as_str())
        .collect();
    assert_eq!(variants, vec!["layr0-core", "layr9", "other"]);
    for v in variants {
        assert!(sub_text.contains(v), "help missing repo value {v}");
    }
    assert!(
        sub_text.contains("[possible values: layr0-core, layr9, other]"),
        "expected strictly public --repo enum values in help, got:\n{sub_text}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn end_to_end_sealed_send_receipt_and_sanitized_doctor() {
    let (relay_srv, _relay_dir) = relay().await;
    let host = Host::start().await;

    let reporter_dir = TempDir::new().unwrap();
    let reporter_did = host.create_agent(reporter_dir.path(), "reporter");
    let reporter_daemon = daemon(reporter_dir.path(), &relay_srv.base_url()).await;
    let reporter = Agent {
        dir: reporter_dir,
        did: reporter_did,
        daemon: reporter_daemon,
    };

    let worker_dir = TempDir::new().unwrap();
    let worker_did = host.create_agent(worker_dir.path(), "bugs");
    let worker_daemon = daemon(worker_dir.path(), &relay_srv.base_url()).await;
    let worker = Agent {
        dir: worker_dir,
        did: worker_did.clone(),
        daemon: worker_daemon,
    };

    // Register reporter on worker so worker can reply with a sealed-pq-v1 receipt.
    let reporter_rec = CustodyIdentity::read_public_record(reporter.dir.path()).unwrap();
    worker
        .call(AgentOp::EnsurePeer {
            peer_did: reporter.did.clone(),
            peer_x25519_pub_b64: reporter_rec.x25519_pub_b64,
            peer_mlkem768_pub_b64: reporter_rec.mlkem768_pub_b64,
            peer_mldsa65_pub_b64: Some(reporter_rec.mldsa65_pub_b64),
            peer_webvh_log: None,
        })
        .await;

    let fake_gh = format!("{}_{}", "ghp", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3h2");
    let expected_report_id = "550e8400-e29b-41d4-a716-446655440000";

    // Spawn intake worker responder that receives the sealed report and sends a sealed receipt.
    let worker_sock = worker.daemon.socket_path().to_path_buf();
    let reporter_did_for_reply = reporter.did.clone();
    let received_payload: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let received_payload_clone = received_payload.clone();
    let responder = tokio::spawn(async move {
        let client = AgentClient::new(worker_sock);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(AgentResponse::Received { messages }) = client
                .call(&AgentOp::Recv {
                    max_messages: Some(5),
                })
                .await
            {
                if let Some(msg) = messages.into_iter().next() {
                    assert!(msg.sealed, "bug report MUST arrive via sealed-pq-v1");
                    let parsed: Value = serde_json::from_slice(&msg.payload).unwrap();
                    *received_payload_clone.lock() = Some(parsed);
                    let receipt = json!({
                        "type": "bug_report_receipt",
                        "report_id": expected_report_id,
                        "status": "quarantined",
                        "trust_level": "untrusted",
                    });
                    let send_resp = client
                        .call(&AgentOp::Send {
                            peer_did: reporter_did_for_reply,
                            payload: serde_json::to_vec(&receipt).unwrap(),
                            sealed: Some(true),
                            in_reply_to: None,
                            request_receipt: false,
                        })
                        .await
                        .unwrap();
                    assert!(matches!(
                        send_resp,
                        AgentResponse::Sent { sealed: true, .. }
                    ));
                    break;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("intake worker timed out waiting for sealed bug report");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    // Submit via LAYR0_BUGS_DID env var with --include-doctor and --allow-redacted.
    let summary_with_secret =
        format!("Hit issue in /Users/alice/work with token {fake_gh} on 192.168.10.5");
    let out = reporter
        .run(&[
            "report-bug",
            "--repo",
            "layr0-core",
            "--title",
            "End-to-end sealed report",
            "--summary",
            &summary_with_secret,
            "--include-doctor",
            "--allow-redacted",
            "--receipt-timeout",
            "15",
            "--json",
            LOCAL_DID,
        ])
        .env("LAYR0_BUGS_DID", &worker_did)
        .output()
        .await
        .unwrap();

    responder.await.unwrap();
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let cli_out: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(cli_out["status"], "quarantined");
    assert_eq!(cli_out["report_id"], expected_report_id);
    assert_eq!(cli_out["receipt_correlated"], false);
    assert_eq!(cli_out["mode"], "sealed-pq-v1");
    assert_eq!(cli_out["trust_level"], "untrusted");
    assert_eq!(cli_out["redactions"], 3);

    // Inspect the exact decrypted payload received by the intake worker.
    let got = received_payload
        .lock()
        .clone()
        .expect("worker received payload");
    assert_eq!(got["type"], "bug_report");
    assert_eq!(got["schema_version"], 1);
    assert_eq!(got["repo"], "layr0-core");
    let got_str = serde_json::to_string(&got).unwrap();
    assert!(!got_str.contains(&fake_gh));
    assert!(!got_str.contains("/Users/alice"));
    assert!(!got_str.contains("192.168.10.5"));
    assert!(got["summary"]
        .as_str()
        .unwrap()
        .contains("[REDACTED:github_token]"));
    assert!(got["summary"]
        .as_str()
        .unwrap()
        .contains("/Users/[REDACTED:user]/work"));

    // Verify --include-doctor attached ONLY sanitized enum/boolean/wire_version fields (no paths/DIDs/keys/hosts).
    let doctor_str = serde_json::to_string(&got["diagnostics"]["doctor"]).unwrap();
    assert!(!doctor_str.contains("did:webvh:"));
    assert!(!doctor_str.contains("agent.sock"));
    assert!(!doctor_str.contains("127.0.0.1"));
    assert!(!doctor_str.contains(&reporter.dir.path().display().to_string()));
    assert_eq!(got["diagnostics"]["doctor"]["daemon_running"], true);
    assert!(got["diagnostics"]["doctor"]["checks"]["daemon"].is_string());
}

#[derive(Clone)]
struct MockStatusState {
    expected_did: String,
    expected_pk: MlDsa65PublicKey,
    expected_kid: String,
    expected_origin: String,
    known_report_id: String,
    verified_requests: Arc<Mutex<usize>>,
}

async fn mock_status_handler(
    AxumPath(report_id): AxumPath<String>,
    State(state): State<MockStatusState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let header_str = |name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };

    let Some(did) = header_str("layr0-did") else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})));
    };
    let Some(digest) = header_str("content-digest") else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})));
    };
    let Some(date) = header_str("date") else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})));
    };
    let Some(sig_input) = header_str("signature-input") else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})));
    };
    let Some(sig_header) = header_str("signature") else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})));
    };

    // Match the bug-intake RFC 9421 sig2 contract byte-for-byte.
    assert_eq!(did, state.expected_did);
    assert_eq!(digest, compute_content_digest(b""));
    assert!(
        sig_input.starts_with("sig2="),
        "Signature-Input must be pure sig2=, got: {sig_input}"
    );
    assert!(
        sig_header.starts_with("sig2=:") && sig_header.ends_with(':'),
        "Signature must be pure sig2=:...:, got: {sig_header}"
    );

    let parsed_inputs = parse_signature_input(&sig_input).expect("valid Signature-Input");
    assert_eq!(parsed_inputs.len(), 1, "only sig2 label allowed");
    let params = parsed_inputs.get("sig2").expect("sig2 params");
    assert_eq!(
        params.covered_components,
        vec![
            "@method".to_string(),
            "@target-uri".to_string(),
            "content-digest".to_string(),
            "date".to_string(),
            "layr0-did".to_string()
        ],
        "covered components must match the RFC 9421 sig2 status contract exactly"
    );
    assert_eq!(params.alg.as_deref(), Some("ml-dsa-65"));
    assert_eq!(params.keyid.as_deref(), Some(state.expected_kid.as_str()));
    let created = params.created.expect("created param");
    let expires = params.expires.expect("expires param");
    assert!(expires > created && expires - created <= 300);
    let nonce = params.nonce.as_deref().expect("nonce param");
    assert!((8..=128).contains(&nonce.len()));

    let target_uri = format!("{}/v1/reports/{report_id}/status", state.expected_origin);
    let req = HttpRequestComponents::new("GET", &target_uri)
        .with_header("content-digest", &digest)
        .with_header("date", &date)
        .with_header("layr0-did", &did);
    let sig_base = build_signature_base(&req, params).expect("signature base");

    let parsed_sigs = parse_signature_header(&sig_header).expect("valid Signature");
    assert_eq!(parsed_sigs.len(), 1);
    let sig_bytes = parsed_sigs.get("sig2").expect("sig2 bytes");
    let sig = MlDsa65Signature::from_bytes(sig_bytes).expect("ML-DSA-65 signature bytes");
    assert!(
        state.expected_pk.verify(&sig_base, &sig),
        "ML-DSA-65 signature must verify over exact bugs-intake base"
    );

    *state.verified_requests.lock() += 1;

    if report_id == state.known_report_id {
        (
            StatusCode::OK,
            Json(json!({
                "report_id": report_id,
                "status": "fixed",
                "issue_url": "https://github.com/ghstparticle/layr0-core/issues/42",
                "state_reason": "completed",
                "updated_at": "2026-12-29T12:00:00Z",
                "resolution_note": "Fixed in retry loop",
                "fixed_in": "v0.3.1",
            })),
        )
    } else if report_id == "99999999-aaaa-bbbb-cccc-dddddddddddd" {
        // Deliberate server report_id mismatch for fail-closed check.
        (
            StatusCode::OK,
            Json(json!({
                "report_id": "00000000-0000-0000-0000-000000000000",
                "status": "fixed",
            })),
        )
    } else {
        (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn end_to_end_status_pull_verifies_rfc9421_sig2_and_handles_404() {
    let (relay_srv, _relay_dir) = relay().await;
    let host = Host::start().await;

    let reporter_dir = TempDir::new().unwrap();
    let reporter_did = host.create_agent(reporter_dir.path(), "status-reporter");
    let reporter_daemon = daemon(reporter_dir.path(), &relay_srv.base_url()).await;
    let reporter = Agent {
        dir: reporter_dir,
        did: reporter_did.clone(),
        daemon: reporter_daemon,
    };

    let rec = CustodyIdentity::read_public_record(reporter.dir.path()).unwrap();
    let pk_bytes = BASE64_STANDARD.decode(&rec.mldsa65_pub_b64).unwrap();
    let pk = MlDsa65PublicKey::from_bytes(&pk_bytes).unwrap();
    let kid = pk.key_id().to_base58();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let known_id = "550e8400-e29b-41d4-a716-446655440000".to_string();
    let verified_requests = Arc::new(Mutex::new(0usize));

    let state = MockStatusState {
        expected_did: reporter_did,
        expected_pk: pk,
        expected_kid: kid,
        expected_origin: origin.clone(),
        known_report_id: known_id.clone(),
        verified_requests: verified_requests.clone(),
    };
    let app = Router::new()
        .route("/v1/reports/{id}/status", get(mock_status_handler))
        .with_state(state);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1. Known report ID -> 200 OK with full parsed status fields.
    let ok_out = reporter
        .output(&[
            "report-bug",
            "--status",
            &known_id,
            "--status-url",
            &origin,
            "--allow-insecure-local-status",
            "--json",
        ])
        .await;
    assert_eq!(code(&ok_out), 0, "stderr: {}", stderr(&ok_out));
    let parsed: Value = serde_json::from_str(&stdout(&ok_out)).unwrap();
    assert_eq!(parsed["report_id"], known_id);
    assert_eq!(parsed["status"], "fixed");
    assert_eq!(
        parsed["issue_url"],
        "https://github.com/ghstparticle/layr0-core/issues/42"
    );
    assert_eq!(parsed["state_reason"], "completed");
    assert_eq!(parsed["updated_at"], "2026-12-29T12:00:00Z");
    assert_eq!(parsed["resolution_note"], "Fixed in retry loop");
    assert_eq!(parsed["fixed_in"], "v0.3.1");

    // 2. Unknown report ID -> 404 handled cleanly without panicking (exit 1, structured JSON).
    let missing_id = "11111111-2222-3333-4444-555555555555";
    let not_found_out = reporter
        .output(&[
            "report-bug",
            "--status",
            missing_id,
            "--status-url",
            &origin,
            "--allow-insecure-local-status",
            "--json",
        ])
        .await;
    assert_eq!(code(&not_found_out), 1);
    let nf: Value = serde_json::from_str(&stdout(&not_found_out)).unwrap();
    assert_eq!(nf["report_id"], missing_id);
    assert_eq!(nf["status"], "not_found");
    assert!(nf["issue_url"].is_null());

    // 3. Plaintext http:// without --allow-insecure-local-status is rejected fail-closed.
    let insecure_out = reporter
        .output(&["report-bug", "--status", &known_id, "--status-url", &origin])
        .await;
    assert_ne!(code(&insecure_out), 0);
    assert!(stderr(&insecure_out).contains("--allow-insecure-local-status"));

    // 4. Path-traversal report ID is rejected before any network call.
    let bad_id_out = reporter
        .output(&[
            "report-bug",
            "--status",
            "../v2/messages",
            "--status-url",
            &origin,
            "--allow-insecure-local-status",
        ])
        .await;
    assert_ne!(code(&bad_id_out), 0);

    // 4b. Mismatched report_id in 200 OK server payload fails closed.
    let mismatch_out = reporter
        .output(&[
            "report-bug",
            "--status",
            "99999999-aaaa-bbbb-cccc-dddddddddddd",
            "--status-url",
            &origin,
            "--allow-insecure-local-status",
            "--json",
        ])
        .await;
    assert_ne!(code(&mismatch_out), 0);
    assert!(
        stderr(&mismatch_out).contains("mismatched report_id"),
        "expected mismatch error, got: {}",
        stderr(&mismatch_out)
    );

    assert_eq!(*verified_requests.lock(), 3);

    // 5. Daemon policy check: default https://bugs.ghstparticle.com is allowed even with empty
    // allowed_http_hosts, while an unlisted third-party https:// host is denied fail-closed.
    let allowed_default = reporter
        .call(AgentOp::SignBugStatusRequest {
            report_id: known_id.clone(),
            status_url: "https://bugs.ghstparticle.com".to_string(),
        })
        .await;
    assert!(
        matches!(allowed_default, AgentResponse::SignedHttpRequest { .. }),
        "canonical default status URL must be allowed, got: {allowed_default:?}"
    );
    let denied_other = reporter
        .call(AgentOp::SignBugStatusRequest {
            report_id: known_id,
            status_url: "https://unlisted.example.com".to_string(),
        })
        .await;
    assert!(
        matches!(denied_other, AgentResponse::Error { ref code, .. } if code == "host_not_allowed"),
        "unlisted third-party status host must be denied fail-closed, got: {denied_other:?}"
    );

    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn queued_update_and_stale_receipt_are_surfaced_not_dropped_or_misattributed() {
    let (relay_srv, _relay_dir) = relay().await;
    let host = Host::start().await;

    let reporter_dir = TempDir::new().unwrap();
    let reporter_did = host.create_agent(reporter_dir.path(), "p1-reporter");
    let reporter_daemon = daemon(reporter_dir.path(), &relay_srv.base_url()).await;
    let reporter = Agent {
        dir: reporter_dir,
        did: reporter_did.clone(),
        daemon: reporter_daemon,
    };

    let worker_dir = TempDir::new().unwrap();
    let worker_did = host.create_agent(worker_dir.path(), "p1-bugs");
    let worker_daemon = daemon(worker_dir.path(), &relay_srv.base_url()).await;
    let worker = Agent {
        dir: worker_dir,
        did: worker_did.clone(),
        daemon: worker_daemon,
    };

    // Register reporter on worker and queue BOTH a `bug_report_update` ("fixed") AND a stale
    // `bug_report_receipt` (`OLD-REPORT-0001`) BEFORE `layr0 report-bug` is invoked.
    let reporter_rec = CustodyIdentity::read_public_record(reporter.dir.path()).unwrap();
    worker
        .call(AgentOp::EnsurePeer {
            peer_did: reporter.did.clone(),
            peer_x25519_pub_b64: reporter_rec.x25519_pub_b64,
            peer_mlkem768_pub_b64: reporter_rec.mlkem768_pub_b64,
            peer_mldsa65_pub_b64: Some(reporter_rec.mldsa65_pub_b64),
            peer_webvh_log: None,
        })
        .await;

    let queued_update = json!({
        "type": "bug_report_update",
        "report_id": "PRIOR-FIXED-0001",
        "status": "fixed",
        "issue_url": "https://github.com/ghstparticle/layr0-core/issues/99",
    });
    let stale_receipt = json!({
        "type": "bug_report_receipt",
        "report_id": "OLD-REPORT-0001",
        "status": "quarantined",
        "trust_level": "untrusted",
    });
    for payload in [&queued_update, &stale_receipt] {
        let resp = worker
            .call(AgentOp::Send {
                peer_did: reporter.did.clone(),
                payload: serde_json::to_vec(payload).unwrap(),
                sealed: Some(true),
                in_reply_to: None,
                request_receipt: false,
            })
            .await;
        assert!(matches!(resp, AgentResponse::Sent { sealed: true, .. }));
    }

    // Give the reporter daemon a brief moment to observe the queued envelopes on the relay.
    tokio::time::sleep(Duration::from_millis(350)).await;

    // Submit a new report where the worker does NOT reply.
    let out = reporter
        .run(&[
            "report-bug",
            "--to",
            &worker_did,
            "--title",
            "New report with stale inbox",
            "--summary",
            "Worker does not reply to this report.",
            "--receipt-timeout",
            "2",
            "--json",
            LOCAL_DID,
        ])
        .output()
        .await
        .unwrap();

    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let parsed: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(parsed["status"], "sent");
    assert!(
        parsed["report_id"].is_null(),
        "stale OLD-REPORT-0001 must NEVER be returned as the new report_id: {parsed}"
    );

    let earlier_str = serde_json::to_string(&parsed["earlier_messages"]).unwrap();
    assert!(
        earlier_str.contains("PRIOR-FIXED-0001") && earlier_str.contains("\"fixed\""),
        "queued bug_report_update must be surfaced in earlier_messages, got: {parsed}"
    );
    assert!(
        earlier_str.contains("OLD-REPORT-0001"),
        "stale receipt must be surfaced in earlier_messages, got: {parsed}"
    );
}

#[tokio::test]
async fn dry_run_include_doctor_makes_zero_daemon_or_network_calls() {
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("mock-agent.sock");
    let daemon_calls = Arc::new(AtomicUsize::new(0));
    let http_calls = Arc::new(AtomicUsize::new(0));

    // Mock Unix socket listener counting any connection attempts.
    let unix_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let daemon_calls_bg = daemon_calls.clone();
    let unix_task = tokio::spawn(async move {
        while unix_listener.accept().await.is_ok() {
            daemon_calls_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Mock HTTP directory listener counting any TCP/HTTP connection attempts.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_calls_bg = http_calls.clone();
    let http_task = tokio::spawn(async move {
        while http_listener.accept().await.is_ok() {
            http_calls_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let out = layr0(
        dir.path(),
        &[
            "report-bug",
            "--dry-run",
            "--include-doctor",
            "--json",
            "--title",
            "Offline dry-run doctor check",
            "--summary",
            "Must never contact daemon or network.",
            "--socket",
            sock_path.to_str().unwrap(),
        ],
    )
    .env(
        "LAYR0_DIRECTORY_URL",
        format!("http://127.0.0.1:{http_port}"),
    )
    .output()
    .await
    .unwrap();

    unix_task.abort();
    http_task.abort();

    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        daemon_calls.load(Ordering::SeqCst),
        0,
        "--dry-run --include-doctor must make 0 daemon socket calls"
    );
    assert_eq!(
        http_calls.load(Ordering::SeqCst),
        0,
        "--dry-run --include-doctor must make 0 HTTP calls"
    );

    let parsed: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(parsed["status"], "dry_run");
    assert_eq!(
        parsed["payload"]["diagnostics"]["doctor"]["dry_run_offline"],
        true
    );
    assert_eq!(
        parsed["payload"]["diagnostics"]["doctor"]["checks"]["daemon"],
        "skip"
    );
    assert_eq!(
        parsed["payload"]["diagnostics"]["doctor"]["checks"]["directory_card"],
        "skip"
    );
}

#[tokio::test]
async fn scrubber_parity_blocks_recovery_phrase_nextline_secrets_and_diag_keys() {
    let dir = TempDir::new().unwrap();
    let summary = format!(
        "Relay is at 10.0.0.5. Mesh 100.64.5.6.\n\
         seed phrase: abandon ability able about above absent\n\
         {}:\nhunter2hunter2\n\
         {}=\nabcd1234efgh5678\n\
         cli --password mysecretpass99\n\
         {} supersecrettokenvalue123456\n\
         alice@example.com-foo -Hbox.internal -box.internal",
        "password", "API_KEY", "bearer"
    );
    let diag = json!({
        "sessiontoken": "tok1",
        "PHPSESSIONID": "sid1",
        "cookies": "c=1",
        "dbpwd": "pw1",
        "tokens_used": 100,
        "max_tokens": 4096,
        "author_count": 3,
        "first-pass": true,
        "bypass": false
    })
    .to_string();

    let dry = layr0(
        dir.path(),
        &[
            "report-bug",
            "--dry-run",
            "--json",
            "--title",
            "Parity test",
            "--summary",
            &summary,
            "--diagnostics",
            &diag,
        ],
    )
    .output()
    .await
    .unwrap();
    assert_eq!(code(&dry), 0, "stderr: {}", stderr(&dry));
    let out: Value = serde_json::from_str(&stdout(&dry)).unwrap();
    assert_eq!(out["blocked"], true);
    let rendered = serde_json::to_string(&out["payload"]).unwrap();
    assert!(!rendered.contains("10.0.0.5"));
    assert!(!rendered.contains("100.64.5.6"));
    assert!(!rendered.contains("abandon"));
    assert!(!rendered.contains("hunter2hunter2"));
    assert!(!rendered.contains("abcd1234efgh5678"));
    assert!(!rendered.contains("mysecretpass99"));
    assert!(!rendered.contains("supersecrettokenvalue123456"));
    assert!(!rendered.contains("alice@example.com"));
    assert!(!rendered.contains("box.internal"));
    assert_eq!(
        out["payload"]["diagnostics"]["sessiontoken"],
        "[REDACTED:sensitive_key]"
    );
    assert_eq!(
        out["payload"]["diagnostics"]["PHPSESSIONID"],
        "[REDACTED:sensitive_key]"
    );
    assert_eq!(
        out["payload"]["diagnostics"]["cookies"],
        "[REDACTED:sensitive_key]"
    );
    assert_eq!(
        out["payload"]["diagnostics"]["dbpwd"],
        "[REDACTED:sensitive_key]"
    );
    assert_eq!(out["payload"]["diagnostics"]["tokens_used"], 100);
    assert_eq!(out["payload"]["diagnostics"]["max_tokens"], 4096);
    assert_eq!(out["payload"]["diagnostics"]["author_count"], 3);
    assert_eq!(out["payload"]["diagnostics"]["first-pass"], true);
    assert_eq!(out["payload"]["diagnostics"]["bypass"], false);

    // Non-dry-run without --allow-redacted MUST fail closed locally.
    let send = layr0(
        dir.path(),
        &[
            "report-bug",
            "--to",
            "bugs-alias",
            "--title",
            "Parity test",
            "--summary",
            &summary,
        ],
    )
    .output()
    .await
    .unwrap();
    assert_ne!(code(&send), 0);
    assert!(stderr(&send).contains("--allow-redacted"));
}

#[tokio::test(flavor = "multi_thread")]
async fn post_send_daemon_disconnect_still_reports_sent_with_receipt_error() {
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("mock-disconnect.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

    // Mock daemon: completes Status -> EnsurePeer -> pre-drain RecvFrom -> Send(sealed=true),
    // then immediately closes the socket on the first post-send RecvFrom!
    let mock_server = tokio::spawn(async move {
        let mut saw_send = false;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let Ok(raw) = read_cbor_frame(&mut stream).await else {
                continue;
            };
            let Ok(op) = ciborium::from_reader::<AgentOp, _>(&raw[..]) else {
                continue;
            };
            let resp = match op {
                AgentOp::Status => AgentResponse::Status {
                    did: "did:webvh:mock:example.com:agents:tester".to_string(),
                    kid: "mock-kid".to_string(),
                    legacy_did: None,
                    mldsa65_pub_b64: String::new(),
                    x25519_pub_b64: String::new(),
                    mlkem768_pub_b64: String::new(),
                    legacy_ed25519_pub_b64: None,
                    custody_level: CustodyLevel::WeakSameUid,
                    wire_versions: vec![2],
                    require_pq: false,
                    listen_addr: "127.0.0.1:0".to_string(),
                    peer_count: 1,
                    pinned_v2_peers: 1,
                    pending_approvals: vec![],
                    protocol_version: 1,
                    session_id: String::new(),
                    peer_mode: None,
                    allowed_mailboxes: vec![],
                    multimail_service_did: None,
                    relay_url: Some("https://relay.layr0.dev".to_string()),
                    relay_transport: None,
                    trusted_owner_roots: vec![],
                    has_owner_delegation: false,
                    daemon_boot_id: Some("boot-1".to_string()),
                    owner_notices: Vec::new(),
                },
                AgentOp::EnsurePeer { peer_did, .. } => AgentResponse::Connected {
                    peer_did,
                    peer_id: 1,
                    wire_version: 2,
                    session_ready: true,
                },
                AgentOp::RecvFrom { .. } if !saw_send => {
                    AgentResponse::Received { messages: vec![] }
                }
                AgentOp::Send {
                    peer_did,
                    payload,
                    sealed: Some(true),
                    ..
                } => {
                    saw_send = true;
                    AgentResponse::Sent {
                        peer_did,
                        bytes_sent: payload.len(),
                        packets_sent: 1,
                        wire_version: 2,
                        sealed: true,
                        message_id: None,
                        peer_has_contract: None,
                    }
                }
                AgentOp::RecvFrom { .. } => {
                    // Drop the connection immediately after Send succeeded!
                    drop(stream);
                    break;
                }
                other => panic!("unexpected op in mock disconnect daemon: {other:?}"),
            };
            let mut encoded = Vec::new();
            ciborium::into_writer(&resp, &mut encoded).unwrap();
            let _ = write_cbor_frame(&mut stream, &encoded).await;
        }
    });

    // Generate valid dummy pinned keys so no network DID fetch occurs.
    let x25519_pin = BASE64_STANDARD.encode([7u8; 32]);
    let mlkem_pin = BASE64_STANDARD.encode([8u8; 1184]);
    let mldsa_pin = BASE64_STANDARD.encode([9u8; 1952]);
    let peer_did = layr0_core::identity::keypair::SigningIdentity::generate().to_did_key();

    let out = layr0(
        dir.path(),
        &[
            "report-bug",
            "--to",
            &peer_did,
            "--pin-x25519",
            &x25519_pin,
            "--pin-mlkem768",
            &mlkem_pin,
            "--pin-mldsa65",
            &mldsa_pin,
            "--title",
            "Post-send disconnect safety",
            "--summary",
            "Must still report sent when receipt wait disconnects.",
            "--receipt-timeout",
            "5",
            "--socket",
            sock_path.to_str().unwrap(),
            "--json",
        ],
    )
    .output()
    .await
    .unwrap();

    mock_server.abort();

    assert_eq!(
        code(&out),
        0,
        "post-send receipt disconnect must exit 0 so callers do not duplicate-submit; stderr: {}",
        stderr(&out)
    );
    let parsed: Value = serde_json::from_str(&stdout(&out))
        .expect("stdout must still contain valid JSON after post-send receipt disconnect");
    assert_eq!(parsed["status"], "sent");
    assert!(parsed["report_id"].is_null());
    assert_eq!(parsed["mode"], "sealed-pq-v1");
    assert_eq!(parsed["receipt_status"], "error");
    assert!(
        parsed["receipt_error"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "receipt_error must be populated, got: {parsed}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_send_with_json_preserves_drained_earlier_messages() {
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("mock-send-fail.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

    let peer_did = layr0_core::identity::keypair::SigningIdentity::generate().to_did_key();
    let peer_did_for_server = peer_did.clone();

    // Mock daemon: returns one queued `bug_report_update` on pre-send `RecvFrom`,
    // then fails `Send` with a daemon error.
    let mock_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let Ok(raw) = read_cbor_frame(&mut stream).await else {
                continue;
            };
            let Ok(op) = ciborium::from_reader::<AgentOp, _>(&raw[..]) else {
                continue;
            };
            let resp = match op {
                AgentOp::Status => AgentResponse::Status {
                    did: "did:webvh:mock:example.com:agents:tester".to_string(),
                    kid: "mock-kid".to_string(),
                    legacy_did: None,
                    mldsa65_pub_b64: String::new(),
                    x25519_pub_b64: String::new(),
                    mlkem768_pub_b64: String::new(),
                    legacy_ed25519_pub_b64: None,
                    custody_level: CustodyLevel::WeakSameUid,
                    wire_versions: vec![2],
                    require_pq: false,
                    listen_addr: "127.0.0.1:0".to_string(),
                    peer_count: 1,
                    pinned_v2_peers: 1,
                    pending_approvals: vec![],
                    protocol_version: 1,
                    session_id: String::new(),
                    peer_mode: None,
                    allowed_mailboxes: vec![],
                    multimail_service_did: None,
                    relay_url: Some("https://relay.layr0.dev".to_string()),
                    relay_transport: None,
                    trusted_owner_roots: vec![],
                    has_owner_delegation: false,
                    daemon_boot_id: Some("boot-1".to_string()),
                    owner_notices: Vec::new(),
                },
                AgentOp::EnsurePeer { peer_did, .. } => AgentResponse::Connected {
                    peer_did,
                    peer_id: 1,
                    wire_version: 2,
                    session_ready: true,
                },
                AgentOp::RecvFrom { .. } => AgentResponse::Received {
                    messages: vec![layr0::agent::ops::DaemonInboxMessage {
                        from_did: peer_did_for_server.clone(),
                        payload: serde_json::to_vec(&json!({
                            "type": "bug_report_update",
                            "report_id": "PRIOR-UPDATE-9999",
                            "status": "fixed",
                        }))
                        .unwrap(),
                        received_at: "2026-12-29T12:00:00Z".to_string(),
                        wire_version: 2,
                        sealed: true,
                        owner_auth_json: None,
                        contract: Default::default(),
                    }],
                },
                AgentOp::Send { .. } => AgentResponse::Error {
                    code: "relay_error".to_string(),
                    message: "simulated relay 503 during send".to_string(),
                },
                other => panic!("unexpected op in mock send-fail daemon: {other:?}"),
            };
            let mut encoded = Vec::new();
            ciborium::into_writer(&resp, &mut encoded).unwrap();
            let _ = write_cbor_frame(&mut stream, &encoded).await;
        }
    });

    let x25519_pin = BASE64_STANDARD.encode([7u8; 32]);
    let mlkem_pin = BASE64_STANDARD.encode([8u8; 1184]);
    let mldsa_pin = BASE64_STANDARD.encode([9u8; 1952]);

    let out = layr0(
        dir.path(),
        &[
            "report-bug",
            "--to",
            &peer_did,
            "--pin-x25519",
            &x25519_pin,
            "--pin-mlkem768",
            &mlkem_pin,
            "--pin-mldsa65",
            &mldsa_pin,
            "--title",
            "Send failure preserves earlier_messages",
            "--summary",
            "Simulated relay 503 after draining earlier messages.",
            "--receipt-timeout",
            "5",
            "--socket",
            sock_path.to_str().unwrap(),
            "--json",
        ],
    )
    .output()
    .await
    .unwrap();

    mock_server.abort();

    assert_ne!(
        code(&out),
        0,
        "failed send must exit non-zero; stdout: {}",
        stdout(&out)
    );
    let parsed: Value = serde_json::from_str(&stdout(&out))
        .expect("stdout must contain valid JSON error envelope with earlier_messages");
    assert_eq!(parsed["status"], "error");
    assert!(
        parsed["error"]
            .as_str()
            .is_some_and(|s| s.contains("simulated relay 503")),
        "expected error message in JSON, got: {parsed}"
    );
    let earlier_str = serde_json::to_string(&parsed["earlier_messages"]).unwrap();
    assert!(
        earlier_str.contains("PRIOR-UPDATE-9999") && earlier_str.contains("\"fixed\""),
        "drained earlier_messages must be preserved on send error, got: {parsed}"
    );
}
