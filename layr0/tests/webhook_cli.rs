//! `layr0 webhook` through the real binary and custody daemon, against a relay that verifies the
//! daemon's signature on `/v2/webhooks` the way the managed relay does.

mod common;

use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::{any, get};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use common::{daemon, relay, Host};
use layr0::agent::ops::{AgentOp, AgentResponse, WebhookSecret};
use layr0::agent::socket::AgentClient;
use layr0::agent::DaemonHandle;
use layr0_core::identity::MlDsa65PublicKey;
use layr0_sdk::cose::IssuerKeySet;
use layr0_sdk::httpsig::{verify_http_request, HttpRequestComponents};

const URL: &str = "https://wake.example.com/wake/token123";
const SECRET: &str = "0123456789abcdef0123456789abcdef";

#[derive(Clone)]
struct MockRelay {
    base_url: String,
    keys: Arc<Mutex<Option<IssuerKeySet>>>,
    /// Method and body of every request whose signature verified.
    signed: Arc<Mutex<Vec<(Method, String)>>>,
    registered: Arc<Mutex<Option<Value>>>,
}

impl MockRelay {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = Self {
            base_url: format!("http://{}", listener.local_addr().unwrap()),
            keys: Arc::default(),
            signed: Arc::default(),
            registered: Arc::default(),
        };
        let app = Router::new()
            .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
            .route("/v2/messages", get(|| async { Json(json!({})) }))
            .route("/v2/webhooks", any(webhooks))
            .with_state(relay.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        relay
    }
}

async fn webhooks(
    State(relay): State<MockRelay>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let mut request =
        HttpRequestComponents::new(method.as_str(), &format!("{}/v2/webhooks", relay.base_url));
    for (name, value) in &headers {
        request
            .headers
            .insert(name.to_string(), value.to_str().unwrap().to_string());
    }
    let header = |name: &str| headers.get(name).map_or("", |v| v.to_str().unwrap());
    let keys = relay.keys.lock().clone().unwrap();
    let now = chrono::Utc::now().timestamp() as u64;
    let verified = verify_http_request(
        &request,
        &body,
        header("signature-input"),
        header("signature"),
        &keys,
        now,
        true,
    );
    if verified.is_err() {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    let text = String::from_utf8(body.to_vec()).unwrap();
    relay.signed.lock().push((method.clone(), text.clone()));
    let mut registered = relay.registered.lock();
    let answer = match method {
        Method::POST => {
            *registered = Some(serde_json::from_str(&text).unwrap());
            json!({ "ok": true })
        }
        Method::DELETE => {
            *registered = None;
            json!({ "ok": true })
        }
        _ => match &*registered {
            Some(hook) => json!({
                "registered": true,
                "url": hook["url"],
                "consecutive_failures": 5,
                "disabled_until": "2026-01-01T00:05:00Z\u{1b}[2J",
            }),
            None => json!({ "registered": false }),
        },
    };
    (StatusCode::OK, Json(answer))
}

struct Agent {
    dir: TempDir,
    daemon: DaemonHandle,
}

impl Agent {
    async fn start(relay_url: &str) -> Self {
        let dir = TempDir::new().unwrap();
        Host::start().await.create_agent(dir.path(), "alice");
        let daemon = daemon(dir.path(), relay_url).await;
        Self { dir, daemon }
    }

    async fn webhook(&self, args: &[&str]) -> Output {
        webhook(self.dir.path(), args).output().await.unwrap()
    }
}

fn webhook(state_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_layr0"));
    cmd.arg("webhook")
        .args(args)
        .env("LAYR0_STATE_DIR", state_dir)
        .env("HOME", state_dir)
        .env("HOOK_SECRET", SECRET)
        .env("SHORT_SECRET", &SECRET[1..])
        .env_remove("LAYR0_OPERATOR_SOCKET")
        .env_remove("LAYR0_CONFIG_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn code(out: &Output) -> Option<i32> {
    out.status.code()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn set_status_and_clear_are_signed_by_the_daemon() {
    let relay = MockRelay::start().await;
    let agent = Agent::start(&relay.base_url).await;
    let client = AgentClient::new(agent.daemon.socket_path());
    let Ok(AgentResponse::Status {
        mldsa65_pub_b64, ..
    }) = client.call(&AgentOp::Status).await
    else {
        panic!("expected Status");
    };
    let mldsa65 = BASE64.decode(&mldsa65_pub_b64).unwrap();
    let mldsa65 = MlDsa65PublicKey::from_bytes(&mldsa65).unwrap();
    *relay.keys.lock() = Some(IssuerKeySet {
        mldsa65: Some(mldsa65),
        ed25519: None,
    });

    let out = agent
        .webhook(&["set", "--url", URL, "--secret-env", "HOOK_SECRET"])
        .await;
    assert_eq!(code(&out), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains(URL));
    let (method, body) = relay.signed.lock().pop().unwrap();
    assert_eq!(method, Method::POST);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body, json!({ "url": URL, "secret": SECRET }));

    let out = agent.webhook(&["status", "--json"]).await;
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["registered"], true);
    assert_eq!(
        (&report["url"], &report["consecutive_failures"]),
        (&json!(URL), &json!(5))
    );
    // The relay's text cannot control the terminal.
    let out = agent.webhook(&["status"]).await;
    assert!(text(&out.stdout).contains("paused until 2026-01-01T00:05:00Z\\x1b[2J"));

    let out = agent.webhook(&["clear"]).await;
    assert_eq!(code(&out), Some(0), "{}", text(&out.stderr));
    let (method, body) = relay.signed.lock().pop().unwrap();
    assert_eq!((method, body.as_str()), (Method::DELETE, ""));
    let out = agent.webhook(&["status", "--json"]).await;
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["registered"], false);

    // From standard input, without the line ending.
    let mut set = webhook(agent.dir.path(), &["set", "--url", URL, "--secret-stdin"]);
    let mut child = set.stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let line = format!("{SECRET}\n");
    stdin.write_all(line.as_bytes()).await.unwrap();
    drop(stdin);
    let out = child.wait_with_output().await.unwrap();
    assert_eq!(code(&out), Some(0), "{}", text(&out.stderr));
    assert_eq!(relay.registered.lock().as_ref().unwrap()["secret"], SECRET);

    // The audit log names the host, and neither the secret nor the token in the path.
    let audit = std::fs::read_to_string(agent.dir.path().join("audit.jsonl")).unwrap();
    assert!(audit.contains("webhook=https://wake.example.com"));
    assert!(!audit.contains(SECRET) && !audit.contains("token123"));
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_urls_and_secrets_never_reach_the_relay() {
    let relay = MockRelay::start().await;
    let agent = Agent::start(&relay.base_url).await;
    for (url, secret, reason) in [
        (URL, "SHORT_SECRET", "at least 32 bytes"),
        ("http://wake.example.com/", "HOOK_SECRET", "https://"),
        ("https://127.0.0.1/", "HOOK_SECRET", "public"),
        (URL, SECRET, "not the secret itself"),
    ] {
        let out = agent
            .webhook(&["set", "--url", url, "--secret-env", secret])
            .await;
        let err = text(&out.stderr);
        assert_eq!(code(&out), Some(1), "{url}");
        assert!(err.contains(reason), "{err}");
        assert!(!err.contains(&SECRET[1..]), "{err}");
    }
    // A secret source is required, and there is no flag that takes the secret.
    for args in [
        &["set", "--url", URL][..],
        &["set", "--url", URL, "--secret", SECRET],
    ] {
        assert_eq!(code(&agent.webhook(args).await), Some(2));
    }
    assert!(relay.signed.lock().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_socket_clients_cannot_touch_the_webhook() {
    let relay = MockRelay::start().await;
    let agent = Agent::start(&relay.base_url).await;
    let client = AgentClient::new(agent.daemon.socket_path());
    let set = AgentOp::SetWebhook {
        url: URL.to_string(),
        secret: WebhookSecret::new(SECRET.to_string()),
    };
    for op in [set, AgentOp::ClearWebhook, AgentOp::WebhookStatus] {
        match client.call(&op).await.unwrap() {
            AgentResponse::Error { code, .. } => assert_eq!(code, "operator_channel_required"),
            other => panic!("expected an error, got {other:?}"),
        }
    }
    assert!(relay.signed.lock().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_without_webhooks_is_named_as_the_reason() {
    let (relay, _dir) = relay().await;
    let agent = Agent::start(&relay.base_url()).await;
    let out = agent
        .webhook(&["set", "--url", URL, "--secret-env", "HOOK_SECRET"])
        .await;
    assert_eq!(code(&out), Some(1));
    let err = text(&out.stderr);
    assert!(err.contains("webhooks_unsupported"), "{err}");
}
