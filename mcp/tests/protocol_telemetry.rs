//! Protocol adoption/safety telemetry suite (plan U10, GHST-1158; R18).
//!
//! Drives the real `layr0-mcp` binary and reads the aggregate counters off
//! `GET /status`, proving the label set is bounded and no request data —
//! payloads, tool arguments, credentials, DIDs, raw metadata — ever appears
//! in the telemetry output or on stderr. Binary-level half of the R18 name
//! `telemetry_labels_are_bounded_and_non_sensitive` (unit half in
//! `mcp/src/protocol/telemetry.rs`).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_layr0-mcp");
const MODERN: &str = "2026-07-28";
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";

/// One HTTP server process at a time (port files and stderr attribution).
static HTTP_SERIAL: Mutex<()> = Mutex::new(());

struct TempConfigDir(PathBuf);

impl TempConfigDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "layr0-mcp-telemetry-{}-{tag}-{nanos}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create temp config dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempConfigDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn base_command(dir: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env("LAYR0_CONFIG_DIR", dir)
        .env("HOME", dir)
        .env_remove("LAYR0_MCP_PROTOCOL")
        .env_remove("PROOFNET_SIGNING_KEY")
        .env_remove("PROOFNET_WEBHOOK_URL")
        .env_remove("PROOFNET_WEBHOOK_SECRET")
        .env_remove("CI");
    cmd
}

fn read_when_ready(path: &Path, what: &str, valid: fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(contents) = std::fs::read_to_string(path) {
            let trimmed = contents.trim().to_string();
            if !trimmed.is_empty() && valid(&trimmed) {
                return trimmed;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what} at {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// A running HTTP server with stderr captured, so the suite can assert on
/// what was actually logged.
struct HttpServer {
    child: Child,
    port: u16,
    token: String,
    _dir: TempConfigDir,
}

impl HttpServer {
    fn start(tag: &str, extra_args: &[&str]) -> Self {
        layr0_sdk::install_pq_tls_provider();
        let dir = TempConfigDir::new(tag);
        let child = base_command(dir.path())
            .args(extra_args)
            .args(["--port", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn layr0-mcp HTTP server");
        let port = read_when_ready(&dir.path().join("port"), "port file", |v| {
            v.parse::<u16>().is_ok()
        })
        .parse()
        .expect("port file holds a u16");
        let token = read_when_ready(&dir.path().join("api-token"), "api-token file", |v| {
            v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit())
        });
        Self {
            child,
            port,
            token,
            _dir: dir,
        }
    }

    fn mcp_url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    fn status_url(&self) -> String {
        format!("http://127.0.0.1:{}/status", self.port)
    }

    async fn post(&self, body: &Value) -> reqwest::Response {
        reqwest::Client::new()
            .post(self.mcp_url())
            .header("authorization", format!("Bearer {}", self.token))
            .json(body)
            .send()
            .await
            .expect("POST /mcp")
    }

    /// POST a modern-era request with the mandatory transport metadata
    /// headers (H8/H9) derived from the body, so it passes header
    /// enforcement and reaches dispatch.
    async fn post_modern(&self, body: &Value) -> reqwest::Response {
        let method = body["method"].as_str().expect("method");
        let mut req = reqwest::Client::new()
            .post(self.mcp_url())
            .header("authorization", format!("Bearer {}", self.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", method);
        if let Some(name) = body["params"]["name"].as_str() {
            req = req.header("mcp-name", name);
        }
        req.json(body).send().await.expect("POST /mcp (modern)")
    }

    async fn telemetry(&self) -> Value {
        let status: Value = reqwest::get(self.status_url())
            .await
            .expect("GET /status")
            .json()
            .await
            .expect("status JSON");
        status["protocol_telemetry"].clone()
    }

    async fn status_body(&self) -> String {
        reqwest::get(self.status_url())
            .await
            .expect("GET /status")
            .text()
            .await
            .expect("status text")
    }

    /// Kill the server and return everything it wrote to stderr.
    fn kill_and_read_stderr(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let mut stderr = String::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        stderr
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn http_case<F, Fut>(tag: &str, extra_args: &'static [&'static str], body: F)
where
    F: FnOnce(HttpServer) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let _guard = HTTP_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    runtime.block_on(async move {
        let server = HttpServer::start(tag, extra_args);
        body(server).await;
    });
}

fn modern_meta() -> Value {
    json!({ META_VERSION: MODERN, META_CLIENT_CAPS: {} })
}

fn count(telemetry: &Value, path: &[&str]) -> u64 {
    let mut v = telemetry;
    for key in path {
        v = &v[*key];
    }
    v.as_u64()
        .unwrap_or_else(|| panic!("{path:?} in {telemetry}"))
}

/// R18 happy path: modern, legacy, unsupported, and malformed requests each
/// land in the correct bounded counter, legacy handshake use is counted, and
/// the transport gates (auth, header mismatch) feed their rejection classes.
#[test]
fn modern_legacy_unsupported_and_malformed_hit_the_right_counters() {
    http_case("counters", &[], |server| async move {
        // Modern.
        server
            .post_modern(
                &json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover",
                           "params": { "_meta": modern_meta() } }),
            )
            .await;
        // Legacy ordinary request + legacy handshake.
        server
            .post(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .await;
        server
            .post(&json!({ "jsonrpc": "2.0", "id": 3, "method": "initialize" }))
            .await;
        // Unsupported declared version (header agrees with the body, so the
        // rejection is -32022, not a header mismatch).
        reqwest::Client::new()
            .post(server.mcp_url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", "1999-01-01")
            .header("mcp-method", "tools/list")
            .json(&json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list",
                           "params": { "_meta": { META_VERSION: "1999-01-01",
                                                  META_CLIENT_CAPS: {} } } }))
            .send()
            .await
            .expect("POST unsupported version");
        // Malformed: not JSON at all.
        reqwest::Client::new()
            .post(server.mcp_url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("content-type", "application/json")
            .body("{ not json")
            .send()
            .await
            .expect("POST malformed");
        // Missing bearer token.
        reqwest::Client::new()
            .post(server.mcp_url())
            .json(&json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }))
            .send()
            .await
            .expect("POST unauthenticated");
        // Header mismatch: modern header over a legacy body.
        reqwest::Client::new()
            .post(server.mcp_url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }))
            .send()
            .await
            .expect("POST header mismatch");

        let t = server.telemetry().await;
        assert_eq!(t["mode"], "dual");
        assert_eq!(t["transport"], "http");
        assert_eq!(count(&t, &["requests", "modern"]), 1, "{t}");
        assert_eq!(count(&t, &["requests", "legacy"]), 2, "{t}");
        assert_eq!(count(&t, &["requests", "unsupported"]), 1, "{t}");
        assert_eq!(count(&t, &["legacy_handshake"]), 1, "{t}");
        assert_eq!(count(&t, &["rejections", "unsupported-version"]), 1, "{t}");
        assert_eq!(count(&t, &["rejections", "parse-error"]), 1, "{t}");
        assert_eq!(count(&t, &["rejections", "auth"]), 1, "{t}");
        assert_eq!(count(&t, &["rejections", "header-mismatch"]), 1, "{t}");
    });
}

/// R18 edge: an unknown self-reported client name collapses into the bounded
/// `other` bucket and never appears as a label or value in the output.
#[test]
fn unknown_client_name_collapses_to_other() {
    http_case("family", &[], |server| async move {
        let weird = "shiny-new-agent-b1946ac9";
        server
            .post_modern(
                &json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover",
                           "params": { "_meta": { META_VERSION: MODERN,
                                                  META_CLIENT_CAPS: {},
                                                  META_CLIENT_INFO: { "name": weird } } } }),
            )
            .await;
        server
            .post_modern(&json!({ "jsonrpc": "2.0", "id": 2, "method": "server/discover",
                           "params": { "_meta": { META_VERSION: MODERN,
                                                  META_CLIENT_CAPS: {},
                                                  META_CLIENT_INFO: { "name": "Claude Code" } } } }))
            .await;

        let t = server.telemetry().await;
        assert_eq!(count(&t, &["client_family", "other"]), 1, "{t}");
        assert_eq!(count(&t, &["client_family", "claude"]), 1, "{t}");

        let body = server.status_body().await;
        assert!(
            !body.contains(weird) && !body.contains("b1946ac9"),
            "raw client name must not appear in /status: {body}"
        );
    });
}

/// R18 failure path, binary half of
/// `telemetry_labels_are_bounded_and_non_sensitive`: request payloads, tool
/// arguments, credentials, DIDs, idempotency keys, and raw metadata are
/// absent from the telemetry output AND from everything logged to stderr.
#[test]
fn telemetry_labels_are_bounded_and_non_sensitive() {
    let peer_did = "did:key:zTelemetrySecretPeer1111";
    let payload = "super-secret-payload-5f4dcc3b";
    let idem_key = "idem-key-telemetry-2222";
    let client_name = "totally-unlisted-client-3333";
    let token;

    let stderr = {
        let _guard = HTTP_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        let server = HttpServer::start("privacy", &[]);
        token = server.token.clone();
        runtime.block_on(async {
            server
                .post_modern(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {
                        "name": "layr0_send",
                        "arguments": { "peer_did": peer_did, "message": payload },
                        "_meta": { META_VERSION: MODERN, META_CLIENT_CAPS: {},
                                   META_CLIENT_INFO: { "name": client_name },
                                   "io.layr0/idempotencyKey": idem_key } } }))
                .await;

            let body = server.status_body().await;
            for sensitive in [
                peer_did,
                payload,
                idem_key,
                client_name,
                server.token.as_str(),
            ] {
                assert!(
                    !body.contains(sensitive),
                    "/status must not contain {sensitive:?}: {body}"
                );
            }
            // The counters still moved: the request was observed, boundedly.
            let t: Value =
                serde_json::from_str::<Value>(&body).unwrap()["protocol_telemetry"].clone();
            assert_eq!(count(&t, &["requests", "modern"]), 1, "{t}");
            assert_eq!(count(&t, &["client_family", "other"]), 1, "{t}");
        });
        server.kill_and_read_stderr()
    };

    for sensitive in [peer_did, payload, idem_key, client_name, token.as_str()] {
        assert!(
            !stderr.contains(sensitive),
            "stderr must not contain {sensitive:?}: {stderr}"
        );
    }
}

/// R18 integration: startup reports the effective mode without identity data,
/// and the stdio transport writes its bounded summary to stderr on shutdown —
/// never to stdout, which stays pure JSON-RPC.
#[test]
fn startup_reports_effective_mode_and_stdio_summary_stays_off_stdout() {
    let dir = TempConfigDir::new("stdio-mode");
    let mut child = base_command(dir.path())
        .args(["--mcp-protocol", "stateless", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn layr0-mcp --stdio");

    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover" });
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(stdin, "{request}").expect("write request");
        writeln!(stdin, "not json at all").expect("write malformed");
    }
    drop(child.stdin.take()); // EOF → prompt exit (T4) + shutdown summary
    let output = child.wait_with_output().expect("wait for layr0-mcp");
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");

    // Startup line: effective mode + transport, no identity data.
    assert!(
        stderr.contains("protocol mode stateless (transport stdio)"),
        "startup mode line missing: {stderr}"
    );
    // Shutdown summary: bounded counters observed the traffic.
    let summary_line = stderr
        .lines()
        .find(|l| l.contains("protocol telemetry"))
        .unwrap_or_else(|| panic!("no telemetry summary on stderr: {stderr}"));
    assert!(
        summary_line.contains("\"mode\":\"stateless\""),
        "{summary_line}"
    );
    assert!(
        summary_line.contains("\"transport\":\"stdio\""),
        "{summary_line}"
    );
    assert!(summary_line.contains("\"parse-error\":1"), "{summary_line}");

    // The telemetry surfaces themselves carry no identity data. (The
    // long-standing operator banner on stderr names the agent's own DID;
    // that predates U10 and is not telemetry output.)
    let mode_line = stderr
        .lines()
        .find(|l| l.contains("protocol mode"))
        .expect("mode line");
    assert!(
        !mode_line.contains("did:key"),
        "mode line leaks identity: {mode_line}"
    );
    assert!(
        !summary_line.contains("did:key"),
        "summary leaks identity: {summary_line}"
    );
    for line in stdout.lines() {
        let parsed: Value =
            serde_json::from_str(line).unwrap_or_else(|_| panic!("non-JSON stdout line: {line}"));
        assert_eq!(parsed["jsonrpc"], "2.0");
    }
    assert!(
        !stdout.contains("protocol telemetry"),
        "summary must never ride stdout: {stdout}"
    );
}
