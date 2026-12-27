//! Dual-era MCP conformance suite (GHST-1099).
//!
//! Every case here drives the real `layr0-mcp` binary — stdio over piped
//! stdin/stdout, HTTP over a loopback port — so the assertions cover the
//! wire behavior a client actually sees, not an in-process handler call.
//!
//! Spec rev 2026-07-28 (modern stateless core) served alongside 2025-03-26
//! (legacy handshake). The server picks the era per request; these tests
//! pin both eras and the transport-level rules that surround them.
//!
//! The authority for which normative rule each test covers is the frozen
//! compliance matrix in `docs/adr/mcp-stateless-protocol-boundary.md`
//! (U1, GHST-1150): every test here maps to a matrix row, and behavior with
//! no row must amend the ADR first, not this suite. Rules the ADR marks
//! UNRESOLVED may be pinned as current behavior but not hardened.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_layr0-mcp");

const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-03-26";
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// The HTTP cases each own a server process; run them one at a time so a
/// failure is attributable to one process and so nothing races on a port.
static HTTP_SERIAL: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// isolation
// ---------------------------------------------------------------------------

/// A throwaway config directory, removed on drop.
///
/// The binary resolves its config from `$LAYR0_CONFIG_DIR` (falling back to
/// `$HOME/.config/layr0`), so pointing both at a fresh directory keeps a test
/// run from reading or writing the developer's real identity, api-token,
/// allowlist, or port file.
struct TempConfigDir(PathBuf);

impl TempConfigDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "layr0-mcp-conformance-{}-{tag}-{nanos}-{}",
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

/// Base command with the environment pinned to `dir`: isolated config, no
/// inherited signing key or webhook target, no relay (so nothing touches the
/// network).
fn base_command(dir: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env("LAYR0_CONFIG_DIR", dir)
        .env("HOME", dir)
        // A developer's exported protocol mode must not skew the dual-mode
        // suite; mode cases set the variable or flag explicitly.
        .env_remove("LAYR0_MCP_PROTOCOL")
        .env_remove("LAYR0_AGENT_SOCKET")
        .env_remove("LAYR0_SIGNING_KEY")
        .env_remove("LAYR0_WEBHOOK_URL")
        .env_remove("LAYR0_WEBHOOK_SECRET")
        .env_remove("PROOFNET_SIGNING_KEY")
        .env_remove("PROOFNET_WEBHOOK_URL")
        .env_remove("PROOFNET_WEBHOOK_SECRET")
        .env_remove("CI");
    cmd
}

// ---------------------------------------------------------------------------
// stdio harness
// ---------------------------------------------------------------------------

/// Feed `requests` to `layr0-mcp --stdio` one JSON object per line, close
/// stdin, and return every line the server wrote to stdout.
///
/// Returns raw lines rather than parsed values so the stdout-purity case can
/// assert on what was actually emitted.
fn stdio_exchange(tag: &str, requests: &[Value]) -> Vec<String> {
    stdio_exchange_with(tag, &[], &[], requests)
}

/// `stdio_exchange` with extra CLI args and env vars — how the mode cases
/// start a strict-stateless (or explicitly-dual) server process.
fn stdio_exchange_with(
    tag: &str,
    extra_args: &[&str],
    envs: &[(&str, &str)],
    requests: &[Value],
) -> Vec<String> {
    let dir = TempConfigDir::new(tag);
    stdio_exchange_in_dir(dir.path(), extra_args, envs, requests)
}

/// `stdio_exchange_with` against a caller-owned config dir, so a test can
/// inspect the directory afterwards (e.g. prove a rejected request left no
/// side-effect file behind) or run several processes against one state dir.
fn stdio_exchange_in_dir(
    dir: &Path,
    extra_args: &[&str],
    envs: &[(&str, &str)],
    requests: &[Value],
) -> Vec<String> {
    let mut cmd = base_command(dir);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let mut child = cmd
        .args(extra_args)
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn layr0-mcp --stdio");

    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        for req in requests {
            writeln!(stdin, "{req}").expect("write request");
        }
    }
    // Dropping stdin ends the server's read loop, so `wait` always returns.
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("wait for stdio server");
    String::from_utf8(output.stdout)
        .expect("stdout is utf-8")
        .lines()
        .map(str::to_string)
        .filter(|l| !l.trim().is_empty())
        .collect()
}

/// Send one request over stdio and parse the single response.
fn stdio_call(tag: &str, request: Value) -> Value {
    let lines = stdio_exchange(tag, std::slice::from_ref(&request));
    assert_eq!(
        lines.len(),
        1,
        "expected exactly one response line for {request}, got {lines:?}"
    );
    serde_json::from_str(&lines[0]).expect("response line is JSON")
}

fn modern_meta() -> Value {
    json!({ META_VERSION: MODERN, META_CLIENT_CAPS: {} })
}

// ---------------------------------------------------------------------------
// stdio conformance
// ---------------------------------------------------------------------------

/// The backward-compatibility probe: a bare `server/discover` with no `_meta`
/// must still be answered as a modern result, otherwise a client cannot tell a
/// dual-era server from a legacy one.
#[test]
fn stdio_bare_discover_probe_reports_both_versions() {
    let response = stdio_call(
        "discover",
        json!({ "jsonrpc": "2.0", "id": "probe-1", "method": "server/discover" }),
    );
    let result = &response["result"];

    assert_eq!(response["id"], "probe-1");
    assert_eq!(result["resultType"], "complete");
    let versions = result["supportedVersions"]
        .as_array()
        .expect("supportedVersions is an array");
    assert!(
        versions.iter().any(|v| v == MODERN),
        "missing {MODERN} in {versions:?}"
    );
    assert!(
        versions.iter().any(|v| v == LEGACY),
        "missing {LEGACY} in {versions:?}"
    );
    assert_eq!(result["_meta"][META_SERVER_INFO]["name"], "layr0-mcp");
    assert!(result["_meta"][META_SERVER_INFO]["version"].is_string());
}

/// A modern request carries its version in `params._meta`; the result gets the
/// modern envelope (`resultType` + serverInfo) on top of the ordinary payload.
#[test]
fn stdio_modern_tools_list_is_complete_with_envelope() {
    let response = stdio_call(
        "modern-list",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": { "_meta": modern_meta() }
        }),
    );
    let result = &response["result"];

    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["_meta"][META_SERVER_INFO]["name"], "layr0-mcp");
    assert!(
        result["tools"].as_array().is_some_and(|t| !t.is_empty()),
        "modern tools/list must still return the tools: {result}"
    );
}

/// An unimplemented version is rejected up front with the spec's
/// `UnsupportedProtocolVersionError`, and the error names what to retry with.
#[test]
fn stdio_bogus_protocol_version_is_32022_with_supported_list() {
    let response = stdio_call(
        "bogus-version",
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list",
            "params": { "_meta": { META_VERSION: "1999-01-01", META_CLIENT_CAPS: {} } }
        }),
    );

    assert_eq!(response["id"], 3);
    assert_eq!(response["error"]["code"], -32022);
    assert!(
        response.get("result").is_none(),
        "error must have no result"
    );

    let supported = response["error"]["data"]["supported"]
        .as_array()
        .expect("data.supported is an array");
    assert!(supported.iter().any(|v| v == MODERN));
    assert!(supported.iter().any(|v| v == LEGACY));
}

/// A legacy client never sends `_meta`, and its responses must not drift: the
/// `initialize` handshake still reports 2025-03-26 and carries no modern
/// fields.
#[test]
fn stdio_legacy_initialize_has_no_modern_fields() {
    let response = stdio_call(
        "legacy-init",
        json!({ "jsonrpc": "2.0", "id": 4, "method": "initialize" }),
    );
    let result = response["result"].as_object().expect("result is an object");

    assert_eq!(result["protocolVersion"], LEGACY);
    assert_eq!(result["serverInfo"]["name"], "layr0-mcp");
    assert!(
        !result.contains_key("resultType"),
        "legacy result must not carry resultType: {result:?}"
    );
    assert!(
        !result.contains_key("_meta"),
        "legacy result must not carry _meta: {result:?}"
    );
}

#[test]
fn stdio_notify_inbound_adds_only_the_logging_capability() {
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
    let requests = std::slice::from_ref(&request);
    let initialize = |tag, args: &[&str]| -> Value {
        let lines = stdio_exchange_with(tag, args, &[], requests);
        assert_eq!(lines.len(), 1);
        serde_json::from_str(&lines[0]).unwrap()
    };
    let mut expected = initialize("notify-off", &[]);
    assert_eq!(expected["result"]["capabilities"], json!({ "tools": {} }));
    expected["result"]["capabilities"]["logging"] = json!({});
    assert_eq!(initialize("notify-on", &["--notify-inbound"]), expected);
}

#[test]
fn stdio_legacy_tools_list_has_no_modern_fields() {
    let response = stdio_call(
        "legacy-list",
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }),
    );
    let result = response["result"].as_object().expect("result is an object");

    assert!(result.contains_key("tools"));
    assert!(!result.contains_key("resultType"));
    assert!(!result.contains_key("_meta"));
    assert_eq!(
        result.len(),
        1,
        "legacy tools/list result is {{tools}} only: {result:?}"
    );
}

/// stdout is the JSON-RPC channel and nothing else — a stray banner, log line,
/// or progress print there desynchronizes every MCP client. Drive a mixed
/// batch (legacy, modern, error, notification) and require that every line the
/// server emitted parses as a JSON-RPC response.
#[test]
fn stdio_stdout_carries_only_jsonrpc_lines() {
    let lines = stdio_exchange(
        "stdout-purity",
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "server/discover" }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list",
                "params": { "_meta": modern_meta() }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/list",
                "params": { "_meta": { META_VERSION: "1999-01-01", META_CLIENT_CAPS: {} } }
            }),
        ],
    );

    // The id-less notification produces no response; the other four do.
    assert_eq!(lines.len(), 4, "unexpected stdout lines: {lines:?}");

    for line in &lines {
        let parsed: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("non-JSON stdout line {line:?}: {e}"));
        assert_eq!(parsed["jsonrpc"], "2.0", "not a JSON-RPC message: {line}");
        assert!(
            parsed.get("id").is_some(),
            "response must echo an id: {line}"
        );
        assert!(
            parsed.get("result").is_some() ^ parsed.get("error").is_some(),
            "response must have exactly one of result/error: {line}"
        );
    }
}

// ---------------------------------------------------------------------------
// HTTP harness
// ---------------------------------------------------------------------------

/// A running `layr0-mcp` HTTP server on a loopback port, killed on drop.
struct HttpServer {
    child: Child,
    port: u16,
    token: String,
    _dir: TempConfigDir,
}

impl HttpServer {
    /// Start on an OS-assigned free port and wait for the port file and
    /// api-token the server writes into its config dir.
    /// Start the server, first running `setup` on the fresh config dir
    /// (e.g. to pre-plant a corrupt api-token file); pass `|_| {}` for none.
    fn start_with_setup(tag: &str, setup: impl FnOnce(&Path)) -> Self {
        Self::start_with(tag, &[], setup)
    }

    /// `start_with_setup` plus extra CLI args (e.g. `--mcp-protocol=stateless`).
    fn start_with(tag: &str, extra_args: &[&str], setup: impl FnOnce(&Path)) -> Self {
        let dir = TempConfigDir::new(tag);
        setup(dir.path());
        let child = base_command(dir.path())
            .args(extra_args)
            .args(["--port", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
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

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    fn webhook_url(&self) -> String {
        format!("http://127.0.0.1:{}/webhook", self.port)
    }

    fn status_url(&self) -> String {
        format!("http://127.0.0.1:{}/status", self.port)
    }

    /// The server's isolated config/state directory, for side-effect probes.
    fn config_dir(&self) -> &Path {
        self._dir.path()
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run one HTTP case: take the serialization lock, start a server, and drive
/// `body` on a private current-thread runtime.
///
/// The lock is held in sync code around `block_on` rather than across an
/// `.await`, which is both what we mean (one server process at a time) and
/// what `clippy::await_holding_lock` requires.
fn http_case<F, Fut>(tag: &str, body: F)
where
    F: FnOnce(HttpServer) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    http_case_with_setup(tag, |_| {}, body)
}

/// `http_case` with extra CLI args (e.g. `--mcp-protocol=stateless`).
fn http_case_with_args<F, Fut>(tag: &str, extra_args: &[&str], body: F)
where
    F: FnOnce(HttpServer) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    layr0_sdk::install_pq_tls_provider();
    let _guard = HTTP_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    runtime.block_on(async move {
        let server = HttpServer::start_with(tag, extra_args, |_| {});
        body(server).await;
    });
}

/// `http_case` with a pre-boot hook on the config dir.
fn http_case_with_setup<S, F, Fut>(tag: &str, setup: S, body: F)
where
    S: FnOnce(&Path),
    F: FnOnce(HttpServer) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    layr0_sdk::install_pq_tls_provider();
    let _guard = HTTP_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    runtime.block_on(async move {
        let server = HttpServer::start_with_setup(tag, setup);
        body(server).await;
    });
}

/// Poll for a file the server writes at startup, up to 20s.
///
/// The server installs both files by whole-file atomic rename (the token
/// under an exclusive flock), so a read never observes a partial write;
/// `valid` additionally pins the expected shape
/// (port parses, token is 64 hex) so a stale or foreign file cannot satisfy
/// the poll either.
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

/// The DNS-rebinding guard: a browser page on another origin must not be able
/// to drive a local MCP server, and the check runs before auth so an
/// unauthenticated probe is refused too.
#[test]
fn http_untrusted_origin_is_forbidden() {
    http_case("http-origin", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("origin", "https://evil.example")
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 403);
    });
}

/// A JSON-RPC notification has no id and therefore no response: 202 with an
/// empty body, never 200 with a JSON payload.
#[test]
fn http_idless_notification_is_accepted_with_empty_body() {
    http_case("http-notify", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 202);
        let body = response.bytes().await.expect("read body");
        assert!(body.is_empty(), "notification body must be empty: {body:?}");
    });
}

/// A "notification" carrying an id is malformed, not a notification.
#[test]
fn http_notification_with_id_is_invalid_request() {
    http_case("http-notify-id", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 7, "method": "notifications/initialized" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 200);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["id"], 7);
    });
}

/// The legacy handshake still works over HTTP with a valid bearer token.
#[test]
fn http_legacy_initialize_with_bearer_succeeds() {
    http_case("http-legacy-init", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 200);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["result"]["protocolVersion"], LEGACY);
        assert_eq!(body["result"]["serverInfo"]["name"], "layr0-mcp");
        assert!(body["result"].get("resultType").is_none());
    });
}

/// The backward-compatibility probe works bare over HTTP too: no `_meta`,
/// no metadata headers. (Regression: header enforcement once required
/// Mcp-Method on the probe because it classifies Modern by exception.)
#[test]
fn http_bare_discover_probe_succeeds() {
    http_case("http-bare-discover", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 200);
        let body: Value = response.json().await.expect("JSON body");
        let versions = body["result"]["supportedVersions"]
            .as_array()
            .expect("supportedVersions");
        assert!(versions.iter().any(|v| v == MODERN));
        assert!(versions.iter().any(|v| v == LEGACY));
    });
}

/// Crash-recovery: a permanently invalid api-token file (creator died between
/// O_EXCL create and write) must not brick auth forever — the server removes
/// it, re-creates, and serves with a valid persisted token.
#[test]
fn http_recovers_from_invalid_api_token_file() {
    http_case_with_setup(
        "http-token-recovery",
        |dir| {
            // Simulate the dead creator: an existing, empty api-token file.
            std::fs::write(dir.join("api-token"), b"").expect("pre-create empty token file");
        },
        |server| async move {
            // server.token was read post-recovery by the harness poller; it must
            // be a valid 64-hex token that authenticates.
            assert_eq!(server.token.len(), 64);
            let response = reqwest::Client::new()
                .post(server.url())
                .header("authorization", format!("Bearer {}", server.token))
                .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
                .send()
                .await
                .expect("POST /mcp");
            assert_eq!(response.status().as_u16(), 200);
        },
    );
}

/// `/mcp` is authenticated: no bearer, no service.
#[test]
fn http_missing_bearer_is_unauthorized() {
    http_case("http-no-bearer", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 401);
    });
}

// ---------------------------------------------------------------------------
// header enforcement (GHST-1097)
// ---------------------------------------------------------------------------

/// A modern HTTP request must declare `MCP-Protocol-Version`; a modern body
/// without the header is a header mismatch, answered 400 / `-32020`.
#[test]
fn http_missing_protocol_version_header_is_rejected() {
    http_case("http-hdr-missing", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-method", "tools/list")
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": { "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN,
                    "io.modelcontextprotocol/clientCapabilities": {}
                } }
            }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32020);
    });
}

/// An `MCP-Protocol-Version` header disagreeing with the body's declared
/// revision is answered 400 / `-32020` (HeaderMismatch), never dispatched.
#[test]
fn http_unsupported_protocol_version_header_is_rejected() {
    http_case("http-hdr-unsupported", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", "1999-01-01")
            .header("mcp-method", "tools/list")
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": { "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN,
                    "io.modelcontextprotocol/clientCapabilities": {}
                } }
            }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32020);
    });
}

/// The `Mcp-Method` header must agree with the JSON-RPC body's `method`.
#[test]
fn http_mcp_method_header_mismatch_is_rejected() {
    http_case("http-hdr-method", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/call")
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": { "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN,
                    "io.modelcontextprotocol/clientCapabilities": {}
                } }
            }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32020);
    });
}

/// The stateless revision drops SSE, so `GET /mcp` is 405 Method Not Allowed.
#[test]
fn http_get_mcp_is_method_not_allowed() {
    http_case("http-get-405", |server| async move {
        let response = reqwest::Client::new()
            .get(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .send()
            .await
            .expect("GET /mcp");

        assert_eq!(response.status().as_u16(), 405);
    });
}

/// Sessions are gone with the SSE stream, so the DELETE that used to
/// terminate one is 405 too.
#[test]
fn http_delete_mcp_is_method_not_allowed() {
    http_case("http-delete-405", |server| async move {
        let response = reqwest::Client::new()
            .delete(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-session-id", "some-stale-session-id")
            .send()
            .await
            .expect("DELETE /mcp");

        assert_eq!(response.status().as_u16(), 405);
    });
}

/// A header naming a protocol version over a body that declares none is a
/// stripped-`_meta` downgrade, not legacy traffic: 400 / `-32020`, never a
/// silently legacy-served response.
#[test]
fn http_protocol_version_header_over_legacy_body_is_rejected() {
    http_case("http-downgrade", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32020);
    });
}

/// Two values for one metadata header let an intermediary and the server read
/// different requests out of the same POST. Rejected outright.
#[test]
fn http_duplicated_metadata_header_is_rejected() {
    http_case("http-dup-hdr", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .header("mcp-method", "tools/call")
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": { "_meta": { META_VERSION: MODERN, META_CLIENT_CAPS: {} } }
            }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32020);
    });
}

/// The `Mcp-Name` sentinel is for values that cannot ride in the clear. A
/// plain-ASCII name wrapped in it hides the value from intermediaries for no
/// reason, so it is a validation failure rather than something to decode.
#[test]
fn http_sentinel_wrapped_plain_ascii_name_is_rejected() {
    http_case("http-sentinel-ascii", |server| async move {
        use base64::prelude::*;
        let encoded = format!(
            "=?base64?{}?=",
            BASE64_STANDARD.encode("layr0_create_identity")
        );
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/call")
            .header("mcp-name", encoded)
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "layr0_create_identity",
                    "arguments": {},
                    "_meta": { META_VERSION: MODERN, META_CLIENT_CAPS: {} }
                }
            }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32020);
    });
}

// ---------------------------------------------------------------------------
// era-dependent HTTP status, notification semantics, body shape
// ---------------------------------------------------------------------------

/// The 404-for-unknown-method rule is a 2026-07-28 addition. A modern request
/// gets it; the JSON-RPC body distinguishes it from a plain "no MCP here" 404.
#[test]
fn http_modern_unknown_method_is_404() {
    http_case("http-unknown-modern", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "ping")
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "ping",
                "params": { "_meta": { META_VERSION: MODERN, META_CLIENT_CAPS: {} } }
            }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 404);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32601);
    });
}

/// A legacy client gets 2025-03-26's answer to an unknown method — HTTP 200
/// carrying the JSON-RPC error — because its client library expects to parse
/// a body, not to treat the endpoint as missing.
#[test]
fn http_legacy_unknown_method_is_200() {
    http_case("http-unknown-legacy", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 200);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32601);
    });
}

/// Only `notifications/*` may be sent id-less. An id-less REQUEST method
/// would execute side effects with no success/failure signal (blind
/// fire-and-forget; retries silently duplicate effects), so it is rejected
/// 400/-32600 without dispatch. An unrecognized `notifications/*` method is
/// still a notification: dropped, 202, empty body.
#[test]
fn http_idless_request_method_is_rejected_but_unknown_notification_is_202() {
    http_case("http-notify-err", |server| async move {
        let client = reqwest::Client::new();
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({
                "jsonrpc": "2.0", "method": "tools/list",
                "params": { "_meta": { META_VERSION: MODERN } }
            }))
            .send()
            .await
            .expect("POST /mcp");
        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32600);
        assert!(body["id"].is_null());

        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "method": "notifications/whatever" }))
            .send()
            .await
            .expect("POST /mcp");
        assert_eq!(response.status().as_u16(), 202);
        let body = response.bytes().await.expect("read body");
        assert!(body.is_empty(), "notification body must be empty: {body:?}");
    });
}

/// Batching left with 2025-11-25: this revision carries one message per POST,
/// so an array body is an invalid request rather than a list to unpack.
#[test]
fn http_batch_array_body_is_invalid_request() {
    http_case("http-batch", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!([
                { "jsonrpc": "2.0", "id": 1, "method": "initialize" },
                { "jsonrpc": "2.0", "id": 2, "method": "tools/list" }
            ]))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["id"], Value::Null);
    });
}

#[test]
fn http_string_body_is_invalid_request() {
    http_case("http-string-body", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!("tools/list"))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32600);
    });
}

/// A loopback `Origin` is allowed however it is spelled — the IPv6 literal is
/// the same machine as `localhost`, and a browser on it is not a rebinding
/// attacker.
#[test]
fn http_ipv6_loopback_origin_is_allowed() {
    http_case("http-origin-v6", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("origin", "http://[::1]:8080")
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 200);
    });
}

/// `Origin: null` — what a sandboxed iframe sends — names no host and is not
/// loopback, so the rebinding guard refuses it.
#[test]
fn http_null_origin_is_forbidden() {
    http_case("http-origin-null", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("origin", "null")
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 403);
    });
}

/// The rebinding guard covers `/webhook` as well as `/mcp` — it is the other
/// POST endpoint a malicious page could reach.
#[test]
fn http_webhook_untrusted_origin_is_forbidden() {
    http_case("http-webhook-origin", |server| async move {
        let response = reqwest::Client::new()
            .post(server.webhook_url())
            .header("origin", "https://evil.example")
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "from": "did:key:zTest", "msg_type": "data" }))
            .send()
            .await
            .expect("POST /webhook");

        assert_eq!(response.status().as_u16(), 403);
    });
}

/// Real relay traffic is server-to-server and sends no `Origin`; it must not
/// be caught by the guard. It may still fail further in (parse, HMAC) — the
/// assertion is only that it got past the gate.
#[test]
fn http_webhook_without_origin_passes_the_origin_gate() {
    http_case("http-webhook-no-origin", |server| async move {
        let response = reqwest::Client::new()
            .post(server.webhook_url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "from": "did:key:zTest", "msg_type": "data" }))
            .send()
            .await
            .expect("POST /webhook");

        assert_ne!(response.status().as_u16(), 403);
    });
}

// ---------------------------------------------------------------------------
// stdio: the same two rules on the other binding
// ---------------------------------------------------------------------------

/// On stdio, true `notifications/*` inputs produce no output line, while
/// id-less REQUEST methods are answered with an id-null `-32600` error line
/// (they must not silently execute).
#[test]
fn stdio_idless_request_methods_error_and_notifications_stay_silent() {
    let lines = stdio_exchange(
        "stdio-notify",
        &[
            // Id-less REQUEST methods are rejected with an id-null -32600
            // error line (blind fire-and-forget guard).
            json!({ "jsonrpc": "2.0", "method": "ping" }),
            json!({
                "jsonrpc": "2.0", "method": "tools/list",
                "params": { "_meta": { META_VERSION: MODERN } }
            }),
            // True notifications produce no output line.
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "method": "notifications/whatever" }),
            // The id-bearing request proves the loop is alive.
            json!({ "jsonrpc": "2.0", "id": 99, "method": "initialize" }),
        ],
    );

    assert_eq!(
        lines.len(),
        3,
        "two -32600 rejections + one id-bearing answer: {lines:?}"
    );
    for line in &lines[..2] {
        let parsed: Value = serde_json::from_str(line).expect("response line is JSON");
        assert_eq!(parsed["error"]["code"], -32600);
        assert!(parsed["id"].is_null());
    }
    let parsed: Value = serde_json::from_str(&lines[2]).expect("response line is JSON");
    assert_eq!(parsed["id"], 99);
}

// ---------------------------------------------------------------------------
// ADR §1.8 gap fixes (U2, GHST-1151)
// ---------------------------------------------------------------------------

/// ADR rows V2 and S2 (formerly named GAPs, fixed at U2): protocol-level
/// rejections carry the spec's HTTP status. An unsupported protocol version
/// is `400 Bad Request` with the `-32022` body; a modern request missing a
/// required `_meta` field is `400 Bad Request` with the `-32602` body.
/// (Plan R6: `unsupported_and_mismatched_versions_fail_closed`.)
#[test]
fn http_unsupported_and_mismatched_versions_fail_closed() {
    http_case("http-gap-statuses", |server| async move {
        let client = reqwest::Client::new();

        // V2: unsupported version → 400 + -32022 naming the supported list.
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": { "_meta": { META_VERSION: "1999-01-01", META_CLIENT_CAPS: {} } }
            }))
            .send()
            .await
            .expect("POST /mcp");
        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32022);
        assert!(body["error"]["data"]["supported"].is_array());

        // S2: missing required clientCapabilities → 400 + -32602.
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                "params": { "_meta": { META_VERSION: MODERN } }
            }))
            .send()
            .await
            .expect("POST /mcp");
        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32602);
    });
}

/// ADR row M2 (formerly a named GAP, fixed at U2): a request ID MUST NOT be
/// `null`. An explicit `"id": null` is not a notification (the member is
/// present) and not an id to answer under — it is rejected as an invalid
/// request without dispatch, on both transports and both eras.
#[test]
fn http_null_id_request_is_rejected_as_invalid() {
    http_case("http-null-id", |server| async move {
        let response = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": null, "method": "tools/list" }))
            .send()
            .await
            .expect("POST /mcp");

        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["id"], Value::Null);
        assert!(body.get("result").is_none());
    });
}

/// The stdio side of the same M2 rule: a null-id line gets an error line
/// back, never a result.
#[test]
fn stdio_null_id_request_is_rejected_as_invalid() {
    let response = stdio_call(
        "stdio-null-id",
        json!({ "jsonrpc": "2.0", "id": null, "method": "tools/list" }),
    );
    assert_eq!(response["error"]["code"], -32600);
    assert_eq!(response["id"], Value::Null);
    assert!(response.get("result").is_none());
}

/// ADR §1.8 gap 4: the HTTP adapter gates content type and body size before
/// JSON parsing, and every rejection is the frozen JSON-RPC error shape —
/// no framework-generated body escapes.
#[test]
fn http_security_gates_precede_parse_with_frozen_errors() {
    http_case("http-pre-parse-gates", |server| async move {
        let client = reqwest::Client::new();

        // Wrong content type: rejected 415 with a frozen -32600 body, even
        // though the payload is valid JSON-RPC.
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("content-type", "text/plain")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .send()
            .await
            .expect("POST /mcp");
        assert_eq!(response.status().as_u16(), 415);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["id"], Value::Null);

        // Malformed JSON: the frozen -32700 parse error, matching stdio,
        // not an axum extractor error.
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("content-type", "application/json")
            .body("{ not json")
            .send()
            .await
            .expect("POST /mcp");
        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32700);
        assert_eq!(body["id"], Value::Null);

        // Oversize body (valid JSON, over the 1 MiB bound): rejected 413
        // with the frozen -32600 body, never parsed or dispatched.
        let padding = "x".repeat(1024 * 1024);
        let oversize = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"pad":"{padding}"}}}}"#
        );
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("content-type", "application/json")
            .body(oversize)
            .send()
            .await
            .expect("POST /mcp");
        assert_eq!(response.status().as_u16(), 413);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["id"], Value::Null);
    });
}

/// stdio carries one JSON-RPC object per line for the same reason HTTP
/// carries one per POST.
#[test]
fn stdio_non_object_line_is_invalid_request() {
    let response = stdio_call(
        "stdio-batch",
        json!([{ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }]),
    );
    assert_eq!(response["error"]["code"], -32600);
    assert_eq!(response["id"], Value::Null);

    let response = stdio_call("stdio-string", json!("tools/list"));
    assert_eq!(response["error"]["code"], -32600);
}

// ---------------------------------------------------------------------------
// transport parity (plan U11 / R15): HTTP and stdio share one protocol core
// ---------------------------------------------------------------------------

/// Equivalent modern requests must return equivalent JSON-RPC bodies over
/// HTTP and stdio (plan R15). The transports differ only in framing and the
/// HTTP-only status/header layer; the body is produced once by the shared
/// protocol core, so it must match exactly — success envelopes and error
/// shapes alike. Modern requests over HTTP additionally carry the metadata
/// headers the header-enforcement rules require; those are transport
/// concerns and do not appear in the body.
#[test]
fn http_stdio_protocol_body_parity() {
    // (request body, HTTP metadata headers required for that body)
    let cases: Vec<(Value, Vec<(&str, String)>)> = vec![
        // Modern discovery, list, and an unsupported-version error.
        (
            json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover",
                    "params": { "_meta": modern_meta() } }),
            vec![
                ("mcp-protocol-version", MODERN.to_string()),
                ("mcp-method", "server/discover".to_string()),
            ],
        ),
        (
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                    "params": { "_meta": modern_meta() } }),
            vec![
                ("mcp-protocol-version", MODERN.to_string()),
                ("mcp-method", "tools/list".to_string()),
            ],
        ),
        (
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list",
                    "params": { "_meta": {
                        META_VERSION: "1900-01-01",
                        META_CLIENT_CAPS: {},
                    } } }),
            vec![
                ("mcp-protocol-version", "1900-01-01".to_string()),
                ("mcp-method", "tools/list".to_string()),
            ],
        ),
        // Legacy shapes ride both transports too.
        (
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }),
            vec![],
        ),
        (
            json!({ "jsonrpc": "2.0", "id": 5, "method": "ping",
                    "params": { "_meta": modern_meta() } }),
            vec![
                ("mcp-protocol-version", MODERN.to_string()),
                ("mcp-method", "ping".to_string()),
            ],
        ),
    ];

    let stdio_bodies: Vec<Value> = cases
        .iter()
        .enumerate()
        .map(|(i, (req, _))| stdio_call(&format!("parity-{i}"), req.clone()))
        .collect();

    http_case("http-stdio-parity", |server| async move {
        for ((req, headers), stdio_body) in cases.iter().zip(&stdio_bodies) {
            let mut builder = reqwest::Client::new()
                .post(server.url())
                .header("authorization", format!("Bearer {}", server.token));
            for (name, value) in headers {
                builder = builder.header(*name, value);
            }
            let http_body: Value = builder
                .json(req)
                .send()
                .await
                .expect("POST /mcp")
                .json()
                .await
                .expect("JSON body");

            assert_eq!(
                &http_body, stdio_body,
                "HTTP and stdio bodies must match for request {req}"
            );
        }
    });
}

// ---------------------------------------------------------------------------
// strict stateless mode (plan U3, GHST-1153; ADR DEC-2/DEC-3)
// ---------------------------------------------------------------------------

const STATELESS: &[&str] = &["--mcp-protocol", "stateless"];

/// R7: the same binary serves dual mode and strict stateless mode as
/// independently runnable configurations — two live HTTP processes at once,
/// each answering per its own mode, plus the stdio spellings of both.
#[test]
fn dual_and_stateless_modes_are_independently_runnable() {
    layr0_sdk::install_pq_tls_provider();
    // stdio, dual (default): the legacy handshake succeeds.
    let dual = stdio_call(
        "modes-dual-stdio",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    );
    assert_eq!(dual["result"]["protocolVersion"], LEGACY);

    // stdio, strict: the same handshake fails closed, while a modern
    // metadata-bearing request succeeds in the same process.
    let lines = stdio_exchange_with(
        "modes-strict-stdio",
        STATELESS,
        &[],
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
            json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                "params": { "_meta": modern_meta() }
            }),
        ],
    );
    assert_eq!(lines.len(), 2, "two responses expected: {lines:?}");
    let init: Value = serde_json::from_str(&lines[0]).expect("JSON");
    assert_eq!(init["error"]["code"], -32600);
    assert_eq!(init["error"]["data"]["supported"], json!([MODERN]));
    let list: Value = serde_json::from_str(&lines[1]).expect("JSON");
    assert_eq!(list["result"]["resultType"], "complete");

    // HTTP: a dual server and a strict server run concurrently, and each
    // answers the legacy handshake per its own mode.
    let _guard = HTTP_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    runtime.block_on(async move {
        let dual_server = HttpServer::start_with("modes-dual-http", &[], |_| {});
        let strict_server = HttpServer::start_with("modes-strict-http", STATELESS, |_| {});
        let client = reqwest::Client::new();
        let legacy_init = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });

        let on_dual: Value = client
            .post(dual_server.url())
            .header("authorization", format!("Bearer {}", dual_server.token))
            .json(&legacy_init)
            .send()
            .await
            .expect("POST dual /mcp")
            .json()
            .await
            .expect("JSON body");
        assert_eq!(on_dual["result"]["protocolVersion"], LEGACY);

        let on_strict: Value = client
            .post(strict_server.url())
            .header("authorization", format!("Bearer {}", strict_server.token))
            .json(&legacy_init)
            .send()
            .await
            .expect("POST strict /mcp")
            .json()
            .await
            .expect("JSON body");
        assert_eq!(on_strict["error"]["code"], -32600);
        assert!(on_strict.get("result").is_none());
    });
}

/// Strict-mode failure paths over stdio, in one server process so ordering
/// and independence are both exercised: metadata-free ordinary calls,
/// `initialize`, batches, and id-less side-effecting requests fail closed
/// without dispatch; a legacy id-less notification is silent; the same
/// obsolete notification with an id is an invalid request; the bare
/// discover probe still works and advertises only 2026-07-28.
#[test]
fn stateless_stdio_strict_failure_paths() {
    let lines = stdio_exchange_with(
        "strict-paths",
        STATELESS,
        &[],
        &[
            // 1: metadata-free ordinary call → -32602, no dispatch.
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
            // 2: initialize → fail closed, error names supported versions.
            json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize" }),
            // 3: legacy version declared in modern _meta → unsupported here.
            json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/list",
                "params": { "_meta": { META_VERSION: LEGACY, META_CLIENT_CAPS: {} } }
            }),
            // 4: a 2025-03-26 batch → invalid request.
            json!([{ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }]),
            // 5: id-less side-effecting request method → rejected, no dispatch.
            json!({
                "jsonrpc": "2.0", "method": "tools/call",
                "params": { "name": "layr0_send", "arguments": {} }
            }),
            // (no response): legacy id-less notification → accepted silently.
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            // 6: the same obsolete notification WITH an id → invalid request.
            json!({ "jsonrpc": "2.0", "id": 6, "method": "notifications/initialized" }),
            // 7: the bare compatibility probe still succeeds.
            json!({ "jsonrpc": "2.0", "id": 7, "method": "server/discover" }),
        ],
    );

    assert_eq!(
        lines.len(),
        7,
        "the notification must produce no line: {lines:?}"
    );
    let responses: Vec<Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l).expect("JSON line"))
        .collect();

    assert_eq!(responses[0]["error"]["code"], -32602);
    assert_eq!(responses[0]["id"], 1);

    assert_eq!(responses[1]["error"]["code"], -32600);
    assert_eq!(responses[1]["error"]["data"]["supported"], json!([MODERN]));
    assert_eq!(responses[1]["id"], 2);

    assert_eq!(responses[2]["error"]["code"], -32022);
    assert_eq!(responses[2]["error"]["data"]["supported"], json!([MODERN]));
    assert_eq!(responses[2]["error"]["data"]["requested"], LEGACY);

    assert_eq!(responses[3]["error"]["code"], -32600);
    assert_eq!(responses[3]["id"], Value::Null);

    assert_eq!(responses[4]["error"]["code"], -32600);
    assert_eq!(responses[4]["id"], Value::Null);

    assert_eq!(responses[5]["error"]["code"], -32600);
    assert_eq!(responses[5]["id"], 6);

    assert_eq!(responses[6]["result"]["supportedVersions"], json!([MODERN]));
    assert_eq!(responses[6]["result"]["resultType"], "complete");
}

/// Strict-mode failure paths over HTTP carry the frozen statuses: a
/// metadata-free ordinary call is 400 + `-32602`; the bare probe is 200 and
/// advertises only the modern revision.
#[test]
fn stateless_http_strict_failure_paths() {
    http_case_with_args("strict-http", STATELESS, |server| async move {
        let client = reqwest::Client::new();

        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .expect("POST metadata-free");
        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32602);

        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "server/discover" }))
            .send()
            .await
            .expect("POST bare discover");
        assert_eq!(response.status().as_u16(), 200);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["result"]["supportedVersions"], json!([MODERN]));

        // A modern metadata-bearing request is served normally.
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/list",
                "params": { "_meta": modern_meta() }
            }))
            .send()
            .await
            .expect("POST modern list");
        assert_eq!(response.status().as_u16(), 200);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["result"]["resultType"], "complete");
    });
}

/// The env-var seam (ADR DEC-2): precedence is CLI flag, then pre-exported
/// `LAYR0_MCP_PROTOCOL`, then default `dual`; a present-but-invalid winning
/// value is a startup error, exit non-zero — never a silent fall-through.
#[test]
fn mcp_protocol_cli_overrides_preexported_env_which_overrides_default() {
    // Env alone: env wins over the default → strict behavior.
    let lines = stdio_exchange_with(
        "mode-env-only",
        &[],
        &[("LAYR0_MCP_PROTOCOL", "stateless")],
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })],
    );
    let response: Value = serde_json::from_str(&lines[0]).expect("JSON");
    assert_eq!(
        response["error"]["code"], -32602,
        "env var must select strict mode"
    );

    // CLI + pre-exported env: the flag wins → dual behavior.
    let lines = stdio_exchange_with(
        "mode-cli-wins",
        &["--mcp-protocol", "dual"],
        &[("LAYR0_MCP_PROTOCOL", "stateless")],
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })],
    );
    let response: Value = serde_json::from_str(&lines[0]).expect("JSON");
    assert!(
        response.get("error").is_none(),
        "CLI dual must win over the pre-exported env var: {response}"
    );
    assert!(response["result"]["tools"].is_array());

    // A valid CLI value also silences an invalid pre-exported env value.
    let lines = stdio_exchange_with(
        "mode-cli-over-bad-env",
        &["--mcp-protocol", "stateless"],
        &[("LAYR0_MCP_PROTOCOL", "garbage")],
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover" })],
    );
    let response: Value = serde_json::from_str(&lines[0]).expect("JSON");
    assert_eq!(response["result"]["supportedVersions"], json!([MODERN]));
}

/// An invalid mode value — from the flag or the environment — exits non-zero
/// at startup instead of serving in some default mode.
#[test]
fn invalid_mcp_protocol_value_fails_startup_closed() {
    for (args, envs) in [
        (vec!["--mcp-protocol", "bogus"], vec![]),
        (vec![], vec![("LAYR0_MCP_PROTOCOL", "bogus")]),
        (vec![], vec![("LAYR0_MCP_PROTOCOL", "")]),
    ] {
        let dir = TempConfigDir::new("mode-invalid");
        let mut cmd = base_command(dir.path());
        for (key, value) in &envs {
            cmd.env(key, value);
        }
        let output = cmd
            .args(&args)
            .arg("--stdio")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("run layr0-mcp");
        assert!(
            !output.status.success(),
            "args {args:?} envs {envs:?} must exit non-zero"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("invalid protocol mode"),
            "stderr must name the rejection"
        );
    }
}

/// U3 integration: in strict mode the same identity and inbox are visible to
/// independent authenticated requests — separate HTTP round trips, no MCP
/// session identifier anywhere — because agent state belongs to the process
/// owning the DID, not to any transport session (ADR §2).
#[test]
fn stateless_identity_and_inbox_visible_across_independent_requests() {
    http_case_with_args("strict-identity", STATELESS, |server| async move {
        let client = reqwest::Client::new();
        let call = |id: u64, name: &str| {
            json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": { "name": name, "arguments": {}, "_meta": modern_meta() }
            })
        };
        let post = |req: Value, name: &'static str| {
            let client = client.clone();
            let url = server.url();
            let token = server.token.clone();
            async move {
                let response = client
                    .post(url)
                    .header("authorization", format!("Bearer {token}"))
                    .header("mcp-protocol-version", MODERN)
                    .header("mcp-method", "tools/call")
                    .header("mcp-name", name)
                    .json(&req)
                    .send()
                    .await
                    .expect("POST tools/call");
                assert_eq!(response.status().as_u16(), 200);
                response.json::<Value>().await.expect("JSON body")
            }
        };

        // Request 1: create the identity.
        let created = post(call(1, "layr0_create_identity"), "layr0_create_identity").await;
        let text = created["result"]["content"][0]["text"]
            .as_str()
            .expect("tool result text");
        let created: Value = serde_json::from_str(text).expect("tool result JSON");
        let did = created["did"].as_str().expect("did").to_string();
        assert!(did.starts_with("did:key:"));

        // Request 2 (independent connection): the inbox of that same agent is
        // reachable with no session identifier.
        let received = post(call(2, "layr0_receive"), "layr0_receive").await;
        let text = received["result"]["content"][0]["text"]
            .as_str()
            .expect("tool result text");
        let received: Value = serde_json::from_str(text).expect("tool result JSON");
        assert_eq!(received["count"], 0);

        // Request 3: the diagnostic endpoint confirms the identity created by
        // request 1 is the process's identity, visible to any later request.
        let status: Value = client
            .get(format!("http://127.0.0.1:{}/status", server.port))
            .send()
            .await
            .expect("GET /status")
            .json()
            .await
            .expect("status JSON");
        assert_eq!(status["identity"], did.as_str());
    });
}

// ---------------------------------------------------------------------------
// U5 conformance gate (GHST-1156): shape matrix, metadata matrix, frozen
// status/error matrix, session removal, single-message rule, cache boundary,
// security ordering, and the R16 named-coverage audit.
// ---------------------------------------------------------------------------

/// A `tools/call layr0_reject` body: the zero-dispatch probe. If it ever
/// executes, `blocklist.json` appears in the config dir; a rejected envelope
/// must leave the directory untouched.
fn reject_probe(id: Value) -> Value {
    let mut req = json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": { "name": "layr0_reject", "arguments": { "peer_did": "did:key:zProbePeer" } }
    });
    if !id.is_null() {
        req["id"] = id;
    }
    req
}

fn assert_no_dispatch(dir: &Path, context: &str) {
    assert!(
        !dir.join("blocklist.json").exists(),
        "{context}: rejected envelope must not have dispatched layr0_reject"
    );
}

/// Plan U5 JSON-RPC shape matrix, stdio side (ADR rows M1/M2/M5): missing or
/// wrong `jsonrpc`, missing/empty/non-string method, non-object params, and
/// every illegal id type are deterministic `-32600` rejections with zero tool
/// dispatch. Legacy-shaped bodies are used so the shared core's shape gate —
/// not HTTP header enforcement — is what answers.
#[test]
fn stdio_jsonrpc_shape_matrix_is_deterministic_with_zero_dispatch() {
    let mut shapes: Vec<Value> = vec![
        // jsonrpc member missing / wrong / non-string
        json!({ "id": 1, "method": "tools/call",
                "params": { "name": "layr0_reject", "arguments": { "peer_did": "did:key:zProbePeer" } } }),
        json!({ "jsonrpc": "1.0", "id": 1, "method": "tools/call",
                "params": { "name": "layr0_reject", "arguments": { "peer_did": "did:key:zProbePeer" } } }),
        json!({ "jsonrpc": 2.0, "id": 1, "method": "tools/call",
                "params": { "name": "layr0_reject", "arguments": { "peer_did": "did:key:zProbePeer" } } }),
        // method missing / empty / non-string
        json!({ "jsonrpc": "2.0", "id": 2 }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": 42 }),
        // params present but not an object
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": ["layr0_reject"] }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": "layr0_reject" }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": null }),
    ];
    // Illegal id types on an otherwise-valid reject probe
    for bad_id in [
        json!(true),
        json!(1.5),
        json!([1]),
        json!({"a": 1}),
        json!(null),
    ] {
        let mut req = reject_probe(Value::Null);
        req["id"] = bad_id;
        shapes.push(req);
    }

    let dir = TempConfigDir::new("stdio-shape-matrix");
    let lines = stdio_exchange_in_dir(dir.path(), &[], &[], &shapes);
    assert_eq!(
        lines.len(),
        shapes.len(),
        "every shape gets exactly one error line"
    );
    for (line, shape) in lines.iter().zip(&shapes) {
        let response: Value = serde_json::from_str(line).expect("JSON line");
        assert_eq!(response["error"]["code"], -32600, "{shape}: {response}");
        assert!(response.get("result").is_none(), "{shape}");
    }
    assert_no_dispatch(dir.path(), "stdio shape matrix");
}

/// The HTTP side of the shape matrix, plus the frozen status split: shapes
/// answered under a null id (unreadable id, id-less request method) are 400;
/// a readable id keeps 200 for the dual window (ADR UNRESOLVED U-4).
#[test]
fn http_jsonrpc_shape_matrix_is_deterministic_with_zero_dispatch() {
    http_case("http-shape-matrix", |server| async move {
        let client = reqwest::Client::new();
        // (body, expected status)
        let cases: Vec<(Value, u16)> = vec![
            (
                json!({ "id": 1, "method": "tools/call",
                     "params": { "name": "layr0_reject", "arguments": { "peer_did": "did:key:zProbePeer" } } }),
                200,
            ),
            (
                json!({ "jsonrpc": "1.0", "id": 1, "method": "tools/call",
                     "params": { "name": "layr0_reject", "arguments": { "peer_did": "did:key:zProbePeer" } } }),
                200,
            ),
            (json!({ "jsonrpc": "2.0", "id": 2, "method": "" }), 200),
            (json!({ "jsonrpc": "2.0", "id": 2, "method": 42 }), 200),
            (
                json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": "layr0_reject" }),
                200,
            ),
            // unreadable ids answer under a null id → 400
            (
                json!({ "jsonrpc": "2.0", "id": true, "method": "tools/call",
                     "params": { "name": "layr0_reject", "arguments": { "peer_did": "did:key:zProbePeer" } } }),
                400,
            ),
            (
                json!({ "jsonrpc": "2.0", "id": [1], "method": "tools/list" }),
                400,
            ),
            (
                json!({ "jsonrpc": "2.0", "id": {"a": 1}, "method": "tools/list" }),
                400,
            ),
            (
                json!({ "jsonrpc": "2.0", "id": 1.5, "method": "tools/list" }),
                400,
            ),
        ];
        for (body, status) in &cases {
            let response = client
                .post(server.url())
                .header("authorization", format!("Bearer {}", server.token))
                .json(body)
                .send()
                .await
                .expect("POST /mcp");
            assert_eq!(response.status().as_u16(), *status, "{body}");
            let parsed: Value = response.json().await.expect("JSON body");
            assert_eq!(parsed["error"]["code"], -32600, "{body}: {parsed}");
            assert!(parsed.get("result").is_none(), "{body}");
        }
        assert_no_dispatch(server.config_dir(), "http shape matrix");
    });
}

/// Plan R3 / ADR H4 (`http_single_message_atomic_rejection`): the body of a
/// POST is exactly one JSON-RPC object. Empty, array, concatenated,
/// trailing-garbage, newline-delimited, oversize, and wrongly-typed bodies
/// fail atomically — one deterministic error, zero dispatch, no partial
/// processing of any embedded message.
#[test]
fn http_single_message_atomic_rejection() {
    http_case("http-atomic", |server| async move {
        let client = reqwest::Client::new();
        let one = reject_probe(json!(1)).to_string();
        let two = reject_probe(json!(2)).to_string();
        // (raw body, content type, expected status, expected code)
        let oversize = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"layr0_reject","arguments":{{"peer_did":"did:key:zProbePeer"}},"pad":"{}"}}}}"#,
            "x".repeat(1024 * 1024)
        );
        let cases: Vec<(String, &str, u16, i64)> = vec![
            (String::new(), "application/json", 400, -32700),
            (format!("[{one},{two}]"), "application/json", 400, -32600),
            (format!("{one}{two}"), "application/json", 400, -32700),
            (
                format!("{one} trailing-garbage"),
                "application/json",
                400,
                -32700,
            ),
            (format!("{one}\n{two}\n"), "application/json", 400, -32700),
            (oversize, "application/json", 413, -32600),
            (one.clone(), "text/plain", 415, -32600),
        ];
        for (body, content_type, status, code) in cases {
            let label = format!("{content_type} body {:.60}...", body);
            let response = client
                .post(server.url())
                .header("authorization", format!("Bearer {}", server.token))
                .header("content-type", content_type)
                .body(body)
                .send()
                .await
                .expect("POST /mcp");
            assert_eq!(response.status().as_u16(), status, "{label}");
            let parsed: Value = response.json().await.expect("JSON body");
            assert_eq!(parsed["error"]["code"], code, "{label}: {parsed}");
            assert_eq!(parsed["id"], Value::Null, "{label}");
        }
        assert_no_dispatch(server.config_dir(), "http atomic rejection");
    });
}

/// Plan R3 / ADR T5+T6 (`stdio_lines_are_independent`): each valid stdio line
/// is processed independently; a malformed or non-object line poisons nothing
/// before or after it; a blank line is the ONLY documented skip; a
/// `notifications/cancelled` produces no output and changes no state.
#[test]
fn stdio_lines_are_independent() {
    let modern_list = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        "params": { "_meta": modern_meta() }
    });
    let dir = TempConfigDir::new("stdio-independent");
    // Raw lines, so malformed JSON and the blank line can be included.
    let mut cmd = base_command(dir.path());
    let mut child = cmd
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn layr0-mcp --stdio");
    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        let lines = [
            modern_list.to_string(),
            "{ not json".to_string(),
            "42".to_string(),
            "   ".to_string(), // documented skip: blank line only
            json!({ "jsonrpc": "2.0", "method": "notifications/cancelled" }).to_string(),
            modern_list.to_string(),
        ];
        for line in lines {
            writeln!(stdin, "{line}").expect("write line");
        }
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait for stdio server");
    let lines: Vec<String> = String::from_utf8(output.stdout)
        .expect("stdout utf-8")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();

    // 4 responses: list, parse error, invalid request, list. The blank line
    // and the notification produce nothing.
    assert_eq!(lines.len(), 4, "unexpected stdout lines: {lines:?}");
    let responses: Vec<Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l).expect("JSON line"))
        .collect();
    assert_eq!(responses[0]["result"]["resultType"], "complete");
    assert_eq!(responses[1]["error"]["code"], -32700);
    assert_eq!(responses[2]["error"]["code"], -32600);
    assert_eq!(
        responses[3], responses[0],
        "a later valid line must be served identically — no line poisons the stream"
    );
    assert_no_dispatch(dir.path(), "stdio line independence");
}

/// Plan R2/S1 (`modern_metadata_required_per_request`): metadata is per
/// request, never per connection. A fully-declared request grants nothing to
/// the next request on the same process/connection, and a failed request
/// poisons nothing.
#[test]
fn modern_metadata_required_per_request() {
    // stdio, strict mode, ONE server process.
    let requests = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": { "_meta": modern_meta() } }),
        // Same process, capabilities omitted: the prior request must not fill
        // them in.
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                "params": { "_meta": { META_VERSION: MODERN } } }),
        // Version omitted (partial modern signal): rejected, not legacy.
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list",
                "params": { "_meta": { META_CLIENT_CAPS: {} } } }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list",
                "params": { "_meta": modern_meta() } }),
    ];
    let lines = stdio_exchange_with("meta-per-request", STATELESS, &[], &requests);
    assert_eq!(lines.len(), 4);
    let responses: Vec<Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l).expect("JSON line"))
        .collect();
    assert_eq!(responses[0]["result"]["resultType"], "complete");
    assert_eq!(responses[1]["error"]["code"], -32602);
    assert_eq!(responses[2]["error"]["code"], -32602);
    let mut first = responses[0].clone();
    let mut last = responses[3].clone();
    first["id"] = json!(0);
    last["id"] = json!(0);
    assert_eq!(first, last, "later full request served identically");

    // HTTP, strict mode, one keep-alive client connection.
    http_case_with_args("meta-per-request-http", STATELESS, |server| async move {
        let client = reqwest::Client::new();
        let full = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                           "params": { "_meta": modern_meta() } }))
            .send()
            .await
            .expect("POST full");
        assert_eq!(full.status().as_u16(), 200);

        // Same client (keep-alive), capabilities missing: fails closed.
        let missing = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                           "params": { "_meta": { META_VERSION: MODERN } } }))
            .send()
            .await
            .expect("POST missing caps");
        assert_eq!(missing.status().as_u16(), 400);
        let body: Value = missing.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32602);
    });
}

/// Plan R20 / ADR P1+P3 (`partial_modern_signal_never_downgrades`), binary
/// level: partial, contradictory, duplicated, and stripped modern signals are
/// all errors — none is ever served under legacy semantics.
#[test]
fn partial_modern_signal_never_downgrades() {
    http_case("http-partial-signal", |server| async move {
        let client = reqwest::Client::new();
        // (label, request builder result, expected code)
        let modern_body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                  "params": { "_meta": modern_meta() } });
        let legacy_body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
        let caps_only = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                "params": { "_meta": { META_CLIENT_CAPS: {} } } });
        let version_only = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                   "params": { "_meta": { META_VERSION: MODERN } } });

        type PartialCase<'a> = (&'a str, Value, Vec<(&'a str, &'a str)>, i64);
        let cases: Vec<PartialCase> = vec![
            (
                "modern body, headers stripped",
                modern_body.clone(),
                vec![],
                -32020,
            ),
            (
                "headers over legacy body (stripped _meta downgrade)",
                legacy_body,
                vec![
                    ("mcp-protocol-version", MODERN),
                    ("mcp-method", "tools/list"),
                ],
                -32020,
            ),
            (
                "capabilities without version, no headers",
                caps_only,
                vec![],
                -32602,
            ),
            (
                "version without capabilities",
                version_only,
                vec![
                    ("mcp-protocol-version", MODERN),
                    ("mcp-method", "tools/list"),
                ],
                -32602,
            ),
            (
                "contradictory header vs body version",
                modern_body,
                vec![
                    ("mcp-protocol-version", LEGACY),
                    ("mcp-method", "tools/list"),
                ],
                -32020,
            ),
        ];
        for (label, body, headers, code) in cases {
            let mut builder = client
                .post(server.url())
                .header("authorization", format!("Bearer {}", server.token));
            for (name, value) in headers {
                builder = builder.header(name, value);
            }
            let response = builder.json(&body).send().await.expect("POST /mcp");
            assert_eq!(response.status().as_u16(), 400, "{label}");
            let parsed: Value = response.json().await.expect("JSON body");
            assert_eq!(parsed["error"]["code"], code, "{label}: {parsed}");
            assert!(
                parsed.get("result").is_none(),
                "{label}: a partial modern signal must never be served (as legacy or otherwise)"
            );
        }
    });

    // The stdio spelling of the partial signal — no header layer exists to
    // catch it, so the classifier itself must refuse the legacy fall-through.
    let response = stdio_call(
        "stdio-partial-signal",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": { "_meta": { META_CLIENT_CAPS: {} } } }),
    );
    assert_eq!(response["error"]["code"], -32602);
    assert!(response.get("result").is_none());
}

/// Plan R11 / ADR S1+S3 (`client_metadata_never_becomes_shared_state`):
/// capability metadata from one client affects only its own request —
/// concurrent clients with different capabilities get identical results over
/// independent connections, a following request still needs its own
/// metadata, and no response misuses `-32021`
/// (MissingRequiredClientCapability: no tool here requires one).
#[test]
fn client_metadata_never_becomes_shared_state() {
    http_case("http-client-meta", |server| async move {
        // Independent connections: separate reqwest clients.
        let client_a = reqwest::Client::new();
        let client_b = reqwest::Client::new();
        let list = |caps: Value| {
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                    "params": { "_meta": { META_VERSION: MODERN, META_CLIENT_CAPS: caps } } })
        };
        let post = |client: reqwest::Client, body: Value| {
            let url = server.url();
            let token = server.token.clone();
            async move {
                client
                    .post(url)
                    .header("authorization", format!("Bearer {token}"))
                    .header("mcp-protocol-version", MODERN)
                    .header("mcp-method", "tools/list")
                    .json(&body)
                    .send()
                    .await
                    .expect("POST /mcp")
                    .json::<Value>()
                    .await
                    .expect("JSON body")
            }
        };

        let (a, b) = tokio::join!(
            post(
                client_a.clone(),
                list(json!({ "experimental": { "x": true } }))
            ),
            post(client_b, list(json!({})))
        );
        assert_eq!(
            a, b,
            "different declared capabilities must not change the (capability-independent) result"
        );

        // Client A's declaration bought nothing for its own NEXT request.
        let follow_up: Value = client_a
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                           "params": { "_meta": { META_VERSION: MODERN } } }))
            .send()
            .await
            .expect("POST follow-up")
            .json()
            .await
            .expect("JSON body");
        assert_eq!(follow_up["error"]["code"], -32602);

        // S3: no emission path for -32021 exists (no tool requires a client
        // capability), so it must never appear.
        for response in [&a, &b, &follow_up] {
            assert_ne!(response["error"]["code"], json!(-32021), "{response}");
        }
    });
}

/// Plan R4 / ADR H14 (`obsolete_session_surface_never_selects_state`), in
/// dual AND strict modes: stale `Mcp-Session-Id` / `Last-Event-ID` headers
/// change nothing on success, error, or notification paths and are never
/// echoed; GET (the removed SSE stream) and DELETE (the removed session
/// termination) answer 405 and mutate no state.
#[test]
fn obsolete_session_surface_never_selects_state() {
    for (tag, args) in [("session-dual", &[][..]), ("session-strict", STATELESS)] {
        http_case_with_args(tag, args, |server| async move {
            let client = reqwest::Client::new();
            let list_body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                    "params": { "_meta": modern_meta() } });
            let post = |body: Value, stale: bool, method_header: &'static str| {
                let client = client.clone();
                let url = server.url();
                let token = server.token.clone();
                async move {
                    let mut builder = client
                        .post(url)
                        .header("authorization", format!("Bearer {token}"))
                        .header("mcp-protocol-version", MODERN)
                        .header("mcp-method", method_header);
                    if stale {
                        builder = builder
                            .header("mcp-session-id", "stale-session-1234")
                            .header("last-event-id", "42");
                    }
                    builder.json(&body).send().await.expect("POST /mcp")
                }
            };

            let mut baseline_status: Value = client
                .get(server.status_url())
                .send()
                .await
                .expect("GET /status")
                .json()
                .await
                .expect("status JSON");
            // The U10 protocol-telemetry counters are aggregate observation
            // counts, not agent state; they move on every request by design
            // and are excluded from the no-mutation comparison.
            baseline_status
                .as_object_mut()
                .expect("status object")
                .remove("protocol_telemetry");

            // Success path.
            let clean = post(list_body.clone(), false, "tools/list").await;
            let clean_body: Value = clean.json().await.expect("JSON body");
            let stale = post(list_body.clone(), true, "tools/list").await;
            assert!(stale.headers().get("mcp-session-id").is_none());
            assert!(stale.headers().get("last-event-id").is_none());
            let stale_body: Value = stale.json().await.expect("JSON body");
            assert_eq!(
                clean_body, stale_body,
                "stale session headers must not alter or select any state"
            );

            // Error path.
            let error = post(
                json!({ "jsonrpc": "2.0", "id": 2, "method": "no/such",
                        "params": { "_meta": modern_meta() } }),
                true,
                "no/such",
            )
            .await;
            assert!(error.headers().get("mcp-session-id").is_none());
            let error_body: Value = error.json().await.expect("JSON body");
            assert_eq!(error_body["error"]["code"], -32601);

            // Notification path.
            let notify = client
                .post(server.url())
                .header("authorization", format!("Bearer {}", server.token))
                .header("mcp-session-id", "stale-session-1234")
                .header("last-event-id", "42")
                .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
                .send()
                .await
                .expect("POST notification");
            assert_eq!(notify.status().as_u16(), 202);
            assert!(notify.headers().get("mcp-session-id").is_none());

            // GET/SSE and DELETE/session-termination are gone and mutate nothing.
            let get = client
                .get(server.url())
                .header("authorization", format!("Bearer {}", server.token))
                .header("last-event-id", "42")
                .send()
                .await
                .expect("GET /mcp");
            assert_eq!(get.status().as_u16(), 405);
            let delete = client
                .delete(server.url())
                .header("authorization", format!("Bearer {}", server.token))
                .header("mcp-session-id", "stale-session-1234")
                .send()
                .await
                .expect("DELETE /mcp");
            assert_eq!(delete.status().as_u16(), 405);

            let mut final_status: Value = client
                .get(server.status_url())
                .send()
                .await
                .expect("GET /status")
                .json()
                .await
                .expect("status JSON");
            final_status
                .as_object_mut()
                .expect("status object")
                .remove("protocol_telemetry");
            assert_eq!(
                baseline_status, final_status,
                "no request in this case may have mutated agent state"
            );
        });
    }
}

/// Plan R5 (`cache_metadata_is_limited_and_invariant`): `ttlMs`/`cacheScope`
/// appear on modern `server/discover` and `tools/list` only, are absent from
/// tool calls, errors, legacy responses, and auth/Origin failures, and the
/// cacheable representations are caller-invariant.
#[test]
fn cache_metadata_is_limited_and_invariant() {
    http_case("http-cache-boundary", |server| async move {
        let client = reqwest::Client::new();
        let post = |body: Value, headers: Vec<(&'static str, String)>, auth: bool| {
            let client = client.clone();
            let url = server.url();
            let token = server.token.clone();
            async move {
                let mut builder = client.post(url);
                if auth {
                    builder = builder.header("authorization", format!("Bearer {token}"));
                }
                for (name, value) in headers {
                    builder = builder.header(name, value);
                }
                builder
                    .json(&body)
                    .send()
                    .await
                    .expect("POST /mcp")
                    .json::<Value>()
                    .await
                    .expect("JSON body")
            }
        };
        let modern_headers = |method: &str| {
            vec![
                ("mcp-protocol-version", MODERN.to_string()),
                ("mcp-method", method.to_string()),
            ]
        };

        // Present on the two cacheable results…
        let discover = post(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover",
                    "params": { "_meta": modern_meta() } }),
            modern_headers("server/discover"),
            true,
        )
        .await;
        assert!(discover["result"]["ttlMs"].is_number());
        assert_eq!(discover["result"]["cacheScope"], "public");
        let list = post(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                    "params": { "_meta": modern_meta() } }),
            modern_headers("tools/list"),
            true,
        )
        .await;
        assert!(list["result"]["ttlMs"].is_number());

        // …and absent everywhere else.
        let mut call_headers = modern_headers("tools/call");
        call_headers.push(("mcp-name", "layr0_receive".to_string()));
        let absent_cases = [
            (
                "modern tools/call",
                post(
                    json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                            "params": { "name": "layr0_receive", "arguments": {},
                                        "_meta": modern_meta() } }),
                    call_headers,
                    true,
                )
                .await,
            ),
            (
                "unsupported-version error",
                post(
                    json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list",
                            "params": { "_meta": { META_VERSION: "1999-01-01",
                                                    META_CLIENT_CAPS: {} } } }),
                    vec![],
                    true,
                )
                .await,
            ),
            (
                "legacy tools/list",
                post(
                    json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }),
                    vec![],
                    true,
                )
                .await,
            ),
            (
                "authentication failure",
                post(
                    json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }),
                    vec![],
                    false,
                )
                .await,
            ),
            (
                "Origin failure",
                post(
                    json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" }),
                    vec![("origin", "https://evil.example".to_string())],
                    true,
                )
                .await,
            ),
        ];
        for (label, body) in &absent_cases {
            let serialized = body.to_string();
            assert!(
                !serialized.contains("ttlMs") && !serialized.contains("cacheScope"),
                "{label} must carry no cache metadata: {body}"
            );
        }

        // Caller invariance: a different caller with different capabilities
        // gets the byte-identical cacheable representation.
        let list_other_caller = post(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                    "params": { "_meta": { META_VERSION: MODERN,
                                            META_CLIENT_CAPS: { "experimental": { "y": 1 } } } } }),
            modern_headers("tools/list"),
            true,
        )
        .await;
        assert_eq!(
            list, list_other_caller,
            "cacheable result must be caller-invariant"
        );
    });
}

/// Plan R14 (`security_gates_precede_parse_cache_and_dispatch`): malformed and
/// oversized requests combined with missing auth or a rejected Origin prove
/// the gate order Origin → auth → content type → size → parse. No gate leaks
/// work to a later stage, and nothing dispatches.
#[test]
fn security_gates_precede_parse_cache_and_dispatch() {
    http_case("http-gate-order", |server| async move {
        let client = reqwest::Client::new();
        let oversize = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"layr0_reject","arguments":{{"peer_did":"did:key:zProbePeer"}},"pad":"{}"}}}}"#,
            "x".repeat(1024 * 1024)
        );
        // (label, origin, auth, content type, body, expected status)
        type GateCase<'a> = (&'a str, Option<&'a str>, bool, &'a str, String, u16);
        let cases: Vec<GateCase> = vec![
            (
                "bad Origin beats missing auth + malformed body",
                Some("https://evil.example"),
                false,
                "application/json",
                "{ not json".into(),
                403,
            ),
            (
                "bad Origin beats oversize",
                Some("https://evil.example"),
                true,
                "application/json",
                oversize.clone(),
                403,
            ),
            (
                "missing auth beats malformed body",
                None,
                false,
                "application/json",
                "{ not json".into(),
                401,
            ),
            (
                "missing auth beats oversize",
                None,
                false,
                "application/json",
                oversize.clone(),
                401,
            ),
            (
                "missing auth beats wrong content type",
                None,
                false,
                "text/plain",
                reject_probe(json!(1)).to_string(),
                401,
            ),
            (
                "content type beats size",
                None,
                true,
                "text/plain",
                oversize.clone(),
                415,
            ),
            (
                "size beats parse (oversize garbage)",
                None,
                true,
                "application/json",
                format!("{{ not json {}", "x".repeat(1024 * 1024)),
                413,
            ),
        ];
        for (label, origin, auth, content_type, body, status) in cases {
            let mut builder = client
                .post(server.url())
                .header("content-type", content_type);
            if let Some(origin) = origin {
                builder = builder.header("origin", origin);
            }
            if auth {
                builder = builder.header("authorization", format!("Bearer {}", server.token));
            }
            let response = builder.body(body).send().await.expect("POST /mcp");
            assert_eq!(response.status().as_u16(), status, "{label}");
            // Every rejection is the frozen id-less JSON-RPC error shape.
            let parsed: Value = response.json().await.expect("JSON body");
            assert_eq!(parsed["jsonrpc"], "2.0", "{label}");
            assert!(parsed["error"]["code"].is_i64(), "{label}: {parsed}");
            assert_eq!(parsed["id"], Value::Null, "{label}");
        }
        assert_no_dispatch(server.config_dir(), "gate order");
    });
}

/// Plan R1 / AE1 (`stateless_discover_list_call_without_initialize`): a fresh
/// strict-mode client performs discovery, lists tools, and calls a tool with
/// no `initialize`, no session identifier, and no session header in any
/// response.
#[test]
fn stateless_discover_list_call_without_initialize() {
    http_case_with_args("strict-no-init", STATELESS, |server| async move {
        let client = reqwest::Client::new();

        let discover = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover" }))
            .send()
            .await
            .expect("POST discover");
        assert_eq!(discover.status().as_u16(), 200);
        assert!(discover.headers().get("mcp-session-id").is_none());
        let discover: Value = discover.json().await.expect("JSON body");
        assert_eq!(discover["result"]["supportedVersions"], json!([MODERN]));

        let list = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                           "params": { "_meta": modern_meta() } }))
            .send()
            .await
            .expect("POST list");
        assert_eq!(list.status().as_u16(), 200);
        assert!(list.headers().get("mcp-session-id").is_none());
        let list: Value = list.json().await.expect("JSON body");
        assert!(list["result"]["tools"]
            .as_array()
            .is_some_and(|t| !t.is_empty()));

        let call = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/call")
            .header("mcp-name", "layr0_receive")
            .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                           "params": { "name": "layr0_receive", "arguments": {},
                                       "_meta": modern_meta() } }))
            .send()
            .await
            .expect("POST call");
        assert_eq!(call.status().as_u16(), 200);
        assert!(call.headers().get("mcp-session-id").is_none());
        let call: Value = call.json().await.expect("JSON body");
        assert_eq!(call["result"]["resultType"], "complete");
    });
}

/// Plan R8 (`legacy_fixture_shape_is_preserved_in_dual_mode`): the legacy
/// `initialize` response matches the frozen fixture byte-for-byte (modulo the
/// crate version placeholder) on both transports, and the legacy `tools/list`
/// result is `{tools}` only.
#[test]
fn legacy_fixture_shape_is_preserved_in_dual_mode() {
    let fixture_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-initialize.json");
    let fixture = std::fs::read_to_string(&fixture_path)
        .expect("read legacy-initialize fixture")
        .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"));
    let expected: Value = serde_json::from_str(&fixture).expect("fixture is JSON");

    let stdio = stdio_call(
        "legacy-fixture",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    );
    assert_eq!(
        stdio, expected,
        "stdio legacy initialize drifted from the fixture"
    );

    let list = stdio_call(
        "legacy-fixture-list",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    );
    let keys: Vec<&String> = list["result"].as_object().expect("object").keys().collect();
    assert_eq!(
        keys,
        ["tools"],
        "legacy tools/list result is {{tools}} only"
    );

    http_case("legacy-fixture-http", |server| async move {
        let body: Value = reqwest::Client::new()
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .expect("POST initialize")
            .json()
            .await
            .expect("JSON body");
        assert_eq!(
            body, expected,
            "HTTP legacy initialize drifted from the fixture"
        );
    });
}

/// Plan U5 failure-path group: the frozen status/error matrix in one place.
/// Missing auth, rejected Origin, parse failure, header mismatch, unsupported
/// version, unknown method (both eras), and invalid notification shape map to
/// exactly the frozen pairs.
#[test]
fn http_frozen_status_error_matrix() {
    http_case("http-status-matrix", |server| async move {
        let client = reqwest::Client::new();
        // (label, origin, auth, headers, body, status, code)
        type Case = (
            &'static str,
            Option<&'static str>,
            bool,
            Vec<(&'static str, &'static str)>,
            Value,
            u16,
            i64,
        );
        let cases: Vec<Case> = vec![
            (
                "missing auth",
                None,
                false,
                vec![],
                json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
                401,
                -32000,
            ),
            (
                "rejected Origin",
                Some("https://evil.example"),
                true,
                vec![],
                json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
                403,
                -32000,
            ),
            (
                "header mismatch",
                None,
                true,
                vec![
                    ("mcp-protocol-version", MODERN),
                    ("mcp-method", "tools/call"),
                ],
                json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                     "params": { "_meta": modern_meta() } }),
                400,
                -32020,
            ),
            (
                "unsupported version",
                None,
                true,
                vec![],
                json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                     "params": { "_meta": { META_VERSION: "1999-01-01",
                                             META_CLIENT_CAPS: {} } } }),
                400,
                -32022,
            ),
            (
                "unknown method, modern",
                None,
                true,
                vec![("mcp-protocol-version", MODERN), ("mcp-method", "no/such")],
                json!({ "jsonrpc": "2.0", "id": 1, "method": "no/such",
                     "params": { "_meta": modern_meta() } }),
                404,
                -32601,
            ),
            (
                "unknown method, legacy",
                None,
                true,
                vec![],
                json!({ "jsonrpc": "2.0", "id": 1, "method": "no/such" }),
                200,
                -32601,
            ),
            (
                "notification with id",
                None,
                true,
                vec![],
                json!({ "jsonrpc": "2.0", "id": 1, "method": "notifications/initialized" }),
                200,
                -32600,
            ),
            (
                "id-less request method",
                None,
                true,
                vec![],
                json!({ "jsonrpc": "2.0", "method": "tools/list" }),
                400,
                -32600,
            ),
            (
                "null id",
                None,
                true,
                vec![],
                json!({ "jsonrpc": "2.0", "id": null, "method": "tools/list" }),
                400,
                -32600,
            ),
        ];
        for (label, origin, auth, headers, body, status, code) in cases {
            let mut builder = client.post(server.url());
            if let Some(origin) = origin {
                builder = builder.header("origin", origin);
            }
            if auth {
                builder = builder.header("authorization", format!("Bearer {}", server.token));
            }
            for (name, value) in headers {
                builder = builder.header(name, value);
            }
            let response = builder.json(&body).send().await.expect("POST /mcp");
            assert_eq!(response.status().as_u16(), status, "{label}");
            let parsed: Value = response.json().await.expect("JSON body");
            assert_eq!(parsed["error"]["code"], code, "{label}: {parsed}");
        }

        // Parse failure, sent raw.
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("content-type", "application/json")
            .body("{ not json")
            .send()
            .await
            .expect("POST parse failure");
        assert_eq!(response.status().as_u16(), 400);
        let parsed: Value = response.json().await.expect("JSON body");
        assert_eq!(parsed["error"]["code"], -32700);
    });
}

/// Plan U5 metadata group, binary level: encoded non-ASCII header values
/// follow the frozen `=?base64?…?=` rules — a value that needs the sentinel
/// is decoded and matched against the body; a malformed sentinel is rejected.
#[test]
fn http_encoded_non_ascii_header_value_follows_frozen_rules() {
    http_case("http-sentinel-nonascii", |server| async move {
        use base64::prelude::*;
        let client = reqwest::Client::new();
        let name = "layr0_créer_identité";
        let call = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": { "name": name, "arguments": {},
                                       "_meta": modern_meta() } });

        // Correctly sentinel-encoded: passes header validation (the call then
        // fails on the unknown tool, which is a tool-level error, not a 400).
        let encoded = format!("=?base64?{}?=", BASE64_STANDARD.encode(name));
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/call")
            .header("mcp-name", encoded)
            .json(&call)
            .send()
            .await
            .expect("POST encoded");
        assert_ne!(response.status().as_u16(), 400);

        // Malformed sentinel payload: rejected 400 / -32020.
        let response = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/call")
            .header("mcp-name", "=?base64?!!!not-base64!!!?=")
            .json(&call)
            .send()
            .await
            .expect("POST malformed sentinel");
        assert_eq!(response.status().as_u16(), 400);
        let body: Value = response.json().await.expect("JSON body");
        assert_eq!(body["error"]["code"], -32020);
    });
}

/// Plan U5 happy-path parity extension of `http_stdio_protocol_body_parity`:
/// a deterministic tool-level error and a modern unknown-method error produce
/// byte-identical JSON-RPC bodies over HTTP and stdio.
#[test]
fn http_stdio_parity_covers_calls_and_tool_errors() {
    let cases: Vec<(Value, Vec<(&str, String)>)> = vec![
        (
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": "no_such_tool", "arguments": {},
                                "_meta": modern_meta() } }),
            vec![
                ("mcp-protocol-version", MODERN.to_string()),
                ("mcp-method", "tools/call".to_string()),
                ("mcp-name", "no_such_tool".to_string()),
            ],
        ),
        (
            json!({ "jsonrpc": "2.0", "id": 2, "method": "no/such",
                    "params": { "_meta": modern_meta() } }),
            vec![
                ("mcp-protocol-version", MODERN.to_string()),
                ("mcp-method", "no/such".to_string()),
            ],
        ),
    ];
    let stdio_bodies: Vec<Value> = cases
        .iter()
        .enumerate()
        .map(|(i, (req, _))| stdio_call(&format!("parity-call-{i}"), req.clone()))
        .collect();

    http_case("http-stdio-parity-calls", |server| async move {
        for ((req, headers), stdio_body) in cases.iter().zip(&stdio_bodies) {
            let mut builder = reqwest::Client::new()
                .post(server.url())
                .header("authorization", format!("Bearer {}", server.token));
            for (name, value) in headers {
                builder = builder.header(*name, value);
            }
            let http_body: Value = builder
                .json(req)
                .send()
                .await
                .expect("POST /mcp")
                .json()
                .await
                .expect("JSON body");
            assert_eq!(&http_body, stdio_body, "parity broken for {req}");
        }
    });
}

/// Plan R16 (`normative_must_matrix_has_named_coverage`): the frozen matrix
/// is fully named — the ADR carries no `planned:` rows except the explicitly
/// deferred U8 case — and the binary's observable error-code surface honors
/// ADR rows M6/M7 (only `-32020`/`-32022` from the reserved range, no retired
/// codes) and H15 (no `x-mcp-header` designations ship in any tool schema).
#[test]
fn normative_must_matrix_has_named_coverage() {
    // (1) The ADR itself: every remaining `planned:` marker must be on the
    // explicit deferral allowlist (U8 work, out of U5 scope by plan).
    let adr_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../docs/adr/mcp-stateless-protocol-boundary.md");
    let adr = std::fs::read_to_string(&adr_path).expect("read the frozen-contract ADR");
    let allowed_planned = ["planned: `modern_only_server_rejects_legacy_surface` (U8)"];
    for (line_number, line) in adr.lines().enumerate() {
        // A real coverage cell backticks the test name; the legend's
        // `planned:<name>` grammar description does not.
        if line.contains("planned: `") {
            assert!(
                allowed_planned.iter().any(|allowed| line.contains(allowed)),
                "ADR line {}: unexpected planned (unnamed) coverage: {line}",
                line_number + 1
            );
        }
    }

    // (2) H15: no tool designates x-mcp-header parameters.
    let list = stdio_call(
        "matrix-tools",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                "params": { "_meta": modern_meta() } }),
    );
    assert!(
        !list["result"]["tools"].to_string().contains("x-mcp-header"),
        "no tool inputSchema may designate header mirroring"
    );

    // (3) M6/M7 error-code audit across the binary's rejection surface.
    let mut observed: Vec<i64> = Vec::new();
    let stdio_cases = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "no/such" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list",
                "params": { "_meta": { META_VERSION: "1999-01-01", META_CLIENT_CAPS: {} } } }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list",
                "params": { "_meta": { META_VERSION: MODERN } } }),
        json!({ "jsonrpc": "2.0", "id": null, "method": "tools/list" }),
        json!({ "jsonrpc": "1.0", "id": 5, "method": "tools/list" }),
    ];
    for request in stdio_cases {
        let response = stdio_call("matrix-codes", request);
        observed.push(response["error"]["code"].as_i64().expect("error code"));
    }
    // Parse error via raw line.
    let dir = TempConfigDir::new("matrix-parse");
    let mut child = base_command(dir.path())
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    writeln!(child.stdin.as_mut().unwrap(), "{{ not json").unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let parse: Value = serde_json::from_str(
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    observed.push(parse["error"]["code"].as_i64().unwrap());

    http_case("matrix-codes-http", |server| async move {
        let client = reqwest::Client::new();
        // Auth and Origin rejection bodies.
        let auth: Value = client
            .post(server.url())
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .expect("POST no auth")
            .json()
            .await
            .expect("JSON body");
        let origin: Value = client
            .post(server.url())
            .header("origin", "https://evil.example")
            .header("authorization", format!("Bearer {}", server.token))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .expect("POST bad origin")
            .json()
            .await
            .expect("JSON body");
        let mismatch: Value = client
            .post(server.url())
            .header("authorization", format!("Bearer {}", server.token))
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .expect("POST mismatch")
            .json()
            .await
            .expect("JSON body");
        let mut observed = vec![
            auth["error"]["code"].as_i64().expect("auth code"),
            origin["error"]["code"].as_i64().expect("origin code"),
            mismatch["error"]["code"].as_i64().expect("mismatch code"),
        ];
        observed.extend([-32601, -32022, -32602, -32600, -32700]); // stdio set, re-audited below
        audit_error_codes(&observed);
    });

    audit_error_codes(&observed);
}

/// ADR rows M6/M7: the reserved sub-range `-32020..-32099` may only surface
/// as the two defined codes; the retired codes never; `-32021` never (no
/// tool requires a client capability); new implementation-defined codes stay
/// out of `-32000..-32019` except the frozen pre-policy auth/Origin `-32000`
/// (ADR UNRESOLVED U-2, retained for the dual window).
fn audit_error_codes(observed: &[i64]) {
    for &code in observed {
        assert_ne!(code, -32002, "retired code -32002 must never be emitted");
        assert_ne!(code, -32042, "retired code -32042 must never be emitted");
        assert_ne!(code, -32021, "no emission path for -32021 exists (S3)");
        if (-32099..=-32020).contains(&code) {
            assert!(
                code == -32020 || code == -32022,
                "reserved-range code {code} is not a defined MCP code"
            );
        }
        if (-32019..=-32000).contains(&code) {
            assert_eq!(
                code, -32000,
                "only the frozen pre-policy -32000 may ride the implementation range"
            );
        }
    }
}
