//! Durable retry / idempotency behavior of the real `layr0-mcp` binary
//! (plan U4, GHST-1155; traceability name
//! `mutating_and_consuming_tool_retry_matrix`; AE8-AE10).
//!
//! Every case drives the real binary — stdio over piped stdin/stdout, HTTP
//! over a loopback port — against an isolated config directory. No relay or
//! directory is contacted: the tools exercised (`layr0_reject`,
//! `layr0_create_identity`, `layr0_receive`) act on local durable state, so
//! "did it execute again?" is observable from their results and from the
//! files they write. The in-process ledger semantics (waiter wake-ups,
//! abandonment, TTL/cap pruning) are unit-tested in `mcp/src/idempotency.rs`;
//! the keyed-receive inbox contract is unit-tested in
//! `mcp/src/protocol/mod.rs` where an inbox can be seeded.
//!
//! `layr0_reject` is the workhorse: its first execution answers
//! `status: "rejected"` and any RE-execution answers `status:
//! "already_blocked"`, so a replayed stored outcome and an accidental second
//! execution are distinguishable from the response alone.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_layr0-mcp");
const META_IDEMPOTENCY_KEY: &str = "io.layr0/idempotencyKey";
const PEER: &str = "did:key:zPeerAAAAAAAAAAAA";

/// One HTTP server at a time (same rationale as the conformance suite).
static HTTP_SERIAL: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// harness (mirrors mcp_conformance.rs, plus shared-directory support so a
// restart case can run two processes against one ledger)
// ---------------------------------------------------------------------------

struct TempConfigDir(PathBuf);

impl TempConfigDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "layr0-mcp-idem-{}-{tag}-{nanos}-{}",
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
        .env_remove("LAYR0_IDEMPOTENCY_CAP")
        .env_remove("LAYR0_IDEMPOTENCY_TTL_SECS")
        .env_remove("PROOFNET_SIGNING_KEY")
        .env_remove("PROOFNET_WEBHOOK_URL")
        .env_remove("PROOFNET_WEBHOOK_SECRET")
        .env_remove("CI");
    cmd
}

/// Run `requests` through one stdio server process against `dir` and return
/// the parsed response lines. `envs` are extra environment variables.
fn stdio_exchange_in(dir: &Path, envs: &[(&str, &str)], requests: &[Value]) -> Vec<Value> {
    let mut cmd = base_command(dir);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let mut child = cmd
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
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait for stdio server");
    String::from_utf8(output.stdout)
        .expect("stdout is utf-8")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("response line is JSON"))
        .collect()
}

/// Generate a signing identity via the real binary so a test can pin the
/// server's DID across restarts (identity resolution is env > file > auto).
fn gen_identity() -> (String, String) {
    let output = Command::new(BIN)
        .arg("--gen-identity")
        .output()
        .expect("run --gen-identity");
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("--gen-identity prints JSON");
    (
        parsed["did"].as_str().expect("did").to_string(),
        parsed["signing_key"]
            .as_str()
            .expect("signing_key")
            .to_string(),
    )
}

/// Pre-plant `identity.key` so every process against `dir` loads the same DID.
fn plant_identity(dir: &Path, signing_key: &str) {
    std::fs::write(dir.join("identity.key"), signing_key).expect("write identity.key");
}

fn tool_call(id: u64, tool: &str, args: Value, key: Option<&str>) -> Value {
    let mut params = json!({ "name": tool, "arguments": args });
    if let Some(key) = key {
        params["_meta"] = json!({ META_IDEMPOTENCY_KEY: key });
    }
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params })
}

/// Parse the tool-level JSON out of a JSON-RPC tools/call response.
fn tool_content(response: &Value) -> Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no tool content in {response}"));
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
}

fn is_tool_error(response: &Value) -> bool {
    response["result"]["isError"] == json!(true)
}

/// The canonical digest the server computes for (tool, args) — mirrored here
/// so a test can pre-seed ledger records byte-compatibly. If the server-side
/// formula changes, the pre-seed cases fail loudly rather than silently
/// testing nothing.
fn canonical_digest(tool: &str, args: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tool.as_bytes());
    hasher.update([0x1f]);
    hasher.update(args.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

fn ledger_line(did: &str, tool: &str, key: &str, digest: &str, state: &str) -> String {
    json!({
        "v": 1,
        "record_id": "preseeded-test-record",
        "principal": "stdio",
        "did": did,
        "tool": tool,
        "key": key,
        "digest": digest,
        "state": state,
        "updated_at_ms": SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
    })
    .to_string()
        + "\n"
}

// ---------------------------------------------------------------------------
// stdio cases
// ---------------------------------------------------------------------------

/// R13 (`mutating_and_consuming_tool_retry_matrix`): every tool the running
/// binary exposes has a row in the agent-guide policy matrix, and every
/// matrix row names a real tool. A tool added without a documented retry
/// classification — or a matrix row for a tool that no longer exists —
/// fails here.
#[test]
fn mutating_and_consuming_tool_retry_matrix() {
    let dir = TempConfigDir::new("matrix");
    let responses = stdio_exchange_in(
        dir.path(),
        &[],
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })],
    );
    let tools: Vec<String> = responses[0]["result"]["tools"]
        .as_array()
        .expect("tools/list returns tools")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name").to_string())
        .collect();
    assert!(!tools.is_empty());

    let guide =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/agent-guide.md"))
            .expect("read mcp/docs/agent-guide.md");
    let matrix: Vec<&str> = guide
        .lines()
        .filter(|l| l.starts_with("| `layr0_") || l.starts_with("| `email_"))
        .collect();

    for tool in &tools {
        assert!(
            matrix.iter().any(|row| row.contains(&format!("`{tool}`"))),
            "tool {tool} has no row in the agent-guide retry/idempotency policy matrix"
        );
    }
    for row in &matrix {
        let name = row
            .trim_start_matches("| `")
            .split('`')
            .next()
            .unwrap_or_default();
        assert!(
            tools.iter().any(|t| t == name),
            "matrix row for {name} names a tool the binary does not expose"
        );
    }
}

/// AE8 happy path: a retry with the same key and arguments replays the
/// STORED first outcome. `layr0_reject` re-executed would answer
/// `already_blocked`; the replay answers `rejected` again.
#[test]
fn same_key_same_args_retry_replays_stored_outcome() {
    let dir = TempConfigDir::new("replay");
    let responses = stdio_exchange_in(
        dir.path(),
        &[],
        &[
            tool_call(
                1,
                "layr0_reject",
                json!({ "peer_did": PEER }),
                Some("rej-1"),
            ),
            tool_call(
                2,
                "layr0_reject",
                json!({ "peer_did": PEER }),
                Some("rej-1"),
            ),
        ],
    );
    assert_eq!(responses.len(), 2);
    assert_eq!(tool_content(&responses[0])["status"], "rejected");
    assert_eq!(
        tool_content(&responses[1])["status"],
        "rejected",
        "retry must replay the stored outcome, not re-execute (which would say already_blocked)"
    );
}

/// AE9 edge: the same key with different arguments is a conflict — the
/// second operation does not execute at all.
#[test]
fn same_key_different_args_is_a_conflict_without_execution() {
    let dir = TempConfigDir::new("conflict");
    let other_peer = "did:key:zPeerBBBBBBBBBBBB";
    let responses = stdio_exchange_in(
        dir.path(),
        &[],
        &[
            tool_call(
                1,
                "layr0_reject",
                json!({ "peer_did": PEER }),
                Some("rej-1"),
            ),
            tool_call(
                2,
                "layr0_reject",
                json!({ "peer_did": other_peer }),
                Some("rej-1"),
            ),
            // Unkeyed probe: a conflict must have left the other peer
            // unblocked, so rejecting it now is a FIRST execution.
            tool_call(3, "layr0_reject", json!({ "peer_did": other_peer }), None),
        ],
    );
    assert!(
        is_tool_error(&responses[1]),
        "conflict is a tool error: {}",
        responses[1]
    );
    let text = responses[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(text.contains("idempotency conflict"), "got: {text}");
    assert_eq!(
        tool_content(&responses[2])["status"],
        "rejected",
        "the conflicting call must not have executed"
    );
}

/// AE9 edge: reusing a JSON-RPC request id WITHOUT an idempotency key is two
/// independent executions — the transport id never becomes a dedup key.
#[test]
fn jsonrpc_id_reuse_without_key_is_not_a_collision() {
    let dir = TempConfigDir::new("id-reuse");
    let responses = stdio_exchange_in(
        dir.path(),
        &[],
        &[
            tool_call(7, "layr0_create_identity", json!({}), None),
            tool_call(7, "layr0_create_identity", json!({}), None),
        ],
    );
    let did_a = tool_content(&responses[0])["did"]
        .as_str()
        .unwrap()
        .to_string();
    let did_b = tool_content(&responses[1])["did"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        did_a, did_b,
        "both unkeyed calls must execute: id reuse alone is never a dedup key"
    );
}

/// Restart: a durable succeeded record survives process death and is
/// replayed by the next process instead of being re-executed (AE8).
#[test]
fn durable_record_survives_restart_and_replays() {
    let dir = TempConfigDir::new("restart");
    let (_did, signing_key) = gen_identity();
    plant_identity(dir.path(), &signing_key);

    let first = stdio_exchange_in(
        dir.path(),
        &[],
        &[tool_call(
            1,
            "layr0_reject",
            json!({ "peer_did": PEER }),
            Some("rej-1"),
        )],
    );
    assert_eq!(tool_content(&first[0])["status"], "rejected");

    // New process, same state directory, same key: replay, not re-execution.
    let second = stdio_exchange_in(
        dir.path(),
        &[],
        &[tool_call(
            1,
            "layr0_reject",
            json!({ "peer_did": PEER }),
            Some("rej-1"),
        )],
    );
    assert_eq!(
        tool_content(&second[0])["status"],
        "rejected",
        "a re-execution after restart would answer already_blocked"
    );
}

/// AE8 failure path: a record left `pending` by a dead process (submission
/// possibly happened, outcome never stored) answers outcome-unknown on retry
/// and is NEVER blindly re-executed.
#[test]
fn interrupted_pending_operation_reports_outcome_unknown_not_reexecution() {
    let dir = TempConfigDir::new("pending");
    let (did, signing_key) = gen_identity();
    plant_identity(dir.path(), &signing_key);

    let args = json!({ "peer_did": PEER });
    let digest = canonical_digest("layr0_reject", &args);
    std::fs::write(
        dir.path().join("idempotency.jsonl"),
        ledger_line(&did, "layr0_reject", "rej-crashed", &digest, "pending"),
    )
    .unwrap();

    let responses = stdio_exchange_in(
        dir.path(),
        &[],
        &[tool_call(1, "layr0_reject", args, Some("rej-crashed"))],
    );
    assert!(is_tool_error(&responses[0]), "got: {}", responses[0]);
    let text = responses[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(text.contains("idempotency outcome unknown"), "got: {text}");
    assert!(
        !dir.path().join("blocklist.json").exists(),
        "the interrupted operation must not have been re-executed"
    );
}

/// Restart: capacity exhaustion fails closed. With the cap already consumed
/// by a live (outcome-unknown-on-load) record, a NEW keyed operation is
/// refused and the existing record is not evicted.
#[test]
fn capacity_exhaustion_fails_closed_without_evicting_live_records() {
    let dir = TempConfigDir::new("cap");
    let (did, signing_key) = gen_identity();
    plant_identity(dir.path(), &signing_key);

    let occupied_args = json!({ "peer_did": "did:key:zPeerCCCCCCCCCCCC" });
    let occupied_digest = canonical_digest("layr0_reject", &occupied_args);
    std::fs::write(
        dir.path().join("idempotency.jsonl"),
        ledger_line(
            &did,
            "layr0_reject",
            "rej-live",
            &occupied_digest,
            "pending",
        ),
    )
    .unwrap();

    let responses = stdio_exchange_in(
        dir.path(),
        &[("LAYR0_IDEMPOTENCY_CAP", "1")],
        &[tool_call(
            1,
            "layr0_reject",
            json!({ "peer_did": PEER }),
            Some("rej-new"),
        )],
    );
    assert!(is_tool_error(&responses[0]), "got: {}", responses[0]);
    let text = responses[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        text.contains("idempotency capacity exhausted"),
        "got: {text}"
    );

    // The live record was not evicted to make room: it is still on disk.
    let ledger = std::fs::read_to_string(dir.path().join("idempotency.jsonl")).unwrap();
    assert!(
        ledger.contains("rej-live"),
        "live record must survive: {ledger}"
    );
}

/// Forward-compatibility gate: a ledger record version this binary does not
/// understand refuses startup entirely (the designated rollback binary must
/// never guess at — or blindly re-execute — records it cannot interpret).
#[test]
fn unknown_ledger_record_version_refuses_startup() {
    let dir = TempConfigDir::new("version");
    let future_record = ledger_line("did:key:zX", "layr0_send", "k", "digest", "pending")
        .replace("\"v\":1", "\"v\":99");
    std::fs::write(dir.path().join("idempotency.jsonl"), future_record).unwrap();

    let output = base_command(dir.path())
        .arg("--stdio")
        .stdin(Stdio::null())
        .output()
        .expect("run layr0-mcp");
    assert!(
        !output.status.success(),
        "server must fail closed on an unknown ledger record version"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("version 99"),
        "stderr should name the version: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// identity-mutating tools: dedup scope must survive the DID change (B1,
// GHST-1163). create/load/deregister change (or clear) the loaded DID, so
// their records are bound to the constant "state-owner" scope — the state
// directory IS the owner identity (ADR DEC-5/U9) — not to the current DID.
// ---------------------------------------------------------------------------

/// B1 repro: a keyed `layr0_create_identity` retry after the DID changed
/// must replay the stored outcome — same DID back, identity.key NOT
/// overwritten by a second generation. Under DID scoping the retry looks up
/// under the NEW did, misses, and generates another identity. Exercised
/// both in-process (lost response) and across a restart.
#[test]
fn keyed_create_identity_retry_after_did_change_replays_not_regenerates() {
    let dir = TempConfigDir::new("cid-scope");
    let responses = stdio_exchange_in(
        dir.path(),
        &[],
        &[
            tool_call(1, "layr0_create_identity", json!({}), Some("cid-1")),
            tool_call(2, "layr0_create_identity", json!({}), Some("cid-1")),
        ],
    );
    let first = tool_content(&responses[0]);
    let did = first["did"].as_str().expect("did").to_string();
    assert_eq!(
        tool_content(&responses[1])["did"].as_str(),
        Some(did.as_str()),
        "retry must replay the first identity, not generate a new one"
    );
    // The key file still holds the FIRST identity's key.
    let key_on_disk = std::fs::read_to_string(dir.path().join("identity.key"))
        .expect("identity.key written once");

    // Restart: a third retry with the same key still replays.
    let after_restart = stdio_exchange_in(
        dir.path(),
        &[],
        &[tool_call(
            1,
            "layr0_create_identity",
            json!({}),
            Some("cid-1"),
        )],
    );
    assert_eq!(
        tool_content(&after_restart[0])["did"].as_str(),
        Some(did.as_str()),
        "retry after restart must replay, not regenerate"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("identity.key")).unwrap(),
        key_on_disk,
        "identity.key must not have been overwritten by a re-execution"
    );
}

/// B1: an interrupted keyed `layr0_create_identity` (pending record from a
/// dead process, recorded under the stable "state-owner" scope) answers
/// outcome-unknown on retry and never regenerates/overwrites identity.key.
#[test]
fn interrupted_create_identity_reports_outcome_unknown_not_regeneration() {
    let dir = TempConfigDir::new("cid-pending");
    let (_did, signing_key) = gen_identity();
    plant_identity(dir.path(), &signing_key);

    let args = json!({});
    let digest = canonical_digest("layr0_create_identity", &args);
    std::fs::write(
        dir.path().join("idempotency.jsonl"),
        ledger_line(
            "state-owner",
            "layr0_create_identity",
            "cid-crashed",
            &digest,
            "pending",
        ),
    )
    .unwrap();

    let responses = stdio_exchange_in(
        dir.path(),
        &[],
        &[tool_call(
            1,
            "layr0_create_identity",
            args,
            Some("cid-crashed"),
        )],
    );
    assert!(is_tool_error(&responses[0]), "got: {}", responses[0]);
    let text = responses[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(text.contains("idempotency outcome unknown"), "got: {text}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("identity.key")).unwrap(),
        signing_key,
        "the interrupted create must not have re-executed and overwritten the key"
    );
}

/// B1: a keyed `layr0_load_identity` retry after the DID changed replays the
/// stored record instead of writing a second ledger record under the new
/// DID. (A silent re-execution converges state-wise, so the ledger is the
/// observable: exactly one record for the key.)
#[test]
fn keyed_load_identity_retry_records_one_ledger_entry() {
    let dir = TempConfigDir::new("lid-scope");
    let (did_a, key_a) = gen_identity();
    let (_did_b, key_b) = gen_identity();
    plant_identity(dir.path(), &key_b);

    let responses = stdio_exchange_in(
        dir.path(),
        &[],
        &[
            tool_call(
                1,
                "layr0_load_identity",
                json!({ "signing_key": key_a }),
                Some("lid-1"),
            ),
            tool_call(
                2,
                "layr0_load_identity",
                json!({ "signing_key": key_a }),
                Some("lid-1"),
            ),
        ],
    );
    for response in &responses {
        assert_eq!(tool_content(response)["did"].as_str(), Some(did_a.as_str()));
    }
    let ledger = std::fs::read_to_string(dir.path().join("idempotency.jsonl")).unwrap();
    // One record = one pending line (plus its outcome line); a re-execution
    // under the new DID appends a SECOND pending line for the same key.
    let records = ledger
        .lines()
        .filter(|l| l.contains("\"lid-1\"") && l.contains("\"pending\""))
        .count();
    assert_eq!(
        records, 1,
        "retry must replay the single record, not append a second under the new DID: {ledger}"
    );
}

// ---------------------------------------------------------------------------
// HTTP concurrency case (AE9 happy path)
// ---------------------------------------------------------------------------

/// Two SIMULTANEOUS calls with the same key and arguments: exactly one
/// executes, and both callers receive the same logical result. A double
/// execution would answer `rejected` + `already_blocked`.
#[test]
fn http_concurrent_same_key_executes_once_with_one_result_for_both() {
    let _guard = HTTP_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempConfigDir::new("http-concurrent");
    let mut child = base_command(dir.path())
        .args(["--port", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn layr0-mcp HTTP server");

    let port: u16 = read_when_ready(&dir.path().join("port"), |v| v.parse::<u16>().is_ok())
        .parse()
        .unwrap();
    let token = read_when_ready(&dir.path().join("api-token"), |v| {
        v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit())
    });
    let url = format!("http://127.0.0.1:{port}/mcp");

    layr0_sdk::install_pq_tls_provider();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let post = |id: u64| {
            let url = url.clone();
            let token = token.clone();
            async move {
                reqwest::Client::new()
                    .post(url)
                    .header("authorization", format!("Bearer {token}"))
                    .json(&tool_call(
                        id,
                        "layr0_reject",
                        json!({ "peer_did": PEER }),
                        Some("rej-1"),
                    ))
                    .send()
                    .await
                    .expect("POST /mcp")
                    .json::<Value>()
                    .await
                    .expect("JSON body")
            }
        };
        let (a, b) = tokio::join!(post(1), post(2));
        for response in [&a, &b] {
            assert!(
                !is_tool_error(response),
                "no caller may see an error: {response}"
            );
            assert_eq!(
                tool_content(response)["status"],
                "rejected",
                "both callers get the single execution's result: {response}"
            );
        }
    });

    let _ = child.kill();
    let _ = child.wait();
}

fn read_when_ready(path: &Path, valid: fn(&str) -> bool) -> String {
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
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}
