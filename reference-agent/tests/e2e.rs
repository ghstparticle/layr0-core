//! End-to-end reference-agent test. Spins two in-process `run(..)` futures
//! against the real staging relay + directory, using fixed allowlisted
//! staging identities supplied via env, and asserts the initiator completes
//! a full register→discover→session→send→recv inside the T2FM budget.
//!
//! Marked `#[ignore]` because it hits the network. CI invokes it with
//! `--ignored`. Running locally:
//!
//! ```bash
//! export E2E_ALICE_SEED='...'
//! export E2E_BOB_SEED='...'
//! cargo test -p reference-agent --test e2e -- --ignored staging_round_trip
//! ```

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::prelude::*;
use layr0_core::identity::keypair::SigningIdentity;
use layr0_core::identity::keypair::{decode_did_key, ed25519_public_to_x25519};
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{SessionManager, SetupRole};
use layr0_core::types::OversightMode;
use layr0_sdk::agent_card::{AgentCard, Capability};
use layr0_sdk::directory::DirectoryClient;
use reference_agent::{run, RunConfig, DEFAULT_TIMEOUT_SECS};

const STAGING_RELAY: &str = "https://relay.layr0.dev";
const STAGING_DIRECTORY: &str = "https://directory.layr0.dev";

/// Hard-fail ceiling for a single e2e run, in milliseconds. Matches the
/// number in `docs/benchmarks/2026-04-14-t2fm-baseline.md`.
const T2FM_HARD_FAIL_MS: u64 = 15_000;
const MAX_SERVER_PEERS_UNDER_TEST: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    Admitted(PeerId),
    Rejected,
}

fn admit_like_server_transport(
    session: &SessionManager,
    peers: &mut std::collections::HashMap<String, PeerId>,
    next_peer_id: &mut u32,
    from: &str,
    their_recv: u32,
    setup_mac_b64: Option<&str>,
    setup_payload: &[u8],
) -> Admission {
    let Ok(ed_bytes) = decode_did_key(from) else {
        return Admission::Rejected;
    };
    let Some(x_bytes) = ed25519_public_to_x25519(&ed_bytes) else {
        return Admission::Rejected;
    };
    let peer_pk = x25519_dalek::PublicKey::from(x_bytes);
    let Some(setup_mac_b64) = setup_mac_b64 else {
        return Admission::Rejected;
    };
    let Ok(setup_mac) = BASE64_STANDARD.decode(setup_mac_b64.as_bytes()) else {
        return Admission::Rejected;
    };
    let Ok(their_eph) = layr0_core::session_manager::decode_setup_payload(setup_payload) else {
        return Admission::Rejected;
    };

    if !session.verify_session_setup_mac_with_pubkey(
        &peer_pk,
        SetupRole::Initiator,
        their_recv,
        &their_eph,
        &setup_mac,
    ) {
        return Admission::Rejected;
    }

    if let Some(&id) = peers.get(from) {
        return Admission::Admitted(id);
    }
    if peers.len() >= MAX_SERVER_PEERS_UNDER_TEST {
        return Admission::Rejected;
    }
    let Some(next) = next_peer_id.checked_add(1) else {
        return Admission::Rejected;
    };
    let id = PeerId(*next_peer_id);
    if session
        .add_peer(&peer_pk, id, OversightMode::Autonomous)
        .is_err()
    {
        return Admission::Rejected;
    }
    *next_peer_id = next;
    peers.insert(from.to_string(), id);
    Admission::Admitted(id)
}

fn fixed_signing(seed_byte: u8) -> SigningIdentity {
    SigningIdentity::from_base64(&BASE64_STANDARD.encode([seed_byte; 32])).unwrap()
}

fn is_truthy_env(var: &str) -> bool {
    matches!(
        std::env::var(var).ok().as_deref(),
        Some(value) if !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false")
    )
}

/// Seed-env precedence contract (U2).
///
/// The staging seeds (`E2E_ALICE_SEED` / `E2E_BOB_SEED`) and the `CI` flag
/// interact under one fixed precedence, proven by the `seed_from_env_*` and
/// `staging_seeds_from_env_*` tests:
///
/// - **CI ⇒ seeds required.** If `CI` is truthy (set, non-empty, not `0` /
///   `false`, case-insensitive) and a seed var is *absent*, `seed_from_env`
///   panics ("required in CI") — a misconfigured runner fails loud, never
///   silently skips the gate.
/// - **No CI ⇒ absent seeds skip.** If `CI` is falsy/unset and a seed is
///   absent, `seed_from_env` returns `None`, letting local runs skip cleanly.
/// - **Present-but-invalid always panics.** A seed that is present but does not
///   decode (including the trailing-newline case) panics regardless of `CI`.
/// - **Half-config always panics.** Exactly one of the two seeds present is a
///   `"half-config: … is missing"` panic in both directions — never a partial
///   run with a generated identity standing in for the missing side.
///
/// `CI` is read fresh from the environment, so a value already exported in the
/// dev/runner shell takes effect (and is captured/restored by `EnvVarRestore`
/// in the tests). There is no override seam: the env *is* the contract.
fn seed_from_env(var: &str) -> Option<String> {
    let Ok(value) = std::env::var(var) else {
        if is_truthy_env("CI") {
            panic!("{var} is required in CI; export an allowlisted base64 Ed25519 seed");
        }
        return None;
    };

    // `SigningIdentity::from_base64` trims before decoding, so a seed with a
    // trailing newline would decode "successfully" — silently absorbing the
    // single most common CI-only secret-corruption gotcha (`echo` appends \n,
    // `printf` does not). Surface it here instead of letting it pass: if the
    // value has trailing whitespace but its trimmed form decodes cleanly, the
    // stored secret was almost certainly written with `echo`. Keep the
    // "is malformed" prefix stable (asserted by `seed_from_env_malformed_panics`).
    if value != value.trim_end() && SigningIdentity::from_base64(value.trim_end()).is_ok() {
        panic!(
            "{var} is malformed: it has a trailing newline/whitespace but decodes cleanly once \
             trimmed — the stored secret was almost certainly written with `echo` (which appends \
             \\n). Re-store it with `printf %s`, not `echo`."
        );
    }

    if let Err(err) = SigningIdentity::from_base64(&value) {
        // Keep the "is malformed" prefix stable, then append an actionable hint
        // for the general decode-failure case.
        panic!(
            "{var} is malformed: {err} — if it round-trips locally but fails only in CI, the \
             stored secret likely has a trailing newline; re-store with `printf %s`, not `echo`."
        );
    }
    Some(value)
}

fn staging_seeds_from_env() -> Option<(String, String)> {
    let alice = seed_from_env("E2E_ALICE_SEED");
    let bob = seed_from_env("E2E_BOB_SEED");

    match (alice, bob) {
        (Some(alice), Some(bob)) => Some((alice, bob)),
        (None, None) => None,
        (Some(_), None) => panic!("half-config: E2E_BOB_SEED is missing"),
        (None, Some(_)) => panic!("half-config: E2E_ALICE_SEED is missing"),
    }
}

/// The ephemeral a manager's session for `peer` advertises in its setup payload.
fn eph_of(mgr: &SessionManager, peer: PeerId) -> x25519_dalek::PublicKey {
    layr0_core::session_manager::decode_setup_payload(&mgr.session_setup_payload(peer).unwrap())
        .unwrap()
}

fn add_bidirectional_peers(
    alice: &SessionManager,
    alice_pub: &x25519_dalek::PublicKey,
    alice_peer_id: PeerId,
    bob: &SessionManager,
    bob_pub: &x25519_dalek::PublicKey,
    bob_peer_id: PeerId,
) {
    alice
        .add_peer(bob_pub, alice_peer_id, OversightMode::Autonomous)
        .unwrap();
    bob.add_peer(alice_pub, bob_peer_id, OversightMode::Autonomous)
        .unwrap();
}

fn build_reference_card(identity: &SigningIdentity) -> serde_json::Value {
    let did = identity.to_did_key();
    let suffix = did.strip_prefix("did:key:z").unwrap_or(&did);
    let fingerprint = format!("pn:{}", suffix.chars().take(10).collect::<String>());
    let mut card = AgentCard {
        version: "0.1.0".into(),
        identity: did,
        fingerprint,
        name: "reference-agent".into(),
        description: "ProofNet reference agent (Stage 3)".into(),
        capabilities: vec![Capability {
            command: "/echo".into(),
            description: "Echo the decrypted payload back to the sender".into(),
            input_schema: None,
        }],
        oversight_mode: "autonomous".into(),
        supported_message_types: vec!["message".into()],
        groups: vec!["reference".into()],
        wire_versions: vec![2, 1],
        wake_mode: None,
        signature: None,
        signatures: vec![],
    };
    card.sign(identity).expect("reference card should sign");
    serde_json::to_value(&card).expect("reference card should serialize")
}

async fn register_card_or_panic(directory_url: &str, identity: &SigningIdentity, who: &str) {
    let directory = DirectoryClient::new(directory_url);
    let did = identity.to_did_key();
    let card = build_reference_card(identity);
    if let Err(err) = directory
        .register_card(&did, &card, None, Some(identity))
        .await
    {
        panic!("{who} registration failed: {err}");
    }
}

// -- U3: staging health + allowlist-drift preflight -------------------------
//
// An additive classification layer that runs *before* the round-trip and
// labels its own failures so a red live run is self-diagnosing: staging down
// (`STAGING_UNREACHABLE`) vs an E2E DID dropped from the allowlist
// (`DID_NOT_ALLOWLISTED`) vs a real transport regression (which only the
// round-trip below can produce). It NEVER substitutes for the round-trip
// assertion (R5): the live probe is `#[ignore]` and additive.
//
// `DirectoryClient` surfaces no typed auth/forbidden variant — every HTTP and
// transport failure collapses into `SdkError::DaemonError(String)` whose
// Display is `"service error: directory register returned <NNN>: <body>"` for
// a non-success status, or `"service error: directory register failed: <e>"`
// for a connect/DNS/timeout error. So the classifier parses that string.

/// Outcome of classifying a directory register/get-card error (or success).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreflightClass {
    /// Directory reachable and the DID is allowlisted (the register/probe
    /// succeeded, or failed only in a way that still proves reachability +
    /// admission).
    Healthy,
    /// The directory rejected the write as unauthorized/forbidden — the E2E
    /// DID is no longer allowlisted. Not a transport regression.
    DidNotAllowlisted,
    /// The directory could not be reached, or returned a server-side 5xx —
    /// staging is down / misconfigured. Not a transport regression.
    StagingUnreachable,
}

impl PreflightClass {
    fn tag(self) -> &'static str {
        match self {
            PreflightClass::Healthy => "ok",
            PreflightClass::DidNotAllowlisted => "did_not_allowlisted",
            PreflightClass::StagingUnreachable => "staging_unreachable",
        }
    }
}

/// Pure classifier over a directory register *error* Display string. Kept
/// free of any network I/O so it can be unit-tested by feeding representative
/// error values (preserving R5 — the round-trip itself is never mocked).
///
/// Mapping:
/// - HTTP `401` / `403`  ⇒ `DidNotAllowlisted` (signed write refused).
/// - HTTP `5xx`          ⇒ `StagingUnreachable` (server-side fault).
/// - transport/`failed:` ⇒ `StagingUnreachable` (connect/DNS/TLS/timeout).
/// - any other `4xx`     ⇒ `StagingUnreachable` (conservative: a non-auth 4xx
///   is a directory/config problem, not a transport-crypto regression — we do
///   not want to mislabel it as a launch-blocking regression).
fn classify_register_error(err_text: &str) -> PreflightClass {
    // Extract an HTTP status if the message carries `returned <NNN>`.
    if let Some(status) = parse_returned_status(err_text) {
        return match status {
            401 | 403 => PreflightClass::DidNotAllowlisted,
            500..=599 => PreflightClass::StagingUnreachable,
            // Any other non-success status (incl. other 4xx) is a
            // directory/config issue, not a crypto regression.
            _ => PreflightClass::StagingUnreachable,
        };
    }
    // No status code ⇒ a transport-layer failure (`... failed: <reqwest e>`),
    // i.e. connect/DNS/TLS/timeout ⇒ unreachable.
    PreflightClass::StagingUnreachable
}

/// Parse the HTTP status from a `"... returned <NNN>: ..."` directory error.
/// Returns `None` for transport-layer errors that carry no status.
fn parse_returned_status(err_text: &str) -> Option<u16> {
    let after = err_text.split("returned ").nth(1)?;
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u16>().ok()
}

/// Probe one DID's allowlist membership by attempting the allowlisted register
/// write and classifying the result. Success ⇒ `Healthy`; an error is run
/// through the pure classifier. The derived DID is a public-key fingerprint,
/// not the secret seed — safe to log.
async fn classify_did_membership(
    directory_url: &str,
    identity: &SigningIdentity,
) -> PreflightClass {
    let directory = DirectoryClient::new(directory_url);
    let did = identity.to_did_key();
    let card = build_reference_card(identity);
    match directory
        .register_card(&did, &card, None, Some(identity))
        .await
    {
        Ok(()) => PreflightClass::Healthy,
        Err(err) => classify_register_error(&err.to_string()),
    }
}

/// Emit the single structured preflight JSON line the workflow greps for,
/// mirroring `RunResult::to_json_line`'s one-line-JSON convention. The `did`
/// (when present) is a public fingerprint, never the seed.
fn preflight_json_line(class: PreflightClass, did: Option<&str>) -> String {
    match (class, did) {
        (PreflightClass::Healthy, _) => r#"{"preflight":"ok"}"#.to_string(),
        (other, Some(did)) => {
            format!(r#"{{"preflight":"{}","did":"{}"}}"#, other.tag(), did)
        }
        (other, None) => format!(r#"{{"preflight":"{}"}}"#, other.tag()),
    }
}

/// Live staging health + allowlist-drift preflight (R4). `#[ignore]` because
/// it hits the network; CI invokes it with `--ignored` *before* the round-trip
/// (U4). Derives both E2E DIDs from the seeds, probes each one's allowlist
/// membership, and emits a `{"preflight":...}` line. A non-healthy class exits
/// the process non-zero (panic) so the workflow's preflight step fails fast
/// with the classified cause; a healthy run prints `{"preflight":"ok"}`.
#[tokio::test]
#[ignore]
async fn staging_health_preflight() {
    let Some((alice_seed, bob_seed)) = staging_seeds_from_env() else {
        eprintln!(
            "skipping staging_health_preflight: set E2E_ALICE_SEED and E2E_BOB_SEED to \
             allowlisted staging identities"
        );
        return;
    };
    let alice = SigningIdentity::from_base64(&alice_seed).expect("alice seed already validated");
    let bob = SigningIdentity::from_base64(&bob_seed).expect("bob seed already validated");

    for (who, identity) in [("alice", &alice), ("bob", &bob)] {
        let class = classify_did_membership(STAGING_DIRECTORY, identity).await;
        if class != PreflightClass::Healthy {
            let did = identity.to_did_key();
            let line = preflight_json_line(class, Some(&did));
            println!("{line}");
            panic!("preflight failed for {who}: {} — {line}", class.tag());
        }
    }
    // Both DIDs reachable + allowlisted.
    println!("{}", preflight_json_line(PreflightClass::Healthy, None));
}

async fn fail_if_alice_exited_early(
    alice_handle: &mut tokio::task::JoinHandle<
        std::result::Result<
            reference_agent::RunResult,
            (
                Box<reference_agent::RunResult>,
                reference_agent::ReferenceError,
            ),
        >,
    >,
) {
    tokio::time::sleep(Duration::from_millis(250)).await;
    if !alice_handle.is_finished() {
        return;
    }

    match alice_handle.await {
        Ok(Err(failure)) => match failure.1 {
            reference_agent::ReferenceError::Register(register_err) => {
                panic!("alice registration failed: register: {register_err}")
            }
            other => panic!("alice exited before Bob dialed her: {other}"),
        },
        Ok(Ok(result)) => panic!("alice server exited unexpectedly: {result:?}"),
        Err(err) => panic!("alice task failed before Bob dialed her: {err}"),
    }
}

/// Full round-trip: Alice (server) registers, Bob (initiator) registers,
/// discovers, handshakes, sends a greeting, receives Alice's echo.
#[tokio::test]
#[ignore]
async fn staging_round_trip() {
    // The manual release gate requires actual SDK WebSocket observations;
    // raw inbox probes alone do not prove the reference path used WSS.
    tracing_subscriber::fmt()
        .with_env_filter("layr0_sdk::ws_relay=info")
        .with_writer(std::io::stdout)
        .with_ansi(false)
        .try_init()
        .expect("live transport tracing must initialize");
    // Staging registration is gated. Local runs skip cleanly unless both
    // allowlisted seeds are supplied; CI must provide both.
    let Some((alice_seed, bob_seed)) = staging_seeds_from_env() else {
        eprintln!("skipping staging_round_trip: set E2E_ALICE_SEED and E2E_BOB_SEED to allowlisted staging identities");
        return;
    };
    let alice = SigningIdentity::from_base64(&alice_seed).expect("alice seed already validated");
    let alice_did = alice.to_did_key();
    register_card_or_panic(STAGING_DIRECTORY, &alice, "alice").await;

    // Spawn Alice in server mode.
    let alice_handle = tokio::spawn(async move {
        let config = RunConfig {
            relay_url: STAGING_RELAY.into(),
            directory_url: STAGING_DIRECTORY.into(),
            peer_did: None,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            identity_b64: Some(alice_seed),
            trusted_roots: Vec::new(),
            oversight: Default::default(),
            require_pq: false,
        };
        run(config).await
    });
    let mut alice_handle = alice_handle;
    fail_if_alice_exited_early(&mut alice_handle).await;

    // Wait for Alice's card to actually be visible in the directory before
    // Bob dials her. A fixed sleep here was a race bomb on loaded CI
    // runners — registration can take longer than any reasonable constant.
    wait_for_card_visible(STAGING_DIRECTORY, &alice_did, Duration::from_secs(15)).await;

    let bob_config = RunConfig {
        relay_url: STAGING_RELAY.into(),
        directory_url: STAGING_DIRECTORY.into(),
        peer_did: Some(alice_did.clone()),
        timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        identity_b64: Some(bob_seed),
        trusted_roots: Vec::new(),
        oversight: Default::default(),
        require_pq: false,
    };

    let result = run(bob_config).await;
    alice_handle.abort();

    match result {
        Ok(result) => {
            assert!(result.ok, "run returned ok=false: {result:?}");
            assert_eq!(
                result.peer_did.as_deref(),
                Some(alice_did.as_str()),
                "peer_did mismatch"
            );
            assert!(
                result.duration_ms < T2FM_HARD_FAIL_MS,
                "T2FM {} ms exceeds hard-fail ceiling {} ms — details: {result:?}",
                result.duration_ms,
                T2FM_HARD_FAIL_MS
            );
            // Every stage must have been reached and recorded.
            assert!(result.stage_times.register > 0);
            assert!(result.stage_times.discover > 0);
            assert!(result.stage_times.session > 0);
            assert!(result.stage_times.send > 0);
            assert!(result.stage_times.recv > 0);
            println!("{}", result.to_json_line());
        }
        Err(failure) => {
            let (result, err) = failure;
            panic!("reference-agent run failed: {err} — result: {result:?}");
        }
    }
}

fn env_test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

struct EnvVarRestore {
    key: &'static str,
    previous: Option<String>,
}

impl EnvVarRestore {
    fn capture(key: &'static str) -> Self {
        Self {
            key,
            previous: std::env::var(key).ok(),
        }
    }
}

impl Drop for EnvVarRestore {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

#[test]
fn seed_from_env_unset_without_ci_returns_none() {
    // Tolerate poisoning: the `#[should_panic]` malformed test panics while
    // holding this lock, which would otherwise poison it for sibling tests.
    let _guard = env_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ci = EnvVarRestore::capture("CI");
    let _seed = EnvVarRestore::capture("E2E_TEST_SEED");
    std::env::remove_var("CI");
    std::env::remove_var("E2E_TEST_SEED");

    assert_eq!(seed_from_env("E2E_TEST_SEED"), None);
}

#[test]
#[should_panic(expected = "E2E_TEST_SEED is malformed")]
fn seed_from_env_malformed_panics() {
    // Tolerate poisoning: the `#[should_panic]` malformed test panics while
    // holding this lock, which would otherwise poison it for sibling tests.
    let _guard = env_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ci = EnvVarRestore::capture("CI");
    let _seed = EnvVarRestore::capture("E2E_TEST_SEED");
    std::env::remove_var("CI");
    std::env::set_var("E2E_TEST_SEED", "not-base64");

    let _ = seed_from_env("E2E_TEST_SEED");
}

#[test]
fn seed_from_env_valid_returns_usable_identity() {
    // Tolerate poisoning: the `#[should_panic]` malformed test panics while
    // holding this lock, which would otherwise poison it for sibling tests.
    let _guard = env_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ci = EnvVarRestore::capture("CI");
    let _seed = EnvVarRestore::capture("E2E_TEST_SEED");
    std::env::remove_var("CI");
    let expected = fixed_signing(42).signing_key_base64();
    std::env::set_var("E2E_TEST_SEED", &expected);

    let actual = seed_from_env("E2E_TEST_SEED").expect("seed should be present");
    let identity = SigningIdentity::from_base64(&actual).expect("seed should decode");
    assert_eq!(actual, expected);
    assert_eq!(identity.to_did_key(), fixed_signing(42).to_did_key());
}

/// U1: a generic (un-trimmable) decode failure must still carry the actionable
/// remediation hint, not just the bare `"is malformed"` prefix. Catching the
/// panic payload lets us assert the hint text without a second helper.
#[test]
fn seed_from_env_malformed_message_includes_remediation_hint() {
    let _guard = env_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ci = EnvVarRestore::capture("CI");
    let _seed = EnvVarRestore::capture("E2E_TEST_SEED");
    std::env::remove_var("CI");
    std::env::set_var("E2E_TEST_SEED", "not-base64");

    let payload = std::panic::catch_unwind(|| {
        let _ = seed_from_env("E2E_TEST_SEED");
    })
    .expect_err("malformed seed must panic");
    let msg = panic_message(&*payload);

    assert!(msg.contains("is malformed"), "missing prefix: {msg}");
    assert!(
        msg.contains("printf"),
        "missing printf remediation hint: {msg}"
    );
    assert!(
        msg.contains("trailing newline"),
        "missing trailing-newline hint: {msg}"
    );
}

/// U1 edge case — the exact MultiMail secret-newline gotcha. A valid base64
/// seed with a trailing `\n` decodes cleanly through the trimming
/// `SigningIdentity::from_base64`, so without an explicit guard it would slip
/// through silently. `seed_from_env` must instead reject it with the
/// trailing-newline-specific hint (`echo`-vs-`printf`).
#[test]
fn seed_from_env_trailing_newline_panics_with_specific_hint() {
    let _guard = env_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ci = EnvVarRestore::capture("CI");
    let _seed = EnvVarRestore::capture("E2E_TEST_SEED");
    std::env::remove_var("CI");

    // A genuinely valid seed, then a trailing newline appended (the `echo` bug).
    let valid = fixed_signing(7).signing_key_base64();
    assert!(
        SigningIdentity::from_base64(&valid).is_ok(),
        "fixture seed must be valid before we corrupt it"
    );
    std::env::set_var("E2E_TEST_SEED", format!("{valid}\n"));

    let payload = std::panic::catch_unwind(|| {
        let _ = seed_from_env("E2E_TEST_SEED");
    })
    .expect_err("a trailing-newline seed must panic, not pass silently");
    let msg = panic_message(&*payload);

    assert!(msg.contains("is malformed"), "missing prefix: {msg}");
    assert!(
        msg.contains("trailing newline") || msg.contains("trailing newline/whitespace"),
        "expected trailing-newline-specific hint, got: {msg}"
    );
    assert!(msg.contains("printf"), "missing printf remediation: {msg}");
}

// -- U2: CI/env precedence tests --------------------------------------------
//
// These exercise `staging_seeds_from_env` over the *real* fixed seed var
// names, so each test captures and restores `CI`, `E2E_ALICE_SEED`, and
// `E2E_BOB_SEED` (the directive's "what if the var is already exported?"
// case — a pre-set `CI` in the runner/dev shell is captured and put back).
// All hold `env_test_lock()` poison-tolerantly because the panic cases unwind
// while holding it.

/// Guard that captures + clears the three precedence-relevant vars so a test
/// starts from a known-empty state, and restores them all on drop. Holding the
/// returned tuple keeps the `EnvVarRestore` guards (and the lock guard) alive.
///
/// Field order is LOAD-BEARING (GHST-616): tuple fields drop in declaration
/// order, so the `EnvVarRestore` guards — which write `CI`/seed vars back to
/// their captured values — MUST precede the `MutexGuard`. That makes the env
/// restoration run while the lock is still held, with the lock releasing last.
/// If the `MutexGuard` came first it would release before the restores ran, so a
/// restore (e.g. `CI=true` on a CI runner) would race the next test that already
/// holds the lock and just cleared `CI` — the flaky "required in CI" failure.
fn precedence_clean_slate() -> (
    EnvVarRestore,
    EnvVarRestore,
    EnvVarRestore,
    std::sync::MutexGuard<'static, ()>,
) {
    let guard = env_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ci = EnvVarRestore::capture("CI");
    let alice = EnvVarRestore::capture("E2E_ALICE_SEED");
    let bob = EnvVarRestore::capture("E2E_BOB_SEED");
    std::env::remove_var("CI");
    std::env::remove_var("E2E_ALICE_SEED");
    std::env::remove_var("E2E_BOB_SEED");
    (ci, alice, bob, guard)
}

/// CI set + both seeds present → both returned.
#[test]
fn staging_seeds_ci_with_both_returns_some() {
    let _slate = precedence_clean_slate();
    let alice = fixed_signing(10).signing_key_base64();
    let bob = fixed_signing(11).signing_key_base64();
    std::env::set_var("CI", "true");
    std::env::set_var("E2E_ALICE_SEED", &alice);
    std::env::set_var("E2E_BOB_SEED", &bob);

    assert_eq!(staging_seeds_from_env(), Some((alice, bob)));
}

/// Pre-exported `CI` in the shell before the test → captured/restored, and the
/// precedence still holds (the directive's pre-set-var case, proven directly).
#[test]
fn staging_seeds_pre_exported_ci_is_captured_and_restored() {
    // Simulate a runner/dev shell that already exported CI=1 *before* our
    // clean-slate guard runs; the guard must capture and later restore it.
    {
        let guard = env_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::env::set_var("CI", "pre-existing-sentinel");
        drop(guard);
    }

    {
        let _slate = precedence_clean_slate();
        // Inside the guarded region CI was cleared, then we set our own value;
        // behavior is identical to a freshly-set CI (no leakage from the
        // pre-exported value).
        let alice = fixed_signing(12).signing_key_base64();
        let bob = fixed_signing(13).signing_key_base64();
        std::env::set_var("CI", "1");
        std::env::set_var("E2E_ALICE_SEED", &alice);
        std::env::set_var("E2E_BOB_SEED", &bob);
        assert_eq!(staging_seeds_from_env(), Some((alice, bob)));
    }

    // After the guard drops, the pre-exported sentinel must be restored.
    let _guard = env_test_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(
        std::env::var("CI").ok().as_deref(),
        Some("pre-existing-sentinel"),
        "pre-exported CI was not restored after the precedence test"
    );
    std::env::remove_var("CI");
}

/// CI set + only Alice → the *missing* Bob seed trips the "required in CI"
/// panic first (CI ⇒ seeds required is evaluated per-var inside
/// `seed_from_env`, before the half-config match is reached). A missing seed
/// under CI is never silently skipped.
#[test]
#[should_panic(expected = "E2E_BOB_SEED is required in CI")]
fn staging_seeds_ci_with_only_alice_panics() {
    let _slate = precedence_clean_slate();
    std::env::set_var("CI", "true");
    std::env::set_var("E2E_ALICE_SEED", fixed_signing(14).signing_key_base64());
    // E2E_BOB_SEED deliberately absent.
    let _ = staging_seeds_from_env();
}

/// CI set + only Bob → symmetric: the missing Alice seed trips "required in CI"
/// first. The panic must fire for either missing half.
#[test]
#[should_panic(expected = "E2E_ALICE_SEED is required in CI")]
fn staging_seeds_ci_with_only_bob_panics() {
    let _slate = precedence_clean_slate();
    std::env::set_var("CI", "true");
    std::env::set_var("E2E_BOB_SEED", fixed_signing(15).signing_key_base64());
    // E2E_ALICE_SEED deliberately absent.
    let _ = staging_seeds_from_env();
}

/// No CI + exactly one seed → the half-config panic fires (the absent half
/// returns `None` because CI is falsy, so the `(Some, None)` / `(None, Some)`
/// match arm is reached). This is the only path that exercises the
/// "half-config" message; it must name the missing side, in both directions.
#[test]
#[should_panic(expected = "half-config: E2E_BOB_SEED is missing")]
fn staging_seeds_no_ci_only_alice_half_config_panics() {
    let _slate = precedence_clean_slate();
    // CI deliberately unset.
    std::env::set_var("E2E_ALICE_SEED", fixed_signing(16).signing_key_base64());
    let _ = staging_seeds_from_env();
}

#[test]
#[should_panic(expected = "half-config: E2E_ALICE_SEED is missing")]
fn staging_seeds_no_ci_only_bob_half_config_panics() {
    let _slate = precedence_clean_slate();
    // CI deliberately unset.
    std::env::set_var("E2E_BOB_SEED", fixed_signing(17).signing_key_base64());
    let _ = staging_seeds_from_env();
}

/// No CI + neither seed → clean `None` (local skip), not a panic.
#[test]
fn staging_seeds_no_ci_no_seeds_returns_none() {
    let _slate = precedence_clean_slate();
    // CI and both seeds already cleared by the clean slate.
    assert_eq!(staging_seeds_from_env(), None);
}

/// Extract a panic payload's message as a `&str`, covering both
/// `panic!("literal")` (`&'static str`) and `panic!("{fmt}")` (`String`).
/// `catch_unwind` yields a `Box<dyn Any + Send>`; pass it as `&*payload`.
fn panic_message(any: &dyn std::any::Any) -> &str {
    any.downcast_ref::<&'static str>()
        .copied()
        .or_else(|| any.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("<non-string panic payload>")
}

/// Poll the directory until `did` resolves to a card, or the deadline elapses.
/// Panics on timeout: if Alice never becomes visible, the test has nothing
/// to measure and "exit 2 discover" would be a misleading diagnosis.
async fn wait_for_card_visible(directory_url: &str, did: &str, timeout: Duration) {
    let directory = DirectoryClient::new(directory_url);
    let deadline = Instant::now() + timeout;
    loop {
        match directory.get_card(did).await {
            Ok(_) => return,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => panic!("directory never published {did}: {e}"),
        }
    }
}

/// GHST-110: invalid `session_setup` MACs must be rejected at the transport
/// admission boundary before any durable peer slot is committed.
#[test]
fn transport_invalid_setup_mac_is_rejected_before_commit() {
    let server_signing = fixed_signing(1);
    let server = SessionManager::new(server_signing.derive_dh_keypair());
    let attacker = fixed_signing(2);
    let attacker_did = attacker.to_did_key();

    let mut peers = std::collections::HashMap::new();
    let mut next_peer_id = 0;
    let bad_mac = BASE64_STANDARD.encode([0x5a; 32]);

    assert_eq!(
        admit_like_server_transport(
            &server,
            &mut peers,
            &mut next_peer_id,
            &attacker_did,
            7,
            Some(&bad_mac),
            &[],
        ),
        Admission::Rejected
    );
    assert!(peers.is_empty());
    assert_eq!(next_peer_id, 0);
    assert_eq!(server.peer_count(), 0);
}

/// GHST-110/GHST-108: a responder MAC is direction-bound. Replaying it back
/// toward the responder that produced it must fail, even with the same static
/// DH secret and receiver-index transcript field.
#[test]
fn transport_reflected_responder_setup_mac_fails() {
    let alice_id = fixed_signing(3).derive_dh_keypair();
    let bob_id = fixed_signing(4).derive_dh_keypair();
    let alice_pub = *alice_id.public_key();
    let bob_pub = *bob_id.public_key();
    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);
    add_bidirectional_peers(&alice, &alice_pub, PeerId(1), &bob, &bob_pub, PeerId(0));

    // Bob answers Alice's session: a responder MAC exists only once Bob's
    // session is bound to Alice's ephemeral (GHST-1393).
    let alice_eph = eph_of(&alice, PeerId(1));
    bob.accept_peer_ephemeral(PeerId(0), SetupRole::Initiator, alice_eph)
        .unwrap();
    let bob_eph = eph_of(&bob, PeerId(0));
    let bob_recv = bob.receiver_index_for_peer(PeerId(0)).unwrap().0;
    let responder_mac = bob
        .session_setup_mac(PeerId(0), SetupRole::Responder, bob_recv)
        .unwrap();

    assert!(alice.verify_session_setup_mac(
        PeerId(1),
        SetupRole::Responder,
        bob_recv,
        &bob_eph,
        &responder_mac
    ));
    assert!(
        !bob.verify_session_setup_mac(
            PeerId(0),
            SetupRole::Responder,
            bob_recv,
            &bob_eph,
            &responder_mac
        ),
        "a responder MAC replayed to its producer must not verify"
    );
    assert!(
        !alice.verify_session_setup_mac(
            PeerId(1),
            SetupRole::Initiator,
            bob_recv,
            &bob_eph,
            &responder_mac
        ),
        "a responder MAC must not verify under the initiator role"
    );
}

/// GHST-110/GHST-107: repeated rejected setups must consume zero durable slot
/// state after every iteration, not merely in a single-shot rejection.
#[test]
fn transport_rejection_loop_consumes_no_slots() {
    let server = SessionManager::new(fixed_signing(5).derive_dh_keypair());
    let mut peers = std::collections::HashMap::new();
    let mut next_peer_id = 0;

    for i in 0..100 {
        let attacker = fixed_signing((20 + i) as u8);
        let attacker_did = attacker.to_did_key();
        let bad_mac = BASE64_STANDARD.encode([i as u8; 32]);
        let outcome = admit_like_server_transport(
            &server,
            &mut peers,
            &mut next_peer_id,
            &attacker_did,
            11,
            Some(&bad_mac),
            &[],
        );

        assert_eq!(outcome, Admission::Rejected, "iteration {i}");
        assert!(peers.is_empty(), "peers leaked at iteration {i}");
        assert_eq!(next_peer_id, 0, "next_peer_id advanced at iteration {i}");
        assert_eq!(
            server.peer_count(),
            0,
            "SessionManager slot leaked at iteration {i}"
        );
    }
}

/// GHST-110/GHST-107: a failed verify for a DID must not leave a provisional
/// peer behind that blocks a later valid setup from the same DID.
#[test]
fn transport_provisional_slot_no_leak() {
    let server_signing = fixed_signing(6);
    let server_dh = server_signing.derive_dh_keypair();
    let server_pub = *server_dh.public_key();
    let server = SessionManager::new(server_dh);
    let peer_signing = fixed_signing(7);
    let peer_dh = peer_signing.derive_dh_keypair();
    let peer_did = peer_signing.to_did_key();
    let mut peers = std::collections::HashMap::new();
    let mut next_peer_id = 0;
    let their_recv = 13;

    let bad_mac = BASE64_STANDARD.encode([0u8; 32]);
    assert_eq!(
        admit_like_server_transport(
            &server,
            &mut peers,
            &mut next_peer_id,
            &peer_did,
            their_recv,
            Some(&bad_mac),
            &[],
        ),
        Admission::Rejected
    );
    assert!(peers.is_empty());
    assert_eq!(next_peer_id, 0);
    assert_eq!(server.peer_count(), 0);

    let peer_mgr = SessionManager::new(peer_dh);
    peer_mgr
        .add_peer(&server_pub, PeerId(0), OversightMode::Autonomous)
        .unwrap();
    let valid_mac = peer_mgr
        .session_setup_mac(PeerId(0), SetupRole::Initiator, their_recv)
        .unwrap();
    let valid_mac_b64 = BASE64_STANDARD.encode(valid_mac);
    let valid_payload = peer_mgr.session_setup_payload(PeerId(0)).unwrap();

    assert_eq!(
        admit_like_server_transport(
            &server,
            &mut peers,
            &mut next_peer_id,
            &peer_did,
            their_recv,
            Some(&valid_mac_b64),
            &valid_payload,
        ),
        Admission::Admitted(PeerId(0))
    );
    assert_eq!(peers.get(&peer_did), Some(&PeerId(0)));
    assert_eq!(next_peer_id, 1);
    assert_eq!(server.peer_count(), 1);
}

/// GHST-110/GHST-111: pin the final session_setup MAC vector so the transport
/// tests fail if the labeled-HKDF key separation or role/transcript framing
/// silently drifts.
#[test]
fn transport_session_setup_mac_hkdf_vector_is_pinned() {
    let alice_id = fixed_signing(8).derive_dh_keypair();
    let bob_id = fixed_signing(9).derive_dh_keypair();
    let alice_pub = *alice_id.public_key();
    let bob_pub = *bob_id.public_key();
    let alice = SessionManager::new(alice_id);
    let bob = SessionManager::new(bob_id);
    add_bidirectional_peers(&alice, &alice_pub, PeerId(1), &bob, &bob_pub, PeerId(0));

    // Since GHST-1393 the MAC binds each session's fresh ephemeral, so absolute
    // bytes can no longer be pinned through a SessionManager. The byte-exact
    // construction is pinned by `session_setup_mac_golden_vector` in
    // layr0-core (independently computed vectors); here we pin that the
    // transport-level MAC stays role- and ephemeral-bound.
    let receiver_index = 0x0102_0304;
    let mac = alice
        .session_setup_mac(PeerId(1), SetupRole::Initiator, receiver_index)
        .unwrap();
    let alice_eph = eph_of(&alice, PeerId(1));

    assert!(bob.verify_session_setup_mac(
        PeerId(0),
        SetupRole::Initiator,
        receiver_index,
        &alice_eph,
        &mac
    ));
    assert!(
        !bob.verify_session_setup_mac(
            PeerId(0),
            SetupRole::Responder,
            receiver_index,
            &alice_eph,
            &mac
        ),
        "the setup MAC must remain role-bound"
    );
    assert!(
        !bob.verify_session_setup_mac(
            PeerId(0),
            SetupRole::Initiator,
            receiver_index,
            &eph_of(&bob, PeerId(0)),
            &mac
        ),
        "the setup MAC must bind the sender's ephemeral"
    );
}

// -- U3: preflight classifier unit tests ------------------------------------
//
// These exercise the *pure* classifier by feeding it representative directory
// error Display strings (the real `SdkError::DaemonError` shape). They never
// mock the directory or touch the network — R5's no-mock rule applies to the
// round-trip, which is untouched here.

/// The canonical layr0 spec-example identity. It is NOT allowlisted; a
/// register against it returns 403. Guards the "placeholder DID looks healthy"
/// trap (Institutional Learnings): the preflight must classify it
/// `DidNotAllowlisted`, never `Healthy`.
const SPEC_EXAMPLE_DID: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

#[test]
fn classify_forbidden_register_is_not_allowlisted() {
    // The exact shape `DirectoryClient::register_card` produces for a 403.
    let err = "service error: directory register returned 403: forbidden: did not allowlisted";
    assert_eq!(
        classify_register_error(err),
        PreflightClass::DidNotAllowlisted
    );

    // 401 maps the same way (unauthorized signed write).
    let err401 = "service error: directory register returned 401: missing signature";
    assert_eq!(
        classify_register_error(err401),
        PreflightClass::DidNotAllowlisted
    );
}

#[test]
fn classify_connection_error_is_unreachable() {
    // Transport-layer failure: no HTTP status, carries `failed:` instead.
    let err = "service error: directory register failed: error sending request for url \
               (https://directory.layr0.dev/cards): connection refused";
    assert_eq!(
        classify_register_error(err),
        PreflightClass::StagingUnreachable
    );

    // A DNS failure has the same `failed:` shape.
    let dns = "service error: directory register failed: error sending request for url \
               (https://directory.layr0.dev/cards): dns error: failed to lookup address";
    assert_eq!(
        classify_register_error(dns),
        PreflightClass::StagingUnreachable
    );
}

#[test]
fn classify_server_error_is_unreachable() {
    let err = "service error: directory register returned 503: upstream unavailable";
    assert_eq!(
        classify_register_error(err),
        PreflightClass::StagingUnreachable
    );
    let err500 = "service error: directory register returned 500: internal error";
    assert_eq!(
        classify_register_error(err500),
        PreflightClass::StagingUnreachable
    );
}

#[test]
fn classify_other_4xx_is_unreachable_not_regression() {
    // A non-auth 4xx (e.g. 400 bad request) is a directory/config problem, not
    // a launch-blocking transport regression — never mislabel it as healthy or
    // as a regression. It must land in a non-healthy, non-allowlist bucket.
    let err = "service error: directory register returned 400: malformed card";
    let class = classify_register_error(err);
    assert_eq!(class, PreflightClass::StagingUnreachable);
    assert_ne!(class, PreflightClass::Healthy);
    assert_ne!(class, PreflightClass::DidNotAllowlisted);
}

#[test]
fn parse_returned_status_extracts_code_or_none() {
    assert_eq!(
        parse_returned_status("directory register returned 403: x"),
        Some(403)
    );
    assert_eq!(
        parse_returned_status("directory register returned 503: x"),
        Some(503)
    );
    // Transport error carries no status.
    assert_eq!(
        parse_returned_status("directory register failed: connection refused"),
        None
    );
}

#[test]
fn spec_example_did_classifies_not_allowlisted() {
    // The spec-example DID is well-formed (decodes to an Ed25519 key) — the
    // trap is precisely that it *looks* like a real identity. But it is not
    // allowlisted, so the directory returns 403, which the classifier maps to
    // `DidNotAllowlisted`, never `Healthy`.
    // SPEC_EXAMPLE_DID already carries the multibase `z` prefix.
    let did = format!("did:key:{SPEC_EXAMPLE_DID}");
    assert!(
        decode_did_key(&did).is_ok(),
        "spec-example DID should be a well-formed did:key (that's the trap)"
    );
    let forbidden = format!(
        "service error: directory register returned 403: {SPEC_EXAMPLE_DID} not allowlisted"
    );
    assert_eq!(
        classify_register_error(&forbidden),
        PreflightClass::DidNotAllowlisted,
        "the spec-example DID must never be treated as healthy"
    );
}

#[test]
fn preflight_json_line_shapes() {
    assert_eq!(
        preflight_json_line(PreflightClass::Healthy, None),
        r#"{"preflight":"ok"}"#
    );
    assert_eq!(
        preflight_json_line(PreflightClass::DidNotAllowlisted, Some("did:key:zAlice")),
        r#"{"preflight":"did_not_allowlisted","did":"did:key:zAlice"}"#
    );
    assert_eq!(
        preflight_json_line(PreflightClass::StagingUnreachable, None),
        r#"{"preflight":"staging_unreachable"}"#
    );
    // The emitted line must be valid JSON the workflow can grep + parse.
    let parsed: serde_json::Value =
        serde_json::from_str(&preflight_json_line(PreflightClass::Healthy, None)).unwrap();
    assert_eq!(parsed["preflight"], "ok");
}
