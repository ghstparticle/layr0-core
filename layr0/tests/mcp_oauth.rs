//! `layr0 mcp --http --oauth` end to end: the real custody daemon, the real binary, and the
//! requests that a remote connector makes. The adversarial cases are in
//! `mcp/src/transport/oauth/tests.rs`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use base64::prelude::*;
use reqwest::{Client, StatusCode, Url};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::process::{Child, Command};

use layr0::agent::{AgentDaemon, AgentDaemonConfig};
use layr0::custody::{CustodyIdentity, InitIdentityOptions, StateDirLock};

const CALLBACK: &str = "https://chat.example.com/callback";

fn create_identity(dir: &Path) -> CustodyIdentity {
    std::env::set_var("LAYR0_SKIP_KEYCHAIN", "1");
    let lock = StateDirLock::acquire(dir).unwrap();
    let options = InitIdentityOptions {
        host: "directory.layr0.dev".to_string(),
        path_segments: vec!["agents".to_string(), "oauth-test".to_string()],
        with_legacy_ed25519: true,
        accept_weak_custody: true,
        force: true,
        allowed_client_uids: Vec::new(),
    };
    CustodyIdentity::create_and_persist(&lock, &options).unwrap()
}

fn layr0(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_layr0"));
    command
        .env_remove("LAYR0_STATE_DIR")
        .env_remove("LAYR0_CONFIG_DIR")
        .env_remove("LAYR0_AGENT_SOCKET")
        .env_remove("LAYR0_SIGNING_KEY")
        .env_remove("PROOFNET_SIGNING_KEY")
        .env_remove("LAYR0_MCP_PROTOCOL")
        .env("HOME", home)
        .env("RUST_LOG", "trace")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

/// Start `layr0 mcp --http` and wait until it answers. Its stderr goes to `log`.
async fn start_server(home: &Path, state: &Path, port: u16, log: &Path, args: &[&str]) -> Child {
    let child = layr0(home)
        .args(["mcp", "--http", "--port", &port.to_string(), "--state-dir"])
        .arg(state)
        .args(args)
        .stderr(fs::File::create(log).unwrap())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return child;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start: {}", fs::read_to_string(log).unwrap());
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn unescape(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

async fn json_of(response: reqwest::Response) -> Value {
    assert!(
        response.status().is_success(),
        "{} from {}",
        response.status(),
        response.url()
    );
    response.json().await.unwrap()
}

#[tokio::test]
async fn a_remote_connector_connects_calls_tools_and_disconnects() {
    layr0_sdk::install_pq_tls_provider();
    let (state, home) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let identity = create_identity(state.path());
    let did = identity.did().to_string();
    let mut config = AgentDaemonConfig::for_state_dir(state.path().to_path_buf());
    config.accept_weak_custody = true;
    let daemon = AgentDaemon::start(config).await.unwrap();
    let _daemon = daemon.spawn_serving().await.unwrap();

    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let log = home.path().join("server.log");
    let args = [
        "--oauth",
        "--public-url",
        &base,
        "--allow-insecure-local-oauth",
    ];
    let mut server = start_server(home.path(), state.path(), port, &log, &args).await;
    let http = Client::new();
    let mcp = |token: Option<&str>, body: Value| {
        let mut request = http
            .post(format!("{base}/mcp"))
            .header("accept", "application/json, text/event-stream");
        if let Some(token) = token {
            request = request
                .bearer_auth(token)
                .header("mcp-protocol-version", "2025-03-26");
        }
        request.json(&body).send()
    };
    let initialize = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": { "name": "chat", "version": "1" } } });

    // 1. The 401 leads to the two metadata documents.
    let response = mcp(None, initialize.clone()).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response.headers()["www-authenticate"].to_str().unwrap();
    let metadata_url = challenge
        .strip_prefix("Bearer resource_metadata=\"")
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap();
    let resource = json_of(http.get(metadata_url).send().await.unwrap()).await;
    assert_eq!(resource["resource"], format!("{base}/mcp"));
    let issuer = resource["authorization_servers"][0].as_str().unwrap();
    let url = format!("{issuer}/.well-known/oauth-authorization-server");
    let metadata = json_of(http.get(url).send().await.unwrap()).await;
    assert_eq!(metadata["issuer"], issuer);
    let endpoint = |name: &str| metadata[name].as_str().unwrap().to_string();

    // 2. Registration.
    let client = json_of(
        http.post(endpoint("registration_endpoint"))
            .json(&json!({ "client_name": "Chat", "redirect_uris": [CALLBACK] }))
            .send()
            .await
            .unwrap(),
    )
    .await;
    let client_id = client["client_id"].as_str().unwrap();

    // 3. The owner opens the consent page and enters the secret that the CLI prints.
    let output = layr0(home.path())
        .args(["mcp", "oauth-secret", "--state-dir"])
        .arg(state.path())
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let secret = String::from_utf8(output.stdout).unwrap().trim().to_string();
    assert_eq!(secret.len(), 64);
    let verifier = "v".repeat(64);
    let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
    let page = http
        .get(endpoint("authorization_endpoint"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", CALLBACK),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("resource", resource["resource"].as_str().unwrap()),
            ("state", "state-1"),
        ])
        .send()
        .await
        .unwrap();
    let cookie = page.headers()["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap().to_string();
    let html = page.text().await.unwrap();
    let mut form: Vec<(String, String)> = html
        .split("<input type=\"hidden\" name=\"")
        .skip(1)
        .map(|rest| {
            let (name, rest) = rest.split_once("\" value=\"").unwrap();
            (name.to_string(), unescape(rest.split('"').next().unwrap()))
        })
        .collect();
    form.push(("owner_secret".to_string(), secret.clone()));
    let approved = http
        .post(endpoint("authorization_endpoint"))
        .header("cookie", cookie)
        .header("origin", &base)
        .form(&form)
        .send()
        .await
        .unwrap();
    assert_eq!(approved.status(), StatusCode::OK);
    let html = approved.text().await.unwrap();
    let href = html.split("id=\"continue\" href=\"").nth(1).unwrap();
    let target = Url::parse(&unescape(href.split('"').next().unwrap())).unwrap();
    let query: HashMap<String, String> = target.query_pairs().into_owned().collect();
    assert_eq!((&*query["state"], &*query["iss"]), ("state-1", issuer));

    // 4. Tokens.
    let token = |params: Vec<(&'static str, String)>| {
        http.post(endpoint("token_endpoint")).form(&params).send()
    };
    let first = json_of(
        token(vec![
            ("grant_type", "authorization_code".to_string()),
            ("client_id", client_id.to_string()),
            ("code", query["code"].clone()),
            ("redirect_uri", CALLBACK.to_string()),
            ("code_verifier", verifier),
            ("resource", format!("{base}/mcp")),
        ])
        .await
        .unwrap(),
    )
    .await;
    let access = first["access_token"].as_str().unwrap();

    // 5. MCP. The DID comes from the daemon, because this process has no identity of its own.
    let hello = json_of(mcp(Some(access), initialize).await.unwrap()).await;
    assert_eq!(hello["result"]["protocolVersion"], "2025-03-26");
    let list = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    let tools = json_of(mcp(Some(access), list.clone()).await.unwrap()).await;
    let tools = tools["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|tool| tool["name"] == "layr0_receive"));
    let call = |name: &str| {
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": name, "arguments": {} } })
    };
    let status = json_of(mcp(Some(access), call("email_status")).await.unwrap()).await;
    assert!(status.to_string().contains(&did), "{status}");
    let received = json_of(mcp(Some(access), call("layr0_receive")).await.unwrap()).await;
    assert!(
        received.to_string().contains("untrusted_peer_data"),
        "{received}"
    );

    // 6. The refresh token gives a new pair, also after a restart of the server.
    server.kill().await.unwrap();
    let first_log = fs::read_to_string(&log).unwrap();
    let mut server = start_server(home.path(), state.path(), port, &log, &args).await;
    let second = json_of(
        token(vec![
            ("grant_type", "refresh_token".to_string()),
            ("client_id", client_id.to_string()),
            (
                "refresh_token",
                first["refresh_token"].as_str().unwrap().to_string(),
            ),
        ])
        .await
        .unwrap(),
    )
    .await;
    let new_access = second["access_token"].as_str().unwrap();
    let old = mcp(Some(access), list.clone()).await.unwrap();
    assert_eq!(old.status(), StatusCode::UNAUTHORIZED);
    let new = mcp(Some(new_access), list.clone()).await.unwrap();
    assert_eq!(new.status(), StatusCode::OK);

    // 7. Revocation.
    let revoked = http
        .post(endpoint("revocation_endpoint"))
        .form(&[("token", new_access), ("client_id", client_id)])
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::OK);
    let after = mcp(Some(new_access), list).await.unwrap();
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
    server.kill().await.unwrap();

    // Nothing secret is in the log, even at trace level.
    let logs = first_log + &fs::read_to_string(&log).unwrap();
    assert!(logs.contains("TRACE") && logs.contains("oauth-owner.token"));
    for value in [
        secret.as_str(),
        &query["code"],
        access,
        first["refresh_token"].as_str().unwrap(),
        new_access,
        second["refresh_token"].as_str().unwrap(),
    ] {
        assert!(!logs.contains(value), "a secret is in the log");
    }
}

/// Without `--oauth`, the server is the one from before: static token, loopback origins, and no
/// OAuth route, file or header.
#[tokio::test]
async fn http_mode_without_oauth_is_unchanged() {
    layr0_sdk::install_pq_tls_provider();
    let (state, home) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    create_identity(state.path());
    let mut config = AgentDaemonConfig::for_state_dir(state.path().to_path_buf());
    config.accept_weak_custody = true;
    let daemon = AgentDaemon::start(config).await.unwrap();
    let _daemon = daemon.spawn_serving().await.unwrap();

    let port = free_port();
    let log = home.path().join("server.log");
    let _server = start_server(home.path(), state.path(), port, &log, &[]).await;
    let http = Client::new();
    let base = format!("http://127.0.0.1:{port}");
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server",
        "/oauth/register",
        "/oauth/authorize",
        "/oauth/token",
        "/oauth/revoke",
    ] {
        for request in [
            http.get(format!("{base}{path}")),
            http.post(format!("{base}{path}")),
        ] {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
    let token = fs::read_to_string(state.path().join("api-token")).unwrap();
    let call = |origin: Option<&str>, token: Option<&str>| {
        let mut request = http
            .post(format!("{base}/mcp"))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send()
    };
    let ok = call(Some("http://localhost:3000"), Some(&token))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let foreign = call(Some("https://chat.example.com"), Some(&token))
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let denied = call(None, None).await.unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert!(!denied.headers().contains_key("www-authenticate"));
    assert_eq!(
        denied.text().await.unwrap(),
        r#"{"error":{"code":-32000,"message":"unauthorized: missing or invalid bearer token"},"id":null,"jsonrpc":"2.0"}"#
    );
    for path in ["/health", "/status"] {
        let response = http.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let port_file = fs::read_to_string(state.path().join("port")).unwrap();
    assert_eq!(port_file, port.to_string());
    for name in ["oauth-owner.token", "oauth-grants.json"] {
        assert!(!state.path().join(name).exists());
    }
}

#[tokio::test]
async fn unsafe_oauth_options_are_refused() {
    let (state, home) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    create_identity(state.path());
    let mut config = AgentDaemonConfig::for_state_dir(state.path().to_path_buf());
    config.accept_weak_custody = true;
    let daemon = AgentDaemon::start(config).await.unwrap();
    let _daemon = daemon.spawn_serving().await.unwrap();

    let https = "https://mcp.example.com";
    for (args, message) in [
        (vec!["--http", "--oauth"], "--public-url"),
        (vec!["--oauth", "--public-url", https], "--http"),
        (vec!["--http", "--public-url", https], "--oauth"),
        (
            vec![
                "--http",
                "--oauth",
                "--public-url",
                "http://mcp.example.com",
            ],
            "must start with https://",
        ),
        (
            vec!["--http", "--oauth", "--public-url", "http://127.0.0.1:1"],
            "must start with https://",
        ),
        (
            vec![
                "--http",
                "--oauth",
                "--allow-insecure-local-oauth",
                "--public-url",
                "http://mcp.example.com",
            ],
            "must start with https://",
        ),
        (
            vec![
                "--http",
                "--oauth",
                "--public-url",
                https,
                "--oauth-allowed-origin",
                "*",
            ],
            "--oauth-allowed-origin",
        ),
    ] {
        let output = layr0(home.path())
            .args(["mcp", "--state-dir"])
            .arg(state.path())
            .args(&args)
            .output();
        let output = tokio::time::timeout(Duration::from_secs(20), output)
            .await
            .unwrap_or_else(|_| panic!("{args:?} started a server"))
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    }

    // With no custody daemon, this process would have to hold the keys itself.
    let empty = TempDir::new().unwrap();
    let output = layr0(empty.path())
        .args(["mcp", "--http", "--oauth", "--public-url", https])
        .output();
    let output = tokio::time::timeout(Duration::from_secs(20), output)
        .await
        .expect("started without a daemon")
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("layr0 agent"));
}
