//! The server under test has its production configuration (`https://mcp.example.com`). The tests
//! reach it over loopback, as a TLS tunnel would.

use super::*;
use crate::protocol::ProtocolMode;
use crate::tools::AgentState;
use reqwest::{Client as Http, StatusCode as Status};

const PUBLIC: &str = "https://mcp.example.com";
const RESOURCE: &str = "https://mcp.example.com/mcp";
const CALLBACK: &str = "https://chat.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
/// From RFC 7636, appendix B.
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

type Params = Vec<(&'static str, String)>;

fn set(mut params: Params, name: &'static str, value: &str) -> Params {
    params.retain(|(n, _)| *n != name);
    params.push((name, value.to_string()));
    params
}

fn without(mut params: Params, name: &str) -> Params {
    params.retain(|(n, _)| *n != name);
    params
}

fn options(public_url: &str) -> OAuthOptions {
    OAuthOptions {
        public_url: public_url.to_string(),
        allow_insecure_local: false,
        allowed_origins: vec!["https://chat.example.com".to_string()],
    }
}

fn app_state() -> Arc<AppState> {
    Arc::new(AppState {
        agent_state: tokio::sync::Mutex::new(AgentState::test_state()),
        invoke_lock: tokio::sync::Mutex::new(()),
        api_token: None,
        protocol_mode: ProtocolMode::Dual,
        idempotency: crate::idempotency::Ledger::in_memory(),
        daemon_mode: false,
    })
}

struct Fixture {
    base: String,
    http: Http,
    oauth: Arc<OAuthServer>,
    dir: tempfile::TempDir,
}

struct Consent {
    cookie: String,
    form: Vec<(String, String)>,
}

struct Tokens {
    access: String,
    refresh: String,
}

impl Fixture {
    async fn start() -> Self {
        layr0_sdk::install_pq_tls_provider();
        let dir = tempfile::tempdir().unwrap();
        let oauth = Arc::new(OAuthServer::open(&options(PUBLIC), dir.path()).unwrap());
        let router = build_oauth_router(app_state(), Arc::clone(&oauth));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            base,
            http: Http::new(),
            oauth,
            dir,
        }
    }

    fn secret(&self) -> String {
        read_owner_secret(self.dir.path()).unwrap()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn register_raw(&self, metadata: Value) -> (Status, Value) {
        let response = self
            .http
            .post(self.url("/oauth/register"))
            .json(&metadata)
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap())
    }

    async fn register(&self) -> String {
        // The rate limit has its own test.
        self.oauth.state.lock().unwrap().registrations.clear();
        let (status, body) = self
            .register_raw(json!({ "client_name": "Chat", "redirect_uris": [CALLBACK] }))
            .await;
        assert_eq!(status, Status::CREATED);
        body["client_id"].as_str().unwrap().to_string()
    }

    async fn get_consent(&self, params: &Params) -> reqwest::Response {
        self.http
            .get(self.url("/oauth/authorize"))
            .query(params)
            .send()
            .await
            .unwrap()
    }

    async fn consent(&self, params: &Params) -> Consent {
        let response = self.get_consent(params).await;
        assert_eq!(response.status(), Status::OK);
        let set_cookie = response.headers()["set-cookie"].to_str().unwrap();
        for attribute in ["__Host-", "; Secure", "; HttpOnly", "; SameSite=Lax"] {
            assert!(set_cookie.contains(attribute), "{set_cookie}");
        }
        let cookie = set_cookie.split(';').next().unwrap().to_string();
        let html = response.text().await.unwrap();
        Consent {
            cookie,
            form: hidden_fields(&html),
        }
    }

    async fn submit(&self, consent: &Consent, secret: Option<&str>) -> reqwest::Response {
        let mut form = consent.form.clone();
        if let Some(secret) = secret {
            form.push(("owner_secret".to_string(), secret.to_string()));
        }
        self.http
            .post(self.url("/oauth/authorize"))
            .header("cookie", &consent.cookie)
            .header("origin", PUBLIC)
            .form(&form)
            .send()
            .await
            .unwrap()
    }

    /// Register and approve a client. Returns its id and the parameters that redeem the code.
    async fn approve(&self) -> (String, Params) {
        let client_id = self.register().await;
        let params = self.approve_client(&client_id).await;
        (client_id, params)
    }

    async fn approve_client(&self, client_id: &str) -> Params {
        let consent = self.consent(&authorize_params(client_id)).await;
        let response = self.submit(&consent, Some(&self.secret())).await;
        assert_eq!(response.status(), Status::OK);
        let target = callback_target(&response.text().await.unwrap());
        let query: HashMap<String, String> = target.query_pairs().into_owned().collect();
        assert!(target.as_str().starts_with(CALLBACK));
        assert_eq!(query["state"], "st&\"<1>");
        assert_eq!(query["iss"], PUBLIC);
        vec![
            ("grant_type", "authorization_code".to_string()),
            ("client_id", client_id.to_string()),
            ("redirect_uri", CALLBACK.to_string()),
            ("resource", RESOURCE.to_string()),
            ("code_verifier", VERIFIER.to_string()),
            ("code", query["code"].clone()),
        ]
    }

    async fn post_form(&self, path: &str, params: &Params) -> (Status, Value) {
        let response = self
            .http
            .post(self.url(path))
            .form(params)
            .send()
            .await
            .unwrap();
        let status = response.status();
        assert_eq!(response.headers()["cache-control"], "no-store");
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn token_error(&self, params: &Params) -> String {
        let (status, body) = self.post_form("/oauth/token", params).await;
        assert!(status.is_client_error(), "{status} {body}");
        assert!(body.get("access_token").is_none());
        body["error"].as_str().unwrap().to_string()
    }

    async fn tokens(&self, params: &Params) -> Tokens {
        let (status, body) = self.post_form("/oauth/token", params).await;
        assert_eq!(status, Status::OK, "{body}");
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["expires_in"], ACCESS_TTL);
        Tokens {
            access: body["access_token"].as_str().unwrap().to_string(),
            refresh: body["refresh_token"].as_str().unwrap().to_string(),
        }
    }

    async fn connect(&self) -> (String, Tokens) {
        let (client_id, params) = self.approve().await;
        (client_id, self.tokens(&params).await)
    }

    async fn mcp_status(&self, token: &str) -> Status {
        self.http
            .post(self.url("/mcp"))
            .bearer_auth(token)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .unwrap()
            .status()
    }
}

fn authorize_params(client_id: &str) -> Params {
    vec![
        ("response_type", "code".to_string()),
        ("client_id", client_id.to_string()),
        ("redirect_uri", CALLBACK.to_string()),
        ("code_challenge", CHALLENGE.to_string()),
        ("code_challenge_method", "S256".to_string()),
        ("resource", RESOURCE.to_string()),
        ("scope", SCOPE.to_string()),
        // Must survive the HTML page and the redirect unchanged.
        ("state", "st&\"<1>".to_string()),
    ]
}

fn refresh_params(client_id: &str, refresh: &str) -> Params {
    vec![
        ("grant_type", "refresh_token".to_string()),
        ("client_id", client_id.to_string()),
        ("refresh_token", refresh.to_string()),
    ]
}

fn hidden_fields(html: &str) -> Vec<(String, String)> {
    html.split("<input type=\"hidden\" name=\"")
        .skip(1)
        .map(|rest| {
            let (name, rest) = rest.split_once("\" value=\"").unwrap();
            let value = rest.split_once('"').unwrap().0;
            (name.to_string(), unescape(value))
        })
        .collect()
}

fn callback_target(html: &str) -> Url {
    let href = html.split("id=\"continue\" href=\"").nth(1).unwrap();
    Url::parse(&unescape(href.split('"').next().unwrap())).unwrap()
}

/// What a browser does to an attribute value.
fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

// --- configuration ---

#[test]
fn public_url_must_be_a_bare_https_origin() {
    let ok = |raw: &str, insecure: bool| parse_origin(raw, insecure).ok();
    assert_eq!(ok("https://MCP.example.com:443/", false).unwrap(), PUBLIC);
    assert_eq!(
        ok("https://mcp.example.com:8443", false).unwrap(),
        "https://mcp.example.com:8443"
    );
    for bad in [
        "http://mcp.example.com",
        "http://127.0.0.1:3100",
        "https://mcp.example.com/path",
        "https://mcp.example.com/?q",
        "https://mcp.example.com/#f",
        "https://user@mcp.example.com",
        "mcp.example.com",
        "*",
        "",
    ] {
        assert!(ok(bad, false).is_none(), "{bad}");
    }
    // The development flag opens loopback only.
    assert!(ok("http://127.0.0.1:3100", true).is_some());
    assert!(ok("http://localhost:3100", true).is_some());
    assert!(ok("http://mcp.example.com", true).is_none());
    assert!(ok("http://192.168.1.10", true).is_none());
}

#[test]
fn redirect_uris_are_https_or_plain_loopback() {
    for good in [
        CALLBACK,
        "https://chat.example.com/cb?x=1",
        "https://chat.example.com/@team/cb",
        "http://127.0.0.1:7777/cb",
        "http://localhost/cb",
    ] {
        assert!(redirect_uri_allowed(good), "{good}");
    }
    for bad in [
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "data:text/html,x",
        "http://evil.example/cb",
        "http://localhost.evil.example/cb",
        "http://127.0.0.1@evil.example/cb",
        "http://127.0.0.2/cb",
        "http://0.0.0.0/cb",
        "https://*.example.com/cb",
        "https://chat.example.com/*",
        "https://user:pw@chat.example.com/cb",
        // The parser drops an empty user name.
        "https://@chat.example.com/cb",
        "https://:@chat.example.com/cb",
        "https:chat.example.com/cb",
        "https:///cb",
        "https://chat.example.com/cb#frag",
        "https://chat.example.com\\@evil.example/cb",
        "https://chat.example.com/c b",
        "https://chat.example.com/\r\nX: y",
        "https://ch\u{430}t.example.com/cb",
        "myapp://cb",
        "//evil.example/cb",
        "file:///etc/passwd",
        "",
    ] {
        assert!(!redirect_uri_allowed(bad), "{bad}");
    }
    let long = format!("https://chat.example.com/{}", "a".repeat(MAX_URI_LEN));
    assert!(!redirect_uri_allowed(&long));
}

#[cfg(unix)]
#[test]
fn state_files_are_private_and_unsafe_ones_are_refused() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let parent = tempfile::tempdir().unwrap();
    let new = parent.path().join("a/b");
    owner_secret(&new, false).unwrap();
    for created in [&new, &parent.path().join("a")] {
        let mode = fs::metadata(created).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(OWNER_SECRET_FILE);
    let secret = owner_secret(dir.path(), false).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(owner_secret(dir.path(), false).unwrap(), secret);
    assert_ne!(owner_secret(dir.path(), true).unwrap(), secret);
    // No temporary file stays behind.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

    let set_mode = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    set_mode(0o644);
    assert!(OAuthServer::open(&options(PUBLIC), dir.path()).is_err());
    set_mode(0o600);
    assert!(OAuthServer::open(&options(PUBLIC), dir.path()).is_ok());

    write_private(&dir.path().join(GRANTS_FILE), "not json", true).unwrap();
    assert!(OAuthServer::open(&options(PUBLIC), dir.path()).is_err());
    fs::remove_file(dir.path().join(GRANTS_FILE)).unwrap();

    fs::write(&path, "").unwrap();
    let error = OAuthServer::open(&options(PUBLIC), dir.path()).err();
    assert!(error.unwrap().contains("64 hexadecimal"));
    let target = dir.path().join("elsewhere");
    fs::rename(&path, &target).unwrap();
    symlink(&target, &path).unwrap();
    assert!(OAuthServer::open(&options(PUBLIC), dir.path()).is_err());
}

// --- discovery and the protected endpoint ---

#[tokio::test]
async fn discovery_documents_are_exact() {
    let t = Fixture::start().await;
    for path in ["", "/mcp"] {
        let url = t.url(&format!("/.well-known/oauth-protected-resource{path}"));
        let body: Value = t.http.get(url).send().await.unwrap().json().await.unwrap();
        assert_eq!(body["resource"], RESOURCE);
        assert_eq!(body["authorization_servers"], json!([PUBLIC]));
        assert_eq!(body["bearer_methods_supported"], json!(["header"]));
        assert_eq!(body["scopes_supported"], json!([SCOPE]));
    }
    let url = t.url("/.well-known/oauth-authorization-server");
    let body: Value = t.http.get(url).send().await.unwrap().json().await.unwrap();
    assert_eq!(body["issuer"], PUBLIC);
    for (field, path) in [
        ("authorization_endpoint", "authorize"),
        ("token_endpoint", "token"),
        ("registration_endpoint", "register"),
        ("revocation_endpoint", "revoke"),
    ] {
        assert_eq!(body[field], format!("{PUBLIC}/oauth/{path}"));
    }
    assert_eq!(body["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        body["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(body["response_types_supported"], json!(["code"]));
    assert_eq!(
        body["token_endpoint_auth_methods_supported"],
        json!(["none"])
    );
}

#[tokio::test]
async fn unauthenticated_requests_get_the_discovery_challenge() {
    let t = Fixture::start().await;
    let (_, tokens) = t.connect().await;
    let post = || {
        t.http
            .post(t.url("/mcp"))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
    };
    let basic = format!("Basic {}", tokens.access);
    let requests = [
        post(),
        post().bearer_auth(""),
        post().bearer_auth("0".repeat(64)),
        post().bearer_auth(t.secret()),
        post().bearer_auth(&tokens.refresh),
        post().header("authorization", &basic),
        // Two credentials in one request.
        post()
            .bearer_auth(&tokens.access)
            .header("authorization", "Bearer x"),
        post().query(&[("access_token", &tokens.access)]),
        t.http.get(t.url("/mcp")),
        t.http.delete(t.url("/mcp")),
        // Refused before its body is read.
        t.http
            .post(t.url("/mcp"))
            .body("x".repeat(MAX_MCP_BODY + 1)),
    ];
    for request in requests {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), Status::UNAUTHORIZED);
        assert_eq!(
            response.headers()["www-authenticate"],
            "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\""
        );
    }
    let get = t.http.get(t.url("/mcp")).bearer_auth(&tokens.access);
    assert_eq!(
        get.send().await.unwrap().status(),
        Status::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn local_only_routes_are_not_served() {
    let t = Fixture::start().await;
    for path in ["/status", "/health", "/webhook", "/"] {
        let get = t.http.get(t.url(path)).send().await.unwrap();
        assert_eq!(get.status(), Status::NOT_FOUND, "{path}");
        let post = t.http.post(t.url(path)).send().await.unwrap();
        assert_eq!(post.status(), Status::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn mcp_works_for_both_protocol_eras_and_caps_the_body() {
    let t = Fixture::start().await;
    let (_, tokens) = t.connect().await;
    let call = |version: Option<&str>, body: Value| {
        let mut request = t.http.post(t.url("/mcp")).bearer_auth(&tokens.access);
        if let Some(version) = version {
            request = request.header("mcp-protocol-version", version);
        }
        request.json(&body).send()
    };
    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    // What clients send after a 2025-03-26 `initialize`.
    for version in [None, Some("2025-03-26")] {
        let response = call(version, list.clone()).await.unwrap();
        assert_eq!(response.status(), Status::OK);
        let body: Value = response.json().await.unwrap();
        assert!(!body["result"]["tools"].as_array().unwrap().is_empty());
    }
    // The downgrade guard still works.
    let response = call(Some("2026-07-28"), list).await.unwrap();
    assert_eq!(response.status(), Status::BAD_REQUEST);
    // If the body declares a version, the header stays and the shared check compares them.
    let modern = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": { "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {} } } });
    let response = call(Some("2025-03-26"), modern).await.unwrap();
    assert_eq!(response.status(), Status::BAD_REQUEST);
    let body = response.text().await.unwrap();
    assert!(body.contains("does not match body value"), "{body}");

    let huge = json!({ "jsonrpc": "2.0", "id": 1, "method": "x".repeat(MAX_MCP_BODY) });
    let response = call(None, huge).await.unwrap();
    assert_eq!(response.status(), Status::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn only_configured_origins_are_accepted_and_no_cors_is_granted() {
    let t = Fixture::start().await;
    let (client_id, tokens) = t.connect().await;
    let send = |path: &str, origin: &'static str| {
        t.http
            .post(t.url(path))
            .header("origin", origin)
            .bearer_auth(&tokens.access)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
    };
    for origin in [PUBLIC, "https://chat.example.com"] {
        let response = send("/mcp", origin).await.unwrap();
        assert_eq!(response.status(), Status::OK);
        let headers = response.headers();
        assert!(!headers.contains_key("access-control-allow-origin"));
        assert!(!headers.contains_key("access-control-allow-credentials"));
    }
    for origin in [
        "https://evil.example",
        "https://chat.example.com.evil.example",
        "http://chat.example.com",
        "http://localhost:3000",
        "null",
    ] {
        for path in [
            "/mcp",
            "/oauth/register",
            "/oauth/token",
            "/oauth/revoke",
            "/oauth/authorize",
        ] {
            let response = send(path, origin).await.unwrap();
            assert_eq!(response.status(), Status::FORBIDDEN, "{path} {origin}");
        }
    }
    // The consent form accepts only its own origin, not a connector's.
    let consent = t.consent(&authorize_params(&client_id)).await;
    let mut form = consent.form.clone();
    form.push(("owner_secret".to_string(), t.secret()));
    let response = t
        .http
        .post(t.url("/oauth/authorize"))
        .header("cookie", &consent.cookie)
        .header("origin", "https://chat.example.com")
        .form(&form)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Status::FORBIDDEN);
}

// --- registration ---

#[tokio::test]
async fn registration_rejects_bad_metadata() {
    let t = Fixture::start().await;
    let many = vec![CALLBACK; MAX_REDIRECT_URIS + 1];
    for metadata in [
        json!({}),
        json!([]),
        json!({ "redirect_uris": [] }),
        json!({ "redirect_uris": CALLBACK }),
        json!({ "redirect_uris": [1] }),
        json!({ "redirect_uris": many }),
        json!({ "redirect_uris": ["javascript:alert(1)"] }),
        json!({ "redirect_uris": ["http://evil.example/cb"] }),
        // One bad entry spoils the list.
        json!({ "redirect_uris": [CALLBACK, "data:text/html,x"] }),
        json!({ "redirect_uris": [CALLBACK], "client_name": "x".repeat(MAX_NAME_CHARS + 1) }),
        json!({ "redirect_uris": [CALLBACK], "client_name": 7 }),
        json!({ "redirect_uris": [CALLBACK], "grant_types": ["client_credentials"] }),
        json!({ "redirect_uris": [CALLBACK], "response_types": ["token"] }),
    ] {
        let (status, _) = t.register_raw(metadata.clone()).await;
        assert_eq!(status, Status::BAD_REQUEST, "{metadata}");
    }
    let (status, _) = t
        .register_raw(json!({ "redirect_uris": [CALLBACK], "x": "x".repeat(MAX_OAUTH_BODY) }))
        .await;
    assert_eq!(status, Status::PAYLOAD_TOO_LARGE);
    // A client that asks for a secret is registered as a public client.
    let (status, body) = t
        .register_raw(json!({ "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "client_secret_post" }))
        .await;
    assert_eq!(status, Status::CREATED);
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert!(body.get("client_secret").is_none());
}

#[tokio::test]
async fn registration_is_rate_limited_and_a_flood_does_not_lock_the_owner_out() {
    let t = Fixture::start().await;
    let (client_id, _) = t.connect().await;
    let grants = t.dir.path().join(GRANTS_FILE);
    let before = fs::read_to_string(&grants).unwrap();

    t.oauth.state.lock().unwrap().registrations.clear();
    let metadata = json!({ "redirect_uris": [CALLBACK] });
    for _ in 0..MAX_REGISTRATIONS {
        assert_eq!(t.register_raw(metadata.clone()).await.0, Status::CREATED);
    }
    let response = t
        .http
        .post(t.url("/oauth/register"))
        .json(&metadata)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Status::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()["retry-after"], "60");
    // The limit ends by itself.
    for time in &mut t.oauth.state.lock().unwrap().registrations {
        *time -= RATE_WINDOW;
    }
    assert_eq!(t.register_raw(metadata).await.0, Status::CREATED);

    // At capacity, the oldest waiting client makes room, but not one that was just approved.
    let approved = t.register().await;
    let code = t.approve_client(&approved).await;
    let waiting = t.register().await;
    for _ in 0..2 * MAX_PENDING_CLIENTS {
        t.register().await;
    }
    {
        let state = t.oauth.state.lock().unwrap();
        assert_eq!(state.pending_clients.len(), MAX_PENDING_CLIENTS);
        assert!(state.pending_clients.iter().all(|c| c.id != waiting));
        assert!(state
            .pending_clients
            .iter()
            .all(|c| c.expires_at <= now() + 600));
    }
    // Nobody but the owner makes this server write to the disk.
    assert_eq!(fs::read_to_string(&grants).unwrap(), before);
    t.tokens(&code).await;
    let params = t.approve_client(&client_id).await;
    t.tokens(&params).await;
}

#[tokio::test]
async fn approved_clients_and_sessions_are_bounded() {
    let t = Fixture::start().await;
    let (first, tokens) = t.connect().await;
    t.oauth.state.lock().unwrap().grants.clients[0].expires_at -= 10;
    for _ in 0..MAX_CLIENTS {
        t.connect().await;
    }
    {
        let state = t.oauth.state.lock().unwrap();
        assert_eq!(state.grants.clients.len(), MAX_CLIENTS);
        assert!(state.grants.clients.iter().all(|c| c.id != first));
    }
    // The oldest client made room, together with its session.
    assert_eq!(t.mcp_status(&tokens.access).await, Status::UNAUTHORIZED);
}

// --- consent page ---

#[tokio::test]
async fn consent_needs_the_owner_secret_and_the_csrf_binding() {
    let t = Fixture::start().await;
    let client_id = t.register().await;
    let params = authorize_params(&client_id);
    let consent = t.consent(&params).await;
    let secret = t.secret();

    for wrong in [None, Some(""), Some("000000"), Some(&secret[..63])] {
        let form = t.consent(&params).await;
        let response = t.submit(&form, wrong).await;
        assert_eq!(response.status(), Status::FORBIDDEN, "{wrong:?}");
        assert!(!response.text().await.unwrap().contains("code="));
    }

    let edit = |name: &str, value: Option<&str>| {
        let mut form = consent.form.clone();
        form.retain(|(n, _)| n != name);
        if let Some(value) = value {
            form.push((name.to_string(), value.to_string()));
        }
        Consent {
            cookie: consent.cookie.clone(),
            form,
        }
    };
    let other = t.consent(&params).await;
    let far = (now() + 99_999).to_string();
    let past = (now() - 1).to_string();
    let other_challenge = BASE64_URL_SAFE_NO_PAD.encode([7u8; 32]);
    for forged in [
        edit("form_id", None),
        edit("form_id", Some("0123456789abcdef0123456789abcdef")),
        edit("csrf_token", None),
        edit("csrf_token", Some("00")),
        edit("csrf_expires", None),
        edit("csrf_expires", Some(&far)),
        edit("csrf_expires", Some(&past)),
        // The token covers the request that the owner saw.
        edit("code_challenge", Some(&other_challenge)),
        edit("state", Some("changed")),
        // Another browser's form, and no cookie at all.
        Consent {
            cookie: other.cookie.clone(),
            form: consent.form.clone(),
        },
        Consent {
            cookie: "x=y".to_string(),
            form: consent.form.clone(),
        },
    ] {
        let response = t.submit(&forged, Some(&secret)).await;
        assert_eq!(response.status(), Status::FORBIDDEN);
    }
    assert!(t.oauth.state.lock().unwrap().codes.is_empty());
    // The same form works with everything right. A pasted newline does not matter.
    let response = t.submit(&consent, Some(&format!(" {secret}\n"))).await;
    assert_eq!(response.status(), Status::OK);
}

#[tokio::test]
async fn second_authorize_tab_preserves_first_tab_csrf_nonce() {
    let t = Fixture::start().await;
    let client1 = t.register().await;
    let client2 = t.register().await;
    let params1 = authorize_params(&client1);
    let params2 = authorize_params(&client2);
    let secret = t.secret();

    // Tab 1 opens /oauth/authorize via cross-site top-level GET navigation from a remote connector.
    let resp1 = t.get_consent(&params1).await;
    assert_eq!(resp1.status(), Status::OK);
    let set_cookie1 = resp1.headers()["set-cookie"].to_str().unwrap().to_string();
    assert!(
        set_cookie1.contains("; SameSite=Lax"),
        "expected SameSite=Lax so cross-site top-level GETs carry the cookie: {set_cookie1}"
    );
    assert!(
        !set_cookie1.contains("SameSite=Strict"),
        "SameSite=Strict breaks multi-tab authorization: {set_cookie1}"
    );
    let cookie1 = set_cookie1.split(';').next().unwrap().to_string();
    let form1 = hidden_fields(&resp1.text().await.unwrap());

    // Tab 2 opens /oauth/authorize via a second cross-site top-level GET navigation.
    // Browsers send SameSite=Lax cookies on top-level GETs and withhold SameSite=Strict ones.
    let mut req2 = t.http.get(t.url("/oauth/authorize")).query(&params2);
    if set_cookie1.contains("; SameSite=Lax") {
        req2 = req2.header("cookie", &cookie1);
    }
    let resp2 = req2.send().await.unwrap();
    assert_eq!(resp2.status(), Status::OK);
    let set_cookie2 = resp2.headers()["set-cookie"].to_str().unwrap().to_string();
    assert!(set_cookie2.contains("; SameSite=Lax"), "{set_cookie2}");
    let cookie2 = set_cookie2.split(';').next().unwrap().to_string();
    assert_eq!(
        cookie2, cookie1,
        "second tab must reuse the existing CSRF cookie nonce instead of overwriting tab 1"
    );
    let form2 = hidden_fields(&resp2.text().await.unwrap());

    // Cross-site POST without the cookie (what browsers send for cross-site POST with SameSite=Lax)
    // or with a non-self Origin must still fail closed.
    let mut post_body1 = form1.clone();
    post_body1.push(("owner_secret".to_string(), secret.clone()));
    let no_cookie_post = t
        .http
        .post(t.url("/oauth/authorize"))
        .header("origin", PUBLIC)
        .form(&post_body1)
        .send()
        .await
        .unwrap();
    assert_eq!(no_cookie_post.status(), Status::FORBIDDEN);

    for bad_origin in ["https://evil.example", "https://chat.example.com"] {
        let bad_origin_post = t
            .http
            .post(t.url("/oauth/authorize"))
            .header("cookie", &cookie2)
            .header("origin", bad_origin)
            .form(&post_body1)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin_post.status(), Status::FORBIDDEN, "{bad_origin}");
    }

    // Both Tab 1 and Tab 2 submit cleanly using the browser's shared cookie.
    let tab1 = Consent {
        cookie: cookie2.clone(),
        form: form1,
    };
    let tab2 = Consent {
        cookie: cookie2,
        form: form2,
    };
    let submit1 = t.submit(&tab1, Some(&secret)).await;
    assert_eq!(submit1.status(), Status::OK);
    assert!(callback_target(&submit1.text().await.unwrap())
        .as_str()
        .starts_with(CALLBACK));

    let submit2 = t.submit(&tab2, Some(&secret)).await;
    assert_eq!(submit2.status(), Status::OK);
    assert!(callback_target(&submit2.text().await.unwrap())
        .as_str()
        .starts_with(CALLBACK));
}

#[tokio::test]
async fn a_consent_form_can_be_submitted_once() {
    let t = Fixture::start().await;
    let params = authorize_params(&t.register().await);
    let secret = t.secret();

    // After an approval.
    let form = t.consent(&params).await;
    assert_eq!(t.submit(&form, Some(&secret)).await.status(), Status::OK);
    let replay = t.submit(&form, Some(&secret)).await;
    assert_eq!(replay.status(), Status::FORBIDDEN);
    assert!(!replay.text().await.unwrap().contains("code="));

    // After a wrong secret. The page that reports it has a fresh form, which works.
    let form = t.consent(&params).await;
    let response = t.submit(&form, Some("wrong")).await;
    assert_eq!(response.status(), Status::FORBIDDEN);
    let retry = Consent {
        cookie: form.cookie.clone(),
        form: hidden_fields(&response.text().await.unwrap()),
    };
    let replay = t.submit(&form, Some(&secret)).await;
    assert_eq!(replay.status(), Status::FORBIDDEN);
    assert_eq!(t.submit(&retry, Some(&secret)).await.status(), Status::OK);

    // Parallel submissions of one form.
    let form = t.consent(&params).await;
    let attempts = (0..8).map(|_| t.submit(&form, Some(&secret)));
    let responses = futures_util::future::join_all(attempts).await;
    let ok = responses.iter().filter(|r| r.status() == Status::OK);
    assert_eq!(ok.count(), 1);
    assert_eq!(t.oauth.state.lock().unwrap().codes.len(), 3);
}

#[tokio::test]
async fn wrong_owner_secrets_are_throttled_for_that_client_only() {
    let t = Fixture::start().await;
    let params = authorize_params(&t.register().await);
    let secret = t.secret();
    // A success clears earlier failures.
    for wrong in [MAX_SECRET_FAILURES - 1, MAX_SECRET_FAILURES] {
        for _ in 0..wrong {
            let form = t.consent(&params).await;
            let response = t.submit(&form, Some("wrong")).await;
            assert_eq!(response.status(), Status::FORBIDDEN);
        }
        if wrong < MAX_SECRET_FAILURES {
            let form = t.consent(&params).await;
            assert_eq!(t.submit(&form, Some(&secret)).await.status(), Status::OK);
        }
    }
    // Now even the right secret has to wait, so a guess learns nothing.
    let form = t.consent(&params).await;
    let response = t.submit(&form, Some(&secret)).await;
    assert_eq!(response.status(), Status::TOO_MANY_REQUESTS);
    let wait = response.headers()["retry-after"].to_str().unwrap();
    assert!((1..=RATE_WINDOW).contains(&wait.parse().unwrap()), "{wait}");
    assert!(!response.text().await.unwrap().contains("code="));

    // A stranger who does this with their own client does not block the owner's.
    t.approve().await;

    for activity in t.oauth.state.lock().unwrap().consent.values_mut() {
        for time in &mut activity.failures {
            *time -= RATE_WINDOW;
        }
    }
    assert_eq!(t.submit(&form, Some(&secret)).await.status(), Status::OK);
}

#[tokio::test]
async fn parallel_guesses_do_not_exceed_the_limit() {
    let t = Fixture::start().await;
    let params = authorize_params(&t.register().await);
    let mut forms = Vec::new();
    for _ in 0..4 * MAX_SECRET_FAILURES {
        forms.push(t.consent(&params).await);
    }
    let attempts = forms.iter().map(|form| t.submit(form, Some("wrong")));
    let responses = futures_util::future::join_all(attempts).await;
    let checked = responses.iter().filter(|r| r.status() == Status::FORBIDDEN);
    assert_eq!(checked.count(), MAX_SECRET_FAILURES);
}

#[tokio::test]
async fn codes_and_submitted_forms_are_bounded() {
    let t = Fixture::start().await;
    let client_id = t.register().await;
    for _ in 0..MAX_CODES {
        t.approve_client(&client_id).await;
    }
    let count = || t.oauth.state.lock().unwrap().codes.len();
    assert_eq!(count(), MAX_CODES);
    // This client has also reached its limit of remembered forms, so use a new one for the codes.
    for id in [client_id.clone(), t.register().await] {
        let form = t.consent(&authorize_params(&id)).await;
        let response = t.submit(&form, Some(&t.secret())).await;
        assert_eq!(response.status(), Status::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key("retry-after"));
        assert_eq!(count(), MAX_CODES);
    }
    {
        let state = t.oauth.state.lock().unwrap();
        assert_eq!(state.consent[&client_id].spent_forms.len(), MAX_SPENT_FORMS);
    }
    for code in &mut t.oauth.state.lock().unwrap().codes {
        code.expires_at = now();
    }
    t.approve().await;
    assert_eq!(count(), 1);
    // The records of a client go away together with it.
    for client in &mut t.oauth.state.lock().unwrap().pending_clients {
        client.expires_at = now();
    }
    assert!(t.oauth.state().consent.is_empty());
}

#[tokio::test]
async fn authorize_rejects_bad_requests_without_redirecting() {
    let t = Fixture::start().await;
    let good = authorize_params(&t.register().await);
    let mut duplicate = good.clone();
    duplicate.push(("redirect_uri", CALLBACK.to_string()));
    for bad in [
        set(good.clone(), "client_id", "nobody"),
        without(good.clone(), "client_id"),
        set(good.clone(), "redirect_uri", "https://evil.example/cb"),
        set(good.clone(), "redirect_uri", "javascript:alert(1)"),
        set(good.clone(), "redirect_uri", &format!("{CALLBACK}/")),
        without(good.clone(), "redirect_uri"),
        set(good.clone(), "response_type", "token"),
        set(good.clone(), "code_challenge_method", "plain"),
        without(good.clone(), "code_challenge_method"),
        without(good.clone(), "code_challenge"),
        set(good.clone(), "code_challenge", "short"),
        set(good.clone(), "resource", "https://other.example.com/mcp"),
        set(good.clone(), "resource", PUBLIC),
        without(good.clone(), "resource"),
        set(good.clone(), "scope", "admin"),
        set(good.clone(), "state", &"s".repeat(MAX_STATE_LEN + 1)),
        duplicate,
    ] {
        let response = t.get_consent(&bad).await;
        assert_eq!(response.status(), Status::BAD_REQUEST, "{bad:?}");
        assert!(!response.headers().contains_key("location"));
        let html = response.text().await.unwrap();
        assert!(!html.contains("http-equiv") && !html.contains("<form"));
    }
    // The POST validates again and does not rely on the GET.
    let mut consent = t.consent(&good).await;
    for (name, value) in &mut consent.form {
        if name == "redirect_uri" {
            *value = "https://evil.example/cb".to_string();
        }
    }
    let response = t.submit(&consent, Some(&t.secret())).await;
    assert_eq!(response.status(), Status::BAD_REQUEST);
}

#[tokio::test]
async fn hostile_client_names_are_escaped_under_a_strict_csp() {
    let t = Fixture::start().await;
    let name = "\"><script>alert(1)</script>'\u{202e}<img src=x onerror=y>";
    let callback = "https://chat.example.com/cb?a='&b=<x>";
    let (status, body) = t
        .register_raw(json!({ "client_name": name,
            "redirect_uris": [callback] }))
        .await;
    assert_eq!(status, Status::CREATED);
    let params = set(
        authorize_params(body["client_id"].as_str().unwrap()),
        "redirect_uri",
        callback,
    );
    let response = t.get_consent(&params).await;
    let csp = response.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    for directive in [
        "default-src 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ] {
        assert!(csp.contains(directive), "{csp}");
    }
    assert!(!csp.contains("unsafe"));
    assert_eq!(response.headers()["x-frame-options"], "DENY");
    let html = response.text().await.unwrap();
    assert!(html.contains("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&#39;&lt;img"));
    assert!(html.contains("cb?a=&#39;&amp;b=&lt;x&gt;"));
    for raw in ["<script", "<img", "<x>", "\u{202e}"] {
        assert!(!html.contains(raw), "{raw}");
    }
}

// --- token endpoint ---

#[tokio::test]
async fn a_code_works_once_and_a_replay_ends_the_session() {
    let t = Fixture::start().await;
    let (_, params) = t.approve().await;
    let tokens = t.tokens(&params).await;
    assert_eq!(t.mcp_status(&tokens.access).await, Status::OK);
    assert_eq!(t.token_error(&params).await, "invalid_grant");
    assert_eq!(t.mcp_status(&tokens.access).await, Status::UNAUTHORIZED);
}

#[tokio::test]
async fn concurrent_redemptions_of_one_code_give_one_token_pair_at_most() {
    let t = Fixture::start().await;
    let (_, params) = t.approve().await;
    let attempts = (0..8).map(|_| t.post_form("/oauth/token", &params));
    let results = futures_util::future::join_all(attempts).await;
    let ok = results.iter().filter(|(status, _)| status.is_success());
    assert_eq!(ok.count(), 1);
    assert!(t.oauth.state.lock().unwrap().grants.sessions.is_empty());
}

#[tokio::test]
async fn a_failed_redemption_burns_the_code() {
    let t = Fixture::start().await;
    let other_client = t.register().await;
    for (name, value, error) in [
        ("code_verifier", "w".repeat(43), "invalid_grant"),
        // A `plain` client would send the challenge itself.
        ("code_verifier", CHALLENGE.to_string(), "invalid_grant"),
        ("code_verifier", "short".to_string(), "invalid_grant"),
        ("client_id", other_client, "invalid_grant"),
        (
            "redirect_uri",
            "https://evil.example/cb".to_string(),
            "invalid_grant",
        ),
        (
            "resource",
            "https://other.example.com/mcp".to_string(),
            "invalid_target",
        ),
        ("resource", String::new(), "invalid_target"),
    ] {
        let (_, params) = t.approve().await;
        let bad = set(params.clone(), name, &value);
        assert_eq!(t.token_error(&bad).await, error, "{name}={value}");
        assert_eq!(t.token_error(&params).await, "invalid_grant", "{name}");
    }
    let (_, params) = t.approve().await;
    for name in ["code_verifier", "redirect_uri", "code", "client_id"] {
        let error = t.token_error(&without(params.clone(), name)).await;
        assert_eq!(error, "invalid_request", "{name}");
    }
    let error = t
        .token_error(&set(params.clone(), "grant_type", "password"))
        .await;
    assert_eq!(error, "unsupported_grant_type");
    let mut duplicate = params.clone();
    duplicate.push(("client_id", "x".to_string()));
    assert_eq!(t.token_error(&duplicate).await, "invalid_request");
    // None of these malformed requests named a code to redeem, so the code still works.
    t.tokens(&params).await;
}

#[tokio::test]
async fn a_verifier_with_reserved_characters_is_refused() {
    let t = Fixture::start().await;
    let client_id = t.register().await;
    for (verifier, ok) in [
        ("+".repeat(43), false),
        (format!("{} ", "a".repeat(43)), false),
        ("\u{e9}".repeat(43), false),
        (format!("{}-._~", "aZ0".repeat(14)), true),
    ] {
        // The digest matches, so only the character rule can refuse it.
        let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
        let params = set(authorize_params(&client_id), "code_challenge", &challenge);
        let form = t.consent(&params).await;
        let html = t.submit(&form, Some(&t.secret())).await.text().await;
        let target = callback_target(&html.unwrap());
        let code = target.query_pairs().find(|(n, _)| n == "code").unwrap().1;
        let params: Params = vec![
            ("grant_type", "authorization_code".to_string()),
            ("client_id", client_id.clone()),
            ("redirect_uri", CALLBACK.to_string()),
            ("resource", RESOURCE.to_string()),
            ("code_verifier", verifier.clone()),
            ("code", code.to_string()),
        ];
        let (status, _) = t.post_form("/oauth/token", &params).await;
        assert_eq!(status.is_success(), ok, "{verifier}");
    }
}

#[tokio::test]
async fn codes_and_access_tokens_expire() {
    let t = Fixture::start().await;
    let (_, params) = t.approve().await;
    for code in &mut t.oauth.state.lock().unwrap().codes {
        assert!(code.expires_at <= now() + CODE_TTL);
        code.expires_at = now();
    }
    assert_eq!(t.token_error(&params).await, "invalid_grant");

    let (client_id, tokens) = t.connect().await;
    t.oauth.state.lock().unwrap().grants.sessions[0].access_expires_at = now();
    assert_eq!(t.mcp_status(&tokens.access).await, Status::UNAUTHORIZED);
    // The refresh token still works, until it expires too.
    let tokens = t.tokens(&refresh_params(&client_id, &tokens.refresh)).await;
    t.oauth.state.lock().unwrap().grants.sessions[0].refresh_expires_at = now();
    let params = refresh_params(&client_id, &tokens.refresh);
    assert_eq!(t.token_error(&params).await, "invalid_grant");
    assert_eq!(t.mcp_status(&tokens.access).await, Status::UNAUTHORIZED);
}

#[tokio::test]
async fn refresh_rotates_and_reuse_ends_the_session() {
    let t = Fixture::start().await;
    let (client_id, first) = t.connect().await;
    let other = t.register().await;
    for (params, error) in [
        (refresh_params(&other, &first.refresh), "invalid_grant"),
        (refresh_params(&client_id, &first.access), "invalid_grant"),
        (
            set(
                refresh_params(&client_id, &first.refresh),
                "resource",
                "https://other.example.com/mcp",
            ),
            "invalid_target",
        ),
        (
            set(
                refresh_params(&client_id, &first.refresh),
                "scope",
                "layr0:mcp admin",
            ),
            "invalid_scope",
        ),
    ] {
        assert_eq!(t.token_error(&params).await, error);
    }
    let second = t.tokens(&refresh_params(&client_id, &first.refresh)).await;
    assert_ne!(first.access, second.access);
    assert_ne!(first.refresh, second.refresh);
    assert_eq!(t.mcp_status(&first.access).await, Status::UNAUTHORIZED);
    assert_eq!(t.mcp_status(&second.access).await, Status::OK);

    let replay = refresh_params(&client_id, &first.refresh);
    assert_eq!(t.token_error(&replay).await, "invalid_grant");
    assert_eq!(t.mcp_status(&second.access).await, Status::UNAUTHORIZED);
    let latest = refresh_params(&client_id, &second.refresh);
    assert_eq!(t.token_error(&latest).await, "invalid_grant");
}

#[tokio::test]
async fn revocation_ends_the_session() {
    let t = Fixture::start().await;
    for use_refresh in [false, true] {
        let (client_id, tokens) = t.connect().await;
        let token = if use_refresh {
            &tokens.refresh
        } else {
            &tokens.access
        };
        let params: Params = vec![("token", token.clone()), ("client_id", client_id.clone())];
        let session_id = tokens.refresh.split('.').next().unwrap();
        // All of these get the answer that an unknown token gets, and end nothing.
        for harmless in [
            set(params.clone(), "client_id", "other"),
            set(params.clone(), "token", "unknown"),
            set(params.clone(), "token", session_id),
            set(params.clone(), "token", &format!("{session_id}.")),
            set(
                params.clone(),
                "token",
                &format!("{session_id}.wrong-secret"),
            ),
        ] {
            let answer = t.post_form("/oauth/revoke", &harmless).await;
            assert_eq!(answer, (Status::OK, Value::Null), "{harmless:?}");
            assert_eq!(t.mcp_status(&tokens.access).await, Status::OK);
        }

        // The second time, the token is unknown, which RFC 7009 does not treat as an error.
        for _ in 0..2 {
            let (status, _) = t.post_form("/oauth/revoke", &params).await;
            assert_eq!(status, Status::OK);
        }
        assert_eq!(t.mcp_status(&tokens.access).await, Status::UNAUTHORIZED);
        let refresh = refresh_params(&client_id, &tokens.refresh);
        assert_eq!(t.token_error(&refresh).await, "invalid_grant");
    }
}

#[tokio::test]
async fn rotating_or_losing_the_owner_secret_ends_every_grant() {
    let t = Fixture::start().await;
    let (client_id, tokens) = t.connect().await;
    let unused_code = t.approve_client(&client_id).await;
    let path = t.dir.path().join(OWNER_SECRET_FILE);
    let saved = fs::read_to_string(&path).unwrap();

    fs::remove_file(&path).unwrap();
    assert_eq!(t.mcp_status(&tokens.access).await, Status::UNAUTHORIZED);
    write_private(&path, &saved, true).unwrap();
    assert_eq!(t.mcp_status(&tokens.access).await, Status::OK);

    owner_secret(t.dir.path(), true).unwrap();
    assert_eq!(t.mcp_status(&tokens.access).await, Status::UNAUTHORIZED);
    let refresh = refresh_params(&client_id, &tokens.refresh);
    assert_eq!(t.token_error(&refresh).await, "invalid_grant");
    assert_eq!(t.token_error(&unused_code).await, "invalid_grant");
    // The client stays registered, so the app can connect again with the new secret.
    let params = t.approve_client(&client_id).await;
    let tokens = t.tokens(&params).await;
    assert_eq!(t.mcp_status(&tokens.access).await, Status::OK);
}

// --- storage ---

#[tokio::test]
async fn sessions_survive_a_restart_but_not_a_new_audience() {
    let t = Fixture::start().await;
    let (client_id, tokens) = t.connect().await;
    let mut headers = HeaderMap::new();
    let value = format!("Bearer {}", tokens.access);
    headers.insert(header::AUTHORIZATION, value.parse().unwrap());

    let same = OAuthServer::open(&options(PUBLIC), t.dir.path()).unwrap();
    assert_eq!(same.authenticate(&headers), Some(client_id));
    let moved = options("https://other.example.com");
    let moved = OAuthServer::open(&moved, t.dir.path()).unwrap();
    assert_eq!(moved.authenticate(&headers), None);
}

#[cfg(unix)]
#[tokio::test]
async fn no_token_is_issued_when_it_cannot_be_stored() {
    let t = Fixture::start().await;
    let (_, params) = t.approve().await;
    // A directory in the way makes the rename fail, also for root.
    fs::create_dir(t.dir.path().join(GRANTS_FILE)).unwrap();
    let (status, body) = t.post_form("/oauth/token", &params).await;
    assert_eq!(status, Status::SERVICE_UNAVAILABLE);
    assert!(body.get("access_token").is_none());
    assert!(t.oauth.state.lock().unwrap().grants.sessions.is_empty());
}

#[tokio::test]
async fn the_grants_file_holds_digests_only() {
    let t = Fixture::start().await;
    let (client_id, params) = t.approve().await;
    let code = params.iter().find(|(n, _)| *n == "code").unwrap().1.clone();
    let first = t.tokens(&params).await;
    let second = t.tokens(&refresh_params(&client_id, &first.refresh)).await;
    let grants = fs::read_to_string(t.dir.path().join(GRANTS_FILE)).unwrap();
    assert!(grants.contains(&sha256_hex(&second.access)));
    for secret in [
        &t.secret(),
        &code,
        &first.access,
        &first.refresh,
        &second.access,
        &second.refresh,
    ] {
        assert!(!grants.contains(secret), "a secret is in the grants file");
    }
}
