//! Opt-in OAuth 2.1 mode for `layr0 mcp --http --oauth` (MCP authorization spec).
//!
//! One process is both the authorization server and the protected resource, for one owner. It
//! still listens on `127.0.0.1` only. The operator puts a TLS tunnel or reverse proxy in front of
//! it, so **every route here must be treated as reachable by anyone on the internet**.
//!
//! What protects the owner:
//! - No code is issued without the owner secret (`<state_dir>/oauth-owner.token`, 256 bits,
//!   `0600`). It is typed into the consent page, which is bound to the browser by a CSRF cookie.
//! - Every grant is bound to that secret. `layr0 mcp oauth-secret --rotate` therefore ends every
//!   session at once, also while the server runs, because the file is read on each request.
//! - Tokens are random and opaque. Memory and disk hold only their SHA-256 digests.
//! - Registration needs no login, so it is bounded, kept in memory only, and written to disk only
//!   after the owner approves the client.
//!
//! Grants live in `<state_dir>/oauth-grants.json`. Its only writer is this process: it holds the
//! `owner.lock` flock of the state directory, and every read-modify-write runs under
//! [`OAuthServer::state`]. `oauth-secret --rotate` runs in another process, and writes only the
//! secret file, by atomic rename.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get, post},
    Json, Router,
};
use base64::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;
use url::{form_urlencoded, Host, Url};

use super::http::{handle_mcp_method_not_allowed, serve_authorized_mcp};
use crate::protocol::request::{META_PROTOCOL_VERSION, PROTOCOL_VERSION_LEGACY};
use crate::protocol::response::{forbidden_origin_body, invalid_request_error, unauthorized_body};
use crate::protocol::telemetry::{self, RejectionClass};
use crate::tools::{AppState, REQUEST_PRINCIPAL};

pub const OWNER_SECRET_FILE: &str = "oauth-owner.token";
const GRANTS_FILE: &str = "oauth-grants.json";
/// The only scope: use of the MCP tools. What the agent may do is up to the daemon's policy.
const SCOPE: &str = "layr0:mcp";

const MAX_MCP_BODY: usize = 64 * 1024;
const MAX_OAUTH_BODY: usize = 16 * 1024;
const BODY_TIMEOUT: Duration = Duration::from_secs(15);

const CODE_TTL: u64 = 120;
/// How long a spent code is remembered, so that a replay revokes what it was exchanged for.
const CODE_REPLAY_WINDOW: u64 = 600;
const ACCESS_TTL: u64 = 60 * 60;
const REFRESH_TTL: u64 = 30 * 24 * 60 * 60;
const CONSENT_TTL: u64 = 10 * 60;
const PENDING_CLIENT_TTL: u64 = 10 * 60;
const CLIENT_TTL: u64 = 90 * 24 * 60 * 60;

const MAX_PENDING_CLIENTS: usize = 64;
const MAX_CLIENTS: usize = 32;
const MAX_CODES: usize = 64;
/// Limits below count events in the last `RATE_WINDOW` seconds.
const RATE_WINDOW: u64 = 60;
const MAX_REGISTRATIONS: usize = 20;
const MAX_SECRET_FAILURES: usize = 5;
/// More than the failure limit can produce within `CONSENT_TTL`.
const MAX_SPENT_FORMS: usize = 64;
const MAX_SESSIONS: usize = 64;
const MAX_REDIRECT_URIS: usize = 8;
const MAX_URI_LEN: usize = 2048;
const MAX_NAME_CHARS: usize = 128;
const MAX_STATE_LEN: usize = 2048;

/// Operator configuration for OAuth mode.
pub struct OAuthOptions {
    /// Public origin that the tunnel serves, e.g. `https://mcp.example.com`.
    pub public_url: String,
    /// Development only: also accept `http://` with a loopback host as the public URL.
    pub allow_insecure_local: bool,
    /// Browser origins allowed besides the public URL itself.
    pub allowed_origins: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Client {
    id: String,
    name: String,
    redirect_uris: Vec<String>,
    expires_at: u64,
}

/// One approval by the owner, and the current token pair issued under it.
#[derive(Clone, Serialize, Deserialize)]
struct Session {
    /// First part of each refresh token of this session. It identifies, but does not authorize.
    id: String,
    client_id: String,
    resource: String,
    owner_binding: String,
    access_sha256: String,
    access_expires_at: u64,
    refresh_sha256: String,
    refresh_expires_at: u64,
}

/// The durable part of the state. Holds digests, never tokens.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Grants {
    clients: Vec<Client>,
    sessions: Vec<Session>,
}

struct Code {
    sha256: String,
    request: AuthorizeRequest,
    owner_binding: String,
    expires_at: u64,
    spent: bool,
    session_id: Option<String>,
}

/// What happened on the consent page of one client. Kept for each client, because client ids are
/// unguessable: a stranger can exhaust only the limits of clients that they registered, and
/// cannot lock the owner out of approving another one.
#[derive(Default)]
struct ConsentActivity {
    /// Times of recent wrong owner secrets.
    failures: Vec<u64>,
    /// Ids and expiry times of the forms that were submitted.
    spent_forms: Vec<(String, u64)>,
}

#[derive(Default)]
struct OAuthState {
    grants: Grants,
    /// In order of registration.
    pending_clients: Vec<Client>,
    codes: Vec<Code>,
    /// Times of recent registrations.
    registrations: Vec<u64>,
    consent: HashMap<String, ConsentActivity>,
}

/// Authorization server and token verifier. Has no `Debug`, so that it cannot be logged.
pub struct OAuthServer {
    public_url: String,
    resource: String,
    allowed_origins: Vec<String>,
    /// False only with `allow_insecure_local`, where a `Secure` cookie would not be stored.
    secure_cookie: bool,
    state_dir: PathBuf,
    csrf_key: [u8; 32],
    state: Mutex<OAuthState>,
}

/// A validated authorization request.
#[derive(Clone)]
struct AuthorizeRequest {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    state: String,
}

struct OAuthError(StatusCode, &'static str, &'static str);

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let body = json!({ "error": self.1, "error_description": self.2 });
        let response = (self.0, Json(body)).into_response();
        if self.0 == StatusCode::TOO_MANY_REQUESTS {
            return with_retry_after(response, RATE_WINDOW);
        }
        response
    }
}

fn bad_request(code: &'static str, description: &'static str) -> OAuthError {
    OAuthError(StatusCode::BAD_REQUEST, code, description)
}

fn storage_error() -> OAuthError {
    OAuthError(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "the server could not store the change",
    )
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the system clock is set before 1970")
        .as_secs()
}

fn random_hex<const N: usize>() -> String {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("the system has no random source");
    hex::encode(bytes)
}

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Drop the times that left the rate window. If `limit` or more remain, return the number of
/// seconds until the next attempt is allowed.
fn throttled(times: &mut Vec<u64>, limit: usize) -> Option<u64> {
    let now = now();
    times.retain(|t| now < t + RATE_WINDOW);
    (times.len() >= limit).then(|| (times[times.len() - limit] + RATE_WINDOW - now).max(1))
}

fn with_retry_after(mut response: Response, seconds: u64) -> Response {
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    response
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Compare against every item, so that the time does not depend on which one matches.
fn ct_find<T>(items: &[T], key: impl Fn(&T) -> &str, wanted: &str) -> Option<usize> {
    let mut found = None;
    for (index, item) in items.iter().enumerate() {
        if ct_eq(key(item), wanted) {
            found = Some(index);
        }
    }
    found
}

/// Binds a grant to the owner secret that approved it, without revealing the secret.
fn owner_binding(secret: &str) -> String {
    sha256_hex(&format!("layr0-oauth-owner-binding-v1:{secret}"))
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn is_loopback_name(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
        Some(Host::Domain(name)) => name == "localhost",
        _ => false,
    }
}

/// Parse `scheme://host[:port]` and return it in canonical form, without a trailing slash.
fn parse_origin(raw: &str, allow_insecure_local: bool) -> Result<String, String> {
    let url = Url::parse(raw).map_err(|e| format!("'{raw}' is not a valid URL: {e}"))?;
    let secure = url.scheme() == "https";
    let local = allow_insecure_local && url.scheme() == "http" && is_loopback_name(&url);
    if !secure && !local {
        return Err(format!("'{raw}' must start with https://"));
    }
    let origin = url.origin().ascii_serialization();
    // Anything besides the origin (user info, path, query, fragment) makes these differ.
    if url.as_str() != format!("{origin}/") {
        return Err(format!(
            "'{raw}' must contain only the scheme, the host and an optional port"
        ));
    }
    Ok(origin)
}

/// HTTPS, or plain HTTP to this machine's own loopback. Nothing else can receive a code.
fn redirect_uri_allowed(raw: &str) -> bool {
    // Rejects whitespace, control characters and look-alike letters before any URL
    // normalization can hide them.
    if raw.len() > MAX_URI_LEN
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['*', '\\'])
    {
        return false;
    }
    // Checked in the raw text, because the parser drops an empty user name.
    let authority = raw.split_once("://").map(|(_, rest)| rest);
    let authority = authority.and_then(|rest| rest.split(['/', '?', '#']).next());
    if !authority.is_some_and(|a| !a.is_empty() && !a.contains('@')) {
        return false;
    }
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let scheme_ok = match url.scheme() {
        "https" => url.host().is_some(),
        "http" => is_loopback_name(&url),
        _ => false,
    };
    scheme_ok && url.fragment().is_none()
}

/// Remove characters that could disguise the name on the consent page.
fn clean_client_name(raw: &str) -> String {
    let name: String = raw
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .collect();
    match name.trim() {
        "" => "Unnamed client".to_string(),
        name => name.to_string(),
    }
}

/// Decode `application/x-www-form-urlencoded` text. A repeated parameter is an error (RFC 6749
/// section 3.1), so two parsers can never disagree about which value counts.
fn parse_params(raw: &[u8]) -> Result<HashMap<String, String>, &'static str> {
    let mut params = HashMap::new();
    for (name, value) in form_urlencoded::parse(raw) {
        if params
            .insert(name.into_owned(), value.into_owned())
            .is_some()
        {
            return Err("a parameter was sent more than once");
        }
    }
    Ok(params)
}

fn param<'a>(params: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    params
        .get(name)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

fn media_type_is(headers: &HeaderMap, wanted: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(wanted))
}

async fn read_body(body: Body, limit: usize) -> Result<axum::body::Bytes, StatusCode> {
    match tokio::time::timeout(BODY_TIMEOUT, axum::body::to_bytes(body, limit)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// Read a small file that only its owner can access. Refuses symbolic links.
fn read_private(path: &Path) -> std::io::Result<String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK, so that opening a FIFO cannot hang.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    let refuse = |why: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why);
    if !meta.is_file() {
        return Err(refuse("not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(refuse("the file belongs to another user"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(refuse("the file must have mode 0600"));
        }
    }
    let mut text = String::new();
    file.take(4 * 1024 * 1024).read_to_string(&mut text)?;
    Ok(text)
}

/// Create the state directory with mode `0700`. An existing directory keeps its mode.
pub fn create_state_dir(dir: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// Write a `0600` file in one step: a reader sees the old content or the new, never a part. With
/// `replace` off, an existing file stays as it is and the call fails with `AlreadyExists`.
fn write_private(path: &Path, contents: &str, replace: bool) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", random_hex::<8>()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        if replace {
            fs::rename(&tmp, path)
        } else {
            fs::hard_link(&tmp, path)
        }
    })();
    // After a rename there is nothing left to remove.
    let _ = fs::remove_file(&tmp);
    result
}

fn read_owner_secret(state_dir: &Path) -> Result<String, String> {
    let path = state_dir.join(OWNER_SECRET_FILE);
    let text = read_private(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let secret = text.trim();
    if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{} must contain 64 hexadecimal characters; run `layr0 mcp oauth-secret --rotate`",
            path.display()
        ));
    }
    Ok(secret.to_string())
}

/// Return the owner secret of `state_dir`, creating it if there is none. `rotate` replaces it,
/// which ends every OAuth session that the old secret approved.
pub fn owner_secret(state_dir: &Path, rotate: bool) -> Result<String, String> {
    let path = state_dir.join(OWNER_SECRET_FILE);
    if rotate || path.symlink_metadata().is_err() {
        create_state_dir(state_dir)?;
        match write_private(&path, &random_hex::<32>(), rotate) {
            Ok(()) => {}
            // Another process created it first. Use that one.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    read_owner_secret(state_dir)
}

// ---------------------------------------------------------------------------
// Authorization server
// ---------------------------------------------------------------------------

impl OAuthOptions {
    /// Check the options and return the canonical public URL and the allowed origins.
    fn resolve(&self) -> Result<(String, Vec<String>), String> {
        let public_url = parse_origin(&self.public_url, self.allow_insecure_local)
            .map_err(|e| format!("--public-url: {e}"))?;
        let mut origins = vec![public_url.clone()];
        for raw in &self.allowed_origins {
            origins.push(
                parse_origin(raw, self.allow_insecure_local)
                    .map_err(|e| format!("--oauth-allowed-origin: {e}"))?,
            );
        }
        Ok((public_url, origins))
    }
}

impl OAuthServer {
    /// Fails if the configuration, the owner secret or the grants file cannot be trusted.
    pub fn open(options: &OAuthOptions, state_dir: &Path) -> Result<Self, String> {
        let (public_url, allowed_origins) = options.resolve()?;
        owner_secret(state_dir, false)?;
        let grants_path = state_dir.join(GRANTS_FILE);
        let grants = match read_private(&grants_path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| format!("{} is not valid: {e}", grants_path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Grants::default(),
            Err(e) => return Err(format!("{}: {e}", grants_path.display())),
        };
        let mut csrf_key = [0u8; 32];
        getrandom::fill(&mut csrf_key).map_err(|e| format!("no random source: {e}"))?;
        Ok(Self {
            resource: format!("{public_url}/mcp"),
            secure_cookie: public_url.starts_with("https://"),
            public_url,
            allowed_origins,
            state_dir: state_dir.to_path_buf(),
            csrf_key,
            state: Mutex::new(OAuthState {
                grants,
                ..OAuthState::default()
            }),
        })
    }

    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// Lock the state and drop everything that has expired.
    fn state(&self) -> MutexGuard<'_, OAuthState> {
        let mut state = self.state.lock().expect("OAuth state lock poisoned");
        let now = now();
        state.pending_clients.retain(|c| now < c.expires_at);
        state.codes.retain(|c| {
            let keep = if c.spent { CODE_REPLAY_WINDOW } else { 0 };
            now < c.expires_at + keep
        });
        state.grants.clients.retain(|c| now < c.expires_at);
        state
            .grants
            .sessions
            .retain(|s| now < s.refresh_expires_at && s.resource == self.resource);
        let OAuthState {
            grants,
            pending_clients,
            consent,
            ..
        } = &mut *state;
        consent.retain(|id, activity| {
            activity.spent_forms.retain(|(_, expires)| now < *expires);
            grants
                .clients
                .iter()
                .chain(&*pending_clients)
                .any(|c| c.id == *id)
        });
        state
    }

    fn save(&self, grants: &Grants) -> Result<(), OAuthError> {
        let text = serde_json::to_string(grants).expect("grants always serialize");
        write_private(&self.state_dir.join(GRANTS_FILE), &text, true).map_err(|e| {
            warn!(error = %e, "oauth: cannot write the grants file");
            storage_error()
        })
    }

    /// End a session. It ends in memory even if the file cannot be written, and the caller then
    /// gets the error, because a restart would bring the session back.
    fn end_session(&self, state: &mut OAuthState, id: &str) -> Result<(), OAuthError> {
        state.grants.sessions.retain(|s| s.id != id);
        self.save(&state.grants)
    }

    fn origin_allowed(&self, headers: &HeaderMap, allowed: &[String]) -> bool {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        let ok = match (origins.next(), origins.next()) {
            // Not a browser.
            (None, _) => true,
            (Some(origin), None) => allowed.iter().any(|a| a.as_bytes() == origin.as_bytes()),
            _ => false,
        };
        if !ok {
            warn!(
                origin = ?headers.get(header::ORIGIN),
                "oauth: rejected an Origin that is not allowed (see --oauth-allowed-origin)"
            );
        }
        ok
    }

    /// Return the client that the request's access token belongs to.
    fn authenticate(&self, headers: &HeaderMap) -> Option<String> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return None;
        };
        let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return None;
        }
        let binding = self.current_binding()?;
        let state = self.state();
        let sessions = &state.grants.sessions;
        let index = ct_find(sessions, |s| &s.access_sha256, &sha256_hex(token))?;
        let session = &sessions[index];
        (now() < session.access_expires_at
            && session.resource == self.resource
            && ct_eq(&session.owner_binding, &binding))
        .then(|| session.client_id.clone())
    }

    /// Binding of the owner secret as it is on disk now. `None` denies every grant.
    fn current_binding(&self) -> Option<String> {
        match read_owner_secret(&self.state_dir) {
            Ok(secret) => Some(owner_binding(&secret)),
            Err(e) => {
                warn!(error = %e, "oauth: cannot read the owner secret; refusing access");
                None
            }
        }
    }

    fn resource_matches(&self, raw: &str) -> bool {
        // Parsed, so that an uppercase host or an explicit `:443` also matches.
        Url::parse(raw).is_ok_and(|url| url.as_str() == self.resource)
    }

    // --- registration (RFC 7591) ---

    fn register(&self, metadata: &Value) -> Result<Value, OAuthError> {
        let invalid = |description| Err(bad_request("invalid_client_metadata", description));
        let includes = |field: &str, wanted: &str| match metadata.get(field) {
            None | Some(Value::Null) => true,
            Some(Value::Array(items)) => items.iter().any(|i| i == wanted),
            Some(_) => false,
        };
        if !includes("grant_types", "authorization_code") || !includes("response_types", "code") {
            return invalid("only the authorization code flow is supported");
        }
        let name = match metadata.get("client_name") {
            None | Some(Value::Null) => "",
            Some(Value::String(name)) if name.chars().count() <= MAX_NAME_CHARS => name,
            Some(_) => return invalid("client_name must be a string of at most 128 characters"),
        };
        let redirect_uris: Option<Vec<String>> = metadata
            .get("redirect_uris")
            .and_then(Value::as_array)
            .filter(|uris| (1..=MAX_REDIRECT_URIS).contains(&uris.len()))
            .and_then(|uris| {
                uris.iter()
                    .map(|uri| uri.as_str().filter(|u| redirect_uri_allowed(u)))
                    .map(|uri| uri.map(str::to_string))
                    .collect()
            });
        let Some(redirect_uris) = redirect_uris else {
            return Err(bad_request(
                "invalid_redirect_uri",
                "redirect_uris must list 1 to 8 https:// URLs, or http:// URLs on 127.0.0.1 or localhost",
            ));
        };

        let mut state = self.state();
        let too_many = || {
            warn!("oauth: too many registrations; refusing one");
            OAuthError(
                StatusCode::TOO_MANY_REQUESTS,
                "temporarily_unavailable",
                "too many registrations; try again later",
            )
        };
        if throttled(&mut state.registrations, MAX_REGISTRATIONS).is_some() {
            return Err(too_many());
        }
        if state.pending_clients.len() >= MAX_PENDING_CLIENTS {
            // Make room, but never at the cost of a client that the owner has just approved.
            let oldest = state
                .pending_clients
                .iter()
                .position(|c| {
                    state
                        .codes
                        .iter()
                        .all(|code| code.request.client_id != c.id)
                })
                .ok_or_else(too_many)?;
            state.pending_clients.remove(oldest);
        }
        state.registrations.push(now());
        let client = Client {
            id: random_hex::<16>(),
            name: clean_client_name(name),
            redirect_uris,
            expires_at: now() + PENDING_CLIENT_TTL,
        };
        // A client that asked for a secret gets `none` instead, as RFC 7591 section 3.2.1 allows.
        let response = json!({
            "client_id": client.id,
            "client_id_issued_at": now(),
            "client_name": client.name,
            "redirect_uris": client.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "scope": SCOPE,
        });
        state.pending_clients.push(client);
        Ok(response)
    }

    // --- authorization endpoint ---

    /// Errors are shown to the person and never sent to the redirect URI. Anyone can register a
    /// client, so an automatic redirect would let anyone use this server as an open redirector.
    fn validate_authorize(
        &self,
        params: &HashMap<String, String>,
    ) -> Result<AuthorizeRequest, &'static str> {
        let client_id = param(params, "client_id").ok_or("client_id is missing.")?;
        let client = {
            let state = self.state();
            let mut clients = state.grants.clients.iter().chain(&state.pending_clients);
            clients.find(|c| c.id == client_id).cloned()
        }
        .ok_or("This app is not registered here, or its registration expired. Remove the connection in the app and add it again.")?;
        let redirect_uri = param(params, "redirect_uri").ok_or("redirect_uri is missing.")?;
        if !client.redirect_uris.iter().any(|uri| uri == redirect_uri) {
            return Err("redirect_uri does not match the registered one.");
        }
        if param(params, "response_type") != Some("code") {
            return Err("response_type must be \"code\".");
        }
        if param(params, "code_challenge_method") != Some("S256") {
            return Err("PKCE with code_challenge_method \"S256\" is required.");
        }
        let code_challenge = param(params, "code_challenge").ok_or("code_challenge is missing.")?;
        if !matches!(BASE64_URL_SAFE_NO_PAD.decode(code_challenge), Ok(d) if d.len() == 32) {
            return Err("code_challenge is not a SHA-256 digest.");
        }
        if !param(params, "resource").is_some_and(|r| self.resource_matches(r)) {
            return Err("resource must name this MCP server.");
        }
        if param(params, "scope").is_some_and(|s| s.split(' ').any(|s| s != SCOPE)) {
            return Err("The app asked for a scope that does not exist here.");
        }
        let state = param(params, "state").unwrap_or_default();
        if state.len() > MAX_STATE_LEN {
            return Err("state is too long.");
        }
        Ok(AuthorizeRequest {
            client_id: client.id,
            client_name: client.name,
            redirect_uri: redirect_uri.to_string(),
            code_challenge: code_challenge.to_string(),
            state: state.to_string(),
        })
    }

    /// Ties the consent form to one browser, one request and a time limit.
    fn csrf_token(
        &self,
        nonce: &str,
        form_id: &str,
        expires_at: u64,
        request: &AuthorizeRequest,
    ) -> String {
        use hmac::{Hmac, Mac};
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.csrf_key).expect("HMAC takes any key length");
        for part in [
            nonce,
            form_id,
            &expires_at.to_string(),
            &request.client_id,
            &request.redirect_uri,
            &request.code_challenge,
            &request.state,
        ] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        hex::encode(mac.finalize().into_bytes())
    }

    fn csrf_cookie_name(&self) -> &'static str {
        if self.secure_cookie {
            "__Host-layr0-oauth"
        } else {
            "layr0-oauth"
        }
    }

    fn csrf_nonce(&self, headers: &HeaderMap) -> Option<String> {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|(name, _)| *name == self.csrf_cookie_name())
            .map(|(_, value)| value.to_string())
            .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    fn consent_page(
        &self,
        headers: &HeaderMap,
        request: &AuthorizeRequest,
        error: Option<&str>,
    ) -> Response {
        // Kept across pages, so that a second tab does not break the first.
        let nonce = self.csrf_nonce(headers).unwrap_or_else(random_hex::<32>);
        let expires_at = now() + CONSENT_TTL;
        // Each form can be submitted once.
        let form_id = random_hex::<16>();
        let csrf = self.csrf_token(&nonce, &form_id, expires_at, request);
        let hidden: String = [
            ("response_type", "code"),
            ("code_challenge_method", "S256"),
            ("client_id", &request.client_id),
            ("redirect_uri", &request.redirect_uri),
            ("code_challenge", &request.code_challenge),
            ("state", &request.state),
            ("resource", &self.resource),
            ("scope", SCOPE),
            ("form_id", &form_id),
            ("csrf_expires", &expires_at.to_string()),
            ("csrf_token", &csrf),
        ]
        .iter()
        .map(|(name, value)| {
            let value = escape_html(value);
            format!("<input type=\"hidden\" name=\"{name}\" value=\"{value}\">\n")
        })
        .collect();
        let host = Url::parse(&request.redirect_uri)
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();
        let error = error
            .map(|e| format!("<p class=\"error\" role=\"alert\">{}</p>", escape_html(e)))
            .unwrap_or_default();
        let body = format!(
            "<h1>Connect an app to your layr0 agent?</h1>\n{error}\n\
             <dl><dt>App name (not verified)</dt><dd><bdi>{name}</bdi></dd>\n\
             <dt>Sends you back to</dt><dd><strong>{host}</strong></dd></dl>\n\
             <p>The app will be able to read your agent's messages and act as your agent, within \
             the limits of your daemon's policy. Your private keys stay on your machine.</p>\n\
             <p>Continue only if you started this yourself and you know the address above. \
             To refuse, close this page.</p>\n\
             <form method=\"post\" action=\"/oauth/authorize\">\n{hidden}\
             <label for=\"owner_secret\">Owner secret</label>\n\
             <input id=\"owner_secret\" name=\"owner_secret\" type=\"password\" required \
             autocomplete=\"current-password\" autocapitalize=\"none\" spellcheck=\"false\" \
             aria-describedby=\"hint\">\n\
             <p id=\"hint\">To see it, run <code>layr0 mcp oauth-secret</code> on your machine.</p>\n\
             <button type=\"submit\">Allow access</button>\n</form>",
            name = escape_html(&request.client_name),
            host = escape_html(&host),
        );
        let status = if error.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        let mut response = html_page(status, "Connect an app", "", &body);
        let secure = if self.secure_cookie { "; Secure" } else { "" };
        // `SameSite=Lax` is sent on cross-site top-level GET navigations (so opening a second
        // `/oauth/authorize` tab from a remote connector reuses the existing nonce instead of
        // invalidating the first tab) while still being withheld on cross-site POSTs.
        let cookie = format!(
            "{}={nonce}; Path=/; HttpOnly; SameSite=Lax; Max-Age={CONSENT_TTL}{secure}",
            self.csrf_cookie_name()
        );
        response.headers_mut().insert(
            header::SET_COOKIE,
            HeaderValue::from_str(&cookie).expect("the cookie is plain ASCII"),
        );
        response
    }

    fn approve(&self, headers: &HeaderMap, params: &HashMap<String, String>) -> Response {
        let request = match self.validate_authorize(params) {
            Ok(request) => request,
            Err(message) => return error_page(StatusCode::BAD_REQUEST, message),
        };
        let form_id = param(params, "form_id").unwrap_or_default();
        let expires_at = param(params, "csrf_expires").and_then(|v| v.parse::<u64>().ok());
        let csrf_expires_at = match (
            self.csrf_nonce(headers),
            expires_at,
            param(params, "csrf_token"),
        ) {
            (Some(nonce), Some(expires_at), Some(token))
                if now() < expires_at
                    && ct_eq(
                        &self.csrf_token(&nonce, form_id, expires_at, &request),
                        token,
                    ) =>
            {
                expires_at
            }
            _ => return expired_form_page(),
        };

        // One lock from the limit check to the result, so that parallel requests can neither
        // submit a form twice nor get extra guesses.
        let mut state = self.state();
        let activity = state.consent.entry(request.client_id.clone()).or_default();
        if activity.spent_forms.iter().any(|(id, _)| id == form_id) {
            return expired_form_page();
        }
        let wait =
            throttled(&mut activity.failures, MAX_SECRET_FAILURES)
                .or((activity.spent_forms.len() >= MAX_SPENT_FORMS).then_some(RATE_WINDOW));
        if let Some(seconds) = wait {
            // The form is not spent, so that the owner can submit it again later.
            return too_many_page(seconds);
        }
        activity
            .spent_forms
            .push((form_id.to_string(), csrf_expires_at));

        let secret = match read_owner_secret(&self.state_dir) {
            Ok(secret) => secret,
            Err(e) => {
                warn!(error = %e, "oauth: cannot read the owner secret");
                return error_page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The server cannot read its owner secret. See its log.",
                );
            }
        };
        let given = param(params, "owner_secret").unwrap_or_default().trim();
        if !ct_eq(&sha256_hex(given), &sha256_hex(&secret)) {
            activity.failures.push(now());
            drop(state);
            warn!("oauth: consent refused because the owner secret was wrong");
            return self.consent_page(headers, &request, Some("The owner secret is wrong."));
        }
        activity.failures.clear();
        if state.codes.len() >= MAX_CODES {
            return too_many_page(CODE_TTL);
        }
        // The client must not expire between this approval and the redemption of its code.
        let client_id = &request.client_id;
        if let Some(client) = state
            .pending_clients
            .iter_mut()
            .find(|c| c.id == *client_id)
        {
            client.expires_at = now() + PENDING_CLIENT_TTL;
        }

        let code = random_hex::<32>();
        let mut target = Url::parse(&request.redirect_uri).expect("checked at registration");
        {
            let mut query = target.query_pairs_mut();
            query.append_pair("code", &code);
            if !request.state.is_empty() {
                query.append_pair("state", &request.state);
            }
            query.append_pair("iss", &self.public_url);
        }
        state.codes.push(Code {
            sha256: sha256_hex(&code),
            request,
            owner_binding: owner_binding(&secret),
            expires_at: now() + CODE_TTL,
            spent: false,
            session_id: None,
        });
        drop(state);
        // Not a 3xx: browsers apply `form-action 'self'` to the redirects of a form post, so the
        // strict CSP would block the way back to the app.
        let target = escape_html(target.as_str());
        html_page(
            StatusCode::OK,
            "Access allowed",
            &format!("<meta http-equiv=\"refresh\" content=\"0;url={target}\">"),
            &format!("<h1>Access allowed</h1>\n<p>Going back to the app. <a id=\"continue\" href=\"{target}\">Continue</a></p>"),
        )
    }

    // --- token endpoint ---

    fn token(&self, params: &HashMap<String, String>) -> Result<Value, OAuthError> {
        let client_id = param(params, "client_id")
            .ok_or(bad_request("invalid_request", "client_id is missing"))?;
        match param(params, "grant_type") {
            Some("authorization_code") => self.redeem_code(client_id, params),
            Some("refresh_token") => self.refresh(client_id, params),
            _ => Err(bad_request(
                "unsupported_grant_type",
                "grant_type must be authorization_code or refresh_token",
            )),
        }
    }

    fn redeem_code(
        &self,
        client_id: &str,
        params: &HashMap<String, String>,
    ) -> Result<Value, OAuthError> {
        let (Some(code), Some(redirect_uri), Some(verifier)) = (
            param(params, "code"),
            param(params, "redirect_uri"),
            param(params, "code_verifier"),
        ) else {
            return Err(bad_request(
                "invalid_request",
                "code, redirect_uri and code_verifier are required",
            ));
        };
        let invalid = || bad_request("invalid_grant", "the authorization code is not valid");

        let mut state = self.state();
        let index = ct_find(&state.codes, |c| &c.sha256, &sha256_hex(code)).ok_or_else(invalid)?;
        let entry = &mut state.codes[index];
        if entry.spent {
            warn!("oauth: an authorization code was used twice; ending its session");
            if let Some(id) = entry.session_id.take() {
                self.end_session(&mut state, &id)?;
            }
            return Err(invalid());
        }
        // Spent by the first attempt, whether or not that attempt succeeds.
        entry.spent = true;

        let request = entry.request.clone();
        let binding = entry.owner_binding.clone();
        let expired = now() >= entry.expires_at;
        if !param(params, "resource").is_some_and(|r| self.resource_matches(r)) {
            return Err(bad_request(
                "invalid_target",
                "resource must name this MCP server",
            ));
        }
        // RFC 7636 section 4.1.
        let verifier_ok = (43..=128).contains(&verifier.len())
            && verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            && ct_eq(
                &BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
                &request.code_challenge,
            );
        // Rotating the owner secret also cancels the codes that it approved.
        let binding_ok = self
            .current_binding()
            .is_some_and(|current| ct_eq(&current, &binding));
        if expired
            || !verifier_ok
            || !binding_ok
            || request.client_id != client_id
            || request.redirect_uri != redirect_uri
        {
            return Err(invalid());
        }

        let mut grants = state.grants.clone();
        // The first code that a client redeems makes it a durable client.
        if let Some(client) = state.pending_clients.iter().find(|c| c.id == client_id) {
            if grants.clients.len() >= MAX_CLIENTS {
                remove_oldest_client(&mut grants);
            }
            grants.clients.push(client.clone());
        }
        if grants.sessions.len() >= MAX_SESSIONS {
            if let Some(oldest) =
                (0..grants.sessions.len()).min_by_key(|i| grants.sessions[*i].refresh_expires_at)
            {
                grants.sessions.remove(oldest);
            }
        }
        let mut session = Session {
            id: random_hex::<16>(),
            client_id: client_id.to_string(),
            resource: self.resource.clone(),
            owner_binding: binding,
            access_sha256: String::new(),
            access_expires_at: 0,
            refresh_sha256: String::new(),
            refresh_expires_at: 0,
        };
        let response = issue_tokens(&mut session);
        let session_id = session.id.clone();
        grants.sessions.push(session);
        extend_client(&mut grants, client_id)?;
        self.save(&grants)?;
        state.grants = grants;
        state.pending_clients.retain(|c| c.id != client_id);
        state.codes[index].session_id = Some(session_id);
        Ok(response)
    }

    fn refresh(
        &self,
        client_id: &str,
        params: &HashMap<String, String>,
    ) -> Result<Value, OAuthError> {
        let token = param(params, "refresh_token")
            .ok_or(bad_request("invalid_request", "refresh_token is missing"))?;
        if param(params, "resource").is_some_and(|r| !self.resource_matches(r)) {
            return Err(bad_request(
                "invalid_target",
                "resource must name this MCP server",
            ));
        }
        if param(params, "scope").is_some_and(|s| s.split(' ').any(|s| s != SCOPE)) {
            return Err(bad_request("invalid_scope", "unknown scope"));
        }
        let invalid = || bad_request("invalid_grant", "the refresh token is not valid");
        let binding = self.current_binding().ok_or_else(invalid)?;
        let session_id = token.split_once('.').ok_or_else(invalid)?.0;

        let mut state = self.state();
        let index = ct_find(&state.grants.sessions, |s| &s.id, session_id).ok_or_else(invalid)?;
        let session = &state.grants.sessions[index];
        if !ct_eq(&session.refresh_sha256, &sha256_hex(token)) {
            // Only a holder of an earlier refresh token knows this session's id.
            warn!("oauth: an old refresh token was used again; ending its session");
            self.end_session(&mut state, session_id)?;
            return Err(invalid());
        }
        if session.client_id != client_id || !ct_eq(&session.owner_binding, &binding) {
            return Err(invalid());
        }
        let mut grants = state.grants.clone();
        let response = issue_tokens(&mut grants.sessions[index]);
        extend_client(&mut grants, client_id)?;
        self.save(&grants)?;
        state.grants = grants;
        Ok(response)
    }

    /// RFC 7009. Ends the session of a current access or refresh token. Every other token gets the
    /// same `200`, also one that belongs to another client, so the answer says nothing about it.
    fn revoke(&self, params: &HashMap<String, String>) -> Result<(), OAuthError> {
        let token =
            param(params, "token").ok_or(bad_request("invalid_request", "token is missing"))?;
        let digest = sha256_hex(token);
        let mut state = self.state();
        let sessions = &state.grants.sessions;
        let found = ct_find(sessions, |s| &s.refresh_sha256, &digest).or(ct_find(
            sessions,
            |s| &s.access_sha256,
            &digest,
        ));
        let Some(session) = found.map(|index| &sessions[index]) else {
            return Ok(());
        };
        if param(params, "client_id").is_some_and(|id| id != session.client_id) {
            return Ok(());
        }
        let id = session.id.clone();
        self.end_session(&mut state, &id)
    }
}

/// Put a new token pair into `session`, which ends the previous pair, and return the response.
fn issue_tokens(session: &mut Session) -> Value {
    let access = random_hex::<32>();
    let refresh = format!("{}.{}", session.id, random_hex::<32>());
    session.access_sha256 = sha256_hex(&access);
    session.access_expires_at = now() + ACCESS_TTL;
    session.refresh_sha256 = sha256_hex(&refresh);
    session.refresh_expires_at = now() + REFRESH_TTL;
    json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL,
        "refresh_token": refresh,
        "scope": SCOPE,
    })
}

fn extend_client(grants: &mut Grants, client_id: &str) -> Result<(), OAuthError> {
    let client = grants
        .clients
        .iter_mut()
        .find(|c| c.id == client_id)
        .ok_or(OAuthError(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "the client is not registered",
        ))?;
    client.expires_at = now() + CLIENT_TTL;
    Ok(())
}

fn remove_oldest_client(grants: &mut Grants) {
    let oldest = (0..grants.clients.len()).min_by_key(|i| grants.clients[*i].expires_at);
    if let Some(index) = oldest {
        let client = grants.clients.remove(index);
        grants.sessions.retain(|s| s.client_id != client.id);
    }
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

const STYLE: &str = "\
:root{color-scheme:light dark}\
body{font:1rem/1.5 system-ui,sans-serif;max-width:32rem;margin:0 auto;padding:1.5rem 1rem}\
h1{font-size:1.375rem;line-height:1.25}\
dl{border:1px solid GrayText;border-radius:.5rem;padding:.75rem 1rem}\
dt{font-size:.875rem}dd{margin:0 0 .5rem;overflow-wrap:anywhere}\
label{display:block;font-weight:600;margin-top:1.5rem}\
input[type=password],button{box-sizing:border-box;width:100%;min-height:3rem;font:inherit;\
border-radius:.5rem;padding:.5rem .75rem}\
input[type=password]{border:1px solid GrayText;margin-top:.25rem}\
button{border:0;background:#1d4ed8;color:#fff;font-weight:600;cursor:pointer}\
:focus-visible{outline:3px solid #60a5fa;outline-offset:2px}\
#hint{font-size:.875rem;margin:.5rem 0 1rem}\
#continue{display:inline-block;padding:.75rem 0}\
.error{border-left:4px solid #dc2626;padding:.5rem .75rem;font-weight:600}";

/// `head` and `body` must already be escaped.
fn html_page(status: StatusCode, title: &str, head: &str, body: &str) -> Response {
    let style_hash = BASE64_STANDARD.encode(Sha256::digest(STYLE.as_bytes()));
    let csp = format!(
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; \
         style-src 'sha256-{style_hash}'"
    );
    let html = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <title>{title}</title>\n{head}\n<style>{STYLE}</style>\n</head>\n\
         <body>\n<main>\n{body}\n</main>\n</body>\n</html>\n"
    );
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (header::CONTENT_SECURITY_POLICY, csp),
        ],
        html,
    )
        .into_response()
}

fn error_page(status: StatusCode, message: &str) -> Response {
    let body = format!(
        "<h1>Cannot connect the app</h1>\n<p>{}</p>",
        escape_html(message)
    );
    html_page(status, "Cannot connect the app", "", &body)
}

fn expired_form_page() -> Response {
    error_page(
        StatusCode::FORBIDDEN,
        "This form expired, was already sent, or did not come from this page. Start again from the app, with cookies allowed.",
    )
}

fn too_many_page(seconds: u64) -> Response {
    let message = format!("Too many attempts. Wait {seconds} seconds, then try again.");
    let page = error_page(StatusCode::TOO_MANY_REQUESTS, &message);
    with_retry_after(page, seconds)
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RouterState {
    app: Arc<AppState>,
    oauth: Arc<OAuthServer>,
}

/// Router for OAuth mode. `/webhook`, `/status` and `/health` are left out on purpose: this
/// router faces the internet, and those routes are for local use.
pub fn build_oauth_router(app: Arc<AppState>, oauth: Arc<OAuthServer>) -> Router {
    Router::new()
        .route("/mcp", any(handle_mcp))
        .route(
            "/.well-known/oauth-protected-resource",
            get(handle_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(handle_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(handle_server_metadata),
        )
        .route("/oauth/register", post(handle_register))
        .route(
            "/oauth/authorize",
            get(handle_authorize_form).post(handle_authorize),
        )
        .route("/oauth/token", post(handle_token))
        .route("/oauth/revoke", post(handle_revoke))
        .layer(axum::middleware::map_response(add_security_headers))
        .with_state(RouterState { app, oauth })
}

async fn add_security_headers(mut response: Response) -> Response {
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        // Not `no-referrer`: with that, browsers send `Origin: null` on the consent form.
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn handle_resource_metadata(State(state): State<RouterState>) -> Json<Value> {
    Json(json!({
        "resource": state.oauth.resource,
        "authorization_servers": [state.oauth.public_url],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
        "resource_name": "layr0 MCP",
    }))
}

async fn handle_server_metadata(State(state): State<RouterState>) -> Json<Value> {
    let issuer = &state.oauth.public_url;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "scopes_supported": [SCOPE],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

/// Check the origin and media type of an OAuth POST, then read its body.
async fn read_oauth_post(
    oauth: &OAuthServer,
    request: Request,
    media_type: &str,
) -> Result<axum::body::Bytes, OAuthError> {
    let headers = request.headers();
    if !oauth.origin_allowed(headers, &oauth.allowed_origins) {
        return Err(OAuthError(
            StatusCode::FORBIDDEN,
            "invalid_request",
            "this Origin is not allowed",
        ));
    }
    if !media_type_is(headers, media_type) {
        return Err(OAuthError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_request",
            "wrong Content-Type",
        ));
    }
    read_body(request.into_body(), MAX_OAUTH_BODY)
        .await
        .map_err(|status| {
            OAuthError(
                status,
                "invalid_request",
                "the body is too large or too slow",
            )
        })
}

const FORM: &str = "application/x-www-form-urlencoded";

async fn read_oauth_form(
    oauth: &OAuthServer,
    request: Request,
) -> Result<HashMap<String, String>, OAuthError> {
    let body = read_oauth_post(oauth, request, FORM).await?;
    parse_params(&body).map_err(|e| bad_request("invalid_request", e))
}

async fn handle_register(
    State(state): State<RouterState>,
    request: Request,
) -> Result<Response, OAuthError> {
    let body = read_oauth_post(&state.oauth, request, "application/json").await?;
    let metadata: Value = serde_json::from_slice(&body)
        .map_err(|_| bad_request("invalid_client_metadata", "the body is not valid JSON"))?;
    let client = state.oauth.register(&metadata)?;
    Ok((StatusCode::CREATED, Json(client)).into_response())
}

async fn handle_authorize_form(State(state): State<RouterState>, request: Request) -> Response {
    let query = request.uri().query().unwrap_or_default();
    let validated =
        parse_params(query.as_bytes()).and_then(|params| state.oauth.validate_authorize(&params));
    match validated {
        Ok(authorize) => state
            .oauth
            .consent_page(request.headers(), &authorize, None),
        Err(message) => error_page(StatusCode::BAD_REQUEST, message),
    }
}

async fn handle_authorize(State(state): State<RouterState>, request: Request) -> Response {
    let oauth = &state.oauth;
    // Only this server's own page may submit the form.
    if !oauth.origin_allowed(request.headers(), std::slice::from_ref(&oauth.public_url)) {
        return error_page(
            StatusCode::FORBIDDEN,
            "The form was sent from another site.",
        );
    }
    let headers = request.headers().clone();
    match read_oauth_form(oauth, request).await {
        Ok(params) => oauth.approve(&headers, &params),
        Err(error) => error_page(error.0, error.2),
    }
}

async fn handle_token(
    State(state): State<RouterState>,
    request: Request,
) -> Result<Json<Value>, OAuthError> {
    let params = read_oauth_form(&state.oauth, request).await?;
    state.oauth.token(&params).map(Json)
}

async fn handle_revoke(
    State(state): State<RouterState>,
    request: Request,
) -> Result<StatusCode, OAuthError> {
    let params = read_oauth_form(&state.oauth, request).await?;
    state.oauth.revoke(&params).map(|()| StatusCode::OK)
}

/// `/mcp` behind an access token. Gate order: Origin, token, method, body size, then the same
/// path that the static-token server uses. The body is read only after the token is accepted.
async fn handle_mcp(State(state): State<RouterState>, request: Request) -> Response {
    let oauth = &state.oauth;
    let (parts, body) = request.into_parts();
    let mut headers = parts.headers;
    if !oauth.origin_allowed(&headers, &oauth.allowed_origins) {
        telemetry::record_rejection(RejectionClass::Origin);
        return (StatusCode::FORBIDDEN, Json(forbidden_origin_body())).into_response();
    }
    let Some(client_id) = oauth.authenticate(&headers) else {
        telemetry::record_rejection(RejectionClass::Auth);
        let challenge = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            oauth.public_url
        );
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, challenge)],
            Json(unauthorized_body()),
        )
            .into_response();
    };
    if parts.method != Method::POST {
        return handle_mcp_method_not_allowed().await.into_response();
    }
    let body = match read_body(body, MAX_MCP_BODY).await {
        Ok(body) => body,
        Err(status) => {
            telemetry::record_rejection(RejectionClass::InvalidShape);
            let message = format!("invalid request: body is slow or exceeds {MAX_MCP_BODY} bytes");
            return (status, Json(invalid_request_error(message))).into_response();
        }
    };
    // After a 2025-03-26 `initialize`, common clients repeat the negotiated version in this
    // header. It agrees with a body that declares no version, so it is not the mismatch that the
    // shared header check looks for. If the body does declare one, that check compares the two.
    let mut versions = headers.get_all("mcp-protocol-version").iter();
    let legacy_header = versions
        .next()
        .is_some_and(|v| v == PROTOCOL_VERSION_LEGACY)
        && versions.next().is_none();
    if legacy_header && !declares_version(&body) {
        headers.remove("mcp-protocol-version");
    }
    // Idempotency keys are separate for each client.
    REQUEST_PRINCIPAL
        .scope(
            format!("oauth:{client_id}"),
            serve_authorized_mcp(state.app, headers, body, MAX_MCP_BODY),
        )
        .await
}

fn declares_version(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body).is_ok_and(|request| {
        request["params"]["_meta"]
            .get(META_PROTOCOL_VERSION)
            .is_some()
    })
}

#[cfg(test)]
mod tests;
