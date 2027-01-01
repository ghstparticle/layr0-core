//! `layr0 proxy` — Authenticated RFC 9421 outbound HTTP signing forward proxy (U14 / R14 / R19).
//!
//! Security & framing invariants:
//! - **Per-session 256-bit `Proxy-Authorization` token:** Every TCP request (both HTTP and
//!   `CONNECT`) MUST present `Proxy-Authorization: Bearer <token>` or
//!   `Proxy-Authorization: Basic base64("layr0:<token>")` (verified in constant time).
//!   Missing/invalid credentials fail closed with `407 Proxy Authentication Required`
//!   BEFORE contacting `layr0 agent` or dialing upstream!
//! - **Absolute-form URI required:** Non-`CONNECT` requests MUST use absolute-form
//!   (`http://...` or `https://...`); origin-form + `Host:` is rejected with `400 Bad Request`
//!   to prevent DNS rebinding.
//! - **Bounded header & body I/O:** Request-line + headers are read strictly within
//!   `MAX_PROXY_HEADER_BYTES` (no unbounded `read_line`), upstream response bodies are
//!   streamed within `MAX_PROXY_BODY_BYTES`, and upstream HTTP calls enforce 30s timeouts.
//! - **Strict framing:** Any `Transfer-Encoding` header is rejected (`501 Not Implemented`);
//!   invalid or duplicate `Content-Length` headers are rejected (`400 Bad Request`).
//! - **RFC 9110 §7.6.1 hop-by-hop stripping:** Strips `proxy-authorization`, `proxy-connection`,
//!   `connection`, `keep-alive`, `te`, `trailers`, `transfer-encoding`, `upgrade`, every header
//!   named in `Connection:`, and `x-layr0-upstream-scheme` before forwarding.
//! - **Zero private keys in proxy:** Calls `AgentOp::SignHttpRequest` on `layr0 agent`
//!   (`allowed_http_hosts` in `policy.toml` is default-deny).
//! - **`CONNECT` tunnels pass through unsigned** via bidirectional TCP forwarding (no TLS MITM).
//!   To sign requests targeting HTTPS upstreams, pass `--upgrade-https` (or send
//!   `X-Layr0-Upstream-Scheme: https`) on plain `http://` proxy requests.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::prelude::*;
use rand::RngCore;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

use crate::agent::ops::{AgentOp, AgentResponse};
use crate::agent::socket::AgentClient;

/// Maximum request/response body buffered by the forward proxy (8 MiB).
const MAX_PROXY_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Maximum HTTP request-line + header block size (64 KiB).
const MAX_PROXY_HEADER_BYTES: usize = 64 * 1024;
/// Upstream connect and total request timeout.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

/// Minimum length for a pre-configured `Proxy-Authorization` token (64 ASCII token
/// chars = >= 256 bits for hex or >= 384 bits for base64url; Round-2 P2-3).
pub const MIN_PROXY_TOKEN_LEN: usize = 64;

/// Validate a caller-supplied `Proxy-Authorization` token meets minimum entropy &
/// safe header token syntax (rejects short tokens, whitespace, and colons).
pub fn validate_proxy_token(token: &str) -> Result<(), String> {
    if token.len() < MIN_PROXY_TOKEN_LEN {
        return Err(format!(
            "proxy auth_token must be at least {MIN_PROXY_TOKEN_LEN} characters (>= 256 bits of entropy; prefer omitting --auth-token or exporting LAYR0_PROXY_AUTH_TOKEN)"
        ));
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(
            "proxy auth_token must contain only URL-safe ASCII token characters [A-Za-z0-9._~-]"
                .to_string(),
        );
    }
    Ok(())
}

/// Generate a fresh random 256-bit hex proxy auth token.
pub fn generate_proxy_token() -> Zeroizing<String> {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    Zeroizing::new(hex::encode(raw))
}

#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub client: AgentClient,
    /// Optional override upgrading plain `http://` proxy requests to `https://` upstream.
    pub upgrade_to_https: bool,
    /// Optional `Signature-Agent` JWKS URL attached to signed requests.
    pub signature_agent_url: Option<String>,
    /// Optional pre-configured `Proxy-Authorization` token; when `None`, a random
    /// 256-bit token is generated per proxy session.
    pub auth_token: Option<String>,
}

/// Handle to a running RFC 9421 forward proxy.
pub struct ProxyHandle {
    pub listen_addr: SocketAddr,
    auth_token: Zeroizing<String>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    /// Return the session `Proxy-Authorization` secret token.
    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    /// Format an `HTTP_PROXY`-compatible URL (`http://layr0:<token>@<listen_addr>`).
    pub fn proxy_url(&self) -> String {
        format!(
            "http://layr0:{}@{}",
            self.auth_token.as_str(),
            self.listen_addr
        )
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
        let _ = self.task.await;
    }
}

/// Bind and spawn the authenticated RFC 9421 HTTP forward proxy.
pub async fn spawn_proxy(config: ProxyConfig) -> Result<ProxyHandle, String> {
    let auth_token = match &config.auth_token {
        Some(t) => {
            validate_proxy_token(t)?;
            Zeroizing::new(t.clone())
        }
        None => generate_proxy_token(),
    };

    layr0_sdk::install_pq_tls_provider();
    let listener = TcpListener::bind(&config.listen_addr)
        .await
        .map_err(|e| format!("proxy bind {}: {e}", config.listen_addr))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("proxy local_addr: {e}"))?;

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(UPSTREAM_TIMEOUT)
        .timeout(UPSTREAM_TIMEOUT)
        .build()
        .map_err(|e| format!("build proxy reqwest client: {e}"))?;

    let shared = Arc::new(ProxyState {
        config,
        auth_token: auth_token.clone(),
        http_client,
    });
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, _peer)) => {
                            let state = Arc::clone(&shared);
                            tokio::spawn(async move {
                                if let Err(e) = handle_proxy_connection(stream, state).await {
                                    tracing::debug!(error = %e, "proxy connection error");
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "proxy accept error");
                        }
                    }
                }
            }
        }
    });

    Ok(ProxyHandle {
        listen_addr,
        auth_token,
        shutdown_tx,
        task,
    })
}

struct ProxyState {
    config: ProxyConfig,
    auth_token: Zeroizing<String>,
    http_client: reqwest::Client,
}

/// Constant-time check for `Proxy-Authorization: Bearer <token>` or
/// `Proxy-Authorization: Basic base64("layr0:<token>")`.
fn verify_proxy_authorization(header_val: Option<&str>, expected_token: &str) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let trimmed = raw.trim();
    if let Some(bearer) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    {
        return constant_time_str_eq(bearer.trim(), expected_token);
    }
    if let Some(basic_b64) = trimmed
        .strip_prefix("Basic ")
        .or_else(|| trimmed.strip_prefix("basic "))
    {
        let Ok(decoded) = BASE64_STANDARD.decode(basic_b64.trim()) else {
            return false;
        };
        let Ok(creds) = std::str::from_utf8(&decoded) else {
            return false;
        };
        let Some((user, pass)) = creds.split_once(':') else {
            return false;
        };
        return constant_time_str_eq(user, "layr0") && constant_time_str_eq(pass, expected_token);
    }
    false
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

/// Read one CRLF/LF-delimited line strictly bounded by `remaining` bytes (never unbounded).
async fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    remaining: &mut usize,
) -> Result<Option<String>, BoundedReadError> {
    if *remaining == 0 {
        return Err(BoundedReadError::TooLarge);
    }
    let cap = *remaining + 1;
    let mut line = String::new();
    let n = {
        let mut limited = reader.take(cap as u64);
        limited
            .read_line(&mut line)
            .await
            .map_err(|e| BoundedReadError::Io(e.to_string()))?
    };
    if n == 0 {
        return Ok(None);
    }
    if n > *remaining || (!line.ends_with('\n') && n == cap) {
        return Err(BoundedReadError::TooLarge);
    }
    *remaining -= n;
    Ok(Some(line))
}

enum BoundedReadError {
    TooLarge,
    Io(String),
}

async fn handle_proxy_connection(stream: TcpStream, state: Arc<ProxyState>) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    let mut remaining_header_budget = MAX_PROXY_HEADER_BYTES;

    let request_line = match read_bounded_line(&mut reader, &mut remaining_header_budget).await {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(BoundedReadError::TooLarge) => {
            let mut s = reader.into_inner();
            let _ = write_error_response(
                &mut s,
                431,
                "Request Header Fields Too Large",
                "request line exceeds header budget",
            )
            .await;
            return Ok(());
        }
        Err(BoundedReadError::Io(e)) => return Err(format!("read request line: {e}")),
    };

    let parts: Vec<&str> = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace()
        .collect();
    if parts.len() != 3 {
        let mut s = reader.into_inner();
        let _ = write_error_response(&mut s, 400, "Bad Request", "malformed request line").await;
        return Ok(());
    }
    let method = parts[0].to_string();
    let raw_target = parts[1].to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut proxy_auth: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut header_upgrade_https = false;
    let mut connection_hop_headers: HashSet<String> = HashSet::new();

    loop {
        let line = match read_bounded_line(&mut reader, &mut remaining_header_budget).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(BoundedReadError::TooLarge) => {
                let mut s = reader.into_inner();
                let _ = write_error_response(
                    &mut s,
                    431,
                    "Request Header Fields Too Large",
                    "headers exceed 64 KiB limit",
                )
                .await;
                return Ok(());
            }
            Err(BoundedReadError::Io(e)) => return Err(format!("read header line: {e}")),
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            let mut s = reader.into_inner();
            let _ = write_error_response(&mut s, 400, "Bad Request", "malformed header line").await;
            return Ok(());
        };
        let key = k.trim().to_string();
        let val = v.trim().to_string();
        let key_lower = key.to_ascii_lowercase();

        match key_lower.as_str() {
            "proxy-authorization" => {
                proxy_auth = Some(val.clone());
            }
            "transfer-encoding" => {
                has_transfer_encoding = true;
            }
            "content-length" => {
                let Ok(parsed) = val.parse::<usize>() else {
                    let mut s = reader.into_inner();
                    let _ = write_error_response(
                        &mut s,
                        400,
                        "Bad Request",
                        "invalid Content-Length header",
                    )
                    .await;
                    return Ok(());
                };
                if content_length.is_some() {
                    let mut s = reader.into_inner();
                    let _ = write_error_response(
                        &mut s,
                        400,
                        "Bad Request",
                        "duplicate Content-Length header rejected",
                    )
                    .await;
                    return Ok(());
                }
                content_length = Some(parsed);
            }
            "connection" | "proxy-connection" => {
                for token in val.split(',') {
                    let t = token.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        connection_hop_headers.insert(t);
                    }
                }
            }
            "x-layr0-upstream-scheme" if val.eq_ignore_ascii_case("https") => {
                header_upgrade_https = true;
            }
            _ => {}
        }

        headers.push((key, val));
    }

    // 1. Authenticate caller BEFORE calling `layr0 agent` OR dialing `CONNECT` (P1 #4)!
    if !verify_proxy_authorization(proxy_auth.as_deref(), &state.auth_token) {
        let mut s = reader.into_inner();
        let _ = write_proxy_auth_required(&mut s).await;
        return Ok(());
    }

    // 2. CONNECT tunnels pass through unsigned (documented per U14 — no TLS MITM).
    if method.eq_ignore_ascii_case("CONNECT") {
        let mut client_stream = reader.into_inner();
        let mut upstream =
            match tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect(&raw_target)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    let _ = write_error_response(
                        &mut client_stream,
                        502,
                        "Bad Gateway",
                        &format!("CONNECT to {raw_target} failed: {e}"),
                    )
                    .await;
                    return Ok(());
                }
                Err(_) => {
                    let _ = write_error_response(
                        &mut client_stream,
                        504,
                        "Gateway Timeout",
                        &format!("CONNECT to {raw_target} timed out"),
                    )
                    .await;
                    return Ok(());
                }
            };
        client_stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| format!("write CONNECT 200: {e}"))?;
        let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
        return Ok(());
    }

    // 3. Reject Transfer-Encoding (never drop chunked body and sign empty body).
    if has_transfer_encoding {
        let mut s = reader.into_inner();
        let _ = write_error_response(
            &mut s,
            501,
            "Not Implemented",
            "Transfer-Encoding is not supported; send a fixed Content-Length",
        )
        .await;
        return Ok(());
    }

    // 4. Require absolute-form URI on non-CONNECT requests (reject origin-form + Host:).
    if !(raw_target.starts_with("http://") || raw_target.starts_with("https://")) {
        let mut s = reader.into_inner();
        let _ = write_error_response(
            &mut s,
            400,
            "Bad Request",
            "forward proxy requires absolute-form request URI (http:// or https://)",
        )
        .await;
        return Ok(());
    }
    let Ok(parsed_target) = reqwest::Url::parse(&raw_target) else {
        let mut s = reader.into_inner();
        let _ = write_error_response(&mut s, 400, "Bad Request", "invalid absolute-form URI").await;
        return Ok(());
    };
    if parsed_target.host_str().is_none() {
        let mut s = reader.into_inner();
        let _ = write_error_response(&mut s, 400, "Bad Request", "request URI missing host").await;
        return Ok(());
    }

    let body_len = content_length.unwrap_or(0);
    if body_len > MAX_PROXY_BODY_BYTES {
        let mut s = reader.into_inner();
        let _ = write_error_response(
            &mut s,
            413,
            "Payload Too Large",
            "body exceeds 8 MiB proxy limit",
        )
        .await;
        return Ok(());
    }

    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("read body: {e}"))?;
    }
    let mut client_stream = reader.into_inner();

    let mut target_uri = raw_target;
    if (state.config.upgrade_to_https || header_upgrade_https) && target_uri.starts_with("http://")
    {
        target_uri = format!("https://{}", &target_uri["http://".len()..]);
    }

    // 5. Ask `layr0 agent` to sign the outbound request per RFC 9421 (no keys in proxy!).
    let sign_op = AgentOp::SignHttpRequest {
        method: method.clone(),
        target_uri: target_uri.clone(),
        body: body.clone(),
        ttl_secs: None,
        signature_agent_url: state.config.signature_agent_url.clone(),
    };
    let signed = match state.config.client.call(&sign_op).await {
        Ok(AgentResponse::SignedHttpRequest {
            did,
            session_id,
            content_digest,
            date,
            signature_input,
            signature,
            signature_agent,
            ..
        }) => (
            did,
            session_id,
            content_digest,
            date,
            signature_input,
            signature,
            signature_agent,
        ),
        Ok(AgentResponse::Error { code, message }) => {
            let _ = write_error_response(
                &mut client_stream,
                403,
                "Forbidden",
                &format!("agent signing refused ({code}): {message}"),
            )
            .await;
            return Ok(());
        }
        Ok(other) => {
            let _ = write_error_response(
                &mut client_stream,
                502,
                "Bad Gateway",
                &format!("unexpected daemon response: {other:?}"),
            )
            .await;
            return Ok(());
        }
        Err(e) => {
            let _ = write_error_response(
                &mut client_stream,
                502,
                "Bad Gateway",
                &format!("agent socket error: {e}"),
            )
            .await;
            return Ok(());
        }
    };

    let req_method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|e| format!("invalid HTTP method: {e}"))?;
    if signed.0.trim().is_empty() || signed.1.trim().is_empty() {
        let _ = write_error_response(
            &mut client_stream,
            502,
            "Bad Gateway",
            "daemon SignedHttpRequest response missing did or session_id",
        )
        .await;
        return Ok(());
    }
    let mut builder = state.http_client.request(req_method, &target_uri);

    for (k, v) in &headers {
        let kl = k.to_ascii_lowercase();
        // Strip full RFC 9110 §7.6.1 hop-by-hop headers, Connection-listed headers,
        // proxy control headers, caller-supplied DID/session headers (preventing
        // spoofing or taint-washing), and RFC 9421 signature headers replaced by the daemon.
        if is_stripped_request_header(&kl, &connection_hop_headers) {
            continue;
        }
        builder = builder.header(k, v);
    }

    builder = builder
        .header("layr0-did", &signed.0)
        .header("layr0-session", &signed.1)
        .header("x-layr0-did", &signed.0)
        .header("content-digest", &signed.2)
        .header("date", &signed.3)
        .header("signature-input", &signed.4)
        .header("signature", &signed.5);
    if let Some(ref agent_url) = signed.6 {
        builder = builder.header("signature-agent", agent_url);
    }
    if !body.is_empty() {
        builder = builder.body(body);
    }

    let mut upstream_resp = match builder.send().await {
        Ok(r) => r,
        Err(e) => {
            let _ = write_error_response(
                &mut client_stream,
                502,
                "Bad Gateway",
                &format!("upstream request failed: {e}"),
            )
            .await;
            return Ok(());
        }
    };

    // Bound upstream response body size strictly to `MAX_PROXY_BODY_BYTES`.
    if upstream_resp
        .content_length()
        .is_some_and(|l| l > MAX_PROXY_BODY_BYTES as u64)
    {
        let _ = write_error_response(
            &mut client_stream,
            502,
            "Bad Gateway",
            "upstream response exceeds 8 MiB proxy limit",
        )
        .await;
        return Ok(());
    }
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let mut resp_body = Vec::new();
    while let Some(chunk) = upstream_resp
        .chunk()
        .await
        .map_err(|e| format!("read upstream response chunk: {e}"))?
    {
        if chunk.len() > MAX_PROXY_BODY_BYTES.saturating_sub(resp_body.len()) {
            let _ = write_error_response(
                &mut client_stream,
                502,
                "Bad Gateway",
                "upstream response exceeds 8 MiB proxy limit",
            )
            .await;
            return Ok(());
        }
        resp_body.extend_from_slice(&chunk);
    }

    let reason = status.canonical_reason().unwrap_or("OK");
    let mut head = format!("HTTP/1.1 {} {reason}\r\n", status.as_u16());
    for (k, v) in resp_headers.iter() {
        let name = k.as_str().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "transfer-encoding"
                | "content-length"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailers"
                | "upgrade"
        ) {
            continue;
        }
        if let Ok(val) = v.to_str() {
            head.push_str(&format!("{}: {val}\r\n", k.as_str()));
        }
    }
    head.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        resp_body.len()
    ));

    client_stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("write response head: {e}"))?;
    client_stream
        .write_all(&resp_body)
        .await
        .map_err(|e| format!("write response body: {e}"))?;
    client_stream
        .flush()
        .await
        .map_err(|e| format!("flush response: {e}"))?;

    Ok(())
}

fn is_stripped_request_header(kl: &str, connection_hop_headers: &HashSet<String>) -> bool {
    matches!(
        kl,
        "host"
            | "proxy-authorization"
            | "proxy-connection"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "content-digest"
            | "date"
            | "signature-input"
            | "signature"
            | "signature-agent"
            | "layr0-did"
            | "layr0-session"
            | "x-layr0-did"
            | "x-proofnet-did"
            | "x-layr0-upstream-scheme"
    ) || connection_hop_headers.contains(kl)
}

async fn write_proxy_auth_required(stream: &mut TcpStream) -> std::io::Result<()> {
    let body = "Proxy-Authorization required (Bearer <token> or Basic layr0:<token>)";
    let resp = format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\n\
         proxy-authenticate: Basic realm=\"layr0-proxy\"\r\n\
         content-type: text/plain\r\n\
         content-length: {}\r\n\
         connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

async fn write_error_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}
