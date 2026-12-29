//! SSRF-hardened, RFC 9421 `sig2`-authenticated WebSocket `/v2/inbox` push client for
//! `layr0 agent`.
//!
//! Connects to `wss://<relay_host>/v2/inbox?did=<encoded_did>` (or `ws://` strictly on
//! loopback when `--allow-insecure-local-relay` is set) using:
//! - DNS-pinned, SSRF-validated direct TCP dial (no proxy, no redirects, no DNS rebinding)
//! - Strict TLS 1.3 with `aws-lc-rs` (`X25519MLKEM768` preferred) and WebPKI roots
//! - Pure ML-DSA-65 RFC 9421 `sig2` upgrade headers signed inside [`CustodyIdentity`]
//! - Periodic `layr0-ws-reauth-v2` challenge/response re-authentication signed inside custody
//! - Bounded frame/message sizes (512 KiB max) and calm RFC 6455 Ping/Pong keepalive
//!
//! Security model (zero-trust wake hints):
//! - Inbound WebSocket `message` / `notify` frames are treated STRICTLY as unauthenticated
//!   wake hints that trigger the daemon's existing verified HTTP drain pipeline (`GET /v2/messages`
//!   + Wire v2 / `sealed_pq_v1` crypto verification + replay protection + HTTP ACK).
//! - Payload contents on WebSocket push frames are NEVER trusted or decrypted directly, and
//!   WebSocket `ack` frames are NEVER sent (preserving `sealed_pq_v1` restart durability).

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::{watch, RwLock};
use tokio_tungstenite::tungstenite::http::Request as WsRequest;
use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::Connector;

use layr0_sdk::httpsig::{HEADER_LAYR0_DID, HTTPSIG_MAX_REQUEST_TTL_SECS};

use crate::agent::relay_http::{validate_and_resolve_relay_target, RelayClientError};
use crate::custody::CustodyIdentity;

/// Default interval between background HTTP safety-net reconciliation polls while WS is healthy.
pub const DEFAULT_RELAY_WS_RECONCILE_SECS: u64 = 120;

/// Maximum configurable background HTTP reconciliation interval while WS is healthy (1 hour).
pub const MAX_RELAY_WS_RECONCILE_SECS: u64 = 3600;

/// Default initial reconnect backoff when WebSocket upgrade fails or drops.
pub const DEFAULT_RELAY_WS_RECONNECT_INITIAL: Duration = Duration::from_secs(5);

/// Default maximum reconnect backoff (5 minutes) when WebSocket is unavailable.
pub const DEFAULT_RELAY_WS_RECONNECT_MAX: Duration = Duration::from_secs(300);

/// Default RFC 6455 Ping keepalive interval (well inside Cloudflare's ~100s proxy idle timeout;
/// protocol-level Ping/Pong is answered by the edge without waking hibernated Durable Objects).
pub const DEFAULT_RELAY_WS_PING_INTERVAL: Duration = Duration::from_secs(45);

/// Maximum inbound WebSocket frame/message size accepted by the daemon (512 KiB).
const MAX_WS_MESSAGE_BYTES: usize = 512 * 1024;

/// Maximum time allowed for TCP dial + TLS/WebSocket upgrade handshake.
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum time allowed for sending a single outbound WS control or re-auth frame.
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time allowed for sending a clean close frame during shutdown or relay switch.
const WS_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum time allowed for the relay to reply to an RFC 6455 Ping with a Pong before
/// treating the socket as half-open and failing over to HTTP polling.
const WS_PONG_TIMEOUT: Duration = Duration::from_secs(15);

/// Token-bucket bounds for `auth_challenge` ML-DSA-65 signing per WebSocket session.
/// Managed `relay.layr0.dev` challenges once every 5 minutes; allowing a small burst of 4
/// refilling at 1 per 15s supports normal re-auth and multi-challenge tests while stopping
/// a hostile relay from triggering unbounded ML-DSA-65 signing CPU work.
const WS_REAUTH_BURST_TOKENS: u32 = 4;
const WS_REAUTH_REFILL_INTERVAL: Duration = Duration::from_secs(15);

/// Bounded exponential backoff with ±25% jitter for WebSocket reconnect attempts.
#[derive(Clone, Copy, Debug)]
pub(super) struct WsReconnectBackoff {
    initial: Duration,
    max: Duration,
    current: Duration,
}

impl WsReconnectBackoff {
    pub(super) fn new(initial: Duration, max: Duration) -> Self {
        let initial = initial.max(Duration::from_millis(50));
        let max = max.max(initial);
        Self {
            initial,
            max,
            current: initial,
        }
    }

    pub(super) fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.current = self.current.saturating_mul(2).min(self.max);
        let base_ms = delay.as_millis() as f64;
        let jitter = (rand::random::<f64>() - 0.5) * 0.5 * base_ms; // ±25%
        let ms = (base_ms + jitter).max(50.0) as u64;
        Duration::from_millis(ms)
    }

    pub(super) fn reset(&mut self) {
        self.current = self.initial;
    }

    /// Minimum healthy session duration required before a clean close resets reconnect backoff
    /// (prevents a tight reconnect loop if a server immediately accepts and closes sockets).
    pub(super) fn min_healthy_reset_duration(&self) -> Duration {
        self.initial.saturating_mul(2).min(Duration::from_secs(10))
    }
}

/// Percent-encode a string identically to JavaScript `encodeURIComponent` so `did:webvh`
/// identifiers (including percent-encoded local ports like `127.0.0.1%3A8080`) round-trip
/// losslessly through `URL.searchParams.get("did")` on Cloudflare Workers and Axum `Query`.
pub(super) fn encode_uri_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Build a strict TLS 1.3 `rustls::ClientConfig` backed by `aws-lc-rs` (with `X25519MLKEM768`
/// preferred) and `webpki-roots` for strict WebPKI certificate validation.
fn pq_tls13_webpki_client_config() -> Arc<rustls::ClientConfig> {
    layr0_sdk::install_pq_tls_provider();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("aws-lc-rs supports TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// Server → Client JSON frames on `/v2/inbox` (matches `relay.layr0.dev` `InboxDO` and
/// forward-compatible payload-free wake frames).
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RelayWsServerFrame {
    Connected {
        #[serde(default)]
        pending_count: u64,
    },
    /// Push frame for a stored message. Payload/sender fields are intentionally ignored so
    /// untrusted WS frames can never bypass the verified HTTP/crypto drain pipeline.
    /// `id` accepts arbitrary JSON (integer, string, or absent) so non-integer IDs never
    /// fail deserialization and drop a wake hint.
    Message {
        #[serde(default)]
        id: Option<serde_json::Value>,
    },
    /// Forward-compatible lightweight wake hint.
    #[serde(alias = "push", alias = "wake", alias = "inbox_updated")]
    Notify,
    BatchComplete {
        #[serde(default)]
        count: u64,
        #[serde(default)]
        remaining: u64,
    },
    AuthChallenge {
        nonce: String,
    },
    Error {
        #[serde(default)]
        message: String,
    },
}

/// Client → Server re-authentication frame matching `InboxDO::handleWsAuth` (`layr0-ws-reauth-v2`).
#[derive(Debug, Serialize)]
struct RelayWsAuthResponse<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    did: &'a str,
    timestamp: &'a str,
    nonce: &'a str,
    signature: &'a str,
    signature_version: &'static str,
}

/// Outcome of a single WebSocket session attempt.
#[derive(Debug)]
pub(super) enum WsSessionOutcome {
    /// Daemon shutdown requested.
    Shutdown,
    /// Configured relay URL changed (`AgentOp::ConnectRelay`); reconnect immediately.
    RelayChanged,
    /// Server closed the WebSocket cleanly (`1000` / `1001` or clean EOF).
    CleanClose { elapsed: Duration },
    /// Upgrade failed (including HTTP 404/405/426/429/5xx) or session dropped with error/close code.
    /// `elapsed` is `Some(duration)` when the error occurred AFTER the 101 handshake succeeded
    /// (allowing reconnect backoff to reset after long-lived healthy sessions), and `None` when
    /// the upgrade handshake itself failed.
    Error {
        reason: String,
        elapsed: Option<Duration>,
    },
}

/// Simple token bucket limiting `auth_challenge` ML-DSA-65 signatures per WS session.
struct ReauthRateLimiter {
    tokens: u32,
    max_tokens: u32,
    refill_interval: Duration,
    last_refill: Instant,
}

impl ReauthRateLimiter {
    fn new(max_tokens: u32, refill_interval: Duration) -> Self {
        Self {
            tokens: max_tokens,
            max_tokens,
            refill_interval,
            last_refill: Instant::now(),
        }
    }

    fn try_consume(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill);
        let gained = (elapsed.as_nanos() / self.refill_interval.as_nanos().max(1)) as u32;
        if gained > 0 {
            self.tokens = self.tokens.saturating_add(gained).min(self.max_tokens);
            self.last_refill += self.refill_interval.saturating_mul(gained);
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// Callbacks bridging WebSocket lifecycle/push events back into `AgentDaemon`.
pub(super) trait WsSessionHooks: Send + Sync {
    fn on_connected(&self, relay_url: &str);
    fn on_connected_empty(&self, relay_url: &str);
    fn on_push_wake(&self);
}

fn sanitize_ws_log(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for ch in raw.chars() {
        if out.len() >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Run a single SSRF-validated, RFC 9421 `sig2`-authenticated WebSocket session against
/// `<relay_origin>/v2/inbox?did=<encoded_did>`.
pub(super) async fn run_ws_session<H: WsSessionHooks>(
    relay_origin: &str,
    allow_insecure_local_relay: bool,
    ping_interval: Duration,
    identity: &RwLock<CustodyIdentity>,
    hooks: &H,
    shutdown: &mut watch::Receiver<bool>,
    relay_gen: &mut watch::Receiver<u64>,
) -> WsSessionOutcome {
    // 1. SSRF-validate and DNS-pin on every connect attempt.
    let target =
        match validate_and_resolve_relay_target(relay_origin, allow_insecure_local_relay).await {
            Ok(t) => t,
            Err(e) => {
                return WsSessionOutcome::Error {
                    reason: format!("relay WS target validation failed: {e}"),
                    elapsed: None,
                };
            }
        };
    let addrs = match target.connect_addrs() {
        Ok(a) => a,
        Err(e) => {
            return WsSessionOutcome::Error {
                reason: format!("relay WS address resolution failed: {e}"),
                elapsed: None,
            };
        }
    };

    // 2. Build RFC 9421 `sig2` signed upgrade request for GET /v2/inbox?did=<encoded_did>.
    let created = Utc::now().timestamp().max(0) as u64;
    let nonce = uuid::Uuid::new_v4().to_string();
    let (did, path_and_query, sig_headers) = {
        let id = identity.read().await;
        let did = id.did().to_string();
        let path_and_query = format!("/v2/inbox?did={}", encode_uri_component(&did));
        let http_target_uri = format!("{}{}", target.origin, path_and_query);
        let sig = match id.sign_relay_http_request(
            "GET",
            &http_target_uri,
            &[],
            created,
            HTTPSIG_MAX_REQUEST_TTL_SECS,
            &nonce,
        ) {
            Ok(s) => s,
            Err(e) => {
                return WsSessionOutcome::Error {
                    reason: format!("RFC 9421 sig2 signing failed: {e}"),
                    elapsed: None,
                };
            }
        };
        (did, path_and_query, sig)
    };

    let ws_origin = if target.is_https {
        target.origin.replacen("https://", "wss://", 1)
    } else {
        target.origin.replacen("http://", "ws://", 1)
    };
    let ws_url = format!("{ws_origin}{path_and_query}");
    let host_header = target
        .origin
        .strip_prefix("https://")
        .or_else(|| target.origin.strip_prefix("http://"))
        .unwrap_or(&target.host);

    let request = match WsRequest::builder()
        .uri(&ws_url)
        .header("Host", host_header)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Version", "13")
        .header(HEADER_LAYR0_DID, &did)
        .header("content-digest", &sig_headers.content_digest)
        .header("date", &sig_headers.date)
        .header("signature-input", &sig_headers.signature_input)
        .header("signature", &sig_headers.signature)
        .body(())
    {
        Ok(req) => req,
        Err(e) => {
            return WsSessionOutcome::Error {
                reason: format!("build WS upgrade request: {e}"),
                elapsed: None,
            };
        }
    };

    // 3. Direct TCP dial to SSRF-validated, DNS-pinned addresses (no proxy, no DNS rebinding).
    let connect_fut = async {
        let tcp = TcpStream::connect(&addrs[..])
            .await
            .map_err(|e| RelayClientError::Transport(format!("TCP connect failed: {e}")))?;
        let _ = tcp.set_nodelay(true);

        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WS_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_WS_MESSAGE_BYTES));
        let connector = if target.is_https {
            Connector::Rustls(pq_tls13_webpki_client_config())
        } else {
            Connector::Plain
        };
        tokio_tungstenite::client_async_tls_with_config(
            request,
            tcp,
            Some(ws_config),
            Some(connector),
        )
        .await
        .map_err(|e| match e {
            tokio_tungstenite::tungstenite::Error::Http(resp) => RelayClientError::HttpStatus {
                status: resp.status().as_u16(),
            },
            other => RelayClientError::Transport(format!("WS handshake failed: {other}")),
        })
    };

    let (ws_stream, _response) = tokio::select! {
        _ = shutdown.changed() => return WsSessionOutcome::Shutdown,
        res = relay_gen.changed() => {
            return if res.is_ok() {
                WsSessionOutcome::RelayChanged
            } else {
                WsSessionOutcome::Shutdown
            };
        }
        dial = tokio::time::timeout(WS_CONNECT_TIMEOUT, connect_fut) => {
            match dial {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    return WsSessionOutcome::Error {
                        reason: e.to_string(),
                        elapsed: None,
                    };
                }
                Err(_) => {
                    return WsSessionOutcome::Error {
                        reason: "WS connect timed out".to_string(),
                        elapsed: None,
                    };
                }
            }
        }
    };

    let connected_at = Instant::now();
    hooks.on_connected(&target.origin);
    tracing::info!(relay = %target.origin, "relay WebSocket /v2/inbox connected");

    let (mut ws_write, mut ws_read) = ws_stream.split();
    let effective_ping = ping_interval.max(Duration::from_millis(100));
    let effective_pong_timeout = WS_PONG_TIMEOUT.min(effective_ping);
    let mut keepalive = tokio::time::interval(effective_ping);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // skip immediate first tick
    let mut pong_deadline: Option<tokio::time::Instant> = None;
    let mut reauth_limiter =
        ReauthRateLimiter::new(WS_REAUTH_BURST_TOKENS, WS_REAUTH_REFILL_INTERVAL);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, ws_write.send(WsMessage::Close(None))).await;
                return WsSessionOutcome::Shutdown;
            }
            res = relay_gen.changed() => {
                let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, ws_write.send(WsMessage::Close(None))).await;
                return if res.is_ok() {
                    WsSessionOutcome::RelayChanged
                } else {
                    WsSessionOutcome::Shutdown
                };
            }
            _ = async {
                match pong_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                return WsSessionOutcome::Error {
                    reason: "WS keepalive pong timeout".to_string(),
                    elapsed: Some(connected_at.elapsed()),
                };
            }
            frame = ws_read.next() => {
                match frame {
                    Some(Ok(WsMessage::Text(text))) => {
                        match serde_json::from_str::<RelayWsServerFrame>(&text) {
                            Ok(RelayWsServerFrame::Connected { pending_count }) => {
                                tracing::debug!(
                                    relay = %target.origin,
                                    pending_count,
                                    "relay WS connected ack received"
                                );
                                if pending_count > 0 {
                                    hooks.on_push_wake();
                                } else {
                                    hooks.on_connected_empty(&target.origin);
                                }
                            }
                            Ok(RelayWsServerFrame::Message { id }) => {
                                tracing::debug!(
                                    relay = %target.origin,
                                    message_id = ?id,
                                    "relay WS push wake hint received"
                                );
                                hooks.on_push_wake();
                            }
                            Ok(RelayWsServerFrame::Notify) => {
                                tracing::debug!(
                                    relay = %target.origin,
                                    "relay WS notify wake hint received"
                                );
                                hooks.on_push_wake();
                            }
                            Ok(RelayWsServerFrame::BatchComplete { count, remaining }) => {
                                tracing::debug!(
                                    relay = %target.origin,
                                    count,
                                    remaining,
                                    "relay WS batch complete"
                                );
                            }
                            Ok(RelayWsServerFrame::AuthChallenge { nonce }) => {
                                if !reauth_limiter.try_consume(Instant::now()) {
                                    tracing::warn!(
                                        relay = %target.origin,
                                        "relay WS reauth challenge rate limit exceeded; closing session"
                                    );
                                    let _ = tokio::time::timeout(
                                        WS_CLOSE_TIMEOUT,
                                        ws_write.send(WsMessage::Close(None)),
                                    )
                                    .await;
                                    return WsSessionOutcome::Error {
                                        reason: "WS reauth challenge rate limit exceeded"
                                            .to_string(),
                                        elapsed: None,
                                    };
                                }
                                let ts_ms = Utc::now().timestamp_millis().max(0).to_string();
                                let signed = {
                                    let id = identity.read().await;
                                    id.sign_relay_ws_reauth(&nonce, &ts_ms)
                                        .map(|sig| (id.did().to_string(), sig))
                                };
                                let (auth_did, sig_b64) = match signed {
                                    Ok(pair) => pair,
                                    Err(e) => {
                                        tracing::warn!(
                                            relay = %target.origin,
                                            error = %e,
                                            "relay WS reauth challenge rejected by custody"
                                        );
                                        return WsSessionOutcome::Error {
                                            reason: format!("WS reauth signing rejected: {e}"),
                                            elapsed: None,
                                        };
                                    }
                                };
                                let resp = RelayWsAuthResponse {
                                    kind: "auth",
                                    did: &auth_did,
                                    timestamp: &ts_ms,
                                    nonce: &nonce,
                                    signature: &sig_b64,
                                    signature_version: "2",
                                };
                                let json_text = match serde_json::to_string(&resp) {
                                    Ok(j) => j,
                                    Err(e) => {
                                        return WsSessionOutcome::Error {
                                            reason: format!("serialize WS reauth response: {e}"),
                                            elapsed: Some(connected_at.elapsed()),
                                        };
                                    }
                                };
                                match tokio::time::timeout(
                                    WS_WRITE_TIMEOUT,
                                    ws_write.send(WsMessage::Text(json_text.into())),
                                )
                                .await
                                {
                                    Ok(Ok(())) => {
                                        tracing::debug!(
                                            relay = %target.origin,
                                            "relay WS reauth-v2 response sent"
                                        );
                                    }
                                    Ok(Err(e)) => {
                                        return WsSessionOutcome::Error {
                                            reason: format!("send WS reauth response failed: {e}"),
                                            elapsed: Some(connected_at.elapsed()),
                                        };
                                    }
                                    Err(_) => {
                                        return WsSessionOutcome::Error {
                                            reason: "send WS reauth response timed out".to_string(),
                                            elapsed: Some(connected_at.elapsed()),
                                        };
                                    }
                                }
                            }
                            Ok(RelayWsServerFrame::Error { message }) => {
                                tracing::warn!(
                                    relay = %target.origin,
                                    error_snippet = %sanitize_ws_log(&message, 160),
                                    "relay WS server reported error frame"
                                );
                            }
                            Err(_) => {
                                // Ignore unknown/malformed frames gracefully for forward
                                // compatibility without crashing or waking unnecessary polls.
                                tracing::debug!(
                                    relay = %target.origin,
                                    "ignoring unrecognized relay WS text frame"
                                );
                            }
                        }
                    }
                    Some(Ok(WsMessage::Ping(data))) => {
                        match tokio::time::timeout(
                            WS_WRITE_TIMEOUT,
                            ws_write.send(WsMessage::Pong(data)),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => {
                                return WsSessionOutcome::Error {
                                    reason: format!("WS pong write failed: {e}"),
                                    elapsed: Some(connected_at.elapsed()),
                                };
                            }
                            Err(_) => {
                                return WsSessionOutcome::Error {
                                    reason: "WS pong write timed out".to_string(),
                                    elapsed: Some(connected_at.elapsed()),
                                };
                            }
                        }
                    }
                    Some(Ok(WsMessage::Pong(_))) => {
                        pong_deadline = None;
                    }
                    Some(Ok(WsMessage::Close(frame))) => {
                        let elapsed = connected_at.elapsed();
                        let (code, is_clean) = match frame {
                            Some(ref f) => {
                                let clean = matches!(f.code, CloseCode::Normal | CloseCode::Away);
                                (Some(u16::from(f.code)), clean)
                            }
                            None => (None, true),
                        };
                        if is_clean {
                            tracing::info!(
                                relay = %target.origin,
                                close_code = ?code,
                                "relay WebSocket closed cleanly"
                            );
                            return WsSessionOutcome::CleanClose { elapsed };
                        }
                        tracing::warn!(
                            relay = %target.origin,
                            close_code = ?code,
                            "relay WebSocket closed with error code"
                        );
                        return WsSessionOutcome::Error {
                            reason: format!("WS closed with code {:?}", code),
                            elapsed: Some(elapsed),
                        };
                    }
                    Some(Ok(WsMessage::Binary(_))) | Some(Ok(WsMessage::Frame(_))) => {}
                    Some(Err(e)) => {
                        return WsSessionOutcome::Error {
                            reason: format!("WS read error: {e}"),
                            elapsed: Some(connected_at.elapsed()),
                        };
                    }
                    None => {
                        return WsSessionOutcome::CleanClose {
                            elapsed: connected_at.elapsed(),
                        };
                    }
                }
            }
            _ = keepalive.tick() => {
                if pong_deadline.is_some() {
                    return WsSessionOutcome::Error {
                        reason: "WS keepalive pong timeout".to_string(),
                        elapsed: Some(connected_at.elapsed()),
                    };
                }
                match tokio::time::timeout(
                    WS_WRITE_TIMEOUT,
                    ws_write.send(WsMessage::Ping(Vec::new().into())),
                )
                .await
                {
                    Ok(Ok(())) => {
                        pong_deadline = Some(tokio::time::Instant::now() + effective_pong_timeout);
                    }
                    Ok(Err(e)) => {
                        return WsSessionOutcome::Error {
                            reason: format!("WS keepalive ping failed: {e}"),
                            elapsed: Some(connected_at.elapsed()),
                        };
                    }
                    Err(_) => {
                        return WsSessionOutcome::Error {
                            reason: "WS keepalive ping timed out".to_string(),
                            elapsed: Some(connected_at.elapsed()),
                        };
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_uri_component_preserves_did_and_double_encodes_percent_ports() {
        assert_eq!(
            encode_uri_component("did:webvh:QmSCID:directory.layr0.dev:agents:alice"),
            "did%3Awebvh%3AQmSCID%3Adirectory.layr0.dev%3Aagents%3Aalice"
        );
        // Local test DIDs carry `%3A` for host:port; `%` MUST be encoded as `%25` so
        // server-side query decoding recovers the exact original DID string.
        assert_eq!(
            encode_uri_component("did:webvh:QmSCID:127.0.0.1%3A8787:agents:bob"),
            "did%3Awebvh%3AQmSCID%3A127.0.0.1%253A8787%3Aagents%3Abob"
        );
    }

    #[test]
    fn ws_reconnect_backoff_grows_exponentially_and_resets() {
        let mut backoff = WsReconnectBackoff::new(
            DEFAULT_RELAY_WS_RECONNECT_INITIAL,
            DEFAULT_RELAY_WS_RECONNECT_MAX,
        );
        // Expected base progression: 5s, 10s, 20s, 40s, 80s, 160s, 300s, 300s (±25% jitter).
        let expected_bases_ms = [
            5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000,
        ];
        for base in expected_bases_ms {
            let d = backoff.next_delay().as_millis() as u64;
            let lo = (base * 3) / 4;
            let hi = (base * 5) / 4;
            assert!(
                (lo..=hi).contains(&d),
                "expected delay within [{lo}, {hi}]ms for base {base}ms, got {d}ms"
            );
        }
        backoff.reset();
        let after_reset = backoff.next_delay().as_millis() as u64;
        assert!(
            (3_750..=6_250).contains(&after_reset),
            "expected reset delay within [3750, 6250]ms, got {after_reset}ms"
        );
    }

    #[test]
    fn server_frames_parse_live_inbox_do_protocol_and_ignore_untrusted_payload() {
        let connected: RelayWsServerFrame =
            serde_json::from_str(r#"{"type":"connected","pending_count":3}"#).unwrap();
        assert!(matches!(
            connected,
            RelayWsServerFrame::Connected { pending_count: 3 }
        ));

        let msg: RelayWsServerFrame = serde_json::from_str(
            r#"{"type":"message","id":42,"from":"did:webvh:x:y:agents:a","payload":"AAAA","msg_type":"message","receiver_index":null,"setup_mac":null,"ts":"2026-12-29T00:00:00Z"}"#,
        )
        .unwrap();
        assert!(matches!(
            msg,
            RelayWsServerFrame::Message { id: Some(v) } if v == serde_json::json!(42)
        ));

        // String or missing IDs must also parse cleanly and never drop a wake hint.
        let str_id: RelayWsServerFrame =
            serde_json::from_str(r#"{"type":"message","id":"msg-abc-123"}"#).unwrap();
        assert!(matches!(
            str_id,
            RelayWsServerFrame::Message { id: Some(v) } if v == serde_json::json!("msg-abc-123")
        ));
        let no_id: RelayWsServerFrame = serde_json::from_str(r#"{"type":"message"}"#).unwrap();
        assert!(matches!(no_id, RelayWsServerFrame::Message { id: None }));

        let challenge: RelayWsServerFrame =
            serde_json::from_str(r#"{"type":"auth_challenge","nonce":"abc123=="}"#).unwrap();
        assert!(matches!(
            challenge,
            RelayWsServerFrame::AuthChallenge { nonce } if nonce == "abc123=="
        ));

        let batch: RelayWsServerFrame =
            serde_json::from_str(r#"{"type":"batch_complete","count":5,"remaining":0}"#).unwrap();
        assert!(matches!(
            batch,
            RelayWsServerFrame::BatchComplete {
                count: 5,
                remaining: 0
            }
        ));

        for wake_type in ["notify", "push", "wake", "inbox_updated"] {
            let f: RelayWsServerFrame =
                serde_json::from_str(&format!(r#"{{"type":"{wake_type}"}}"#)).unwrap();
            assert!(matches!(f, RelayWsServerFrame::Notify));
        }
    }

    #[test]
    fn pq_tls13_client_config_constructs_with_tls13_and_webpki_roots() {
        let _cfg = pq_tls13_webpki_client_config();
    }

    #[test]
    fn reauth_rate_limiter_enforces_burst_and_refills() {
        let mut limiter = ReauthRateLimiter::new(4, Duration::from_secs(15));
        let t0 = limiter.last_refill;
        for _ in 0..4 {
            assert!(limiter.try_consume(t0));
        }
        assert!(
            !limiter.try_consume(t0),
            "5th immediate challenge must be rejected"
        );
        assert!(
            !limiter.try_consume(t0 + Duration::from_secs(14)),
            "must not refill before refill_interval"
        );
        assert!(
            limiter.try_consume(t0 + Duration::from_secs(15)),
            "1 token must refill at refill_interval"
        );
        assert!(
            !limiter.try_consume(t0 + Duration::from_secs(15)),
            "only 1 token should have refilled"
        );
    }
}
