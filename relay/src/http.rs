//! Axum HTTP router and Wire v2 handlers for `layr0-relay`.
//!
//! Endpoints:
//! - `GET /health` — unauthenticated health probe
//! - `POST /v2/send` — RFC 9421 ML-DSA-65 authenticated opaque message enqueue
//! - `GET /v2/messages` — RFC 9421 ML-DSA-65 authenticated recipient inbox poll (byte-capped,
//!   rate-limited, and concurrency-bounded per DID)
//! - `POST /v2/messages/{id}/ack` — RFC 9421 ML-DSA-65 authenticated recipient message ACK
//!   (rate-limited per DID)

use std::collections::HashSet;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{to_bytes, Body};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use hyper::body::{Body as HyperBody, Frame, SizeHint};
use layr0_sdk::webvh::ParsedWebvhDid;
use serde::{Deserialize, Serialize};

use crate::auth::authenticate_request;
use crate::config::{RelayConfig, MAX_ACK_BATCH_SIZE, MAX_DID_LEN, MAX_MESSAGES_PAGE_LIMIT};
use crate::did_resolver::DidResolver;
use crate::error::RelayError;
use crate::rate_limit::{ConcurrentPollLimiter, PollPermit, SenderRateLimiter};
use crate::store::{NewMessage, RelayStore, StorageLimits, StoredMessage};

/// Headroom above `max_payload_bytes` for JSON envelope framing on `POST /v2/send`.
const SEND_JSON_OVERHEAD_BYTES: usize = 16 * 1024;

/// Maximum body accepted on `GET /v2/messages` and `POST /v2/messages/{id}/ack`.
const CONTROL_BODY_LIMIT_BYTES: usize = 4 * 1024;

/// Maximum JSON body accepted on `POST /v2/messages/ack-batch` (up to 100 message IDs).
const ACK_BATCH_BODY_LIMIT_BYTES: usize = 16 * 1024;

/// Shared application state for HTTP handlers.
#[derive(Clone, Debug)]
pub struct AppState {
    pub config: Arc<RelayConfig>,
    pub store: RelayStore,
    pub did_resolver: DidResolver,
    pub send_rate_limiter: SenderRateLimiter,
    pub read_rate_limiter: SenderRateLimiter,
    pub ack_rate_limiter: SenderRateLimiter,
    pub poll_limiter: ConcurrentPollLimiter,
}

/// Build the Axum [`Router`] for `layr0-relay`.
pub fn build_router(state: AppState) -> Router {
    let hard_body_cap = state
        .config
        .max_payload_bytes
        .saturating_add(SEND_JSON_OVERHEAD_BYTES * 2);

    Router::new()
        .route("/health", get(handle_health))
        .route("/v2/send", post(handle_send))
        .route("/v2/messages", get(handle_list_messages))
        .route("/v2/messages/ack-batch", post(handle_ack_batch))
        .route("/v2/messages/{id}/ack", post(handle_ack_message))
        .layer(DefaultBodyLimit::max(hard_body_cap))
        .with_state(state)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

async fn handle_health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "layr0-relay",
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendRequest {
    from: String,
    to: String,
    payload: String,
    #[serde(rename = "type", default = "default_msg_type")]
    msg_type: String,
    #[serde(default)]
    receiver_index: Option<u32>,
    #[serde(default)]
    setup_mac: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    session_ticket: Option<String>,
}

fn default_msg_type() -> String {
    "message".to_string()
}

#[derive(Serialize)]
struct SendResponseBody {
    ok: bool,
    id: i64,
    message_id: String,
    created_at: u64,
    expires_at: u64,
}

async fn read_body_bounded_with_timeout(
    body: Body,
    limit: usize,
    timeout: std::time::Duration,
    limit_err_msg: String,
) -> Result<Bytes, RelayError> {
    match tokio::time::timeout(timeout, to_bytes(body, limit)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(RelayError::PayloadTooLarge(limit_err_msg)),
        Err(_) => Err(RelayError::RequestTimeout),
    }
}

async fn handle_send(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<SendResponseBody>, RelayError> {
    let max_http_body = state
        .config
        .max_payload_bytes
        .saturating_add(SEND_JSON_OVERHEAD_BYTES);
    let raw_body = read_body_bounded_with_timeout(
        body,
        max_http_body,
        state.config.http_body_timeout,
        format!(
            "request body exceeds maximum allowed size ({} bytes payload limit)",
            state.config.max_payload_bytes
        ),
    )
    .await?;

    let caller = authenticate_request(
        &method,
        &uri,
        &headers,
        &raw_body,
        &state.config,
        &state.did_resolver,
        &state.store,
    )
    .await?;

    // Enforce per-sender sliding-window rate limit AFTER caller authentication (P2-9).
    let now = state.config.clock.now_unix_secs();
    state.send_rate_limiter.check_and_record(&caller.did, now)?;

    let req: SendRequest = serde_json::from_slice(&raw_body)
        .map_err(|e| RelayError::BadRequest(format!("invalid JSON body: {e}")))?;

    if req.from.len() > MAX_DID_LEN {
        return Err(RelayError::BadRequest(
            "body 'from' DID exceeds maximum allowed length".to_string(),
        ));
    }
    if req.from != caller.did {
        return Err(RelayError::Forbidden(
            "body 'from' DID does not match authenticated caller DID".to_string(),
        ));
    }

    if req.payload.len() > state.config.max_payload_bytes {
        return Err(RelayError::PayloadTooLarge(format!(
            "payload length {} exceeds max_payload_bytes {}",
            req.payload.len(),
            state.config.max_payload_bytes
        )));
    }

    validate_msg_type(&req.msg_type)?;
    if let Some(ref mac) = req.setup_mac {
        if mac.len() > 256 {
            return Err(RelayError::BadRequest(
                "setup_mac exceeds 256 bytes".to_string(),
            ));
        }
    }

    // Validate recipient DID length + syntax and enforce allowlist BEFORE any network fetch (R2-P2-E, P2-7).
    if req.to.len() > MAX_DID_LEN {
        return Err(RelayError::BadRequest(
            "recipient did:webvh exceeds maximum allowed length".to_string(),
        ));
    }
    ParsedWebvhDid::parse(&req.to)
        .map_err(|_| RelayError::BadRequest("invalid recipient did:webvh".to_string()))?;
    if !state.config.is_did_allowed(&req.to) {
        return Err(RelayError::Forbidden(
            "recipient DID is not permitted by relay allowlist".to_string(),
        ));
    }

    let recipient_resolved = state.did_resolver.resolve_without_caching(&req.to).await?;
    if recipient_resolved.identity.deactivated {
        return Err(RelayError::Forbidden(
            "recipient did:webvh is deactivated".to_string(),
        ));
    }
    if !recipient_resolved.from_cache {
        state
            .did_resolver
            .cache_insert(Arc::clone(&recipient_resolved.identity));
    }

    let now = state.config.clock.now_unix_secs();
    let expires_at = now.saturating_add(state.config.message_ttl_secs);
    let limits = StorageLimits {
        max_inbox_depth: state.config.max_inbox_depth,
        max_total_messages: state.config.max_total_messages,
        max_total_bytes: state.config.max_total_bytes,
        max_sender_bytes: state.config.max_sender_bytes,
    };

    let receipt = state
        .store
        .enqueue_message(
            NewMessage {
                recipient_did: req.to.clone(),
                sender_did: caller.did.clone(),
                msg_type: req.msg_type,
                payload: req.payload,
                receiver_index: req.receiver_index,
                setup_mac: req.setup_mac,
                created_at: now,
                expires_at,
            },
            limits,
            now,
        )
        .await?;

    tracing::info!(
        method = "POST",
        path = "/v2/send",
        sender = %caller.did,
        recipient = %req.to,
        message_id = receipt.id,
        "enqueued opaque envelope"
    );

    Ok(Json(SendResponseBody {
        ok: true,
        id: receipt.id,
        message_id: receipt.id.to_string(),
        created_at: receipt.created_at,
        expires_at: receipt.expires_at,
    }))
}

#[derive(Deserialize)]
struct ListMessagesQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    did: Option<String>,
    #[serde(default)]
    after_id: Option<i64>,
    #[serde(rename = "type", default)]
    msg_type: Option<String>,
}

#[derive(Serialize)]
struct ListMessagesResponse {
    messages: Vec<StoredMessage>,
    count: usize,
    has_more: bool,
}

/// Response body wrapper that holds a [`PollPermit`] until Hyper finishes writing
/// the response chunks over TCP (or closes a stalled connection via `TimeoutIo`),
/// preventing a single DID from stacking unbounded unread poll responses in RAM (R2-P1-B).
struct PermitChunkBody {
    bytes: Bytes,
    offset: usize,
    _permit: PollPermit,
}

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

impl HyperBody for PermitChunkBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.offset >= self.bytes.len() {
            return Poll::Ready(None);
        }
        let end = (self.offset + STREAM_CHUNK_BYTES).min(self.bytes.len());
        let slice = self.bytes.slice(self.offset..end);
        self.offset = end;
        Poll::Ready(Some(Ok(Frame::data(slice))))
    }

    fn is_end_stream(&self) -> bool {
        self.offset >= self.bytes.len()
    }

    fn size_hint(&self) -> SizeHint {
        let remaining = self.bytes.len().saturating_sub(self.offset) as u64;
        SizeHint::with_exact(remaining)
    }
}

async fn handle_list_messages(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<ListMessagesQuery>,
    body: Body,
) -> Result<Response, RelayError> {
    let raw_body = read_body_bounded_with_timeout(
        body,
        CONTROL_BODY_LIMIT_BYTES,
        state.config.http_body_timeout,
        "GET body exceeds limit".to_string(),
    )
    .await?;

    let caller = authenticate_request(
        &method,
        &uri,
        &headers,
        &raw_body,
        &state.config,
        &state.did_resolver,
        &state.store,
    )
    .await?;

    // Enforce per-DID read/ACK rate limit (R2-P2-E) and concurrent in-flight poll cap (R2-P1-B).
    let now = state.config.clock.now_unix_secs();
    state.read_rate_limiter.check_and_record(&caller.did, now)?;
    let poll_permit = state.poll_limiter.try_acquire(&caller.did)?;

    if let Some(ref requested_did) = query.did {
        if requested_did.len() > MAX_DID_LEN {
            return Err(RelayError::BadRequest(
                "query 'did' exceeds maximum allowed length".to_string(),
            ));
        }
        if requested_did != &caller.did {
            return Err(RelayError::Forbidden(
                "query 'did' does not match authenticated caller DID".to_string(),
            ));
        }
    }

    let limit = match query.limit {
        Some(0) => {
            return Err(RelayError::BadRequest(
                "query 'limit' must be at least 1".to_string(),
            ))
        }
        Some(n) => n.min(MAX_MESSAGES_PAGE_LIMIT),
        None => MAX_MESSAGES_PAGE_LIMIT,
    };

    let after_id = match query.after_id {
        Some(n) if n < 0 => {
            return Err(RelayError::BadRequest(
                "query 'after_id' must be a non-negative integer".to_string(),
            ))
        }
        other => other,
    };

    if let Some(ref filter_type) = query.msg_type {
        validate_msg_type(filter_type)?;
    }

    let (messages, has_more) = state
        .store
        .list_messages_filtered(
            caller.did.clone(),
            limit,
            state.config.max_messages_page_bytes,
            now,
            after_id,
            query.msg_type.clone(),
        )
        .await?;
    let count = messages.len();

    tracing::info!(
        method = "GET",
        path = "/v2/messages",
        recipient = %caller.did,
        count,
        has_more,
        "listed inbox messages"
    );

    let json_bytes = serde_json::to_vec(&ListMessagesResponse {
        messages,
        count,
        has_more,
    })
    .map_err(|e| RelayError::Internal(format!("serialize messages response: {e}")))?;

    let body = Body::new(PermitChunkBody {
        bytes: Bytes::from(json_bytes),
        offset: 0,
        _permit: poll_permit,
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .map_err(|e| RelayError::Internal(format!("build messages response: {e}")))
}

#[derive(Serialize)]
struct AckResponse {
    ok: bool,
    id: i64,
}

async fn handle_ack_message(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<AckResponse>, RelayError> {
    let raw_body = read_body_bounded_with_timeout(
        body,
        CONTROL_BODY_LIMIT_BYTES,
        state.config.http_body_timeout,
        "ACK body exceeds limit".to_string(),
    )
    .await?;

    let caller = authenticate_request(
        &method,
        &uri,
        &headers,
        &raw_body,
        &state.config,
        &state.did_resolver,
        &state.store,
    )
    .await?;

    // Enforce dedicated per-DID ACK rate limit (decoupled from read_rate_limiter).
    let now = state.config.clock.now_unix_secs();
    state.ack_rate_limiter.check_and_record(&caller.did, now)?;

    let id: i64 = raw_id.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
        RelayError::BadRequest("message id must be a positive integer".to_string())
    })?;

    let deleted = state.store.ack_message(caller.did.clone(), id, now).await?;

    if !deleted {
        return Err(RelayError::NotFound);
    }

    tracing::info!(
        method = "POST",
        path = "/v2/messages/{id}/ack",
        recipient = %caller.did,
        message_id = id,
        "acked inbox message"
    );

    Ok(Json(AckResponse { ok: true, id }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckBatchRequest {
    ids: Vec<String>,
}

#[derive(Serialize)]
struct AckBatchResponse {
    ok: bool,
    acked: usize,
}

async fn handle_ack_batch(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<AckBatchResponse>, RelayError> {
    let raw_body = read_body_bounded_with_timeout(
        body,
        ACK_BATCH_BODY_LIMIT_BYTES,
        state.config.http_body_timeout,
        "ack-batch body exceeds limit".to_string(),
    )
    .await?;

    let caller = authenticate_request(
        &method,
        &uri,
        &headers,
        &raw_body,
        &state.config,
        &state.did_resolver,
        &state.store,
    )
    .await?;

    // One batch ACK (up to 100 IDs) consumes 1 token from the dedicated ack_rate_limiter,
    // leaving GET /v2/messages read_rate_limiter completely untouched.
    let now = state.config.clock.now_unix_secs();
    state.ack_rate_limiter.check_and_record(&caller.did, now)?;

    let req: AckBatchRequest = serde_json::from_slice(&raw_body)
        .map_err(|e| RelayError::BadRequest(format!("invalid JSON body: {e}")))?;

    if req.ids.is_empty() || req.ids.len() > MAX_ACK_BATCH_SIZE {
        return Err(RelayError::BadRequest(format!(
            "ids must contain between 1 and {MAX_ACK_BATCH_SIZE} positive integer message IDs"
        )));
    }

    let mut seen = HashSet::with_capacity(req.ids.len());
    let mut parsed_ids = Vec::with_capacity(req.ids.len());
    for raw in &req.ids {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RelayError::BadRequest(
                "each message id must be a positive integer string".to_string(),
            ));
        }
        let id: i64 = raw.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
            RelayError::BadRequest("each message id must be a positive integer".to_string())
        })?;
        if seen.insert(id) {
            parsed_ids.push(id);
        }
    }

    let acked = state
        .store
        .ack_messages_batch(caller.did.clone(), parsed_ids, now)
        .await?;

    tracing::info!(
        method = "POST",
        path = "/v2/messages/ack-batch",
        recipient = %caller.did,
        acked,
        "batch-acked inbox messages"
    );

    Ok(Json(AckBatchResponse { ok: true, acked }))
}

fn validate_msg_type(msg_type: &str) -> Result<(), RelayError> {
    if msg_type.is_empty()
        || msg_type.len() > 64
        || !msg_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(RelayError::BadRequest(
            "invalid message 'type' field".to_string(),
        ));
    }
    Ok(())
}
