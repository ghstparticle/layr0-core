//! Typed error definitions and HTTP response mapping for `layr0-relay`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

/// Structured relay error with fail-closed HTTP status code mapping.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found")]
    NotFound,

    #[error("request timeout")]
    RequestTimeout,

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("too many requests")]
    TooManyRequests,

    #[error("inbox full")]
    InboxFull,

    #[error("sender storage quota exceeded")]
    SenderStorageQuotaExceeded,

    #[error("relay storage capacity exceeded")]
    StorageLimitExceeded,

    #[error("did resolution failed: {0}")]
    DidResolutionUnavailable(String),

    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("internal server error")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    message: String,
}

impl RelayError {
    /// Return the HTTP status code and machine-readable error code for this error.
    pub fn status_and_code(&self) -> (StatusCode, &'static str, String) {
        match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "bad_request", msg.clone()),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "unauthorized", msg.clone()),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", msg.clone()),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "message not found".to_string(),
            ),
            Self::RequestTimeout => (
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
                "request timed out".to_string(),
            ),
            Self::PayloadTooLarge(msg) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                msg.clone(),
            ),
            Self::TooManyRequests => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "rate or concurrency limit exceeded".to_string(),
            ),
            Self::InboxFull => (
                StatusCode::INSUFFICIENT_STORAGE,
                "inbox_full",
                "recipient inbox depth limit reached".to_string(),
            ),
            Self::SenderStorageQuotaExceeded => (
                StatusCode::INSUFFICIENT_STORAGE,
                "sender_quota_exceeded",
                "sender live storage quota reached".to_string(),
            ),
            Self::StorageLimitExceeded => (
                StatusCode::INSUFFICIENT_STORAGE,
                "storage_limit_exceeded",
                "relay global storage limit reached".to_string(),
            ),
            Self::DidResolutionUnavailable(msg) => (
                StatusCode::BAD_GATEWAY,
                "did_resolution_failed",
                msg.clone(),
            ),
            Self::ServiceUnavailable(msg) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                msg.clone(),
            ),
            Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal relay error".to_string(),
            ),
        }
    }
}

impl IntoResponse for RelayError {
    fn into_response(self) -> Response {
        if let Self::Internal(ref detail) = self {
            tracing::error!(error = %detail, "relay internal error");
        }
        let (status, code, message) = self.status_and_code();
        (
            status,
            Json(ErrorBody {
                error: code,
                message,
            }),
        )
            .into_response()
    }
}
