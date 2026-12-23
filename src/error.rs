use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),

    #[error("unauthorized")]
    Unauthorized,

    /// The device was signed out: its data should go too.
    #[error("device signed out")]
    DeviceRevoked,

    #[error("forbidden")]
    Forbidden,

    /// A request the caller can do something about, named by `reason`.
    #[error("refused: {reason}")]
    Refused { reason: &'static str },

    #[error("not found")]
    NotFound,

    #[error("conflict")]
    Conflict(serde_json::Value),

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("rate limit exceeded")]
    TooManyRequests { retry_after_secs: u64 },

    #[error("service unavailable")]
    ServiceUnavailable(String),

    #[error("internal server error")]
    Internal,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut retry_after: Option<u64> = None;
        let (status, code, message, details) = match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "bad_request", msg, None),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "authentication required".to_owned(),
                None,
            ),
            Self::DeviceRevoked => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "this device was signed out".to_owned(),
                Some(serde_json::json!({ "reason": "device_revoked" })),
            ),
            Self::Refused { reason } => (
                StatusCode::FORBIDDEN,
                "refused",
                "request refused".to_owned(),
                Some(serde_json::json!({ "reason": reason })),
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "access denied".to_owned(),
                None,
            ),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "resource not found".to_owned(),
                None,
            ),
            Self::Conflict(payload) => (
                StatusCode::CONFLICT,
                "conflict",
                "revision conflict".to_owned(),
                Some(payload),
            ),
            Self::PayloadTooLarge(msg) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                msg,
                None,
            ),
            Self::TooManyRequests { retry_after_secs } => {
                retry_after = Some(retry_after_secs.max(1));
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "too many requests".to_owned(),
                    Some(serde_json::json!({ "retry_after_secs": retry_after_secs.max(1) })),
                )
            }
            Self::ServiceUnavailable(msg) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                msg,
                None,
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal server error".to_owned(),
                None,
            ),
        };

        let body = ErrorEnvelope {
            error: ErrorBody {
                code,
                message: &message,
                details,
            },
        };
        let mut resp = (status, Json(body)).into_response();
        if let Some(secs) = retry_after
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}
