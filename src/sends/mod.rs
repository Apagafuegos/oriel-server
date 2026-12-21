//! Ephemeral end-to-end encrypted Send storage and atomic access/purge semantics (Task 4.2).
//!
//! A *Send* is an ephemeral, end-to-end encrypted payload that a vault owner
//! shares through an unguessable `share_token`. The server only ever stores a
//! SHA-256 *hash* of the token, so a database leak cannot be replayed against
//! the access endpoint. Access is atomic: the row is deleted in the same
//! transaction that consumes the final allowed access or observes expiry, so a
//! Send can never be read more times than its owner permitted.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{db::DbError, error::ApiError};

pub mod postgres;
pub mod sqlite;

pub use postgres::PostgresSendRepo;
pub use sqlite::SqliteSendRepo;

/// Payload shape of a Send: an inline text envelope or a blob reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SendKind {
    /// Inline text secret carried entirely in `envelope`.
    Text,
    /// File secret whose ciphertext lives in blob storage.
    File,
}

impl SendKind {
    /// Storage representation, matching the `kind` CHECK constraint.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::File => "file",
        }
    }

    /// Parses a stored `kind` value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "text" => Some(Self::Text),
            "file" => Some(Self::File),
            _ => None,
        }
    }
}

/// Request to create an ephemeral Send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSend {
    /// Server-assigned (or caller-supplied) Send id.
    pub id: Uuid,
    /// Vault owner who created the Send.
    pub owner_id: Uuid,
    /// Plaintext share token; only its hash is persisted.
    pub share_token: String,
    /// Whether the payload is inline text or a file blob.
    pub kind: SendKind,
    /// End-to-end encrypted payload.
    pub envelope: Vec<u8>,
    /// Blob key for `SendKind::File`.
    pub blob_key: Option<String>,
    /// Optional client-derived password verifier (never the password itself).
    pub password_verifier: Option<Vec<u8>>,
    /// Optional cap on the number of successful accesses.
    pub max_access_count: Option<i32>,
    /// Expiry timestamp in unix epoch milliseconds.
    pub expires_at: i64,
    /// Creation timestamp in unix epoch milliseconds.
    pub now_ms: i64,
}

/// Result of a successful access to a Send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendPayload {
    /// Send id.
    pub id: Uuid,
    /// Whether the payload is inline text or a file blob.
    pub kind: SendKind,
    /// End-to-end encrypted payload.
    pub envelope: Vec<u8>,
    /// Blob key for `SendKind::File`.
    pub blob_key: Option<String>,
    /// Number of successful accesses, including this one.
    pub access_count: i32,
    /// Configured cap on successful accesses.
    pub max_access_count: Option<i32>,
    /// Expiry timestamp in unix epoch milliseconds.
    pub expires_at: i64,
    /// True when this access consumed the Send and it was hard-purged.
    pub purged_after_access: bool,
}

/// Errors returned by the Send repository.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// No Send exists for the presented token (or it expired and was purged).
    #[error("send not found")]
    NotFound,

    /// The optional client password verifier did not match.
    #[error("unauthorized")]
    Unauthorized,

    /// The request was malformed or violated a Send invariant.
    #[error("{0}")]
    InvalidInput(String),

    /// Underlying database failure.
    #[error(transparent)]
    Db(#[from] crate::db::DbError),
}

/// Maps a raw `sqlx` error into a [`SendError`].
fn map_sqlx(err: sqlx::Error) -> SendError {
    SendError::Db(DbError::Sqlx(err))
}

/// Builds a decode [`SendError`] for malformed stored values.
fn decode_error(message: &str) -> SendError {
    let source: Box<dyn std::error::Error + Send + Sync> = message.to_owned().into();
    SendError::Db(DbError::Sqlx(sqlx::Error::Decode(source)))
}

/// Validates creation invariants shared by every backend.
fn validate_create(send: &CreateSend) -> Result<(), SendError> {
    if send.share_token.trim().is_empty() {
        return Err(SendError::InvalidInput(
            "share_token must not be empty".to_owned(),
        ));
    }
    if send.expires_at <= send.now_ms {
        return Err(SendError::InvalidInput(
            "expires_at must be after now_ms".to_owned(),
        ));
    }
    if let Some(max) = send.max_access_count
        && max <= 0
    {
        return Err(SendError::InvalidInput(
            "max_access_count must be positive".to_owned(),
        ));
    }
    Ok(())
}

/// Hashes a share token for storage and lookup.
pub fn hash_share_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Constant-time comparison of the stored verifier against a supplied one.
pub fn verify_password_verifier(expected: &[u8], provided: Option<&[u8]>) -> bool {
    match provided {
        Some(actual) => expected.len() == actual.len() && bool::from(expected.ct_eq(actual)),
        None => false,
    }
}

/// Storage operations for ephemeral Sends.
#[async_trait::async_trait]
pub trait SendRepository: Send + Sync {
    /// Creates a Send, storing only `hash_share_token(&send.share_token)`.
    async fn create_send(&self, send: &CreateSend) -> Result<Uuid, SendError>;

    /// Atomically consumes one access, purging the row on exhaustion or expiry.
    async fn access_send(
        &self,
        share_token: &str,
        password_verifier: Option<&[u8]>,
        now_ms: i64,
    ) -> Result<SendPayload, SendError>;

    /// Deletes a Send owned by `owner_id`, returning whether a row was removed.
    async fn delete_send(&self, owner_id: Uuid, id: Uuid) -> Result<bool, SendError>;

    /// Hard-purges every Send whose `expires_at <= now_ms`.
    async fn purge_expired(&self, now_ms: i64) -> Result<u64, SendError>;
}

/// JSON body for the access endpoint. `password_verifier` is standard base64.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct AccessSendRequest {
    /// Base64-encoded client password verifier, when the Send is protected.
    #[serde(default)]
    pub password_verifier: Option<String>,
}

/// JSON response for the access endpoint. `envelope` is standard base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessSendResponse {
    /// Send id.
    pub id: Uuid,
    /// Whether the payload is inline text or a file blob.
    pub kind: SendKind,
    /// Base64-encoded end-to-end encrypted payload.
    pub envelope: String,
    /// Blob key for file Sends.
    pub blob_key: Option<String>,
    /// Number of successful accesses, including this one.
    pub access_count: i32,
    /// Configured cap on successful accesses.
    pub max_access_count: Option<i32>,
    /// Expiry timestamp in unix epoch milliseconds.
    pub expires_at: i64,
    /// True when this access consumed the Send and it was hard-purged.
    pub purged_after_access: bool,
}

/// Maps a [`SendError`] onto the public HTTP error surface.
fn map_send_error(err: SendError) -> ApiError {
    match err {
        SendError::NotFound => ApiError::NotFound,
        SendError::Unauthorized => ApiError::Unauthorized,
        SendError::InvalidInput(message) => ApiError::BadRequest(message),
        SendError::Db(_) => ApiError::Internal,
    }
}

/// `POST /api/v1/send/{token}` — consumes one access to an ephemeral Send.
pub async fn access_send_handler<R: SendRepository>(
    State(repo): State<Arc<R>>,
    Path(token): Path<String>,
    body: Option<Json<AccessSendRequest>>,
) -> Result<Json<AccessSendResponse>, ApiError> {
    let verifier = body
        .and_then(|Json(request)| request.password_verifier)
        .map(|encoded| STANDARD.decode(encoded))
        .transpose()
        .map_err(|_| ApiError::BadRequest("invalid password_verifier encoding".to_owned()))?;

    let now_ms = chrono::Utc::now().timestamp_millis();
    let payload = repo
        .access_send(&token, verifier.as_deref(), now_ms)
        .await
        .map_err(map_send_error)?;

    Ok(Json(AccessSendResponse {
        id: payload.id,
        kind: payload.kind,
        envelope: STANDARD.encode(&payload.envelope),
        blob_key: payload.blob_key,
        access_count: payload.access_count,
        max_access_count: payload.max_access_count,
        expires_at: payload.expires_at,
        purged_after_access: payload.purged_after_access,
    }))
}
