//! Chunked streaming encrypted attachment upload, download, and deletion routes
//! backed by [`BlobStore`] and the `attachments` table (Task 3.3).

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, FromRef, Path, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, SqlitePool};
use uuid::Uuid;

use crate::{
    auth::{AuthVerifier, AuthenticatedPrincipal},
    blob::{BlobError, BlobStore, ByteStream},
    db::{DbError, sqlite::begin_write},
    error::ApiError,
};

/// Optional hex-encoded SHA-256 header clients supply to verify streamed ciphertext integrity.
pub const HEADER_ATTACHMENT_SHA256: HeaderName =
    HeaderName::from_static("x-oriel-attachment-sha256");

/// Persisted metadata for an encrypted attachment in `attachments`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRecord {
    pub id: Uuid,
    pub item_id: Uuid,
    pub owner_id: Uuid,
    pub blob_key: String,
    pub size_bytes: i64,
    pub sha256: [u8; 32],
    pub created_at: i64,
}

/// Wire metadata returned upon attachment upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentDto {
    pub id: Uuid,
    pub item_id: Uuid,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub created_at: i64,
}

/// Quota snapshot for a single user before accepting a streamed upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserQuotaUsage {
    pub quota_bytes: u64,
    pub used_bytes: u64,
}

/// Backend-agnostic attachment metadata persistence contract.
#[async_trait::async_trait]
pub trait AttachmentRepository: Send + Sync {
    /// Verify `item_id` exists, is not deleted, and is owned by `owner_id`.
    async fn verify_item_owner(&self, owner_id: Uuid, item_id: Uuid) -> Result<bool, DbError>;

    /// Fetch the user's configured `quota_bytes` and current total attachment bytes used.
    async fn user_quota_usage(&self, owner_id: Uuid) -> Result<Option<UserQuotaUsage>, DbError>;

    /// Persist attachment metadata row.
    async fn insert_attachment(&self, record: &AttachmentRecord) -> Result<(), DbError>;

    /// Fetch attachment metadata strictly scoped by `(owner_id, item_id, attachment_id)`.
    async fn get_attachment(
        &self,
        owner_id: Uuid,
        item_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<AttachmentRecord>, DbError>;

    /// Delete attachment metadata strictly scoped by `(owner_id, item_id, attachment_id)`,
    /// returning the deleted record so the caller can remove the backing blob.
    async fn delete_attachment(
        &self,
        owner_id: Uuid,
        item_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<AttachmentRecord>, DbError>;
}

/// Shared Axum state for streaming attachment routes.
#[derive(Clone)]
pub struct AttachmentRouterState {
    pub repo: Arc<dyn AttachmentRepository>,
    pub blobs: Arc<dyn BlobStore>,
    pub auth: AuthVerifier,
    pub max_attachment_bytes: u64,
}

impl FromRef<AttachmentRouterState> for AuthVerifier {
    fn from_ref(state: &AttachmentRouterState) -> Self {
        state.auth.clone()
    }
}

/// Mount streaming attachment upload/download/delete routes.
///
/// Uses `DefaultBodyLimit::disable()` so Axum does not impose a 2 MiB JSON limit
/// on streamed binary ciphertext; exact per-file and per-user quota bounds are
/// enforced incrementally during streaming inside [`BlobStore::put_stream`].
pub fn attachments_router(state: AttachmentRouterState) -> Router {
    Router::new()
        .route(
            "/api/v1/vault/items/{item_id}/attachments",
            post(upload_attachment).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/v1/vault/items/{item_id}/attachments/{attachment_id}",
            get(download_attachment).delete(delete_attachment),
        )
        .with_state(state)
}

fn parse_expected_sha256(headers: &HeaderMap) -> Result<Option<[u8; 32]>, ApiError> {
    let Some(raw) = headers.get(&HEADER_ATTACHMENT_SHA256) else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .map_err(|_| ApiError::BadRequest("invalid X-Oriel-Attachment-SHA256 header".to_owned()))?
        .trim();
    if text.len() != 64 {
        return Err(ApiError::BadRequest(
            "X-Oriel-Attachment-SHA256 must be 64 hex characters".to_owned(),
        ));
    }
    let decoded = hex::decode(text)
        .map_err(|_| ApiError::BadRequest("invalid hex in X-Oriel-Attachment-SHA256".to_owned()))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| ApiError::BadRequest("invalid SHA-256 length".to_owned()))?;
    Ok(Some(arr))
}

async fn upload_attachment(
    State(state): State<AttachmentRouterState>,
    principal: AuthenticatedPrincipal,
    Path(item_id): Path<Uuid>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<AttachmentDto>), ApiError> {
    let expected_sha256 = parse_expected_sha256(&headers)?;

    let owned = state
        .repo
        .verify_item_owner(principal.user_id, item_id)
        .await
        .map_err(|_| ApiError::Internal)?;
    if !owned {
        return Err(ApiError::NotFound);
    }

    let usage = state
        .repo
        .user_quota_usage(principal.user_id)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::Unauthorized)?;

    let remaining_quota = usage.quota_bytes.saturating_sub(usage.used_bytes);
    if remaining_quota == 0 {
        return Err(ApiError::PayloadTooLarge(
            "user storage quota exceeded".to_owned(),
        ));
    }

    let effective_limit = state.max_attachment_bytes.min(remaining_quota);
    let attachment_id = Uuid::new_v4();
    let blob_key = format!(
        "att-{}-{}.bin",
        principal.user_id.simple(),
        attachment_id.simple()
    );

    // Stream request chunks directly into BlobStore without buffering the whole payload in RAM.
    let stream: ByteStream = Box::pin(
        body.into_data_stream()
            .map_err(|err| std::io::Error::other(err.to_string())),
    );

    let stored = state
        .blobs
        .put_stream(&blob_key, stream, effective_limit, expected_sha256)
        .await
        .map_err(|err| match err {
            BlobError::ChecksumMismatch { .. } => {
                ApiError::BadRequest("attachment SHA-256 mismatch".to_owned())
            }
            BlobError::SizeLimitExceeded { .. } | BlobError::QuotaExceeded { .. } => {
                ApiError::PayloadTooLarge(
                    "attachment exceeds per-file limit or user quota".to_owned(),
                )
            }
            BlobError::InvalidKey(msg) => ApiError::BadRequest(msg),
            BlobError::NotFound => ApiError::NotFound,
            BlobError::Io(_) | BlobError::Upstream(_) => ApiError::Internal,
        })?;

    if stored.size_bytes == 0 {
        let _ = state.blobs.delete(&blob_key).await;
        return Err(ApiError::BadRequest(
            "attachment body must not be empty".to_owned(),
        ));
    }

    let now_ms = chrono::Utc::now().timestamp_millis();
    let size_i64 = i64::try_from(stored.size_bytes).map_err(|_| ApiError::Internal)?;
    let record = AttachmentRecord {
        id: attachment_id,
        item_id,
        owner_id: principal.user_id,
        blob_key: blob_key.clone(),
        size_bytes: size_i64,
        sha256: stored.sha256,
        created_at: now_ms,
    };

    if let Err(_err) = state.repo.insert_attachment(&record).await {
        let _ = state.blobs.delete(&blob_key).await;
        return Err(ApiError::Internal);
    }

    Ok((
        StatusCode::CREATED,
        Json(AttachmentDto {
            id: attachment_id,
            item_id,
            size_bytes: stored.size_bytes,
            sha256_hex: hex::encode(stored.sha256),
            created_at: now_ms,
        }),
    ))
}

async fn download_attachment(
    State(state): State<AttachmentRouterState>,
    principal: AuthenticatedPrincipal,
    Path((item_id, attachment_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let record = state
        .repo
        .get_attachment(principal.user_id, item_id, attachment_id)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NotFound)?;

    let stream = state
        .blobs
        .get_stream(&record.blob_key)
        .await
        .map_err(|err| match err {
            BlobError::NotFound => ApiError::NotFound,
            _ => ApiError::Internal,
        })?;

    let mut resp = (StatusCode::OK, Body::from_stream(stream)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(len_val) = HeaderValue::from_str(&record.size_bytes.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
    }
    if let Ok(hash_val) = HeaderValue::from_str(&hex::encode(record.sha256)) {
        resp.headers_mut()
            .insert(HEADER_ATTACHMENT_SHA256, hash_val);
    }
    Ok(resp)
}

async fn delete_attachment(
    State(state): State<AttachmentRouterState>,
    principal: AuthenticatedPrincipal,
    Path((item_id, attachment_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let deleted = state
        .repo
        .delete_attachment(principal.user_id, item_id, attachment_id)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NotFound)?;

    let _ = state.blobs.delete(&deleted.blob_key).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// SQLite repository implementation
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct SqliteAttachmentRepo {
    pool: SqlitePool,
}

impl SqliteAttachmentRepo {
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct SqliteAttachmentRow {
    id: String,
    item_id: String,
    owner_id: String,
    blob_key: String,
    size_bytes: i64,
    sha256: Vec<u8>,
    created_at: i64,
}

fn parse_sqlite_attachment(row: SqliteAttachmentRow) -> Result<AttachmentRecord, DbError> {
    let id =
        Uuid::parse_str(&row.id).map_err(|e| DbError::Sqlx(sqlx::Error::Decode(Box::new(e))))?;
    let item_id = Uuid::parse_str(&row.item_id)
        .map_err(|e| DbError::Sqlx(sqlx::Error::Decode(Box::new(e))))?;
    let owner_id = Uuid::parse_str(&row.owner_id)
        .map_err(|e| DbError::Sqlx(sqlx::Error::Decode(Box::new(e))))?;
    let sha256: [u8; 32] = row.sha256.try_into().map_err(|_| {
        DbError::Sqlx(sqlx::Error::Decode(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid attachment sha256 length",
        ))))
    })?;
    Ok(AttachmentRecord {
        id,
        item_id,
        owner_id,
        blob_key: row.blob_key,
        size_bytes: row.size_bytes,
        sha256,
        created_at: row.created_at,
    })
}

#[async_trait::async_trait]
impl AttachmentRepository for SqliteAttachmentRepo {
    async fn verify_item_owner(&self, owner_id: Uuid, item_id: Uuid) -> Result<bool, DbError> {
        let row: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM vault_items WHERE id = ? AND owner_id = ? AND deleted_at IS NULL",
        )
        .bind(item_id.to_string())
        .bind(owner_id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    async fn user_quota_usage(&self, owner_id: Uuid) -> Result<Option<UserQuotaUsage>, DbError> {
        let owner_str = owner_id.to_string();
        let quota_row: Option<(i64,)> =
            sqlx::query_as("SELECT quota_bytes FROM users WHERE id = ?")
                .bind(&owner_str)
                .fetch_optional(&self.pool)
                .await?;
        let Some((quota_bytes,)) = quota_row else {
            return Ok(None);
        };
        let (used_bytes,): (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM attachments WHERE owner_id = ?",
        )
        .bind(&owner_str)
        .fetch_one(&self.pool)
        .await?;
        Ok(Some(UserQuotaUsage {
            quota_bytes: u64::try_from(quota_bytes.max(0)).unwrap_or(0),
            used_bytes: u64::try_from(used_bytes.max(0)).unwrap_or(0),
        }))
    }

    async fn insert_attachment(&self, record: &AttachmentRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO attachments (id, item_id, owner_id, blob_key, size_bytes, sha256, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(record.id.to_string())
        .bind(record.item_id.to_string())
        .bind(record.owner_id.to_string())
        .bind(&record.blob_key)
        .bind(record.size_bytes)
        .bind(record.sha256.as_slice())
        .bind(record.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_attachment(
        &self,
        owner_id: Uuid,
        item_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<AttachmentRecord>, DbError> {
        let row: Option<SqliteAttachmentRow> = sqlx::query_as(
            "SELECT id, item_id, owner_id, blob_key, size_bytes, sha256, created_at \
             FROM attachments WHERE id = ? AND item_id = ? AND owner_id = ?",
        )
        .bind(attachment_id.to_string())
        .bind(item_id.to_string())
        .bind(owner_id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(parse_sqlite_attachment).transpose()
    }

    async fn delete_attachment(
        &self,
        owner_id: Uuid,
        item_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<AttachmentRecord>, DbError> {
        let mut tx = begin_write(&self.pool).await?;
        let row: Option<SqliteAttachmentRow> = sqlx::query_as(
            "SELECT id, item_id, owner_id, blob_key, size_bytes, sha256, created_at \
             FROM attachments WHERE id = ? AND item_id = ? AND owner_id = ?",
        )
        .bind(attachment_id.to_string())
        .bind(item_id.to_string())
        .bind(owner_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        let record = parse_sqlite_attachment(row)?;
        sqlx::query("DELETE FROM attachments WHERE id = ? AND owner_id = ?")
            .bind(attachment_id.to_string())
            .bind(owner_id.to_string())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(record))
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL repository implementation
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct PostgresAttachmentRepo {
    pool: PgPool,
}

impl PostgresAttachmentRepo {
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct PgAttachmentRow {
    id: Uuid,
    item_id: Uuid,
    owner_id: Uuid,
    blob_key: String,
    size_bytes: i64,
    sha256: Vec<u8>,
    created_at: i64,
}

fn parse_pg_attachment(row: PgAttachmentRow) -> Result<AttachmentRecord, DbError> {
    let sha256: [u8; 32] = row.sha256.try_into().map_err(|_| {
        DbError::Sqlx(sqlx::Error::Decode(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid attachment sha256 length",
        ))))
    })?;
    Ok(AttachmentRecord {
        id: row.id,
        item_id: row.item_id,
        owner_id: row.owner_id,
        blob_key: row.blob_key,
        size_bytes: row.size_bytes,
        sha256,
        created_at: row.created_at,
    })
}

#[async_trait::async_trait]
impl AttachmentRepository for PostgresAttachmentRepo {
    async fn verify_item_owner(&self, owner_id: Uuid, item_id: Uuid) -> Result<bool, DbError> {
        let row: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM vault_items WHERE id = $1 AND owner_id = $2 AND deleted_at IS NULL",
        )
        .bind(item_id)
        .bind(owner_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    async fn user_quota_usage(&self, owner_id: Uuid) -> Result<Option<UserQuotaUsage>, DbError> {
        let quota_row: Option<(i64,)> =
            sqlx::query_as("SELECT quota_bytes FROM users WHERE id = $1")
                .bind(owner_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some((quota_bytes,)) = quota_row else {
            return Ok(None);
        };
        let (used_bytes,): (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT FROM attachments WHERE owner_id = $1",
        )
        .bind(owner_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(Some(UserQuotaUsage {
            quota_bytes: u64::try_from(quota_bytes.max(0)).unwrap_or(0),
            used_bytes: u64::try_from(used_bytes.max(0)).unwrap_or(0),
        }))
    }

    async fn insert_attachment(&self, record: &AttachmentRecord) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO attachments (id, item_id, owner_id, blob_key, size_bytes, sha256, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(record.id)
        .bind(record.item_id)
        .bind(record.owner_id)
        .bind(&record.blob_key)
        .bind(record.size_bytes)
        .bind(record.sha256.as_slice())
        .bind(record.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_attachment(
        &self,
        owner_id: Uuid,
        item_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<AttachmentRecord>, DbError> {
        let row: Option<PgAttachmentRow> = sqlx::query_as(
            "SELECT id, item_id, owner_id, blob_key, size_bytes, sha256, created_at \
             FROM attachments WHERE id = $1 AND item_id = $2 AND owner_id = $3",
        )
        .bind(attachment_id)
        .bind(item_id)
        .bind(owner_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(parse_pg_attachment).transpose()
    }

    async fn delete_attachment(
        &self,
        owner_id: Uuid,
        item_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<AttachmentRecord>, DbError> {
        let row: Option<PgAttachmentRow> = sqlx::query_as(
            "DELETE FROM attachments WHERE id = $1 AND item_id = $2 AND owner_id = $3 \
             RETURNING id, item_id, owner_id, blob_key, size_bytes, sha256, created_at",
        )
        .bind(attachment_id)
        .bind(item_id)
        .bind(owner_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(parse_pg_attachment).transpose()
    }
}
