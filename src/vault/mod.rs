//! Zero-knowledge vault item/folder CRUD, delta sync, and WS ticket HTTP routes (Task 3.1).
//!
//! Every mutation allocates a server-side monotonic `revision_id` through the
//! repository and then publishes a [`SyncEvent::VaultChanged`] notification on
//! the [`SyncHub`], so authenticated devices converge in real time without the
//! server ever observing plaintext: only opaque, client-encrypted envelopes
//! cross this boundary.

pub mod attachments;

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::{FromRef, Path, Query, State},
    routing::{get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::{AuthVerifier, AuthenticatedPrincipal},
    db::{DbError, FolderRecord, UpsertFolder, UpsertVaultItem, VaultItemRecord, VaultRepository},
    error::ApiError,
    ws::{DEFAULT_TICKET_TTL, SyncEvent, SyncHub},
};

/// Default number of vault items returned by one delta-sync page.
const DEFAULT_SYNC_LIMIT: i64 = 200;

/// Hard upper bound on a delta-sync page, to bound response size and latency.
const MAX_SYNC_LIMIT: i64 = 500;

/// Shared Axum state for the vault/sync routes.
#[derive(Clone)]
pub struct VaultRouterState {
    /// Repository allocating revisions and persisting opaque envelopes.
    pub repo: Arc<dyn VaultRepository>,
    /// Real-time notification hub every committed mutation is published to.
    pub sync_hub: SyncHub,
    /// Access-token verifier backing [`AuthenticatedPrincipal`] extraction.
    pub auth: AuthVerifier,
}

impl FromRef<VaultRouterState> for AuthVerifier {
    fn from_ref(state: &VaultRouterState) -> Self {
        state.auth.clone()
    }
}

/// Request body for `PUT /api/v1/vault/items/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertItemRequest {
    /// Optional parent folder.
    pub folder_id: Option<Uuid>,
    /// Optional collection (organization share).
    pub collection_id: Option<Uuid>,
    /// Optimistic-concurrency guard; omit (or `0`) to create a new item.
    pub expected_revision: Option<i64>,
    /// Client schema version of the encrypted envelope.
    pub schema_version: i32,
    /// Standard-base64 encoded opaque client ciphertext.
    pub envelope: String,
}

/// Wire representation of a vault item; `envelope` is standard base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemDto {
    pub id: Uuid,
    pub folder_id: Option<Uuid>,
    pub collection_id: Option<Uuid>,
    pub revision_id: i64,
    pub schema_version: i32,
    pub envelope: String,
    pub deleted_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<VaultItemRecord> for VaultItemDto {
    fn from(record: VaultItemRecord) -> Self {
        Self {
            id: record.id,
            folder_id: record.folder_id,
            collection_id: record.collection_id,
            revision_id: record.revision_id,
            schema_version: record.schema_version,
            envelope: STANDARD.encode(&record.envelope),
            deleted_at: record.deleted_at,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// Query parameters for `DELETE /api/v1/vault/items/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteItemQuery {
    /// Optimistic-concurrency guard; must match the current revision.
    pub expected_revision: Option<i64>,
}

/// Response body for a soft-deleted vault item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteItemResponse {
    pub id: Uuid,
    pub revision_id: i64,
    pub deleted_at: i64,
}

/// Request body for `PUT /api/v1/vault/folders/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertFolderRequest {
    /// Optimistic-concurrency guard; omit (or `0`) to create a new folder.
    pub expected_revision: Option<i64>,
    /// Client schema version of the encrypted envelope.
    pub schema_version: i32,
    /// Standard-base64 encoded opaque client ciphertext.
    pub envelope: String,
}

/// Wire representation of a folder; `envelope` is standard base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDto {
    pub id: Uuid,
    pub revision_id: i64,
    pub schema_version: i32,
    pub envelope: String,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

impl From<FolderRecord> for FolderDto {
    fn from(record: FolderRecord) -> Self {
        Self {
            id: record.id,
            revision_id: record.revision_id,
            schema_version: record.schema_version,
            envelope: STANDARD.encode(&record.envelope),
            deleted_at: record.deleted_at,
            updated_at: record.updated_at,
        }
    }
}

/// Query parameters for `GET /api/v1/sync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncQuery {
    /// Exclusive lower bound on `revision_id`; negative values clamp to `0`.
    #[serde(default)]
    pub since: i64,
    /// Requested page size for vault items; clamped to `1..=500`.
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Paginated delta-sync response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncResponse {
    pub items: Vec<VaultItemDto>,
    pub folders: Vec<FolderDto>,
    pub latest_revision: i64,
    pub has_more: bool,
}

/// Response body for `POST /api/v1/sync/ws-ticket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsTicketResponse {
    pub ticket: String,
    pub expires_in_secs: u64,
}

/// Default soft-delete trash retention window (30 days in milliseconds).
pub const DEFAULT_TRASH_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1_000;

/// Spawn a periodic background job purging soft-deleted vault items older than `retention_ms`.
pub fn spawn_trash_purge_task(
    repo: Arc<dyn VaultRepository>,
    interval: Duration,
    retention_ms: i64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let cutoff = now_ms().saturating_sub(retention_ms);
            match repo.purge_deleted_vault_items(cutoff).await {
                Ok(purged) if purged > 0 => {
                    tracing::info!(purged, "purged expired soft-deleted vault items");
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "failed to purge expired soft-deleted vault items");
                }
            }
        }
    })
}

/// Mounts the vault item/folder CRUD, delta-sync, and WS-ticket routes.
pub fn vault_router(state: VaultRouterState) -> Router {
    Router::new()
        .route(
            "/api/v1/vault/items/{id}",
            put(upsert_item).delete(delete_item),
        )
        .route("/api/v1/vault/folders/{id}", put(upsert_folder))
        .route("/api/v1/sync", get(sync_since))
        .route("/api/v1/sync/ws-ticket", post(issue_ws_ticket))
        .with_state(state)
}

/// Current wall-clock time in unix epoch milliseconds.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

/// Validates and decodes a standard-base64 opaque envelope.
fn decode_envelope(envelope: &str) -> Result<Vec<u8>, ApiError> {
    if envelope.is_empty() {
        return Err(ApiError::BadRequest(
            "envelope must not be empty".to_owned(),
        ));
    }

    let bytes = STANDARD
        .decode(envelope)
        .map_err(|_| ApiError::BadRequest("envelope must be valid base64".to_owned()))?;

    if bytes.is_empty() {
        return Err(ApiError::BadRequest(
            "envelope must not be empty".to_owned(),
        ));
    }

    Ok(bytes)
}

/// Validates the client schema version.
fn validate_schema_version(schema_version: i32) -> Result<(), ApiError> {
    if schema_version < 1 {
        return Err(ApiError::BadRequest(
            "schema_version must be at least 1".to_owned(),
        ));
    }
    Ok(())
}

/// Maps repository errors onto the HTTP API error surface.
fn map_db_error(err: DbError) -> ApiError {
    match err {
        DbError::Conflict {
            current_revision,
            current_envelope,
        } => ApiError::Conflict(serde_json::json!({
            "current_revision": current_revision,
            "current_envelope": STANDARD.encode(&current_envelope),
        })),
        DbError::NotFound => ApiError::NotFound,
        DbError::Duplicate => ApiError::Conflict(serde_json::json!({ "reason": "duplicate" })),
        DbError::Migration(_) | DbError::Sqlx(_) => ApiError::Internal,
    }
}

/// Creates or updates a vault item, then notifies live sync connections.
async fn upsert_item(
    State(state): State<VaultRouterState>,
    principal: AuthenticatedPrincipal,
    Path(id): Path<Uuid>,
    Json(request): Json<UpsertItemRequest>,
) -> Result<Json<VaultItemDto>, ApiError> {
    validate_schema_version(request.schema_version)?;
    let envelope = decode_envelope(&request.envelope)?;

    let item = UpsertVaultItem {
        id,
        owner_id: principal.user_id,
        folder_id: request.folder_id,
        collection_id: request.collection_id,
        expected_revision: request.expected_revision,
        schema_version: request.schema_version,
        envelope,
        now_ms: now_ms(),
    };

    let record = state
        .repo
        .upsert_vault_item(&item)
        .await
        .map_err(map_db_error)?;
    state.sync_hub.publish(
        principal.user_id,
        SyncEvent::VaultChanged {
            revision_id: record.revision_id,
        },
    );

    Ok(Json(VaultItemDto::from(record)))
}

/// Soft-deletes a vault item, then notifies live sync connections.
async fn delete_item(
    State(state): State<VaultRouterState>,
    principal: AuthenticatedPrincipal,
    Path(id): Path<Uuid>,
    Query(query): Query<DeleteItemQuery>,
) -> Result<Json<DeleteItemResponse>, ApiError> {
    let deleted_at = now_ms();
    let revision_id = state
        .repo
        .soft_delete_vault_item(principal.user_id, id, query.expected_revision, deleted_at)
        .await
        .map_err(map_db_error)?;

    state
        .sync_hub
        .publish(principal.user_id, SyncEvent::VaultChanged { revision_id });

    Ok(Json(DeleteItemResponse {
        id,
        revision_id,
        deleted_at,
    }))
}

/// Creates or updates a folder, then notifies live sync connections.
async fn upsert_folder(
    State(state): State<VaultRouterState>,
    principal: AuthenticatedPrincipal,
    Path(id): Path<Uuid>,
    Json(request): Json<UpsertFolderRequest>,
) -> Result<Json<FolderDto>, ApiError> {
    validate_schema_version(request.schema_version)?;
    let envelope = decode_envelope(&request.envelope)?;

    let folder = UpsertFolder {
        id,
        owner_id: principal.user_id,
        expected_revision: request.expected_revision,
        schema_version: request.schema_version,
        envelope,
        now_ms: now_ms(),
    };

    let record = state
        .repo
        .upsert_folder(&folder)
        .await
        .map_err(map_db_error)?;
    state.sync_hub.publish(
        principal.user_id,
        SyncEvent::VaultChanged {
            revision_id: record.revision_id,
        },
    );

    Ok(Json(FolderDto::from(record)))
}

/// Returns the paginated delta of vault items and folders since a revision.
async fn sync_since(
    State(state): State<VaultRouterState>,
    principal: AuthenticatedPrincipal,
    Query(query): Query<SyncQuery>,
) -> Result<Json<SyncResponse>, ApiError> {
    let since = query.since.max(0);
    let limit = query
        .limit
        .unwrap_or(DEFAULT_SYNC_LIMIT)
        .clamp(1, MAX_SYNC_LIMIT);

    let items = state
        .repo
        .list_vault_items_since(principal.user_id, since, limit)
        .await
        .map_err(map_db_error)?;
    let folders = state
        .repo
        .list_folders_since(principal.user_id, since)
        .await
        .map_err(map_db_error)?;

    let has_more = items.len() as i64 == limit;
    let mut latest_revision = since;
    for item in &items {
        latest_revision = latest_revision.max(item.revision_id);
    }

    // When item results are truncated (`has_more == true`), cap the page cursor
    // at the last returned item revision and defer folders at higher revisions
    // to a subsequent page so no intervening items are ever skipped.
    let folders: Vec<FolderDto> = if has_more {
        folders
            .into_iter()
            .filter(|folder| folder.revision_id <= latest_revision)
            .map(FolderDto::from)
            .collect()
    } else {
        for folder in &folders {
            latest_revision = latest_revision.max(folder.revision_id);
        }
        folders.into_iter().map(FolderDto::from).collect()
    };

    Ok(Json(SyncResponse {
        items: items.into_iter().map(VaultItemDto::from).collect(),
        folders,
        latest_revision,
        has_more,
    }))
}

/// Issues a single-use, device-bound ticket for `/api/v1/sync/ws`.
async fn issue_ws_ticket(
    State(state): State<VaultRouterState>,
    principal: AuthenticatedPrincipal,
) -> Result<Json<WsTicketResponse>, ApiError> {
    let ticket = state
        .sync_hub
        .tickets()
        .issue(principal.user_id, principal.device_id, DEFAULT_TICKET_TTL)
        .map_err(|err| {
            tracing::error!(error = %err, "failed to issue websocket ticket");
            ApiError::Internal
        })?;

    Ok(Json(WsTicketResponse {
        ticket,
        expires_in_secs: DEFAULT_TICKET_TTL.as_secs(),
    }))
}
