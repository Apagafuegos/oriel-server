//! SQLite implementation of [`VaultRepository`].
//!
//! SQLite has no native `UUID` type, so UUIDs are stored as `TEXT`: every bind
//! converts a [`Uuid`] to its hyphenated string form and every read parses it
//! back, mapping malformed values to [`sqlx::Error::Decode`].

use sqlx::{Sqlite, SqlitePool, Transaction};
use uuid::Uuid;

use super::{
    AuditEventRecord, DbError, FolderRecord, NewAuditEvent, UpsertFolder, UpsertVaultItem,
    UserRecord, VaultItemRecord, VaultRepository,
};

/// [`VaultRepository`] backed by a SQLite connection pool.
#[derive(Clone)]
pub struct SqliteRepo {
    pool: SqlitePool,
}

/// Starts a transaction that takes the write lock at once.
///
/// A normal transaction takes it with its first write. If it has read before
/// and another connection has written since, `SQLite` fails with "database is
/// locked" and does not wait for the busy timeout. Use this for every
/// transaction that reads and then writes.
pub(crate) async fn begin_write(
    pool: &SqlitePool,
) -> Result<Transaction<'static, Sqlite>, sqlx::Error> {
    pool.begin_with("BEGIN IMMEDIATE").await
}

impl SqliteRepo {
    /// Wraps an existing connection pool.
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Returns the underlying connection pool.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

fn parse_uuid(value: &str) -> Result<Uuid, DbError> {
    Uuid::parse_str(value).map_err(|err| DbError::Sqlx(sqlx::Error::Decode(Box::new(err))))
}

fn decode_uuid(value: Option<String>) -> Result<Option<Uuid>, DbError> {
    value.as_deref().map(parse_uuid).transpose()
}

#[derive(sqlx::FromRow)]
struct UserRow {
    id: String,
    email: String,
    opaque_record: Vec<u8>,
    kdf_params_json: String,
    account_wrap: Vec<u8>,
    public_xwing: Vec<u8>,
    public_ed25519: Vec<u8>,
    public_mldsa65: Vec<u8>,
    wrapped_keypair: Option<Vec<u8>>,
    auth_epoch: i64,
    mfa_totp_encrypted: Option<Vec<u8>>,
    quota_bytes: i64,
    created_at: i64,
    updated_at: i64,
}

impl TryFrom<UserRow> for UserRecord {
    type Error = DbError;

    fn try_from(row: UserRow) -> Result<Self, DbError> {
        Ok(Self {
            id: parse_uuid(&row.id)?,
            email: row.email,
            opaque_record: row.opaque_record,
            kdf_params_json: row.kdf_params_json,
            account_wrap: row.account_wrap,
            public_xwing: row.public_xwing,
            public_ed25519: row.public_ed25519,
            public_mldsa65: row.public_mldsa65,
            wrapped_keypair: row.wrapped_keypair,
            auth_epoch: row.auth_epoch,
            mfa_totp_encrypted: row.mfa_totp_encrypted,
            quota_bytes: row.quota_bytes,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct VaultItemRow {
    id: String,
    owner_id: String,
    folder_id: Option<String>,
    collection_id: Option<String>,
    revision_id: i64,
    schema_version: i32,
    envelope: Vec<u8>,
    deleted_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

impl TryFrom<VaultItemRow> for VaultItemRecord {
    type Error = DbError;

    fn try_from(row: VaultItemRow) -> Result<Self, DbError> {
        Ok(Self {
            id: parse_uuid(&row.id)?,
            owner_id: parse_uuid(&row.owner_id)?,
            folder_id: decode_uuid(row.folder_id)?,
            collection_id: decode_uuid(row.collection_id)?,
            revision_id: row.revision_id,
            schema_version: row.schema_version,
            envelope: row.envelope,
            deleted_at: row.deleted_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct FolderRow {
    id: String,
    owner_id: String,
    revision_id: i64,
    schema_version: i32,
    envelope: Vec<u8>,
    deleted_at: Option<i64>,
    updated_at: i64,
}

impl TryFrom<FolderRow> for FolderRecord {
    type Error = DbError;

    fn try_from(row: FolderRow) -> Result<Self, DbError> {
        Ok(Self {
            id: parse_uuid(&row.id)?,
            owner_id: parse_uuid(&row.owner_id)?,
            revision_id: row.revision_id,
            schema_version: row.schema_version,
            envelope: row.envelope,
            deleted_at: row.deleted_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct AuditEventRow {
    seq: i64,
    owner_id: String,
    principal_id: Option<String>,
    pk_ref: Option<String>,
    operation: String,
    target_host: Option<String>,
    decision: String,
    redaction_count: i32,
    prev_hash: Vec<u8>,
    entry_hash: Vec<u8>,
    timestamp_ms: i64,
}

impl TryFrom<AuditEventRow> for AuditEventRecord {
    type Error = DbError;

    fn try_from(row: AuditEventRow) -> Result<Self, DbError> {
        Ok(Self {
            seq: row.seq,
            owner_id: parse_uuid(&row.owner_id)?,
            principal_id: row.principal_id,
            pk_ref: row.pk_ref,
            operation: row.operation,
            target_host: row.target_host,
            decision: row.decision,
            redaction_count: row.redaction_count,
            prev_hash: row.prev_hash,
            entry_hash: row.entry_hash,
            timestamp_ms: row.timestamp_ms,
        })
    }
}

const USER_COLUMNS: &str = "id, email, opaque_record, kdf_params_json, account_wrap, \
     public_xwing, public_ed25519, public_mldsa65, wrapped_keypair, auth_epoch, mfa_totp_encrypted, \
     quota_bytes, created_at, updated_at";

const VAULT_ITEM_COLUMNS: &str = "id, owner_id, folder_id, collection_id, revision_id, \
     schema_version, envelope, deleted_at, created_at, updated_at";

const FOLDER_COLUMNS: &str =
    "id, owner_id, revision_id, schema_version, envelope, deleted_at, updated_at";

const AUDIT_EVENT_COLUMNS: &str = "seq, owner_id, principal_id, pk_ref, operation, target_host, \
     decision, redaction_count, prev_hash, entry_hash, timestamp_ms";

/// Allocates the next monotonic revision for `owner_id` inside `tx`.
async fn allocate_revision(
    tx: &mut Transaction<'_, Sqlite>,
    owner_id: Uuid,
) -> Result<i64, DbError> {
    let revision: i64 = sqlx::query_scalar(
        "INSERT INTO vault_revisions (owner_id, current_revision) VALUES (?, 1) \
         ON CONFLICT(owner_id) DO UPDATE \
         SET current_revision = vault_revisions.current_revision + 1 \
         RETURNING current_revision",
    )
    .bind(owner_id.to_string())
    .fetch_one(&mut **tx)
    .await?;
    Ok(revision)
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(|database_error| database_error.is_unique_violation())
}

#[async_trait::async_trait]
impl VaultRepository for SqliteRepo {
    async fn ping(&self) -> Result<(), DbError> {
        let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    async fn create_user(&self, user: &UserRecord) -> Result<(), DbError> {
        let result = sqlx::query(
            "INSERT INTO users (id, email, opaque_record, kdf_params_json, account_wrap, \
             public_xwing, public_ed25519, public_mldsa65, wrapped_keypair, auth_epoch, mfa_totp_encrypted, \
             quota_bytes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(user.id.to_string())
        .bind(&user.email)
        .bind(user.opaque_record.as_slice())
        .bind(&user.kdf_params_json)
        .bind(user.account_wrap.as_slice())
        .bind(user.public_xwing.as_slice())
        .bind(user.public_ed25519.as_slice())
        .bind(user.public_mldsa65.as_slice())
        .bind(user.wrapped_keypair.as_deref())
        .bind(user.auth_epoch)
        .bind(user.mfa_totp_encrypted.as_deref())
        .bind(user.quota_bytes)
        .bind(user.created_at)
        .bind(user.updated_at)
        .execute(&self.pool)
        .await;

        match result {
            Ok(_) => Ok(()),
            Err(err) if is_unique_violation(&err) => Err(DbError::Duplicate),
            Err(err) => Err(DbError::Sqlx(err)),
        }
    }

    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, DbError> {
        let query = format!("SELECT {USER_COLUMNS} FROM users WHERE email = ?");
        let row = sqlx::query_as::<_, UserRow>(&query)
            .bind(email)
            .fetch_optional(&self.pool)
            .await?;
        row.map(UserRecord::try_from).transpose()
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, DbError> {
        let query = format!("SELECT {USER_COLUMNS} FROM users WHERE id = ?");
        let row = sqlx::query_as::<_, UserRow>(&query)
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(UserRecord::try_from).transpose()
    }

    async fn upsert_vault_item(&self, item: &UpsertVaultItem) -> Result<VaultItemRecord, DbError> {
        let mut tx = begin_write(&self.pool).await?;

        let existing: Option<(i64, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT revision_id, envelope, created_at FROM vault_items WHERE id = ? AND owner_id = ?",
        )
        .bind(item.id.to_string())
        .bind(item.owner_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;

        let record = match existing {
            None => {
                if item.expected_revision.is_some_and(|revision| revision != 0) {
                    return Err(DbError::NotFound);
                }

                let revision_id = allocate_revision(&mut tx, item.owner_id).await?;
                sqlx::query(
                    "INSERT INTO vault_items (id, owner_id, folder_id, collection_id, revision_id, \
                     schema_version, envelope, deleted_at, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
                )
                .bind(item.id.to_string())
                .bind(item.owner_id.to_string())
                .bind(item.folder_id.map(|id| id.to_string()))
                .bind(item.collection_id.map(|id| id.to_string()))
                .bind(revision_id)
                .bind(item.schema_version)
                .bind(item.envelope.as_slice())
                .bind(item.now_ms)
                .bind(item.now_ms)
                .execute(&mut *tx)
                .await?;

                VaultItemRecord {
                    id: item.id,
                    owner_id: item.owner_id,
                    folder_id: item.folder_id,
                    collection_id: item.collection_id,
                    revision_id,
                    schema_version: item.schema_version,
                    envelope: item.envelope.clone(),
                    deleted_at: None,
                    created_at: item.now_ms,
                    updated_at: item.now_ms,
                }
            }
            Some((existing_revision, existing_envelope, created_at)) => {
                if item.expected_revision != Some(existing_revision) {
                    return Err(DbError::Conflict {
                        current_revision: existing_revision,
                        current_envelope: existing_envelope,
                    });
                }

                let revision_id = allocate_revision(&mut tx, item.owner_id).await?;
                sqlx::query(
                    "UPDATE vault_items SET folder_id = ?, collection_id = ?, revision_id = ?, \
                     schema_version = ?, envelope = ?, deleted_at = NULL, updated_at = ? \
                     WHERE id = ? AND owner_id = ?",
                )
                .bind(item.folder_id.map(|id| id.to_string()))
                .bind(item.collection_id.map(|id| id.to_string()))
                .bind(revision_id)
                .bind(item.schema_version)
                .bind(item.envelope.as_slice())
                .bind(item.now_ms)
                .bind(item.id.to_string())
                .bind(item.owner_id.to_string())
                .execute(&mut *tx)
                .await?;

                VaultItemRecord {
                    id: item.id,
                    owner_id: item.owner_id,
                    folder_id: item.folder_id,
                    collection_id: item.collection_id,
                    revision_id,
                    schema_version: item.schema_version,
                    envelope: item.envelope.clone(),
                    deleted_at: None,
                    created_at,
                    updated_at: item.now_ms,
                }
            }
        };

        tx.commit().await?;
        Ok(record)
    }

    async fn list_vault_items_since(
        &self,
        owner_id: Uuid,
        since_revision: i64,
        limit: i64,
    ) -> Result<Vec<VaultItemRecord>, DbError> {
        let query = format!(
            "SELECT {VAULT_ITEM_COLUMNS} FROM vault_items \
             WHERE owner_id = ? AND revision_id > ? ORDER BY revision_id ASC LIMIT ?"
        );
        let rows = sqlx::query_as::<_, VaultItemRow>(&query)
            .bind(owner_id.to_string())
            .bind(since_revision)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(VaultItemRecord::try_from).collect()
    }

    async fn soft_delete_vault_item(
        &self,
        owner_id: Uuid,
        id: Uuid,
        expected_revision: Option<i64>,
        now_ms: i64,
    ) -> Result<i64, DbError> {
        let mut tx = begin_write(&self.pool).await?;

        let existing: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT revision_id, envelope FROM vault_items WHERE id = ? AND owner_id = ?",
        )
        .bind(id.to_string())
        .bind(owner_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;

        let Some((existing_revision, existing_envelope)) = existing else {
            return Err(DbError::NotFound);
        };

        if expected_revision != Some(existing_revision) {
            return Err(DbError::Conflict {
                current_revision: existing_revision,
                current_envelope: existing_envelope,
            });
        }

        let revision_id = allocate_revision(&mut tx, owner_id).await?;
        sqlx::query(
            "UPDATE vault_items SET revision_id = ?, deleted_at = ?, updated_at = ? \
             WHERE id = ? AND owner_id = ?",
        )
        .bind(revision_id)
        .bind(now_ms)
        .bind(now_ms)
        .bind(id.to_string())
        .bind(owner_id.to_string())
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(revision_id)
    }

    async fn upsert_folder(&self, folder: &UpsertFolder) -> Result<FolderRecord, DbError> {
        let mut tx = begin_write(&self.pool).await?;

        let existing: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT revision_id, envelope FROM folders WHERE id = ? AND owner_id = ?",
        )
        .bind(folder.id.to_string())
        .bind(folder.owner_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;

        let record = match existing {
            None => {
                if folder
                    .expected_revision
                    .is_some_and(|revision| revision != 0)
                {
                    return Err(DbError::NotFound);
                }

                let revision_id = allocate_revision(&mut tx, folder.owner_id).await?;
                sqlx::query(
                    "INSERT INTO folders (id, owner_id, revision_id, schema_version, envelope, \
                     deleted_at, updated_at) VALUES (?, ?, ?, ?, ?, NULL, ?)",
                )
                .bind(folder.id.to_string())
                .bind(folder.owner_id.to_string())
                .bind(revision_id)
                .bind(folder.schema_version)
                .bind(folder.envelope.as_slice())
                .bind(folder.now_ms)
                .execute(&mut *tx)
                .await?;

                FolderRecord {
                    id: folder.id,
                    owner_id: folder.owner_id,
                    revision_id,
                    schema_version: folder.schema_version,
                    envelope: folder.envelope.clone(),
                    deleted_at: None,
                    updated_at: folder.now_ms,
                }
            }
            Some((existing_revision, existing_envelope)) => {
                if folder.expected_revision != Some(existing_revision) {
                    return Err(DbError::Conflict {
                        current_revision: existing_revision,
                        current_envelope: existing_envelope,
                    });
                }

                let revision_id = allocate_revision(&mut tx, folder.owner_id).await?;
                sqlx::query(
                    "UPDATE folders SET revision_id = ?, schema_version = ?, envelope = ?, \
                     deleted_at = NULL, updated_at = ? WHERE id = ? AND owner_id = ?",
                )
                .bind(revision_id)
                .bind(folder.schema_version)
                .bind(folder.envelope.as_slice())
                .bind(folder.now_ms)
                .bind(folder.id.to_string())
                .bind(folder.owner_id.to_string())
                .execute(&mut *tx)
                .await?;

                FolderRecord {
                    id: folder.id,
                    owner_id: folder.owner_id,
                    revision_id,
                    schema_version: folder.schema_version,
                    envelope: folder.envelope.clone(),
                    deleted_at: None,
                    updated_at: folder.now_ms,
                }
            }
        };

        tx.commit().await?;
        Ok(record)
    }

    async fn list_folders_since(
        &self,
        owner_id: Uuid,
        since_revision: i64,
    ) -> Result<Vec<FolderRecord>, DbError> {
        let query = format!(
            "SELECT {FOLDER_COLUMNS} FROM folders \
             WHERE owner_id = ? AND revision_id > ? ORDER BY revision_id ASC"
        );
        let rows = sqlx::query_as::<_, FolderRow>(&query)
            .bind(owner_id.to_string())
            .bind(since_revision)
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(FolderRecord::try_from).collect()
    }

    async fn append_audit_event(&self, event: &NewAuditEvent) -> Result<AuditEventRecord, DbError> {
        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO audit_events (owner_id, principal_id, pk_ref, operation, target_host, \
             decision, redaction_count, prev_hash, entry_hash, timestamp_ms) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING seq",
        )
        .bind(event.owner_id.to_string())
        .bind(&event.principal_id)
        .bind(&event.pk_ref)
        .bind(&event.operation)
        .bind(&event.target_host)
        .bind(&event.decision)
        .bind(event.redaction_count)
        .bind(event.prev_hash.as_slice())
        .bind(event.entry_hash.as_slice())
        .bind(event.timestamp_ms)
        .fetch_one(&self.pool)
        .await?;

        Ok(AuditEventRecord {
            seq,
            owner_id: event.owner_id,
            principal_id: event.principal_id.clone(),
            pk_ref: event.pk_ref.clone(),
            operation: event.operation.clone(),
            target_host: event.target_host.clone(),
            decision: event.decision.clone(),
            redaction_count: event.redaction_count,
            prev_hash: event.prev_hash.clone(),
            entry_hash: event.entry_hash.clone(),
            timestamp_ms: event.timestamp_ms,
        })
    }

    async fn list_audit_events(
        &self,
        owner_id: Uuid,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<AuditEventRecord>, DbError> {
        let query = format!(
            "SELECT {AUDIT_EVENT_COLUMNS} FROM audit_events \
             WHERE owner_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?"
        );
        let rows = sqlx::query_as::<_, AuditEventRow>(&query)
            .bind(owner_id.to_string())
            .bind(after_seq)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter().map(AuditEventRecord::try_from).collect()
    }

    async fn purge_deleted_vault_items(&self, deleted_before_ms: i64) -> Result<u64, DbError> {
        let res =
            sqlx::query("DELETE FROM vault_items WHERE deleted_at IS NOT NULL AND deleted_at <= ?")
                .bind(deleted_before_ms)
                .execute(&self.pool)
                .await?;
        Ok(res.rows_affected())
    }
}
