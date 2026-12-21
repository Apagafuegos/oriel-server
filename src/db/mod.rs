//! Database schema migrations, domain records, and repository traits (SQLite WAL + PostgreSQL).
//!
//! Two parallel migration sets are maintained, one per backend:
//! [`SQLITE_MIGRATOR`] for the embedded single-node deployment and
//! [`POSTGRES_MIGRATOR`] for larger self-hosted deployments. Both apply the
//! same logical schema (see `migrations/`), with backend-specific types.

use std::{str::FromStr, time::Duration};

use sqlx::{
    PgPool, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};
use uuid::Uuid;

pub mod models;
pub mod postgres;
pub mod sqlite;

pub use models::{
    AuditEventRecord, FolderRecord, NewAuditEvent, UpsertFolder, UpsertVaultItem, UserRecord,
    VaultItemRecord,
};
pub use postgres::PostgresRepo;
pub use sqlite::SqliteRepo;

/// Migrations for the SQLite backend (`migrations/sqlite`).
pub static SQLITE_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

/// Migrations for the PostgreSQL backend (`migrations/postgres`).
pub static POSTGRES_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");

/// Errors returned by the database layer.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// Optimistic-concurrency failure: the caller's `expected_revision` is stale.
    #[error("revision conflict: current revision is {current_revision}")]
    Conflict {
        /// Revision currently stored for the record.
        current_revision: i64,
        /// Envelope currently stored for the record, for client-side merge.
        current_envelope: Vec<u8>,
    },

    /// The requested record does not exist.
    #[error("record not found")]
    NotFound,

    /// A unique constraint was violated.
    #[error("duplicate record")]
    Duplicate,

    /// A migration failed to apply.
    #[error("migration failed: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// Underlying `sqlx` error.
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
}

/// Opens (creating if missing) a SQLite database in WAL mode and runs migrations.
pub async fn connect_sqlite(url: &str) -> Result<SqlitePool, DbError> {
    let options = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);

    let pool = SqlitePool::connect_with(options).await?;
    SQLITE_MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// Opens a PostgreSQL database and runs migrations.
pub async fn connect_postgres(url: &str) -> Result<PgPool, DbError> {
    let pool = PgPool::connect(url).await?;
    POSTGRES_MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// Storage operations shared by the SQLite and PostgreSQL backends.
///
/// Revisions are server-allocated: each successful write to a vault item or
/// folder bumps the owner's `vault_revisions.current_revision` and stamps the
/// record with it, so clients can pull deltas with `list_*_since`.
#[async_trait::async_trait]
pub trait VaultRepository: Send + Sync {
    /// Round-trips a trivial query to verify connectivity.
    async fn ping(&self) -> Result<(), DbError>;

    /// Inserts a new user row.
    async fn create_user(&self, user: &UserRecord) -> Result<(), DbError>;

    /// Looks up a user by lowercased email.
    async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, DbError>;

    /// Looks up a user by id.
    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, DbError>;

    /// Creates or updates a vault item, allocating a new revision.
    async fn upsert_vault_item(&self, item: &UpsertVaultItem) -> Result<VaultItemRecord, DbError>;

    /// Lists vault items for an owner with `revision_id > since_revision`, ordered by `revision_id ASC`.
    async fn list_vault_items_since(
        &self,
        owner_id: Uuid,
        since_revision: i64,
        limit: i64,
    ) -> Result<Vec<VaultItemRecord>, DbError>;

    /// Tombstones a vault item, returning the newly allocated `revision_id`.
    async fn soft_delete_vault_item(
        &self,
        owner_id: Uuid,
        id: Uuid,
        expected_revision: Option<i64>,
        now_ms: i64,
    ) -> Result<i64, DbError>;

    /// Creates or updates a folder, allocating a new revision.
    async fn upsert_folder(&self, folder: &UpsertFolder) -> Result<FolderRecord, DbError>;

    /// Lists folders for an owner with `revision_id > since_revision`.
    async fn list_folders_since(
        &self,
        owner_id: Uuid,
        since_revision: i64,
    ) -> Result<Vec<FolderRecord>, DbError>;

    /// Appends an audit-log entry, assigning the next sequence number.
    async fn append_audit_event(&self, event: &NewAuditEvent) -> Result<AuditEventRecord, DbError>;

    /// Lists audit-log entries for an owner with `seq > after_seq`.
    async fn list_audit_events(
        &self,
        owner_id: Uuid,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<AuditEventRecord>, DbError>;

    /// Permanently removes soft-deleted vault items whose `deleted_at <= deleted_before_ms`.
    async fn purge_deleted_vault_items(&self, deleted_before_ms: i64) -> Result<u64, DbError>;
}
