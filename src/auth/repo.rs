//! Persistent device, rotating refresh-token family, and security audit storage
//! for SQLite (WAL) and PostgreSQL 16+.

use sqlx::{PgPool, SqlitePool};
use uuid::Uuid;

use crate::{
    agents::{GENESIS_AUDIT_HASH, ValidatedAuditInput, compute_audit_entry_hash},
    auth::account_repo::AccountRepository,
    db::{DbError, sqlite::begin_write},
};

/// Device row persisted in `devices`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub platform: String,
    pub push_endpoint: Option<String>,
    pub last_seen_at: i64,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

/// Rotating refresh token row persisted in `refresh_tokens`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshTokenRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub family_id: Uuid,
    pub generation: i64,
    pub token_hash: [u8; 32],
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

/// Outcome of presenting a refresh token for rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotateRefreshOutcome {
    /// Rotation succeeded; caller should issue a fresh access token and return the next refresh token.
    Rotated {
        user_id: Uuid,
        device_id: Uuid,
        auth_epoch: i64,
        family_id: Uuid,
        generation: i64,
    },
    /// A previously used or revoked refresh token was replayed. The entire `family_id`
    /// has been revoked atomically in storage; caller MUST disconnect active WebSockets
    /// for `device_id` and record a security audit event.
    ReplayDetected {
        user_id: Uuid,
        device_id: Uuid,
        family_id: Uuid,
    },
    /// The device was signed out by its owner or by a password change.
    DeviceRevoked,
    /// Token unknown or expired.
    InvalidOrExpired,
}

/// Backend-agnostic session & refresh-token persistence contract.
#[async_trait::async_trait]
pub trait AuthSessionRepository: AccountRepository {
    /// Signs in a device: registers or updates it and stores the first refresh
    /// token of its session. `false` if `auth_epoch` is no longer the account's,
    /// so that a sign-in begun with an old password never finishes.
    /// Rejects a `device.id` that belongs to a different user.
    async fn open_session(
        &self,
        device: &DeviceRecord,
        token: &RefreshTokenRecord,
        auth_epoch: i64,
    ) -> Result<bool, DbError>;

    /// Atomically rotate `presented_hash` into `next_token_hash`, enforcing strict single-use
    /// and immediate whole-family revocation upon replay.
    async fn rotate_refresh_token(
        &self,
        presented_hash: &[u8; 32],
        next_token_id: Uuid,
        next_token_hash: &[u8; 32],
        next_expires_at: i64,
        now_ms: i64,
    ) -> Result<RotateRefreshOutcome, DbError>;

    /// Explicitly revoke every refresh token in `family_id`.
    async fn revoke_family(&self, family_id: Uuid, now_ms: i64) -> Result<u64, DbError>;

    /// Append a tamper-evident SHA-512 hash-chained security audit event for `owner_id`.
    async fn record_security_audit(
        &self,
        owner_id: Uuid,
        device_id: Option<Uuid>,
        operation: &str,
        decision: &str,
        now_ms: i64,
    ) -> Result<(), DbError>;
}

// ---------------------------------------------------------------------------
// SQLite implementation
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct SqliteAuthSessionRepo {
    pub(super) pool: SqlitePool,
}

impl SqliteAuthSessionRepo {
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub(super) async fn insert_refresh_token(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        record: &RefreshTokenRecord,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO refresh_tokens (id, user_id, device_id, family_id, generation, token_hash, expires_at, used_at, revoked_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(record.id.to_string())
        .bind(record.user_id.to_string())
        .bind(record.device_id.to_string())
        .bind(record.family_id.to_string())
        .bind(record.generation)
        .bind(record.token_hash.as_slice())
        .bind(record.expires_at)
        .bind(record.used_at)
        .bind(record.revoked_at)
        .bind(record.created_at)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

#[derive(sqlx::FromRow)]
struct SqliteRefreshRow {
    id: String,
    user_id: String,
    device_id: String,
    family_id: String,
    generation: i64,
    expires_at: i64,
    used_at: Option<i64>,
    revoked_at: Option<i64>,
}

pub(super) fn parse_uuid(raw: &str) -> Result<Uuid, DbError> {
    Uuid::parse_str(raw).map_err(|err| DbError::Sqlx(sqlx::Error::Decode(Box::new(err))))
}

#[async_trait::async_trait]
impl AuthSessionRepository for SqliteAuthSessionRepo {
    async fn open_session(
        &self,
        device: &DeviceRecord,
        token: &RefreshTokenRecord,
        auth_epoch: i64,
    ) -> Result<bool, DbError> {
        let mut tx = begin_write(&self.pool).await?;
        let id_str = device.id.to_string();
        let user_str = device.user_id.to_string();
        let current: Option<i64> = sqlx::query_scalar("SELECT auth_epoch FROM users WHERE id = ?")
            .bind(&user_str)
            .fetch_optional(&mut *tx)
            .await?;
        if current != Some(auth_epoch) {
            tx.rollback().await?;
            return Ok(false);
        }

        let existing: Option<(String,)> =
            sqlx::query_as("SELECT user_id FROM devices WHERE id = ?")
                .bind(&id_str)
                .fetch_optional(&mut *tx)
                .await?;

        match existing {
            Some((existing_user,)) if existing_user != user_str => {
                tx.rollback().await?;
                return Err(DbError::Duplicate);
            }
            Some(_) => {
                sqlx::query(
                    "UPDATE devices SET name = ?, platform = ?, push_endpoint = COALESCE(?, push_endpoint), \
                     last_seen_at = ?, revoked_at = NULL WHERE id = ? AND user_id = ?",
                )
                .bind(&device.name)
                .bind(&device.platform)
                .bind(&device.push_endpoint)
                .bind(device.last_seen_at)
                .bind(&id_str)
                .bind(&user_str)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query(
                    "INSERT INTO devices (id, user_id, name, platform, push_endpoint, last_seen_at, revoked_at, created_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(&id_str)
                .bind(&user_str)
                .bind(&device.name)
                .bind(&device.platform)
                .bind(&device.push_endpoint)
                .bind(device.last_seen_at)
                .bind(device.revoked_at)
                .bind(device.created_at)
                .execute(&mut *tx)
                .await?;
            }
        }

        Self::insert_refresh_token(&mut tx, token).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn rotate_refresh_token(
        &self,
        presented_hash: &[u8; 32],
        next_token_id: Uuid,
        next_token_hash: &[u8; 32],
        next_expires_at: i64,
        now_ms: i64,
    ) -> Result<RotateRefreshOutcome, DbError> {
        let mut tx = begin_write(&self.pool).await?;

        let row: Option<SqliteRefreshRow> = sqlx::query_as(
            "SELECT id, user_id, device_id, family_id, generation, expires_at, used_at, revoked_at \
             FROM refresh_tokens WHERE token_hash = ?",
        )
        .bind(presented_hash.as_slice())
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(RotateRefreshOutcome::InvalidOrExpired);
        };

        let user_id = parse_uuid(&row.user_id)?;
        let device_id = parse_uuid(&row.device_id)?;
        let family_id = parse_uuid(&row.family_id)?;

        // Before the replay check: the tokens of a signed-out device are all
        // revoked, which is no sign of a stolen one.
        let device_revoked: Option<(Option<i64>,)> =
            sqlx::query_as("SELECT revoked_at FROM devices WHERE id = ? AND user_id = ?")
                .bind(&row.device_id)
                .bind(&row.user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((None,)) = device_revoked else {
            sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
            )
            .bind(now_ms)
            .bind(&row.family_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(RotateRefreshOutcome::DeviceRevoked);
        };

        // Replay of an already-used or already-revoked refresh token -> revoke ENTIRE family!
        if row.used_at.is_some() || row.revoked_at.is_some() {
            sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
            )
            .bind(now_ms)
            .bind(&row.family_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(RotateRefreshOutcome::ReplayDetected {
                user_id,
                device_id,
                family_id,
            });
        }

        if row.expires_at <= now_ms {
            sqlx::query("UPDATE refresh_tokens SET revoked_at = ? WHERE id = ?")
                .bind(now_ms)
                .bind(&row.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(RotateRefreshOutcome::InvalidOrExpired);
        }

        // Atomic compare-and-swap marking this token as used.
        let updated = sqlx::query(
            "UPDATE refresh_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL",
        )
        .bind(now_ms)
        .bind(&row.id)
        .execute(&mut *tx)
        .await?;

        if updated.rows_affected() == 0 {
            sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
            )
            .bind(now_ms)
            .bind(&row.family_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(RotateRefreshOutcome::ReplayDetected {
                user_id,
                device_id,
                family_id,
            });
        }

        let next_gen = row.generation.saturating_add(1);
        sqlx::query(
            "INSERT INTO refresh_tokens (id, user_id, device_id, family_id, generation, token_hash, expires_at, used_at, revoked_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)",
        )
        .bind(next_token_id.to_string())
        .bind(&row.user_id)
        .bind(&row.device_id)
        .bind(&row.family_id)
        .bind(next_gen)
        .bind(next_token_hash.as_slice())
        .bind(next_expires_at)
        .bind(now_ms)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE devices SET last_seen_at = ? WHERE id = ?")
            .bind(now_ms)
            .bind(&row.device_id)
            .execute(&mut *tx)
            .await?;

        let (auth_epoch,): (i64,) = sqlx::query_as("SELECT auth_epoch FROM users WHERE id = ?")
            .bind(&row.user_id)
            .fetch_one(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(RotateRefreshOutcome::Rotated {
            user_id,
            device_id,
            auth_epoch,
            family_id,
            generation: next_gen,
        })
    }

    async fn revoke_family(&self, family_id: Uuid, now_ms: i64) -> Result<u64, DbError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
        )
        .bind(now_ms)
        .bind(family_id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn record_security_audit(
        &self,
        owner_id: Uuid,
        device_id: Option<Uuid>,
        operation: &str,
        decision: &str,
        now_ms: i64,
    ) -> Result<(), DbError> {
        let mut tx = begin_write(&self.pool).await?;
        let owner_str = owner_id.to_string();

        let prev_row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT entry_hash FROM audit_events WHERE owner_id = ? ORDER BY seq DESC LIMIT 1",
        )
        .bind(&owner_str)
        .fetch_optional(&mut *tx)
        .await?;

        let prev_hash = prev_row
            .map(|(h,)| h)
            .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_vec());

        let principal_id = device_id.map(|d| format!("device:{d}"));
        let input = ValidatedAuditInput {
            owner_id,
            principal_id: principal_id.clone(),
            pk_ref: None,
            operation: operation.to_owned(),
            target_host: None,
            decision: decision.to_owned(),
            redaction_count: 0,
            timestamp_ms: now_ms,
        };
        let entry_hash = compute_audit_entry_hash(&prev_hash, &input);

        sqlx::query(
            "INSERT INTO audit_events (owner_id, principal_id, pk_ref, operation, target_host, decision, redaction_count, prev_hash, entry_hash, timestamp_ms) \
             VALUES (?, ?, NULL, ?, NULL, ?, 0, ?, ?, ?)",
        )
        .bind(&owner_str)
        .bind(&principal_id)
        .bind(operation)
        .bind(decision)
        .bind(&prev_hash)
        .bind(entry_hash.as_slice())
        .bind(now_ms)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL implementation
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct PostgresAuthSessionRepo {
    pub(super) pool: PgPool,
}

impl PostgresAuthSessionRepo {
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub(super) async fn insert_refresh_token(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        record: &RefreshTokenRecord,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO refresh_tokens (id, user_id, device_id, family_id, generation, token_hash, expires_at, used_at, revoked_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(record.id)
        .bind(record.user_id)
        .bind(record.device_id)
        .bind(record.family_id)
        .bind(record.generation)
        .bind(record.token_hash.as_slice())
        .bind(record.expires_at)
        .bind(record.used_at)
        .bind(record.revoked_at)
        .bind(record.created_at)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

#[derive(sqlx::FromRow)]
struct PgRefreshRow {
    id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    family_id: Uuid,
    generation: i64,
    expires_at: i64,
    used_at: Option<i64>,
    revoked_at: Option<i64>,
}

#[async_trait::async_trait]
impl AuthSessionRepository for PostgresAuthSessionRepo {
    async fn open_session(
        &self,
        device: &DeviceRecord,
        token: &RefreshTokenRecord,
        auth_epoch: i64,
    ) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        let current: Option<i64> =
            sqlx::query_scalar("SELECT auth_epoch FROM users WHERE id = $1 FOR SHARE")
                .bind(device.user_id)
                .fetch_optional(&mut *tx)
                .await?;
        if current != Some(auth_epoch) {
            tx.rollback().await?;
            return Ok(false);
        }
        let existing: Option<(Uuid,)> =
            sqlx::query_as("SELECT user_id FROM devices WHERE id = $1 FOR UPDATE")
                .bind(device.id)
                .fetch_optional(&mut *tx)
                .await?;

        match existing {
            Some((existing_user,)) if existing_user != device.user_id => {
                tx.rollback().await?;
                return Err(DbError::Duplicate);
            }
            Some(_) => {
                sqlx::query(
                    "UPDATE devices SET name = $1, platform = $2, push_endpoint = COALESCE($3, push_endpoint), \
                     last_seen_at = $4, revoked_at = NULL WHERE id = $5 AND user_id = $6",
                )
                .bind(&device.name)
                .bind(&device.platform)
                .bind(&device.push_endpoint)
                .bind(device.last_seen_at)
                .bind(device.id)
                .bind(device.user_id)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query(
                    "INSERT INTO devices (id, user_id, name, platform, push_endpoint, last_seen_at, revoked_at, created_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                )
                .bind(device.id)
                .bind(device.user_id)
                .bind(&device.name)
                .bind(&device.platform)
                .bind(&device.push_endpoint)
                .bind(device.last_seen_at)
                .bind(device.revoked_at)
                .bind(device.created_at)
                .execute(&mut *tx)
                .await?;
            }
        }

        Self::insert_refresh_token(&mut tx, token).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn rotate_refresh_token(
        &self,
        presented_hash: &[u8; 32],
        next_token_id: Uuid,
        next_token_hash: &[u8; 32],
        next_expires_at: i64,
        now_ms: i64,
    ) -> Result<RotateRefreshOutcome, DbError> {
        let mut tx = self.pool.begin().await?;

        // Locks the account first, in the same order as a password change or a
        // sign-out, so that neither can miss the token added below.
        sqlx::query(
            "SELECT 1 FROM users WHERE id = (SELECT user_id FROM refresh_tokens WHERE token_hash = $1) \
             FOR SHARE",
        )
        .bind(presented_hash.as_slice())
        .execute(&mut *tx)
        .await?;

        let row: Option<PgRefreshRow> = sqlx::query_as(
            "SELECT id, user_id, device_id, family_id, generation, expires_at, used_at, revoked_at \
             FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE",
        )
        .bind(presented_hash.as_slice())
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(RotateRefreshOutcome::InvalidOrExpired);
        };

        let device_revoked: Option<(Option<i64>,)> =
            sqlx::query_as("SELECT revoked_at FROM devices WHERE id = $1 AND user_id = $2")
                .bind(row.device_id)
                .bind(row.user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((None,)) = device_revoked else {
            sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $1) WHERE family_id = $2",
            )
            .bind(now_ms)
            .bind(row.family_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(RotateRefreshOutcome::DeviceRevoked);
        };

        if row.used_at.is_some() || row.revoked_at.is_some() {
            sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $1) WHERE family_id = $2",
            )
            .bind(now_ms)
            .bind(row.family_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(RotateRefreshOutcome::ReplayDetected {
                user_id: row.user_id,
                device_id: row.device_id,
                family_id: row.family_id,
            });
        }

        if row.expires_at <= now_ms {
            sqlx::query("UPDATE refresh_tokens SET revoked_at = $1 WHERE id = $2")
                .bind(now_ms)
                .bind(row.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(RotateRefreshOutcome::InvalidOrExpired);
        }

        sqlx::query("UPDATE refresh_tokens SET used_at = $1 WHERE id = $2")
            .bind(now_ms)
            .bind(row.id)
            .execute(&mut *tx)
            .await?;

        let next_gen = row.generation.saturating_add(1);
        sqlx::query(
            "INSERT INTO refresh_tokens (id, user_id, device_id, family_id, generation, token_hash, expires_at, used_at, revoked_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, NULL, $8)",
        )
        .bind(next_token_id)
        .bind(row.user_id)
        .bind(row.device_id)
        .bind(row.family_id)
        .bind(next_gen)
        .bind(next_token_hash.as_slice())
        .bind(next_expires_at)
        .bind(now_ms)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE devices SET last_seen_at = $1 WHERE id = $2")
            .bind(now_ms)
            .bind(row.device_id)
            .execute(&mut *tx)
            .await?;

        let (auth_epoch,): (i64,) = sqlx::query_as("SELECT auth_epoch FROM users WHERE id = $1")
            .bind(row.user_id)
            .fetch_one(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(RotateRefreshOutcome::Rotated {
            user_id: row.user_id,
            device_id: row.device_id,
            auth_epoch,
            family_id: row.family_id,
            generation: next_gen,
        })
    }

    async fn revoke_family(&self, family_id: Uuid, now_ms: i64) -> Result<u64, DbError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $1) WHERE family_id = $2",
        )
        .bind(now_ms)
        .bind(family_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn record_security_audit(
        &self,
        owner_id: Uuid,
        device_id: Option<Uuid>,
        operation: &str,
        decision: &str,
        now_ms: i64,
    ) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;

        let prev_row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT entry_hash FROM audit_events WHERE owner_id = $1 ORDER BY seq DESC LIMIT 1",
        )
        .bind(owner_id)
        .fetch_optional(&mut *tx)
        .await?;

        let prev_hash = prev_row
            .map(|(h,)| h)
            .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_vec());

        let principal_id = device_id.map(|d| format!("device:{d}"));
        let input = ValidatedAuditInput {
            owner_id,
            principal_id: principal_id.clone(),
            pk_ref: None,
            operation: operation.to_owned(),
            target_host: None,
            decision: decision.to_owned(),
            redaction_count: 0,
            timestamp_ms: now_ms,
        };
        let entry_hash = compute_audit_entry_hash(&prev_hash, &input);

        sqlx::query(
            "INSERT INTO audit_events (owner_id, principal_id, pk_ref, operation, target_host, decision, redaction_count, prev_hash, entry_hash, timestamp_ms) \
             VALUES ($1, $2, NULL, $3, NULL, $4, 0, $5, $6, $7)",
        )
        .bind(owner_id)
        .bind(&principal_id)
        .bind(operation)
        .bind(decision)
        .bind(&prev_hash)
        .bind(entry_hash.as_slice())
        .bind(now_ms)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }
}
