//! PostgreSQL implementation of [`SendRepository`].
//!
//! PostgreSQL has a native `UUID` type, so UUIDs are bound and decoded directly
//! by `sqlx`. Share tokens are stored as their 32-byte SHA-256 hash in the
//! `share_token_hash` `BYTEA` column, never in plaintext.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::{
    CreateSend, SendError, SendKind, SendPayload, SendRepository, decode_error, hash_share_token,
    map_sqlx, validate_create, verify_password_verifier,
};

/// [`SendRepository`] backed by a PostgreSQL connection pool.
#[derive(Clone)]
pub struct PostgresSendRepo {
    pool: PgPool,
}

impl PostgresSendRepo {
    /// Wraps an existing connection pool.
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Returns the underlying connection pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

const SELECT_COLUMNS: &str = "id, kind, envelope, blob_key, password_verifier, \
     max_access_count, access_count, expires_at";

struct SendRow {
    id: Uuid,
    kind: SendKind,
    envelope: Vec<u8>,
    blob_key: Option<String>,
    password_verifier: Option<Vec<u8>>,
    max_access_count: Option<i32>,
    access_count: i32,
    expires_at: i64,
}

impl SendRow {
    fn try_from_row(row: sqlx::postgres::PgRow) -> Result<Self, SendError> {
        let kind_raw: String = row.try_get("kind").map_err(map_sqlx)?;
        let kind = SendKind::parse(&kind_raw).ok_or_else(|| decode_error("unknown send kind"))?;
        Ok(Self {
            id: row.try_get("id").map_err(map_sqlx)?,
            kind,
            envelope: row.try_get("envelope").map_err(map_sqlx)?,
            blob_key: row.try_get("blob_key").map_err(map_sqlx)?,
            password_verifier: row.try_get("password_verifier").map_err(map_sqlx)?,
            max_access_count: row.try_get("max_access_count").map_err(map_sqlx)?,
            access_count: row.try_get("access_count").map_err(map_sqlx)?,
            expires_at: row.try_get("expires_at").map_err(map_sqlx)?,
        })
    }
}

#[async_trait::async_trait]
impl SendRepository for PostgresSendRepo {
    async fn create_send(&self, send: &CreateSend) -> Result<Uuid, SendError> {
        validate_create(send)?;

        let token_hash = hash_share_token(&send.share_token);
        let result = sqlx::query(
            "INSERT INTO sends (id, owner_id, share_token_hash, kind, envelope, blob_key, \
             password_verifier, max_access_count, access_count, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, $9, $10)",
        )
        .bind(send.id)
        .bind(send.owner_id)
        .bind(token_hash.as_slice())
        .bind(send.kind.as_str())
        .bind(send.envelope.as_slice())
        .bind(send.blob_key.as_deref())
        .bind(send.password_verifier.as_deref())
        .bind(send.max_access_count)
        .bind(send.expires_at)
        .bind(send.now_ms)
        .execute(&self.pool)
        .await;

        match result {
            Ok(_) => Ok(send.id),
            Err(err) if is_unique_violation(&err) => Err(SendError::InvalidInput(
                "share_token already exists".to_owned(),
            )),
            Err(err) => Err(map_sqlx(err)),
        }
    }

    async fn access_send(
        &self,
        share_token: &str,
        password_verifier: Option<&[u8]>,
        now_ms: i64,
    ) -> Result<SendPayload, SendError> {
        let token_hash = hash_share_token(share_token);
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;

        let query =
            format!("SELECT {SELECT_COLUMNS} FROM sends WHERE share_token_hash = $1 FOR UPDATE");
        let row = sqlx::query(&query)
            .bind(token_hash.as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;

        let Some(row) = row else {
            tx.commit().await.map_err(map_sqlx)?;
            return Err(SendError::NotFound);
        };
        let row = SendRow::try_from_row(row)?;

        // Expired: hard-purge atomically, then behave as if it never existed.
        if row.expires_at <= now_ms {
            sqlx::query("DELETE FROM sends WHERE id = $1")
                .bind(row.id)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
            tx.commit().await.map_err(map_sqlx)?;
            return Err(SendError::NotFound);
        }

        // Password-protected: reject without burning an access.
        if let Some(expected) = row.password_verifier.as_deref()
            && !verify_password_verifier(expected, password_verifier)
        {
            tx.rollback().await.map_err(map_sqlx)?;
            return Err(SendError::Unauthorized);
        }

        let new_count = row.access_count.saturating_add(1);
        let purged_after_access = row.max_access_count.is_some_and(|max| new_count >= max);

        if purged_after_access {
            sqlx::query("DELETE FROM sends WHERE id = $1")
                .bind(row.id)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        } else {
            sqlx::query("UPDATE sends SET access_count = $1 WHERE id = $2")
                .bind(new_count)
                .bind(row.id)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        }
        tx.commit().await.map_err(map_sqlx)?;

        Ok(SendPayload {
            id: row.id,
            kind: row.kind,
            envelope: row.envelope,
            blob_key: row.blob_key,
            access_count: new_count,
            max_access_count: row.max_access_count,
            expires_at: row.expires_at,
            purged_after_access,
        })
    }

    async fn delete_send(&self, owner_id: Uuid, id: Uuid) -> Result<bool, SendError> {
        let result = sqlx::query("DELETE FROM sends WHERE id = $1 AND owner_id = $2")
            .bind(id)
            .bind(owner_id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(result.rows_affected() > 0)
    }

    async fn purge_expired(&self, now_ms: i64) -> Result<u64, SendError> {
        let result = sqlx::query("DELETE FROM sends WHERE expires_at <= $1")
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(result.rows_affected())
    }
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(|database_error| database_error.is_unique_violation())
}
