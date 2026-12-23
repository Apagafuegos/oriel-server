//! What an account can change about itself: the password, two-step sign-in and
//! the list of devices. For `SQLite` and `PostgreSQL`.

use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::repo::{
        DeviceRecord, PostgresAuthSessionRepo, RefreshTokenRecord, SqliteAuthSessionRepo,
        parse_uuid,
    },
    db::{DbError, sqlite::begin_write},
};

/// A new password as the server sees it.
#[derive(Debug, Clone)]
pub struct PasswordUpdate {
    pub user_id: Uuid,
    /// The change counts only while this is still the account's epoch.
    pub auth_epoch: i64,
    pub opaque_record: Vec<u8>,
    pub kdf_params_json: String,
    pub account_wrap: Vec<u8>,
    /// First token of the only session that stays, the one of `device_id`.
    pub session: RefreshTokenRecord,
    pub now_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordUpdated {
    pub auth_epoch: i64,
    pub signed_out: Vec<Uuid>,
}

/// Two-step sign-in of an account that has it on.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpState {
    /// Encrypted with the server's MFA key.
    pub sealed_secret: Vec<u8>,
    pub last_step: Option<i64>,
    pub recovery_codes: usize,
}

#[async_trait::async_trait]
pub trait AccountRepository: Send + Sync {
    /// Whether `device_id` is signed in and `auth_epoch` is still current.
    async fn session_is_active(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        auth_epoch: i64,
    ) -> Result<bool, DbError>;

    /// Replaces the password and signs out every other device, all or nothing.
    /// `None` if the epoch has moved on.
    async fn change_password(
        &self,
        update: &PasswordUpdate,
    ) -> Result<Option<PasswordUpdated>, DbError>;

    /// Devices that can still get new tokens, the last used one first.
    async fn list_devices(&self, user_id: Uuid, now_ms: i64) -> Result<Vec<DeviceRecord>, DbError>;

    /// `false` if the account has no such signed-in device.
    async fn sign_out_device(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        now_ms: i64,
    ) -> Result<bool, DbError>;

    /// `None` while two-step sign-in is off.
    async fn totp_state(&self, user_id: Uuid) -> Result<Option<TotpState>, DbError>;

    /// `false` if it is on already.
    async fn enable_totp(
        &self,
        user_id: Uuid,
        sealed_secret: &[u8],
        used_step: i64,
        recovery_hashes: &[[u8; 32]],
    ) -> Result<bool, DbError>;

    /// Records a time step as used. `false` if it, or a later one, was used before.
    async fn use_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool, DbError>;

    /// Removes the code. `false` if there is none with this hash.
    async fn use_recovery_code(&self, user_id: Uuid, hash: &[u8; 32]) -> Result<bool, DbError>;

    /// `false` while two-step sign-in is off.
    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        recovery_hashes: &[[u8; 32]],
    ) -> Result<bool, DbError>;

    /// `false` if it is off already.
    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, DbError>;
}

#[async_trait::async_trait]
impl AccountRepository for SqliteAuthSessionRepo {
    async fn session_is_active(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        auth_epoch: i64,
    ) -> Result<bool, DbError> {
        let row = sqlx::query(
            "SELECT 1 FROM devices JOIN users ON users.id = devices.user_id \
             WHERE devices.id = ? AND devices.user_id = ? AND devices.revoked_at IS NULL \
             AND users.auth_epoch = ?",
        )
        .bind(device_id.to_string())
        .bind(user_id.to_string())
        .bind(auth_epoch)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    async fn change_password(
        &self,
        update: &PasswordUpdate,
    ) -> Result<Option<PasswordUpdated>, DbError> {
        let mut tx = begin_write(&self.pool).await?;
        let epoch: Option<i64> = sqlx::query_scalar(
            "UPDATE users SET opaque_record = ?, kdf_params_json = ?, account_wrap = ?, \
             auth_epoch = auth_epoch + 1, updated_at = ? WHERE id = ? AND auth_epoch = ? \
             RETURNING auth_epoch",
        )
        .bind(update.opaque_record.as_slice())
        .bind(&update.kdf_params_json)
        .bind(update.account_wrap.as_slice())
        .bind(update.now_ms)
        .bind(update.user_id.to_string())
        .bind(update.auth_epoch)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(auth_epoch) = epoch else {
            tx.rollback().await?;
            return Ok(None);
        };

        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(update.now_ms)
        .bind(update.user_id.to_string())
        .execute(&mut *tx)
        .await?;
        let signed_out: Vec<String> = sqlx::query_scalar(
            "UPDATE devices SET revoked_at = ? WHERE user_id = ? AND id <> ? \
             AND revoked_at IS NULL RETURNING id",
        )
        .bind(update.now_ms)
        .bind(update.user_id.to_string())
        .bind(update.session.device_id.to_string())
        .fetch_all(&mut *tx)
        .await?;
        Self::insert_refresh_token(&mut tx, &update.session).await?;
        tx.commit().await?;
        Ok(Some(PasswordUpdated {
            auth_epoch,
            signed_out: signed_out
                .iter()
                .map(|id| parse_uuid(id))
                .collect::<Result<_, _>>()?,
        }))
    }

    async fn list_devices(&self, user_id: Uuid, now_ms: i64) -> Result<Vec<DeviceRecord>, DbError> {
        sqlx::query(
            "SELECT id, name, platform, push_endpoint, last_seen_at, created_at FROM devices \
             WHERE user_id = ? AND revoked_at IS NULL AND EXISTS (\
             SELECT 1 FROM refresh_tokens WHERE refresh_tokens.device_id = devices.id \
             AND refresh_tokens.used_at IS NULL AND refresh_tokens.revoked_at IS NULL \
             AND refresh_tokens.expires_at > ?) ORDER BY last_seen_at DESC, id",
        )
        .bind(user_id.to_string())
        .bind(now_ms)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|row| {
            Ok(DeviceRecord {
                id: parse_uuid(row.try_get("id")?)?,
                user_id,
                name: row.try_get("name")?,
                platform: row.try_get("platform")?,
                push_endpoint: row.try_get("push_endpoint")?,
                last_seen_at: row.try_get("last_seen_at")?,
                revoked_at: None,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect()
    }

    async fn sign_out_device(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        now_ms: i64,
    ) -> Result<bool, DbError> {
        let mut tx = begin_write(&self.pool).await?;
        let device = sqlx::query(
            "UPDATE devices SET revoked_at = ? WHERE id = ? AND user_id = ? \
             AND revoked_at IS NULL",
        )
        .bind(now_ms)
        .bind(device_id.to_string())
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await?;
        if device.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
        )
        .bind(now_ms)
        .bind(device_id.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn totp_state(&self, user_id: Uuid) -> Result<Option<TotpState>, DbError> {
        let row = sqlx::query(
            "SELECT mfa_totp_encrypted, mfa_totp_last_step, \
             (SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id = users.id) AS codes \
             FROM users WHERE id = ? AND mfa_totp_encrypted IS NOT NULL",
        )
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            let codes: i64 = row.try_get("codes")?;
            Ok(TotpState {
                sealed_secret: row.try_get("mfa_totp_encrypted")?,
                last_step: row.try_get("mfa_totp_last_step")?,
                recovery_codes: usize::try_from(codes).unwrap_or(0),
            })
        })
        .transpose()
    }

    async fn enable_totp(
        &self,
        user_id: Uuid,
        sealed_secret: &[u8],
        used_step: i64,
        recovery_hashes: &[[u8; 32]],
    ) -> Result<bool, DbError> {
        let mut tx = begin_write(&self.pool).await?;
        let user = sqlx::query(
            "UPDATE users SET mfa_totp_encrypted = ?, mfa_totp_last_step = ? \
             WHERE id = ? AND mfa_totp_encrypted IS NULL",
        )
        .bind(sealed_secret)
        .bind(used_step)
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await?;
        if user.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        Self::write_recovery_codes(&mut tx, user_id, recovery_hashes).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn use_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool, DbError> {
        let user = sqlx::query(
            "UPDATE users SET mfa_totp_last_step = ? WHERE id = ? \
             AND mfa_totp_encrypted IS NOT NULL \
             AND (mfa_totp_last_step IS NULL OR mfa_totp_last_step < ?)",
        )
        .bind(step)
        .bind(user_id.to_string())
        .bind(step)
        .execute(&self.pool)
        .await?;
        Ok(user.rows_affected() == 1)
    }

    async fn use_recovery_code(&self, user_id: Uuid, hash: &[u8; 32]) -> Result<bool, DbError> {
        let code =
            sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = ? AND code_hash = ?")
                .bind(user_id.to_string())
                .bind(hash.as_slice())
                .execute(&self.pool)
                .await?;
        Ok(code.rows_affected() == 1)
    }

    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        recovery_hashes: &[[u8; 32]],
    ) -> Result<bool, DbError> {
        let mut tx = begin_write(&self.pool).await?;
        let on = sqlx::query("SELECT 1 FROM users WHERE id = ? AND mfa_totp_encrypted IS NOT NULL")
            .bind(user_id.to_string())
            .fetch_optional(&mut *tx)
            .await?;
        if on.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }
        Self::write_recovery_codes(&mut tx, user_id, recovery_hashes).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, DbError> {
        let mut tx = begin_write(&self.pool).await?;
        let user = sqlx::query(
            "UPDATE users SET mfa_totp_encrypted = NULL, mfa_totp_last_step = NULL \
             WHERE id = ? AND mfa_totp_encrypted IS NOT NULL",
        )
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await?;
        if user.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        Self::write_recovery_codes(&mut tx, user_id, &[]).await?;
        tx.commit().await?;
        Ok(true)
    }
}

impl SqliteAuthSessionRepo {
    async fn write_recovery_codes(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        user_id: Uuid,
        hashes: &[[u8; 32]],
    ) -> Result<(), DbError> {
        sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = ?")
            .bind(user_id.to_string())
            .execute(&mut **tx)
            .await?;
        for hash in hashes {
            sqlx::query("INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (?, ?)")
                .bind(user_id.to_string())
                .bind(hash.as_slice())
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl AccountRepository for PostgresAuthSessionRepo {
    async fn session_is_active(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        auth_epoch: i64,
    ) -> Result<bool, DbError> {
        let row = sqlx::query(
            "SELECT 1 FROM devices JOIN users ON users.id = devices.user_id \
             WHERE devices.id = $1 AND devices.user_id = $2 AND devices.revoked_at IS NULL \
             AND users.auth_epoch = $3",
        )
        .bind(device_id)
        .bind(user_id)
        .bind(auth_epoch)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    async fn change_password(
        &self,
        update: &PasswordUpdate,
    ) -> Result<Option<PasswordUpdated>, DbError> {
        let mut tx = self.pool.begin().await?;
        let epoch: Option<i64> = sqlx::query_scalar(
            "UPDATE users SET opaque_record = $1, kdf_params_json = $2, account_wrap = $3, \
             auth_epoch = auth_epoch + 1, updated_at = $4 WHERE id = $5 AND auth_epoch = $6 \
             RETURNING auth_epoch",
        )
        .bind(update.opaque_record.as_slice())
        .bind(&update.kdf_params_json)
        .bind(update.account_wrap.as_slice())
        .bind(update.now_ms)
        .bind(update.user_id)
        .bind(update.auth_epoch)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(auth_epoch) = epoch else {
            tx.rollback().await?;
            return Ok(None);
        };

        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL",
        )
        .bind(update.now_ms)
        .bind(update.user_id)
        .execute(&mut *tx)
        .await?;
        let signed_out: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE devices SET revoked_at = $1 WHERE user_id = $2 AND id <> $3 \
             AND revoked_at IS NULL RETURNING id",
        )
        .bind(update.now_ms)
        .bind(update.user_id)
        .bind(update.session.device_id)
        .fetch_all(&mut *tx)
        .await?;
        Self::insert_refresh_token(&mut tx, &update.session).await?;
        tx.commit().await?;
        Ok(Some(PasswordUpdated {
            auth_epoch,
            signed_out,
        }))
    }

    async fn list_devices(&self, user_id: Uuid, now_ms: i64) -> Result<Vec<DeviceRecord>, DbError> {
        sqlx::query(
            "SELECT id, name, platform, push_endpoint, last_seen_at, created_at FROM devices \
             WHERE user_id = $1 AND revoked_at IS NULL AND EXISTS (\
             SELECT 1 FROM refresh_tokens WHERE refresh_tokens.device_id = devices.id \
             AND refresh_tokens.used_at IS NULL AND refresh_tokens.revoked_at IS NULL \
             AND refresh_tokens.expires_at > $2) ORDER BY last_seen_at DESC, id",
        )
        .bind(user_id)
        .bind(now_ms)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|row| {
            Ok(DeviceRecord {
                id: row.try_get("id")?,
                user_id,
                name: row.try_get("name")?,
                platform: row.try_get("platform")?,
                push_endpoint: row.try_get("push_endpoint")?,
                last_seen_at: row.try_get("last_seen_at")?,
                revoked_at: None,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect()
    }

    async fn sign_out_device(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        now_ms: i64,
    ) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        // Also taken by a refresh, which otherwise could add a token meanwhile.
        sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        let device = sqlx::query(
            "UPDATE devices SET revoked_at = $1 WHERE id = $2 AND user_id = $3 \
             AND revoked_at IS NULL",
        )
        .bind(now_ms)
        .bind(device_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        if device.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $1 WHERE device_id = $2 AND revoked_at IS NULL",
        )
        .bind(now_ms)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn totp_state(&self, user_id: Uuid) -> Result<Option<TotpState>, DbError> {
        let row = sqlx::query(
            "SELECT mfa_totp_encrypted, mfa_totp_last_step, \
             (SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id = users.id) AS codes \
             FROM users WHERE id = $1 AND mfa_totp_encrypted IS NOT NULL",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            let codes: i64 = row.try_get("codes")?;
            Ok(TotpState {
                sealed_secret: row.try_get("mfa_totp_encrypted")?,
                last_step: row.try_get("mfa_totp_last_step")?,
                recovery_codes: usize::try_from(codes).unwrap_or(0),
            })
        })
        .transpose()
    }

    async fn enable_totp(
        &self,
        user_id: Uuid,
        sealed_secret: &[u8],
        used_step: i64,
        recovery_hashes: &[[u8; 32]],
    ) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        let user = sqlx::query(
            "UPDATE users SET mfa_totp_encrypted = $1, mfa_totp_last_step = $2 \
             WHERE id = $3 AND mfa_totp_encrypted IS NULL",
        )
        .bind(sealed_secret)
        .bind(used_step)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        if user.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        Self::write_recovery_codes(&mut tx, user_id, recovery_hashes).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn use_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool, DbError> {
        let user = sqlx::query(
            "UPDATE users SET mfa_totp_last_step = $1 WHERE id = $2 \
             AND mfa_totp_encrypted IS NOT NULL \
             AND (mfa_totp_last_step IS NULL OR mfa_totp_last_step < $3)",
        )
        .bind(step)
        .bind(user_id)
        .bind(step)
        .execute(&self.pool)
        .await?;
        Ok(user.rows_affected() == 1)
    }

    async fn use_recovery_code(&self, user_id: Uuid, hash: &[u8; 32]) -> Result<bool, DbError> {
        let code =
            sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = $1 AND code_hash = $2")
                .bind(user_id)
                .bind(hash.as_slice())
                .execute(&self.pool)
                .await?;
        Ok(code.rows_affected() == 1)
    }

    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        recovery_hashes: &[[u8; 32]],
    ) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        let on = sqlx::query(
            "SELECT 1 FROM users WHERE id = $1 AND mfa_totp_encrypted IS NOT NULL FOR UPDATE",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        if on.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }
        Self::write_recovery_codes(&mut tx, user_id, recovery_hashes).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn disable_totp(&self, user_id: Uuid) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        let user = sqlx::query(
            "UPDATE users SET mfa_totp_encrypted = NULL, mfa_totp_last_step = NULL \
             WHERE id = $1 AND mfa_totp_encrypted IS NOT NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        if user.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        Self::write_recovery_codes(&mut tx, user_id, &[]).await?;
        tx.commit().await?;
        Ok(true)
    }
}

impl PostgresAuthSessionRepo {
    async fn write_recovery_codes(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user_id: Uuid,
        hashes: &[[u8; 32]],
    ) -> Result<(), DbError> {
        sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
        for hash in hashes {
            sqlx::query("INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1, $2)")
                .bind(user_id)
                .bind(hash.as_slice())
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }
}
