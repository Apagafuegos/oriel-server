//! SQLite implementation of [`OrgRepository`] enforcing hybrid admin signatures,
//! collection RBAC, and the Emergency Access wait-period state machine.

use oriel_crypto::XWING_CIPHERTEXT_LEN;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use super::{
    CollectionMemberGrant, CollectionRecord, CollectionRole, CreateCollectionRequest,
    EmergencyAccessRecord, EmergencyAccessStatus, MAX_EMERGENCY_WAIT_HOURS,
    MIN_EMERGENCY_WAIT_HOURS, MS_PER_HOUR, OrgError, OrgRepository, OrganizationRecord,
    verify_collection_member_grant,
};
use crate::db::{DbError, sqlite::begin_write};

#[derive(Clone)]
pub struct SqliteOrgRepo {
    pool: SqlitePool,
}

impl SqliteOrgRepo {
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    async fn user_signing_keys(&self, user_id: Uuid) -> Result<(Vec<u8>, Vec<u8>), OrgError> {
        let row: Option<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT public_ed25519, public_mldsa65 FROM users WHERE id = ?")
                .bind(user_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(DbError::from)?;
        row.ok_or(OrgError::NotFound)
    }
}

fn parse_uuid(value: &str) -> Result<Uuid, OrgError> {
    Uuid::parse_str(value)
        .map_err(|err| OrgError::Db(DbError::Sqlx(sqlx::Error::Decode(Box::new(err)))))
}

#[async_trait::async_trait]
impl OrgRepository for SqliteOrgRepo {
    async fn create_organization(
        &self,
        id: Uuid,
        owner_id: Uuid,
        name_envelope: Vec<u8>,
        now_ms: i64,
    ) -> Result<OrganizationRecord, OrgError> {
        if name_envelope.is_empty() {
            return Err(OrgError::InvalidCryptoMaterial(
                "name_envelope must not be empty".to_owned(),
            ));
        }

        sqlx::query(
            "INSERT INTO organizations (id, name_envelope, owner_id, created_at) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(name_envelope.as_slice())
        .bind(owner_id.to_string())
        .bind(now_ms)
        .execute(&self.pool)
        .await
        .map_err(DbError::from)?;

        Ok(OrganizationRecord {
            id,
            owner_id,
            name_envelope,
            created_at: now_ms,
        })
    }

    async fn create_collection(
        &self,
        req: &CreateCollectionRequest,
    ) -> Result<CollectionRecord, OrgError> {
        if req.name_envelope.is_empty() {
            return Err(OrgError::InvalidCryptoMaterial(
                "name_envelope must not be empty".to_owned(),
            ));
        }

        // Verify caller owns the organization.
        let org_owner: Option<String> =
            sqlx::query_scalar("SELECT owner_id FROM organizations WHERE id = ?")
                .bind(req.organization_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(DbError::from)?;
        let Some(org_owner) = org_owner else {
            return Err(OrgError::NotFound);
        };
        if parse_uuid(&org_owner)? != req.creator_id {
            return Err(OrgError::Forbidden);
        }

        let creator_grant = CollectionMemberGrant {
            collection_id: req.id,
            user_id: req.creator_id,
            role: CollectionRole::Admin,
            wrapped_collection_key: req.creator_wrapped_key.clone(),
            admin_signature: req.creator_signature.clone(),
            invited_by: req.creator_id,
            created_at: req.now_ms,
        };
        let (ed_pk, mldsa_pk) = self.user_signing_keys(req.creator_id).await?;
        verify_collection_member_grant(&ed_pk, &mldsa_pk, &creator_grant)?;

        let mut tx = self.pool.begin().await.map_err(DbError::from)?;
        sqlx::query(
            "INSERT INTO collections (id, organization_id, name_envelope, created_at) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(req.id.to_string())
        .bind(req.organization_id.to_string())
        .bind(req.name_envelope.as_slice())
        .bind(req.now_ms)
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;

        sqlx::query(
            "INSERT INTO collection_members \
             (collection_id, user_id, role, wrapped_collection_key, admin_signature, invited_by, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(req.id.to_string())
        .bind(req.creator_id.to_string())
        .bind(CollectionRole::Admin.as_str())
        .bind(creator_grant.wrapped_collection_key.as_slice())
        .bind(creator_grant.admin_signature.as_slice())
        .bind(req.creator_id.to_string())
        .bind(req.now_ms)
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;

        tx.commit().await.map_err(DbError::from)?;
        Ok(CollectionRecord {
            id: req.id,
            organization_id: req.organization_id,
            name_envelope: req.name_envelope.clone(),
            created_at: req.now_ms,
        })
    }

    async fn add_collection_member(&self, grant: &CollectionMemberGrant) -> Result<(), OrgError> {
        // Inviter MUST hold Admin role on the collection.
        self.authorize_collection_access(
            grant.invited_by,
            grant.collection_id,
            CollectionRole::Admin,
        )
        .await?;

        // Cryptographically verify inviter's dual Ed25519 + ML-DSA-65 signature over the grant.
        let (ed_pk, mldsa_pk) = self.user_signing_keys(grant.invited_by).await?;
        verify_collection_member_grant(&ed_pk, &mldsa_pk, grant)?;

        sqlx::query(
            "INSERT INTO collection_members \
             (collection_id, user_id, role, wrapped_collection_key, admin_signature, invited_by, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(collection_id, user_id) DO UPDATE SET \
             role = excluded.role, \
             wrapped_collection_key = excluded.wrapped_collection_key, \
             admin_signature = excluded.admin_signature, \
             invited_by = excluded.invited_by",
        )
        .bind(grant.collection_id.to_string())
        .bind(grant.user_id.to_string())
        .bind(grant.role.as_str())
        .bind(grant.wrapped_collection_key.as_slice())
        .bind(grant.admin_signature.as_slice())
        .bind(grant.invited_by.to_string())
        .bind(grant.created_at)
        .execute(&self.pool)
        .await
        .map_err(DbError::from)?;

        Ok(())
    }

    async fn get_collection_member(
        &self,
        collection_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<CollectionMemberGrant>, OrgError> {
        let row = sqlx::query(
            "SELECT role, wrapped_collection_key, admin_signature, invited_by, created_at \
             FROM collection_members WHERE collection_id = ? AND user_id = ?",
        )
        .bind(collection_id.to_string())
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(DbError::from)?;

        let Some(row) = row else {
            return Ok(None);
        };

        let role_raw: String = row.try_get("role").map_err(DbError::from)?;
        let role = CollectionRole::parse(&role_raw)
            .ok_or_else(|| OrgError::InvalidState(format!("unknown role {role_raw}")))?;
        let invited_by_raw: String = row.try_get("invited_by").map_err(DbError::from)?;

        Ok(Some(CollectionMemberGrant {
            collection_id,
            user_id,
            role,
            wrapped_collection_key: row
                .try_get("wrapped_collection_key")
                .map_err(DbError::from)?,
            admin_signature: row.try_get("admin_signature").map_err(DbError::from)?,
            invited_by: parse_uuid(&invited_by_raw)?,
            created_at: row.try_get("created_at").map_err(DbError::from)?,
        }))
    }

    async fn authorize_collection_access(
        &self,
        user_id: Uuid,
        collection_id: Uuid,
        required: CollectionRole,
    ) -> Result<CollectionRole, OrgError> {
        let role_raw: Option<String> = sqlx::query_scalar(
            "SELECT role FROM collection_members WHERE collection_id = ? AND user_id = ?",
        )
        .bind(collection_id.to_string())
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(DbError::from)?;

        let Some(role_raw) = role_raw else {
            return Err(OrgError::Forbidden);
        };
        let role = CollectionRole::parse(&role_raw).ok_or(OrgError::Forbidden)?;
        if role.satisfies(required) {
            Ok(role)
        } else {
            Err(OrgError::Forbidden)
        }
    }

    async fn invite_emergency_access(
        &self,
        id: Uuid,
        grantor_id: Uuid,
        grantee_id: Uuid,
        wait_hours: i32,
        now_ms: i64,
    ) -> Result<EmergencyAccessRecord, OrgError> {
        if grantor_id == grantee_id {
            return Err(OrgError::InvalidState(
                "grantor and grantee must be distinct users".to_owned(),
            ));
        }
        if !(MIN_EMERGENCY_WAIT_HOURS..=MAX_EMERGENCY_WAIT_HOURS).contains(&wait_hours) {
            return Err(OrgError::InvalidState(format!(
                "wait_hours must be in {MIN_EMERGENCY_WAIT_HOURS}..={MAX_EMERGENCY_WAIT_HOURS}"
            )));
        }

        sqlx::query(
            "INSERT INTO emergency_access \
             (id, grantor_id, grantee_id, wait_hours, status, requested_at, recovery_envelope, created_at, updated_at) \
             VALUES (?, ?, ?, ?, 'invited', NULL, NULL, ?, ?)",
        )
        .bind(id.to_string())
        .bind(grantor_id.to_string())
        .bind(grantee_id.to_string())
        .bind(wait_hours)
        .bind(now_ms)
        .bind(now_ms)
        .execute(&self.pool)
        .await
        .map_err(DbError::from)?;

        Ok(EmergencyAccessRecord {
            id,
            grantor_id,
            grantee_id,
            wait_hours,
            status: EmergencyAccessStatus::Invited,
            requested_at: None,
            has_recovery_envelope: false,
            created_at: now_ms,
            updated_at: now_ms,
        })
    }

    async fn confirm_emergency_access(
        &self,
        id: Uuid,
        grantor_id: Uuid,
        recovery_envelope: Vec<u8>,
        now_ms: i64,
    ) -> Result<EmergencyAccessRecord, OrgError> {
        if recovery_envelope.len() < XWING_CIPHERTEXT_LEN {
            return Err(OrgError::InvalidCryptoMaterial(
                "recovery_envelope shorter than X-Wing ciphertext".to_owned(),
            ));
        }

        let mut tx = begin_write(&self.pool).await.map_err(DbError::from)?;
        let row = sqlx::query(
            "SELECT grantor_id, grantee_id, wait_hours, status, created_at \
             FROM emergency_access WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(DbError::from)?;
        let Some(row) = row else {
            return Err(OrgError::NotFound);
        };

        let stored_grantor = parse_uuid(
            &row.try_get::<String, _>("grantor_id")
                .map_err(DbError::from)?,
        )?;
        if stored_grantor != grantor_id {
            return Err(OrgError::Forbidden);
        }
        let status_raw: String = row.try_get("status").map_err(DbError::from)?;
        if status_raw != EmergencyAccessStatus::Invited.as_str() {
            return Err(OrgError::InvalidState(format!(
                "cannot confirm emergency access from status '{status_raw}'"
            )));
        }

        sqlx::query(
            "UPDATE emergency_access SET status = 'confirmed', recovery_envelope = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(recovery_envelope.as_slice())
        .bind(now_ms)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;

        Ok(EmergencyAccessRecord {
            id,
            grantor_id,
            grantee_id: parse_uuid(
                &row.try_get::<String, _>("grantee_id")
                    .map_err(DbError::from)?,
            )?,
            wait_hours: row.try_get("wait_hours").map_err(DbError::from)?,
            status: EmergencyAccessStatus::Confirmed,
            requested_at: None,
            has_recovery_envelope: true,
            created_at: row.try_get("created_at").map_err(DbError::from)?,
            updated_at: now_ms,
        })
    }

    async fn request_emergency_access(
        &self,
        id: Uuid,
        grantee_id: Uuid,
        now_ms: i64,
    ) -> Result<EmergencyAccessRecord, OrgError> {
        let mut tx = begin_write(&self.pool).await.map_err(DbError::from)?;
        let row = sqlx::query(
            "SELECT grantor_id, grantee_id, wait_hours, status, recovery_envelope, created_at \
             FROM emergency_access WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(DbError::from)?;
        let Some(row) = row else {
            return Err(OrgError::NotFound);
        };

        let stored_grantee = parse_uuid(
            &row.try_get::<String, _>("grantee_id")
                .map_err(DbError::from)?,
        )?;
        if stored_grantee != grantee_id {
            return Err(OrgError::Forbidden);
        }
        let status_raw: String = row.try_get("status").map_err(DbError::from)?;
        if status_raw != EmergencyAccessStatus::Confirmed.as_str() {
            return Err(OrgError::InvalidState(format!(
                "cannot request emergency access from status '{status_raw}'"
            )));
        }
        let envelope: Option<Vec<u8>> = row.try_get("recovery_envelope").map_err(DbError::from)?;

        sqlx::query(
            "UPDATE emergency_access SET status = 'requested', requested_at = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(now_ms)
        .bind(now_ms)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;

        Ok(EmergencyAccessRecord {
            id,
            grantor_id: parse_uuid(
                &row.try_get::<String, _>("grantor_id")
                    .map_err(DbError::from)?,
            )?,
            grantee_id,
            wait_hours: row.try_get("wait_hours").map_err(DbError::from)?,
            status: EmergencyAccessStatus::Requested,
            requested_at: Some(now_ms),
            has_recovery_envelope: envelope.is_some(),
            created_at: row.try_get("created_at").map_err(DbError::from)?,
            updated_at: now_ms,
        })
    }

    async fn respond_emergency_access(
        &self,
        id: Uuid,
        grantor_id: Uuid,
        approve: bool,
        now_ms: i64,
    ) -> Result<EmergencyAccessRecord, OrgError> {
        let mut tx = begin_write(&self.pool).await.map_err(DbError::from)?;
        let row = sqlx::query(
            "SELECT grantor_id, grantee_id, wait_hours, status, requested_at, recovery_envelope, created_at \
             FROM emergency_access WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(DbError::from)?;
        let Some(row) = row else {
            return Err(OrgError::NotFound);
        };

        let stored_grantor = parse_uuid(
            &row.try_get::<String, _>("grantor_id")
                .map_err(DbError::from)?,
        )?;
        if stored_grantor != grantor_id {
            return Err(OrgError::Forbidden);
        }
        let status_raw: String = row.try_get("status").map_err(DbError::from)?;
        if status_raw != EmergencyAccessStatus::Requested.as_str() {
            return Err(OrgError::InvalidState(format!(
                "cannot respond to emergency access in status '{status_raw}'"
            )));
        }

        let new_status = if approve {
            EmergencyAccessStatus::Approved
        } else {
            EmergencyAccessStatus::Rejected
        };

        if approve {
            sqlx::query(
                "UPDATE emergency_access SET status = 'approved', updated_at = ? WHERE id = ?",
            )
            .bind(now_ms)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(DbError::from)?;
        } else {
            // Wipe recovery envelope when grantor explicitly rejects access.
            sqlx::query(
                "UPDATE emergency_access SET status = 'rejected', recovery_envelope = NULL, updated_at = ? \
                 WHERE id = ?",
            )
            .bind(now_ms)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(DbError::from)?;
        }
        tx.commit().await.map_err(DbError::from)?;

        let envelope: Option<Vec<u8>> = row.try_get("recovery_envelope").map_err(DbError::from)?;
        Ok(EmergencyAccessRecord {
            id,
            grantor_id,
            grantee_id: parse_uuid(
                &row.try_get::<String, _>("grantee_id")
                    .map_err(DbError::from)?,
            )?,
            wait_hours: row.try_get("wait_hours").map_err(DbError::from)?,
            status: new_status,
            requested_at: row.try_get("requested_at").map_err(DbError::from)?,
            has_recovery_envelope: approve && envelope.is_some(),
            created_at: row.try_get("created_at").map_err(DbError::from)?,
            updated_at: now_ms,
        })
    }

    async fn fetch_recovery_envelope(
        &self,
        id: Uuid,
        grantee_id: Uuid,
        now_ms: i64,
    ) -> Result<Vec<u8>, OrgError> {
        let mut tx = begin_write(&self.pool).await.map_err(DbError::from)?;
        let row = sqlx::query(
            "SELECT grantee_id, wait_hours, status, requested_at, recovery_envelope \
             FROM emergency_access WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(DbError::from)?;
        let Some(row) = row else {
            return Err(OrgError::NotFound);
        };

        let stored_grantee = parse_uuid(
            &row.try_get::<String, _>("grantee_id")
                .map_err(DbError::from)?,
        )?;
        if stored_grantee != grantee_id {
            return Err(OrgError::Forbidden);
        }

        let status_raw: String = row.try_get("status").map_err(DbError::from)?;
        let status = EmergencyAccessStatus::parse(&status_raw).ok_or(OrgError::Forbidden)?;

        match status {
            EmergencyAccessStatus::Approved => {
                let envelope: Option<Vec<u8>> =
                    row.try_get("recovery_envelope").map_err(DbError::from)?;
                tx.commit().await.map_err(DbError::from)?;
                envelope.ok_or(OrgError::NotFound)
            }
            EmergencyAccessStatus::Requested => {
                let wait_hours: i32 = row.try_get("wait_hours").map_err(DbError::from)?;
                let requested_at: i64 = row
                    .try_get::<Option<i64>, _>("requested_at")
                    .map_err(DbError::from)?
                    .ok_or_else(|| {
                        OrgError::InvalidState("requested grant missing requested_at".to_owned())
                    })?;
                let unlock_at = requested_at.saturating_add(i64::from(wait_hours) * MS_PER_HOUR);
                if now_ms < unlock_at {
                    return Err(OrgError::WaitPeriodActive {
                        remaining_ms: unlock_at - now_ms,
                    });
                }

                // Wait period has elapsed without rejection: transition to Approved and release envelope.
                sqlx::query(
                    "UPDATE emergency_access SET status = 'approved', updated_at = ? WHERE id = ?",
                )
                .bind(now_ms)
                .bind(id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(DbError::from)?;
                let envelope: Option<Vec<u8>> =
                    row.try_get("recovery_envelope").map_err(DbError::from)?;
                tx.commit().await.map_err(DbError::from)?;
                envelope.ok_or(OrgError::NotFound)
            }
            EmergencyAccessStatus::Invited
            | EmergencyAccessStatus::Confirmed
            | EmergencyAccessStatus::Rejected => Err(OrgError::Forbidden),
        }
    }
}
