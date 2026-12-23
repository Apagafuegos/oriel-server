//! SQLite implementation of [`AgentRepository`] with transactional SHA-512
//! hash-chain audit logging and hybrid-signature revocation verification.

use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use super::{
    AgentError, AgentPrincipalRecord, AgentRepository, AgentRevocationRecord, GENESIS_AUDIT_HASH,
    NewAgentRevocation, RegisterAgentPrincipal, ValidatedAuditInput, compute_audit_entry_hash,
    validate_agent_hybrid_key, validate_audit_input, verify_revocation_signature,
};
use crate::db::{AuditEventRecord, DbError, sqlite::begin_write};

#[derive(Clone)]
pub struct SqliteAgentRepo {
    pool: SqlitePool,
}

impl SqliteAgentRepo {
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    async fn owner_signing_keys(&self, owner_id: Uuid) -> Result<(Vec<u8>, Vec<u8>), AgentError> {
        let row: Option<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT public_ed25519, public_mldsa65 FROM users WHERE id = ?")
                .bind(owner_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(DbError::from)?;
        row.ok_or(AgentError::NotFound)
    }
}

fn parse_uuid(value: &str) -> Result<Uuid, AgentError> {
    Uuid::parse_str(value)
        .map_err(|err| AgentError::Db(DbError::Sqlx(sqlx::Error::Decode(Box::new(err)))))
}

#[async_trait::async_trait]
impl AgentRepository for SqliteAgentRepo {
    async fn register_principal(
        &self,
        req: &RegisterAgentPrincipal,
    ) -> Result<AgentPrincipalRecord, AgentError> {
        validate_agent_hybrid_key(&req.public_ed25519, &req.public_mldsa65)?;
        if req.policy_envelope.is_empty() {
            return Err(AgentError::InvalidInput(
                "policy_envelope must not be empty".to_owned(),
            ));
        }

        sqlx::query(
            "INSERT INTO agent_principals \
             (id, owner_id, label, public_ed25519, public_mldsa65, policy_envelope, revoked_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
        )
        .bind(req.id.to_string())
        .bind(req.owner_id.to_string())
        .bind(&req.label)
        .bind(req.public_ed25519.as_slice())
        .bind(req.public_mldsa65.as_slice())
        .bind(req.policy_envelope.as_slice())
        .bind(req.now_ms)
        .execute(&self.pool)
        .await
        .map_err(DbError::from)?;

        Ok(AgentPrincipalRecord {
            id: req.id,
            owner_id: req.owner_id,
            label: req.label.clone(),
            public_ed25519: req.public_ed25519.clone(),
            public_mldsa65: req.public_mldsa65.clone(),
            policy_envelope: req.policy_envelope.clone(),
            revoked_at: None,
            created_at: req.now_ms,
        })
    }

    async fn list_principals(
        &self,
        owner_id: Uuid,
    ) -> Result<Vec<AgentPrincipalRecord>, AgentError> {
        let rows = sqlx::query(
            "SELECT id, label, public_ed25519, public_mldsa65, policy_envelope, revoked_at, created_at \
             FROM agent_principals WHERE owner_id = ? ORDER BY created_at ASC",
        )
        .bind(owner_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(DbError::from)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id_raw: String = row.try_get("id").map_err(DbError::from)?;
            out.push(AgentPrincipalRecord {
                id: parse_uuid(&id_raw)?,
                owner_id,
                label: row.try_get("label").map_err(DbError::from)?,
                public_ed25519: row.try_get("public_ed25519").map_err(DbError::from)?,
                public_mldsa65: row.try_get("public_mldsa65").map_err(DbError::from)?,
                policy_envelope: row.try_get("policy_envelope").map_err(DbError::from)?,
                revoked_at: row.try_get("revoked_at").map_err(DbError::from)?,
                created_at: row.try_get("created_at").map_err(DbError::from)?,
            });
        }
        Ok(out)
    }

    async fn revoke_agent(
        &self,
        req: &NewAgentRevocation,
    ) -> Result<AgentRevocationRecord, AgentError> {
        if req.principal_id.is_none() && req.grant_id.is_none() {
            return Err(AgentError::InvalidInput(
                "principal_id or grant_id required".to_owned(),
            ));
        }

        // Verify owner's hybrid Ed25519 + ML-DSA-65 signature before accepting revocation.
        let (ed_pk, mldsa_pk) = self.owner_signing_keys(req.owner_id).await?;
        verify_revocation_signature(&ed_pk, &mldsa_pk, req)?;

        let mut tx = self.pool.begin().await.map_err(DbError::from)?;

        if let Some(principal_id) = req.principal_id {
            let affected = sqlx::query(
                "UPDATE agent_principals SET revoked_at = COALESCE(revoked_at, ?) \
                 WHERE id = ? AND owner_id = ?",
            )
            .bind(req.revoked_at)
            .bind(principal_id.to_string())
            .bind(req.owner_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(DbError::from)?
            .rows_affected();
            if affected == 0 {
                return Err(AgentError::NotFound);
            }
        }

        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO agent_revocations \
             (owner_id, principal_id, grant_id, reason, signature, revoked_at) \
             VALUES (?, ?, ?, ?, ?, ?) RETURNING seq",
        )
        .bind(req.owner_id.to_string())
        .bind(req.principal_id.map(|id| id.to_string()))
        .bind(req.grant_id.as_deref())
        .bind(&req.reason)
        .bind(req.signature.as_slice())
        .bind(req.revoked_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(DbError::from)?;

        tx.commit().await.map_err(DbError::from)?;

        Ok(AgentRevocationRecord {
            seq,
            owner_id: req.owner_id,
            principal_id: req.principal_id,
            grant_id: req.grant_id.clone(),
            reason: req.reason.clone(),
            signature: req.signature.clone(),
            revoked_at: req.revoked_at,
        })
    }

    async fn list_revocations_after(
        &self,
        owner_id: Uuid,
        after_seq: i64,
    ) -> Result<Vec<AgentRevocationRecord>, AgentError> {
        let rows = sqlx::query(
            "SELECT seq, principal_id, grant_id, reason, signature, revoked_at \
             FROM agent_revocations WHERE owner_id = ? AND seq > ? ORDER BY seq ASC",
        )
        .bind(owner_id.to_string())
        .bind(after_seq)
        .fetch_all(&self.pool)
        .await
        .map_err(DbError::from)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let pid_raw: Option<String> = row.try_get("principal_id").map_err(DbError::from)?;
            let principal_id = pid_raw.as_deref().map(parse_uuid).transpose()?;
            out.push(AgentRevocationRecord {
                seq: row.try_get("seq").map_err(DbError::from)?,
                owner_id,
                principal_id,
                grant_id: row.try_get("grant_id").map_err(DbError::from)?,
                reason: row.try_get("reason").map_err(DbError::from)?,
                signature: row.try_get("signature").map_err(DbError::from)?,
                revoked_at: row.try_get("revoked_at").map_err(DbError::from)?,
            });
        }
        Ok(out)
    }

    async fn append_chained_audit_event(
        &self,
        input: &ValidatedAuditInput,
    ) -> Result<AuditEventRecord, AgentError> {
        validate_audit_input(input)?;

        let mut tx = begin_write(&self.pool).await.map_err(DbError::from)?;
        let prev_hash: Vec<u8> = sqlx::query_scalar(
            "SELECT entry_hash FROM audit_events WHERE owner_id = ? ORDER BY seq DESC LIMIT 1",
        )
        .bind(input.owner_id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(DbError::from)?
        .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_vec());

        let entry_hash = compute_audit_entry_hash(&prev_hash, input);

        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO audit_events \
             (owner_id, principal_id, pk_ref, operation, target_host, decision, redaction_count, \
              prev_hash, entry_hash, timestamp_ms) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING seq",
        )
        .bind(input.owner_id.to_string())
        .bind(input.principal_id.as_deref())
        .bind(input.pk_ref.as_deref())
        .bind(&input.operation)
        .bind(input.target_host.as_deref())
        .bind(&input.decision)
        .bind(input.redaction_count)
        .bind(prev_hash.as_slice())
        .bind(entry_hash.as_slice())
        .bind(input.timestamp_ms)
        .fetch_one(&mut *tx)
        .await
        .map_err(DbError::from)?;

        tx.commit().await.map_err(DbError::from)?;

        Ok(AuditEventRecord {
            seq,
            owner_id: input.owner_id,
            principal_id: input.principal_id.clone(),
            pk_ref: input.pk_ref.clone(),
            operation: input.operation.clone(),
            target_host: input.target_host.clone(),
            decision: input.decision.clone(),
            redaction_count: input.redaction_count,
            prev_hash,
            entry_hash: entry_hash.to_vec(),
            timestamp_ms: input.timestamp_ms,
        })
    }

    async fn list_audit_events_after(
        &self,
        owner_id: Uuid,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<AuditEventRecord>, AgentError> {
        let rows = sqlx::query(
            "SELECT seq, principal_id, pk_ref, operation, target_host, decision, \
             redaction_count, prev_hash, entry_hash, timestamp_ms \
             FROM audit_events WHERE owner_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?",
        )
        .bind(owner_id.to_string())
        .bind(after_seq)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(DbError::from)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(AuditEventRecord {
                seq: row.try_get("seq").map_err(DbError::from)?,
                owner_id,
                principal_id: row.try_get("principal_id").map_err(DbError::from)?,
                pk_ref: row.try_get("pk_ref").map_err(DbError::from)?,
                operation: row.try_get("operation").map_err(DbError::from)?,
                target_host: row.try_get("target_host").map_err(DbError::from)?,
                decision: row.try_get("decision").map_err(DbError::from)?,
                redaction_count: row.try_get("redaction_count").map_err(DbError::from)?,
                prev_hash: row.try_get("prev_hash").map_err(DbError::from)?,
                entry_hash: row.try_get("entry_hash").map_err(DbError::from)?,
                timestamp_ms: row.try_get("timestamp_ms").map_err(DbError::from)?,
            });
        }
        Ok(out)
    }
}
