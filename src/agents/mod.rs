//! Day-1 AI Agent scaffolding: hybrid-key principal registration, encrypted policy
//! storage, signed Grant Revocation List (GRL) with real-time WebSocket push, and
//! strict metadata-only SHA-512 hash-chained audit logs (Task 5.1).

pub mod sqlite;

pub use sqlite::SqliteAgentRepo;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{FromRef, Query, State, rejection::JsonRejection},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use oriel_crypto::{HybridSignature, HybridVerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    auth::{AuthVerifier, AuthenticatedPrincipal},
    db::{AuditEventRecord, DbError},
    error::ApiError,
    orgs::build_hybrid_verifying_key,
    ws::{SyncEvent, SyncHub},
};

pub const AGENT_REVOCATION_SIG_CONTEXT: &str = "pk-agent-revocation-v1";
pub const AUDIT_HASH_DOMAIN: &[u8] = b"pk-agent-audit-v1";
pub const GENESIS_AUDIT_HASH: [u8; 64] = [0u8; 64];

const MAX_LABEL_LEN: usize = 128;
const MAX_REASON_LEN: usize = 256;
const MAX_ID_FIELD_LEN: usize = 64;
const MAX_HOST_LEN: usize = 253;
const ALLOWED_DECISIONS: &[&str] = &[
    "allow",
    "deny",
    "prompt_approved",
    "prompt_denied",
    "redacted",
];

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("resource not found")]
    NotFound,

    #[error("invalid hybrid signature")]
    InvalidSignature,

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("audit hash chain integrity violation at seq {seq}")]
    ChainTampered { seq: i64 },

    #[error(transparent)]
    Db(#[from] DbError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPrincipalRecord {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub label: String,
    pub public_ed25519: Vec<u8>,
    pub public_mldsa65: Vec<u8>,
    pub policy_envelope: Vec<u8>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRevocationRecord {
    pub seq: i64,
    pub owner_id: Uuid,
    pub principal_id: Option<Uuid>,
    pub grant_id: Option<String>,
    pub reason: String,
    pub signature: Vec<u8>,
    pub revoked_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterAgentPrincipal {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub label: String,
    pub public_ed25519: Vec<u8>,
    pub public_mldsa65: Vec<u8>,
    pub policy_envelope: Vec<u8>,
    pub now_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAgentRevocation {
    pub owner_id: Uuid,
    pub principal_id: Option<Uuid>,
    pub grant_id: Option<String>,
    pub reason: String,
    pub signature: Vec<u8>,
    pub revoked_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAuditInput {
    pub owner_id: Uuid,
    pub principal_id: Option<String>,
    pub pk_ref: Option<String>,
    pub operation: String,
    pub target_host: Option<String>,
    pub decision: String,
    pub redaction_count: i32,
    pub timestamp_ms: i64,
}

/// Canonical message signed by the account owner to publish a revocation to the GRL.
pub fn canonical_revocation_message(
    owner_id: Uuid,
    principal_id: Option<Uuid>,
    grant_id: Option<&str>,
    reason: &str,
    revoked_at: i64,
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(owner_id.as_bytes());
    match principal_id {
        Some(id) => {
            msg.push(1);
            msg.extend_from_slice(id.as_bytes());
        }
        None => msg.push(0),
    }
    write_len_prefixed(&mut msg, grant_id.unwrap_or("").as_bytes());
    write_len_prefixed(&mut msg, reason.as_bytes());
    msg.extend_from_slice(&revoked_at.to_be_bytes());
    msg
}

fn write_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Validate a hybrid verifying key for an agent principal (`Ed25519 + ML-DSA-65`).
pub fn validate_agent_hybrid_key(
    public_ed25519: &[u8],
    public_mldsa65: &[u8],
) -> Result<HybridVerifyingKey, AgentError> {
    build_hybrid_verifying_key(public_ed25519, public_mldsa65)
        .map_err(|err| AgentError::InvalidInput(err.to_string()))
}

/// Verify an owner's hybrid `Ed25519 + ML-DSA-65` signature over a GRL revocation entry.
pub fn verify_revocation_signature(
    owner_ed25519_pk: &[u8],
    owner_mldsa65_pk: &[u8],
    revocation: &NewAgentRevocation,
) -> Result<(), AgentError> {
    let vk = validate_agent_hybrid_key(owner_ed25519_pk, owner_mldsa65_pk)?;
    let sig = HybridSignature::from_bytes(&revocation.signature)
        .map_err(|_| AgentError::InvalidSignature)?;
    let msg = canonical_revocation_message(
        revocation.owner_id,
        revocation.principal_id,
        revocation.grant_id.as_deref(),
        &revocation.reason,
        revocation.revoked_at,
    );
    vk.verify(AGENT_REVOCATION_SIG_CONTEXT, &msg, &sig)
        .map_err(|_| AgentError::InvalidSignature)
}

/// Compute the deterministic SHA-512 hash-chain entry digest for an audit event.
pub fn compute_audit_entry_hash(prev_hash: &[u8], input: &ValidatedAuditInput) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(AUDIT_HASH_DOMAIN);
    hasher.update(prev_hash);
    hasher.update(input.owner_id.as_bytes());
    hasher.update(
        u32::try_from(input.principal_id.as_deref().unwrap_or("").len())
            .unwrap_or(0)
            .to_be_bytes(),
    );
    hasher.update(input.principal_id.as_deref().unwrap_or("").as_bytes());
    hasher.update(
        u32::try_from(input.pk_ref.as_deref().unwrap_or("").len())
            .unwrap_or(0)
            .to_be_bytes(),
    );
    hasher.update(input.pk_ref.as_deref().unwrap_or("").as_bytes());
    hasher.update(
        u32::try_from(input.operation.len())
            .unwrap_or(0)
            .to_be_bytes(),
    );
    hasher.update(input.operation.as_bytes());
    hasher.update(
        u32::try_from(input.target_host.as_deref().unwrap_or("").len())
            .unwrap_or(0)
            .to_be_bytes(),
    );
    hasher.update(input.target_host.as_deref().unwrap_or("").as_bytes());
    hasher.update(
        u32::try_from(input.decision.len())
            .unwrap_or(0)
            .to_be_bytes(),
    );
    hasher.update(input.decision.as_bytes());
    hasher.update(input.redaction_count.to_be_bytes());
    hasher.update(input.timestamp_ms.to_be_bytes());
    hasher.finalize().into()
}

/// Independently verify an ordered slice of audit events starting from `expected_start_prev_hash`.
pub fn verify_audit_chain(
    events: &[AuditEventRecord],
    expected_start_prev_hash: &[u8; 64],
) -> Result<(), AgentError> {
    let mut expected_prev: &[u8] = expected_start_prev_hash.as_slice();
    for event in events {
        if event.prev_hash.as_slice() != expected_prev {
            return Err(AgentError::ChainTampered { seq: event.seq });
        }
        let input = ValidatedAuditInput {
            owner_id: event.owner_id,
            principal_id: event.principal_id.clone(),
            pk_ref: event.pk_ref.clone(),
            operation: event.operation.clone(),
            target_host: event.target_host.clone(),
            decision: event.decision.clone(),
            redaction_count: event.redaction_count,
            timestamp_ms: event.timestamp_ms,
        };
        let recomputed = compute_audit_entry_hash(&event.prev_hash, &input);
        if event.entry_hash.as_slice() != recomputed.as_slice() {
            return Err(AgentError::ChainTampered { seq: event.seq });
        }
        expected_prev = event.entry_hash.as_slice();
    }
    Ok(())
}

/// Validate strict metadata-only audit entry constraints.
pub fn validate_audit_input(input: &ValidatedAuditInput) -> Result<(), AgentError> {
    if input.operation.is_empty() || input.operation.len() > MAX_ID_FIELD_LEN {
        return Err(AgentError::InvalidInput(
            "operation length must be 1..=64".to_owned(),
        ));
    }
    if !input
        .operation
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(AgentError::InvalidInput(
            "operation contains disallowed characters".to_owned(),
        ));
    }
    if !ALLOWED_DECISIONS.contains(&input.decision.as_str()) {
        return Err(AgentError::InvalidInput(format!(
            "unsupported audit decision '{}'",
            input.decision
        )));
    }
    if input.redaction_count < 0 {
        return Err(AgentError::InvalidInput(
            "redaction_count must be non-negative".to_owned(),
        ));
    }
    if let Some(pid) = &input.principal_id
        && (pid.is_empty() || pid.len() > MAX_ID_FIELD_LEN)
    {
        return Err(AgentError::InvalidInput(
            "principal_id length must be 1..=64".to_owned(),
        ));
    }
    if let Some(pk_ref) = &input.pk_ref
        && (pk_ref.is_empty() || pk_ref.len() > MAX_ID_FIELD_LEN)
    {
        return Err(AgentError::InvalidInput(
            "pk_ref length must be 1..=64".to_owned(),
        ));
    }
    if let Some(host) = &input.target_host
        && (host.is_empty() || host.len() > MAX_HOST_LEN)
    {
        return Err(AgentError::InvalidInput(
            "target_host length must be 1..=253".to_owned(),
        ));
    }
    Ok(())
}

#[async_trait::async_trait]
pub trait AgentRepository: Send + Sync {
    async fn register_principal(
        &self,
        req: &RegisterAgentPrincipal,
    ) -> Result<AgentPrincipalRecord, AgentError>;

    async fn list_principals(
        &self,
        owner_id: Uuid,
    ) -> Result<Vec<AgentPrincipalRecord>, AgentError>;

    async fn revoke_agent(
        &self,
        req: &NewAgentRevocation,
    ) -> Result<AgentRevocationRecord, AgentError>;

    async fn list_revocations_after(
        &self,
        owner_id: Uuid,
        after_seq: i64,
    ) -> Result<Vec<AgentRevocationRecord>, AgentError>;

    async fn append_chained_audit_event(
        &self,
        input: &ValidatedAuditInput,
    ) -> Result<AuditEventRecord, AgentError>;

    async fn list_audit_events_after(
        &self,
        owner_id: Uuid,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<AuditEventRecord>, AgentError>;
}

// ---------------------------------------------------------------------------
// HTTP Router & Strict Metadata-Only DTOs (`/api/v1/agents/*`)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AgentRouterState {
    pub repo: Arc<dyn AgentRepository>,
    pub sync_hub: SyncHub,
    pub auth: AuthVerifier,
}

impl FromRef<AgentRouterState> for AuthVerifier {
    fn from_ref(state: &AgentRouterState) -> Self {
        state.auth.clone()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterAgentRequest {
    pub id: Option<Uuid>,
    pub label: String,
    pub public_ed25519: String,
    pub public_mldsa65: String,
    pub policy_envelope: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentPrincipalDto {
    pub id: Uuid,
    pub label: String,
    pub public_ed25519: String,
    pub public_mldsa65: String,
    pub policy_envelope: String,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAgentRequest {
    pub principal_id: Option<Uuid>,
    pub grant_id: Option<String>,
    pub reason: String,
    pub signature: String,
    pub revoked_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentRevocationDto {
    pub seq: i64,
    pub principal_id: Option<Uuid>,
    pub grant_id: Option<String>,
    pub reason: String,
    pub signature: String,
    pub revoked_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GrlResponse {
    pub latest_seq: i64,
    pub revocations: Vec<AgentRevocationDto>,
}

/// Strictly metadata-only audit entry request (`deny_unknown_fields` rejects raw payload smuggling).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendAuditRequest {
    pub principal_id: Option<String>,
    pub pk_ref: Option<String>,
    pub operation: String,
    pub target_host: Option<String>,
    pub decision: String,
    #[serde(default)]
    pub redaction_count: i32,
    pub timestamp_ms: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditEventDto {
    pub seq: i64,
    pub principal_id: Option<String>,
    pub pk_ref: Option<String>,
    pub operation: String,
    pub target_host: Option<String>,
    pub decision: String,
    pub redaction_count: i32,
    pub prev_hash: String,
    pub entry_hash: String,
    pub timestamp_ms: i64,
}

#[derive(Debug, Deserialize)]
pub struct SeqQuery {
    #[serde(default)]
    pub after_seq: i64,
    #[serde(default)]
    pub limit: Option<i64>,
}

pub fn agent_router(state: AgentRouterState) -> Router {
    Router::new()
        .route(
            "/api/v1/agents/principals",
            post(register_principal_handler).get(list_principals_handler),
        )
        .route(
            "/api/v1/agents/revocations",
            post(revoke_agent_handler).get(get_grl_handler),
        )
        .route(
            "/api/v1/agents/audit",
            post(append_audit_handler).get(list_audit_handler),
        )
        .with_state(state)
}

fn map_agent_error(err: AgentError) -> ApiError {
    match err {
        AgentError::NotFound => ApiError::NotFound,
        AgentError::InvalidSignature => ApiError::BadRequest("invalid hybrid signature".to_owned()),
        AgentError::InvalidInput(msg) => ApiError::BadRequest(msg),
        AgentError::ChainTampered { .. } | AgentError::Db(_) => ApiError::Internal,
    }
}

async fn register_principal_handler(
    State(state): State<AgentRouterState>,
    principal: AuthenticatedPrincipal,
    Json(req): Json<RegisterAgentRequest>,
) -> Result<Json<AgentPrincipalDto>, ApiError> {
    if req.label.trim().is_empty() || req.label.len() > MAX_LABEL_LEN {
        return Err(ApiError::BadRequest(
            "label must be 1..=128 characters".to_owned(),
        ));
    }
    let ed_pk = STANDARD
        .decode(&req.public_ed25519)
        .map_err(|_| ApiError::BadRequest("invalid public_ed25519 base64".to_owned()))?;
    let mldsa_pk = STANDARD
        .decode(&req.public_mldsa65)
        .map_err(|_| ApiError::BadRequest("invalid public_mldsa65 base64".to_owned()))?;
    let policy_envelope = STANDARD
        .decode(&req.policy_envelope)
        .map_err(|_| ApiError::BadRequest("invalid policy_envelope base64".to_owned()))?;
    if policy_envelope.is_empty() {
        return Err(ApiError::BadRequest(
            "policy_envelope must not be empty".to_owned(),
        ));
    }

    let now_ms = chrono::Utc::now().timestamp_millis();
    let created = state
        .repo
        .register_principal(&RegisterAgentPrincipal {
            id: req.id.unwrap_or_else(Uuid::new_v4),
            owner_id: principal.user_id,
            label: req.label,
            public_ed25519: ed_pk,
            public_mldsa65: mldsa_pk,
            policy_envelope,
            now_ms,
        })
        .await
        .map_err(map_agent_error)?;

    Ok(Json(principal_to_dto(created)))
}

async fn list_principals_handler(
    State(state): State<AgentRouterState>,
    principal: AuthenticatedPrincipal,
) -> Result<Json<Vec<AgentPrincipalDto>>, ApiError> {
    let rows = state
        .repo
        .list_principals(principal.user_id)
        .await
        .map_err(map_agent_error)?;
    Ok(Json(rows.into_iter().map(principal_to_dto).collect()))
}

async fn revoke_agent_handler(
    State(state): State<AgentRouterState>,
    principal: AuthenticatedPrincipal,
    Json(req): Json<RevokeAgentRequest>,
) -> Result<Json<AgentRevocationDto>, ApiError> {
    if req.principal_id.is_none() && req.grant_id.is_none() {
        return Err(ApiError::BadRequest(
            "either principal_id or grant_id must be specified".to_owned(),
        ));
    }
    if req.reason.trim().is_empty() || req.reason.len() > MAX_REASON_LEN {
        return Err(ApiError::BadRequest(
            "reason must be 1..=256 characters".to_owned(),
        ));
    }
    let signature = STANDARD
        .decode(&req.signature)
        .map_err(|_| ApiError::BadRequest("invalid signature base64".to_owned()))?;

    let saved = state
        .repo
        .revoke_agent(&NewAgentRevocation {
            owner_id: principal.user_id,
            principal_id: req.principal_id,
            grant_id: req.grant_id,
            reason: req.reason,
            signature,
            revoked_at: req.revoked_at,
        })
        .await
        .map_err(map_agent_error)?;

    // Broadcast real-time revocation event to connected desktop/agent clients.
    state.sync_hub.publish(
        principal.user_id,
        SyncEvent::AgentRevoked { seq: saved.seq },
    );

    Ok(Json(revocation_to_dto(saved)))
}

async fn get_grl_handler(
    State(state): State<AgentRouterState>,
    principal: AuthenticatedPrincipal,
    Query(query): Query<SeqQuery>,
) -> Result<Json<GrlResponse>, ApiError> {
    let after_seq = query.after_seq.max(0);
    let revocations = state
        .repo
        .list_revocations_after(principal.user_id, after_seq)
        .await
        .map_err(map_agent_error)?;
    let latest_seq = revocations.last().map_or(after_seq, |entry| entry.seq);
    Ok(Json(GrlResponse {
        latest_seq,
        revocations: revocations.into_iter().map(revocation_to_dto).collect(),
    }))
}

async fn append_audit_handler(
    State(state): State<AgentRouterState>,
    principal: AuthenticatedPrincipal,
    payload: Result<Json<AppendAuditRequest>, JsonRejection>,
) -> Result<Json<AuditEventDto>, ApiError> {
    let Json(req) = payload.map_err(|_| {
        ApiError::BadRequest("invalid or disallowed audit payload fields".to_owned())
    })?;
    let input = ValidatedAuditInput {
        owner_id: principal.user_id,
        principal_id: req.principal_id,
        pk_ref: req.pk_ref,
        operation: req.operation,
        target_host: req.target_host,
        decision: req.decision,
        redaction_count: req.redaction_count,
        timestamp_ms: req.timestamp_ms,
    };
    validate_audit_input(&input).map_err(map_agent_error)?;

    let saved = state
        .repo
        .append_chained_audit_event(&input)
        .await
        .map_err(map_agent_error)?;
    Ok(Json(audit_to_dto(saved)))
}

async fn list_audit_handler(
    State(state): State<AgentRouterState>,
    principal: AuthenticatedPrincipal,
    Query(query): Query<SeqQuery>,
) -> Result<Json<Vec<AuditEventDto>>, ApiError> {
    let after_seq = query.after_seq.max(0);
    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let rows = state
        .repo
        .list_audit_events_after(principal.user_id, after_seq, limit)
        .await
        .map_err(map_agent_error)?;
    Ok(Json(rows.into_iter().map(audit_to_dto).collect()))
}

fn principal_to_dto(record: AgentPrincipalRecord) -> AgentPrincipalDto {
    AgentPrincipalDto {
        id: record.id,
        label: record.label,
        public_ed25519: STANDARD.encode(&record.public_ed25519),
        public_mldsa65: STANDARD.encode(&record.public_mldsa65),
        policy_envelope: STANDARD.encode(&record.policy_envelope),
        revoked_at: record.revoked_at,
        created_at: record.created_at,
    }
}

fn revocation_to_dto(record: AgentRevocationRecord) -> AgentRevocationDto {
    AgentRevocationDto {
        seq: record.seq,
        principal_id: record.principal_id,
        grant_id: record.grant_id,
        reason: record.reason,
        signature: STANDARD.encode(&record.signature),
        revoked_at: record.revoked_at,
    }
}

fn audit_to_dto(record: AuditEventRecord) -> AuditEventDto {
    AuditEventDto {
        seq: record.seq,
        principal_id: record.principal_id,
        pk_ref: record.pk_ref,
        operation: record.operation,
        target_host: record.target_host,
        decision: record.decision,
        redaction_count: record.redaction_count,
        prev_hash: hex::encode(&record.prev_hash),
        entry_hash: hex::encode(&record.entry_hash),
        timestamp_ms: record.timestamp_ms,
    }
}
