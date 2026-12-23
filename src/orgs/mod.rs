//! Zero-knowledge Organizations, Collections (hybrid X-Wing key wrapping +
//! `Ed25519 + ML-DSA-65` hybrid admin signature verification + RBAC), and
//! Emergency Access wait-period state machine (Task 4.1).

pub mod sqlite;

pub use sqlite::SqliteOrgRepo;

use oriel_crypto::{
    ED25519_PUBLIC_KEY_LEN, HYBRID_SIG_SUITE_V1, HYBRID_VERIFYING_KEY_LEN, HybridSignature,
    HybridVerifyingKey, MLDSA65_PUBLIC_KEY_LEN, XWING_CIPHERTEXT_LEN,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::db::DbError;

/// Domain-separation context string for hybrid-signed collection member grants.
pub const COLLECTION_MEMBER_SIG_CONTEXT: &str = "pk-collection-member-grant-v1";

/// Milliseconds per hour for Emergency Access wait-period calculations.
pub const MS_PER_HOUR: i64 = 3_600_000;

/// Minimum allowed wait period (1 hour) and maximum (90 days).
pub const MIN_EMERGENCY_WAIT_HOURS: i32 = 1;
pub const MAX_EMERGENCY_WAIT_HOURS: i32 = 24 * 90;

/// Collection membership roles ordered by privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CollectionRole {
    Read,
    Write,
    Admin,
}

impl CollectionRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Admin => "admin",
        }
    }

    pub const fn wire_byte(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
            Self::Admin => 3,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Returns `true` if `self` satisfies the `required` role privilege.
    pub const fn satisfies(self, required: Self) -> bool {
        self.wire_byte() >= required.wire_byte()
    }
}

/// Emergency Access lifecycle states matching the DB CHECK constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmergencyAccessStatus {
    Invited,
    Confirmed,
    Requested,
    Approved,
    Rejected,
}

impl EmergencyAccessStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invited => "invited",
            Self::Confirmed => "confirmed",
            Self::Requested => "requested",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "invited" => Some(Self::Invited),
            "confirmed" => Some(Self::Confirmed),
            "requested" => Some(Self::Requested),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

#[derive(Debug, Error)]
pub enum OrgError {
    #[error("resource not found")]
    NotFound,

    #[error("forbidden: insufficient collection or emergency-access privilege")]
    Forbidden,

    #[error("invalid hybrid admin signature")]
    InvalidSignature,

    #[error("invalid cryptographic key or wrapped envelope: {0}")]
    InvalidCryptoMaterial(String),

    #[error("invalid state transition: {0}")]
    InvalidState(String),

    #[error("emergency access wait period still active ({remaining_ms} ms remaining)")]
    WaitPeriodActive { remaining_ms: i64 },

    #[error(transparent)]
    Db(#[from] DbError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationRecord {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub name_envelope: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCollectionRequest {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub creator_id: Uuid,
    pub name_envelope: Vec<u8>,
    pub creator_wrapped_key: Vec<u8>,
    pub creator_signature: Vec<u8>,
    pub now_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionRecord {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name_envelope: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionMemberGrant {
    pub collection_id: Uuid,
    pub user_id: Uuid,
    pub role: CollectionRole,
    pub wrapped_collection_key: Vec<u8>,
    pub admin_signature: Vec<u8>,
    pub invited_by: Uuid,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyAccessRecord {
    pub id: Uuid,
    pub grantor_id: Uuid,
    pub grantee_id: Uuid,
    pub wait_hours: i32,
    pub status: EmergencyAccessStatus,
    pub requested_at: Option<i64>,
    pub has_recovery_envelope: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Reconstruct a [`HybridVerifyingKey`] from separate `users.public_ed25519` and
/// `users.public_mldsa65` columns.
pub fn build_hybrid_verifying_key(
    public_ed25519: &[u8],
    public_mldsa65: &[u8],
) -> Result<HybridVerifyingKey, OrgError> {
    if public_ed25519.len() != ED25519_PUBLIC_KEY_LEN
        || public_mldsa65.len() != MLDSA65_PUBLIC_KEY_LEN
    {
        return Err(OrgError::InvalidCryptoMaterial(
            "unexpected Ed25519 or ML-DSA-65 public key length".to_owned(),
        ));
    }
    let mut encoded = Vec::with_capacity(HYBRID_VERIFYING_KEY_LEN);
    encoded.push(HYBRID_SIG_SUITE_V1);
    encoded.extend_from_slice(public_ed25519);
    encoded.extend_from_slice(public_mldsa65);
    HybridVerifyingKey::from_bytes(&encoded)
        .map_err(|err| OrgError::InvalidCryptoMaterial(err.to_string()))
}

/// Canonical byte message signed by an organization/collection admin when granting
/// a member access with an X-Wing wrapped Collection Key.
pub fn canonical_collection_member_message(
    collection_id: Uuid,
    member_user_id: Uuid,
    role: CollectionRole,
    wrapped_collection_key: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(16 + 16 + 1 + wrapped_collection_key.len());
    msg.extend_from_slice(collection_id.as_bytes());
    msg.extend_from_slice(member_user_id.as_bytes());
    msg.push(role.wire_byte());
    msg.extend_from_slice(wrapped_collection_key);
    msg
}

/// Verify an admin's dual `Ed25519 + ML-DSA-65` hybrid signature and X-Wing wrapped key structure.
pub fn verify_collection_member_grant(
    admin_ed25519_pk: &[u8],
    admin_mldsa65_pk: &[u8],
    grant: &CollectionMemberGrant,
) -> Result<(), OrgError> {
    // Must contain at least a full X-Wing ciphertext (1,120 B) + wrapped key ciphertext.
    if grant.wrapped_collection_key.len() < XWING_CIPHERTEXT_LEN {
        return Err(OrgError::InvalidCryptoMaterial(
            "wrapped_collection_key shorter than X-Wing ciphertext".to_owned(),
        ));
    }

    let verifying_key = build_hybrid_verifying_key(admin_ed25519_pk, admin_mldsa65_pk)?;
    let signature = HybridSignature::from_bytes(&grant.admin_signature)
        .map_err(|_| OrgError::InvalidSignature)?;
    let message = canonical_collection_member_message(
        grant.collection_id,
        grant.user_id,
        grant.role,
        &grant.wrapped_collection_key,
    );

    verifying_key
        .verify(COLLECTION_MEMBER_SIG_CONTEXT, &message, &signature)
        .map_err(|_| OrgError::InvalidSignature)
}

#[async_trait::async_trait]
pub trait OrgRepository: Send + Sync {
    async fn create_organization(
        &self,
        id: Uuid,
        owner_id: Uuid,
        name_envelope: Vec<u8>,
        now_ms: i64,
    ) -> Result<OrganizationRecord, OrgError>;

    async fn create_collection(
        &self,
        req: &CreateCollectionRequest,
    ) -> Result<CollectionRecord, OrgError>;

    async fn add_collection_member(&self, grant: &CollectionMemberGrant) -> Result<(), OrgError>;

    async fn get_collection_member(
        &self,
        collection_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<CollectionMemberGrant>, OrgError>;

    async fn authorize_collection_access(
        &self,
        user_id: Uuid,
        collection_id: Uuid,
        required: CollectionRole,
    ) -> Result<CollectionRole, OrgError>;

    async fn invite_emergency_access(
        &self,
        id: Uuid,
        grantor_id: Uuid,
        grantee_id: Uuid,
        wait_hours: i32,
        now_ms: i64,
    ) -> Result<EmergencyAccessRecord, OrgError>;

    async fn confirm_emergency_access(
        &self,
        id: Uuid,
        grantor_id: Uuid,
        recovery_envelope: Vec<u8>,
        now_ms: i64,
    ) -> Result<EmergencyAccessRecord, OrgError>;

    async fn request_emergency_access(
        &self,
        id: Uuid,
        grantee_id: Uuid,
        now_ms: i64,
    ) -> Result<EmergencyAccessRecord, OrgError>;

    async fn respond_emergency_access(
        &self,
        id: Uuid,
        grantor_id: Uuid,
        approve: bool,
        now_ms: i64,
    ) -> Result<EmergencyAccessRecord, OrgError>;

    async fn fetch_recovery_envelope(
        &self,
        id: Uuid,
        grantee_id: Uuid,
        now_ms: i64,
    ) -> Result<Vec<u8>, OrgError>;
}
