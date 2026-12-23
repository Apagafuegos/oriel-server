//! Database record structs mirroring the initial SQLite/PostgreSQL schema.
//!
//! All timestamps are unix epoch milliseconds (`i64`). SQLite stores UUIDs as
//! `TEXT`, PostgreSQL as `UUID`; both map onto [`uuid::Uuid`] here.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Row of the `users` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: Uuid,
    pub email: String,
    pub opaque_record: Vec<u8>,
    pub kdf_params_json: String,
    pub account_wrap: Vec<u8>,
    pub public_xwing: Vec<u8>,
    pub public_ed25519: Vec<u8>,
    pub public_mldsa65: Vec<u8>,
    /// The private keys, encrypted by the client. Accounts from before
    /// migration 2 have none.
    pub wrapped_keypair: Option<Vec<u8>>,
    pub auth_epoch: i64,
    pub mfa_totp_encrypted: Option<Vec<u8>>,
    pub quota_bytes: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Row of the `vault_items` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemRecord {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub folder_id: Option<Uuid>,
    pub collection_id: Option<Uuid>,
    pub revision_id: i64,
    pub schema_version: i32,
    pub envelope: Vec<u8>,
    pub deleted_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Write request for a vault item; the repository allocates the revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertVaultItem {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub folder_id: Option<Uuid>,
    pub collection_id: Option<Uuid>,
    pub expected_revision: Option<i64>,
    pub schema_version: i32,
    pub envelope: Vec<u8>,
    pub now_ms: i64,
}

/// Row of the `folders` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRecord {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub revision_id: i64,
    pub schema_version: i32,
    pub envelope: Vec<u8>,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

/// Write request for a folder; the repository allocates the revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertFolder {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub expected_revision: Option<i64>,
    pub schema_version: i32,
    pub envelope: Vec<u8>,
    pub now_ms: i64,
}

/// Row of the `audit_events` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub seq: i64,
    pub owner_id: Uuid,
    pub principal_id: Option<String>,
    pub pk_ref: Option<String>,
    pub operation: String,
    pub target_host: Option<String>,
    pub decision: String,
    pub redaction_count: i32,
    pub prev_hash: Vec<u8>,
    pub entry_hash: Vec<u8>,
    pub timestamp_ms: i64,
}

/// Append request for the audit log; `seq` is assigned by the database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditEvent {
    pub owner_id: Uuid,
    pub principal_id: Option<String>,
    pub pk_ref: Option<String>,
    pub operation: String,
    pub target_host: Option<String>,
    pub decision: String,
    pub redaction_count: i32,
    pub prev_hash: Vec<u8>,
    pub entry_hash: Vec<u8>,
    pub timestamp_ms: i64,
}
