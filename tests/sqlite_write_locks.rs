//! Every operation here reads before it writes. In a deferred transaction, `SQLite`
//! fails such a write at once if another one came in between, whatever the busy
//! timeout says. So each test runs many of them at the same time.

use std::future::Future;

use oriel_server::{
    agents::{
        AgentRepository, GENESIS_AUDIT_HASH, SqliteAgentRepo, ValidatedAuditInput,
        verify_audit_chain,
    },
    auth::repo::{
        AuthSessionRepository, DeviceRecord, RefreshTokenRecord, RotateRefreshOutcome,
        SqliteAuthSessionRepo,
    },
    db::{SqliteRepo, UpsertVaultItem, UserRecord, VaultRepository, connect_sqlite},
    orgs::{EmergencyAccessStatus, MS_PER_HOUR, OrgRepository, SqliteOrgRepo},
    vault::attachments::{AttachmentRecord, AttachmentRepository, SqliteAttachmentRepo},
};
use sqlx::SqlitePool;
use tempfile::TempDir;
use tokio::task::JoinSet;
use uuid::Uuid;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type TestResult<T = ()> = Result<T, BoxError>;

const NOW_MS: i64 = 1_750_000_000_000;
const WRITERS: u8 = 8;
const ROUNDS: u8 = 10;

async fn database() -> TestResult<(TempDir, SqlitePool)> {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite://{}", dir.path().join("locks.db").display());
    let pool = connect_sqlite(&url).await?;
    Ok((dir, pool))
}

async fn create_user(pool: &SqlitePool) -> TestResult<Uuid> {
    let id = Uuid::new_v4();
    SqliteRepo::new(pool.clone())
        .create_user(&UserRecord {
            id,
            email: format!("{id}@example.test"),
            opaque_record: vec![1],
            kdf_params_json: "{}".to_owned(),
            account_wrap: vec![1],
            public_xwing: vec![1],
            public_ed25519: vec![1],
            public_mldsa65: vec![1],
            auth_epoch: 1,
            wrapped_keypair: None,
            mfa_totp_encrypted: None,
            quota_bytes: 1_073_741_824,
            created_at: NOW_MS,
            updated_at: NOW_MS,
        })
        .await?;
    Ok(id)
}

/// Runs `work` once per writer, all at the same time, and fails if one of them fails.
async fn at_once<F>(work: impl Fn(u8) -> F) -> TestResult
where
    F: Future<Output = TestResult> + Send + 'static,
{
    let mut writers = JoinSet::new();
    for writer in 0..WRITERS {
        writers.spawn(work(writer));
    }
    while let Some(done) = writers.join_next().await {
        done??;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_and_refresh_tokens() -> TestResult {
    let (_dir, pool) = database().await?;
    let user_id = create_user(&pool).await?;
    let repo = SqliteAuthSessionRepo::new(pool);

    at_once(|writer| {
        let repo = repo.clone();
        async move {
            let device_id = Uuid::new_v4();
            let device = DeviceRecord {
                id: device_id,
                user_id,
                name: "Laptop".to_owned(),
                platform: "linux".to_owned(),
                push_endpoint: None,
                last_seen_at: NOW_MS,
                revoked_at: None,
                created_at: NOW_MS,
            };
            let hash = |round: u8| {
                let mut hash = [round; 32];
                hash[0] = writer;
                hash
            };
            let token = |token_hash| RefreshTokenRecord {
                id: Uuid::new_v4(),
                user_id,
                device_id,
                family_id: Uuid::new_v4(),
                generation: 1,
                token_hash,
                expires_at: NOW_MS + MS_PER_HOUR,
                used_at: None,
                revoked_at: None,
                created_at: NOW_MS,
            };
            assert!(repo.open_session(&device, &token(hash(0)), 1).await?);
            for round in 0..ROUNDS {
                let mut other = hash(round);
                other[1] = 0xff;
                assert!(repo.open_session(&device, &token(other), 1).await?);
                let outcome = repo
                    .rotate_refresh_token(
                        &hash(round),
                        Uuid::new_v4(),
                        &hash(round + 1),
                        NOW_MS + MS_PER_HOUR,
                        NOW_MS,
                    )
                    .await?;
                assert!(matches!(
                    outcome,
                    RotateRefreshOutcome::Rotated { generation, .. }
                        if generation == i64::from(round) + 2
                ));
            }
            Ok(())
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_events_form_one_chain() -> TestResult {
    let (_dir, pool) = database().await?;
    let owner_id = create_user(&pool).await?;
    let sessions = SqliteAuthSessionRepo::new(pool.clone());
    let agents = SqliteAgentRepo::new(pool);

    at_once(|_| {
        let (sessions, agents) = (sessions.clone(), agents.clone());
        async move {
            for _ in 0..ROUNDS {
                sessions
                    .record_security_audit(owner_id, None, "refresh_token_replay", "deny", NOW_MS)
                    .await?;
                agents
                    .append_chained_audit_event(&ValidatedAuditInput {
                        owner_id,
                        principal_id: None,
                        pk_ref: None,
                        operation: "http_request".to_owned(),
                        target_host: None,
                        decision: "allow".to_owned(),
                        redaction_count: 0,
                        timestamp_ms: NOW_MS,
                    })
                    .await?;
            }
            Ok(())
        }
    })
    .await?;

    let events = agents.list_audit_events_after(owner_id, 0, 500).await?;
    assert_eq!(events.len(), usize::from(WRITERS) * usize::from(ROUNDS) * 2);
    verify_audit_chain(&events, &GENESIS_AUDIT_HASH)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emergency_access() -> TestResult {
    let (_dir, pool) = database().await?;
    let grantor = create_user(&pool).await?;
    let grantee = create_user(&pool).await?;
    let repo = SqliteOrgRepo::new(pool);

    at_once(|_| {
        let repo = repo.clone();
        async move {
            for round in 0..ROUNDS {
                let id = Uuid::new_v4();
                let envelope = vec![7; 2_000];
                repo.invite_emergency_access(id, grantor, grantee, 24, NOW_MS)
                    .await?;
                repo.confirm_emergency_access(id, grantor, envelope.clone(), NOW_MS)
                    .await?;
                repo.request_emergency_access(id, grantee, NOW_MS).await?;
                // Half of them are approved by the grantor, the others by waiting.
                let mut fetched_at = NOW_MS + 24 * MS_PER_HOUR;
                if round % 2 == 0 {
                    fetched_at = NOW_MS;
                    let answer = repo
                        .respond_emergency_access(id, grantor, true, NOW_MS)
                        .await?;
                    assert_eq!(answer.status, EmergencyAccessStatus::Approved);
                }
                let fetched = repo
                    .fetch_recovery_envelope(id, grantee, fetched_at)
                    .await?;
                assert_eq!(fetched, envelope);
            }
            Ok(())
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachments() -> TestResult {
    let (_dir, pool) = database().await?;
    let owner_id = create_user(&pool).await?;
    let item_id = Uuid::new_v4();
    SqliteRepo::new(pool.clone())
        .upsert_vault_item(&UpsertVaultItem {
            id: item_id,
            owner_id,
            folder_id: None,
            collection_id: None,
            expected_revision: None,
            schema_version: 1,
            envelope: b"item".to_vec(),
            now_ms: NOW_MS,
        })
        .await?;
    let repo = SqliteAttachmentRepo::new(pool);

    at_once(|_| {
        let repo = repo.clone();
        async move {
            for _ in 0..ROUNDS {
                let record = AttachmentRecord {
                    id: Uuid::new_v4(),
                    item_id,
                    owner_id,
                    blob_key: Uuid::new_v4().to_string(),
                    size_bytes: 1,
                    sha256: [0; 32],
                    created_at: NOW_MS,
                };
                repo.insert_attachment(&record).await?;
                let deleted = repo.delete_attachment(owner_id, item_id, record.id).await?;
                assert_eq!(deleted, Some(record));
            }
            Ok(())
        }
    })
    .await
}
