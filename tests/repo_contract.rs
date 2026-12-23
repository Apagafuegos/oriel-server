//! Shared behavioural contract for every [`VaultRepository`] backend.
//!
//! The same suite runs against SQLite (always) and PostgreSQL (when
//! `ORIEL_TEST_POSTGRES_URL` is set), so both backends are pinned to identical
//! optimistic-concurrency and revision-allocation semantics.

use oriel_server::db::{
    DbError, NewAuditEvent, PostgresRepo, SqliteRepo, UpsertFolder, UpsertVaultItem, UserRecord,
    VaultRepository, connect_postgres, connect_sqlite,
};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW_MS: i64 = 1_700_000_000_000;

fn at(offset_ms: i64) -> i64 {
    NOW_MS + offset_ms
}

fn user_record(id: Uuid, email: &str) -> UserRecord {
    UserRecord {
        id,
        email: email.to_owned(),
        opaque_record: vec![1, 2, 3, 4],
        kdf_params_json: "{\"kdf\":\"argon2id\"}".to_owned(),
        account_wrap: vec![5, 6, 7, 8],
        public_xwing: vec![7; 32],
        public_ed25519: vec![8; 32],
        public_mldsa65: vec![9; 32],
        auth_epoch: 1,
        wrapped_keypair: None,
        mfa_totp_encrypted: None,
        quota_bytes: 1_073_741_824,
        created_at: NOW_MS,
        updated_at: NOW_MS,
    }
}

fn audit_event(owner_id: Uuid, operation: &str, timestamp_ms: i64) -> NewAuditEvent {
    NewAuditEvent {
        owner_id,
        principal_id: Some("principal-1".to_owned()),
        pk_ref: Some("pk://vault/item".to_owned()),
        operation: operation.to_owned(),
        target_host: Some("example.test".to_owned()),
        decision: "allow".to_owned(),
        redaction_count: 0,
        prev_hash: vec![0u8; 32],
        entry_hash: vec![1u8; 32],
        timestamp_ms,
    }
}

fn unexpected<T: std::fmt::Debug>(context: &str, value: T) -> Box<dyn std::error::Error> {
    format!("{context}: unexpected value {value:?}").into()
}

/// Exercises the full [`VaultRepository`] contract against `repo`.
async fn run_repo_contract_suite<R: VaultRepository>(repo: &R) -> TestResult {
    repo.ping().await?;

    // ---- users -----------------------------------------------------------
    let owner_id = Uuid::new_v4();
    let email = format!("owner-{owner_id}@example.test");
    let user = user_record(owner_id, &email);

    repo.create_user(&user).await?;

    match repo.create_user(&user).await {
        Err(DbError::Duplicate) => {}
        other => return Err(unexpected("duplicate email", other)),
    }

    let by_email = repo.get_user_by_email(&email).await?;
    assert_eq!(by_email.as_ref(), Some(&user));
    let by_id = repo.get_user_by_id(owner_id).await?;
    assert_eq!(by_id.as_ref(), Some(&user));

    let missing_email = repo.get_user_by_email("nobody@example.test").await?;
    assert!(missing_email.is_none());
    let missing_id = repo.get_user_by_id(Uuid::new_v4()).await?;
    assert!(missing_id.is_none());

    // ---- folders: create, monotonic revision, conflict --------------------
    let folder_id = Uuid::new_v4();
    let folder_create = UpsertFolder {
        id: folder_id,
        owner_id,
        expected_revision: None,
        schema_version: 1,
        envelope: b"folder-v1".to_vec(),
        now_ms: at(0),
    };

    let created_folder = repo.upsert_folder(&folder_create).await?;
    assert_eq!(created_folder.id, folder_id);
    assert_eq!(created_folder.owner_id, owner_id);
    assert!(created_folder.revision_id >= 1);
    assert_eq!(created_folder.schema_version, 1);
    assert_eq!(created_folder.envelope, b"folder-v1".to_vec());
    assert!(created_folder.deleted_at.is_none());

    let folder_update = UpsertFolder {
        expected_revision: Some(created_folder.revision_id),
        envelope: b"folder-v2".to_vec(),
        now_ms: at(10),
        ..folder_create.clone()
    };
    let updated_folder = repo.upsert_folder(&folder_update).await?;
    assert_eq!(
        updated_folder.revision_id,
        created_folder.revision_id + 1,
        "folder revision must increase monotonically"
    );
    assert_eq!(updated_folder.envelope, b"folder-v2".to_vec());

    // Replaying the same write must report the newest revision + envelope.
    match repo.upsert_folder(&folder_update).await {
        Err(DbError::Conflict {
            current_revision,
            current_envelope,
        }) => {
            assert_eq!(current_revision, updated_folder.revision_id);
            assert_eq!(current_envelope, b"folder-v2".to_vec());
        }
        other => return Err(unexpected("stale folder revision", other)),
    }

    // Creating an unknown folder with a non-zero expected revision is a 404.
    let unknown_folder = UpsertFolder {
        id: Uuid::new_v4(),
        expected_revision: Some(7),
        ..folder_create.clone()
    };
    match repo.upsert_folder(&unknown_folder).await {
        Err(DbError::NotFound) => {}
        other => return Err(unexpected("missing folder with expected revision", other)),
    }

    let folders = repo.list_folders_since(owner_id, 0).await?;
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].id, folder_id);
    assert_eq!(folders[0].revision_id, updated_folder.revision_id);

    let folders_after = repo
        .list_folders_since(owner_id, updated_folder.revision_id)
        .await?;
    assert!(folders_after.is_empty());

    // ---- vault items: create, update, conflict, pagination ----------------
    let item_id = Uuid::new_v4();
    let item_create = UpsertVaultItem {
        id: item_id,
        owner_id,
        folder_id: Some(folder_id),
        collection_id: None,
        expected_revision: None,
        schema_version: 1,
        envelope: b"item-v1".to_vec(),
        now_ms: at(20),
    };

    let created_item = repo.upsert_vault_item(&item_create).await?;
    assert_eq!(created_item.id, item_id);
    assert_eq!(created_item.owner_id, owner_id);
    assert_eq!(created_item.folder_id, Some(folder_id));
    assert!(created_item.revision_id >= 1);
    assert_eq!(created_item.envelope, b"item-v1".to_vec());
    assert!(created_item.deleted_at.is_none());
    assert_eq!(created_item.created_at, at(20));

    let item_update = UpsertVaultItem {
        expected_revision: Some(created_item.revision_id),
        envelope: b"item-v2".to_vec(),
        now_ms: at(30),
        ..item_create.clone()
    };
    let updated_item = repo.upsert_vault_item(&item_update).await?;
    assert_eq!(
        updated_item.revision_id,
        created_item.revision_id + 1,
        "item revision must increase monotonically"
    );
    assert_eq!(updated_item.envelope, b"item-v2".to_vec());
    assert_eq!(
        updated_item.created_at, created_item.created_at,
        "update must preserve the original created_at"
    );
    assert_eq!(updated_item.updated_at, at(30));

    match repo.upsert_vault_item(&item_update).await {
        Err(DbError::Conflict {
            current_revision,
            current_envelope,
        }) => {
            assert_eq!(current_revision, updated_item.revision_id);
            assert_eq!(current_envelope, b"item-v2".to_vec());
        }
        other => return Err(unexpected("stale item revision", other)),
    }

    let unknown_item = UpsertVaultItem {
        id: Uuid::new_v4(),
        expected_revision: Some(7),
        ..item_create.clone()
    };
    match repo.upsert_vault_item(&unknown_item).await {
        Err(DbError::NotFound) => {}
        other => return Err(unexpected("missing item with expected revision", other)),
    }

    let second_item_id = Uuid::new_v4();
    let second_item = UpsertVaultItem {
        id: second_item_id,
        expected_revision: None,
        envelope: b"item-b".to_vec(),
        now_ms: at(40),
        ..item_create.clone()
    };
    let created_second = repo.upsert_vault_item(&second_item).await?;
    assert!(created_second.revision_id > updated_item.revision_id);

    let first_page = repo.list_vault_items_since(owner_id, 0, 1).await?;
    assert_eq!(first_page.len(), 1, "limit must be honoured");
    assert_eq!(first_page[0].id, item_id);
    assert_eq!(first_page[0].revision_id, updated_item.revision_id);

    let remaining = repo
        .list_vault_items_since(owner_id, created_item.revision_id, 10)
        .await?;
    assert_eq!(remaining.len(), 2);
    assert_eq!(remaining[0].id, item_id);
    assert_eq!(remaining[0].revision_id, updated_item.revision_id);
    assert_eq!(remaining[1].id, second_item_id);
    assert!(remaining[0].revision_id < remaining[1].revision_id);

    // ---- vault items: soft delete + tombstone ----------------------------
    let delete_now = at(50);

    match repo
        .soft_delete_vault_item(
            owner_id,
            item_id,
            Some(created_item.revision_id),
            delete_now,
        )
        .await
    {
        Err(DbError::Conflict {
            current_revision, ..
        }) => {
            assert_eq!(current_revision, updated_item.revision_id);
        }
        other => return Err(unexpected("stale delete revision", other)),
    }

    match repo
        .soft_delete_vault_item(owner_id, Uuid::new_v4(), None, delete_now)
        .await
    {
        Err(DbError::NotFound) => {}
        other => return Err(unexpected("delete of unknown item", other)),
    }

    let tombstone_revision = repo
        .soft_delete_vault_item(
            owner_id,
            item_id,
            Some(updated_item.revision_id),
            delete_now,
        )
        .await?;
    assert!(tombstone_revision > created_second.revision_id);

    let tombstones = repo
        .list_vault_items_since(owner_id, created_second.revision_id, 10)
        .await?;
    assert_eq!(tombstones.len(), 1);
    assert_eq!(tombstones[0].id, item_id);
    assert_eq!(tombstones[0].revision_id, tombstone_revision);
    assert_eq!(tombstones[0].deleted_at, Some(delete_now));
    assert_eq!(tombstones[0].updated_at, delete_now);

    // ---- audit events: ordering + pagination -----------------------------
    let first_event = repo
        .append_audit_event(&audit_event(owner_id, "vault.read", at(60)))
        .await?;
    let second_event = repo
        .append_audit_event(&audit_event(owner_id, "vault.write", at(70)))
        .await?;

    assert!(first_event.seq > 0);
    assert!(second_event.seq > first_event.seq);
    assert_eq!(first_event.owner_id, owner_id);
    assert_eq!(first_event.operation, "vault.read");
    assert_eq!(second_event.operation, "vault.write");

    let events = repo.list_audit_events(owner_id, 0, 10).await?;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], first_event);
    assert_eq!(events[1], second_event);

    let limited = repo.list_audit_events(owner_id, 0, 1).await?;
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].seq, first_event.seq);

    let after_first = repo
        .list_audit_events(owner_id, first_event.seq, 10)
        .await?;
    assert_eq!(after_first.len(), 1);
    assert_eq!(after_first[0].seq, second_event.seq);

    let after_last = repo
        .list_audit_events(owner_id, second_event.seq, 10)
        .await?;
    assert!(after_last.is_empty());

    Ok(())
}

#[tokio::test]
async fn sqlite_repo_contract() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("repo-contract.db");
    let url = format!("sqlite://{}", db_path.display());

    let pool = connect_sqlite(&url).await?;
    let repo = SqliteRepo::new(pool.clone());
    let result = run_repo_contract_suite(&repo).await;
    pool.close().await;

    result
}

#[tokio::test]
async fn postgres_repo_contract() -> TestResult {
    let Ok(url) = std::env::var("ORIEL_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    if url.trim().is_empty() {
        return Ok(());
    }

    let pool = connect_postgres(&url).await?;
    let repo = PostgresRepo::new(pool.clone());
    let result = run_repo_contract_suite(&repo).await;
    pool.close().await;

    result
}

/// Every operation reads before it writes. In a deferred transaction, `SQLite`
/// fails such a write at once if another one came in between, whatever the
/// busy timeout says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_concurrent_writes_wait_for_each_other() -> TestResult {
    const WRITERS: usize = 8;
    const ROUNDS: usize = 10;

    let dir = tempfile::tempdir()?;
    let url = format!("sqlite://{}", dir.path().join("concurrent.db").display());
    let repo = SqliteRepo::new(connect_sqlite(&url).await?);
    let owner_id = Uuid::new_v4();
    repo.create_user(&user_record(owner_id, "owner@example.test"))
        .await?;

    let mut writers = tokio::task::JoinSet::new();
    for _ in 0..WRITERS {
        let repo = repo.clone();
        writers.spawn(async move {
            let mut revisions = Vec::new();
            for _ in 0..ROUNDS {
                let folder = UpsertFolder {
                    id: Uuid::new_v4(),
                    owner_id,
                    expected_revision: None,
                    schema_version: 1,
                    envelope: b"folder".to_vec(),
                    now_ms: NOW_MS,
                };
                revisions.push(repo.upsert_folder(&folder).await?.revision_id);
                let mut item = UpsertVaultItem {
                    id: Uuid::new_v4(),
                    owner_id,
                    folder_id: None,
                    collection_id: None,
                    expected_revision: None,
                    schema_version: 1,
                    envelope: b"item".to_vec(),
                    now_ms: NOW_MS,
                };
                let created = repo.upsert_vault_item(&item).await?.revision_id;
                item.expected_revision = Some(created);
                let updated = repo.upsert_vault_item(&item).await?.revision_id;
                let deleted = repo
                    .soft_delete_vault_item(owner_id, item.id, Some(updated), NOW_MS)
                    .await?;
                revisions.extend([created, updated, deleted]);
            }
            Ok::<_, DbError>(revisions)
        });
    }

    let mut revisions = Vec::new();
    while let Some(done) = writers.join_next().await {
        revisions.extend(done??);
    }
    // No revision is lost or given out twice.
    revisions.sort_unstable();
    let expected: Vec<i64> = (1..).take(WRITERS * ROUNDS * 4).collect();
    assert_eq!(revisions, expected);
    Ok(())
}
