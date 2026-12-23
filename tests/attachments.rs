//! Integration tests for chunked streaming encrypted attachment upload/download/delete,
//! SHA-256 verification, per-user quota enforcement, cross-tenant isolation, and
//! 30-day soft-delete trash purge (Tasks 3.1b & 3.3).

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use bytes::Bytes;
use http_body_util::BodyExt;
use oriel_server::{
    app::{AppState, build_router},
    auth::{AuthVerifier, tokens::Ed25519TokenAuthority},
    blob::FsBlobStore,
    config::Config,
    db::{SqliteRepo, UpsertVaultItem, UserRecord, VaultRepository, connect_sqlite},
    sends::SqliteSendRepo,
    vault::{
        DEFAULT_TRASH_RETENTION_MS,
        attachments::{AttachmentDto, HEADER_ATTACHMENT_SHA256, SqliteAttachmentRepo},
    },
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn make_user(id: Uuid, email: &str, quota_bytes: i64) -> UserRecord {
    UserRecord {
        id,
        email: email.to_owned(),
        opaque_record: vec![0xaa; 32],
        kdf_params_json: "{}".to_owned(),
        account_wrap: vec![0xbb; 32],
        public_xwing: vec![0x11; 32],
        public_ed25519: vec![0x22; 32],
        public_mldsa65: vec![0x33; 32],
        auth_epoch: 1,
        wrapped_keypair: None,
        mfa_totp_encrypted: None,
        quota_bytes,
        created_at: 1_700_000_000_000,
        updated_at: 1_700_000_000_000,
    }
}

async fn setup_app(
    max_attachment_bytes: u64,
    user_quota_bytes: i64,
) -> TestResult<(
    TempDir,
    axum::Router,
    Arc<SqliteRepo>,
    Ed25519TokenAuthority,
    Uuid,
    Uuid,
)> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("att.db");
    let pool = connect_sqlite(&format!("sqlite://{}?mode=rwc", db_path.display())).await?;

    let vault_repo = Arc::new(SqliteRepo::new(pool.clone()));
    let send_repo = Arc::new(SqliteSendRepo::new(pool.clone()));
    let attachment_repo = Arc::new(SqliteAttachmentRepo::new(pool));
    let blobs = Arc::new(FsBlobStore::new(dir.path().join("blobs")));
    let authority = Ed25519TokenAuthority::generate(Duration::from_secs(900))?;

    let alice_id = Uuid::new_v4();
    let bob_id = Uuid::new_v4();
    vault_repo
        .create_user(&make_user(alice_id, "alice@att.test", user_quota_bytes))
        .await?;
    vault_repo
        .create_user(&make_user(bob_id, "bob@att.test", user_quota_bytes))
        .await?;

    let mut vars = BTreeMap::new();
    vars.insert(
        "ORIEL_DATA_DIR".to_owned(),
        dir.path().display().to_string(),
    );
    vars.insert("ORIEL_MAX_BODY_BYTES".to_owned(), "1048576".to_owned()); // 1 MiB JSON cap
    vars.insert(
        "ORIEL_MAX_ATTACHMENT_BYTES".to_owned(),
        max_attachment_bytes.to_string(),
    );
    let cfg = Config::from_map(&vars)?;

    let state = AppState::new(cfg)
        .with_auth(AuthVerifier::new(Arc::new(authority.clone())))
        .with_repositories(
            Arc::clone(&vault_repo) as Arc<dyn VaultRepository>,
            send_repo,
        )
        .with_attachments(attachment_repo, blobs);

    Ok((
        dir,
        build_router(state),
        vault_repo,
        authority,
        alice_id,
        bob_id,
    ))
}

#[tokio::test]
async fn streaming_attachment_exceeding_json_limit_verifies_sha256_and_enforces_isolation()
-> TestResult {
    // JSON limit is 1 MiB, attachment limit is 5 MiB -> upload 2.5 MiB in chunks!
    let (_dir, router, repo, authority, alice_id, bob_id) =
        setup_app(5 * 1024 * 1024, 10 * 1024 * 1024).await?;

    let now_secs = chrono::Utc::now().timestamp();
    let alice_tok = authority.issue_access_token(alice_id, Uuid::new_v4(), 1, now_secs)?;
    let bob_tok = authority.issue_access_token(bob_id, Uuid::new_v4(), 1, now_secs)?;

    let item_id = Uuid::new_v4();
    repo.upsert_vault_item(&UpsertVaultItem {
        id: item_id,
        owner_id: alice_id,
        folder_id: None,
        collection_id: None,
        expected_revision: None,
        schema_version: 1,
        envelope: b"opaque-envelope".to_vec(),
        now_ms: 1_700_000_000_000,
    })
    .await?;

    // Build 2.5 MiB payload delivered across 40 streamed chunks (64 KiB each).
    let chunk = Bytes::from(vec![0x5Au8; 64 * 1024]);
    let chunks: Vec<Result<Bytes, std::io::Error>> = (0..40).map(|_| Ok(chunk.clone())).collect();
    let expected_len = 40usize * 64 * 1024;
    let mut hasher = Sha256::new();
    for _ in 0..40 {
        hasher.update(&chunk);
    }
    let expected_sha_hex = hex::encode(hasher.finalize());

    let upload_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/vault/items/{item_id}/attachments"))
        .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
        .header(HEADER_ATTACHMENT_SHA256, &expected_sha_hex)
        .body(Body::from_stream(futures_util::stream::iter(chunks)))?;
    let upload_resp = router.clone().oneshot(upload_req).await?;
    assert_eq!(upload_resp.status(), StatusCode::CREATED);
    let dto: AttachmentDto =
        serde_json::from_slice(&upload_resp.into_body().collect().await?.to_bytes())?;
    assert_eq!(dto.size_bytes, expected_len as u64);
    assert_eq!(dto.sha256_hex, expected_sha_hex);

    // Bob MUST NOT be able to download or delete Alice's attachment.
    let bob_get = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/vault/items/{item_id}/attachments/{}",
            dto.id
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_tok}"))
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(bob_get).await?.status(),
        StatusCode::NOT_FOUND
    );

    let bob_del = Request::builder()
        .method(Method::DELETE)
        .uri(format!(
            "/api/v1/vault/items/{item_id}/attachments/{}",
            dto.id
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_tok}"))
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(bob_del).await?.status(),
        StatusCode::NOT_FOUND
    );

    // Alice downloads the streamed attachment byte-for-byte with SHA-256 header.
    let get_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/vault/items/{item_id}/attachments/{}",
            dto.id
        ))
        .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
        .body(Body::empty())?;
    let get_resp = router.clone().oneshot(get_req).await?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp
            .headers()
            .get(&HEADER_ATTACHMENT_SHA256)
            .and_then(|v| v.to_str().ok()),
        Some(expected_sha_hex.as_str())
    );
    let downloaded = get_resp.into_body().collect().await?.to_bytes();
    assert_eq!(downloaded.len(), expected_len);
    assert_eq!(hex::encode(Sha256::digest(&downloaded)), expected_sha_hex);

    // Alice deletes the attachment; subsequent GET returns 404.
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri(format!(
            "/api/v1/vault/items/{item_id}/attachments/{}",
            dto.id
        ))
        .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(del_req).await?.status(),
        StatusCode::NO_CONTENT
    );

    let after_del = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/vault/items/{item_id}/attachments/{}",
            dto.id
        ))
        .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(after_del).await?.status(),
        StatusCode::NOT_FOUND
    );

    Ok(())
}

#[tokio::test]
async fn attachment_rejects_corrupted_sha256_and_enforces_user_quota() -> TestResult {
    // User quota is strictly 4 KiB.
    let (_dir, router, repo, authority, alice_id, _bob_id) = setup_app(1024 * 1024, 4096).await?;
    let now_secs = chrono::Utc::now().timestamp();
    let alice_tok = authority.issue_access_token(alice_id, Uuid::new_v4(), 1, now_secs)?;

    let item_id = Uuid::new_v4();
    repo.upsert_vault_item(&UpsertVaultItem {
        id: item_id,
        owner_id: alice_id,
        folder_id: None,
        collection_id: None,
        expected_revision: None,
        schema_version: 1,
        envelope: b"env".to_vec(),
        now_ms: 1_700_000_000_000,
    })
    .await?;

    // 1. Corrupted SHA-256 header -> 400 Bad Request.
    let bad_sha = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/vault/items/{item_id}/attachments"))
        .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
        .header(HEADER_ATTACHMENT_SHA256, "0".repeat(64))
        .body(Body::from(vec![1u8; 1024]))?;
    assert_eq!(
        router.clone().oneshot(bad_sha).await?.status(),
        StatusCode::BAD_REQUEST
    );

    // 2. First 3 KiB upload succeeds (3072 <= 4096).
    let ok_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/vault/items/{item_id}/attachments"))
        .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
        .body(Body::from(vec![2u8; 3072]))?;
    assert_eq!(
        router.clone().oneshot(ok_req).await?.status(),
        StatusCode::CREATED
    );

    // 3. Second 2 KiB upload exceeds 4 KiB quota -> 413 Payload Too Large!
    let over_quota = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/vault/items/{item_id}/attachments"))
        .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
        .body(Body::from(vec![3u8; 2048]))?;
    assert_eq!(
        router.clone().oneshot(over_quota).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    Ok(())
}

#[tokio::test]
async fn trash_purge_removes_only_items_soft_deleted_beyond_30_days() -> TestResult {
    let (_dir, _router, repo, _authority, alice_id, _bob_id) =
        setup_app(1024 * 1024, 1024 * 1024).await?;

    let now_ms: i64 = 1_750_000_000_000;
    let old_deleted_ms = now_ms - DEFAULT_TRASH_RETENTION_MS - 60_000;
    let recent_deleted_ms = now_ms - (5 * 24 * 60 * 60 * 1_000);

    let old_item = Uuid::new_v4();
    let recent_item = Uuid::new_v4();
    let live_item = Uuid::new_v4();

    let old_rec = repo
        .upsert_vault_item(&UpsertVaultItem {
            id: old_item,
            owner_id: alice_id,
            folder_id: None,
            collection_id: None,
            expected_revision: None,
            schema_version: 1,
            envelope: b"cipher".to_vec(),
            now_ms: old_deleted_ms - 10_000,
        })
        .await?;
    let recent_rec = repo
        .upsert_vault_item(&UpsertVaultItem {
            id: recent_item,
            owner_id: alice_id,
            folder_id: None,
            collection_id: None,
            expected_revision: None,
            schema_version: 1,
            envelope: b"cipher".to_vec(),
            now_ms: old_deleted_ms - 10_000,
        })
        .await?;
    repo.upsert_vault_item(&UpsertVaultItem {
        id: live_item,
        owner_id: alice_id,
        folder_id: None,
        collection_id: None,
        expected_revision: None,
        schema_version: 1,
        envelope: b"cipher".to_vec(),
        now_ms: old_deleted_ms - 10_000,
    })
    .await?;

    repo.soft_delete_vault_item(
        alice_id,
        old_item,
        Some(old_rec.revision_id),
        old_deleted_ms,
    )
    .await?;
    repo.soft_delete_vault_item(
        alice_id,
        recent_item,
        Some(recent_rec.revision_id),
        recent_deleted_ms,
    )
    .await?;

    let purged = repo
        .purge_deleted_vault_items(now_ms - DEFAULT_TRASH_RETENTION_MS)
        .await?;
    assert_eq!(purged, 1);

    let remaining = repo.list_vault_items_since(alice_id, 0, 50).await?;
    let remaining_ids: Vec<Uuid> = remaining.iter().map(|r| r.id).collect();
    assert!(!remaining_ids.contains(&old_item));
    assert!(remaining_ids.contains(&recent_item));
    assert!(remaining_ids.contains(&live_item));

    Ok(())
}
