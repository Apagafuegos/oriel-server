//! Integration tests for the ephemeral Send repository and access endpoint (Task 4.2).
//!
//! The suite drives the real [`access_send_handler`] over an Axum router backed
//! by [`SqliteSendRepo`], so HTTP status codes, purge-on-exhaustion behaviour,
//! and the password-verifier gate are all exercised end to end. A gated live
//! contract run covers [`PostgresSendRepo`] when `ORIEL_TEST_POSTGRES_URL` is set.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use oriel_server::{
    db::{connect_postgres, connect_sqlite},
    sends::{
        AccessSendResponse, CreateSend, PostgresSendRepo, SendError, SendKind, SendRepository,
        SqliteSendRepo, access_send_handler,
    },
};
use sqlx::SqlitePool;
use tower::ServiceExt;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW_MS: i64 = 1_700_000_000_000;

/// Expiry safely ahead of the wall clock the HTTP handler reads.
fn far_future_ms() -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(NOW_MS))
        .unwrap_or(NOW_MS);
    now + 86_400_000
}

struct Fixture {
    _dir: tempfile::TempDir,
    pool: SqlitePool,
    repo: Arc<SqliteSendRepo>,
    app: Router,
    owner_id: Uuid,
}

async fn insert_user(pool: &SqlitePool, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO users (id, email, opaque_record, kdf_params_json, account_wrap, \
         public_xwing, public_ed25519, public_mldsa65, quota_bytes, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(format!("{id}@example.test"))
    .bind(vec![1u8, 2, 3])
    .bind("{}")
    .bind(vec![4u8, 5, 6])
    .bind(vec![7u8; 32])
    .bind(vec![8u8; 32])
    .bind(vec![9u8; 32])
    .bind(1_073_741_824_i64)
    .bind(NOW_MS)
    .bind(NOW_MS)
    .execute(pool)
    .await?;
    Ok(())
}

async fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("sends.db");
    let url = format!("sqlite://{}", db_path.display());

    let pool = connect_sqlite(&url).await?;
    let owner_id = Uuid::new_v4();
    insert_user(&pool, owner_id).await?;

    let repo = Arc::new(SqliteSendRepo::new(pool.clone()));
    let app = Router::new()
        .route(
            "/api/v1/send/{token}",
            post(access_send_handler::<SqliteSendRepo>),
        )
        .with_state(Arc::clone(&repo));

    Ok(Fixture {
        _dir: dir,
        pool,
        repo,
        app,
        owner_id,
    })
}

async fn send_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM sends")
        .fetch_one(pool)
        .await
}

fn create_send(owner_id: Uuid, token: &str, expires_at: i64) -> CreateSend {
    CreateSend {
        id: Uuid::new_v4(),
        owner_id,
        share_token: token.to_owned(),
        kind: SendKind::Text,
        envelope: b"sealed-payload".to_vec(),
        blob_key: None,
        password_verifier: None,
        max_access_count: None,
        expires_at,
        now_ms: NOW_MS,
    }
}

fn access_request(
    token: &str,
    verifier_b64: Option<&str>,
) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    let body = match verifier_b64 {
        Some(value) => format!(r#"{{"password_verifier":"{value}"}}"#),
        None => "{}".to_owned(),
    };
    Ok(Request::builder()
        .method("POST")
        .uri(format!("/api/v1/send/{token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))?)
}

async fn call(
    app: Router,
    request: Request<Body>,
) -> Result<(StatusCode, String), Box<dyn std::error::Error>> {
    let response = app.oneshot(request).await?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8(bytes.to_vec())?))
}

#[tokio::test]
async fn send_auto_deletes_after_max_access_count_and_returns_404_on_next_request() -> TestResult {
    let fx = fixture().await?;
    let token = "tok-single-access";
    let envelope = b"sealed-payload".to_vec();

    let mut send = create_send(fx.owner_id, token, far_future_ms());
    send.max_access_count = Some(1);
    assert_eq!(fx.repo.create_send(&send).await?, send.id);
    assert_eq!(send_count(&fx.pool).await?, 1);

    // First access succeeds and consumes the Send.
    let (status, body) = call(fx.app.clone(), access_request(token, None)?).await?;
    assert_eq!(status, StatusCode::OK);
    let parsed: AccessSendResponse = serde_json::from_str(&body)?;
    assert_eq!(parsed.id, send.id);
    assert_eq!(parsed.kind, SendKind::Text);
    assert_eq!(parsed.access_count, 1);
    assert_eq!(parsed.max_access_count, Some(1));
    assert!(parsed.purged_after_access);
    assert_eq!(STANDARD.decode(parsed.envelope)?, envelope);
    assert_eq!(send_count(&fx.pool).await?, 0);

    // Second access is a hard 404: the row is gone.
    let (status, _) = call(fx.app.clone(), access_request(token, None)?).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(send_count(&fx.pool).await?, 0);

    fx.pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_accesses_are_all_counted() -> TestResult {
    const READERS: usize = 40;

    let fx = fixture().await?;
    let token = "tok-popular";
    let mut send = create_send(fx.owner_id, token, far_future_ms());
    send.max_access_count = Some(i32::try_from(READERS)?);
    fx.repo.create_send(&send).await?;

    let mut readers = tokio::task::JoinSet::new();
    for _ in 0..READERS {
        let (app, request) = (fx.app.clone(), access_request(token, None)?);
        readers.spawn(async move { app.oneshot(request).await.map(|it| it.status()) });
    }
    while let Some(status) = readers.join_next().await {
        assert_eq!(status??, StatusCode::OK);
    }
    // The last access has used the Send up.
    assert_eq!(send_count(&fx.pool).await?, 0);
    Ok(())
}

#[tokio::test]
async fn send_enforces_constant_time_verifier_without_consuming_access_count() -> TestResult {
    let fx = fixture().await?;
    let token = "tok-password-protected";
    let expected = vec![0xAB_u8, 0xCD, 0xEF, 0x01];

    let mut send = create_send(fx.owner_id, token, far_future_ms());
    send.max_access_count = Some(1);
    send.password_verifier = Some(expected.clone());
    fx.repo.create_send(&send).await?;

    // Wrong verifier: rejected, no access consumed, row still present.
    let wrong = STANDARD.encode([0_u8, 0, 0, 0]);
    let (status, body) = call(fx.app.clone(), access_request(token, Some(&wrong))?).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("unauthorized"));
    assert_eq!(send_count(&fx.pool).await?, 1);
    let stored: i64 = sqlx::query_scalar("SELECT access_count FROM sends")
        .fetch_one(&fx.pool)
        .await?;
    assert_eq!(stored, 0);

    // Missing verifier is rejected too.
    let (status, _) = call(fx.app.clone(), access_request(token, None)?).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(send_count(&fx.pool).await?, 1);

    // Correct verifier consumes the single allowed access.
    let good = STANDARD.encode(&expected);
    let (status, body) = call(fx.app.clone(), access_request(token, Some(&good))?).await?;
    assert_eq!(status, StatusCode::OK);
    let parsed: AccessSendResponse = serde_json::from_str(&body)?;
    assert_eq!(parsed.access_count, 1);
    assert!(parsed.purged_after_access);
    assert_eq!(send_count(&fx.pool).await?, 0);

    fx.pool.close().await;
    Ok(())
}

#[tokio::test]
async fn send_rejects_expired_and_purge_expired_cleans_rows() -> TestResult {
    let fx = fixture().await?;

    // Creation invariants.
    let expired = create_send(fx.owner_id, "tok-expired", NOW_MS);
    assert!(matches!(
        fx.repo.create_send(&expired).await,
        Err(SendError::InvalidInput(_))
    ));

    let mut zero_max = create_send(fx.owner_id, "tok-zero-max", far_future_ms());
    zero_max.max_access_count = Some(0);
    assert!(matches!(
        fx.repo.create_send(&zero_max).await,
        Err(SendError::InvalidInput(_))
    ));

    let mut empty_token = create_send(fx.owner_id, "", far_future_ms());
    empty_token.share_token = String::new();
    assert!(matches!(
        fx.repo.create_send(&empty_token).await,
        Err(SendError::InvalidInput(_))
    ));
    assert_eq!(send_count(&fx.pool).await?, 0);

    // Access after expiry purges the row and reports NotFound.
    let soon = create_send(fx.owner_id, "tok-soon", NOW_MS + 1_000);
    fx.repo.create_send(&soon).await?;
    let outcome = fx.repo.access_send("tok-soon", None, NOW_MS + 5_000).await;
    assert!(matches!(outcome, Err(SendError::NotFound)));
    assert_eq!(send_count(&fx.pool).await?, 0);

    // purge_expired removes exactly the elapsed rows.
    let first = create_send(fx.owner_id, "tok-first", NOW_MS + 1_000);
    let second = create_send(fx.owner_id, "tok-second", NOW_MS + 100_000);
    fx.repo.create_send(&first).await?;
    fx.repo.create_send(&second).await?;
    assert_eq!(send_count(&fx.pool).await?, 2);

    assert_eq!(fx.repo.purge_expired(NOW_MS + 2_000).await?, 1);
    assert_eq!(send_count(&fx.pool).await?, 1);
    assert_eq!(fx.repo.purge_expired(NOW_MS + 200_000).await?, 1);
    assert_eq!(send_count(&fx.pool).await?, 0);

    // Deleting a missing Send reports false rather than erroring.
    assert!(!fx.repo.delete_send(fx.owner_id, Uuid::new_v4()).await?);

    fx.pool.close().await;
    Ok(())
}

#[allow(dead_code)]
fn assert_send_repository<T: SendRepository>() {}

#[tokio::test]
async fn postgres_send_repo_contract() -> TestResult {
    // Compile-time proof that the PostgreSQL backend implements the contract.
    assert_send_repository::<PostgresSendRepo>();

    let Ok(url) = std::env::var("ORIEL_TEST_POSTGRES_URL") else {
        return Ok(());
    };
    if url.trim().is_empty() {
        return Ok(());
    }

    let pool = connect_postgres(&url).await?;
    let owner_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, opaque_record, kdf_params_json, account_wrap, \
         public_xwing, public_ed25519, public_mldsa65, quota_bytes, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(owner_id)
    .bind(format!("{owner_id}@example.test"))
    .bind(vec![1u8, 2, 3])
    .bind("{}")
    .bind(vec![4u8, 5, 6])
    .bind(vec![7u8; 32])
    .bind(vec![8u8; 32])
    .bind(vec![9u8; 32])
    .bind(1_073_741_824_i64)
    .bind(NOW_MS)
    .bind(NOW_MS)
    .execute(&pool)
    .await?;

    let repo = PostgresSendRepo::new(pool.clone());
    let token = format!("tok-pg-{owner_id}");
    let mut send = create_send(owner_id, &token, far_future_ms());
    send.kind = SendKind::File;
    send.blob_key = Some("blobs/abc".to_owned());
    send.max_access_count = Some(1);

    repo.create_send(&send).await?;
    let payload = repo.access_send(&token, None, NOW_MS).await?;
    assert_eq!(payload.kind, SendKind::File);
    assert_eq!(payload.blob_key.as_deref(), Some("blobs/abc"));
    assert!(payload.purged_after_access);
    assert!(matches!(
        repo.access_send(&token, None, NOW_MS).await,
        Err(SendError::NotFound)
    ));

    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(owner_id)
        .execute(&pool)
        .await;
    pool.close().await;
    Ok(())
}
