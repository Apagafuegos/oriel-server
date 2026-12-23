//! End-to-end integration tests for the zero-knowledge vault CRUD, delta-sync,
//! and WebSocket ticket routes (Task 3.1).

use std::{error::Error, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use oriel_server::{
    auth::{AuthError, AuthVerifier, AuthenticatedPrincipal, TokenVerifier},
    db::{SqliteRepo, UserRecord, VaultRepository, connect_sqlite},
    vault::{VaultRouterState, WsTicketResponse, vault_router},
    ws::{DEFAULT_TICKET_TTL, SyncHub, ws_handler},
};
use tempfile::TempDir;
use tokio::{net::TcpListener, time::timeout};
use tokio_tungstenite::connect_async;
use tower::ServiceExt;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn Error>>;

const VALID_TOKEN: &str = "valid-token";

/// Test double accepting exactly one token and binding it to a fixed principal.
struct TestVerifier {
    user_id: Uuid,
    device_id: Uuid,
}

#[async_trait::async_trait]
impl TokenVerifier for TestVerifier {
    async fn verify_access_token(&self, token: &str) -> Result<AuthenticatedPrincipal, AuthError> {
        if token == VALID_TOKEN {
            Ok(AuthenticatedPrincipal {
                user_id: self.user_id,
                device_id: self.device_id,
                auth_epoch: 1,
            })
        } else {
            Err(AuthError::InvalidToken)
        }
    }
}

/// A live router plus the shared hub and temp directory backing it.
struct TestApp {
    app: Router,
    hub: SyncHub,
    _dir: TempDir,
}

fn user_record(id: Uuid) -> UserRecord {
    UserRecord {
        id,
        email: format!("owner-{id}@example.test"),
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
        created_at: 1_700_000_000_000,
        updated_at: 1_700_000_000_000,
    }
}

/// Builds a migrated SQLite-backed router with a fixed test principal.
async fn setup() -> Result<TestApp, Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("vault-sync.db");
    let url = format!("sqlite://{}", db_path.display());

    let pool = connect_sqlite(&url).await?;
    let repo = SqliteRepo::new(pool);
    let user_id = Uuid::new_v4();
    repo.create_user(&user_record(user_id)).await?;

    let device_id = Uuid::new_v4();
    let hub = SyncHub::new();
    let state = VaultRouterState {
        repo: Arc::new(repo),
        sync_hub: hub.clone(),
        auth: AuthVerifier::new(Arc::new(TestVerifier { user_id, device_id })),
    };

    let ws_app = Router::new()
        .route("/api/v1/sync/ws", get(ws_handler))
        .with_state(hub.clone());
    let app = vault_router(state).merge(ws_app);

    Ok(TestApp {
        app,
        hub,
        _dir: dir,
    })
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Sends one request through the router, returning its status and JSON body.
async fn request(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> Result<(StatusCode, serde_json::Value), Box<dyn Error>> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&value)?)
        }
        None => Body::empty(),
    };

    let response = app.clone().oneshot(builder.body(body)?).await?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    let value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };

    Ok((status, value))
}

async fn wait_for_connections(hub: &SyncHub, expected: usize) -> TestResult {
    for _ in 0..200 {
        if hub.active_connections() >= expected {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!("timed out waiting for {expected} live connections").into())
}

#[tokio::test]
async fn vault_routes_reject_missing_or_invalid_bearer_token() -> TestResult {
    let test = setup().await?;
    let item_id = Uuid::new_v4();
    let folder_id = Uuid::new_v4();
    let body = serde_json::json!({ "schema_version": 1, "envelope": b64(b"opaque") });

    let endpoints = [
        (Method::PUT, format!("/api/v1/vault/items/{item_id}")),
        (Method::DELETE, format!("/api/v1/vault/items/{item_id}")),
        (Method::PUT, format!("/api/v1/vault/folders/{folder_id}")),
        (Method::GET, "/api/v1/sync".to_owned()),
        (Method::POST, "/api/v1/sync/ws-ticket".to_owned()),
    ];

    for (method, uri) in endpoints {
        for token in [None, Some("not-a-valid-token")] {
            let payload = if method == Method::PUT || method == Method::POST {
                Some(body.clone())
            } else {
                None
            };
            let (status, _) = request(&test.app, method.clone(), &uri, token, payload).await?;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} with token {token:?} must be unauthorized"
            );
        }
    }

    Ok(())
}

#[tokio::test]
async fn vault_item_folder_crud_conflict_409_and_delta_sync_pagination() -> TestResult {
    let test = setup().await?;
    let token = Some(VALID_TOKEN);
    let folder_id = Uuid::new_v4();
    let item_a = Uuid::new_v4();
    let item_b = Uuid::new_v4();
    let item_c = Uuid::new_v4();

    // Folder -> revision 1.
    let (status, folder) = request(
        &test.app,
        Method::PUT,
        &format!("/api/v1/vault/folders/{folder_id}"),
        token,
        Some(serde_json::json!({ "schema_version": 1, "envelope": b64(b"folder-v1") })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(folder["revision_id"], 1);
    assert_eq!(folder["envelope"], b64(b"folder-v1"));

    // Items A/B/C -> revisions 2/3/4.
    let creates = [
        (item_a, "item-a-v1", 2_i64),
        (item_b, "item-b-v1", 3_i64),
        (item_c, "item-c-v1", 4_i64),
    ];
    for (id, envelope, revision) in creates {
        let (status, item) = request(
            &test.app,
            Method::PUT,
            &format!("/api/v1/vault/items/{id}"),
            token,
            Some(serde_json::json!({
                "schema_version": 1,
                "envelope": b64(envelope.as_bytes()),
                "folder_id": folder_id,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(item["id"], id.to_string());
        assert_eq!(item["revision_id"], revision);
        assert_eq!(item["folder_id"], folder_id.to_string());
    }

    // Update A with the current revision -> revision 5.
    let (status, updated) = request(
        &test.app,
        Method::PUT,
        &format!("/api/v1/vault/items/{item_a}"),
        token,
        Some(serde_json::json!({
            "schema_version": 1,
            "envelope": b64(b"item-a-v2"),
            "expected_revision": 2,
            "folder_id": folder_id,
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["revision_id"], 5);
    assert_eq!(updated["envelope"], b64(b"item-a-v2"));

    // Replay the now-stale revision -> 409 with the latest revision/envelope.
    let (status, conflict) = request(
        &test.app,
        Method::PUT,
        &format!("/api/v1/vault/items/{item_a}"),
        token,
        Some(serde_json::json!({
            "schema_version": 1,
            "envelope": b64(b"item-a-v3"),
            "expected_revision": 2,
            "folder_id": folder_id,
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["error"]["code"], "conflict");
    assert_eq!(conflict["error"]["details"]["current_revision"], 5);
    assert_eq!(
        conflict["error"]["details"]["current_envelope"],
        b64(b"item-a-v2")
    );

    // Soft-delete B at its current revision -> revision 6 tombstone.
    let (status, deleted) = request(
        &test.app,
        Method::DELETE,
        &format!("/api/v1/vault/items/{item_b}?expected_revision=3"),
        token,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deleted["id"], item_b.to_string());
    assert_eq!(deleted["revision_id"], 6);
    assert!(deleted["deleted_at"].as_i64().is_some());

    // First page: the two lowest-revision items (A then C) plus the folder.
    let (status, page_one) = request(
        &test.app,
        Method::GET,
        "/api/v1/sync?since=0&limit=2",
        token,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let page_one_items = page_one["items"]
        .as_array()
        .ok_or("page one items must be an array")?;
    assert_eq!(page_one_items.len(), 2);
    assert_eq!(page_one_items[0]["id"], item_c.to_string());
    assert_eq!(page_one_items[1]["id"], item_a.to_string());
    assert_eq!(page_one["folders"].as_array().map(Vec::len), Some(1));
    assert_eq!(page_one["latest_revision"], 5);
    assert!(page_one["has_more"].as_bool().unwrap_or(false));

    // Second page resumes strictly after revision 5: the B tombstone (revision 6).
    let (_, page_two) = request(
        &test.app,
        Method::GET,
        "/api/v1/sync?since=5&limit=2",
        token,
        None,
    )
    .await?;
    let page_two_items = page_two["items"]
        .as_array()
        .ok_or("page two items must be an array")?;
    assert_eq!(page_two_items.len(), 1);
    assert_eq!(page_two_items[0]["id"], item_b.to_string());
    assert!(page_two_items[0]["deleted_at"].as_i64().is_some());
    assert_eq!(page_two["latest_revision"], 6);
    assert!(!page_two["has_more"].as_bool().unwrap_or(true));

    // Cursor past the last revision yields an empty page.
    let (_, page_three) = request(
        &test.app,
        Method::GET,
        "/api/v1/sync?since=6&limit=2",
        token,
        None,
    )
    .await?;
    assert_eq!(page_three["items"].as_array().map(Vec::len), Some(0));
    assert_eq!(page_three["latest_revision"], 6);

    // Regression: updating the folder to revision 7 must NOT cause a paginated
    // sync (`limit=1`) to skip intervening items.
    let (status, _) = request(
        &test.app,
        Method::PUT,
        &format!("/api/v1/vault/folders/{folder_id}"),
        token,
        Some(serde_json::json!({
            "schema_version": 1,
            "envelope": b64(b"folder-v2"),
            "expected_revision": 1,
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    let (_, p1) = request(
        &test.app,
        Method::GET,
        "/api/v1/sync?since=0&limit=1",
        token,
        None,
    )
    .await?;
    assert_eq!(p1["latest_revision"], 4);
    assert!(p1["has_more"].as_bool().unwrap_or(false));
    assert_eq!(p1["folders"].as_array().map(Vec::len), Some(0));

    let (_, p2) = request(
        &test.app,
        Method::GET,
        "/api/v1/sync?since=4&limit=10",
        token,
        None,
    )
    .await?;
    assert_eq!(p2["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(p2["folders"].as_array().map(Vec::len), Some(1));
    assert_eq!(p2["latest_revision"], 7);

    Ok(())
}

#[tokio::test]
async fn ws_ticket_endpoint_authenticates_live_websocket_and_receives_mutation_push() -> TestResult
{
    let test = setup().await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;
    let app = test.app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let response = client
        .post(format!("{base}/api/v1/sync/ws-ticket"))
        .header(header::AUTHORIZATION, format!("Bearer {VALID_TOKEN}"))
        .send()
        .await?;
    assert_eq!(response.status().as_u16(), StatusCode::OK.as_u16());
    let ticket: WsTicketResponse = serde_json::from_str(&response.text().await?)?;
    assert_eq!(ticket.expires_in_secs, DEFAULT_TICKET_TTL.as_secs());
    assert!(!ticket.ticket.is_empty());

    let url = format!("ws://{addr}/api/v1/sync/ws?ticket={}", ticket.ticket);
    let (mut socket, _) = connect_async(url.as_str()).await?;
    wait_for_connections(&test.hub, 1).await?;

    let item_id = Uuid::new_v4();
    let response = client
        .put(format!("{base}/api/v1/vault/items/{item_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {VALID_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "envelope": b64(b"live-push-item"),
        }))?)
        .send()
        .await?;
    assert_eq!(response.status().as_u16(), StatusCode::OK.as_u16());

    let message = timeout(Duration::from_millis(250), socket.next())
        .await?
        .ok_or("websocket stream ended before the mutation push")??;

    match message {
        tokio_tungstenite::tungstenite::Message::Text(text) => {
            assert_eq!(
                text.to_string(),
                r#"{"type":"vault_changed","revision_id":1}"#
            );
        }
        other => return Err(format!("expected a text frame, received {other:?}").into()),
    }

    Ok(())
}
