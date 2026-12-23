//! Integration tests for Day-1 Agent principal registration, signed GRL with live
//! WebSocket `agent_revoked` push, and strict metadata-only SHA-512 hash-chained
//! audit logging (Task 5.1).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use oriel_crypto::{ED25519_PUBLIC_KEY_LEN, HybridSigningKey, XWingSecretKey};
use oriel_server::{
    agents::{
        AGENT_REVOCATION_SIG_CONTEXT, AgentError, AgentPrincipalDto, AgentRepository,
        AgentRouterState, GENESIS_AUDIT_HASH, GrlResponse, SqliteAgentRepo, agent_router,
        canonical_revocation_message, verify_audit_chain,
    },
    auth::{AuthError, AuthVerifier, AuthenticatedPrincipal, TokenVerifier},
    db::{SqliteRepo, UserRecord, VaultRepository, connect_sqlite},
    ws::{DEFAULT_TICKET_TTL, SyncHub, ws_handler},
};
use tokio::{net::TcpListener, time::timeout};
use tokio_tungstenite::connect_async;
use tower::ServiceExt;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TOKEN: &str = "agent-owner-token";
const NOW_MS: i64 = 1_750_000_000_000;

struct FixedVerifier {
    user_id: Uuid,
    device_id: Uuid,
}

#[async_trait::async_trait]
impl TokenVerifier for FixedVerifier {
    async fn verify_access_token(&self, token: &str) -> Result<AuthenticatedPrincipal, AuthError> {
        if token == TOKEN {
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

fn split_hybrid_vk(sk: &HybridSigningKey) -> (Vec<u8>, Vec<u8>) {
    let bytes = sk.verifying_key().to_bytes();
    (
        bytes[1..1 + ED25519_PUBLIC_KEY_LEN].to_vec(),
        bytes[1 + ED25519_PUBLIC_KEY_LEN..].to_vec(),
    )
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> Result<(StatusCode, serde_json::Value), Box<dyn std::error::Error>> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    let body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v)?)
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(builder.body(body)?).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let parsed = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    Ok((status, parsed))
}

#[tokio::test]
async fn agent_principal_registration_signed_grl_and_live_ws_revocation_push() -> TestResult {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite://{}", dir.path().join("agents.db").display());
    let pool = connect_sqlite(&url).await?;
    let vault_repo = SqliteRepo::new(pool.clone());
    let agent_repo = Arc::new(SqliteAgentRepo::new(pool.clone()));

    let owner_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let owner_sk = HybridSigningKey::generate()?;
    let (owner_ed, owner_mldsa) = split_hybrid_vk(&owner_sk);
    let owner_xwing = XWingSecretKey::generate()?.public_key().to_bytes();

    vault_repo
        .create_user(&UserRecord {
            id: owner_id,
            email: format!("owner-{owner_id}@example.test"),
            opaque_record: vec![1, 2, 3],
            kdf_params_json: "{}".to_owned(),
            account_wrap: vec![4, 5, 6],
            public_xwing: owner_xwing,
            public_ed25519: owner_ed,
            public_mldsa65: owner_mldsa,
            auth_epoch: 1,
            wrapped_keypair: None,
            mfa_totp_encrypted: None,
            quota_bytes: 1_073_741_824,
            created_at: NOW_MS,
            updated_at: NOW_MS,
        })
        .await?;

    let hub = SyncHub::new();
    let app = agent_router(AgentRouterState {
        repo: agent_repo.clone(),
        sync_hub: hub.clone(),
        auth: AuthVerifier::new(Arc::new(FixedVerifier {
            user_id: owner_id,
            device_id,
        })),
    })
    .merge(
        Router::new()
            .route("/api/v1/sync/ws", get(ws_handler))
            .with_state(hub.clone()),
    );

    // 1. Register agent with genuine hybrid Ed25519 + ML-DSA-65 public keys
    let agent_sk = HybridSigningKey::generate()?;
    let (agent_ed, agent_mldsa) = split_hybrid_vk(&agent_sk);

    // Malformed key rejected with 400
    let (bad_status, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/agents/principals",
        Some(serde_json::json!({
            "label": "bad-agent",
            "public_ed25519": STANDARD.encode([0u8; 16]),
            "public_mldsa65": STANDARD.encode(&agent_mldsa),
            "policy_envelope": STANDARD.encode(b"enc-policy"),
        })),
    )
    .await?;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);

    // Valid registration succeeds
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/v1/agents/principals",
        Some(serde_json::json!({
            "label": "ci-deploy-agent",
            "public_ed25519": STANDARD.encode(&agent_ed),
            "public_mldsa65": STANDARD.encode(&agent_mldsa),
            "policy_envelope": STANDARD.encode(b"enc-policy-blob"),
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let principal: AgentPrincipalDto = serde_json::from_value(body)?;
    assert_eq!(principal.label, "ci-deploy-agent");
    assert!(principal.revoked_at.is_none());

    // 2. Connect live WebSocket client to observe `agent_revoked` push within 250 ms
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;
    let app_clone = app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app_clone).await;
    });

    let ticket = hub
        .tickets()
        .issue(owner_id, device_id, DEFAULT_TICKET_TTL)?;
    let (mut socket, _) =
        connect_async(format!("ws://{addr}/api/v1/sync/ws?ticket={ticket}")).await?;
    for _ in 0..100 {
        if hub.active_connections() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 3. Forged/partially tampered revocation signature is rejected
    let revoked_at = NOW_MS + 5_000;
    let rev_msg = canonical_revocation_message(
        owner_id,
        Some(principal.id),
        None,
        "compromised runner",
        revoked_at,
    );
    let mut rev_sig = owner_sk
        .sign(AGENT_REVOCATION_SIG_CONTEXT, &rev_msg)?
        .to_bytes();
    rev_sig[2] ^= 0x01; // tamper Ed25519 half

    let client = reqwest::Client::new();
    let bad_rev = client
        .post(format!("http://{addr}/api/v1/agents/revocations"))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&serde_json::json!({
            "principal_id": principal.id,
            "reason": "compromised runner",
            "signature": STANDARD.encode(&rev_sig),
            "revoked_at": revoked_at,
        }))?)
        .send()
        .await?;
    assert_eq!(bad_rev.status().as_u16(), 400);

    // 4. Genuine owner hybrid signature succeeds and pushes `agent_revoked` over WS
    rev_sig[2] ^= 0x01;
    let ok_rev = client
        .post(format!("http://{addr}/api/v1/agents/revocations"))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&serde_json::json!({
            "principal_id": principal.id,
            "reason": "compromised runner",
            "signature": STANDARD.encode(&rev_sig),
            "revoked_at": revoked_at,
        }))?)
        .send()
        .await?;
    assert_eq!(ok_rev.status().as_u16(), 200);

    let frame = timeout(Duration::from_millis(250), socket.next())
        .await?
        .ok_or("ws closed before agent_revoked push")??;
    assert_eq!(frame.to_text()?, r#"{"type":"agent_revoked","seq":1}"#);

    // 5. GRL reflects the signed revocation immediately
    let grl_resp = client
        .get(format!(
            "http://{addr}/api/v1/agents/revocations?after_seq=0"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .send()
        .await?;
    assert_eq!(grl_resp.status().as_u16(), 200);
    let grl: GrlResponse = serde_json::from_str(&grl_resp.text().await?)?;
    assert_eq!(grl.latest_seq, 1);
    assert_eq!(grl.revocations.len(), 1);
    assert_eq!(grl.revocations[0].principal_id, Some(principal.id));

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn agent_audit_enforces_strict_metadata_schema_and_sha512_hash_chain() -> TestResult {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite://{}", dir.path().join("audit.db").display());
    let pool = connect_sqlite(&url).await?;
    let vault_repo = SqliteRepo::new(pool.clone());
    let agent_repo = Arc::new(SqliteAgentRepo::new(pool.clone()));

    let owner_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let owner_sk = HybridSigningKey::generate()?;
    let (owner_ed, owner_mldsa) = split_hybrid_vk(&owner_sk);

    vault_repo
        .create_user(&UserRecord {
            id: owner_id,
            email: format!("audit-{owner_id}@example.test"),
            opaque_record: vec![1],
            kdf_params_json: "{}".to_owned(),
            account_wrap: vec![2],
            public_xwing: XWingSecretKey::generate()?.public_key().to_bytes(),
            public_ed25519: owner_ed,
            public_mldsa65: owner_mldsa,
            auth_epoch: 1,
            wrapped_keypair: None,
            mfa_totp_encrypted: None,
            quota_bytes: 1_073_741_824,
            created_at: NOW_MS,
            updated_at: NOW_MS,
        })
        .await?;

    let app = agent_router(AgentRouterState {
        repo: agent_repo.clone(),
        sync_hub: SyncHub::new(),
        auth: AuthVerifier::new(Arc::new(FixedVerifier {
            user_id: owner_id,
            device_id,
        })),
    });

    // Reject extra disallowed raw payload fields (deny_unknown_fields -> 422/400)
    let (extra_status, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/agents/audit",
        Some(serde_json::json!({
            "principal_id": "agent-1",
            "pk_ref": "pk_ref:01J9XYZ",
            "operation": "blind_http_request",
            "target_host": "api.stripe.com",
            "decision": "allow",
            "redaction_count": 1,
            "timestamp_ms": NOW_MS,
            "raw_secret_payload": "sk_live_MUST_REJECT"
        })),
    )
    .await?;
    assert_eq!(
        extra_status,
        StatusCode::BAD_REQUEST,
        "extra disallowed fields must return 400 Bad Request"
    );

    // Reject oversize target_host -> 400
    let (oversize_status, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/agents/audit",
        Some(serde_json::json!({
            "operation": "blind_http_request",
            "target_host": "a".repeat(300),
            "decision": "allow",
            "timestamp_ms": NOW_MS,
        })),
    )
    .await?;
    assert_eq!(oversize_status, StatusCode::BAD_REQUEST);

    // Append 2 valid metadata-only entries
    for (i, op) in ["blind_http_request", "browser_fill"].iter().enumerate() {
        let (status, _) = send_json(
            &app,
            Method::POST,
            "/api/v1/agents/audit",
            Some(serde_json::json!({
                "principal_id": "agent-1",
                "pk_ref": "pk_ref:01J9XYZ",
                "operation": op,
                "target_host": "api.example.com",
                "decision": "allow",
                "redaction_count": i,
                "timestamp_ms": NOW_MS + (i as i64) * 100,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
    }

    // Verify full SHA-512 hash chain
    let mut events = agent_repo.list_audit_events_after(owner_id, 0, 100).await?;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].prev_hash, GENESIS_AUDIT_HASH.to_vec());
    assert_eq!(events[1].prev_hash, events[0].entry_hash);
    assert!(verify_audit_chain(&events, &GENESIS_AUDIT_HASH).is_ok());

    // Tampering with any field breaks the SHA-512 hash chain
    events[0].target_host = Some("evil.example.com".to_owned());
    assert!(matches!(
        verify_audit_chain(&events, &GENESIS_AUDIT_HASH),
        Err(AgentError::ChainTampered { seq }) if seq == events[0].seq
    ));

    pool.close().await;
    Ok(())
}
