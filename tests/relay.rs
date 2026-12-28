//! Integration tests for `/api/v1/relay/*` (Task 1.5):
//! - Pairing rendezvous between holder and agent of the same account.
//! - Two different accounts attempting to meet on the same pairing code MUST NOT meet.
//! - Dedicated 128 KiB frame limit (larger than sync's 4 KiB cap) and rejection above limit.
//! - Per-account connection caps.
//! - Immediate disconnection of revoked machines.
//! - Multi-holder failover priority (Desktop preferred over Phone).

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use oriel_server::{
    app::{AppState, build_router},
    config::Config,
    relay::{MAX_CONNECTIONS_PER_ACCOUNT, RELAY_MAX_FRAME_BYTES},
    ws::DEFAULT_TICKET_TTL,
};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

async fn spawn_server() -> (String, AppState) {
    let state = AppState::new(Config::from_map(&std::collections::BTreeMap::new()).unwrap());
    let router = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("ws://{addr}"), state)
}

#[tokio::test]
async fn pairing_rendezvous_connects_same_account_and_isolates_different_accounts() {
    let (base, state) = spawn_server().await;
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();
    let code = "pair-code-12345678";

    let t_alice_holder = state
        .relay_hub
        .tickets()
        .issue(alice, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let t_bob_agent = state
        .relay_hub
        .tickets()
        .issue(bob, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let t_alice_agent = state
        .relay_hub
        .tickets()
        .issue(alice, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();

    // Alice's holder opens pairing rendezvous.
    let (mut alice_holder, _) = connect_async(format!(
        "{base}/api/v1/relay/pair/ws?ticket={t_alice_holder}&code={code}&role=holder"
    ))
    .await
    .unwrap();

    // Bob's agent tries the EXACT SAME code — MUST NOT meet Alice!
    let (mut bob_agent, _) = connect_async(format!(
        "{base}/api/v1/relay/pair/ws?ticket={t_bob_agent}&code={code}&role=agent"
    ))
    .await
    .unwrap();

    bob_agent
        .send(Message::Binary(b"bob-evil-frame".to_vec().into()))
        .await
        .unwrap();

    // Alice MUST NOT receive Bob's frame.
    assert!(
        tokio::time::timeout(Duration::from_millis(120), alice_holder.next())
            .await
            .is_err()
    );

    // Now Alice's own agent joins with the same code — they meet and exchange binary ciphertext.
    let (mut alice_agent, _) = connect_async(format!(
        "{base}/api/v1/relay/pair/ws?ticket={t_alice_agent}&code={code}&role=agent"
    ))
    .await
    .unwrap();

    let payload = vec![0xABu8; 16 * 1024]; // 16 KiB > sync's 4 KiB cap!
    alice_agent
        .send(Message::Binary(payload.clone().into()))
        .await
        .unwrap();

    let received = tokio::time::timeout(Duration::from_secs(2), alice_holder.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(received, Message::Binary(payload.into()));

    alice_holder
        .send(Message::Binary(b"holder-m2".to_vec().into()))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), alice_agent.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply, Message::Binary(b"holder-m2".to_vec().into()));
}

#[tokio::test]
async fn relay_supports_large_frames_failover_priority_and_instant_revocation() {
    let (base, state) = spawn_server().await;
    let user = Uuid::new_v4();
    let phone_id = Uuid::new_v4();
    let desktop_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    // Connect Phone fallback first, then Desktop (higher priority).
    let t_phone = state
        .relay_hub
        .tickets()
        .issue(user, phone_id, DEFAULT_TICKET_TTL)
        .unwrap();
    let (mut _phone_ws, _) = connect_async(format!(
        "{base}/api/v1/relay/ws?ticket={t_phone}&role=holder&kind=phone"
    ))
    .await
    .unwrap();

    let t_desktop = state
        .relay_hub
        .tickets()
        .issue(user, desktop_id, DEFAULT_TICKET_TTL)
        .unwrap();
    let (mut desktop_ws, _) = connect_async(format!(
        "{base}/api/v1/relay/ws?ticket={t_desktop}&role=holder&kind=desktop"
    ))
    .await
    .unwrap();

    // Connect Agent — should prefer Desktop over Phone.
    let t_agent = state
        .relay_hub
        .tickets()
        .issue(user, agent_id, DEFAULT_TICKET_TTL)
        .unwrap();
    let (mut agent_ws, _) = connect_async(format!(
        "{base}/api/v1/relay/ws?ticket={t_agent}&role=agent"
    ))
    .await
    .unwrap();

    // 70 KiB frame (under 128 KiB relay limit, far above 4 KiB sync limit).
    let chunk = vec![0x42u8; 70 * 1024];
    agent_ws
        .send(Message::Binary(chunk.clone().into()))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), desktop_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got, Message::Binary(chunk.into()));

    // Revoking the agent disconnects it immediately.
    let revoked = state.relay_hub.revoke_device(user, agent_id);
    assert_eq!(revoked, 1);
    let closed = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap();
    assert!(matches!(
        closed,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));
}

#[tokio::test]
async fn relay_enforces_per_account_connection_limit_and_frame_cap() {
    let (base, state) = spawn_server().await;
    let user = Uuid::new_v4();

    let mut sockets = Vec::new();
    for _ in 0..MAX_CONNECTIONS_PER_ACCOUNT {
        let t = state
            .relay_hub
            .tickets()
            .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
            .unwrap();
        let (ws, _) = connect_async(format!(
            "{base}/api/v1/relay/ws?ticket={t}&role=holder&kind=desktop"
        ))
        .await
        .unwrap();
        sockets.push(ws);
    }

    // One more connection for the same account MUST be rejected (HTTP 429).
    let extra_ticket = state
        .relay_hub
        .tickets()
        .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let err = connect_async(format!(
        "{base}/api/v1/relay/ws?ticket={extra_ticket}&role=holder"
    ))
    .await;
    assert!(err.is_err());

    // Oversized frame (> 128 KiB) terminates the connection.
    let huge = vec![0u8; RELAY_MAX_FRAME_BYTES + 1024];
    let _ = sockets[0].send(Message::Binary(huge.into())).await;
    let next = tokio::time::timeout(Duration::from_secs(2), sockets[0].next())
        .await
        .unwrap();
    assert!(matches!(
        next,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));
}

#[tokio::test]
async fn pair_bootstrap_and_relay_only_agent_token_enforce_least_privilege() {
    use std::sync::Arc;

    use axum::http::StatusCode;
    use oriel_server::{
        auth::{
            AuthVerifier, TokenVerifier,
            tokens::{Ed25519TokenAuthority, RELAY_AGENT_TOKEN_PREFIX},
        },
        relay::{
            PairBootstrapResponse, RelayHub, RelayRouterState, RelayTicketResponse,
            RelayTokenAuthority, relay_router,
        },
    };

    let authority = Ed25519TokenAuthority::generate(Duration::from_secs(900)).unwrap();
    let hub = RelayHub::new();
    let router = relay_router(RelayRouterState {
        relay_hub: hub.clone(),
        auth: AuthVerifier::new(Arc::new(authority.clone())),
        relay_tokens: Some(RelayTokenAuthority {
            tokens: authority.clone(),
            sessions: None,
        }),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let http_base = format!("http://{addr}");
    let ws_base = format!("ws://{addr}");
    let client = reqwest::Client::new();

    let user = Uuid::new_v4();
    let holder_dev = Uuid::new_v4();
    let now = chrono::Utc::now().timestamp();
    let access_token = authority
        .issue_access_token(user, holder_dev, 7, now)
        .unwrap();

    // 1. Holder requests a short-lived pairing ticket using its normal access token.
    let ticket_bytes = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&access_token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let ticket_resp: RelayTicketResponse = serde_json::from_slice(&ticket_bytes).unwrap();

    let post_bootstrap = |ticket: &str| {
        let body = serde_json::to_vec(&serde_json::json!({ "ticket": ticket })).unwrap();
        client
            .post(format!("{http_base}/api/v1/relay/pair-bootstrap"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
    };

    // 2. Agent calls /pair-bootstrap once -> consumes original ticket and returns ws_ticket + v4.pkrelay token.
    let boot_resp = post_bootstrap(&ticket_resp.ticket).await.unwrap();
    assert_eq!(boot_resp.status(), StatusCode::OK);
    let boot: PairBootstrapResponse =
        serde_json::from_slice(&boot_resp.bytes().await.unwrap()).unwrap();
    let relay_token = boot.relay_token.unwrap();
    assert!(relay_token.starts_with(RELAY_AGENT_TOKEN_PREFIX));

    // Replaying the original pairing ticket MUST fail (401).
    let replay_resp = post_bootstrap(&ticket_resp.ticket).await.unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Domain separation: relay_token MUST NOT verify as a normal account access token.
    assert!(authority.verify_access_token(&relay_token).await.is_err());

    // 4. Using relay_token on POST /api/v1/relay/ticket yields an agent-only ticket.
    let mint_agent_ticket = || async {
        let resp = client
            .post(format!("{http_base}/api/v1/relay/ticket"))
            .bearer_auth(&relay_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.bytes().await.unwrap();
        serde_json::from_slice::<RelayTicketResponse>(&bytes)
            .unwrap()
            .ticket
    };

    // 5a. Agent-only ticket MUST be rejected for role=holder.
    let t_holder_attempt = mint_agent_ticket().await;
    assert!(
        connect_async(format!(
            "{ws_base}/api/v1/relay/ws?ticket={t_holder_attempt}&role=holder&kind=desktop"
        ))
        .await
        .is_err()
    );

    // 5b. Agent-only ticket MUST be rejected for /pair/ws.
    let t_pair_attempt = mint_agent_ticket().await;
    assert!(
        connect_async(format!(
            "{ws_base}/api/v1/relay/pair/ws?ticket={t_pair_attempt}&code=abcd-1234-efgh&role=agent"
        ))
        .await
        .is_err()
    );

    // 5c. Agent-only ticket MUST be rejected for /pair-bootstrap.
    let t_boot_attempt = mint_agent_ticket().await;
    let boot_reject = post_bootstrap(&t_boot_attempt).await.unwrap();
    assert_eq!(boot_reject.status(), StatusCode::UNAUTHORIZED);

    // 6. Agent-only ticket SUCCEEDS for /api/v1/relay/ws?role=agent and bridges to a real holder!
    let holder_bytes = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&access_token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let holder_ticket: RelayTicketResponse = serde_json::from_slice(&holder_bytes).unwrap();
    let (mut holder_ws, _) = connect_async(format!(
        "{ws_base}/api/v1/relay/ws?ticket={}&role=holder&kind=desktop",
        holder_ticket.ticket
    ))
    .await
    .unwrap();

    let agent_ticket = mint_agent_ticket().await;
    let (mut agent_ws, _) = connect_async(format!(
        "{ws_base}/api/v1/relay/ws?ticket={agent_ticket}&role=agent"
    ))
    .await
    .unwrap();

    agent_ws
        .send(Message::Binary(b"hello-via-relay-token".to_vec().into()))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), holder_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        got,
        Message::Binary(b"hello-via-relay-token".to_vec().into())
    );
}

#[tokio::test]
async fn sleeping_desktop_is_probed_evicted_and_fails_over_to_phone() {
    use oriel_server::{
        auth::AuthVerifier,
        relay::{RelayHub, RelayRouterState, relay_router},
    };

    let hub = RelayHub::with_liveness(Duration::ZERO, Duration::from_millis(150));
    let router = relay_router(RelayRouterState {
        relay_hub: hub.clone(),
        auth: AuthVerifier::default(),
        relay_tokens: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let ws_base = format!("ws://{addr}");
    let user = Uuid::new_v4();

    // 1. Connect a "sleeping" desktop holder that never reads or answers Ping frames.
    let t_desktop = hub
        .tickets()
        .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    assert!(!t_desktop.starts_with('-') && !t_desktop.starts_with('_'));
    let (_sleeping_desktop, _) = connect_async(format!(
        "{ws_base}/api/v1/relay/ws?ticket={t_desktop}&role=holder&kind=desktop"
    ))
    .await
    .unwrap();

    // 2. Connect an awake phone holder that actively responds to Ping frames.
    let t_phone = hub
        .tickets()
        .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let (mut phone_ws, _) = connect_async(format!(
        "{ws_base}/api/v1/relay/ws?ticket={t_phone}&role=holder&kind=phone"
    ))
    .await
    .unwrap();
    let phone_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = phone_ws.next().await {
            match msg {
                Message::Ping(p) => {
                    let _ = phone_ws.send(Message::Pong(p)).await;
                }
                Message::Binary(b) => return Some(b.to_vec()),
                _ => {}
            }
        }
        None
    });

    // 3. Agent connects -> server probes desktop, evicts it after 150ms, probes phone, and bridges!
    let t_agent = hub
        .tickets()
        .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let (mut agent_ws, _) = connect_async(format!(
        "{ws_base}/api/v1/relay/ws?ticket={t_agent}&role=agent"
    ))
    .await
    .unwrap();
    agent_ws
        .send(Message::Binary(b"failover-to-phone".to_vec().into()))
        .await
        .unwrap();

    let received = tokio::time::timeout(Duration::from_secs(2), phone_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_deref(), Some(b"failover-to-phone".as_slice()));
}

#[tokio::test]
async fn dropping_holder_closes_bridged_agent_so_it_cannot_hijack_next_holder() {
    let (base, state) = spawn_server().await;
    let user = Uuid::new_v4();

    let t_h1 = state
        .relay_hub
        .tickets()
        .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let (h1_ws, _) = connect_async(format!(
        "{base}/api/v1/relay/ws?ticket={t_h1}&role=holder&kind=desktop"
    ))
    .await
    .unwrap();

    let t_a1 = state
        .relay_hub
        .tickets()
        .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let (mut a1_ws, _) = connect_async(format!("{base}/api/v1/relay/ws?ticket={t_a1}&role=agent"))
        .await
        .unwrap();

    // Drop the first holder -> its bridged agent MUST be closed cleanly.
    drop(h1_ws);
    let closed = tokio::time::timeout(Duration::from_secs(2), a1_ws.next())
        .await
        .unwrap();
    assert!(matches!(
        closed,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));

    // A fresh desktop holder and fresh agent MUST bridge cleanly without interference.
    let t_h2 = state
        .relay_hub
        .tickets()
        .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let (mut h2_ws, _) = connect_async(format!(
        "{base}/api/v1/relay/ws?ticket={t_h2}&role=holder&kind=desktop"
    ))
    .await
    .unwrap();

    let t_a2 = state
        .relay_hub
        .tickets()
        .issue(user, Uuid::new_v4(), DEFAULT_TICKET_TTL)
        .unwrap();
    let (mut a2_ws, _) = connect_async(format!("{base}/api/v1/relay/ws?ticket={t_a2}&role=agent"))
        .await
        .unwrap();

    a2_ws
        .send(Message::Binary(b"fresh-agent".to_vec().into()))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), h2_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got, Message::Binary(b"fresh-agent".to_vec().into()));
}
