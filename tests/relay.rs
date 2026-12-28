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
