//! Real WebSocket integration tests for the sync hub, ticket store, and push notifier.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use futures_util::StreamExt;
use oriel_server::ws::{
    DEFAULT_TICKET_TTL, NoopPushNotifier, PushNotifier, PushWakeup, SyncEvent, SyncHub,
    UnifiedPushNotifier, WsTicketPrincipal, WsTicketStore, ws_handler,
};
use tokio::{net::TcpListener, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Error as WsError, Message as ClientMessage},
};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const RECV_TIMEOUT: Duration = Duration::from_millis(250);

async fn spawn_sync_server(hub: SyncHub) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let app = Router::new()
        .route("/api/v1/sync/ws", get(ws_handler))
        .with_state(hub);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

async fn wait_for_connections(
    hub: &SyncHub,
    expected: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..200 {
        if hub.active_connections() >= expected {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!("timed out waiting for {expected} live connections").into())
}

async fn next_message(socket: &mut Socket) -> Result<ClientMessage, Box<dyn std::error::Error>> {
    let message = timeout(RECV_TIMEOUT, socket.next())
        .await?
        .ok_or("websocket stream ended unexpectedly")??;
    Ok(message)
}

async fn next_text(socket: &mut Socket) -> Result<String, Box<dyn std::error::Error>> {
    match next_message(socket).await? {
        ClientMessage::Text(text) => Ok(text.to_string()),
        other => Err(format!("expected a text frame, received {other:?}").into()),
    }
}

async fn connect(url: &str) -> Result<Socket, Box<dyn std::error::Error>> {
    let (socket, _) = connect_async(url).await?;
    Ok(socket)
}

#[test]
fn ws_ticket_is_single_use_and_expires() -> TestResult {
    let store = WsTicketStore::new();
    let user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();

    let ticket = store.issue(user_id, device_id, DEFAULT_TICKET_TTL)?;
    assert_eq!(ticket.len(), 43, "32 random bytes base64url-no-pad encoded");
    assert!(!ticket.contains('=') && !ticket.contains('+') && !ticket.contains('/'));

    let principal = store
        .consume(&ticket)
        .ok_or("first consume of a fresh ticket failed")?;
    assert_eq!(
        principal,
        WsTicketPrincipal { user_id, device_id },
        "ticket must carry the issuing principal"
    );
    assert!(
        store.consume(&ticket).is_none(),
        "replaying a consumed ticket must fail"
    );

    let expiring = store.issue(user_id, device_id, Duration::from_millis(5))?;
    std::thread::sleep(Duration::from_millis(25));
    assert!(
        store.consume(&expiring).is_none(),
        "expired tickets must not be redeemable"
    );

    assert!(
        store.consume("not-a-real-ticket").is_none(),
        "unknown tickets must not be redeemable"
    );

    Ok(())
}

#[tokio::test]
async fn ws_sync_delivers_vault_changed_and_agent_revoked_and_rejects_ticket_replay() -> TestResult
{
    let hub = SyncHub::new();
    let addr = spawn_sync_server(hub.clone()).await?;
    let user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();

    let ticket = hub
        .tickets()
        .issue(user_id, device_id, DEFAULT_TICKET_TTL)?;
    let url = format!("ws://{addr}/api/v1/sync/ws?ticket={ticket}");
    let mut socket = connect(&url).await?;
    wait_for_connections(&hub, 1).await?;

    match connect_async(&url).await {
        Ok(_) => return Err("a replayed ticket was accepted".into()),
        Err(WsError::Http(response)) => {
            assert_eq!(
                response.status().as_u16(),
                401,
                "replay must be unauthorized"
            );
        }
        Err(other) => return Err(format!("unexpected replay failure: {other}").into()),
    }

    assert_eq!(
        hub.publish(user_id, SyncEvent::VaultChanged { revision_id: 42 }),
        1
    );
    assert_eq!(
        next_text(&mut socket).await?,
        r#"{"type":"vault_changed","revision_id":42}"#
    );

    assert_eq!(hub.publish(user_id, SyncEvent::AgentRevoked { seq: 7 }), 1);
    assert_eq!(
        next_text(&mut socket).await?,
        r#"{"type":"agent_revoked","seq":7}"#
    );

    socket.close(None).await?;
    Ok(())
}

#[tokio::test]
async fn ws_revoke_device_disconnects_only_revoked_device() -> TestResult {
    let hub = SyncHub::new();
    let addr = spawn_sync_server(hub.clone()).await?;
    let user_id = Uuid::new_v4();
    let device_one = Uuid::new_v4();
    let device_two = Uuid::new_v4();

    let ticket_one = hub
        .tickets()
        .issue(user_id, device_one, DEFAULT_TICKET_TTL)?;
    let ticket_two = hub
        .tickets()
        .issue(user_id, device_two, DEFAULT_TICKET_TTL)?;
    let mut socket_one =
        connect(&format!("ws://{addr}/api/v1/sync/ws?ticket={ticket_one}")).await?;
    let mut socket_two =
        connect(&format!("ws://{addr}/api/v1/sync/ws?ticket={ticket_two}")).await?;
    wait_for_connections(&hub, 2).await?;

    assert_eq!(hub.revoke_device(user_id, device_one), 1);

    match next_message(&mut socket_one).await? {
        ClientMessage::Close(_) => {}
        other => return Err(format!("revoked device received {other:?}").into()),
    }

    assert_eq!(
        hub.publish(user_id, SyncEvent::VaultChanged { revision_id: 9 }),
        1,
        "only the surviving device should receive the event"
    );
    assert_eq!(
        next_text(&mut socket_two).await?,
        r#"{"type":"vault_changed","revision_id":9}"#
    );

    socket_one.close(None).await.ok();
    socket_two.close(None).await?;
    Ok(())
}

#[derive(Clone, Default)]
struct PushCapture(Arc<Mutex<Vec<String>>>);

async fn capture_push(State(capture): State<PushCapture>, body: Bytes) -> StatusCode {
    if let Ok(mut guard) = capture.0.lock() {
        guard.push(String::from_utf8_lossy(&body).into_owned());
    }
    StatusCode::NO_CONTENT
}

async fn spawn_push_receiver(
    capture: PushCapture,
) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let app = Router::new()
        .route("/push", post(capture_push))
        .with_state(capture);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

#[tokio::test]
async fn unified_push_sends_opaque_wakeup_without_plaintext() -> TestResult {
    let capture = PushCapture::default();
    let addr = spawn_push_receiver(capture.clone()).await?;

    // Default hardened notifier blocks loopback/private endpoints (SSRF protection).
    let hardened = UnifiedPushNotifier::new();
    let blocked = PushWakeup {
        user_id: Uuid::new_v4(),
        device_id: Uuid::new_v4(),
        endpoint: format!("http://{addr}/push"),
        revision_id: 1,
    };
    assert!(
        hardened.send_wakeup(&blocked).await.is_err(),
        "default UnifiedPushNotifier must block loopback/private endpoints"
    );

    let notifier = UnifiedPushNotifier::new().with_allow_private_for_tests(true);
    let user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let wakeup = PushWakeup {
        user_id,
        device_id,
        endpoint: format!("http://{addr}/push"),
        revision_id: 99,
    };
    notifier.send_wakeup(&wakeup).await?;

    let bodies = {
        let guard = capture.0.lock().map_err(|_| "push capture lock poisoned")?;
        guard.clone()
    };
    assert_eq!(bodies.len(), 1, "exactly one wake-up must be delivered");
    let body = bodies.first().ok_or("no wake-up captured")?;
    assert_eq!(body, r#"{"type":"wake","revision_id":99}"#);
    assert!(!body.contains(&user_id.to_string()));
    assert!(!body.contains(&device_id.to_string()));
    assert!(!body.contains("vault") && !body.contains("ciphertext"));

    let noop = NoopPushNotifier;
    noop.send_wakeup(&wakeup).await?;

    Ok(())
}
