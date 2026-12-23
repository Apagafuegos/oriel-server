//! Real-time WebSocket sync hub, single-use WS ticket store, and mobile wake-up push dispatcher.

pub mod push;
pub mod tickets;

pub use push::{NoopPushNotifier, PushError, PushNotifier, PushWakeup, UnifiedPushNotifier};
pub use tickets::{DEFAULT_TICKET_TTL, WsTicketError, WsTicketPrincipal, WsTicketStore};

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

use axum::{
    extract::{
        Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::error::ApiError;

/// Server-to-client real-time sync events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SyncEvent {
    /// The user's vault changed at `revision_id`.
    VaultChanged {
        /// Latest vault revision.
        revision_id: i64,
    },
    /// An agent capability was revoked at sequence `seq`.
    AgentRevoked {
        /// Revocation sequence number.
        seq: i64,
    },
}

/// Query parameters accepted by the sync WebSocket endpoint.
#[derive(Deserialize)]
pub struct WsQuery {
    /// Single-use ticket issued over the authenticated HTTP API.
    pub ticket: String,
}

struct Connection {
    user_id: Uuid,
    device_id: Uuid,
    events: mpsc::Sender<SyncEvent>,
    revoke: oneshot::Sender<()>,
}

/// Registry of live sync connections plus the ticket store that gates them.
#[derive(Clone, Default)]
pub struct SyncHub {
    tickets: WsTicketStore,
    connections: Arc<Mutex<HashMap<Uuid, Connection>>>,
}

impl SyncHub {
    /// Creates an empty hub.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ticket store used to authenticate upgrade requests.
    pub fn tickets(&self) -> &WsTicketStore {
        &self.tickets
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, Connection>> {
        match self.connections.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn register(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        events: mpsc::Sender<SyncEvent>,
        revoke: oneshot::Sender<()>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        self.lock().insert(
            id,
            Connection {
                user_id,
                device_id,
                events,
                revoke,
            },
        );
        id
    }

    fn unregister(&self, id: Uuid) {
        self.lock().remove(&id);
    }

    /// Delivers `event` to every live connection of `user_id`, returning the
    /// number of connections the event was queued on.
    pub fn publish(&self, user_id: Uuid, event: SyncEvent) -> usize {
        let guard = self.lock();
        let mut sent = 0;
        for connection in guard.values().filter(|conn| conn.user_id == user_id) {
            if connection.events.try_send(event.clone()).is_ok() {
                sent += 1;
            }
        }
        sent
    }

    /// Immediately disconnects every live connection of `(user_id, device_id)`
    /// and voids its tickets, returning the number of connections revoked.
    pub fn revoke_device(&self, user_id: Uuid, device_id: Uuid) -> usize {
        self.tickets.revoke_device(user_id, device_id);
        let mut guard = self.lock();
        let targets: Vec<Uuid> = guard
            .iter()
            .filter(|(_, conn)| conn.user_id == user_id && conn.device_id == device_id)
            .map(|(id, _)| *id)
            .collect();

        let mut revoked = 0;
        for id in targets {
            if let Some(connection) = guard.remove(&id) {
                // Signal first: the connection task prefers this branch over the
                // now-closed event channel, so it always sends a close frame.
                let _ = connection.revoke.send(());
                revoked += 1;
            }
        }
        revoked
    }

    /// Number of live connections.
    pub fn active_connections(&self) -> usize {
        self.lock().len()
    }
}

/// Tight per-connection WebSocket buffer and frame cap.
///
/// `/api/v1/sync/ws` only exchanges tiny JSON revision notifications (~50 bytes)
/// and ping/close control frames. Capping per-socket read/write buffers at 4 KiB
/// (instead of tungstenite's 128 KiB default) keeps 1,000 live sync connections
/// well under ~30 MiB RSS and prevents oversized-frame memory exhaustion.
const WS_BUFFER_BYTES: usize = 4 * 1024;

/// Upgrades an authenticated request into a live sync WebSocket.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<WsQuery>,
    State(hub): State<SyncHub>,
) -> Result<Response, ApiError> {
    let principal = hub
        .tickets()
        .consume(&query.ticket)
        .ok_or(ApiError::Unauthorized)?;

    Ok(ws
        .read_buffer_size(WS_BUFFER_BYTES)
        .write_buffer_size(WS_BUFFER_BYTES)
        .max_message_size(WS_BUFFER_BYTES)
        .max_frame_size(WS_BUFFER_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, hub, principal)))
}

async fn handle_socket(socket: WebSocket, hub: SyncHub, principal: WsTicketPrincipal) {
    let (mut sink, mut stream) = socket.split();
    let (events_tx, mut events_rx) = mpsc::channel::<SyncEvent>(64);
    let (revoke_tx, mut revoke_rx) = oneshot::channel::<()>();
    let connection_id = hub.register(principal.user_id, principal.device_id, events_tx, revoke_tx);

    loop {
        tokio::select! {
            // `biased` keeps revocation deterministic: when a device is revoked
            // the event channel is closed in the same step, so an unbiased
            // select could otherwise observe the closed channel first and tear
            // the socket down without a close frame.
            biased;

            _ = &mut revoke_rx => {
                let _ = sink.send(Message::Close(None)).await;
                let _ = sink.flush().await;
                break;
            }
            event = events_rx.recv() => {
                let Some(event) = event else {
                    break;
                };
                let Ok(json) = serde_json::to_string(&event) else {
                    break;
                };
                if sink.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }

    hub.unregister(connection_id);
}
