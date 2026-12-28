//! Blind ciphertext relay and pairing rendezvous for `oriel-agent` <-> `oriel-holder`
//! (including Desktop, Android Phone Direct WebSocket fallback, and headless holders).
//!
//! Security properties:
//! - Sees ONLY opaque binary ciphertext frames, sizes, and timestamps.
//! - Separate 128 KiB frame cap (`RELAY_MAX_FRAME_BYTES`), independent of the 4 KiB sync WS.
//! - Pairing rendezvous is strictly keyed by `(user_id, code)`: two different accounts
//!   using the exact same code can NEVER meet.
//! - Enforces per-account connection and pending-pairing caps, 2-minute pairing TTL,
//!   and immediate revocation tear-down via `revoke_device`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{
        FromRef, Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::HeaderMap,
    response::Response,
    routing::{get, post},
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::{
    auth::{
        AuthError, AuthVerifier, AuthenticatedPrincipal,
        repo::AuthSessionRepository,
        tokens::{Ed25519TokenAuthority, RELAY_AGENT_TOKEN_PREFIX},
    },
    error::ApiError,
    ws::{DEFAULT_TICKET_TTL, WsTicketStore},
};

/// Maximum relay WebSocket message/frame size (128 KiB, matching `oriel-agent-proto`).
pub const RELAY_MAX_FRAME_BYTES: usize = 128 * 1024;

/// Maximum lifetime of an unmatched pairing rendezvous slot (2 minutes).
pub const PAIRING_TTL: Duration = Duration::from_secs(120);

/// Maximum simultaneous relay connections per account (agents + holders).
pub const MAX_CONNECTIONS_PER_ACCOUNT: usize = 16;

/// Maximum pending pairing rendezvous slots per account.
pub const MAX_PAIRINGS_PER_ACCOUNT: usize = 4;

/// Bounded per-peer frame channel capacity for backpressure.
const PEER_CHANNEL_CAPACITY: usize = 32;

/// Server-initiated WebSocket ping interval for phones/headless holders (4 minutes)
/// to keep mobile NAT mappings alive without requiring client wake-up alarms.
const RELAY_PING_INTERVAL: Duration = Duration::from_secs(4 * 60);

/// Shorter ping interval for desktop holders (30 seconds) so sleeping laptops are
/// detected and evicted promptly.
const DESKTOP_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum wait for a Pong reply to a periodic keepalive Ping before evicting a dead peer.
const PONG_TIMEOUT: Duration = Duration::from_secs(10);

/// Default window during which a recently active holder skips the pre-bridge liveness probe.
const DEFAULT_FRESH_WINDOW: Duration = Duration::from_secs(5);

/// Default wait for an on-demand Ping/Pong liveness probe before failing over to the next holder.
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Role of a relay endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayRole {
    Holder,
    Agent,
}

/// Failover priority for online holders of an account (lower number = higher priority).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum HolderKind {
    #[default]
    Desktop,
    Phone,
    Headless,
}

impl HolderKind {
    const fn priority(self) -> u8 {
        match self {
            Self::Desktop => 1,
            Self::Phone => 2,
            Self::Headless => 3,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PairWsQuery {
    pub ticket: String,
    pub code: String,
    pub role: RelayRole,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayWsQuery {
    pub ticket: String,
    pub role: RelayRole,
    #[serde(default)]
    pub kind: HolderKind,
    #[serde(default)]
    pub target_holder: Option<Uuid>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RelayTicketResponse {
    pub ticket: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct PairBootstrapRequest {
    pub ticket: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PairBootstrapResponse {
    pub ws_ticket: String,
    pub expires_in_secs: u64,
    pub relay_token: Option<String>,
}

enum PeerCommand {
    Binary(Vec<u8>),
    Probe(oneshot::Sender<()>),
}

struct LivePeer {
    user_id: Uuid,
    device_id: Uuid,
    role: RelayRole,
    kind: HolderKind,
    last_seen: Instant,
    tx: mpsc::Sender<PeerCommand>,
    revoke: Option<oneshot::Sender<()>>,
}

struct PairingSlot {
    created_at: Instant,
    first_role: RelayRole,
    first_tx: mpsc::Sender<Vec<u8>>,
    peer_ready: Option<oneshot::Sender<mpsc::Sender<Vec<u8>>>>,
}

#[derive(Default)]
struct RelayStateInner {
    /// Active pairing rendezvous slots strictly scoped by `(user_id, code)`.
    pairings: HashMap<(Uuid, String), PairingSlot>,
    /// Live peers indexed by connection id.
    peers: HashMap<Uuid, LivePeer>,
    /// Active bridged sessions: peer_conn_id -> (partner_conn_id, partner_tx).
    bridges: HashMap<Uuid, (Uuid, mpsc::Sender<PeerCommand>)>,
    /// Revocation triggers for waiting or active pairing sockets: `conn_id -> (user_id, device_id, tx)`.
    pairing_revokes: HashMap<Uuid, (Uuid, Uuid, oneshot::Sender<()>)>,
    /// Auth epoch captured at ticket issuance (keyed by SHA-256 of ticket) for `/pair-bootstrap`.
    ticket_epochs: HashMap<[u8; 32], (i64, Instant)>,
}

/// Central blind relay hub managing pairing rendezvous, live holder/agent sessions,
/// per-account caps, active liveness probing for failover, and instant revocation.
#[derive(Clone)]
pub struct RelayHub {
    tickets: WsTicketStore,
    agent_tickets: WsTicketStore,
    inner: Arc<Mutex<RelayStateInner>>,
    fresh_window: Duration,
    probe_timeout: Duration,
}

impl Default for RelayHub {
    fn default() -> Self {
        Self::with_liveness(DEFAULT_FRESH_WINDOW, DEFAULT_PROBE_TIMEOUT)
    }
}

impl RelayHub {
    /// Create a new empty relay hub with default liveness probing windows.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a relay hub with custom pre-bridge liveness probe thresholds (used in tests).
    pub fn with_liveness(fresh_window: Duration, probe_timeout: Duration) -> Self {
        Self {
            tickets: WsTicketStore::new(),
            agent_tickets: WsTicketStore::new(),
            inner: Arc::new(Mutex::new(RelayStateInner::default())),
            fresh_window,
            probe_timeout,
        }
    }

    /// Borrow the full-privilege single-use ticket store (holders, pairing, authenticated agents).
    pub fn tickets(&self) -> &WsTicketStore {
        &self.tickets
    }

    /// Borrow the agent-only single-use ticket store (strictly `/api/v1/relay/ws?role=agent`).
    pub fn agent_tickets(&self) -> &WsTicketStore {
        &self.agent_tickets
    }

    fn record_ticket_epoch(&self, ticket: &str, auth_epoch: i64, ttl: Duration) {
        let key: [u8; 32] = Sha256::digest(ticket.as_bytes()).into();
        let now = Instant::now();
        let mut guard = self.lock();
        guard.ticket_epochs.retain(|_, (_, exp)| *exp >= now);
        guard.ticket_epochs.insert(key, (auth_epoch, now + ttl));
    }

    fn take_ticket_epoch(&self, ticket: &str) -> i64 {
        let key: [u8; 32] = Sha256::digest(ticket.as_bytes()).into();
        let now = Instant::now();
        let mut guard = self.lock();
        guard.ticket_epochs.retain(|_, (_, exp)| *exp >= now);
        guard
            .ticket_epochs
            .remove(&key)
            .map(|(epoch, _)| epoch)
            .unwrap_or(0)
    }

    fn lock(&self) -> MutexGuard<'_, RelayStateInner> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Number of currently connected relay peers across all accounts.
    pub fn active_connections(&self) -> usize {
        self.lock().peers.len()
    }

    /// Number of active connections for a specific account.
    pub fn account_connections(&self, user_id: Uuid) -> usize {
        self.lock()
            .peers
            .values()
            .filter(|p| p.user_id == user_id)
            .count()
    }

    /// Immediately disconnect every live relay connection and pending pairing for
    /// `(user_id, device_id)` and void its unused tickets.
    pub fn revoke_device(&self, user_id: Uuid, device_id: Uuid) -> usize {
        self.tickets.revoke_device(user_id, device_id);
        self.agent_tickets.revoke_device(user_id, device_id);
        let mut guard = self.lock();

        let peer_ids: Vec<Uuid> = guard
            .peers
            .iter()
            .filter(|(_, p)| p.user_id == user_id && p.device_id == device_id)
            .map(|(id, _)| *id)
            .collect();

        let mut revoked = 0;
        for id in peer_ids {
            if let Some((partner_id, _)) = guard.bridges.remove(&id) {
                guard.bridges.remove(&partner_id);
                if let Some(partner) = guard.peers.get_mut(&partner_id)
                    && let Some(tx) = partner.revoke.take()
                {
                    let _ = tx.send(());
                }
            }
            if let Some(mut peer) = guard.peers.remove(&id) {
                if let Some(tx) = peer.revoke.take() {
                    let _ = tx.send(());
                }
                revoked += 1;
            }
        }

        let pairing_ids: Vec<Uuid> = guard
            .pairing_revokes
            .iter()
            .filter(|(_, (uid, did, _))| *uid == user_id && *did == device_id)
            .map(|(id, _)| *id)
            .collect();
        for id in pairing_ids {
            if let Some((_, _, tx)) = guard.pairing_revokes.remove(&id) {
                let _ = tx.send(());
                revoked += 1;
            }
        }

        revoked
    }
}

/// Signing & verification authority for domain-separated relay-only agent tokens (`v4.pkrelay`).
#[derive(Clone)]
pub struct RelayTokenAuthority {
    pub tokens: Ed25519TokenAuthority,
    pub sessions: Option<Arc<dyn AuthSessionRepository>>,
}

impl RelayTokenAuthority {
    pub fn issue_agent_token(
        &self,
        principal: AuthenticatedPrincipal,
    ) -> Result<String, AuthError> {
        let now_secs = chrono::Utc::now().timestamp();
        self.tokens.issue_relay_agent_token(
            principal.user_id,
            principal.device_id,
            principal.auth_epoch,
            now_secs,
        )
    }

    pub async fn verify_agent_token(
        &self,
        token: &str,
    ) -> Result<AuthenticatedPrincipal, AuthError> {
        let now_secs = chrono::Utc::now().timestamp();
        let principal = self.tokens.verify_relay_agent_token_at(token, now_secs)?;
        if let Some(sessions) = &self.sessions {
            let active = sessions
                .session_is_active(principal.user_id, principal.device_id, principal.auth_epoch)
                .await
                .map_err(|_| AuthError::Unavailable)?;
            if !active {
                return Err(AuthError::InvalidToken);
            }
        }
        Ok(principal)
    }
}

/// Router state for `/api/v1/relay/*`.
#[derive(Clone)]
pub struct RelayRouterState {
    pub relay_hub: RelayHub,
    pub auth: AuthVerifier,
    pub relay_tokens: Option<RelayTokenAuthority>,
}

impl FromRef<RelayRouterState> for RelayHub {
    fn from_ref(state: &RelayRouterState) -> Self {
        state.relay_hub.clone()
    }
}

impl FromRef<RelayRouterState> for AuthVerifier {
    fn from_ref(state: &RelayRouterState) -> Self {
        state.auth.clone()
    }
}

/// Build the `/api/v1/relay/*` router.
pub fn relay_router(state: RelayRouterState) -> Router {
    Router::new()
        .route("/api/v1/relay/ticket", post(issue_relay_ticket))
        .route("/api/v1/relay/pair-bootstrap", post(pair_bootstrap))
        .route("/api/v1/relay/pair/ws", get(pair_ws_handler))
        .route("/api/v1/relay/ws", get(relay_ws_handler))
        .with_state(state)
}

fn bearer_from_headers(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

async fn issue_relay_ticket(
    State(state): State<RelayRouterState>,
    headers: HeaderMap,
) -> Result<Json<RelayTicketResponse>, ApiError> {
    let token = bearer_from_headers(&headers).ok_or(ApiError::Unauthorized)?;

    if token.starts_with(RELAY_AGENT_TOKEN_PREFIX) {
        let authority = state.relay_tokens.as_ref().ok_or(ApiError::Unauthorized)?;
        let principal = authority
            .verify_agent_token(token)
            .await
            .map_err(|err| match err {
                AuthError::Unavailable => ApiError::Internal,
                AuthError::MissingToken | AuthError::InvalidToken => ApiError::Unauthorized,
            })?;
        let ticket = state
            .relay_hub
            .agent_tickets()
            .issue(principal.user_id, principal.device_id, DEFAULT_TICKET_TTL)
            .map_err(|_| ApiError::Internal)?;
        return Ok(Json(RelayTicketResponse {
            ticket,
            expires_in_secs: DEFAULT_TICKET_TTL.as_secs(),
        }));
    }

    let principal = state
        .auth
        .0
        .verify_access_token(token)
        .await
        .map_err(|err| match err {
            AuthError::Unavailable => ApiError::Internal,
            AuthError::MissingToken | AuthError::InvalidToken => ApiError::Unauthorized,
        })?;
    let ticket = state
        .relay_hub
        .tickets()
        .issue(principal.user_id, principal.device_id, DEFAULT_TICKET_TTL)
        .map_err(|_| ApiError::Internal)?;
    state
        .relay_hub
        .record_ticket_epoch(&ticket, principal.auth_epoch, DEFAULT_TICKET_TTL);
    Ok(Json(RelayTicketResponse {
        ticket,
        expires_in_secs: DEFAULT_TICKET_TTL.as_secs(),
    }))
}

/// Atomically consume a short-lived pairing ticket from `oriel link`, returning a fresh
/// single-use pairing WebSocket ticket plus a domain-separated relay-only agent token
/// (`v4.pkrelay`) so future `oriel run` invocations need no account access token.
async fn pair_bootstrap(
    State(state): State<RelayRouterState>,
    Json(req): Json<PairBootstrapRequest>,
) -> Result<Json<PairBootstrapResponse>, ApiError> {
    let principal = state
        .relay_hub
        .tickets()
        .consume(&req.ticket)
        .ok_or(ApiError::Unauthorized)?;
    let auth_epoch = state.relay_hub.take_ticket_epoch(&req.ticket);

    let ws_ticket = state
        .relay_hub
        .tickets()
        .issue(principal.user_id, principal.device_id, DEFAULT_TICKET_TTL)
        .map_err(|_| ApiError::Internal)?;

    let relay_token = match &state.relay_tokens {
        Some(authority) => Some(
            authority
                .issue_agent_token(AuthenticatedPrincipal {
                    user_id: principal.user_id,
                    device_id: principal.device_id,
                    auth_epoch,
                })
                .map_err(|_| ApiError::Internal)?,
        ),
        None => None,
    };

    Ok(Json(PairBootstrapResponse {
        ws_ticket,
        expires_in_secs: DEFAULT_TICKET_TTL.as_secs(),
        relay_token,
    }))
}

fn validate_pairing_code(code: &str) -> Result<(), ApiError> {
    if code.len() < 8 || code.len() > 128 {
        return Err(ApiError::BadRequest(
            "pairing code must be 8..=128 characters".to_owned(),
        ));
    }
    if !code
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::BadRequest(
            "pairing code contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// WebSocket upgrade for one-shot pairing rendezvous between holder and agent of the same account.
pub async fn pair_ws_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<PairWsQuery>,
    State(hub): State<RelayHub>,
) -> Result<Response, ApiError> {
    validate_pairing_code(&query.code)?;
    let principal = hub
        .tickets()
        .consume(&query.ticket)
        .ok_or(ApiError::Unauthorized)?;

    // Enforce per-account cap before upgrading.
    {
        let mut guard = hub.lock();
        let now = Instant::now();
        guard
            .pairings
            .retain(|_, slot| now.duration_since(slot.created_at) < PAIRING_TTL);
        let key = (principal.user_id, query.code.clone());
        let already_exists = guard.pairings.contains_key(&key);
        if !already_exists {
            let count = guard
                .pairings
                .keys()
                .filter(|(uid, _)| *uid == principal.user_id)
                .count();
            if count >= MAX_PAIRINGS_PER_ACCOUNT {
                return Err(ApiError::TooManyRequests {
                    retry_after_secs: 30,
                });
            }
        } else if let Some(slot) = guard.pairings.get(&key)
            && slot.first_role == query.role
        {
            return Err(ApiError::Conflict(serde_json::json!({
                "error": "pairing role already occupied"
            })));
        }
    }

    Ok(ws
        .read_buffer_size(RELAY_MAX_FRAME_BYTES)
        .write_buffer_size(RELAY_MAX_FRAME_BYTES)
        .max_message_size(RELAY_MAX_FRAME_BYTES)
        .max_frame_size(RELAY_MAX_FRAME_BYTES)
        .on_upgrade(move |socket| {
            handle_pairing_socket(
                socket,
                hub,
                principal.user_id,
                principal.device_id,
                query.code,
                query.role,
            )
        }))
}

async fn handle_pairing_socket(
    socket: WebSocket,
    hub: RelayHub,
    user_id: Uuid,
    device_id: Uuid,
    code: String,
    role: RelayRole,
) {
    let (mut sink, mut stream) = socket.split();
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(PEER_CHANNEL_CAPACITY);
    let (revoke_tx, mut revoke_rx) = oneshot::channel::<()>();
    let pair_conn_id = Uuid::new_v4();
    hub.lock()
        .pairing_revokes
        .insert(pair_conn_id, (user_id, device_id, revoke_tx));

    let key = (user_id, code);
    enum JoinState {
        Waiting(oneshot::Receiver<mpsc::Sender<Vec<u8>>>),
        Matched(mpsc::Sender<Vec<u8>>),
        Rejected,
    }

    let join_state = {
        let mut guard = hub.lock();
        let now = Instant::now();
        guard
            .pairings
            .retain(|_, slot| now.duration_since(slot.created_at) < PAIRING_TTL);

        if let Some(mut slot) = guard.pairings.remove(&key) {
            if slot.first_role == role {
                JoinState::Rejected
            } else if let Some(ready_tx) = slot.peer_ready.take() {
                if ready_tx.send(in_tx).is_ok() {
                    JoinState::Matched(slot.first_tx)
                } else {
                    JoinState::Rejected
                }
            } else {
                JoinState::Rejected
            }
        } else {
            let (ready_tx, ready_rx) = oneshot::channel();
            guard.pairings.insert(
                key.clone(),
                PairingSlot {
                    created_at: now,
                    first_role: role,
                    first_tx: in_tx,
                    peer_ready: Some(ready_tx),
                },
            );
            JoinState::Waiting(ready_rx)
        }
    };

    let peer_tx = match join_state {
        JoinState::Rejected => {
            hub.lock().pairing_revokes.remove(&pair_conn_id);
            let _ = sink.send(Message::Close(None)).await;
            return;
        }
        JoinState::Matched(tx) => tx,
        JoinState::Waiting(ready_rx) => {
            let deadline = tokio::time::sleep(PAIRING_TTL);
            tokio::pin!(deadline);
            tokio::pin!(ready_rx);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut revoke_rx => {
                        {
                            let mut guard = hub.lock();
                            guard.pairings.remove(&key);
                            guard.pairing_revokes.remove(&pair_conn_id);
                        }
                        let _ = sink.send(Message::Close(None)).await;
                        return;
                    }
                    res = &mut ready_rx => match res {
                        Ok(tx) => break tx,
                        Err(_) => {
                            hub.lock().pairing_revokes.remove(&pair_conn_id);
                            let _ = sink.send(Message::Close(None)).await;
                            return;
                        }
                    },
                    incoming = stream.next() => {
                        match incoming {
                            Some(Ok(Message::Ping(p))) => {
                                if sink.send(Message::Pong(p)).await.is_err() {
                                    let mut guard = hub.lock();
                                    guard.pairings.remove(&key);
                                    guard.pairing_revokes.remove(&pair_conn_id);
                                    return;
                                }
                            }
                            Some(Ok(Message::Pong(_))) => {}
                            // Waiting peer disconnected before partner arrived: remove slot immediately.
                            _ => {
                                let mut guard = hub.lock();
                                guard.pairings.remove(&key);
                                guard.pairing_revokes.remove(&pair_conn_id);
                                return;
                            }
                        }
                    }
                    () = &mut deadline => {
                        {
                            let mut guard = hub.lock();
                            guard.pairings.remove(&key);
                            guard.pairing_revokes.remove(&pair_conn_id);
                        }
                        let _ = sink.send(Message::Close(None)).await;
                        return;
                    }
                }
            }
        }
    };

    // Pipe opaque binary ciphertext frames blindly between the two paired peers.
    pipe_binary_frames(&mut sink, &mut stream, &mut in_rx, &peer_tx, &mut revoke_rx).await;
    drop(peer_tx);
    hub.lock().pairing_revokes.remove(&pair_conn_id);
}

/// WebSocket upgrade for live holder <-> agent ciphertext relay.
pub async fn relay_ws_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<RelayWsQuery>,
    State(hub): State<RelayHub>,
) -> Result<Response, ApiError> {
    let principal = match query.role {
        RelayRole::Agent => hub
            .tickets()
            .consume(&query.ticket)
            .or_else(|| hub.agent_tickets().consume(&query.ticket)),
        RelayRole::Holder => hub.tickets().consume(&query.ticket),
    }
    .ok_or(ApiError::Unauthorized)?;

    if hub.account_connections(principal.user_id) >= MAX_CONNECTIONS_PER_ACCOUNT {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: 30,
        });
    }

    Ok(ws
        .read_buffer_size(RELAY_MAX_FRAME_BYTES)
        .write_buffer_size(RELAY_MAX_FRAME_BYTES)
        .max_message_size(RELAY_MAX_FRAME_BYTES)
        .max_frame_size(RELAY_MAX_FRAME_BYTES)
        .on_upgrade(move |socket| {
            handle_relay_socket(
                socket,
                hub,
                principal.user_id,
                principal.device_id,
                query.role,
                query.kind,
                query.target_holder,
            )
        }))
}

async fn handle_relay_socket(
    socket: WebSocket,
    hub: RelayHub,
    user_id: Uuid,
    device_id: Uuid,
    role: RelayRole,
    kind: HolderKind,
    target_holder: Option<Uuid>,
) {
    let (mut sink, mut stream) = socket.split();
    let (in_tx, mut in_rx) = mpsc::channel::<PeerCommand>(PEER_CHANNEL_CAPACITY);
    let (revoke_tx, mut revoke_rx) = oneshot::channel::<()>();
    let conn_id = Uuid::new_v4();

    {
        let mut guard = hub.lock();
        guard.peers.insert(
            conn_id,
            LivePeer {
                user_id,
                device_id,
                role,
                kind,
                last_seen: Instant::now(),
                tx: in_tx.clone(),
                revoke: Some(revoke_tx),
            },
        );
    }

    if role == RelayRole::Agent {
        let mut tried: Vec<Uuid> = Vec::new();
        let mut bridged = false;

        loop {
            let candidate = {
                let guard = hub.lock();
                let now = Instant::now();
                guard
                    .peers
                    .iter()
                    .filter(|(id, p)| {
                        **id != conn_id
                            && !tried.contains(*id)
                            && p.user_id == user_id
                            && p.role == RelayRole::Holder
                            && !guard.bridges.contains_key(*id)
                            && target_holder.is_none_or(|wanted| p.device_id == wanted)
                    })
                    .min_by_key(|(_, p)| p.kind.priority())
                    .map(|(id, p)| {
                        let is_fresh =
                            now.saturating_duration_since(p.last_seen) < hub.fresh_window;
                        (*id, p.tx.clone(), is_fresh)
                    })
            };

            let Some((holder_conn_id, holder_tx, is_fresh)) = candidate else {
                break;
            };
            tried.push(holder_conn_id);

            // If this holder has been idle longer than `fresh_window`, probe it with a
            // real WebSocket Ping/Pong before committing the bridge so a sleeping laptop
            // is evicted immediately and failover reaches the Android phone within seconds.
            if !is_fresh {
                let (probe_tx, probe_rx) = oneshot::channel();
                let alive = holder_tx.send(PeerCommand::Probe(probe_tx)).await.is_ok()
                    && matches!(
                        tokio::time::timeout(hub.probe_timeout, probe_rx).await,
                        Ok(Ok(()))
                    );
                if !alive {
                    evict_dead_peer(&hub, holder_conn_id);
                    continue;
                }
            }

            let mut guard = hub.lock();
            if guard.peers.contains_key(&holder_conn_id)
                && !guard.bridges.contains_key(&holder_conn_id)
                && guard.peers.contains_key(&conn_id)
            {
                guard
                    .bridges
                    .insert(conn_id, (holder_conn_id, holder_tx.clone()));
                guard
                    .bridges
                    .insert(holder_conn_id, (conn_id, in_tx.clone()));
                bridged = true;
                break;
            }
        }

        if !bridged {
            // No live holder of this account is reachable; close cleanly.
            let _ = sink.send(Message::Close(None)).await;
            cleanup_peer(&hub, conn_id);
            return;
        }
    }

    // Dynamic forwarding loop with active Ping/Pong liveness enforcement.
    let ping_every = match (role, kind) {
        (RelayRole::Holder, HolderKind::Desktop) => DESKTOP_PING_INTERVAL,
        _ => RELAY_PING_INTERVAL,
    };
    let mut ping_interval = tokio::time::interval(ping_every);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick so we don't ping at t=0.
    ping_interval.tick().await;

    let mut pending_probes: Vec<oneshot::Sender<()>> = Vec::new();
    let mut pong_deadline: Option<tokio::time::Instant> = None;

    loop {
        let pong_timeout_fut = async {
            match pong_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = &mut revoke_rx => {
                let _ = sink.send(Message::Close(None)).await;
                let _ = sink.flush().await;
                break;
            }
            _ = pong_timeout_fut => {
                // Peer did not reply to our keepalive Ping in time (e.g. laptop slept).
                let _ = sink.send(Message::Close(None)).await;
                break;
            }
            _ = ping_interval.tick() => {
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
                if pong_deadline.is_none() {
                    pong_deadline = Some(tokio::time::Instant::now() + PONG_TIMEOUT);
                }
            }
            outbound = in_rx.recv() => {
                let Some(cmd) = outbound else {
                    let _ = sink.send(Message::Close(None)).await;
                    let _ = sink.flush().await;
                    break;
                };
                match cmd {
                    PeerCommand::Binary(bytes) => {
                        if sink.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    PeerCommand::Probe(reply) => {
                        pending_probes.push(reply);
                        if sink.send(Message::Ping(b"probe".to_vec().into())).await.is_err() {
                            break;
                        }
                        if pong_deadline.is_none() {
                            pong_deadline = Some(tokio::time::Instant::now() + PONG_TIMEOUT);
                        }
                    }
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > RELAY_MAX_FRAME_BYTES {
                            let _ = sink.send(Message::Close(None)).await;
                            break;
                        }
                        let target = {
                            let mut guard = hub.lock();
                            if let Some(p) = guard.peers.get_mut(&conn_id) {
                                p.last_seen = Instant::now();
                            }
                            guard.bridges.get(&conn_id).map(|(_, tx)| tx.clone())
                        };
                        if let Some(tx) = target
                            && tx.send(PeerCommand::Binary(bytes.to_vec())).await.is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if let Some(p) = hub.lock().peers.get_mut(&conn_id) {
                            p.last_seen = Instant::now();
                        }
                        if sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        pong_deadline = None;
                        if let Some(p) = hub.lock().peers.get_mut(&conn_id) {
                            p.last_seen = Instant::now();
                        }
                        for reply in pending_probes.drain(..) {
                            let _ = reply.send(());
                        }
                    }
                    Some(Ok(Message::Text(_))) | Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        let _ = sink.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
        }
    }

    cleanup_peer(&hub, conn_id);
}

fn evict_dead_peer(hub: &RelayHub, conn_id: Uuid) {
    let mut guard = hub.lock();
    guard.bridges.remove(&conn_id);
    if let Some(mut peer) = guard.peers.remove(&conn_id)
        && let Some(tx) = peer.revoke.take()
    {
        let _ = tx.send(());
    }
}

fn cleanup_peer(hub: &RelayHub, conn_id: Uuid) {
    let mut guard = hub.lock();
    guard.peers.remove(&conn_id);
    if let Some((partner_id, _)) = guard.bridges.remove(&conn_id) {
        guard.bridges.remove(&partner_id);
        // Close the bridged partner cleanly so a dropped holder never leaves an
        // orphaned agent hanging around to hijack the next holder, and a finished
        // agent lets the holder open a fresh Noise session immediately.
        if let Some(partner) = guard.peers.get_mut(&partner_id)
            && let Some(tx) = partner.revoke.take()
        {
            let _ = tx.send(());
        }
    }
}

async fn pipe_binary_frames(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    stream: &mut futures_util::stream::SplitStream<WebSocket>,
    in_rx: &mut mpsc::Receiver<Vec<u8>>,
    peer_tx: &mpsc::Sender<Vec<u8>>,
    revoke_rx: &mut oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            biased;
            _ = &mut *revoke_rx => {
                let _ = sink.send(Message::Close(None)).await;
                let _ = sink.flush().await;
                break;
            }
            outbound = in_rx.recv() => {
                let Some(bytes) = outbound else {
                    let _ = sink.send(Message::Close(None)).await;
                    let _ = sink.flush().await;
                    break;
                };
                if sink.send(Message::Binary(bytes.into())).await.is_err() {
                    break;
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > RELAY_MAX_FRAME_BYTES {
                            let _ = sink.send(Message::Close(None)).await;
                            break;
                        }
                        if peer_tx.send(bytes.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Text(_))) | Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        let _ = sink.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
        }
    }
}
