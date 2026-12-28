//! Single-use, short-lived WebSocket tickets bound to a user and device.
//!
//! Tickets are opaque random strings handed out over the authenticated HTTP API
//! and redeemed exactly once when opening `/api/v1/sync/ws`. Only a SHA-256 hash
//! of the ticket is retained in memory, so a memory disclosure cannot replay
//! tickets, and a ticket is invalidated the moment it is consumed.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Default lifetime of an issued WebSocket ticket.
pub const DEFAULT_TICKET_TTL: Duration = Duration::from_secs(30);

/// Identity bound to an issued ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsTicketPrincipal {
    /// Owning user.
    pub user_id: Uuid,
    /// Device the ticket was minted for.
    pub device_id: Uuid,
}

/// Errors that can occur while issuing a ticket.
#[derive(Debug, thiserror::Error)]
pub enum WsTicketError {
    /// The operating system entropy source failed.
    #[error("entropy source failed: {0}")]
    Entropy(String),
}

#[derive(Debug, Clone, Copy)]
struct StoredTicket {
    principal: WsTicketPrincipal,
    expires_at: Instant,
}

/// In-memory store of single-use WebSocket tickets.
#[derive(Clone, Default)]
pub struct WsTicketStore {
    tickets: Arc<Mutex<HashMap<[u8; 32], StoredTicket>>>,
}

impl WsTicketStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<[u8; 32], StoredTicket>> {
        match self.tickets.lock() {
            Ok(guard) => guard,
            // A panic while holding the lock cannot leave a partial ticket
            // entry, so recovering the map is safe.
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Issues a fresh ticket for `user_id`/`device_id`, valid for `ttl`.
    pub fn issue(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        ttl: Duration,
    ) -> Result<String, WsTicketError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|err| WsTicketError::Entropy(err.to_string()))?;
        // Clear the top bit so the leading base64url character is always an ASCII letter
        // (indices 0..31 = 'A'..'Z','a'..'f'), never '-' or '_', preventing CLI flag
        // misparsing (e.g. `oriel link --ticket <ticket>`) while retaining 255-bit entropy.
        raw[0] &= 0x7F;
        let ticket = URL_SAFE_NO_PAD.encode(raw);
        let key: [u8; 32] = Sha256::digest(ticket.as_bytes()).into();

        let now = Instant::now();
        let mut guard = self.lock();
        guard.retain(|_, stored| stored.expires_at >= now);
        guard.insert(
            key,
            StoredTicket {
                principal: WsTicketPrincipal { user_id, device_id },
                expires_at: now + ttl,
            },
        );

        Ok(ticket)
    }

    /// Voids the tickets a device has not used yet.
    pub fn revoke_device(&self, user_id: Uuid, device_id: Uuid) {
        let principal = WsTicketPrincipal { user_id, device_id };
        self.lock()
            .retain(|_, stored| stored.principal != principal);
    }

    /// Redeems a ticket. Returns the bound principal on the first (and only)
    /// successful call; replays and expired tickets yield `None`.
    pub fn consume(&self, ticket: &str) -> Option<WsTicketPrincipal> {
        let key: [u8; 32] = Sha256::digest(ticket.as_bytes()).into();
        let stored = self.lock().remove(&key)?;
        if Instant::now() <= stored.expires_at {
            Some(stored.principal)
        } else {
            None
        }
    }
}
