//! Sliding-window IP and account-bucket rate limiting with progressive backoff
//! and spoof-resistant `X-Forwarded-For` extraction (`ORIEL_TRUSTED_PROXIES`).

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use http::HeaderMap;
use ipnet::IpNet;
use sha2::{Digest, Sha256};

const DEFAULT_MAX_BUCKETS: usize = 65_536;

/// Policy governing a single sliding-window rate-limit bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    /// Maximum allowed requests within `window`.
    pub max_requests: usize,
    /// Sliding window duration.
    pub window: Duration,
    /// Initial lockout duration upon exceeding `max_requests`.
    pub base_backoff: Duration,
    /// Upper cap on progressive exponential backoff.
    pub max_backoff: Duration,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            max_requests: 10,
            window: Duration::from_secs(60),
            base_backoff: Duration::from_secs(15),
            max_backoff: Duration::from_secs(900),
        }
    }
}

/// Returned when a request is allowed by the limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPermit {
    pub remaining: usize,
}

/// Returned when a request is rejected by the limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitExceeded {
    pub retry_after: Duration,
    pub strike_count: u32,
}

#[derive(Debug, Default)]
struct BucketState {
    hits: VecDeque<Instant>,
    strikes: u32,
    blocked_until: Option<Instant>,
    last_seen: Option<Instant>,
}

/// Thread-safe, memory-bounded sliding-window limiter with progressive backoff.
#[derive(Clone)]
pub struct SlidingWindowLimiter {
    policy: RateLimitPolicy,
    max_buckets: usize,
    buckets: Arc<Mutex<HashMap<String, BucketState>>>,
}

impl SlidingWindowLimiter {
    pub fn new(policy: RateLimitPolicy) -> Self {
        Self::with_capacity(policy, DEFAULT_MAX_BUCKETS)
    }

    pub fn with_capacity(policy: RateLimitPolicy, max_buckets: usize) -> Self {
        Self {
            policy,
            max_buckets: max_buckets.max(16),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, BucketState>> {
        match self.buckets.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Check and record a hit for `key` at the current wall/monotonic instant.
    pub fn check_now(&self, key: &str) -> Result<RateLimitPermit, RateLimitExceeded> {
        self.check_at(key, Instant::now())
    }

    /// Deterministic check at explicit `now` (ideal for unit tests without sleeps).
    pub fn check_at(&self, key: &str, now: Instant) -> Result<RateLimitPermit, RateLimitExceeded> {
        let mut guard = self.lock();

        if guard.len() >= self.max_buckets && !guard.contains_key(key) {
            self.prune_stale(&mut guard, now);
            if guard.len() >= self.max_buckets {
                // Evict oldest bucket by `last_seen` to bound memory under IP-spray DoS.
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, state)| state.last_seen)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
        }

        let state = guard.entry(key.to_owned()).or_default();
        state.last_seen = Some(now);

        // Enforce active backoff penalty first.
        if let Some(until) = state.blocked_until {
            if now < until {
                return Err(RateLimitExceeded {
                    retry_after: until.saturating_duration_since(now),
                    strike_count: state.strikes,
                });
            }
            state.blocked_until = None;
        }

        // Slide the window, dropping expired hits.
        while let Some(&oldest) = state.hits.front() {
            if now.saturating_duration_since(oldest) >= self.policy.window {
                state.hits.pop_front();
            } else {
                break;
            }
        }

        if state.hits.len() >= self.policy.max_requests {
            state.strikes = state.strikes.saturating_add(1);
            let shift = state.strikes.saturating_sub(1).min(16);
            let multiplier = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
            let backoff = self
                .policy
                .base_backoff
                .saturating_mul(multiplier)
                .min(self.policy.max_backoff);
            state.blocked_until = Some(now + backoff);
            return Err(RateLimitExceeded {
                retry_after: backoff,
                strike_count: state.strikes,
            });
        }

        state.hits.push_back(now);
        // Reset progressive strike counter once a full quiet window has elapsed cleanly.
        if state.hits.len() == 1 && state.strikes > 0 {
            state.strikes = 0;
        }

        let remaining = self.policy.max_requests.saturating_sub(state.hits.len());
        Ok(RateLimitPermit { remaining })
    }

    fn prune_stale(&self, map: &mut HashMap<String, BucketState>, now: Instant) {
        let ttl = self.policy.window.max(self.policy.max_backoff);
        map.retain(|_, state| {
            if let Some(until) = state.blocked_until
                && now < until
            {
                return true;
            }
            state
                .last_seen
                .is_some_and(|seen| now.saturating_duration_since(seen) < ttl)
        });
    }
}

/// Combined IP + privacy-preserving hashed-account rate limiter for auth endpoints.
#[derive(Clone)]
pub struct AuthRateLimiter {
    ip_limiter: SlidingWindowLimiter,
    account_limiter: SlidingWindowLimiter,
}

impl AuthRateLimiter {
    pub fn new(ip_policy: RateLimitPolicy, account_policy: RateLimitPolicy) -> Self {
        Self {
            ip_limiter: SlidingWindowLimiter::new(ip_policy),
            account_limiter: SlidingWindowLimiter::new(account_policy),
        }
    }

    pub fn check_at(
        &self,
        client_ip: IpAddr,
        account_identifier: Option<&str>,
        now: Instant,
    ) -> Result<(), RateLimitExceeded> {
        let ip_key = format!("ip:{client_ip}");
        self.ip_limiter.check_at(&ip_key, now)?;

        if let Some(account) = account_identifier {
            self.check_account_at(account, now)?;
        }

        Ok(())
    }

    /// Checks the bucket of an account alone, whatever address it comes from.
    pub fn check_account_at(&self, account: &str, now: Instant) -> Result<(), RateLimitExceeded> {
        let normalized = account.trim().to_ascii_lowercase();
        let digest = hex::encode(Sha256::digest(normalized.as_bytes()));
        self.account_limiter
            .check_at(&format!("acct:{digest}"), now)
            .map(|_| ())
    }
}

/// Extract the effective client IP without trusting spoofed `X-Forwarded-For` headers.
///
/// - If `peer_ip` is NOT inside `trusted_proxies`, `X-Forwarded-For` is ignored completely.
/// - If `peer_ip` IS a trusted proxy, walks `X-Forwarded-For` from right to left skipping
///   trusted proxy addresses and returns the rightmost untrusted IP.
pub fn extract_client_ip(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    if !is_trusted_proxy(peer_ip, trusted_proxies) {
        return peer_ip;
    }

    let Some(raw) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) else {
        return peer_ip;
    };

    let mut hops: Vec<IpAddr> = raw
        .split(',')
        .filter_map(|part| part.trim().parse::<IpAddr>().ok())
        .collect();

    while let Some(hop) = hops.pop() {
        if !is_trusted_proxy(hop, trusted_proxies) {
            return hop;
        }
    }

    peer_ip
}

fn is_trusted_proxy(ip: IpAddr, trusted: &[IpNet]) -> bool {
    trusted.iter().any(|net| net.contains(&ip))
}
