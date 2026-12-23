use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use lru::LruCache;
use thiserror::Error;

pub const DEFAULT_HIBP_BASE_URL: &str = "https://api.pwnedpasswords.com/range";
const HIBP_TIMEOUT: Duration = Duration::from_secs(5);
const HIBP_CACHE_TTL: Duration = Duration::from_secs(600); // 10 min
const HIBP_CACHE_ENTRIES: usize = 2048;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HibpError {
    #[error("prefix must be exactly 5 uppercase hexadecimal characters (0-9, A-F)")]
    InvalidPrefix,

    #[error("HIBP upstream error: {0}")]
    Upstream(String),
}

#[derive(Debug, Clone)]
struct CachedRange {
    body: String,
    cached_at: Instant,
}

#[derive(Clone)]
pub struct HibpProxy {
    enabled: bool,
    base_url: String,
    client: reqwest::Client,
    cache: Arc<Mutex<LruCache<String, CachedRange>>>,
}

impl HibpProxy {
    pub fn new(enabled: bool) -> Self {
        Self::with_base_url(enabled, DEFAULT_HIBP_BASE_URL.to_owned())
    }

    pub fn with_base_url(enabled: bool, base_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(HIBP_TIMEOUT)
            .connect_timeout(HIBP_TIMEOUT)
            .user_agent("oriel-server-hibp-proxy/0.1")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let cap = NonZeroUsize::new(HIBP_CACHE_ENTRIES).unwrap_or(NonZeroUsize::MIN);
        Self {
            enabled,
            base_url: base_url.trim_end_matches('/').to_owned(),
            client,
            cache: Arc::new(Mutex::new(LruCache::new(cap))),
        }
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Validate that `prefix` is strictly 5 uppercase hex chars (`0-9`, `A-F`).
    pub fn validate_prefix(prefix: &str) -> Result<(), HibpError> {
        if prefix.len() != 5 {
            return Err(HibpError::InvalidPrefix);
        }
        if !prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        {
            return Err(HibpError::InvalidPrefix);
        }
        Ok(())
    }

    pub async fn query_range(&self, prefix5: &str) -> Result<String, HibpError> {
        Self::validate_prefix(prefix5)?;

        {
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = guard.get(prefix5) {
                if entry.cached_at.elapsed() <= HIBP_CACHE_TTL {
                    return Ok(entry.body.clone());
                }
                guard.pop(prefix5);
            }
        }

        let url = format!("{}/{}", self.base_url, prefix5);
        let resp = self
            .client
            .get(url)
            .header("Add-Padding", "true")
            .send()
            .await
            .map_err(|err| HibpError::Upstream(err.to_string()))?;

        if !resp.status().is_success() {
            return Err(HibpError::Upstream(format!("status {}", resp.status())));
        }

        let body = resp
            .text()
            .await
            .map_err(|err| HibpError::Upstream(err.to_string()))?;

        {
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.put(
                prefix5.to_owned(),
                CachedRange {
                    body: body.clone(),
                    cached_at: Instant::now(),
                },
            );
        }

        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_strict_5_char_uppercase_hex_prefix() {
        assert!(HibpProxy::validate_prefix("21BD1").is_ok());
        assert!(HibpProxy::validate_prefix("00000").is_ok());
        assert!(HibpProxy::validate_prefix("FFFFF").is_ok());

        assert_eq!(
            HibpProxy::validate_prefix("ZZZZZ"),
            Err(HibpError::InvalidPrefix)
        );
        assert_eq!(
            HibpProxy::validate_prefix("21bd1"),
            Err(HibpError::InvalidPrefix)
        );
        assert_eq!(
            HibpProxy::validate_prefix("21BD"),
            Err(HibpError::InvalidPrefix)
        );
        assert_eq!(
            HibpProxy::validate_prefix("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            Err(HibpError::InvalidPrefix)
        );
    }
}
