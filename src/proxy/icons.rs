use std::{
    num::NonZeroUsize,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use lru::LruCache;
use reqwest::redirect::Policy;
use sha2::{Digest, Sha256};
use url::Url;

use crate::proxy::ssrf::{
    DnsResolver, MAX_ICON_BYTES, MAX_REDIRECT_HOPS, SsrfError, SystemDnsResolver,
    detect_image_content_type, resolve_and_validate_host, validate_domain, validate_outbound_url,
};

const FETCH_TIMEOUT: Duration = Duration::from_secs(3);
const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_CACHE_ENTRIES: usize = 512;

#[derive(Debug, Clone)]
pub struct CachedIcon {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
}

#[derive(Debug, Clone)]
struct CacheEntryMeta {
    file_path: PathBuf,
    content_type: &'static str,
    cached_at: Instant,
}

#[derive(Clone)]
pub struct IconProxy {
    enabled: bool,
    cache_dir: PathBuf,
    resolver: Arc<dyn DnsResolver>,
    index: Arc<Mutex<LruCache<String, CacheEntryMeta>>>,
    upstream_scheme: String,
    upstream_port_override: Option<u16>,
    allow_non_public_for_tests: bool,
}

impl IconProxy {
    pub fn new(enabled: bool, cache_dir: PathBuf) -> Self {
        Self::with_resolver(enabled, cache_dir, Arc::new(SystemDnsResolver))
    }

    pub fn with_resolver(
        enabled: bool,
        cache_dir: PathBuf,
        resolver: Arc<dyn DnsResolver>,
    ) -> Self {
        let cap = NonZeroUsize::new(DEFAULT_CACHE_ENTRIES).unwrap_or(NonZeroUsize::MIN);
        Self {
            enabled,
            cache_dir,
            resolver,
            index: Arc::new(Mutex::new(LruCache::new(cap))),
            upstream_scheme: "https".to_owned(),
            upstream_port_override: None,
            allow_non_public_for_tests: false,
        }
    }

    /// Test-only helper allowing local HTTP mock upstream while still exercising DNS resolution,
    /// redirect hopping, size cap, magic byte checks, and disk LRU cache.
    pub fn with_test_upstream(mut self, scheme: &str, port: u16, allow_non_public: bool) -> Self {
        self.upstream_scheme = scheme.to_owned();
        self.upstream_port_override = Some(port);
        self.allow_non_public_for_tests = allow_non_public;
        self
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub async fn fetch_icon(&self, raw_domain: &str) -> Result<CachedIcon, SsrfError> {
        let domain = validate_domain(raw_domain)?;

        if let Some(hit) = self.read_from_cache(&domain).await {
            return Ok(hit);
        }

        let initial_url = match self.upstream_port_override {
            Some(port) => format!("{}://{}:{}/favicon.ico", self.upstream_scheme, domain, port),
            None => format!("{}://{}/favicon.ico", self.upstream_scheme, domain),
        };
        let mut current_url =
            Url::parse(&initial_url).map_err(|err| SsrfError::InvalidDomain(err.to_string()))?;

        let mut hops = 0usize;
        loop {
            let (host, port) = validate_outbound_url(&current_url)?;
            let pinned_addr = resolve_and_validate_host(
                self.resolver.as_ref(),
                &host,
                port,
                self.allow_non_public_for_tests,
            )
            .await?;

            // Build a single-use pinned client with redirects disabled so every redirect hop
            // undergoes full DNS resolution + SSRF IP validation before connecting.
            let client = reqwest::Client::builder()
                .redirect(Policy::none())
                .timeout(FETCH_TIMEOUT)
                .connect_timeout(FETCH_TIMEOUT)
                .resolve(&host, pinned_addr)
                .user_agent("oriel-server-icon-proxy/0.1")
                .build()
                .map_err(|err| SsrfError::Upstream(err.to_string()))?;

            let mut resp = client
                .get(current_url.clone())
                .send()
                .await
                .map_err(|err| SsrfError::Upstream(err.to_string()))?;

            if resp.status().is_redirection() {
                if hops >= MAX_REDIRECT_HOPS {
                    return Err(SsrfError::TooManyRedirects);
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(SsrfError::InvalidRedirect)?;
                current_url = current_url
                    .join(loc)
                    .map_err(|_| SsrfError::InvalidRedirect)?;
                hops += 1;
                continue;
            }

            if !resp.status().is_success() {
                return Err(SsrfError::Upstream(format!("status {}", resp.status())));
            }

            if let Some(len) = resp.content_length()
                && len > MAX_ICON_BYTES as u64
            {
                return Err(SsrfError::BodyTooLarge);
            }

            let mut body = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|err| SsrfError::Upstream(err.to_string()))?
            {
                if body.len().saturating_add(chunk.len()) > MAX_ICON_BYTES {
                    return Err(SsrfError::BodyTooLarge);
                }
                body.extend_from_slice(&chunk);
            }

            let content_type =
                detect_image_content_type(&body).ok_or(SsrfError::UnsupportedImageFormat)?;

            let icon = CachedIcon {
                bytes: body,
                content_type,
            };
            self.write_to_cache(&domain, &icon).await;
            return Ok(icon);
        }
    }

    async fn read_from_cache(&self, domain: &str) -> Option<CachedIcon> {
        let meta = {
            let mut guard = self
                .index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let entry = guard.get(domain)?.clone();
            if entry.cached_at.elapsed() > CACHE_TTL {
                guard.pop(domain);
                return None;
            }
            entry
        };

        let bytes = tokio::fs::read(&meta.file_path).await.ok()?;
        Some(CachedIcon {
            bytes,
            content_type: meta.content_type,
        })
    }

    async fn write_to_cache(&self, domain: &str, icon: &CachedIcon) {
        if tokio::fs::create_dir_all(&self.cache_dir).await.is_err() {
            return;
        }
        let key_hash = hex::encode(Sha256::digest(domain.as_bytes()));
        let file_path = self.cache_dir.join(format!("{key_hash}.bin"));
        let tmp_path = self.cache_dir.join(format!("{key_hash}.tmp"));

        if tokio::fs::write(&tmp_path, &icon.bytes).await.is_err() {
            return;
        }
        if tokio::fs::rename(&tmp_path, &file_path).await.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return;
        }

        let evicted = {
            let mut guard = self
                .index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let evicted = if guard.len() == guard.cap().get() && !guard.contains(domain) {
                guard.pop_lru().map(|(_, meta)| meta.file_path)
            } else {
                None
            };
            guard.put(
                domain.to_owned(),
                CacheEntryMeta {
                    file_path,
                    content_type: icon.content_type,
                    cached_at: Instant::now(),
                },
            );
            evicted
        };

        if let Some(old_path) = evicted {
            let _ = tokio::fs::remove_file(old_path).await;
        }
    }
}
