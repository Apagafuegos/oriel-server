//! Pluggable UnifiedPush wake-up dispatcher.
//!
//! Wake-ups carry no vault plaintext: they are strictly opaque hints telling a
//! mobile device that a newer revision exists. The device still authenticates
//! and pulls the ciphertext through the normal sync path.

use std::{sync::Arc, time::Duration};

use reqwest::redirect::Policy;
use serde::Serialize;
use url::Url;
use uuid::Uuid;

use crate::proxy::ssrf::{
    DnsResolver, SystemDnsResolver, resolve_and_validate_host, validate_outbound_url,
};

/// A single opaque wake-up addressed to one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushWakeup {
    /// Owning user.
    pub user_id: Uuid,
    /// Target device.
    pub device_id: Uuid,
    /// UnifiedPush endpoint URL for the device.
    pub endpoint: String,
    /// Latest vault revision the device should pull.
    pub revision_id: i64,
}

/// Errors returned by a [`PushNotifier`].
#[derive(Debug, thiserror::Error)]
pub enum PushError {
    /// The endpoint could not be reached or refused the wake-up.
    #[error("push delivery failed: {0}")]
    Delivery(String),
}

/// Sends opaque wake-ups to devices.
#[async_trait::async_trait]
pub trait PushNotifier: Send + Sync {
    /// Delivers one wake-up, returning `Ok(())` once the endpoint accepted it.
    async fn send_wakeup(&self, wakeup: &PushWakeup) -> Result<(), PushError>;
}

/// Notifier used when push is disabled; it discards wake-ups.
#[derive(Clone, Default)]
pub struct NoopPushNotifier;

#[async_trait::async_trait]
impl PushNotifier for NoopPushNotifier {
    async fn send_wakeup(&self, _wakeup: &PushWakeup) -> Result<(), PushError> {
        Ok(())
    }
}

#[derive(Serialize)]
struct WakeupPayload {
    #[serde(rename = "type")]
    kind: &'static str,
    revision_id: i64,
}

/// Real UnifiedPush notifier posting the opaque wake payload to a validated endpoint.
///
/// Enforces SSRF protection (public-IP DNS pinning, no redirects) by default because
/// push endpoints are supplied by client devices.
#[derive(Clone)]
pub struct UnifiedPushNotifier {
    resolver: Arc<dyn DnsResolver>,
    allow_private_for_tests: bool,
}

impl Default for UnifiedPushNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedPushNotifier {
    /// Builds a hardened notifier (3 s timeout, no redirects, public-IP SSRF checks).
    pub fn new() -> Self {
        Self {
            resolver: Arc::new(SystemDnsResolver),
            allow_private_for_tests: false,
        }
    }

    /// Test-only helper allowing delivery to loopback mock endpoints.
    pub fn with_allow_private_for_tests(mut self, allow: bool) -> Self {
        self.allow_private_for_tests = allow;
        self
    }
}

#[async_trait::async_trait]
impl PushNotifier for UnifiedPushNotifier {
    async fn send_wakeup(&self, wakeup: &PushWakeup) -> Result<(), PushError> {
        let parsed = Url::parse(&wakeup.endpoint)
            .map_err(|err| PushError::Delivery(format!("invalid push endpoint URL: {err}")))?;

        let client = if self.allow_private_for_tests {
            reqwest::Client::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(3))
                .build()
                .map_err(|err| PushError::Delivery(err.to_string()))?
        } else {
            let (host, port) = validate_outbound_url(&parsed)
                .map_err(|err| PushError::Delivery(format!("push endpoint blocked: {err}")))?;
            let pinned = resolve_and_validate_host(self.resolver.as_ref(), &host, port, false)
                .await
                .map_err(|err| PushError::Delivery(format!("push endpoint blocked: {err}")))?;
            reqwest::Client::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(3))
                .connect_timeout(Duration::from_secs(3))
                .resolve(&host, pinned)
                .build()
                .map_err(|err| PushError::Delivery(err.to_string()))?
        };

        let payload = WakeupPayload {
            kind: "wake",
            revision_id: wakeup.revision_id,
        };

        let body =
            serde_json::to_string(&payload).map_err(|err| PushError::Delivery(err.to_string()))?;

        let response = client
            .post(parsed)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| PushError::Delivery(err.to_string()))?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(PushError::Delivery(format!("unexpected status {status}")))
        }
    }
}
