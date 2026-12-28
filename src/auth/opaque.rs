//! Hybrid `OPAQUE + ML-KEM-768` zero-knowledge registration & login endpoints,
//! non-enumerable unknown-account handling, MFA step-up verification, and
//! rotating refresh token family revocation (Tasks 2.1 & 2.2a).

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, FromRequestParts, State},
    http::{HeaderMap, StatusCode, request::Parts},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use oriel_crypto::{
    ED25519_PUBLIC_KEY_LEN, HybridLoginFinish, HybridLoginStart, HybridRegistrationFinish,
    HybridRegistrationStart, KdfParams, MLDSA65_PUBLIC_KEY_LEN, OpaqueServerRecord,
    OpaqueServerSetup, ServerLoginStarted, XWING_PUBLIC_KEY_LEN,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::{
        account::PendingPasswordCheck,
        mfa::{MfaMethodsSummary, MfaService, WebAuthnAssertion},
        repo::{AuthSessionRepository, DeviceRecord, RefreshTokenRecord, RotateRefreshOutcome},
        tokens::{Ed25519TokenAuthority, generate_refresh_token, hash_refresh_token},
        totp::{MfaKey, use_recovery_code, use_totp_code},
    },
    config::DEFAULT_USER_QUOTA_BYTES,
    db::{DbError, UserRecord, VaultRepository},
    error::ApiError,
    rate_limit::{AuthRateLimiter, RateLimitExceeded, extract_client_ip},
    relay::RelayHub,
    ws::SyncHub,
};

/// Lifetime of an in-flight server-side OPAQUE+ML-KEM-768 login handshake state.
pub const DEFAULT_LOGIN_HANDSHAKE_TTL: Duration = Duration::from_secs(60);

/// Upper cap on concurrent in-flight handshakes to bound memory under DoS.
const MAX_PENDING_HANDSHAKES: usize = 16_384;

/// Upper cap on the account wrap and the wrapped key pair. Both are well below it.
const MAX_SEALED_BYTES: usize = 64 * 1024;

/// Default refresh token TTL if not customized (30 days).
pub const DEFAULT_REFRESH_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

struct PendingLogin {
    state: ServerLoginStarted,
    user_id: Option<Uuid>,
    auth_epoch: i64,
    device_id: Uuid,
    device_name: String,
    device_platform: String,
}

/// Server-side states of handshakes between their two requests. Each can be
/// taken once and lapses after [`DEFAULT_LOGIN_HANDSHAKE_TTL`].
pub(super) struct PendingHandshakes<T>(Arc<Mutex<HashMap<Uuid, (Instant, T)>>>);

impl<T> Clone for PendingHandshakes<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> PendingHandshakes<T> {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(HashMap::new())))
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, (Instant, T)>> {
        match self.0.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(super) fn insert(&self, state: T) -> Uuid {
        let id = Uuid::new_v4();
        let now = Instant::now();
        let mut pending = self.lock();
        pending.retain(|_, (expires_at, _)| *expires_at > now);
        if pending.len() >= MAX_PENDING_HANDSHAKES
            && let Some(oldest) = pending
                .iter()
                .min_by_key(|(_, (expires_at, _))| *expires_at)
                .map(|(id, _)| *id)
        {
            pending.remove(&oldest);
        }
        pending.insert(id, (now + DEFAULT_LOGIN_HANDSHAKE_TTL, state));
        id
    }

    pub(super) fn take(&self, id: Uuid) -> Option<T> {
        let (expires_at, state) = self.lock().remove(&id)?;
        (Instant::now() < expires_at).then_some(state)
    }
}

/// Shared state mounted on `/api/v1/auth/*` and `/api/v1/account/*` routes.
#[derive(Clone)]
pub struct AuthRouterState {
    pub opaque_setup: Arc<OpaqueServerSetup>,
    pub vault_repo: Arc<dyn VaultRepository>,
    pub session_repo: Arc<dyn AuthSessionRepository>,
    pub token_authority: Ed25519TokenAuthority,
    pub sync_hub: SyncHub,
    pub relay_hub: RelayHub,
    pub rate_limiter: AuthRateLimiter,
    pub trusted_proxies: Vec<IpNet>,
    pub mfa: Option<MfaService>,
    pub mfa_key: Option<MfaKey>,
    pub registration_enabled: bool,
    pub refresh_token_ttl: Duration,
    pub default_quota_bytes: i64,
    pending_logins: PendingHandshakes<PendingLogin>,
    pub(super) pending_password_checks: PendingHandshakes<PendingPasswordCheck>,
}

/// Best-effort peer IP extractor reading `ConnectInfo<SocketAddr>` from request
/// extensions when available (defaulting to loopback in in-process `oneshot` tests).
struct PeerIp(IpAddr);

impl<S> FromRequestParts<S> for PeerIp
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        Ok(Self(ip))
    }
}

impl AuthRouterState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        opaque_setup: Arc<OpaqueServerSetup>,
        vault_repo: Arc<dyn VaultRepository>,
        session_repo: Arc<dyn AuthSessionRepository>,
        token_authority: Ed25519TokenAuthority,
        sync_hub: SyncHub,
        rate_limiter: AuthRateLimiter,
        trusted_proxies: Vec<IpNet>,
    ) -> Self {
        Self {
            opaque_setup,
            vault_repo,
            session_repo,
            token_authority,
            sync_hub,
            relay_hub: RelayHub::new(),
            rate_limiter,
            trusted_proxies,
            mfa: None,
            mfa_key: None,
            registration_enabled: true,
            refresh_token_ttl: DEFAULT_REFRESH_TTL,
            default_quota_bytes: i64::try_from(DEFAULT_USER_QUOTA_BYTES).unwrap_or(i64::MAX),
            pending_logins: PendingHandshakes::new(),
            pending_password_checks: PendingHandshakes::new(),
        }
    }

    pub fn with_mfa(mut self, mfa: MfaService) -> Self {
        self.mfa = Some(mfa);
        self
    }

    /// Without this key nobody can turn on two-step sign-in, and accounts that
    /// have it on cannot sign in.
    pub fn with_mfa_key(mut self, key: MfaKey) -> Self {
        self.mfa_key = Some(key);
        self
    }

    pub fn with_registration_enabled(mut self, enabled: bool) -> Self {
        self.registration_enabled = enabled;
        self
    }

    pub fn with_refresh_token_ttl(mut self, ttl: Duration) -> Self {
        self.refresh_token_ttl = ttl;
        self
    }

    fn check_rate_limit(
        &self,
        peer_ip: IpAddr,
        headers: &HeaderMap,
        account_id: Option<&str>,
    ) -> Result<(), ApiError> {
        let client_ip = extract_client_ip(peer_ip, headers, &self.trusted_proxies);
        self.rate_limiter
            .check_at(client_ip, account_id, Instant::now())
            .map_err(too_many_requests)
    }

    pub(super) fn check_account_rate_limit(&self, account: &str) -> Result<(), ApiError> {
        self.rate_limiter
            .check_account_at(account, Instant::now())
            .map_err(too_many_requests)
    }

    fn check_registration(&self) -> Result<(), ApiError> {
        if self.registration_enabled {
            return Ok(());
        }
        Err(ApiError::Refused {
            reason: "registration_closed",
        })
    }

    /// The second steps this account has to take, if any.
    async fn mfa_methods(&self, user_id: Uuid) -> Result<Option<MfaMethodsSummary>, ApiError> {
        let totp = self
            .session_repo
            .totp_state(user_id)
            .await
            .map_err(|_| ApiError::Internal)?;
        let webauthn = self
            .mfa
            .as_ref()
            .is_some_and(|mfa| mfa.has_webauthn(user_id));
        if totp.is_none() && !webauthn {
            return Ok(None);
        }
        Ok(Some(MfaMethodsSummary {
            totp: totp.is_some(),
            webauthn,
            recovery_codes_remaining: totp.map_or(0, |totp| totp.recovery_codes),
        }))
    }
}

fn too_many_requests(exceeded: RateLimitExceeded) -> ApiError {
    ApiError::TooManyRequests {
        retry_after_secs: exceeded.retry_after.as_secs().max(1),
    }
}

/// Normalize an account identifier / email consistently across registration & login.
pub fn normalize_email(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(ApiError::BadRequest(
            "email must be between 1 and 255 bytes".to_owned(),
        ));
    }
    Ok(trimmed)
}

pub(super) fn serialize_kdf_params_json(params: KdfParams) -> Result<String, ApiError> {
    #[derive(Serialize)]
    struct StoredKdf {
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        canonical_b64: String,
    }
    serde_json::to_string(&StoredKdf {
        memory_kib: params.memory_kib(),
        iterations: params.iterations(),
        parallelism: params.parallelism(),
        canonical_b64: STANDARD.encode(params.to_bytes()),
    })
    .map_err(|_| ApiError::Internal)
}

pub(super) fn decode_b64(field: &str, value: &str) -> Result<Vec<u8>, ApiError> {
    STANDARD
        .decode(value)
        .map_err(|_| ApiError::BadRequest(format!("invalid base64 for {field}")))
}

/// Something the client encrypted for itself.
pub(super) fn decode_sealed(field: &str, value: &str) -> Result<Vec<u8>, ApiError> {
    let sealed = decode_b64(field, value)?;
    if sealed.is_empty() || sealed.len() > MAX_SEALED_BYTES {
        return Err(ApiError::BadRequest(format!(
            "{field} must be between 1 and {MAX_SEALED_BYTES} bytes"
        )));
    }
    Ok(sealed)
}

/// Step one of a registration, which is also step one of a password change.
pub(super) fn answer_registration_start(
    setup: &OpaqueServerSetup,
    email: &str,
    message: &str,
) -> Result<String, ApiError> {
    let raw = decode_b64("message", message)?;
    let start = HybridRegistrationStart::from_bytes(&raw)
        .map_err(|_| ApiError::BadRequest("invalid registration start payload".to_owned()))?;
    if start.account_id() != email {
        return Err(ApiError::BadRequest(
            "registration account_id does not match email".to_owned(),
        ));
    }
    let response = setup
        .register_start(&start)
        .map_err(|_| ApiError::BadRequest("registration start rejected".to_owned()))?;
    Ok(STANDARD.encode(response.to_bytes()))
}

/// Step two: the record to store for the password.
pub(super) fn finish_registration(
    email: &str,
    message: &str,
) -> Result<OpaqueServerRecord, ApiError> {
    let raw = decode_b64("message", message)?;
    let finish = HybridRegistrationFinish::from_bytes(&raw)
        .map_err(|_| ApiError::BadRequest("invalid registration finish payload".to_owned()))?;
    if finish.account_id() != email {
        return Err(ApiError::BadRequest(
            "registration account_id does not match email".to_owned(),
        ));
    }
    OpaqueServerRecord::finish_registration(&finish)
        .map_err(|_| ApiError::BadRequest("invalid OPAQUE registration upload".to_owned()))
}

// ---------------------------------------------------------------------------
// Wire DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct KdfParamsRequest {
    pub email: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KdfParamsResponse {
    /// Standard base64 of the canonical 13-byte `oriel_crypto::KdfParams`.
    pub kdf_params: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterStartRequest {
    pub email: String,
    /// Standard base64 of `HybridRegistrationStart::to_bytes()`.
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterStartResponse {
    /// Standard base64 of `HybridRegistrationResponse::to_bytes()`.
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterFinishRequest {
    pub email: String,
    /// Standard base64 of `HybridRegistrationFinish::to_bytes()`.
    pub message: String,
    /// Standard base64 of client-sealed `AccountWrap` envelope.
    pub account_wrap: String,
    /// Standard base64 of 1,216-byte `XWingPublicKey`.
    pub public_xwing: String,
    /// Standard base64 of 32-byte Ed25519 verifying key.
    pub public_ed25519: String,
    /// Standard base64 of 1,952-byte ML-DSA-65 verifying key.
    pub public_mldsa65: String,
    /// Standard base64 of the private keys, encrypted with the vault key.
    pub wrapped_keypair: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterFinishResponse {
    pub user_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct LoginStartRequest {
    pub email: String,
    pub device_id: Uuid,
    pub device_name: String,
    pub device_platform: String,
    /// Standard base64 of `HybridLoginStart::to_bytes()`.
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginStartResponse {
    pub login_id: Uuid,
    /// Standard base64 of `HybridLoginResponse::to_bytes()`.
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginFinishRequest {
    pub login_id: Uuid,
    /// Standard base64 of `HybridLoginFinish::to_bytes()`.
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LoginFinishResponse {
    Authenticated {
        user_id: Uuid,
        device_id: Uuid,
        /// Standard base64 of `HybridLoginConfirmed::to_bytes()` for mutual server confirmation.
        confirmed_message: String,
        /// Standard base64 of client-sealed `AccountWrap` envelope.
        account_wrap: String,
        access_token: String,
        expires_in_secs: u64,
        refresh_token: String,
    },
    MfaRequired {
        /// Standard base64 of `HybridLoginConfirmed::to_bytes()`.
        confirmed_message: String,
        mfa_challenge_token: String,
        mfa_methods: MfaMethodsSummary,
        #[serde(skip_serializing_if = "Option::is_none")]
        webauthn_challenge_id: Option<Uuid>,
        #[serde(skip_serializing_if = "Option::is_none")]
        webauthn_challenge_b64: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
pub struct MfaVerifyRequest {
    pub mfa_challenge_token: String,
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
    #[serde(default)]
    pub webauthn_challenge_id: Option<Uuid>,
    #[serde(default)]
    pub webauthn_assertion: Option<WebAuthnAssertion>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MfaVerifyResponse {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub account_wrap: String,
    pub access_token: String,
    pub expires_in_secs: u64,
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct RefreshTokenRequest {
    pub refresh_token: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshTokenResponse {
    pub access_token: String,
    pub expires_in_secs: u64,
    pub refresh_token: String,
    pub generation: i64,
}

// ---------------------------------------------------------------------------
// Router & Handlers
// ---------------------------------------------------------------------------

/// Build the `/api/v1/auth/*` Axum router.
pub fn auth_router(state: AuthRouterState) -> Router {
    Router::new()
        .route("/api/v1/auth/kdf-params", post(kdf_params_handler))
        .route("/api/v1/auth/register/start", post(register_start_handler))
        .route(
            "/api/v1/auth/register/finish",
            post(register_finish_handler),
        )
        .route("/api/v1/auth/login/start", post(login_start_handler))
        .route("/api/v1/auth/login/finish", post(login_finish_handler))
        .route("/api/v1/auth/mfa/verify", post(mfa_verify_handler))
        .route("/api/v1/auth/token/refresh", post(refresh_token_handler))
        .with_state(state)
}

async fn kdf_params_handler(
    State(state): State<AuthRouterState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Json(req): Json<KdfParamsRequest>,
) -> Result<Json<KdfParamsResponse>, ApiError> {
    let email = normalize_email(&req.email)?;
    state.check_rate_limit(peer_ip, &headers, Some(&email))?;

    let user_opt = state
        .vault_repo
        .get_user_by_email(&email)
        .await
        .map_err(|_| ApiError::Internal)?;

    let record_opt = match user_opt {
        Some(user) => Some(
            OpaqueServerRecord::from_bytes(&user.opaque_record).map_err(|_| ApiError::Internal)?,
        ),
        None => None,
    };

    let params = state
        .opaque_setup
        .login_kdf_params(record_opt.as_ref(), &email)
        .map_err(|_| ApiError::Internal)?;

    Ok(Json(KdfParamsResponse {
        kdf_params: STANDARD.encode(params.to_bytes()),
    }))
}

async fn register_start_handler(
    State(state): State<AuthRouterState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Json(req): Json<RegisterStartRequest>,
) -> Result<Json<RegisterStartResponse>, ApiError> {
    let email = normalize_email(&req.email)?;
    state.check_rate_limit(peer_ip, &headers, Some(&email))?;
    state.check_registration()?;
    let message = answer_registration_start(&state.opaque_setup, &email, &req.message)?;
    Ok(Json(RegisterStartResponse { message }))
}

async fn register_finish_handler(
    State(state): State<AuthRouterState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Json(req): Json<RegisterFinishRequest>,
) -> Result<(StatusCode, Json<RegisterFinishResponse>), ApiError> {
    let email = normalize_email(&req.email)?;
    state.check_rate_limit(peer_ip, &headers, Some(&email))?;
    state.check_registration()?;

    let server_record = finish_registration(&email, &req.message)?;
    let account_wrap = decode_sealed("account_wrap", &req.account_wrap)?;
    let wrapped_keypair = decode_sealed("wrapped_keypair", &req.wrapped_keypair)?;

    let public_xwing = decode_b64("public_xwing", &req.public_xwing)?;
    if public_xwing.len() != XWING_PUBLIC_KEY_LEN {
        return Err(ApiError::BadRequest(format!(
            "public_xwing must be {XWING_PUBLIC_KEY_LEN} bytes"
        )));
    }

    let public_ed25519 = decode_b64("public_ed25519", &req.public_ed25519)?;
    if public_ed25519.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(ApiError::BadRequest(format!(
            "public_ed25519 must be {ED25519_PUBLIC_KEY_LEN} bytes"
        )));
    }

    let public_mldsa65 = decode_b64("public_mldsa65", &req.public_mldsa65)?;
    if public_mldsa65.len() != MLDSA65_PUBLIC_KEY_LEN {
        return Err(ApiError::BadRequest(format!(
            "public_mldsa65 must be {MLDSA65_PUBLIC_KEY_LEN} bytes"
        )));
    }

    let kdf_params_json = serialize_kdf_params_json(server_record.kdf_params())?;
    let opaque_record_bytes = server_record.to_bytes();

    let now_ms = chrono::Utc::now().timestamp_millis();
    let user_id = Uuid::new_v4();
    let user = UserRecord {
        id: user_id,
        email,
        opaque_record: opaque_record_bytes.expose().to_vec(),
        kdf_params_json,
        account_wrap,
        public_xwing,
        public_ed25519,
        public_mldsa65,
        wrapped_keypair: Some(wrapped_keypair),
        auth_epoch: 1,
        mfa_totp_encrypted: None,
        quota_bytes: state.default_quota_bytes,
        created_at: now_ms,
        updated_at: now_ms,
    };

    state
        .vault_repo
        .create_user(&user)
        .await
        .map_err(|err| match err {
            DbError::Duplicate => ApiError::Conflict(serde_json::json!({
                "reason": "account_already_exists"
            })),
            _ => ApiError::Internal,
        })?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterFinishResponse { user_id }),
    ))
}

async fn login_start_handler(
    State(state): State<AuthRouterState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Json(req): Json<LoginStartRequest>,
) -> Result<Json<LoginStartResponse>, ApiError> {
    let email = normalize_email(&req.email)?;
    state.check_rate_limit(peer_ip, &headers, Some(&email))?;

    let device_name = req.device_name.trim().to_owned();
    let device_platform = req.device_platform.trim().to_owned();
    if device_name.is_empty()
        || device_name.len() > 128
        || device_platform.is_empty()
        || device_platform.len() > 64
    {
        return Err(ApiError::BadRequest(
            "invalid device_name or device_platform".to_owned(),
        ));
    }

    let raw = decode_b64("message", &req.message)?;
    let login_start = HybridLoginStart::from_bytes(&raw)
        .map_err(|_| ApiError::BadRequest("invalid login start payload".to_owned()))?;

    if login_start.account_id() != email {
        return Err(ApiError::Unauthorized);
    }

    let user_opt = state
        .vault_repo
        .get_user_by_email(&email)
        .await
        .map_err(|_| ApiError::Internal)?;

    let (record_opt, user_id, auth_epoch) = match user_opt {
        Some(user) => {
            let record = OpaqueServerRecord::from_bytes(&user.opaque_record)
                .map_err(|_| ApiError::Internal)?;
            (Some(record), Some(user.id), user.auth_epoch)
        }
        None => (None, None, 0),
    };

    // Execute identical OPAQUE + ML-KEM-768 start for both real and unknown accounts.
    let (server_state, response) = state
        .opaque_setup
        .login_start(record_opt.as_ref(), &login_start)
        .map_err(|_| ApiError::Unauthorized)?;

    let login_id = state.pending_logins.insert(PendingLogin {
        state: server_state,
        user_id,
        auth_epoch,
        device_id: req.device_id,
        device_name,
        device_platform,
    });

    Ok(Json(LoginStartResponse {
        login_id,
        message: STANDARD.encode(response.to_bytes()),
    }))
}

async fn login_finish_handler(
    State(state): State<AuthRouterState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Json(req): Json<LoginFinishRequest>,
) -> Result<Json<LoginFinishResponse>, ApiError> {
    state.check_rate_limit(peer_ip, &headers, None)?;

    let finish_raw = decode_b64("message", &req.message)?;
    let login_finish = HybridLoginFinish::from_bytes(&finish_raw)
        .map_err(|_| ApiError::BadRequest("invalid login finish payload".to_owned()))?;

    let pending = state
        .pending_logins
        .take(req.login_id)
        .ok_or(ApiError::Unauthorized)?;

    // Verify client_confirm in constant time. Unknown accounts ALWAYS fail here identically
    // to wrong passwords.
    let (_hybrid_session_key, confirmed) = pending
        .state
        .finish(&login_finish)
        .map_err(|_| ApiError::Unauthorized)?;

    let Some(user_id) = pending.user_id else {
        return Err(ApiError::Unauthorized);
    };

    // The password may have changed since the login began.
    let user = state
        .vault_repo
        .get_user_by_id(user_id)
        .await
        .map_err(|_| ApiError::Internal)?
        .filter(|user| user.auth_epoch == pending.auth_epoch)
        .ok_or(ApiError::Unauthorized)?;

    let confirmed_message = STANDARD.encode(confirmed.to_bytes());
    let now_secs = chrono::Utc::now().timestamp();

    // If MFA is enrolled for this account, issue a domain-separated MFA challenge token
    // instead of access/refresh tokens.
    if let Some(methods) = state.mfa_methods(user_id).await? {
        let mfa_challenge_token = state
            .token_authority
            .issue_mfa_challenge(
                user_id,
                pending.device_id,
                pending.device_name,
                pending.device_platform,
                pending.auth_epoch,
                now_secs,
            )
            .map_err(|_| ApiError::Internal)?;

        let (webauthn_challenge_id, webauthn_challenge_b64) = if methods.webauthn
            && let Some(mfa) = &state.mfa
        {
            let (cid, challenge) = mfa
                .issue_webauthn_challenge(user_id)
                .map_err(|_| ApiError::Internal)?;
            (Some(cid), Some(STANDARD.encode(challenge)))
        } else {
            (None, None)
        };

        return Ok(Json(LoginFinishResponse::MfaRequired {
            confirmed_message,
            mfa_challenge_token,
            mfa_methods: methods,
            webauthn_challenge_id,
            webauthn_challenge_b64,
        }));
    }

    let (access_token, refresh_token) = issue_session_tokens(
        &state,
        user_id,
        pending.device_id,
        pending.device_name,
        pending.device_platform,
        pending.auth_epoch,
    )
    .await?;

    Ok(Json(LoginFinishResponse::Authenticated {
        user_id,
        device_id: pending.device_id,
        confirmed_message,
        account_wrap: STANDARD.encode(&user.account_wrap),
        access_token,
        expires_in_secs: state.token_authority.access_token_ttl().as_secs(),
        refresh_token,
    }))
}

async fn mfa_verify_handler(
    State(state): State<AuthRouterState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Json(req): Json<MfaVerifyRequest>,
) -> Result<Json<MfaVerifyResponse>, ApiError> {
    state.check_rate_limit(peer_ip, &headers, None)?;

    let now_secs = chrono::Utc::now().timestamp();
    let claims = state
        .token_authority
        .verify_mfa_challenge_at(&req.mfa_challenge_token, now_secs)
        .map_err(|_| ApiError::Unauthorized)?;

    // Enforce account-bucket rate limit on MFA attempts as well.
    state.check_account_rate_limit(&claims.sub.to_string())?;

    let user = state
        .vault_repo
        .get_user_by_id(claims.sub)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::Unauthorized)?;

    // The password step is void once the account's credentials have changed.
    if user.auth_epoch != claims.ep {
        return Err(ApiError::Unauthorized);
    }

    let sessions = state.session_repo.as_ref();
    let verified = if let Some(code) = &req.totp_code {
        use_totp_code(sessions, state.mfa_key.as_ref(), claims.sub, code, now_secs).await?
    } else if let Some(code) = &req.recovery_code {
        use_recovery_code(sessions, claims.sub, code).await?
    } else if let (Some(challenge_id), Some(assertion)) =
        (req.webauthn_challenge_id, &req.webauthn_assertion)
    {
        state.mfa.as_ref().is_some_and(|mfa| {
            mfa.verify_webauthn(claims.sub, challenge_id, assertion)
                .is_ok()
        })
    } else {
        return Err(ApiError::BadRequest(
            "provide totp_code, recovery_code, or webauthn_assertion".to_owned(),
        ));
    };

    if !verified {
        return Err(ApiError::Unauthorized);
    }

    let (access_token, refresh_token) = issue_session_tokens(
        &state,
        user.id,
        claims.dev,
        claims.device_name,
        claims.device_platform,
        user.auth_epoch,
    )
    .await?;

    Ok(Json(MfaVerifyResponse {
        user_id: user.id,
        device_id: claims.dev,
        account_wrap: STANDARD.encode(&user.account_wrap),
        access_token,
        expires_in_secs: state.token_authority.access_token_ttl().as_secs(),
        refresh_token,
    }))
}

async fn refresh_token_handler(
    State(state): State<AuthRouterState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Json(req): Json<RefreshTokenRequest>,
) -> Result<Json<RefreshTokenResponse>, ApiError> {
    state.check_rate_limit(peer_ip, &headers, None)?;

    let presented_hash =
        hash_refresh_token(&req.refresh_token).map_err(|_| ApiError::Unauthorized)?;
    let (next_raw, next_hash) = generate_refresh_token().map_err(|_| ApiError::Internal)?;

    let now_ms = chrono::Utc::now().timestamp_millis();
    let refresh_ttl_ms =
        i64::try_from(state.refresh_token_ttl.as_millis()).map_err(|_| ApiError::Internal)?;
    let next_expires_at = now_ms.saturating_add(refresh_ttl_ms);

    let outcome = state
        .session_repo
        .rotate_refresh_token(
            &presented_hash,
            Uuid::new_v4(),
            &next_hash,
            next_expires_at,
            now_ms,
        )
        .await
        .map_err(|_| ApiError::Internal)?;

    match outcome {
        RotateRefreshOutcome::Rotated {
            user_id,
            device_id,
            auth_epoch,
            generation,
            ..
        } => {
            let now_secs = chrono::Utc::now().timestamp();
            let access_token = state
                .token_authority
                .issue_access_token(user_id, device_id, auth_epoch, now_secs)
                .map_err(|_| ApiError::Internal)?;
            Ok(Json(RefreshTokenResponse {
                access_token,
                expires_in_secs: state.token_authority.access_token_ttl().as_secs(),
                refresh_token: next_raw,
                generation,
            }))
        }
        RotateRefreshOutcome::ReplayDetected {
            user_id,
            device_id,
            family_id,
        } => {
            // Immediately sever active WebSocket connections for the compromised device
            // and append a tamper-evident security audit log entry.
            let closed = state.sync_hub.revoke_device(user_id, device_id)
                + state.relay_hub.revoke_device(user_id, device_id);
            let _ = state
                .session_repo
                .record_security_audit(
                    user_id,
                    Some(device_id),
                    "auth.refresh_token_replay",
                    "deny",
                    now_ms,
                )
                .await;
            tracing::warn!(
                user_id = %user_id,
                device_id = %device_id,
                family_id = %family_id,
                closed_ws = closed,
                "refresh token replay detected; entire session family revoked"
            );
            Err(ApiError::Unauthorized)
        }
        RotateRefreshOutcome::DeviceRevoked => Err(ApiError::DeviceRevoked),
        RotateRefreshOutcome::InvalidOrExpired => Err(ApiError::Unauthorized),
    }
}

async fn issue_session_tokens(
    state: &AuthRouterState,
    user_id: Uuid,
    device_id: Uuid,
    device_name: String,
    device_platform: String,
    auth_epoch: i64,
) -> Result<(String, String), ApiError> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let now_secs = now_ms / 1_000;

    let device = DeviceRecord {
        id: device_id,
        user_id,
        name: device_name,
        platform: device_platform,
        push_endpoint: None,
        last_seen_at: now_ms,
        revoked_at: None,
        created_at: now_ms,
    };
    let (refresh_raw, refresh_record) =
        new_refresh_token(user_id, device_id, now_ms, state.refresh_token_ttl)?;
    let opened = state
        .session_repo
        .open_session(&device, &refresh_record, auth_epoch)
        .await
        .map_err(|err| match err {
            DbError::Duplicate => ApiError::Forbidden,
            _ => ApiError::Internal,
        })?;
    if !opened {
        return Err(ApiError::Unauthorized);
    }

    let access_token = state
        .token_authority
        .issue_access_token(user_id, device_id, auth_epoch, now_secs)
        .map_err(|_| ApiError::Internal)?;
    Ok((access_token, refresh_raw))
}

/// The first refresh token of a new session, and how it is stored.
pub(super) fn new_refresh_token(
    user_id: Uuid,
    device_id: Uuid,
    now_ms: i64,
    ttl: Duration,
) -> Result<(String, RefreshTokenRecord), ApiError> {
    let (raw, token_hash) = generate_refresh_token().map_err(|_| ApiError::Internal)?;
    let ttl_ms = i64::try_from(ttl.as_millis()).map_err(|_| ApiError::Internal)?;
    let record = RefreshTokenRecord {
        id: Uuid::new_v4(),
        user_id,
        device_id,
        family_id: Uuid::new_v4(),
        generation: 1,
        token_hash,
        expires_at: now_ms.saturating_add(ttl_ms),
        used_at: None,
        revoked_at: None,
        created_at: now_ms,
    };
    Ok((raw, record))
}
