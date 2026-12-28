//! `/api/v1/account/*`: what a signed-in device can see and change about its
//! own account. Every change needs a proof that the password was just entered.

use axum::{
    Json, Router,
    extract::{FromRef, Path, State},
    routing::{delete, get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use oriel_crypto::{HybridLoginFinish, HybridLoginStart, OpaqueServerRecord, ServerLoginStarted};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::{
        AuthVerifier, AuthenticatedPrincipal,
        account_repo::PasswordUpdate,
        mfa::{generate_recovery_codes, generate_totp_secret, verify_totp_code},
        opaque::{
            AuthRouterState, answer_registration_start, decode_b64, decode_sealed,
            finish_registration, new_refresh_token, serialize_kdf_params_json,
        },
        tokens::PASSWORD_PROOF_TTL_SECS,
        totp::{RECOVERY_CODES, decode_secret, encode_secret, otpauth_uri},
    },
    db::UserRecord,
    error::ApiError,
};

/// A password check between its two requests.
pub(super) struct PendingPasswordCheck {
    state: ServerLoginStarted,
    principal: AuthenticatedPrincipal,
}

#[derive(Clone)]
struct AccountState {
    accounts: AuthRouterState,
    auth: AuthVerifier,
}

impl FromRef<AccountState> for AuthVerifier {
    fn from_ref(state: &AccountState) -> Self {
        state.auth.clone()
    }
}

#[derive(Serialize)]
struct AccountResponse {
    email: String,
    created_at: i64,
    /// Standard base64, as in `/api/v1/auth/kdf-params`.
    kdf_params: String,
    /// `None` for accounts from before the server stored it.
    wrapped_keypair: Option<String>,
    two_step: Option<TwoStepResponse>,
}

#[derive(Serialize)]
struct TwoStepResponse {
    recovery_codes_remaining: usize,
}

#[derive(Deserialize)]
struct MessageRequest {
    message: String,
}

#[derive(Serialize)]
struct MessageResponse {
    message: String,
}

#[derive(Serialize)]
struct PasswordCheckStartResponse {
    login_id: Uuid,
    message: String,
}

#[derive(Deserialize)]
struct PasswordCheckFinishRequest {
    login_id: Uuid,
    message: String,
}

#[derive(Serialize)]
struct PasswordCheckFinishResponse {
    confirmed_message: String,
    proof: String,
    expires_in_secs: i64,
}

#[derive(Deserialize)]
struct PasswordFinishRequest {
    proof: String,
    message: String,
    account_wrap: String,
}

#[derive(Serialize)]
struct SessionResponse {
    access_token: String,
    expires_in_secs: u64,
    refresh_token: String,
}

#[derive(Deserialize)]
struct ProofRequest {
    proof: String,
}

#[derive(Serialize)]
struct TotpSetupResponse {
    secret: String,
    uri: String,
}

#[derive(Deserialize)]
struct TotpEnableRequest {
    proof: String,
    secret: String,
    code: String,
}

#[derive(Serialize)]
struct RecoveryCodesResponse {
    recovery_codes: Vec<String>,
}

#[derive(Serialize)]
struct DevicesResponse {
    devices: Vec<DeviceResponse>,
}

#[derive(Serialize)]
struct DeviceResponse {
    id: Uuid,
    name: String,
    platform: String,
    created_at: i64,
    last_seen_at: i64,
    current: bool,
}

/// An empty answer. It is an object because clients read every answer as JSON.
#[derive(Serialize)]
struct Done {}

/// Build the `/api/v1/account/*` Axum router.
pub fn account_router(accounts: AuthRouterState, auth: AuthVerifier) -> Router {
    Router::new()
        .route("/api/v1/account", get(account))
        .route("/api/v1/account/reauth/start", post(password_check_start))
        .route("/api/v1/account/reauth/finish", post(password_check_finish))
        .route("/api/v1/account/password/start", post(password_start))
        .route("/api/v1/account/password/finish", post(password_finish))
        .route("/api/v1/account/mfa/totp/setup", post(totp_setup))
        .route("/api/v1/account/mfa/totp/enable", post(totp_enable))
        .route(
            "/api/v1/account/mfa/recovery-codes",
            post(new_recovery_codes),
        )
        .route("/api/v1/account/mfa/disable", post(mfa_disable))
        .route("/api/v1/account/devices", get(devices))
        .route("/api/v1/account/devices/{id}", delete(sign_out_device))
        .with_state(AccountState { accounts, auth })
}

impl AccountState {
    async fn user(&self, principal: &AuthenticatedPrincipal) -> Result<UserRecord, ApiError> {
        self.accounts
            .vault_repo
            .get_user_by_id(principal.user_id)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or(ApiError::Unauthorized)
    }

    fn check_proof(&self, principal: &AuthenticatedPrincipal, proof: &str) -> Result<(), ApiError> {
        self.accounts
            .token_authority
            .verify_password_proof(proof, principal, chrono::Utc::now().timestamp())
            .map_err(|_| ApiError::Refused {
                reason: "proof_expired",
            })
    }

    /// Notes a change in the account's log. The change stands even if this fails.
    async fn audit(&self, principal: &AuthenticatedPrincipal, operation: &str) {
        let now_ms = chrono::Utc::now().timestamp_millis();
        if let Err(err) = self
            .accounts
            .session_repo
            .record_security_audit(
                principal.user_id,
                Some(principal.device_id),
                operation,
                "allow",
                now_ms,
            )
            .await
        {
            tracing::error!(error = %err, operation, "failed to write audit event");
        }
    }
}

fn record_of(user: &UserRecord) -> Result<OpaqueServerRecord, ApiError> {
    OpaqueServerRecord::from_bytes(&user.opaque_record).map_err(|_| ApiError::Internal)
}

async fn account(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
) -> Result<Json<AccountResponse>, ApiError> {
    let user = state.user(&principal).await?;
    let totp = state
        .accounts
        .session_repo
        .totp_state(user.id)
        .await
        .map_err(|_| ApiError::Internal)?;
    Ok(Json(AccountResponse {
        kdf_params: STANDARD.encode(record_of(&user)?.kdf_params().to_bytes()),
        email: user.email,
        created_at: user.created_at,
        wrapped_keypair: user.wrapped_keypair.map(|sealed| STANDARD.encode(sealed)),
        two_step: totp.map(|totp| TwoStepResponse {
            recovery_codes_remaining: totp.recovery_codes,
        }),
    }))
}

/// Asks for the password again, the same way as a sign-in: the server never
/// sees it.
async fn password_check_start(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Json(request): Json<MessageRequest>,
) -> Result<Json<PasswordCheckStartResponse>, ApiError> {
    // Apart from the sign-in limit, so that nobody can lock this out from outside.
    state
        .accounts
        .check_account_rate_limit(&format!("reauth:{}", principal.user_id))?;
    let user = state.user(&principal).await?;
    let raw = decode_b64("message", &request.message)?;
    let start = HybridLoginStart::from_bytes(&raw)
        .map_err(|_| ApiError::BadRequest("invalid login start payload".to_owned()))?;
    if start.account_id() != user.email {
        return Err(ApiError::BadRequest(
            "login account_id does not match the account".to_owned(),
        ));
    }
    let (handshake, response) = state
        .accounts
        .opaque_setup
        .login_start(Some(&record_of(&user)?), &start)
        .map_err(|_| ApiError::BadRequest("login start rejected".to_owned()))?;
    let login_id = state
        .accounts
        .pending_password_checks
        .insert(PendingPasswordCheck {
            state: handshake,
            principal,
        });
    Ok(Json(PasswordCheckStartResponse {
        login_id,
        message: STANDARD.encode(response.to_bytes()),
    }))
}

async fn password_check_finish(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Json(request): Json<PasswordCheckFinishRequest>,
) -> Result<Json<PasswordCheckFinishResponse>, ApiError> {
    // Not 401: the session is fine, only the password is not.
    let wrong = || ApiError::Refused {
        reason: "wrong_password",
    };
    let raw = decode_b64("message", &request.message)?;
    let finish = HybridLoginFinish::from_bytes(&raw)
        .map_err(|_| ApiError::BadRequest("invalid login finish payload".to_owned()))?;
    let pending = state
        .accounts
        .pending_password_checks
        .take(request.login_id)
        .filter(|pending| pending.principal == principal)
        .ok_or_else(wrong)?;
    let (_, confirmed) = pending.state.finish(&finish).map_err(|_| wrong())?;
    let proof = state
        .accounts
        .token_authority
        .issue_password_proof(&principal, chrono::Utc::now().timestamp())
        .map_err(|_| ApiError::Internal)?;
    Ok(Json(PasswordCheckFinishResponse {
        confirmed_message: STANDARD.encode(confirmed.to_bytes()),
        proof,
        expires_in_secs: PASSWORD_PROOF_TTL_SECS,
    }))
}

async fn password_start(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Json(request): Json<MessageRequest>,
) -> Result<Json<MessageResponse>, ApiError> {
    let user = state.user(&principal).await?;
    let message =
        answer_registration_start(&state.accounts.opaque_setup, &user.email, &request.message)?;
    Ok(Json(MessageResponse { message }))
}

/// Puts the new password in place and signs out every other device.
async fn password_finish(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Json(request): Json<PasswordFinishRequest>,
) -> Result<Json<SessionResponse>, ApiError> {
    state.check_proof(&principal, &request.proof)?;
    let user = state.user(&principal).await?;
    let record = finish_registration(&user.email, &request.message)?;
    let account_wrap = decode_sealed("account_wrap", &request.account_wrap)?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let accounts = &state.accounts;
    let (refresh_token, session) = new_refresh_token(
        principal.user_id,
        principal.device_id,
        now_ms,
        accounts.refresh_token_ttl,
    )?;
    let updated = accounts
        .session_repo
        .change_password(&PasswordUpdate {
            user_id: principal.user_id,
            auth_epoch: principal.auth_epoch,
            opaque_record: record.to_bytes().expose().to_vec(),
            kdf_params_json: serialize_kdf_params_json(record.kdf_params())?,
            account_wrap,
            session,
            now_ms,
        })
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::Unauthorized)?;
    for device in &updated.signed_out {
        accounts.sync_hub.revoke_device(principal.user_id, *device);
        accounts.relay_hub.revoke_device(principal.user_id, *device);
    }
    state.audit(&principal, "account.password_changed").await;
    let access_token = accounts
        .token_authority
        .issue_access_token(
            principal.user_id,
            principal.device_id,
            updated.auth_epoch,
            now_ms / 1_000,
        )
        .map_err(|_| ApiError::Internal)?;
    Ok(Json(SessionResponse {
        access_token,
        expires_in_secs: accounts.token_authority.access_token_ttl().as_secs(),
        refresh_token,
    }))
}

/// Offers a secret for the authenticator app. Nothing changes until a code
/// from the app comes back.
async fn totp_setup(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Json(request): Json<ProofRequest>,
) -> Result<Json<TotpSetupResponse>, ApiError> {
    state.check_proof(&principal, &request.proof)?;
    let user = state.user(&principal).await?;
    if user.mfa_totp_encrypted.is_some() {
        return Err(already_on());
    }
    let secret = generate_totp_secret().map_err(|_| ApiError::Internal)?;
    let secret = encode_secret(&*secret);
    Ok(Json(TotpSetupResponse {
        uri: otpauth_uri(&user.email, &secret).to_string(),
        secret: secret.to_string(),
    }))
}

async fn totp_enable(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Json(request): Json<TotpEnableRequest>,
) -> Result<Json<RecoveryCodesResponse>, ApiError> {
    state.check_proof(&principal, &request.proof)?;
    let key = state.accounts.mfa_key.as_ref().ok_or(ApiError::Internal)?;
    let secret = decode_secret(&request.secret)
        .ok_or_else(|| ApiError::BadRequest("invalid secret".to_owned()))?;
    let now = u64::try_from(chrono::Utc::now().timestamp()).map_err(|_| ApiError::Internal)?;
    let step =
        verify_totp_code(&secret, &request.code, now, None).map_err(|_| ApiError::Refused {
            reason: "wrong_code",
        })?;
    let sealed = key
        .seal(principal.user_id, &secret)
        .map_err(|_| ApiError::Internal)?;
    let (recovery_codes, hashes) =
        generate_recovery_codes(RECOVERY_CODES).map_err(|_| ApiError::Internal)?;
    let enabled = state
        .accounts
        .session_repo
        .enable_totp(
            principal.user_id,
            &sealed,
            i64::try_from(step).map_err(|_| ApiError::Internal)?,
            &hashes,
        )
        .await
        .map_err(|_| ApiError::Internal)?;
    if !enabled {
        return Err(already_on());
    }
    state.audit(&principal, "account.two_step_on").await;
    Ok(Json(RecoveryCodesResponse { recovery_codes }))
}

fn already_on() -> ApiError {
    ApiError::Conflict(serde_json::json!({ "reason": "two_step_already_on" }))
}

fn already_off() -> ApiError {
    ApiError::Conflict(serde_json::json!({ "reason": "two_step_already_off" }))
}

/// Replaces all recovery codes. The old ones stop working.
async fn new_recovery_codes(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Json(request): Json<ProofRequest>,
) -> Result<Json<RecoveryCodesResponse>, ApiError> {
    state.check_proof(&principal, &request.proof)?;
    let (recovery_codes, hashes) =
        generate_recovery_codes(RECOVERY_CODES).map_err(|_| ApiError::Internal)?;
    let replaced = state
        .accounts
        .session_repo
        .replace_recovery_codes(principal.user_id, &hashes)
        .await
        .map_err(|_| ApiError::Internal)?;
    if !replaced {
        return Err(already_off());
    }
    state.audit(&principal, "account.new_recovery_codes").await;
    Ok(Json(RecoveryCodesResponse { recovery_codes }))
}

async fn mfa_disable(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Json(request): Json<ProofRequest>,
) -> Result<Json<Done>, ApiError> {
    state.check_proof(&principal, &request.proof)?;
    let disabled = state
        .accounts
        .session_repo
        .disable_totp(principal.user_id)
        .await
        .map_err(|_| ApiError::Internal)?;
    if !disabled {
        return Err(already_off());
    }
    state.audit(&principal, "account.two_step_off").await;
    Ok(Json(Done {}))
}

async fn devices(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
) -> Result<Json<DevicesResponse>, ApiError> {
    let devices = state
        .accounts
        .session_repo
        .list_devices(principal.user_id, chrono::Utc::now().timestamp_millis())
        .await
        .map_err(|_| ApiError::Internal)?
        .into_iter()
        .map(|device| DeviceResponse {
            current: device.id == principal.device_id,
            id: device.id,
            name: device.name,
            platform: device.platform,
            created_at: device.created_at,
            last_seen_at: device.last_seen_at,
        })
        .collect();
    Ok(Json(DevicesResponse { devices }))
}

/// Signs out one device, which may be the caller's own. This needs no proof:
/// it takes access away and gives none.
async fn sign_out_device(
    State(state): State<AccountState>,
    principal: AuthenticatedPrincipal,
    Path(device_id): Path<Uuid>,
) -> Result<Json<Done>, ApiError> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let signed_out = state
        .accounts
        .session_repo
        .sign_out_device(principal.user_id, device_id, now_ms)
        .await
        .map_err(|_| ApiError::Internal)?;
    if !signed_out {
        return Err(ApiError::NotFound);
    }
    state
        .accounts
        .sync_hub
        .revoke_device(principal.user_id, device_id);
    state
        .accounts
        .relay_hub
        .revoke_device(principal.user_id, device_id);
    state.audit(&principal, "account.device_signed_out").await;
    Ok(Json(Done {}))
}
