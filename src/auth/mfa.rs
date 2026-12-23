//! Account-level MFA: RFC 6238 TOTP (with replay prevention), single-use
//! backup recovery codes, and WebAuthn/FIDO2 server assertion verification
//! (`ES256` P-256 and `EdDSA` Ed25519) (Task 2.2a).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

/// RFC 6238 TOTP time step (30 seconds).
pub const TOTP_PERIOD_SECS: u64 = 30;

/// RFC 6238 TOTP code length (6 digits).
pub const TOTP_DIGITS: u32 = 6;

/// Allowed clock skew in steps (`±1` step = `±30 s`).
pub const TOTP_SKEW_STEPS: u64 = 1;

/// Default WebAuthn challenge lifetime (120 seconds).
pub const DEFAULT_WEBAUTHN_CHALLENGE_TTL: Duration = Duration::from_secs(120);

/// Maximum concurrent in-flight WebAuthn challenges held in memory.
const MAX_PENDING_WEBAUTHN_CHALLENGES: usize = 16_384;

/// Alphabet for human-readable recovery codes (excludes ambiguous 0/O/1/I/L).
const RECOVERY_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MfaError {
    #[error("invalid MFA secret or configuration")]
    InvalidConfig,

    #[error("invalid MFA code or assertion")]
    InvalidCode,

    #[error("TOTP code already used in this or a later time step")]
    ReplayDetected,

    #[error("WebAuthn challenge missing, expired, or already consumed")]
    InvalidChallenge,

    #[error("WebAuthn origin or RP ID mismatch")]
    OriginMismatch,

    #[error("WebAuthn user presence or verification flag missing")]
    UserVerificationRequired,

    #[error("WebAuthn authenticator signCount did not advance (possible cloned authenticator)")]
    SignCountRollback,

    #[error("WebAuthn cryptographic signature verification failed")]
    InvalidSignature,

    #[error("MFA not enrolled for this account")]
    NotEnrolled,
}

// ---------------------------------------------------------------------------
// 1. RFC 6238 TOTP (HMAC-SHA1, 30 s step, ±1 skew, constant-time, anti-replay)
// ---------------------------------------------------------------------------

/// Generate a fresh 160-bit (20-byte) TOTP shared secret from the OS CSPRNG.
pub fn generate_totp_secret() -> Result<Zeroizing<[u8; 20]>, MfaError> {
    let mut secret = Zeroizing::new([0u8; 20]);
    getrandom::fill(&mut *secret).map_err(|_| MfaError::InvalidConfig)?;
    Ok(secret)
}

/// Compute the 6-digit RFC 4226 / RFC 6238 TOTP value for `time_step`.
pub fn compute_totp_code(secret: &[u8], time_step: u64) -> Result<u32, MfaError> {
    if secret.len() < 16 {
        return Err(MfaError::InvalidConfig);
    }
    let mut mac = HmacSha1::new_from_slice(secret).map_err(|_| MfaError::InvalidConfig)?;
    mac.update(&time_step.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    Ok(binary % 10u32.pow(TOTP_DIGITS))
}

/// Format a 6-digit TOTP code with leading zeros.
pub fn format_totp_code(code: u32) -> [u8; 6] {
    let mut out = [b'0'; 6];
    let mut n = code % 1_000_000;
    for idx in (0..6).rev() {
        out[idx] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out
}

/// Verify a 6-digit TOTP code across `[step - 1, step, step + 1]` in constant time
/// and enforce strict monotonic step progression (`matched_step > last_used_step`).
///
/// Returns the matched `time_step` which the caller MUST persist as `last_used_step`.
pub fn verify_totp_code(
    secret: &[u8],
    presented_code: &str,
    now_unix_secs: u64,
    last_used_step: Option<u64>,
) -> Result<u64, MfaError> {
    let trimmed = presented_code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MfaError::InvalidCode);
    }
    let presented_bytes = trimmed.as_bytes();
    let current_step = now_unix_secs / TOTP_PERIOD_SECS;

    let min_step = current_step.saturating_sub(TOTP_SKEW_STEPS);
    let max_step = current_step.saturating_add(TOTP_SKEW_STEPS);

    // Evaluate every candidate step in the skew window without short-circuiting.
    let mut matched_step: Option<u64> = None;
    for step in min_step..=max_step {
        let expected = format_totp_code(compute_totp_code(secret, step)?);
        if bool::from(expected.as_slice().ct_eq(presented_bytes)) && matched_step.is_none() {
            matched_step = Some(step);
        }
    }

    let step = matched_step.ok_or(MfaError::InvalidCode)?;
    if let Some(prev) = last_used_step
        && step <= prev
    {
        return Err(MfaError::ReplayDetected);
    }
    Ok(step)
}

// ---------------------------------------------------------------------------
// 2. Single-Use Backup Recovery Codes (CSPRNG + SHA-256 + constant-time scan)
// ---------------------------------------------------------------------------

/// Normalize a user-supplied recovery code (uppercase, strip hyphens & whitespace).
fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Compute the SHA-256 digest of a normalized recovery code.
pub fn hash_recovery_code(code: &str) -> [u8; 32] {
    let normalized = normalize_recovery_code(code);
    let digest = Sha256::digest(normalized.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Generate `count` single-use recovery codes (`XXXX-XXXX-XXXX`, ~60 bits entropy each)
/// together with their SHA-256 hashes for storage.
pub fn generate_recovery_codes(count: usize) -> Result<(Vec<String>, Vec<[u8; 32]>), MfaError> {
    if count == 0 || count > 32 {
        return Err(MfaError::InvalidConfig);
    }
    let mut plaintext = Vec::with_capacity(count);
    let mut hashes = Vec::with_capacity(count);
    let alphabet_len = RECOVERY_ALPHABET.len();

    for _ in 0..count {
        let mut chars = String::with_capacity(14);
        let mut generated = 0usize;
        // Rejection sampling to avoid modulo bias over the 31-symbol alphabet.
        let limit = (256 / alphabet_len) * alphabet_len;
        let mut buf = [0u8; 32];
        while generated < 12 {
            getrandom::fill(&mut buf).map_err(|_| MfaError::InvalidConfig)?;
            for &byte in &buf {
                if usize::from(byte) < limit {
                    if generated > 0 && generated.is_multiple_of(4) {
                        chars.push('-');
                    }
                    chars.push(RECOVERY_ALPHABET[usize::from(byte) % alphabet_len] as char);
                    generated += 1;
                    if generated == 12 {
                        break;
                    }
                }
            }
        }
        let hash = hash_recovery_code(&chars);
        plaintext.push(chars);
        hashes.push(hash);
    }
    Ok((plaintext, hashes))
}

/// Verify `presented` against `stored_hashes` without early-exit timing leaks,
/// atomically consuming (removing) the matched hash on success.
pub fn verify_and_consume_recovery_code(
    stored_hashes: &mut Vec<[u8; 32]>,
    presented: &str,
) -> bool {
    let normalized = normalize_recovery_code(presented);
    if normalized.len() < 8 {
        return false;
    }
    let candidate = hash_recovery_code(&normalized);

    let mut matched_index: Option<usize> = None;
    for (idx, stored) in stored_hashes.iter().enumerate() {
        if bool::from(stored.ct_eq(&candidate)) && matched_index.is_none() {
            matched_index = Some(idx);
        }
    }

    if let Some(idx) = matched_index {
        stored_hashes.swap_remove(idx);
        true
    } else {
        false
    }
}

// ---------------------------------------------------------------------------
// 3. WebAuthn / FIDO2 Server Assertion Verification (ES256 & EdDSA)
// ---------------------------------------------------------------------------

/// Supported COSE signature algorithms for WebAuthn security keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum WebAuthnAlgorithm {
    /// COSE alg `-7`: ECDSA with P-256 and SHA-256 (uncompressed SEC1 65-byte public key, DER sig).
    Es256,
    /// COSE alg `-8`: Ed25519 (32-byte public key, 64-byte signature).
    EdDsa,
}

/// Registered FIDO2 / WebAuthn credential stored for a user account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCredential {
    pub credential_id: Vec<u8>,
    pub algorithm: WebAuthnAlgorithm,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

/// Client-submitted WebAuthn `navigator.credentials.get()` assertion payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

/// Single-use, TTL-bounded WebAuthn challenge entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredWebAuthnChallenge {
    pub user_id: Uuid,
    pub challenge: [u8; 32],
    pub expires_at: Instant,
}

/// Thread-safe, capacity-bounded, single-use WebAuthn challenge store.
#[derive(Clone, Default)]
pub struct WebAuthnChallengeStore {
    inner: Arc<Mutex<HashMap<Uuid, StoredWebAuthnChallenge>>>,
}

impl WebAuthnChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, StoredWebAuthnChallenge>> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Issue a fresh 32-byte CSPRNG challenge for `user_id` valid for `ttl`.
    pub fn issue(&self, user_id: Uuid, ttl: Duration) -> Result<(Uuid, [u8; 32]), MfaError> {
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| MfaError::InvalidConfig)?;
        let now = Instant::now();
        let challenge_id = Uuid::new_v4();

        let mut map = self.lock();
        map.retain(|_, entry| entry.expires_at > now);
        if map.len() >= MAX_PENDING_WEBAUTHN_CHALLENGES {
            // Evict earliest-expiring challenge to keep memory strictly bounded.
            if let Some(oldest_id) = map
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(k, _)| *k)
            {
                map.remove(&oldest_id);
            }
        }
        map.insert(
            challenge_id,
            StoredWebAuthnChallenge {
                user_id,
                challenge,
                expires_at: now + ttl,
            },
        );
        Ok((challenge_id, challenge))
    }

    /// Atomically consume a challenge if it exists, matches `expected_user_id`, and is unexpired.
    pub fn consume(
        &self,
        challenge_id: Uuid,
        expected_user_id: Uuid,
    ) -> Result<[u8; 32], MfaError> {
        let now = Instant::now();
        let mut map = self.lock();
        let Some(entry) = map.remove(&challenge_id) else {
            return Err(MfaError::InvalidChallenge);
        };
        if entry.expires_at <= now || entry.user_id != expected_user_id {
            return Err(MfaError::InvalidChallenge);
        }
        Ok(entry.challenge)
    }
}

/// Verify a WebAuthn FIDO2 assertion per W3C WebAuthn Level 2 §7.2:
///
/// 1. `clientDataJSON.type == "webauthn.get"`, exact `origin`, constant-time `challenge`.
/// 2. `authenticatorData.len() >= 37`, constant-time `rpIdHash == SHA-256(rp_id)`.
/// 3. `UP` flag (`0x01`) set, and `UV` flag (`0x04`) set if `require_user_verification`.
/// 4. Strict monotonic `signCount` progression whenever either stored or new count > 0.
/// 5. Cryptographic signature verification over `authenticatorData || SHA-256(clientDataJSON)`.
///
/// Returns the verified new `signCount` to persist on the credential.
pub fn verify_webauthn_assertion(
    expected_rp_id: &str,
    expected_origin: &str,
    expected_challenge: &[u8; 32],
    credential: &WebAuthnCredential,
    assertion: &WebAuthnAssertion,
    require_user_verification: bool,
) -> Result<u32, MfaError> {
    if assertion.credential_id != credential.credential_id {
        return Err(MfaError::InvalidCode);
    }

    // 1. Parse and verify clientDataJSON.
    let client_data: ClientDataJson =
        serde_json::from_slice(&assertion.client_data_json).map_err(|_| MfaError::InvalidCode)?;
    if client_data.kind != "webauthn.get" {
        return Err(MfaError::InvalidCode);
    }
    if client_data.origin != expected_origin {
        return Err(MfaError::OriginMismatch);
    }
    let expected_challenge_b64 = URL_SAFE_NO_PAD.encode(expected_challenge);
    if !bool::from(
        client_data
            .challenge
            .as_bytes()
            .ct_eq(expected_challenge_b64.as_bytes()),
    ) {
        return Err(MfaError::InvalidChallenge);
    }

    // 2. Validate authenticatorData structure and rpIdHash.
    if assertion.authenticator_data.len() < 37 {
        return Err(MfaError::InvalidCode);
    }
    let expected_rp_hash = Sha256::digest(expected_rp_id.as_bytes());
    let actual_rp_hash = &assertion.authenticator_data[0..32];
    if !bool::from(actual_rp_hash.ct_eq(expected_rp_hash.as_slice())) {
        return Err(MfaError::OriginMismatch);
    }

    // 3. Enforce UP (and optional UV) flags.
    let flags = assertion.authenticator_data[32];
    if (flags & 0x01) == 0 {
        return Err(MfaError::UserVerificationRequired);
    }
    if require_user_verification && (flags & 0x04) == 0 {
        return Err(MfaError::UserVerificationRequired);
    }

    // 4. Parse signCount and enforce anti-clone monotonic progression.
    let new_sign_count = u32::from_be_bytes([
        assertion.authenticator_data[33],
        assertion.authenticator_data[34],
        assertion.authenticator_data[35],
        assertion.authenticator_data[36],
    ]);
    if (credential.sign_count > 0 || new_sign_count > 0) && new_sign_count <= credential.sign_count
    {
        return Err(MfaError::SignCountRollback);
    }

    // 5. Verify signature over `authenticatorData || SHA-256(clientDataJSON)`.
    let client_data_hash = Sha256::digest(&assertion.client_data_json);
    let mut signed_data =
        Vec::with_capacity(assertion.authenticator_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&assertion.authenticator_data);
    signed_data.extend_from_slice(&client_data_hash);

    match credential.algorithm {
        WebAuthnAlgorithm::Es256 => {
            if credential.public_key.len() != 65 || credential.public_key[0] != 0x04 {
                return Err(MfaError::InvalidConfig);
            }
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &credential.public_key);
            verifier
                .verify(&signed_data, &assertion.signature)
                .map_err(|_| MfaError::InvalidSignature)?;
        }
        WebAuthnAlgorithm::EdDsa => {
            let pk_bytes: [u8; 32] = credential
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| MfaError::InvalidConfig)?;
            let vk =
                Ed25519VerifyingKey::from_bytes(&pk_bytes).map_err(|_| MfaError::InvalidConfig)?;
            let sig_bytes: [u8; 64] = assertion
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| MfaError::InvalidSignature)?;
            let sig = Ed25519Signature::from_bytes(&sig_bytes);
            vk.verify_strict(&signed_data, &sig)
                .map_err(|_| MfaError::InvalidSignature)?;
        }
    }

    Ok(new_sign_count)
}

// ---------------------------------------------------------------------------
// 4. Per-Account MFA State Store (used by OPAQUE login MFA step-up)
// ---------------------------------------------------------------------------

/// Configured MFA factors for a user account.
#[derive(Default)]
struct UserMfaState {
    totp_secret: Option<Zeroizing<Vec<u8>>>,
    totp_last_used_step: Option<u64>,
    recovery_code_hashes: Vec<[u8; 32]>,
    webauthn_credentials: Vec<WebAuthnCredential>,
}

/// Summary of active MFA methods for a user (safe to expose in MFA challenge response).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaMethodsSummary {
    pub totp: bool,
    pub webauthn: bool,
    pub recovery_codes_remaining: usize,
}

/// Thread-safe MFA factor registry integrating TOTP, recovery codes, and WebAuthn FIDO2
/// into the `pk-server` login pipeline.
#[derive(Clone)]
pub struct MfaService {
    rp_id: String,
    expected_origin: String,
    require_user_verification: bool,
    challenges: WebAuthnChallengeStore,
    users: Arc<Mutex<HashMap<Uuid, UserMfaState>>>,
}

impl MfaService {
    pub fn new(rp_id: impl Into<String>, expected_origin: impl Into<String>) -> Self {
        Self {
            rp_id: rp_id.into(),
            expected_origin: expected_origin.into(),
            require_user_verification: false,
            challenges: WebAuthnChallengeStore::new(),
            users: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_require_user_verification(mut self, required: bool) -> Self {
        self.require_user_verification = required;
        self
    }

    fn lock_users(&self) -> MutexGuard<'_, HashMap<Uuid, UserMfaState>> {
        match self.users.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn enroll_totp(
        &self,
        user_id: Uuid,
        secret: Vec<u8>,
        recovery_code_hashes: Vec<[u8; 32]>,
    ) -> Result<(), MfaError> {
        if secret.len() < 16 {
            return Err(MfaError::InvalidConfig);
        }
        let mut users = self.lock_users();
        let entry = users.entry(user_id).or_default();
        entry.totp_secret = Some(Zeroizing::new(secret));
        entry.totp_last_used_step = None;
        entry.recovery_code_hashes = recovery_code_hashes;
        Ok(())
    }

    pub fn enroll_webauthn(
        &self,
        user_id: Uuid,
        credential: WebAuthnCredential,
    ) -> Result<(), MfaError> {
        if credential.credential_id.is_empty() {
            return Err(MfaError::InvalidConfig);
        }
        let mut users = self.lock_users();
        let entry = users.entry(user_id).or_default();
        entry.webauthn_credentials.push(credential);
        Ok(())
    }

    /// Returns `Some(summary)` if the account has at least one MFA factor enabled.
    pub fn enrolled_methods(&self, user_id: Uuid) -> Option<MfaMethodsSummary> {
        let users = self.lock_users();
        let state = users.get(&user_id)?;
        let totp = state.totp_secret.is_some();
        let webauthn = !state.webauthn_credentials.is_empty();
        if !totp && !webauthn {
            return None;
        }
        Some(MfaMethodsSummary {
            totp,
            webauthn,
            recovery_codes_remaining: state.recovery_code_hashes.len(),
        })
    }

    pub fn issue_webauthn_challenge(&self, user_id: Uuid) -> Result<(Uuid, [u8; 32]), MfaError> {
        self.challenges
            .issue(user_id, DEFAULT_WEBAUTHN_CHALLENGE_TTL)
    }

    pub fn verify_totp(
        &self,
        user_id: Uuid,
        code: &str,
        now_unix_secs: u64,
    ) -> Result<(), MfaError> {
        let mut users = self.lock_users();
        let state = users.get_mut(&user_id).ok_or(MfaError::NotEnrolled)?;
        let secret = state.totp_secret.as_ref().ok_or(MfaError::NotEnrolled)?;
        let step = verify_totp_code(secret, code, now_unix_secs, state.totp_last_used_step)?;
        state.totp_last_used_step = Some(step);
        Ok(())
    }

    pub fn verify_recovery_code(&self, user_id: Uuid, code: &str) -> Result<(), MfaError> {
        let mut users = self.lock_users();
        let state = users.get_mut(&user_id).ok_or(MfaError::NotEnrolled)?;
        if verify_and_consume_recovery_code(&mut state.recovery_code_hashes, code) {
            Ok(())
        } else {
            Err(MfaError::InvalidCode)
        }
    }

    pub fn verify_webauthn(
        &self,
        user_id: Uuid,
        challenge_id: Uuid,
        assertion: &WebAuthnAssertion,
    ) -> Result<u32, MfaError> {
        let challenge = self.challenges.consume(challenge_id, user_id)?;
        let mut users = self.lock_users();
        let state = users.get_mut(&user_id).ok_or(MfaError::NotEnrolled)?;
        let cred = state
            .webauthn_credentials
            .iter_mut()
            .find(|c| c.credential_id == assertion.credential_id)
            .ok_or(MfaError::InvalidCode)?;

        let new_sign_count = verify_webauthn_assertion(
            &self.rp_id,
            &self.expected_origin,
            &challenge,
            cred,
            assertion,
            self.require_user_verification,
        )?;
        cred.sign_count = new_sign_count;
        Ok(new_sign_count)
    }
}
