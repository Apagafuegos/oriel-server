//! Short-lived Ed25519-signed access tokens (`<= 15 min` TTL), domain-separated
//! MFA challenge tokens, and opaque 256-bit rotating refresh token primitives.

use std::{fmt, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::{AuthError, AuthenticatedPrincipal, TokenVerifier},
    config::MAX_ACCESS_TOKEN_TTL_SECS,
};

/// Wire prefix for Ed25519-signed short-lived access tokens.
pub const ACCESS_TOKEN_PREFIX: &str = "v4.pk";

/// Wire prefix for short-lived MFA challenge tokens (strictly distinct from access tokens).
pub const MFA_CHALLENGE_PREFIX: &str = "v4.pkmfa";

/// Wire prefix for long-lived relay-only agent tokens (strictly restricted to
/// `/api/v1/relay/ticket` for `role=agent`; rejected by all vault/sync/account endpoints).
pub const RELAY_AGENT_TOKEN_PREFIX: &str = "v4.pkrelay";

/// Domain-separation prefix authenticated under the access-token Ed25519 signature.
const ACCESS_TOKEN_DOMAIN: &[u8] = b"pk-access-token-v1\0";

/// Domain-separation prefix authenticated under the MFA challenge Ed25519 signature.
const MFA_CHALLENGE_DOMAIN: &[u8] = b"pk-mfa-challenge-v1\0";

/// Domain-separation prefix authenticated under the relay-only agent token Ed25519 signature.
const RELAY_AGENT_TOKEN_DOMAIN: &[u8] = b"pk-relay-agent-v1\0";

/// Maximum lifetime of a relay-only agent token (90 days).
pub const RELAY_AGENT_TOKEN_TTL_SECS: i64 = 90 * 24 * 60 * 60;

/// Wire prefix and signing domain of a proof that the password was just entered.
const PASSWORD_PROOF_PREFIX: &str = "v4.pkproof";
const PASSWORD_PROOF_DOMAIN: &[u8] = b"pk-password-proof-v1\0";

/// How long a password proof allows changes to the account.
pub const PASSWORD_PROOF_TTL_SECS: i64 = 300;

/// Maximum lifetime of an MFA challenge token (5 minutes).
pub const MFA_CHALLENGE_TTL_SECS: i64 = 300;

/// Allowed clock skew for `iat` checks (60 seconds).
const MAX_CLOCK_SKEW_SECS: i64 = 60;

/// Raw entropy length of an opaque rotating refresh token (256 bits).
pub const REFRESH_TOKEN_ENTROPY_BYTES: usize = 32;

/// Claims carried inside a signed short-lived access token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub sub: Uuid,
    pub dev: Uuid,
    pub ep: i64,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
}

/// Claims carried inside a short-lived MFA challenge token returned after OPAQUE
/// login completes on an MFA-enabled account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaChallengeClaims {
    pub sub: Uuid,
    pub dev: Uuid,
    pub device_name: String,
    pub device_platform: String,
    pub ep: i64,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
}

/// Claims carried inside a signed relay-only agent token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAgentTokenClaims {
    pub sub: Uuid,
    pub dev: Uuid,
    pub ep: i64,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
}

/// Says that this device entered the account's password at `iat`.
#[derive(Serialize, Deserialize)]
struct PasswordProofClaims {
    sub: Uuid,
    dev: Uuid,
    ep: i64,
    iat: i64,
    exp: i64,
}

/// Stateless Ed25519 token authority issuing and verifying short-lived access tokens
/// (`<= 15 min`) and MFA challenge tokens.
#[derive(Clone)]
pub struct Ed25519TokenAuthority {
    seed: Zeroizing<[u8; 32]>,
    verifying_key: VerifyingKey,
    access_token_ttl: Duration,
}

impl fmt::Debug for Ed25519TokenAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519TokenAuthority")
            .field("seed", &"[REDACTED]")
            .field("access_token_ttl", &self.access_token_ttl)
            .finish()
    }
}

impl Ed25519TokenAuthority {
    /// Generate a fresh Ed25519 signing authority using OS CSPRNG.
    pub fn generate(access_token_ttl: Duration) -> Result<Self, AuthError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| AuthError::InvalidToken)?;
        Self::from_seed(*seed, access_token_ttl)
    }

    /// Construct an authority from a persisted 32-byte Ed25519 seed.
    ///
    /// Enforces `60s <= access_token_ttl <= 900s` (15 min spec ceiling).
    pub fn from_seed(seed: [u8; 32], access_token_ttl: Duration) -> Result<Self, AuthError> {
        let secs = access_token_ttl.as_secs();
        if !(60..=MAX_ACCESS_TOKEN_TTL_SECS).contains(&secs) {
            return Err(AuthError::InvalidToken);
        }
        let signing = SigningKey::from_bytes(&seed);
        let verifying_key = signing.verifying_key();
        Ok(Self {
            seed: Zeroizing::new(seed),
            verifying_key,
            access_token_ttl: Duration::from_secs(secs),
        })
    }

    pub const fn access_token_ttl(&self) -> Duration {
        self.access_token_ttl
    }

    pub const fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Issue a signed short-lived access token valid from `now_unix_secs`.
    pub fn issue_access_token(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        auth_epoch: i64,
        now_unix_secs: i64,
    ) -> Result<String, AuthError> {
        let ttl_secs =
            i64::try_from(self.access_token_ttl.as_secs()).map_err(|_| AuthError::InvalidToken)?;
        let claims = AccessTokenClaims {
            sub: user_id,
            dev: device_id,
            ep: auth_epoch,
            iat: now_unix_secs,
            exp: now_unix_secs.saturating_add(ttl_secs),
            jti: Uuid::new_v4(),
        };
        self.sign_envelope(ACCESS_TOKEN_PREFIX, ACCESS_TOKEN_DOMAIN, &claims)
    }

    /// Verify an access token at `now_unix_secs` using strict Ed25519 verification
    /// BEFORE deserializing JSON claims.
    pub fn verify_access_token_at(
        &self,
        token: &str,
        now_unix_secs: i64,
    ) -> Result<AuthenticatedPrincipal, AuthError> {
        let claims: AccessTokenClaims =
            self.verify_envelope(token, ACCESS_TOKEN_PREFIX, ACCESS_TOKEN_DOMAIN)?;

        let max_ttl =
            i64::try_from(MAX_ACCESS_TOKEN_TTL_SECS).map_err(|_| AuthError::InvalidToken)?;
        if claims.exp <= claims.iat || claims.exp.saturating_sub(claims.iat) > max_ttl {
            return Err(AuthError::InvalidToken);
        }
        if claims.iat > now_unix_secs.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(AuthError::InvalidToken);
        }
        if now_unix_secs >= claims.exp {
            return Err(AuthError::InvalidToken);
        }

        Ok(AuthenticatedPrincipal {
            user_id: claims.sub,
            device_id: claims.dev,
            auth_epoch: claims.ep,
        })
    }

    /// Issue a short-lived MFA challenge token (5 min TTL) bound to a distinct domain.
    pub fn issue_mfa_challenge(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        device_name: String,
        device_platform: String,
        auth_epoch: i64,
        now_unix_secs: i64,
    ) -> Result<String, AuthError> {
        let claims = MfaChallengeClaims {
            sub: user_id,
            dev: device_id,
            device_name,
            device_platform,
            ep: auth_epoch,
            iat: now_unix_secs,
            exp: now_unix_secs.saturating_add(MFA_CHALLENGE_TTL_SECS),
            jti: Uuid::new_v4(),
        };
        self.sign_envelope(MFA_CHALLENGE_PREFIX, MFA_CHALLENGE_DOMAIN, &claims)
    }

    /// Verify an MFA challenge token at `now_unix_secs`.
    pub fn verify_mfa_challenge_at(
        &self,
        token: &str,
        now_unix_secs: i64,
    ) -> Result<MfaChallengeClaims, AuthError> {
        let claims: MfaChallengeClaims =
            self.verify_envelope(token, MFA_CHALLENGE_PREFIX, MFA_CHALLENGE_DOMAIN)?;

        if claims.exp <= claims.iat
            || claims.exp.saturating_sub(claims.iat) > MFA_CHALLENGE_TTL_SECS
        {
            return Err(AuthError::InvalidToken);
        }
        if claims.iat > now_unix_secs.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(AuthError::InvalidToken);
        }
        if now_unix_secs >= claims.exp {
            return Err(AuthError::InvalidToken);
        }

        Ok(claims)
    }

    /// Proof that `principal` has just entered the password.
    pub fn issue_password_proof(
        &self,
        principal: &AuthenticatedPrincipal,
        now_unix_secs: i64,
    ) -> Result<String, AuthError> {
        let claims = PasswordProofClaims {
            sub: principal.user_id,
            dev: principal.device_id,
            ep: principal.auth_epoch,
            iat: now_unix_secs,
            exp: now_unix_secs.saturating_add(PASSWORD_PROOF_TTL_SECS),
        };
        self.sign_envelope(PASSWORD_PROOF_PREFIX, PASSWORD_PROOF_DOMAIN, &claims)
    }

    /// Accepts a proof only from the session that earned it.
    pub fn verify_password_proof(
        &self,
        proof: &str,
        principal: &AuthenticatedPrincipal,
        now_unix_secs: i64,
    ) -> Result<(), AuthError> {
        let claims: PasswordProofClaims =
            self.verify_envelope(proof, PASSWORD_PROOF_PREFIX, PASSWORD_PROOF_DOMAIN)?;
        let same = claims.sub == principal.user_id
            && claims.dev == principal.device_id
            && claims.ep == principal.auth_epoch;
        let valid = claims.iat <= now_unix_secs.saturating_add(MAX_CLOCK_SKEW_SECS)
            && now_unix_secs < claims.exp;
        (same && valid).then_some(()).ok_or(AuthError::InvalidToken)
    }

    /// Issue a domain-separated relay-only token allowing a paired agent to mint
    /// single-use `role=agent` relay WebSocket tickets without holding an account access token.
    pub fn issue_relay_agent_token(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        auth_epoch: i64,
        now_unix_secs: i64,
    ) -> Result<String, AuthError> {
        let claims = RelayAgentTokenClaims {
            sub: user_id,
            dev: device_id,
            ep: auth_epoch,
            iat: now_unix_secs,
            exp: now_unix_secs.saturating_add(RELAY_AGENT_TOKEN_TTL_SECS),
            jti: Uuid::new_v4(),
        };
        self.sign_envelope(RELAY_AGENT_TOKEN_PREFIX, RELAY_AGENT_TOKEN_DOMAIN, &claims)
    }

    /// Verify a relay-only agent token at `now_unix_secs` using strict Ed25519 verification
    /// under `RELAY_AGENT_TOKEN_DOMAIN`. Never accepts access tokens or MFA tokens.
    pub fn verify_relay_agent_token_at(
        &self,
        token: &str,
        now_unix_secs: i64,
    ) -> Result<AuthenticatedPrincipal, AuthError> {
        let claims: RelayAgentTokenClaims =
            self.verify_envelope(token, RELAY_AGENT_TOKEN_PREFIX, RELAY_AGENT_TOKEN_DOMAIN)?;

        if claims.exp <= claims.iat
            || claims.exp.saturating_sub(claims.iat) > RELAY_AGENT_TOKEN_TTL_SECS
        {
            return Err(AuthError::InvalidToken);
        }
        if claims.iat > now_unix_secs.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(AuthError::InvalidToken);
        }
        if now_unix_secs >= claims.exp {
            return Err(AuthError::InvalidToken);
        }

        Ok(AuthenticatedPrincipal {
            user_id: claims.sub,
            device_id: claims.dev,
            auth_epoch: claims.ep,
        })
    }

    fn sign_envelope<T: Serialize>(
        &self,
        prefix: &str,
        domain: &[u8],
        claims: &T,
    ) -> Result<String, AuthError> {
        let payload = serde_json::to_vec(claims).map_err(|_| AuthError::InvalidToken)?;
        let signing_input = build_signing_input(domain, &payload);
        let signing_key = SigningKey::from_bytes(&self.seed);
        let sig = signing_key.sign(&signing_input);
        Ok(format!(
            "{prefix}.{}.{}",
            URL_SAFE_NO_PAD.encode(&payload),
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        ))
    }

    fn verify_envelope<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        expected_prefix: &str,
        domain: &[u8],
    ) -> Result<T, AuthError> {
        let rest = token
            .strip_prefix(expected_prefix)
            .and_then(|s| s.strip_prefix('.'))
            .ok_or(AuthError::InvalidToken)?;

        let (payload_b64, sig_b64) = rest.split_once('.').ok_or(AuthError::InvalidToken)?;
        if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
            return Err(AuthError::InvalidToken);
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| AuthError::InvalidToken)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| AuthError::InvalidToken)?;
        let signature = Signature::from_bytes(&sig_arr);

        let payload = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| AuthError::InvalidToken)?;

        let signing_input = build_signing_input(domain, &payload);
        self.verifying_key
            .verify_strict(&signing_input, &signature)
            .map_err(|_| AuthError::InvalidToken)?;

        serde_json::from_slice(&payload).map_err(|_| AuthError::InvalidToken)
    }
}

fn build_signing_input(domain: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(domain.len() + 4 + payload.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

#[async_trait::async_trait]
impl TokenVerifier for Ed25519TokenAuthority {
    async fn verify_access_token(&self, token: &str) -> Result<AuthenticatedPrincipal, AuthError> {
        let now_secs = chrono::Utc::now().timestamp();
        self.verify_access_token_at(token, now_secs)
    }
}

/// Generate a fresh 256-bit opaque rotating refresh token and its SHA-256 hash.
///
/// The raw token string is returned to the client once; ONLY the SHA-256 hash
/// is persisted in `refresh_tokens.token_hash`.
pub fn generate_refresh_token() -> Result<(String, [u8; 32]), AuthError> {
    let mut entropy = Zeroizing::new([0u8; REFRESH_TOKEN_ENTROPY_BYTES]);
    getrandom::fill(&mut *entropy).map_err(|_| AuthError::InvalidToken)?;
    let raw = URL_SAFE_NO_PAD.encode(*entropy);
    let hash = hash_refresh_token(&raw)?;
    Ok((raw, hash))
}

/// Compute the SHA-256 digest of a presented opaque refresh token.
pub fn hash_refresh_token(raw: &str) -> Result<[u8; 32], AuthError> {
    if raw.len() < 32 || raw.len() > 256 {
        return Err(AuthError::InvalidToken);
    }
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}
