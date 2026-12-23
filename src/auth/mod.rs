//! Authentication boundary: fail-closed Bearer token extraction, `TokenVerifier` trait,
//! hybrid `OPAQUE + ML-KEM-768` registration/login, Ed25519 access tokens, rotating refresh
//! tokens, and account-level MFA (TOTP, recovery codes, WebAuthn/FIDO2).

pub mod mfa;
pub mod opaque;
pub mod repo;
pub mod tokens;

use std::sync::Arc;

use axum::{
    extract::{FromRef, FromRequestParts},
    http::{header, request::Parts},
};
use thiserror::Error;
use uuid::Uuid;

use crate::error::ApiError;

/// Authenticated caller identity derived strictly from a verified short-lived access token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub auth_epoch: i64,
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing or malformed authorization header")]
    MissingToken,

    #[error("invalid or expired access token")]
    InvalidToken,
}

/// Pluggable access-token verification boundary (implemented by Ed25519/PASETO verifier).
#[async_trait::async_trait]
pub trait TokenVerifier: Send + Sync {
    async fn verify_access_token(&self, token: &str) -> Result<AuthenticatedPrincipal, AuthError>;
}

/// Fail-closed default verifier rejecting all tokens until real auth keys are configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectAllVerifier;

#[async_trait::async_trait]
impl TokenVerifier for RejectAllVerifier {
    async fn verify_access_token(&self, _token: &str) -> Result<AuthenticatedPrincipal, AuthError> {
        Err(AuthError::InvalidToken)
    }
}

/// Shared verifier handle stored in Axum state.
#[derive(Clone)]
pub struct AuthVerifier(pub Arc<dyn TokenVerifier>);

impl Default for AuthVerifier {
    fn default() -> Self {
        Self(Arc::new(RejectAllVerifier))
    }
}

impl AuthVerifier {
    pub fn new(verifier: Arc<dyn TokenVerifier>) -> Self {
        Self(verifier)
    }
}

/// Extract a raw Bearer token strictly from the `Authorization` header (never query strings).
pub fn extract_bearer_token(parts: &Parts) -> Result<&str, AuthError> {
    let header_value = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(AuthError::MissingToken)?;

    let token = header_value
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or(AuthError::MissingToken)?;

    Ok(token)
}

impl<S> FromRequestParts<S> for AuthenticatedPrincipal
where
    S: Send + Sync,
    AuthVerifier: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(parts).map_err(|_| ApiError::Unauthorized)?;
        let verifier = AuthVerifier::from_ref(state);
        verifier
            .0
            .verify_access_token(token)
            .await
            .map_err(|_| ApiError::Unauthorized)
    }
}
