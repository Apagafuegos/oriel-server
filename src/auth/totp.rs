//! One-time codes of two-step sign-in: the stored secret, its text form for
//! authenticator apps, and checking a code against the account.

use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::{
        mfa::{MfaError, TOTP_DIGITS, TOTP_PERIOD_SECS, hash_recovery_code, verify_totp_code},
        repo::AuthSessionRepository,
    },
    error::ApiError,
};

pub const TOTP_SECRET_BYTES: usize = 20;
pub const RECOVERY_CODES: usize = 10;

const NONCE_BYTES: usize = 12;
const AAD_DOMAIN: &[u8] = b"pk-mfa-totp-v1\0";
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encrypts the TOTP secrets in the database. It lives in the data folder, so
/// that a copy of the database alone does not give away the second step.
#[derive(Clone)]
pub struct MfaKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for MfaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MfaKey([REDACTED])")
    }
}

impl MfaKey {
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }

    fn cipher(&self) -> Result<RandomizedNonceKey, MfaError> {
        RandomizedNonceKey::new(&AES_256_GCM, &*self.0).map_err(|_| MfaError::InvalidConfig)
    }

    /// `nonce || ciphertext || tag`, readable for `user_id` only.
    pub fn seal(&self, user_id: Uuid, secret: &[u8]) -> Result<Vec<u8>, MfaError> {
        let mut data = secret.to_vec();
        let nonce = self
            .cipher()?
            .seal_in_place_append_tag(Aad::from(aad(user_id)), &mut data)
            .map_err(|_| MfaError::InvalidConfig)?;
        let mut sealed = nonce.as_ref().to_vec();
        sealed.append(&mut data);
        Ok(sealed)
    }

    pub fn open(&self, user_id: Uuid, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, MfaError> {
        let (nonce, data) = sealed
            .split_at_checked(NONCE_BYTES)
            .ok_or(MfaError::InvalidConfig)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| MfaError::InvalidConfig)?;
        let mut data = Zeroizing::new(data.to_vec());
        let length = self
            .cipher()?
            .open_in_place(nonce, Aad::from(aad(user_id)), &mut data)
            .map_err(|_| MfaError::InvalidConfig)?
            .len();
        data.truncate(length);
        Ok(data)
    }
}

fn aad(user_id: Uuid) -> Vec<u8> {
    [AAD_DOMAIN, user_id.as_bytes()].concat()
}

/// RFC 4648 base32 without padding, as authenticator apps take it.
pub fn encode_secret(secret: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(secret.len().div_ceil(5) * 8));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in secret {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(BASE32[(buffer >> bits) as usize & 31]));
        }
    }
    if bits > 0 {
        text.push(char::from(BASE32[(buffer << (5 - bits)) as usize & 31]));
    }
    text
}

/// Reads [`encode_secret`] back. Only secrets of our own length count.
pub fn decode_secret(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut secret = Zeroizing::new(Vec::with_capacity(TOTP_SECRET_BYTES));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for symbol in text.bytes() {
        let value = BASE32.iter().position(|known| *known == symbol)?;
        buffer = (buffer << 5) | u32::try_from(value).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            secret.push((buffer >> bits) as u8);
        }
    }
    (secret.len() == TOTP_SECRET_BYTES).then_some(secret)
}

/// The address behind the QR code.
pub fn otpauth_uri(email: &str, secret: &str) -> Zeroizing<String> {
    let label: String = url::form_urlencoded::byte_serialize(email.as_bytes()).collect::<String>();
    // `+` is a space only in forms.
    let label = label.replace('+', "%20");
    Zeroizing::new(format!(
        "otpauth://totp/Password%20Keeper:{label}?secret={secret}&issuer=Password%20Keeper\
         &algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    ))
}

/// Checks a code of an authenticator app and uses it up.
pub async fn use_totp_code(
    sessions: &dyn AuthSessionRepository,
    key: Option<&MfaKey>,
    user_id: Uuid,
    code: &str,
    now_unix_secs: i64,
) -> Result<bool, ApiError> {
    let Some(totp) = sessions
        .totp_state(user_id)
        .await
        .map_err(|_| ApiError::Internal)?
    else {
        return Ok(false);
    };
    let secret = key
        .ok_or(ApiError::Internal)?
        .open(user_id, &totp.sealed_secret)
        .map_err(|_| ApiError::Internal)?;
    let now = u64::try_from(now_unix_secs).map_err(|_| ApiError::Internal)?;
    let last = totp.last_step.and_then(|step| u64::try_from(step).ok());
    let Ok(step) = verify_totp_code(&secret, code, now, last) else {
        return Ok(false);
    };
    let step = i64::try_from(step).map_err(|_| ApiError::Internal)?;
    // The database decides, so two requests cannot both use one code.
    sessions
        .use_totp_step(user_id, step)
        .await
        .map_err(|_| ApiError::Internal)
}

pub async fn use_recovery_code(
    sessions: &dyn AuthSessionRepository,
    user_id: Uuid,
    code: &str,
) -> Result<bool, ApiError> {
    sessions
        .use_recovery_code(user_id, &hash_recovery_code(code))
        .await
        .map_err(|_| ApiError::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_open_only_for_their_account_and_key() -> Result<(), MfaError> {
        let (user, other) = (Uuid::new_v4(), Uuid::new_v4());
        let key = MfaKey::from_bytes([7; 32]);
        let sealed = key.seal(user, b"twenty secret bytes!")?;
        assert_eq!(key.open(user, &sealed)?.as_slice(), b"twenty secret bytes!");
        assert!(!sealed.windows(6).any(|part| part == b"secret"));
        assert!(key.open(other, &sealed).is_err());
        assert!(MfaKey::from_bytes([8; 32]).open(user, &sealed).is_err());
        assert!(key.open(user, &sealed[..8]).is_err());
        assert_ne!(sealed, key.seal(user, b"twenty secret bytes!")?);
        Ok(())
    }

    #[test]
    fn base32_reads_back() {
        // RFC 6238's test secret in its usual form.
        let text = encode_secret(b"12345678901234567890");
        assert_eq!(text.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        let secret = decode_secret(&text);
        assert_eq!(
            secret.as_deref().map(Vec::as_slice),
            Some(b"12345678901234567890".as_slice())
        );
        assert_eq!(encode_secret(b"foobar").as_str(), "MZXW6YTBOI");
        for wrong in ["", "GEZDGNBV", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ1"] {
            assert!(decode_secret(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn the_address_escapes_the_email() {
        let uri = otpauth_uri("a b+c@example.test", "GEZD");
        assert!(
            uri.starts_with(
                "otpauth://totp/Password%20Keeper:a%20b%2Bc%40example.test?secret=GEZD&"
            )
        );
    }
}
