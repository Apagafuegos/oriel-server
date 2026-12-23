//! Verification tests for Account MFA: RFC 6238 TOTP (with ±1 skew & replay defense),
//! single-use backup recovery codes, and WebAuthn/FIDO2 server assertion verification
//! (`ES256` P-256 and `EdDSA` Ed25519) (Task 2.2a).

use std::time::Duration;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use pk_server::auth::mfa::{
    MfaError, MfaService, TOTP_PERIOD_SECS, WebAuthnAlgorithm, WebAuthnAssertion,
    WebAuthnChallengeStore, WebAuthnCredential, compute_totp_code, format_totp_code,
    generate_recovery_codes, generate_totp_secret, verify_and_consume_recovery_code,
    verify_totp_code, verify_webauthn_assertion,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn code_str(secret: &[u8], step: u64) -> TestResult<String> {
    let bytes = format_totp_code(compute_totp_code(secret, step)?);
    Ok(String::from_utf8(bytes.to_vec())?)
}

#[test]
fn totp_rfc6238_vector_skew_and_anti_replay() -> TestResult {
    // RFC 6238 Appendix B SHA-1 test secret ("12345678901234567890").
    // At T = 59 s (step = 1), 8-digit value is 94287082 -> 6-digit truncation is 287082.
    let rfc_secret = b"12345678901234567890";
    assert_eq!(
        compute_totp_code(rfc_secret, 59 / TOTP_PERIOD_SECS)?,
        287_082
    );

    let secret = generate_totp_secret()?;
    let now_secs: u64 = 1_750_000_020;
    let step = now_secs / TOTP_PERIOD_SECS;

    // 1. Current step succeeds and returns matched step.
    let cur_code = code_str(&*secret, step)?;
    let accepted = verify_totp_code(&*secret, &cur_code, now_secs, None)?;
    assert_eq!(accepted, step);

    // 2. Replaying the same step is rejected with ReplayDetected.
    assert_eq!(
        verify_totp_code(&*secret, &cur_code, now_secs, Some(accepted)),
        Err(MfaError::ReplayDetected)
    );

    // 3. Previous step (-1 skew) works when last_used_step is None, but is rejected
    //    once a newer step has already been accepted.
    let prev_code = code_str(&*secret, step - 1)?;
    assert_eq!(
        verify_totp_code(&*secret, &prev_code, now_secs, None)?,
        step - 1
    );
    assert_eq!(
        verify_totp_code(&*secret, &prev_code, now_secs, Some(step)),
        Err(MfaError::ReplayDetected)
    );

    // 4. Next step (+1 skew) succeeds even after `step` was used.
    let next_code = code_str(&*secret, step + 1)?;
    assert_eq!(
        verify_totp_code(&*secret, &next_code, now_secs, Some(step))?,
        step + 1
    );

    // 5. Out-of-window (±2 steps) and malformed codes fail.
    let too_old = code_str(&*secret, step - 2)?;
    assert_eq!(
        verify_totp_code(&*secret, &too_old, now_secs, None),
        Err(MfaError::InvalidCode)
    );
    assert_eq!(
        verify_totp_code(&*secret, "12345", now_secs, None),
        Err(MfaError::InvalidCode)
    );
    assert_eq!(
        verify_totp_code(&*secret, "12345a", now_secs, None),
        Err(MfaError::InvalidCode)
    );

    Ok(())
}

#[test]
fn recovery_codes_are_single_use_and_normalization_tolerant() -> TestResult {
    let (codes, mut hashes) = generate_recovery_codes(10)?;
    assert_eq!(codes.len(), 10);
    assert_eq!(hashes.len(), 10);

    // Verify formatting (`XXXX-XXXX-XXXX`).
    for code in &codes {
        assert_eq!(code.len(), 14);
        assert_eq!(code.as_bytes()[4], b'-');
        assert_eq!(code.as_bytes()[9], b'-');
    }

    // Consume first code with lowercase and stripped dashes.
    let mangled = codes[0].to_ascii_lowercase().replace('-', " ");
    assert!(verify_and_consume_recovery_code(&mut hashes, &mangled));
    assert_eq!(hashes.len(), 9);

    // Second use of the exact same code MUST fail!
    assert!(!verify_and_consume_recovery_code(&mut hashes, &codes[0]));
    assert_eq!(hashes.len(), 9);

    // Random garbage fails without consuming remaining codes.
    assert!(!verify_and_consume_recovery_code(
        &mut hashes,
        "ZZZZ-ZZZZ-ZZZZ"
    ));
    assert_eq!(hashes.len(), 9);

    Ok(())
}

fn build_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn build_client_data(origin: &str, challenge: &[u8; 32]) -> Vec<u8> {
    serde_json::json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "origin": origin,
    })
    .to_string()
    .into_bytes()
}

#[test]
fn webauthn_es256_assertion_verification_and_security_invariants() -> TestResult {
    let rp_id = "vault.example.test";
    let origin = "https://vault.example.test";

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)?;
    let keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())?;
    let pub_key = keypair.public_key().as_ref().to_vec();
    assert_eq!(pub_key.len(), 65);
    assert_eq!(pub_key[0], 0x04);

    let mut cred = WebAuthnCredential {
        credential_id: b"cred-es256-1".to_vec(),
        algorithm: WebAuthnAlgorithm::Es256,
        public_key: pub_key,
        sign_count: 10,
    };

    let store = WebAuthnChallengeStore::new();
    let user_id = Uuid::new_v4();
    let (cid, challenge) = store.issue(user_id, Duration::from_secs(60))?;
    let consumed = store.consume(cid, user_id)?;
    assert_eq!(consumed, challenge);
    // Single-use challenge cannot be consumed twice.
    assert_eq!(store.consume(cid, user_id), Err(MfaError::InvalidChallenge));

    let make_signed_assertion = |rp: &str,
                                 orig: &str,
                                 ch: &[u8; 32],
                                 flags: u8,
                                 count: u32|
     -> TestResult<WebAuthnAssertion> {
        let auth_data = build_auth_data(rp, flags, count);
        let client_data_json = build_client_data(orig, ch);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data_json));
        let sig = keypair.sign(&rng, &signed)?;
        Ok(WebAuthnAssertion {
            credential_id: cred.credential_id.clone(),
            authenticator_data: auth_data,
            client_data_json,
            signature: sig.as_ref().to_vec(),
        })
    };

    // 1. Valid assertion with UP+UV and signCount 11 succeeds.
    let valid = make_signed_assertion(rp_id, origin, &challenge, 0x05, 11)?;
    let next_count = verify_webauthn_assertion(rp_id, origin, &challenge, &cred, &valid, true)?;
    assert_eq!(next_count, 11);
    cred.sign_count = next_count;

    // 2. Clone detection: replaying signCount 11 (not strictly greater) fails!
    let rollback = make_signed_assertion(rp_id, origin, &challenge, 0x05, 11)?;
    assert_eq!(
        verify_webauthn_assertion(rp_id, origin, &challenge, &cred, &rollback, true),
        Err(MfaError::SignCountRollback)
    );

    // 3. Wrong origin fails with OriginMismatch.
    let bad_origin = make_signed_assertion(rp_id, "https://phishing.test", &challenge, 0x05, 12)?;
    assert_eq!(
        verify_webauthn_assertion(rp_id, origin, &challenge, &cred, &bad_origin, true),
        Err(MfaError::OriginMismatch)
    );

    // 4. Wrong rpIdHash fails with OriginMismatch.
    let bad_rp = make_signed_assertion("other.test", origin, &challenge, 0x05, 12)?;
    assert_eq!(
        verify_webauthn_assertion(rp_id, origin, &challenge, &cred, &bad_rp, true),
        Err(MfaError::OriginMismatch)
    );

    // 5. Missing UP flag fails; missing UV fails when require_user_verification = true.
    let no_up = make_signed_assertion(rp_id, origin, &challenge, 0x00, 12)?;
    assert_eq!(
        verify_webauthn_assertion(rp_id, origin, &challenge, &cred, &no_up, false),
        Err(MfaError::UserVerificationRequired)
    );
    let up_only = make_signed_assertion(rp_id, origin, &challenge, 0x01, 12)?;
    assert_eq!(
        verify_webauthn_assertion(rp_id, origin, &challenge, &cred, &up_only, true),
        Err(MfaError::UserVerificationRequired)
    );

    // 6. Tampered signature fails with InvalidSignature.
    let mut tampered = make_signed_assertion(rp_id, origin, &challenge, 0x05, 12)?;
    if let Some(last) = tampered.signature.last_mut() {
        *last ^= 0xff;
    }
    assert_eq!(
        verify_webauthn_assertion(rp_id, origin, &challenge, &cred, &tampered, true),
        Err(MfaError::InvalidSignature)
    );

    Ok(())
}

#[test]
fn webauthn_eddsa_service_end_to_end() -> TestResult {
    let rp_id = "vault.example.test";
    let origin = "https://vault.example.test";
    let svc = MfaService::new(rp_id, origin).with_require_user_verification(true);
    let user_id = Uuid::new_v4();

    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    let sk = Ed25519SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();

    svc.enroll_webauthn(
        user_id,
        WebAuthnCredential {
            credential_id: b"cred-ed25519-1".to_vec(),
            algorithm: WebAuthnAlgorithm::EdDsa,
            public_key: vk.to_bytes().to_vec(),
            sign_count: 0,
        },
    )?;

    let (challenge_id, challenge) = svc.issue_webauthn_challenge(user_id)?;
    let auth_data = build_auth_data(rp_id, 0x05, 1);
    let client_data_json = build_client_data(origin, &challenge);
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data_json));
    let sig = sk.sign(&signed);

    let assertion = WebAuthnAssertion {
        credential_id: b"cred-ed25519-1".to_vec(),
        authenticator_data: auth_data,
        client_data_json,
        signature: sig.to_bytes().to_vec(),
    };

    let count = svc.verify_webauthn(user_id, challenge_id, &assertion)?;
    assert_eq!(count, 1);

    // Reusing the same challenge_id fails immediately.
    assert_eq!(
        svc.verify_webauthn(user_id, challenge_id, &assertion),
        Err(MfaError::InvalidChallenge)
    );

    Ok(())
}
