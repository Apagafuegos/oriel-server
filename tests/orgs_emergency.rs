//! Integration tests for Organizations, hybrid-signed X-Wing Collection sharing,
//! RBAC enforcement, and the Emergency Access wait-period state machine (Task 4.1).

use oriel_crypto::{ED25519_PUBLIC_KEY_LEN, HYBRID_SIG_SUITE_V1, HybridSigningKey, XWingSecretKey};
use oriel_server::{
    db::{SqliteRepo, UserRecord, VaultRepository, connect_sqlite},
    orgs::{
        COLLECTION_MEMBER_SIG_CONTEXT, CollectionMemberGrant, CollectionRole,
        CreateCollectionRequest, EmergencyAccessStatus, MS_PER_HOUR, OrgError, OrgRepository,
        SqliteOrgRepo, canonical_collection_member_message,
    },
};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW_MS: i64 = 1_750_000_000_000;

struct TestUser {
    id: Uuid,
    signing_key: HybridSigningKey,
    xwing_sk: XWingSecretKey,
}

async fn create_test_user(
    repo: &SqliteRepo,
    label: &str,
) -> Result<TestUser, Box<dyn std::error::Error>> {
    let id = Uuid::new_v4();
    let signing_key = HybridSigningKey::generate()?;
    let vk_bytes = signing_key.verifying_key().to_bytes();
    assert_eq!(vk_bytes[0], HYBRID_SIG_SUITE_V1);
    let ed_pk = vk_bytes[1..1 + ED25519_PUBLIC_KEY_LEN].to_vec();
    let mldsa_pk = vk_bytes[1 + ED25519_PUBLIC_KEY_LEN..].to_vec();

    let xwing_sk = XWingSecretKey::generate()?;
    let xwing_pk = xwing_sk.public_key().to_bytes();

    repo.create_user(&UserRecord {
        id,
        email: format!("{label}-{id}@example.test"),
        opaque_record: vec![1, 2, 3],
        kdf_params_json: "{}".to_owned(),
        account_wrap: vec![4, 5, 6],
        public_xwing: xwing_pk,
        public_ed25519: ed_pk,
        public_mldsa65: mldsa_pk,
        auth_epoch: 1,
        wrapped_keypair: None,
        mfa_totp_encrypted: None,
        quota_bytes: 1_073_741_824,
        created_at: NOW_MS,
        updated_at: NOW_MS,
    })
    .await?;

    Ok(TestUser {
        id,
        signing_key,
        xwing_sk,
    })
}

fn wrap_key_to_recipient(recipient: &TestUser) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (ct, _ss) = recipient.xwing_sk.public_key().encapsulate()?;
    let mut wrapped = ct.to_bytes();
    wrapped.extend_from_slice(&[0xAA; 48]); // simulated AEAD-wrapped 32B collection key
    Ok(wrapped)
}

#[tokio::test]
async fn orgs_collection_hybrid_signed_sharing_and_rbac_enforcement() -> TestResult {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite://{}", dir.path().join("orgs.db").display());
    let pool = connect_sqlite(&url).await?;
    let vault_repo = SqliteRepo::new(pool.clone());
    let org_repo = SqliteOrgRepo::new(pool.clone());

    let admin = create_test_user(&vault_repo, "admin").await?;
    let reader = create_test_user(&vault_repo, "reader").await?;
    let writer = create_test_user(&vault_repo, "writer").await?;
    let outsider = create_test_user(&vault_repo, "outsider").await?;

    let org_id = Uuid::new_v4();
    let org = org_repo
        .create_organization(org_id, admin.id, b"enc-org-name".to_vec(), NOW_MS)
        .await?;
    assert_eq!(org.owner_id, admin.id);

    // Create collection signed by admin with hybrid Ed25519 + ML-DSA-65 signature.
    let col_id = Uuid::new_v4();
    let admin_wrapped = wrap_key_to_recipient(&admin)?;
    let admin_msg = canonical_collection_member_message(
        col_id,
        admin.id,
        CollectionRole::Admin,
        &admin_wrapped,
    );
    let admin_sig = admin
        .signing_key
        .sign(COLLECTION_MEMBER_SIG_CONTEXT, &admin_msg)?
        .to_bytes();

    org_repo
        .create_collection(&CreateCollectionRequest {
            id: col_id,
            organization_id: org_id,
            creator_id: admin.id,
            name_envelope: b"enc-col-name".to_vec(),
            creator_wrapped_key: admin_wrapped,
            creator_signature: admin_sig,
            now_ms: NOW_MS,
        })
        .await?;

    // Add reader with genuine hybrid signature + X-Wing wrapped key.
    let reader_wrapped = wrap_key_to_recipient(&reader)?;
    let reader_msg = canonical_collection_member_message(
        col_id,
        reader.id,
        CollectionRole::Read,
        &reader_wrapped,
    );
    let reader_sig = admin
        .signing_key
        .sign(COLLECTION_MEMBER_SIG_CONTEXT, &reader_msg)?
        .to_bytes();

    let reader_grant = CollectionMemberGrant {
        collection_id: col_id,
        user_id: reader.id,
        role: CollectionRole::Read,
        wrapped_collection_key: reader_wrapped.clone(),
        admin_signature: reader_sig.clone(),
        invited_by: admin.id,
        created_at: NOW_MS + 10,
    };
    org_repo.add_collection_member(&reader_grant).await?;

    let stored = org_repo
        .get_collection_member(col_id, reader.id)
        .await?
        .ok_or("reader member should exist")?;
    assert_eq!(stored.role, CollectionRole::Read);
    assert_eq!(stored.wrapped_collection_key, reader_wrapped);

    // Tampering with either Ed25519 (byte 5) or ML-DSA-65 (last byte) MUST be rejected!
    let mut bad_ed = reader_grant.clone();
    bad_ed.user_id = writer.id;
    let writer_wrapped = wrap_key_to_recipient(&writer)?;
    let writer_msg = canonical_collection_member_message(
        col_id,
        writer.id,
        CollectionRole::Write,
        &writer_wrapped,
    );
    let mut writer_sig = admin
        .signing_key
        .sign(COLLECTION_MEMBER_SIG_CONTEXT, &writer_msg)?
        .to_bytes();

    // Flip 1 bit in Ed25519 signature half -> rejected
    writer_sig[10] ^= 0x01;
    let forged_ed = CollectionMemberGrant {
        collection_id: col_id,
        user_id: writer.id,
        role: CollectionRole::Write,
        wrapped_collection_key: writer_wrapped.clone(),
        admin_signature: writer_sig.clone(),
        invited_by: admin.id,
        created_at: NOW_MS + 20,
    };
    assert!(matches!(
        org_repo.add_collection_member(&forged_ed).await,
        Err(OrgError::InvalidSignature)
    ));

    // Restore Ed25519, flip 1 bit in ML-DSA-65 signature half -> rejected
    writer_sig[10] ^= 0x01;
    let last_idx = writer_sig.len() - 1;
    writer_sig[last_idx] ^= 0x80;
    let forged_mldsa = CollectionMemberGrant {
        admin_signature: writer_sig.clone(),
        ..forged_ed.clone()
    };
    assert!(matches!(
        org_repo.add_collection_member(&forged_mldsa).await,
        Err(OrgError::InvalidSignature)
    ));

    // Restore ML-DSA-65 -> succeeds
    writer_sig[last_idx] ^= 0x80;
    let valid_writer = CollectionMemberGrant {
        admin_signature: writer_sig,
        ..forged_ed
    };
    org_repo.add_collection_member(&valid_writer).await?;

    // RBAC checks
    assert_eq!(
        org_repo
            .authorize_collection_access(reader.id, col_id, CollectionRole::Read)
            .await?,
        CollectionRole::Read
    );
    assert!(matches!(
        org_repo
            .authorize_collection_access(reader.id, col_id, CollectionRole::Write)
            .await,
        Err(OrgError::Forbidden)
    ));
    assert_eq!(
        org_repo
            .authorize_collection_access(writer.id, col_id, CollectionRole::Write)
            .await?,
        CollectionRole::Write
    );
    assert!(matches!(
        org_repo
            .authorize_collection_access(writer.id, col_id, CollectionRole::Admin)
            .await,
        Err(OrgError::Forbidden)
    ));
    assert!(matches!(
        org_repo
            .authorize_collection_access(outsider.id, col_id, CollectionRole::Read)
            .await,
        Err(OrgError::Forbidden)
    ));

    // Non-admin (writer) attempting to invite outsider is blocked by RBAC.
    let outsider_wrapped = wrap_key_to_recipient(&outsider)?;
    let outsider_msg = canonical_collection_member_message(
        col_id,
        outsider.id,
        CollectionRole::Read,
        &outsider_wrapped,
    );
    let outsider_sig = writer
        .signing_key
        .sign(COLLECTION_MEMBER_SIG_CONTEXT, &outsider_msg)?
        .to_bytes();
    assert!(matches!(
        org_repo
            .add_collection_member(&CollectionMemberGrant {
                collection_id: col_id,
                user_id: outsider.id,
                role: CollectionRole::Read,
                wrapped_collection_key: outsider_wrapped,
                admin_signature: outsider_sig,
                invited_by: writer.id,
                created_at: NOW_MS + 30,
            })
            .await,
        Err(OrgError::Forbidden)
    ));

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn emergency_access_wait_period_timeout_and_grantor_rejection() -> TestResult {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite://{}", dir.path().join("emergency.db").display());
    let pool = connect_sqlite(&url).await?;
    let vault_repo = SqliteRepo::new(pool.clone());
    let org_repo = SqliteOrgRepo::new(pool.clone());

    let grantor = create_test_user(&vault_repo, "grantor").await?;
    let grantee = create_test_user(&vault_repo, "grantee").await?;
    let recovery_blob = wrap_key_to_recipient(&grantee)?;

    // Flow A: timeout-based approval after 24h wait period.
    let grant_a = Uuid::new_v4();
    let invited = org_repo
        .invite_emergency_access(grant_a, grantor.id, grantee.id, 24, NOW_MS)
        .await?;
    assert_eq!(invited.status, EmergencyAccessStatus::Invited);

    let confirmed = org_repo
        .confirm_emergency_access(grant_a, grantor.id, recovery_blob.clone(), NOW_MS + 100)
        .await?;
    assert_eq!(confirmed.status, EmergencyAccessStatus::Confirmed);
    assert!(confirmed.has_recovery_envelope);

    // Cannot fetch before requesting.
    assert!(matches!(
        org_repo
            .fetch_recovery_envelope(grant_a, grantee.id, NOW_MS + 200)
            .await,
        Err(OrgError::Forbidden)
    ));

    let req_time = NOW_MS + 1_000;
    let requested = org_repo
        .request_emergency_access(grant_a, grantee.id, req_time)
        .await?;
    assert_eq!(requested.status, EmergencyAccessStatus::Requested);

    // 23 hours later -> still blocked by WaitPeriodActive!
    let early = org_repo
        .fetch_recovery_envelope(grant_a, grantee.id, req_time + 23 * MS_PER_HOUR)
        .await;
    assert!(matches!(
        early,
        Err(OrgError::WaitPeriodActive { remaining_ms }) if remaining_ms == MS_PER_HOUR
    ));

    // After 24 hours elapse -> auto-approved and exact X-Wing recovery envelope delivered!
    let delivered = org_repo
        .fetch_recovery_envelope(grant_a, grantee.id, req_time + 24 * MS_PER_HOUR)
        .await?;
    assert_eq!(delivered, recovery_blob);

    // Flow B: grantor rejects before timeout -> permanently blocks recovery even after timeout.
    let grant_b = Uuid::new_v4();
    org_repo
        .invite_emergency_access(grant_b, grantor.id, grantee.id, 24, NOW_MS)
        .await?;
    org_repo
        .confirm_emergency_access(grant_b, grantor.id, recovery_blob, NOW_MS + 100)
        .await?;
    org_repo
        .request_emergency_access(grant_b, grantee.id, req_time)
        .await?;

    let rejected = org_repo
        .respond_emergency_access(grant_b, grantor.id, false, req_time + 2 * MS_PER_HOUR)
        .await?;
    assert_eq!(rejected.status, EmergencyAccessStatus::Rejected);
    assert!(!rejected.has_recovery_envelope);

    // Even 48 hours later, rejected grant MUST stay forbidden.
    assert!(matches!(
        org_repo
            .fetch_recovery_envelope(grant_b, grantee.id, req_time + 48 * MS_PER_HOUR)
            .await,
        Err(OrgError::Forbidden)
    ));

    pool.close().await;
    Ok(())
}
