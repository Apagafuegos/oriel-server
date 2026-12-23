//! Backups: a restored server knows the same accounts, keys and attachments.

use std::{collections::BTreeMap, fs, path::Path};

use oriel_server::{
    backup::{self, BackupError, DataDirLock},
    config::Config,
    db::{SqliteRepo, UpsertVaultItem, UserRecord, VaultRepository, connect_sqlite},
};
use tempfile::TempDir;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn config(dir: &Path) -> TestResult<Config> {
    Ok(Config::from_map(&BTreeMap::from([
        ("ORIEL_DATA_DIR".to_owned(), dir.display().to_string()),
        (
            "ORIEL_DATABASE_URL".to_owned(),
            format!("sqlite://{}?mode=rwc", dir.join("vault.db").display()),
        ),
    ]))?)
}

async fn open(config: &Config) -> TestResult<SqliteRepo> {
    Ok(SqliteRepo::new(connect_sqlite(&config.database_url).await?))
}

fn user(id: Uuid) -> UserRecord {
    UserRecord {
        id,
        email: "jane@example.test".to_owned(),
        opaque_record: vec![1],
        kdf_params_json: "{}".to_owned(),
        account_wrap: vec![2],
        public_xwing: vec![3],
        public_ed25519: vec![4],
        public_mldsa65: vec![5],
        wrapped_keypair: None,
        auth_epoch: 1,
        mfa_totp_encrypted: None,
        quota_bytes: 1,
        created_at: 0,
        updated_at: 0,
    }
}

fn item(owner_id: Uuid) -> UpsertVaultItem {
    UpsertVaultItem {
        id: Uuid::new_v4(),
        owner_id,
        folder_id: None,
        collection_id: None,
        expected_revision: None,
        schema_version: 1,
        envelope: b"sealed".to_vec(),
        now_ms: 0,
    }
}

/// A data folder with one account, one item, the keys and an attachment.
async fn filled(dir: &Path) -> TestResult<(Config, SqliteRepo, Uuid)> {
    let config = config(dir)?;
    let repo = open(&config).await?;
    let owner = Uuid::new_v4();
    repo.create_user(&user(owner)).await?;
    repo.upsert_vault_item(&item(owner)).await?;
    for (name, content) in [
        ("opaque_setup.key", "one"),
        ("token_signing.key", "two"),
        ("mfa.key", "three"),
    ] {
        fs::write(dir.join(name), content)?;
    }
    fs::create_dir_all(dir.join("attachments/ab"))?;
    fs::write(dir.join("attachments/ab/abcd"), "sealed file")?;
    fs::write(dir.join("attachments/ab/.tmp-1"), "half an upload")?;
    Ok((config, repo, owner))
}

#[tokio::test]
async fn a_backup_brings_everything_back() -> TestResult {
    let dir = TempDir::new()?;
    let (config, repo, owner) = filled(dir.path()).await?;
    // The server is running and writing meanwhile.
    let lock = DataDirLock::shared(dir.path())?;
    let folder = backup::create(&config).await?;
    assert!(!folder.join("attachments/ab/.tmp-1").exists());

    // What happens after the backup is lost with the restore.
    repo.upsert_vault_item(&item(owner)).await?;
    let late = repo.upsert_vault_item(&item(owner)).await?.revision_id;
    fs::write(dir.path().join("mfa.key"), "changed")?;
    fs::write(dir.path().join("attachments/ab/later"), "later")?;

    let refused = backup::restore(&config, &folder).await;
    assert!(matches!(refused, Err(BackupError::ServerRunning)));
    drop(lock);
    repo.pool().close().await;
    let restored = backup::restore(&config, &folder).await?;

    assert_eq!(fs::read_to_string(dir.path().join("mfa.key"))?, "three");
    let attachments = dir.path().join("attachments/ab");
    assert_eq!(fs::read_to_string(attachments.join("abcd"))?, "sealed file");
    assert!(!attachments.join("later").exists());
    let repo = open(&config).await?;
    assert!(repo.get_user_by_id(owner).await?.is_some());
    assert_eq!(repo.list_vault_items_since(owner, 0, 10).await?.len(), 1);
    // A device that had seen `late` still gets what is saved from now on.
    let next = repo.upsert_vault_item(&item(owner)).await?.revision_id;
    assert!(next > late);

    // Nothing was deleted.
    let before = restored.replaced;
    assert_eq!(fs::read_to_string(before.join("mfa.key"))?, "changed");
    assert!(before.join("attachments/ab/later").exists());
    let old = SqliteRepo::new(
        connect_sqlite(&format!("sqlite://{}", before.join("pk.db").display())).await?,
    );
    assert_eq!(old.list_vault_items_since(owner, 0, 10).await?.len(), 3);
    let leftovers = fs::read_dir(dir.path())?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(".restore"));
    assert_eq!(leftovers.count(), 0);
    Ok(())
}

#[tokio::test]
async fn a_backup_restores_on_an_empty_machine() -> TestResult {
    let dir = TempDir::new()?;
    let (old_config, _repo, owner) = filled(dir.path()).await?;
    let folder = backup::create(&old_config).await?;
    let elsewhere = TempDir::new()?;
    let new_config = config(&elsewhere.path().join("data"))?;
    backup::restore(&new_config, &folder).await?;
    assert!(
        open(&new_config)
            .await?
            .get_user_by_id(owner)
            .await?
            .is_some()
    );
    Ok(())
}

#[tokio::test]
async fn a_damaged_backup_changes_nothing() -> TestResult {
    let dir = TempDir::new()?;
    let (config, repo, _) = filled(dir.path()).await?;
    let folder = backup::create(&config).await?;
    repo.pool().close().await;
    fs::write(folder.join("token_signing.key"), "tampered")?;
    let refused = backup::restore(&config, &folder).await;
    assert!(matches!(refused, Err(BackupError::Changed(_))));
    fs::remove_file(folder.join("manifest.json"))?;
    let refused = backup::restore(&config, &folder).await;
    assert!(matches!(refused, Err(BackupError::NotABackup(_))));
    assert_eq!(
        fs::read_to_string(dir.path().join("token_signing.key"))?,
        "two"
    );
    Ok(())
}

#[tokio::test]
async fn old_backups_go_and_other_files_stay() -> TestResult {
    let dir = TempDir::new()?;
    let (config, _repo, _) = filled(dir.path()).await?;
    let root = config.backup_dir.clone();
    let mut made = Vec::new();
    for _ in 0..3 {
        made.push(backup::create(&config).await?);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    fs::create_dir(root.join("my own folder"))?;
    fs::create_dir(root.join("pk-backup-notes"))?;
    fs::create_dir(root.join(".pk-backup-20200101T000000000Z.partial"))?;

    assert_eq!(backup::prune(&root, 2)?, 1);
    assert!(!made[0].exists());
    assert!(made[1].exists() && made[2].exists());
    assert!(root.join("my own folder").exists());
    assert!(root.join("pk-backup-notes").exists());
    assert!(!root.join(".pk-backup-20200101T000000000Z.partial").exists());
    // Linked from the first backup, which is gone, and still whole.
    let kept = made[2].join("attachments/ab/abcd");
    assert_eq!(fs::read_to_string(kept)?, "sealed file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let kept = fs::metadata(made[2].join("attachments/ab/abcd"))?;
        assert_eq!(kept.nlink(), 2);
        for (name, mode) in [("", 0o700), ("pk.db", 0o600), ("mfa.key", 0o600)] {
            let permissions = fs::metadata(made[2].join(name))?.permissions();
            assert_eq!(permissions.mode() & 0o777, mode, "{name}");
        }
    }
    Ok(())
}
