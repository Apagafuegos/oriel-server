//! Copies of everything the server needs to start again, and putting one back.
//!
//! A backup is a folder: the database, the server's keys and the attachments,
//! with a `manifest.json` written last. `PostgreSQL` has its own tools, so with
//! it a backup holds the keys and the attachments only.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    ConnectOptions, Connection,
    sqlite::{SqliteConnectOptions, SqliteJournalMode},
};

use crate::config::{Config, DatabaseBackend};

pub const OPAQUE_KEY_FILE: &str = "opaque_setup.key";
pub const TOKEN_KEY_FILE: &str = "token_signing.key";
pub const MFA_KEY_FILE: &str = "mfa.key";
pub const ATTACHMENTS_DIR: &str = "attachments";

/// Every sign-in and second step depends on these.
const KEY_FILES: [&str; 3] = [OPAQUE_KEY_FILE, TOKEN_KEY_FILE, MFA_KEY_FILE];
const DATABASE_FILE: &str = "pk.db";
const MANIFEST_FILE: &str = "manifest.json";
const LOCK_FILE: &str = "server.lock";
/// From before the server was called Oriel. Older backups must still be found and cleaned up.
const PREFIX: &str = "pk-backup-";
const UNFINISHED: &str = ".partial";
const TIME_FORMAT: &str = "%Y%m%dT%H%M%S%3fZ";
const FORMAT_VERSION: u32 = 1;
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(60 * 60);

/// Added to every vault's revision by a restore. Devices ask for what is newer
/// than the revision they know, which may be ahead of the backup; without the
/// jump they would miss everything saved until the server caught up.
const REVISION_JUMP: i64 = 1_000_000;

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("{path}: {source}")]
    File { path: PathBuf, source: io::Error },
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the copied database is damaged: {0}")]
    DamagedDatabase(String),
    #[error("{0} is not a complete backup")]
    NotABackup(PathBuf),
    #[error("{0} is damaged or was changed after the backup")]
    Changed(PathBuf),
    #[error("this backup was made by a newer version of oriel-server")]
    TooNew,
    #[error("this backup is of a {0} server, but ORIEL_DATABASE_URL names another kind")]
    OtherDatabase(String),
    #[error("oriel-server is running with this data folder; stop it first")]
    ServerRunning,
    #[error("the database is not a file, so there is nothing to back up")]
    NoDatabaseFile,
    #[error("a backup task stopped unexpectedly")]
    Stopped,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: u32,
    created_at: DateTime<Utc>,
    server_version: String,
    /// `sqlite` or `postgres`. The latter's data is not in the backup.
    database: String,
    /// SHA-256 of the database and the keys.
    files: BTreeMap<String, String>,
}

fn at(path: &Path) -> impl FnOnce(io::Error) -> BackupError {
    let path = path.to_owned();
    move |source| BackupError::File { path, source }
}

/// Held while the server runs, so that a restore cannot pull its files away.
#[derive(Debug)]
pub struct DataDirLock(#[allow(dead_code)] File);

impl DataDirLock {
    /// For the server. Several may share the folder.
    pub fn shared(data_dir: &Path) -> Result<Self, BackupError> {
        Self::take(data_dir, File::try_lock_shared)
    }

    fn exclusive(data_dir: &Path) -> Result<Self, BackupError> {
        Self::take(data_dir, File::try_lock)
    }

    fn take(
        data_dir: &Path,
        lock: impl Fn(&File) -> Result<(), TryLockError>,
    ) -> Result<Self, BackupError> {
        let path = data_dir.join(LOCK_FILE);
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(at(&path))?;
        match lock(&file) {
            Ok(()) => Ok(Self(file)),
            Err(TryLockError::WouldBlock) => Err(BackupError::ServerRunning),
            Err(TryLockError::Error(source)) => Err(BackupError::File { path, source }),
        }
    }
}

/// Makes a backup in `config.backup_dir` and returns its folder.
pub async fn create(config: &Config) -> Result<PathBuf, BackupError> {
    let root = &config.backup_dir;
    create_private_dir(root)?;
    let created_at = Utc::now();
    let name = format!("{PREFIX}{}", created_at.format(TIME_FORMAT));
    let partial = root.join(format!(".{name}{UNFINISHED}"));
    let done = root.join(&name);
    create_private_dir(&partial)?;
    let written = write_backup(config, &partial, created_at).await;
    let result = written.and_then(|()| {
        fs::rename(&partial, &done).map_err(at(&done))?;
        sync_dir(root)
    });
    if result.is_err() {
        let _ = fs::remove_dir_all(&partial);
    }
    result.map(|()| done)
}

async fn write_backup(
    config: &Config,
    target: &Path,
    created_at: DateTime<Utc>,
) -> Result<(), BackupError> {
    // The database goes first: an attachment added later is only one too many.
    let sqlite = config.database_backend() == DatabaseBackend::Sqlite;
    if sqlite {
        copy_database(&config.database_url, &target.join(DATABASE_FILE)).await?;
    }
    let previous = list(&config.backup_dir)?
        .pop()
        .map(|(_, path)| path.join(ATTACHMENTS_DIR));
    let data_dir = config.data_dir.clone();
    let target = target.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut files = BTreeMap::new();
        for name in KEY_FILES {
            let from = data_dir.join(name);
            if from.exists() {
                copy_file(&from, &target.join(name))?;
                files.insert(name.to_owned(), digest(&target.join(name))?);
            }
        }
        if sqlite {
            let copy = target.join(DATABASE_FILE);
            files.insert(DATABASE_FILE.to_owned(), digest(&copy)?);
        }
        let attachments = data_dir.join(ATTACHMENTS_DIR);
        if attachments.exists() {
            copy_tree(
                &attachments,
                &target.join(ATTACHMENTS_DIR),
                previous.as_deref(),
            )?;
        }
        let manifest = Manifest {
            format: FORMAT_VERSION,
            created_at,
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            database: if sqlite { "sqlite" } else { "postgres" }.to_owned(),
            files,
        };
        let path = target.join(MANIFEST_FILE);
        let file = File::create(&path).map_err(at(&path))?;
        serde_json::to_writer_pretty(&file, &manifest).map_err(|err| BackupError::File {
            path: path.clone(),
            source: err.into(),
        })?;
        file.sync_all().map_err(at(&path))?;
        make_private(&path, 0o600)?;
        sync_dir(&target)
    })
    .await
    .map_err(|_| BackupError::Stopped)?
}

/// Copies the database while the server goes on writing to it.
async fn copy_database(url: &str, target: &Path) -> Result<(), BackupError> {
    let options = SqliteConnectOptions::from_str(url)?
        .create_if_missing(false)
        .busy_timeout(Duration::from_secs(30));
    if !options.get_filename().is_file() {
        return Err(BackupError::NoDatabaseFile);
    }
    let mut source = options.connect().await?;
    sqlx::query("VACUUM INTO ?")
        .bind(target.to_string_lossy().as_ref())
        .execute(&mut source)
        .await?;
    source.close().await?;
    make_private(target, 0o600)?;
    File::open(target)
        .and_then(|file| file.sync_all())
        .map_err(at(target))?;
    check_database(target).await
}

async fn check_database(path: &Path) -> Result<(), BackupError> {
    let mut copy = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .connect()
        .await?;
    let verdict: String = sqlx::query_scalar("PRAGMA integrity_check(1)")
        .fetch_one(&mut copy)
        .await?;
    copy.close().await?;
    if verdict == "ok" {
        Ok(())
    } else {
        Err(BackupError::DamagedDatabase(verdict))
    }
}

/// Finished backups in `root`, the oldest first.
pub fn list(root: &Path) -> Result<Vec<(DateTime<Utc>, PathBuf)>, BackupError> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut backups = Vec::new();
    for entry in fs::read_dir(root).map_err(at(root))? {
        let entry = entry.map_err(at(root))?;
        let name = entry.file_name();
        let made = name.to_str().and_then(|name| name.strip_prefix(PREFIX));
        if let Some(made) = made.and_then(parse_time)
            && entry.path().join(MANIFEST_FILE).is_file()
        {
            backups.push((made, entry.path()));
        }
    }
    backups.sort();
    Ok(backups)
}

fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    let time = NaiveDateTime::parse_from_str(text, TIME_FORMAT).ok()?;
    Some(time.and_utc())
}

/// Deletes all but the newest `keep` backups, and what a crash left unfinished.
/// Touches only folders named by [`create`].
pub fn prune(root: &Path, keep: usize) -> Result<usize, BackupError> {
    let backups = list(root)?;
    let old = backups.len().saturating_sub(keep.max(1));
    for (_, path) in &backups[..old] {
        fs::remove_dir_all(path).map_err(at(path))?;
    }
    let yesterday = Utc::now() - chrono::Duration::days(1);
    for entry in fs::read_dir(root).map_err(at(root))? {
        let entry = entry.map_err(at(root))?;
        let name = entry.file_name();
        let started = name
            .to_str()
            .and_then(|name| name.strip_prefix('.')?.strip_prefix(PREFIX))
            .and_then(|name| parse_time(name.strip_suffix(UNFINISHED)?));
        if started.is_some_and(|started| started < yesterday) {
            fs::remove_dir_all(entry.path()).map_err(at(&entry.path()))?;
        }
    }
    Ok(old)
}

/// Backs up every `interval`, counted from the newest backup, for as long as
/// the server runs.
pub fn spawn_backup_task(config: Config, interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let newest = list(&config.backup_dir)
                .ok()
                .and_then(|mut backups| backups.pop());
            let age = newest
                .and_then(|(made, _)| (Utc::now() - made).to_std().ok())
                .unwrap_or(interval);
            tokio::time::sleep(interval.saturating_sub(age)).await;
            match create(&config).await {
                Ok(path) => {
                    tracing::info!(path = %path.display(), "backup finished");
                    if let Err(err) = prune(&config.backup_dir, config.backup_keep) {
                        tracing::error!(error = %err, "failed to delete old backups");
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, "BACKUP FAILED, trying again in an hour");
                    tokio::time::sleep(RETRY_AFTER_FAILURE.min(interval)).await;
                }
            }
        }
    })
}

/// Where a restore put what was there before.
#[derive(Debug)]
pub struct Restored {
    pub created_at: DateTime<Utc>,
    pub replaced: PathBuf,
    /// The database has to be restored with `PostgreSQL`'s own tools.
    pub database_missing: bool,
}

/// Puts `backup` in place of the current data, which is moved aside, not
/// deleted. If anything fails on the way, everything goes back.
pub async fn restore(config: &Config, backup: &Path) -> Result<Restored, BackupError> {
    let manifest = read_manifest(backup)?;
    let sqlite = config.database_backend() == DatabaseBackend::Sqlite;
    if (manifest.database == "sqlite") != sqlite {
        return Err(BackupError::OtherDatabase(manifest.database));
    }
    let data_dir = &config.data_dir;
    fs::create_dir_all(data_dir).map_err(at(data_dir))?;
    let _lock = DataDirLock::exclusive(data_dir)?;
    for (name, expected) in &manifest.files {
        let path = backup.join(name);
        if digest(&path)? != *expected {
            return Err(BackupError::Changed(path));
        }
    }

    // Everything is copied before anything is moved.
    let stamp = Utc::now().format(TIME_FORMAT);
    let staged = data_dir.join(format!(".restore-{stamp}"));
    let replaced = data_dir.join(format!("before-restore-{stamp}"));
    create_private_dir(&staged)?;
    let database = if sqlite {
        let options = SqliteConnectOptions::from_str(&config.database_url)?;
        Some(options.get_filename().to_path_buf())
    } else {
        None
    };
    let result = async {
        stage(backup, &staged, &manifest).await?;
        swap(&staged, &replaced, data_dir, database.as_deref())
    }
    .await;
    let _ = fs::remove_dir_all(&staged);
    result.map(|()| Restored {
        created_at: manifest.created_at,
        replaced,
        database_missing: !sqlite,
    })
}

fn read_manifest(backup: &Path) -> Result<Manifest, BackupError> {
    let not_one = || BackupError::NotABackup(backup.to_owned());
    let text = fs::read(backup.join(MANIFEST_FILE)).map_err(|_| not_one())?;
    let manifest: Manifest = serde_json::from_slice(&text).map_err(|_| not_one())?;
    if manifest.format > FORMAT_VERSION {
        return Err(BackupError::TooNew);
    }
    // Only names this version writes: a manifest must not reach other files.
    let known: HashSet<&str> = KEY_FILES.into_iter().chain([DATABASE_FILE]).collect();
    let complete = manifest.files.contains_key(OPAQUE_KEY_FILE)
        && (manifest.database != "sqlite" || manifest.files.contains_key(DATABASE_FILE))
        && manifest
            .files
            .keys()
            .all(|name| known.contains(name.as_str()));
    if complete {
        Ok(manifest)
    } else {
        Err(not_one())
    }
}

async fn stage(backup: &Path, staged: &Path, manifest: &Manifest) -> Result<(), BackupError> {
    let (from, to) = (backup.to_owned(), staged.to_owned());
    let names: Vec<String> = manifest.files.keys().cloned().collect();
    tokio::task::spawn_blocking(move || {
        for name in names {
            copy_file(&from.join(&name), &to.join(&name))?;
        }
        let attachments = from.join(ATTACHMENTS_DIR);
        if attachments.exists() {
            copy_tree(&attachments, &to.join(ATTACHMENTS_DIR), None)?;
        }
        Ok::<(), BackupError>(())
    })
    .await
    .map_err(|_| BackupError::Stopped)??;

    let database = staged.join(DATABASE_FILE);
    if database.exists() {
        check_database(&database).await?;
        let mut copy = SqliteConnectOptions::new()
            .filename(&database)
            .journal_mode(SqliteJournalMode::Delete)
            .connect()
            .await?;
        sqlx::query("UPDATE vault_revisions SET current_revision = current_revision + ?")
            .bind(REVISION_JUMP)
            .execute(&mut copy)
            .await?;
        copy.close().await?;
    }
    Ok(())
}

/// Moves the current files to `replaced` and the staged ones to their place.
fn swap(
    staged: &Path,
    replaced: &Path,
    data_dir: &Path,
    database: Option<&Path>,
) -> Result<(), BackupError> {
    create_private_dir(replaced)?;
    let mut moves: Vec<(PathBuf, PathBuf)> = Vec::new();
    for name in KEY_FILES.into_iter().chain([ATTACHMENTS_DIR]) {
        moves.push((data_dir.join(name), replaced.join(name)));
    }
    if let Some(database) = database {
        // The log and its index belong to the old database and must go with it.
        for suffix in ["", "-wal", "-shm"] {
            let mut current = database.as_os_str().to_owned();
            current.push(suffix);
            moves.push((
                current.into(),
                replaced.join(format!("{DATABASE_FILE}{suffix}")),
            ));
        }
    }
    for name in KEY_FILES.into_iter().chain([ATTACHMENTS_DIR]) {
        moves.push((staged.join(name), data_dir.join(name)));
    }
    if let Some(database) = database {
        moves.push((staged.join(DATABASE_FILE), database.to_owned()));
    }

    let mut done: Vec<&(PathBuf, PathBuf)> = Vec::new();
    for step in &moves {
        if !step.0.exists() {
            continue;
        }
        if let Err(source) = move_path(&step.0, &step.1) {
            for (from, to) in done.into_iter().rev() {
                if let Err(err) = move_path(to, from) {
                    tracing::error!(error = %err, from = %to.display(), to = %from.display(),
                        "could not undo; move this back by hand");
                }
            }
            return Err(BackupError::File {
                path: step.0.clone(),
                source,
            });
        }
        done.push(step);
    }
    sync_dir(data_dir)
}

/// A rename, or a copy if the two places are on different disks.
fn move_path(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(err) if err.kind() == io::ErrorKind::CrossesDevices && from.is_file() => {
            fs::copy(from, to)?;
            File::open(to)?.sync_all()?;
            fs::remove_file(from)
        }
        result => result,
    }
}

/// Copies a folder. A file that `previous` has with the same size is linked
/// from there: attachments never change, so another copy would only take space.
fn copy_tree(from: &Path, to: &Path, previous: Option<&Path>) -> Result<(), BackupError> {
    create_private_dir(to)?;
    for entry in fs::read_dir(from).map_err(at(from))? {
        let entry = entry.map_err(at(from))?;
        let name = entry.file_name();
        // An upload in progress.
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let (source, target) = (entry.path(), to.join(&name));
        let previous = previous.map(|dir| dir.join(&name));
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(at(&source)(err)),
        };
        if metadata.is_dir() {
            copy_tree(&source, &target, previous.as_deref())?;
            continue;
        }
        let same = previous
            .filter(|path| fs::metadata(path).is_ok_and(|known| known.len() == metadata.len()));
        if same.is_some_and(|path| fs::hard_link(path, &target).is_ok()) {
            continue;
        }
        match copy_file(&source, &target) {
            // Deleted since the listing.
            Err(BackupError::File { source: err, .. })
                if err.kind() == io::ErrorKind::NotFound && !source.exists() => {}
            result => result?,
        }
    }
    sync_dir(to)
}

fn copy_file(from: &Path, to: &Path) -> Result<(), BackupError> {
    fs::copy(from, to).map_err(at(from))?;
    make_private(to, 0o600)?;
    File::open(to)
        .and_then(|file| file.sync_all())
        .map_err(at(to))
}

fn digest(path: &Path) -> Result<String, BackupError> {
    let mut file = File::open(path).map_err(at(path))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).map_err(at(path))?;
    Ok(hex::encode(hasher.finalize()))
}

fn create_private_dir(path: &Path) -> Result<(), BackupError> {
    if path.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(path).map_err(at(path))?;
    make_private(path, 0o700)
}

fn make_private(path: &Path, mode: u32) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(at(path))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Makes the names in a folder survive a power cut.
fn sync_dir(path: &Path) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        File::open(path)
            .and_then(|dir| dir.sync_all())
            .map_err(at(path))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}
