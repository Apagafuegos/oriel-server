use std::{path::Path, process::ExitCode, sync::Arc, time::Duration};

use oriel_crypto::OpaqueServerSetup;
use oriel_server::{
    app::{AppState, build_router, serve},
    auth::{
        opaque::AuthRouterState,
        repo::{AuthSessionRepository, PostgresAuthSessionRepo, SqliteAuthSessionRepo},
        tokens::Ed25519TokenAuthority,
        totp::MfaKey,
    },
    backup::{
        self, ATTACHMENTS_DIR, BackupError, DataDirLock, MFA_KEY_FILE, OPAQUE_KEY_FILE,
        TOKEN_KEY_FILE, spawn_backup_task,
    },
    blob::{BlobStore, FsBlobStore},
    config::{Config, DatabaseBackend},
    db::{PostgresRepo, SqliteRepo, VaultRepository, connect_postgres, connect_sqlite},
    rate_limit::{AuthRateLimiter, RateLimitPolicy},
    sends::{PostgresSendRepo, SendRepository, SqliteSendRepo},
    telemetry::init_tracing,
    vault::{
        DEFAULT_TRASH_RETENTION_MS,
        attachments::{AttachmentRepository, PostgresAttachmentRepo, SqliteAttachmentRepo},
        spawn_trash_purge_task,
    },
};
use zeroize::Zeroizing;

const USAGE: &str = "\
Usage: oriel-server [COMMAND]

Without a command, the server starts. Settings come from ORIEL_* variables.

Commands:
  backup            Make a backup in ORIEL_BACKUP_DIR now
  restore <FOLDER>  Put a backup in place of the current data. Stop the server first
  help              Show this text
  version           Show the version";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        ["version" | "--version" | "-V"] => {
            println!("oriel-server {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [] | ["backup"] | ["restore", _] => {}
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }

    let config = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("oriel-server configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = init_tracing(&config.log_level, config.log_format) {
        eprintln!("oriel-server telemetry initialization error: {err}");
        return ExitCode::FAILURE;
    }

    match args.as_slice() {
        ["backup"] => return run_backup(&config).await,
        ["restore", folder] => return run_restore(&config, Path::new(folder)).await,
        _ => {}
    }

    tracing::info!(
        listen_addr = %config.listen_addr,
        tls_enabled = config.tls.is_some(),
        database_backend = %config.database_backend(),
        "starting oriel-server"
    );

    if let Err(err) = std::fs::create_dir_all(&config.data_dir) {
        tracing::error!(error = %err, "failed to create ORIEL_DATA_DIR");
        return ExitCode::FAILURE;
    }

    let _data_dir_lock = match DataDirLock::shared(&config.data_dir) {
        Ok(lock) => Some(lock),
        Err(BackupError::ServerRunning) => {
            tracing::error!("a restore is replacing the data in ORIEL_DATA_DIR");
            return ExitCode::FAILURE;
        }
        // Some network drives have no locks. That only weakens a safeguard.
        Err(err) => {
            tracing::warn!(error = %err, "failed to lock ORIEL_DATA_DIR");
            None
        }
    };

    let opaque_setup = match load_or_generate_opaque_setup(&config.data_dir.join(OPAQUE_KEY_FILE)) {
        Ok(setup) => Arc::new(setup),
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize OPAQUE server setup key");
            return ExitCode::FAILURE;
        }
    };

    let token_authority = match load_or_generate_token_authority(
        &config.data_dir.join(TOKEN_KEY_FILE),
        config.access_token_ttl,
    ) {
        Ok(auth) => auth,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize Ed25519 token signing key");
            return ExitCode::FAILURE;
        }
    };

    let mfa_key = match load_or_generate_seed(&config.data_dir.join(MFA_KEY_FILE)) {
        Ok(key) => MfaKey::from_bytes(*key),
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize two-step sign-in key");
            return ExitCode::FAILURE;
        }
    };

    struct Repos {
        vault: Arc<dyn VaultRepository>,
        send: Arc<dyn SendRepository>,
        session: Arc<dyn AuthSessionRepository>,
        attachment: Arc<dyn AttachmentRepository>,
    }

    let repos = match config.database_backend() {
        DatabaseBackend::Sqlite => match connect_sqlite(&config.database_url).await {
            Ok(pool) => Repos {
                vault: Arc::new(SqliteRepo::new(pool.clone())),
                send: Arc::new(SqliteSendRepo::new(pool.clone())),
                session: Arc::new(SqliteAuthSessionRepo::new(pool.clone())),
                attachment: Arc::new(SqliteAttachmentRepo::new(pool)),
            },
            Err(err) => {
                tracing::error!(error = %err, "failed to initialize SQLite database");
                return ExitCode::FAILURE;
            }
        },
        DatabaseBackend::Postgres => match connect_postgres(&config.database_url).await {
            Ok(pool) => Repos {
                vault: Arc::new(PostgresRepo::new(pool.clone())),
                send: Arc::new(PostgresSendRepo::new(pool.clone())),
                session: Arc::new(PostgresAuthSessionRepo::new(pool.clone())),
                attachment: Arc::new(PostgresAttachmentRepo::new(pool)),
            },
            Err(err) => {
                tracing::error!(error = %err, "failed to initialize PostgreSQL database");
                return ExitCode::FAILURE;
            }
        },
    };

    let blob_store: Arc<dyn BlobStore> =
        Arc::new(FsBlobStore::new(config.data_dir.join(ATTACHMENTS_DIR)));

    let state = AppState::new(config.clone())
        .with_repositories(Arc::clone(&repos.vault), repos.send)
        .with_attachments(repos.attachment, blob_store);

    let rate_limiter = AuthRateLimiter::new(RateLimitPolicy::default(), RateLimitPolicy::default());
    let auth_state = AuthRouterState::new(
        opaque_setup,
        Arc::clone(&repos.vault),
        repos.session,
        token_authority,
        state.sync_hub.clone(),
        rate_limiter,
        config.trusted_proxies.clone(),
    )
    .with_mfa_key(mfa_key)
    .with_registration_enabled(config.registration_enabled)
    .with_refresh_token_ttl(config.refresh_token_ttl);

    let state = state.with_auth_router(auth_state);
    let router = build_router(state);

    let purge_task = spawn_trash_purge_task(
        repos.vault,
        Duration::from_secs(6 * 60 * 60),
        DEFAULT_TRASH_RETENTION_MS,
    );

    let backup_task = config
        .backup_interval
        .map(|interval| spawn_backup_task(config.clone(), interval));

    let serve_result = serve(config, router, shutdown_signal()).await;
    purge_task.abort();
    if let Some(task) = backup_task {
        task.abort();
    }

    if let Err(err) = serve_result {
        tracing::error!(error = %err, "oriel-server terminated with error");
        return ExitCode::FAILURE;
    }

    tracing::info!("oriel-server stopped cleanly");
    ExitCode::SUCCESS
}

fn load_or_generate_opaque_setup(path: &Path) -> Result<OpaqueServerSetup, String> {
    if path.exists() {
        let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| e.to_string())?);
        return OpaqueServerSetup::from_bytes(&bytes).map_err(|e| e.to_string());
    }
    let setup = OpaqueServerSetup::generate().map_err(|e| e.to_string())?;
    let wire = setup.to_bytes();
    write_secret_file(path, wire.expose())?;
    Ok(setup)
}

fn load_or_generate_token_authority(
    path: &Path,
    ttl: Duration,
) -> Result<Ed25519TokenAuthority, String> {
    let seed = load_or_generate_seed(path)?;
    Ed25519TokenAuthority::from_seed(*seed, ttl).map_err(|e| e.to_string())
}

fn load_or_generate_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    if path.exists() {
        let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| e.to_string())?);
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("{} must be exactly 32 bytes", path.display()))?;
        return Ok(Zeroizing::new(seed));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| e.to_string())?;
    write_secret_file(path, &*seed)?;
    Ok(seed)
}

async fn run_backup(config: &Config) -> ExitCode {
    match backup::create(config).await {
        Ok(path) => {
            println!("Backup finished: {}", path.display());
            if config.database_backend() == DatabaseBackend::Postgres {
                println!("It holds the server's keys and the attachments.");
                println!("Back up the PostgreSQL database with pg_dump.");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Backup failed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_restore(config: &Config, folder: &Path) -> ExitCode {
    match backup::restore(config, folder).await {
        Ok(restored) => {
            println!("Restored the backup of {}.", restored.created_at);
            println!(
                "The data from before is in {}.",
                restored.replaced.display()
            );
            if restored.database_missing {
                println!("Now restore the PostgreSQL database with pg_restore.");
            }
            println!("Start the server again.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Restore failed, nothing was changed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        file.write_all(data).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data).map_err(|e| e.to_string())
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
