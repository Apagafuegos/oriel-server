use std::{path::Path, process::ExitCode, sync::Arc, time::Duration};

use pk_crypto::OpaqueServerSetup;
use pk_server::{
    app::{AppState, build_router, serve},
    auth::{
        opaque::AuthRouterState,
        repo::{AuthSessionRepository, PostgresAuthSessionRepo, SqliteAuthSessionRepo},
        tokens::Ed25519TokenAuthority,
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

#[tokio::main]
async fn main() -> ExitCode {
    let config = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("pk-server configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = init_tracing(&config.log_level, config.log_format) {
        eprintln!("pk-server telemetry initialization error: {err}");
        return ExitCode::FAILURE;
    }

    tracing::info!(
        listen_addr = %config.listen_addr,
        tls_enabled = config.tls.is_some(),
        database_backend = %config.database_backend(),
        "starting pk-server"
    );

    if let Err(err) = std::fs::create_dir_all(&config.data_dir) {
        tracing::error!(error = %err, "failed to create PK_DATA_DIR");
        return ExitCode::FAILURE;
    }

    let opaque_setup =
        match load_or_generate_opaque_setup(&config.data_dir.join("opaque_setup.key")) {
            Ok(setup) => Arc::new(setup),
            Err(err) => {
                tracing::error!(error = %err, "failed to initialize OPAQUE server setup key");
                return ExitCode::FAILURE;
            }
        };

    let token_authority = match load_or_generate_token_authority(
        &config.data_dir.join("token_signing.key"),
        config.access_token_ttl,
    ) {
        Ok(auth) => auth,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize Ed25519 token signing key");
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
        Arc::new(FsBlobStore::new(config.data_dir.join("attachments")));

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
    .with_refresh_token_ttl(config.refresh_token_ttl);

    let state = state.with_auth_router(auth_state);
    let router = build_router(state);

    let purge_task = spawn_trash_purge_task(
        repos.vault,
        Duration::from_secs(6 * 60 * 60),
        DEFAULT_TRASH_RETENTION_MS,
    );

    let serve_result = serve(config, router, shutdown_signal()).await;
    purge_task.abort();

    if let Err(err) = serve_result {
        tracing::error!(error = %err, "pk-server terminated with error");
        return ExitCode::FAILURE;
    }

    tracing::info!("pk-server stopped cleanly");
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
    if path.exists() {
        let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| e.to_string())?);
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "token_signing.key must be exactly 32 bytes".to_owned())?;
        return Ed25519TokenAuthority::from_seed(seed, ttl).map_err(|e| e.to_string());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| e.to_string())?;
    write_secret_file(path, &*seed)?;
    Ed25519TokenAuthority::from_seed(*seed, ttl).map_err(|e| e.to_string())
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
