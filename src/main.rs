use std::{process::ExitCode, sync::Arc};

use pk_server::{
    app::{AppState, build_router, serve},
    config::{Config, DatabaseBackend},
    db::{PostgresRepo, SqliteRepo, VaultRepository, connect_postgres, connect_sqlite},
    sends::{PostgresSendRepo, SendRepository, SqliteSendRepo},
    telemetry::init_tracing,
};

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

    let (vault_repo, send_repo): (Arc<dyn VaultRepository>, Arc<dyn SendRepository>) =
        match config.database_backend() {
            DatabaseBackend::Sqlite => match connect_sqlite(&config.database_url).await {
                Ok(pool) => (
                    Arc::new(SqliteRepo::new(pool.clone())),
                    Arc::new(SqliteSendRepo::new(pool)),
                ),
                Err(err) => {
                    tracing::error!(error = %err, "failed to initialize SQLite database");
                    return ExitCode::FAILURE;
                }
            },
            DatabaseBackend::Postgres => match connect_postgres(&config.database_url).await {
                Ok(pool) => (
                    Arc::new(PostgresRepo::new(pool.clone())),
                    Arc::new(PostgresSendRepo::new(pool)),
                ),
                Err(err) => {
                    tracing::error!(error = %err, "failed to initialize PostgreSQL database");
                    return ExitCode::FAILURE;
                }
            },
        };

    let state = AppState::new(config.clone()).with_repositories(vault_repo, send_repo);
    let router = build_router(state);

    if let Err(err) = serve(config, router, shutdown_signal()).await {
        tracing::error!(error = %err, "pk-server terminated with error");
        return ExitCode::FAILURE;
    }

    tracing::info!("pk-server stopped cleanly");
    ExitCode::SUCCESS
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
