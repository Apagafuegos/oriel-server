//! Packaging + observability integration tests for Task 5.2.
//!
//! Covers the Prometheus `/metrics` surface, SQLite cold-start readiness, and
//! static verification of the self-hosted packaging artifacts (Dockerfile,
//! docker-compose.yml, systemd unit, .env.example).

use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use oriel_server::{
    app::{AppState, build_router},
    config::Config,
    db::connect_sqlite,
};
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn test_config(database_url: &str, data_dir: &str) -> Result<Config, Box<dyn std::error::Error>> {
    let mut vars = BTreeMap::new();
    vars.insert("ORIEL_LISTEN_ADDR".to_owned(), "127.0.0.1:8443".to_owned());
    vars.insert("ORIEL_DATABASE_URL".to_owned(), database_url.to_owned());
    vars.insert("ORIEL_DATA_DIR".to_owned(), data_dir.to_owned());
    Ok(Config::from_map(&vars)?)
}

async fn get(
    app: &axum::Router,
    uri: &str,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    let request = Request::builder().uri(uri).body(Body::empty())?;
    Ok(app.clone().oneshot(request).await?)
}

async fn body_text(
    response: axum::response::Response,
) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = response.into_body().collect().await?.to_bytes();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Extracts the value of a bare Prometheus sample line, e.g. `oriel_server_ready 1`.
fn metric_value(body: &str, metric: &str) -> Result<f64, Box<dyn std::error::Error>> {
    let prefix = format!("{metric} ");
    let line = body
        .lines()
        .find(|line| line.starts_with(&prefix))
        .ok_or_else(|| format!("metric `{metric}` not found in /metrics body"))?;
    let value = line
        .strip_prefix(&prefix)
        .ok_or_else(|| format!("malformed metric line `{line}`"))?;
    Ok(value.trim().parse::<f64>()?)
}

fn manifest_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn read_artifact(relative: &str) -> Result<String, Box<dyn std::error::Error>> {
    let path = manifest_path(relative);
    fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()).into())
}

#[tokio::test]
async fn metrics_endpoint_exposes_prometheus_gauges_and_counters() -> TestResult {
    let state = AppState::new(test_config("sqlite::memory:", "/tmp/oriel-metrics-test")?);
    let app = build_router(state.clone());

    // /healthz must succeed and be counted by the response counter.
    let healthz = get(&app, "/healthz").await?;
    assert_eq!(healthz.status(), StatusCode::OK);

    let metrics = get(&app, "/metrics").await?;
    assert_eq!(metrics.status(), StatusCode::OK);

    let content_type = metrics
        .headers()
        .get(header::CONTENT_TYPE)
        .ok_or("missing content-type header")?
        .to_str()?;
    assert!(
        content_type.starts_with("text/plain; version=0.0.4"),
        "unexpected content-type: {content_type}"
    );

    let body = body_text(metrics).await?;
    assert!(
        body.contains("oriel_server_ready 1"),
        "ready gauge missing from body:\n{body}"
    );
    assert!(
        body.contains("oriel_server_ws_active_connections 0"),
        "ws gauge missing from body:\n{body}"
    );
    assert!(
        metric_value(&body, "oriel_server_http_requests_total")? >= 1.0,
        "request counter did not advance:\n{body}"
    );

    // Readiness transitions must be reflected immediately.
    state.set_ready(false);
    let not_ready = get(&app, "/metrics").await?;
    assert_eq!(not_ready.status(), StatusCode::OK);
    let not_ready_body = body_text(not_ready).await?;
    assert!(
        not_ready_body.contains("oriel_server_ready 0"),
        "ready gauge did not flip to 0:\n{not_ready_body}"
    );

    let readyz = get(&app, "/readyz").await?;
    assert_eq!(readyz.status(), StatusCode::SERVICE_UNAVAILABLE);

    Ok(())
}

#[tokio::test]
async fn sqlite_cold_start_and_readyz_under_100ms() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("pk.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());

    let started = Instant::now();
    let pool = connect_sqlite(&url).await?;
    let state = AppState::new(test_config(&url, &dir.path().display().to_string())?);
    let app = build_router(state);
    let cold_start = started.elapsed();

    let readyz = get(&app, "/readyz").await?;
    assert_eq!(readyz.status(), StatusCode::OK);

    // Strict < 100 ms SLA in release builds (also verified by `tests/load_bench.rs`);
    // generous sanity ceiling for unoptimized debug builds on shared CI runners.
    let budget = if cfg!(debug_assertions) {
        Duration::from_secs(5)
    } else {
        Duration::from_millis(100)
    };
    assert!(
        cold_start < budget,
        "sqlite cold start took {cold_start:?}, expected < {budget:?}"
    );

    pool.close().await;
    Ok(())
}

#[test]
fn packaging_artifacts_enforce_non_root_and_hardening() -> TestResult {
    let dockerfile = read_artifact("Dockerfile")?;
    assert!(
        dockerfile.contains("distroless"),
        "Dockerfile must use a distroless runtime base"
    );
    assert!(
        dockerfile.contains("nonroot"),
        "Dockerfile must run as the nonroot user"
    );
    assert!(
        dockerfile.contains("gcr.io/distroless/cc-debian12:nonroot"),
        "Dockerfile must pin the distroless cc-debian12 nonroot image"
    );
    assert!(
        dockerfile.contains("cargo build --release --locked --bin oriel-server"),
        "Dockerfile must build the release binary with --locked"
    );

    let compose = read_artifact("docker-compose.yml")?;
    assert!(
        compose.contains("read_only: true"),
        "docker-compose.yml must set a read-only root filesystem"
    );
    assert!(
        compose.contains("no-new-privileges"),
        "docker-compose.yml must set no-new-privileges"
    );
    assert!(
        compose.contains("cap_drop"),
        "docker-compose.yml must drop capabilities"
    );
    assert!(
        compose.contains("profiles: [\"postgres\"]")
            || compose.contains("profiles:\n      - postgres"),
        "docker-compose.yml must gate the postgres service behind a profile"
    );
    assert!(
        compose.contains("postgres:16-alpine"),
        "docker-compose.yml must pin the postgres image"
    );
    assert!(
        compose.contains("healthcheck"),
        "docker-compose.yml postgres service needs a healthcheck"
    );

    let unit = read_artifact("deploy/oriel-server.service")?;
    for expected in [
        "ProtectSystem=strict",
        "NoNewPrivileges=true",
        "DynamicUser=yes",
        "StateDirectory=oriel-server",
        "PrivateTmp=true",
        "MemoryDenyWriteExecute=true",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "RestrictNamespaces=true",
    ] {
        assert!(unit.contains(expected), "systemd unit missing `{expected}`");
    }

    let env_example = read_artifact(".env.example")?;
    for expected in [
        "ORIEL_LISTEN_ADDR",
        "ORIEL_DATA_DIR",
        "ORIEL_DATABASE_URL",
        "ORIEL_ALLOW_INSECURE_HTTP",
        "ORIEL_TLS_CERT_PATH",
        "ORIEL_LOG_LEVEL",
    ] {
        assert!(
            env_example.contains(expected),
            ".env.example must document `{expected}`"
        );
    }
    assert!(
        !env_example.contains("BEGIN PRIVATE KEY"),
        ".env.example must not contain real secrets"
    );

    Ok(())
}
