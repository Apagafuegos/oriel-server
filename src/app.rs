use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{FromRef, State},
    http::{HeaderName, HeaderValue, Method, Request, header},
    routing::get,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as HyperAutoBuilder,
    service::TowerToHyperService,
};
use serde::Serialize;
use thiserror::Error;
use tokio::{net::TcpListener, task::JoinSet};
use tokio_rustls::TlsAcceptor;
use tower_http::{
    catch_panic::CatchPanicLayer,
    compression::CompressionLayer,
    cors::{AllowOrigin, CorsLayer},
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, RequestId, SetRequestIdLayer},
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};

use crate::{
    config::Config,
    error::ApiError,
    proxy::{self, hibp::HibpProxy, icons::IconProxy},
    telemetry::sanitize_uri_for_logs,
    tls::{TlsError, load_tls_acceptor},
    ws::{self, SyncHub},
};

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

#[derive(Debug, Error)]
pub enum ServeError {
    #[error("failed to bind TCP listener on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("TLS configuration failed: {0}")]
    Tls(#[from] TlsError),

    #[error("server accept loop error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub icon_proxy: IconProxy,
    pub hibp_proxy: HibpProxy,
    pub sync_hub: SyncHub,
    ready: Arc<AtomicBool>,
    http_requests_total: Arc<AtomicU64>,
}

impl FromRef<AppState> for SyncHub {
    fn from_ref(state: &AppState) -> Self {
        state.sync_hub.clone()
    }
}

impl AppState {
    pub fn new(config: Config) -> Self {
        let icon_proxy = IconProxy::new(
            config.icon_proxy_enabled,
            config.data_dir.join("icon-cache"),
        );
        let hibp_proxy = HibpProxy::new(config.hibp_proxy_enabled);
        Self {
            config: Arc::new(config),
            icon_proxy,
            hibp_proxy,
            sync_hub: SyncHub::new(),
            ready: Arc::new(AtomicBool::new(true)),
            http_requests_total: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn http_requests_total(&self) -> u64 {
        self.http_requests_total.load(Ordering::Relaxed)
    }

    pub fn with_proxies(mut self, icon_proxy: IconProxy, hibp_proxy: HibpProxy) -> Self {
        self.icon_proxy = icon_proxy;
        self.hibp_proxy = hibp_proxy;
        self
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn readyz(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    if state.is_ready() {
        Ok(Json(HealthResponse { status: "ready" }))
    } else {
        Err(ApiError::ServiceUnavailable("server not ready".to_owned()))
    }
}

async fn metrics(State(state): State<AppState>) -> axum::response::Response {
    use axum::response::IntoResponse;

    let ready = u8::from(state.is_ready());
    let active_ws = state.sync_hub.active_connections();
    let requests = state.http_requests_total();
    let body = format!(
        "# HELP pk_server_ready Whether pk-server is ready to serve traffic (1 = ready, 0 = not ready)\n\
         # TYPE pk_server_ready gauge\n\
         pk_server_ready {ready}\n\
         # HELP pk_server_ws_active_connections Number of active authenticated WebSocket sync connections\n\
         # TYPE pk_server_ws_active_connections gauge\n\
         pk_server_ws_active_connections {active_ws}\n\
         # HELP pk_server_http_requests_total Total HTTP responses served by pk-server\n\
         # TYPE pk_server_http_requests_total counter\n\
         pk_server_http_requests_total {requests}\n"
    );

    let mut resp = (axum::http::StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

/// Build the configured Axum router with full security, CORS, limit, and scrubbing middleware.
pub fn build_router(state: AppState) -> Router {
    let max_body_bytes = state.config.max_body_bytes;
    let cors = build_cors_layer(&state.config.cors_allowed_origins);
    let request_counter = Arc::clone(&state.http_requests_total);

    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(|request: &Request<_>| {
            let request_id = request
                .extensions()
                .get::<RequestId>()
                .and_then(|id| id.header_value().to_str().ok())
                .unwrap_or("-");
            let sanitized_uri = sanitize_uri_for_logs(request.uri());
            tracing::info_span!(
                "http_request",
                method = %request.method(),
                uri = %sanitized_uri,
                request_id = %request_id,
            )
        })
        .on_response(
            move |response: &axum::http::Response<_>, latency: Duration, _span: &tracing::Span| {
                request_counter.fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    status = response.status().as_u16(),
                    latency_ms = latency.as_millis() as u64,
                    "http_response"
                );
            },
        );

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/api/v1/sync/ws", get(ws::ws_handler))
        .route("/api/v1/icons/{domain}", get(proxy::get_icon))
        .route(
            "/api/v1/breach/range/{prefix5}",
            get(proxy::get_breach_range),
        )
        .with_state(state)
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(CompressionLayer::new())
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
        .layer(cors)
        .layer(trace_layer)
        .layer(PropagateRequestIdLayer::new(X_REQUEST_ID))
        .layer(SetRequestIdLayer::new(X_REQUEST_ID, MakeRequestUuid))
        .layer(CatchPanicLayer::new())
}

fn build_cors_layer(origins: &[String]) -> CorsLayer {
    let parsed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();

    CorsLayer::new()
        .allow_origin(AllowOrigin::list(parsed))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, X_REQUEST_ID])
        .expose_headers([X_REQUEST_ID])
        .max_age(Duration::from_secs(600))
}

/// Bind and serve `router` over either PQ TLS 1.3 (when configured) or plain HTTP.
pub async fn serve<F>(config: Config, router: Router, shutdown: F) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(config.listen_addr)
        .await
        .map_err(|source| ServeError::Bind {
            addr: config.listen_addr,
            source,
        })?;

    if let Some(tls_cfg) = &config.tls {
        let acceptor = load_tls_acceptor(&tls_cfg.cert_path, &tls_cfg.key_path)?;
        serve_tls_listener(listener, acceptor, router, shutdown).await
    } else {
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(ServeError::Io)
    }
}

/// Serve an already-bound `TcpListener` using the supplied `TlsAcceptor` (PQ TLS 1.3).
pub async fn serve_tls_listener<F>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    shutdown: F,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);
    let mut connections = JoinSet::new();

    loop {
        tokio::select! {
            () = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "TCP accept error");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let router = router.clone();

                connections.spawn(async move {
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(s) => s,
                        Err(err) => {
                            tracing::debug!(peer = %peer_addr, error = %err, "TLS handshake rejected");
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = TowerToHyperService::new(router);
                    let builder = HyperAutoBuilder::new(TokioExecutor::new());
                    if let Err(err) = builder.serve_connection_with_upgrades(io, service).await {
                        tracing::debug!(peer = %peer_addr, error = %err, "HTTPS connection closed");
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }

    // Drain active connections briefly on shutdown.
    let drain_deadline = tokio::time::sleep(Duration::from_secs(5));
    tokio::pin!(drain_deadline);
    while !connections.is_empty() {
        tokio::select! {
            _ = connections.join_next() => {}
            () = &mut drain_deadline => {
                connections.abort_all();
                break;
            }
        }
    }

    Ok(())
}
