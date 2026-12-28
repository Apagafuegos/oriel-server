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
    Extension, Json, Router,
    extract::{ConnectInfo, FromRef, Path, State},
    http::{HeaderName, HeaderValue, Method, Request, header},
    routing::{get, post},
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
    auth::{
        AuthVerifier, SessionVerifier,
        account::account_router,
        opaque::{AuthRouterState, auth_router},
    },
    blob::BlobStore,
    config::Config,
    db::VaultRepository,
    error::ApiError,
    proxy::{self, hibp::HibpProxy, icons::IconProxy},
    relay::{RelayHub, RelayRouterState, relay_router},
    sends::{AccessSendRequest, AccessSendResponse, SendRepository},
    telemetry::sanitize_uri_for_logs,
    tls::{TlsError, load_tls_acceptor},
    vault::{
        VaultRouterState,
        attachments::{AttachmentRepository, AttachmentRouterState, attachments_router},
        vault_router,
    },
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
    pub relay_hub: RelayHub,
    pub auth: AuthVerifier,
    pub auth_router_state: Option<AuthRouterState>,
    pub vault_repo: Option<Arc<dyn VaultRepository>>,
    pub send_repo: Option<Arc<dyn SendRepository>>,
    pub attachment_repo: Option<Arc<dyn AttachmentRepository>>,
    pub blob_store: Option<Arc<dyn BlobStore>>,
    ready: Arc<AtomicBool>,
    http_requests_total: Arc<AtomicU64>,
}

impl FromRef<AppState> for SyncHub {
    fn from_ref(state: &AppState) -> Self {
        state.sync_hub.clone()
    }
}

impl FromRef<AppState> for RelayHub {
    fn from_ref(state: &AppState) -> Self {
        state.relay_hub.clone()
    }
}

impl FromRef<AppState> for AuthVerifier {
    fn from_ref(state: &AppState) -> Self {
        state.auth.clone()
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
            relay_hub: RelayHub::new(),
            auth: AuthVerifier::default(),
            auth_router_state: None,
            vault_repo: None,
            send_repo: None,
            attachment_repo: None,
            blob_store: None,
            ready: Arc::new(AtomicBool::new(true)),
            http_requests_total: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_repositories(
        mut self,
        vault_repo: Arc<dyn VaultRepository>,
        send_repo: Arc<dyn SendRepository>,
    ) -> Self {
        self.vault_repo = Some(vault_repo);
        self.send_repo = Some(send_repo);
        self
    }

    pub fn with_auth(mut self, auth: AuthVerifier) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_auth_router(mut self, mut auth_state: AuthRouterState) -> Self {
        auth_state.relay_hub = self.relay_hub.clone();
        self.auth = AuthVerifier::new(Arc::new(SessionVerifier {
            tokens: auth_state.token_authority.clone(),
            sessions: Arc::clone(&auth_state.session_repo),
        }));
        self.auth_router_state = Some(auth_state);
        self
    }

    pub fn with_attachments(
        mut self,
        attachment_repo: Arc<dyn AttachmentRepository>,
        blob_store: Arc<dyn BlobStore>,
    ) -> Self {
        self.attachment_repo = Some(attachment_repo);
        self.blob_store = Some(blob_store);
        self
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
    if !state.is_ready() {
        return Err(ApiError::ServiceUnavailable("server not ready".to_owned()));
    }
    if let Some(repo) = &state.vault_repo
        && repo.ping().await.is_err()
    {
        return Err(ApiError::ServiceUnavailable(
            "database connectivity check failed".to_owned(),
        ));
    }
    Ok(Json(HealthResponse { status: "ready" }))
}

async fn access_send_route(
    State(state): State<AppState>,
    Path(token): Path<String>,
    body: Option<Json<AccessSendRequest>>,
) -> Result<Json<AccessSendResponse>, ApiError> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let Some(repo) = &state.send_repo else {
        return Err(ApiError::NotFound);
    };

    let verifier = body
        .and_then(|Json(req)| req.password_verifier)
        .map(|encoded| STANDARD.decode(encoded))
        .transpose()
        .map_err(|_| ApiError::BadRequest("invalid password_verifier encoding".to_owned()))?;

    let now_ms = chrono::Utc::now().timestamp_millis();
    let payload = repo
        .access_send(&token, verifier.as_deref(), now_ms)
        .await
        .map_err(|err| match err {
            crate::sends::SendError::NotFound => ApiError::NotFound,
            crate::sends::SendError::Unauthorized => ApiError::Unauthorized,
            crate::sends::SendError::InvalidInput(msg) => ApiError::BadRequest(msg),
            crate::sends::SendError::Db(_) => ApiError::Internal,
        })?;

    Ok(Json(AccessSendResponse {
        id: payload.id,
        kind: payload.kind,
        envelope: STANDARD.encode(&payload.envelope),
        blob_key: payload.blob_key,
        access_count: payload.access_count,
        max_access_count: payload.max_access_count,
        expires_at: payload.expires_at,
        purged_after_access: payload.purged_after_access,
    }))
}

async fn metrics(State(state): State<AppState>) -> axum::response::Response {
    use axum::response::IntoResponse;

    let ready = u8::from(state.is_ready());
    let active_ws = state.sync_hub.active_connections();
    let requests = state.http_requests_total();
    let body = format!(
        "# HELP oriel_server_ready Whether oriel-server is ready to serve traffic (1 = ready, 0 = not ready)\n\
         # TYPE oriel_server_ready gauge\n\
         oriel_server_ready {ready}\n\
         # HELP oriel_server_ws_active_connections Number of active authenticated WebSocket sync connections\n\
         # TYPE oriel_server_ws_active_connections gauge\n\
         oriel_server_ws_active_connections {active_ws}\n\
         # HELP oriel_server_http_requests_total Total HTTP responses served by oriel-server\n\
         # TYPE oriel_server_http_requests_total counter\n\
         oriel_server_http_requests_total {requests}\n"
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

    let auth_routes = state.auth_router_state.clone().map(|auth_state| {
        auth_router(auth_state.clone()).merge(account_router(auth_state, state.auth.clone()))
    });

    let vault_routes = state.vault_repo.as_ref().map(|repo| {
        vault_router(VaultRouterState {
            repo: Arc::clone(repo),
            sync_hub: state.sync_hub.clone(),
            auth: state.auth.clone(),
        })
    });

    let attachment_routes = match (&state.attachment_repo, &state.blob_store) {
        (Some(repo), Some(blobs)) => Some(attachments_router(AttachmentRouterState {
            repo: Arc::clone(repo),
            blobs: Arc::clone(blobs),
            auth: state.auth.clone(),
            max_attachment_bytes: state.config.max_attachment_bytes,
        })),
        _ => None,
    };

    let relay_tokens =
        state
            .auth_router_state
            .as_ref()
            .map(|auth_state| crate::relay::RelayTokenAuthority {
                tokens: auth_state.token_authority.clone(),
                sessions: Some(Arc::clone(&auth_state.session_repo)),
            });

    let relay_routes = relay_router(RelayRouterState {
        relay_hub: state.relay_hub.clone(),
        auth: state.auth.clone(),
        relay_tokens,
    });

    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/api/v1/sync/ws", get(ws::ws_handler))
        .route("/api/v1/send/{token}", post(access_send_route))
        .route("/api/v1/icons/{domain}", get(proxy::get_icon))
        .route(
            "/api/v1/breach/range/{prefix5}",
            get(proxy::get_breach_range),
        )
        .with_state(state)
        .merge(relay_routes);

    if let Some(auth_routes) = auth_routes {
        router = router.merge(auth_routes);
    }

    if let Some(vault_routes) = vault_routes {
        router = router.merge(vault_routes);
    }

    // Apply JSON body limit to standard API routes, then merge streaming
    // attachment routes outside it so large encrypted uploads stream up to
    // `ORIEL_MAX_ATTACHMENT_BYTES` without hitting the 2 MiB JSON cap.
    router = router.layer(RequestBodyLimitLayer::new(max_body_bytes));

    if let Some(attachment_routes) = attachment_routes {
        router = router.merge(attachment_routes);
    }

    router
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
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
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
                // Sign-in limits are per address, so handlers need the real peer here too.
                let router = router.clone().layer(Extension(ConnectInfo(peer_addr)));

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
