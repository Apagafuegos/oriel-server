use std::{
    collections::BTreeMap,
    io::{self, Write},
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use oriel_server::{
    app::{AppState, build_router},
    config::Config,
    telemetry::ScrubbingMakeWriter,
};
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEST_LOGS: OnceLock<SharedBuffer> = OnceLock::new();

fn init_test_subscriber() -> SharedBuffer {
    TEST_LOGS
        .get_or_init(|| {
            let buffer = SharedBuffer::default();
            let writer = ScrubbingMakeWriter::new(buffer.clone());
            let _ = tracing_subscriber::fmt()
                .json()
                .with_current_span(true)
                .with_writer(writer)
                .with_max_level(tracing::Level::INFO)
                .try_init();
            buffer
        })
        .clone()
}

#[derive(Clone, Default)]
struct SharedBuffer {
    inner: Arc<Mutex<Vec<u8>>>,
}

impl SharedBuffer {
    fn contents(&self) -> String {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        String::from_utf8_lossy(&guard).into_owned()
    }
}

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.inner))
    }
}

#[tokio::test]
async fn healthz_readyz_and_security_headers() -> TestResult {
    let cfg = Config::from_map(&BTreeMap::new())?;
    let state = AppState::new(cfg);
    let app = build_router(state.clone());

    let req = Request::builder().uri("/healthz").body(Body::empty())?;
    let resp = app.clone().oneshot(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(resp.headers().get("x-request-id").is_some());

    let ready_resp = app
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(ready_resp.status(), StatusCode::OK);

    state.set_ready(false);
    let not_ready = app
        .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body_bytes = not_ready.into_body().collect().await?.to_bytes();
    let body_text = String::from_utf8(body_bytes.to_vec())?;
    assert!(body_text.contains("service_unavailable"));

    Ok(())
}

#[tokio::test]
async fn tracing_scrubber_strips_headers_opaque_tokens_and_ciphertext() -> TestResult {
    let buffer = init_test_subscriber();

    let cfg = Config::from_map(&BTreeMap::new())?;
    let app = build_router(AppState::new(cfg));

    let req = Request::builder()
        .uri("/healthz?ticket=SUPER_SECRET_WS_TICKET&since=7")
        .header(header::AUTHORIZATION, "Bearer TOP_SECRET_JWT_TOKEN")
        .header(header::COOKIE, "oriel_session=TOP_SECRET_COOKIE")
        .body(Body::empty())?;

    let resp = app.oneshot(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);

    tracing::info!(
        authorization = "Bearer SECOND_SECRET_TOKEN",
        cookie = "sid=SECOND_SECRET_COOKIE",
        ke1 = "OPAQUE_KE1_SECRET_HEX",
        refresh_token = "ORIEL_RT_SECRET_VALUE",
        ciphertext = "ENCRYPTED_VAULT_BLOB_HEX",
        wrapped_dek = "WRAPPED_DEK_HEX",
        "simulated accidental sensitive log"
    );

    let logs = buffer.contents();
    assert!(!logs.is_empty(), "expected tracing output");

    for forbidden in [
        "SUPER_SECRET_WS_TICKET",
        "TOP_SECRET_JWT_TOKEN",
        "TOP_SECRET_COOKIE",
        "SECOND_SECRET_TOKEN",
        "SECOND_SECRET_COOKIE",
        "OPAQUE_KE1_SECRET_HEX",
        "ORIEL_RT_SECRET_VALUE",
        "ENCRYPTED_VAULT_BLOB_HEX",
        "WRAPPED_DEK_HEX",
    ] {
        assert!(
            !logs.contains(forbidden),
            "forbidden secret '{forbidden}' leaked into logs:\n{logs}"
        );
    }

    assert!(
        logs.contains("[REDACTED]"),
        "expected redaction markers in:\n{logs}"
    );
    assert!(
        logs.contains("since=7"),
        "safe query params should be preserved:\n{logs}"
    );

    Ok(())
}
