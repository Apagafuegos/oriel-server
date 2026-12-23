use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{HeaderValue, Request, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use http_body_util::BodyExt;
use oriel_server::{
    app::{AppState, build_router},
    config::Config,
    proxy::{
        hibp::HibpProxy,
        icons::IconProxy,
        ssrf::{DnsResolver, MAX_ICON_BYTES, SsrfError},
    },
};
use tokio::net::TcpListener;
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MINIMAL_PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01";

struct MockDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

#[async_trait]
impl DnsResolver for MockDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, SsrfError> {
        match self.records.get(host) {
            Some(ips) => Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect()),
            None => Err(SsrfError::UnresolvedHost(host.to_owned())),
        }
    }
}

#[tokio::test]
async fn ssrf_blocks_metadata_ip_and_private_dns_resolutions() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut records = HashMap::new();
    records.insert("loopback.example".to_owned(), vec!["127.0.0.1".parse()?]);
    records.insert("rfc1918.example".to_owned(), vec!["10.0.0.5".parse()?]);
    records.insert(
        "mixed.example".to_owned(),
        vec!["93.184.216.34".parse()?, "169.254.169.254".parse()?],
    );
    records.insert(
        "v4mapped.example".to_owned(),
        vec!["::ffff:127.0.0.1".parse()?],
    );

    let resolver = Arc::new(MockDnsResolver { records });
    let icon_proxy = IconProxy::with_resolver(true, dir.path().join("icons"), resolver);
    let hibp_proxy = HibpProxy::new(true);

    let cfg = Config::from_map(&BTreeMap::new())?;
    let app = build_router(AppState::new(cfg).with_proxies(icon_proxy, hibp_proxy));

    for target in [
        "169.254.169.254",
        "127.0.0.1",
        "localhost",
        "loopback.example",
        "rfc1918.example",
        "mixed.example",
        "v4mapped.example",
    ] {
        let req = Request::builder()
            .uri(format!("/api/v1/icons/{target}"))
            .body(Body::empty())?;
        let resp = app.clone().oneshot(req).await?;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "SSRF target '{target}' must be rejected with 400"
        );
    }

    Ok(())
}

#[tokio::test]
async fn proxy_fetches_valid_png_caches_it_and_rejects_oversize_or_svg() -> TestResult {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let mock_upstream = Router::new().route(
        "/favicon.ico",
        get(move |req: Request<Body>| {
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let host = req
                    .headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if host.starts_with("good.example") {
                    (StatusCode::OK, MINIMAL_PNG.to_vec()).into_response()
                } else if host.starts_with("big.example") {
                    let mut payload = MINIMAL_PNG.to_vec();
                    payload.resize(MAX_ICON_BYTES + 64, 0u8);
                    (StatusCode::OK, payload).into_response()
                } else if host.starts_with("svg.example") {
                    (
                        StatusCode::OK,
                        b"<svg><script>alert(1)</script></svg>".to_vec(),
                    )
                        .into_response()
                } else if host.starts_with("redir-evil.example") {
                    let mut resp = StatusCode::FOUND.into_response();
                    resp.headers_mut().insert(
                        header::LOCATION,
                        HeaderValue::from_static("http://169.254.169.254/latest/meta-data/"),
                    );
                    resp
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = listener.local_addr()?;
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_upstream).await;
    });

    let dir = tempfile::tempdir()?;
    let mut records = HashMap::new();
    for host in [
        "good.example",
        "big.example",
        "svg.example",
        "redir-evil.example",
    ] {
        records.insert(host.to_owned(), vec![upstream_addr.ip()]);
    }

    let resolver = Arc::new(MockDnsResolver { records });
    let icon_proxy = IconProxy::with_resolver(true, dir.path().join("icons"), resolver)
        .with_test_upstream("http", upstream_addr.port(), true);
    let cfg = Config::from_map(&BTreeMap::new())?;
    let app = build_router(AppState::new(cfg).with_proxies(icon_proxy, HibpProxy::new(false)));

    // 1. Valid PNG succeeds and sets sandboxed CSP + image/png
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/icons/good.example")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(
        resp1
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Second request hits disk LRU cache (upstream hit count unchanged)
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/icons/good.example")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Oversized payload (> 128 KB) is rejected with 400
    let big_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/icons/big.example")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(big_resp.status(), StatusCode::BAD_REQUEST);

    // 4. SVG/script payload is rejected with 400
    let svg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/icons/svg.example")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(svg_resp.status(), StatusCode::BAD_REQUEST);

    // 5. Redirect hop targeting private/metadata IP literal is rejected with 400
    let redir_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/icons/redir-evil.example")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(redir_resp.status(), StatusCode::BAD_REQUEST);

    server_handle.abort();
    Ok(())
}

#[tokio::test]
async fn hibp_proxy_rejects_invalid_prefixes_and_caches_valid_ranges() -> TestResult {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);

    let mock_hibp = Router::new().route(
        "/range/{prefix}",
        get(move |Path(prefix): Path<String>| {
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    format!("0018A45C4D1DEF81644B54AB7F969B88D65:21\r\n# {prefix}"),
                )
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_hibp).await;
    });

    let hibp = HibpProxy::with_base_url(true, format!("http://{addr}/range"));
    let cfg = Config::from_map(&BTreeMap::new())?;
    let app = build_router(
        AppState::new(cfg).with_proxies(IconProxy::new(false, std::env::temp_dir()), hibp),
    );

    // Invalid prefixes MUST return 400 without hitting upstream
    for bad in [
        "ZZZZZ",
        "21bd1",
        "1234",
        "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/breach/range/{bad}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "invalid prefix '{bad}' must return 400"
        );
    }
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "upstream must not be contacted for invalid prefixes"
    );

    // Valid 5-char uppercase hex succeeds and caches
    let ok1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/breach/range/21BD1")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ok1.status(), StatusCode::OK);
    let body = ok1.into_body().collect().await?.to_bytes();
    assert!(std::str::from_utf8(&body)?.contains("0018A45C4D1DEF81644B54AB7F969B88D65:21"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let ok2 = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/breach/range/21BD1")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ok2.status(), StatusCode::OK);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    server_handle.abort();
    Ok(())
}
