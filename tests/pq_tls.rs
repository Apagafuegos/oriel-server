use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use axum::{Router, extract::ConnectInfo, routing::get};
use oriel_server::{
    app::{AppState, build_router, serve_tls_listener},
    config::Config,
    tls::{load_tls_acceptor, pq_crypto_provider},
};
use rustls::{
    ClientConfig, NamedGroup, ProtocolVersion, RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_rustls::TlsConnector;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct EphemeralCerts {
    _dir: TempDir,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    cert_der: CertificateDer<'static>,
}

fn generate_ephemeral_certs() -> Result<EphemeralCerts, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    let cert_der = certified.cert.der().clone();

    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert_pem)?;
    std::fs::write(&key_path, key_pem)?;

    Ok(EphemeralCerts {
        _dir: dir,
        cert_path,
        key_path,
        cert_der,
    })
}

fn build_root_store(
    cert: CertificateDer<'static>,
) -> Result<RootCertStore, Box<dyn std::error::Error>> {
    let mut roots = RootCertStore::empty();
    roots.add(cert)?;
    Ok(roots)
}

#[tokio::test]
async fn pq_tls13_negotiates_x25519mlkem768_and_serves_healthz() -> TestResult {
    let certs = generate_ephemeral_certs()?;
    let acceptor = load_tls_acceptor(&certs.cert_path, &certs.key_path)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let cfg = Config::from_map(&BTreeMap::new())?;
    let router = build_router(AppState::new(cfg));
    let (tx, rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = serve_tls_listener(listener, acceptor, router, async move {
            let _ = rx.await;
        })
        .await;
    });

    let roots = build_root_store(certs.cert_der)?;
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(pq_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("localhost")?;
    let mut tls = connector.connect(server_name, tcp).await?;

    let (_, conn) = tls.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    let kx = conn
        .negotiated_key_exchange_group()
        .ok_or("missing negotiated key exchange group")?;
    assert_eq!(kx.name(), NamedGroup::X25519MLKEM768);

    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    tls.flush().await?;

    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await?;
    let text = String::from_utf8(resp)?;
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "unexpected response: {text}"
    );
    assert!(
        text.contains(r#"{"status":"ok"}"#),
        "unexpected body: {text}"
    );

    let _ = tx.send(());
    server_task.await?;
    Ok(())
}

#[tokio::test]
async fn classical_x25519_tls13_client_succeeds() -> TestResult {
    let certs = generate_ephemeral_certs()?;
    let acceptor = load_tls_acceptor(&certs.cert_path, &certs.key_path)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let cfg = Config::from_map(&BTreeMap::new())?;
    let router = build_router(AppState::new(cfg));
    let (tx, rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = serve_tls_listener(listener, acceptor, router, async move {
            let _ = rx.await;
        })
        .await;
    });

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];

    let roots = build_root_store(certs.cert_der)?;
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await?;
    let tls = connector
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?;

    let (_, conn) = tls.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    let kx = conn
        .negotiated_key_exchange_group()
        .ok_or("missing negotiated key exchange group")?;
    assert_eq!(kx.name(), NamedGroup::X25519);
    drop(tls);

    let _ = tx.send(());
    server_task.await?;
    Ok(())
}

#[tokio::test]
async fn tls12_downgrade_attempt_is_rejected() -> TestResult {
    let certs = generate_ephemeral_certs()?;
    let acceptor = load_tls_acceptor(&certs.cert_path, &certs.key_path)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let cfg = Config::from_map(&BTreeMap::new())?;
    let router = build_router(AppState::new(cfg));
    let (tx, rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = serve_tls_listener(listener, acceptor, router, async move {
            let _ = rx.await;
        })
        .await;
    });

    let roots = build_root_store(certs.cert_der)?;
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await?;
    let result = connector
        .connect(ServerName::try_from("localhost")?, tcp)
        .await;

    assert!(result.is_err(), "TLS 1.2 handshake must be rejected");

    let _ = tx.send(());
    server_task.await?;
    Ok(())
}

#[tokio::test]
async fn tls_connections_carry_the_client_address() -> TestResult {
    let certs = generate_ephemeral_certs()?;
    let acceptor = load_tls_acceptor(&certs.cert_path, &certs.key_path)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let router = Router::new().route(
        "/peer",
        get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
    );
    let (tx, rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = serve_tls_listener(listener, acceptor, router, async move {
            let _ = rx.await;
        })
        .await;
    });

    let client_cfg = ClientConfig::builder_with_provider(Arc::new(pq_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(build_root_store(certs.cert_der)?)
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await?;
    let client_addr = tcp.local_addr()?;
    let mut tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?;
    tls.write_all(b"GET /peer HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await?;
    let text = String::from_utf8(resp)?;
    assert!(text.ends_with(&client_addr.to_string()), "{text}");

    let _ = tx.send(());
    server_task.await?;
    Ok(())
}
