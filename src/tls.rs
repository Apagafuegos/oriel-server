use std::{path::Path, sync::Arc};

use rustls::{
    ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use thiserror::Error;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("failed to read TLS certificate chain from {path}: {source}")]
    ReadCert {
        path: String,
        #[source]
        source: rustls::pki_types::pem::Error,
    },

    #[error("TLS certificate file {path} contained no certificates")]
    EmptyCertChain { path: String },

    #[error("failed to read TLS private key from {path}: {source}")]
    ReadKey {
        path: String,
        #[source]
        source: rustls::pki_types::pem::Error,
    },

    #[error("failed to construct PQ TLS 1.3 ServerConfig: {0}")]
    BuildConfig(#[from] rustls::Error),
}

/// Construct the post-quantum hybrid `CryptoProvider` backed by `aws-lc-rs`:
/// - `X25519MLKEM768` advertised as first preference (hybrid PQ KEM)
/// - `X25519` as classical fallback for TLS 1.3 clients without PQ support
pub fn pq_crypto_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ];
    provider
}

/// Build a strict TLS 1.3-only `rustls::ServerConfig` with hybrid PQ key exchange (`X25519MLKEM768`).
///
/// TLS 1.2 and below are unconditionally rejected.
pub fn build_pq_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, TlsError> {
    let provider = Arc::new(pq_crypto_provider());

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// Load PEM certificate chain and private key from disk and construct a `TlsAcceptor`.
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|source| TlsError::ReadCert {
            path: cert_path.display().to_string(),
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| TlsError::ReadCert {
            path: cert_path.display().to_string(),
            source,
        })?;

    if certs.is_empty() {
        return Err(TlsError::EmptyCertChain {
            path: cert_path.display().to_string(),
        });
    }

    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|source| TlsError::ReadKey {
        path: key_path.display().to_string(),
        source,
    })?;

    let config = build_pq_server_config(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
