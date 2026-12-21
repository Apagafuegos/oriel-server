//! S3-compatible object storage backend using pure-Rust AWS Signature V4.

use std::fmt;

use chrono::Utc;
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use reqwest::Method;
use sha2::{Digest, Sha256};

use super::{BlobError, BlobStore, ByteStream, StoredBlob, validate_blob_key};

type HmacSha256 = Hmac<Sha256>;

/// SHA-256 of the empty string, used as the payload hash for bodyless requests.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Connection settings for an S3-compatible endpoint (path-style addressing).
#[derive(Clone)]
pub struct S3Config {
    /// Base endpoint, e.g. `http://127.0.0.1:9000`.
    pub endpoint: String,
    /// Signing region, e.g. `us-east-1`.
    pub region: String,
    /// Target bucket name.
    pub bucket: String,
    /// Access key id.
    pub access_key_id: String,
    /// Secret access key (never rendered in `Debug` output).
    pub secret_access_key: String,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .finish()
    }
}

/// SigV4 headers derived for one request.
struct SignedHeaders {
    amz_date: String,
    authorization: String,
}

/// S3-compatible [`BlobStore`] over `reqwest` with pure-Rust SigV4 signing.
#[derive(Clone)]
pub struct S3BlobStore {
    config: S3Config,
    client: reqwest::Client,
    host: String,
    base_url: String,
}

impl S3BlobStore {
    /// Build a store from `config`, deriving the signing host and base URL.
    pub fn new(config: S3Config) -> Result<Self, BlobError> {
        let parsed = url::Url::parse(&config.endpoint)
            .map_err(|err| BlobError::Upstream(format!("invalid s3 endpoint: {err}")))?;
        let host = match (parsed.host_str(), parsed.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_owned(),
            (None, _) => return Err(BlobError::Upstream("s3 endpoint has no host".to_owned())),
        };
        let base_url = config.endpoint.trim_end_matches('/').to_owned();
        let client = reqwest::Client::builder()
            .build()
            .map_err(|err| BlobError::Upstream(err.to_string()))?;
        Ok(Self {
            config,
            client,
            host,
            base_url,
        })
    }

    /// Canonical, URI-encoded path for `key`.
    fn canonical_uri(&self, key: &str) -> String {
        format!("/{}/{}", uri_encode(&self.config.bucket), uri_encode(key))
    }

    /// Build the SigV4 `x-amz-date` and `Authorization` header values.
    fn sign(
        &self,
        method: &str,
        canonical_uri: &str,
        payload_hash: &str,
    ) -> Result<SignedHeaders, BlobError> {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            self.host, payload_hash, amz_date
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );

        let scope = format!("{}/{}/s3/aws4_request", date_stamp, self.config.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let secret = format!("AWS4{}", self.config.secret_access_key);
        let k_date = hmac_sha256(secret.as_bytes(), date_stamp.as_bytes())?;
        let k_region = hmac_sha256(&k_date, self.config.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, b"s3")?;
        let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={signed_headers}, Signature={signature}",
            self.config.access_key_id, scope
        );

        Ok(SignedHeaders {
            amz_date,
            authorization,
        })
    }

    /// Send a signed request, optionally with a buffered body.
    async fn send(
        &self,
        method: Method,
        key: &str,
        payload_hash: &str,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, BlobError> {
        let canonical_uri = self.canonical_uri(key);
        let signed = self.sign(method.as_str(), &canonical_uri, payload_hash)?;
        let url = format!("{}{canonical_uri}", self.base_url);

        let mut request = self
            .client
            .request(method, url)
            .header("host", &self.host)
            .header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("authorization", signed.authorization);
        if let Some(bytes) = body {
            request = request.body(bytes);
        }
        request
            .send()
            .await
            .map_err(|err| BlobError::Upstream(err.to_string()))
    }

    /// Map a non-success response to an upstream error.
    fn upstream_status(status: reqwest::StatusCode) -> BlobError {
        BlobError::Upstream(format!("s3 returned status {status}"))
    }
}

#[async_trait::async_trait]
impl BlobStore for S3BlobStore {
    async fn put_stream(
        &self,
        key: &str,
        mut stream: ByteStream,
        max_bytes: u64,
        expected_sha256: Option<[u8; 32]>,
    ) -> Result<StoredBlob, BlobError> {
        validate_blob_key(key)?;

        // The SigV4 payload hash must cover the whole object, so the stream is
        // buffered while enforcing the size limit.
        let mut body: Vec<u8> = Vec::new();
        while let Some(item) = stream.next().await {
            let chunk = item?;
            if (body.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
                return Err(BlobError::SizeLimitExceeded { max_bytes });
            }
            body.extend_from_slice(&chunk);
        }

        let size_bytes = body.len() as u64;
        let digest = Sha256::digest(&body);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&digest);

        if let Some(expected) = expected_sha256
            && expected != sha256
        {
            return Err(BlobError::ChecksumMismatch {
                expected: hex::encode(expected),
                actual: hex::encode(sha256),
            });
        }

        let payload_hash = hex::encode(sha256);
        let response = self
            .send(Method::PUT, key, &payload_hash, Some(body))
            .await?;
        if !response.status().is_success() {
            return Err(Self::upstream_status(response.status()));
        }

        Ok(StoredBlob {
            key: key.to_owned(),
            size_bytes,
            sha256,
        })
    }

    async fn get_stream(&self, key: &str) -> Result<ByteStream, BlobError> {
        validate_blob_key(key)?;
        let response = self.send(Method::GET, key, EMPTY_SHA256, None).await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(BlobError::NotFound);
        }
        if !status.is_success() {
            return Err(Self::upstream_status(status));
        }

        let stream = futures_util::stream::unfold(Some(response), |state| async move {
            let mut response = state?;
            match response.chunk().await {
                Ok(Some(chunk)) => Some((Ok(chunk), Some(response))),
                Ok(None) => None,
                Err(err) => Some((Err(std::io::Error::other(err)), None)),
            }
        });
        Ok(Box::pin(stream))
    }

    async fn delete(&self, key: &str) -> Result<(), BlobError> {
        validate_blob_key(key)?;
        let response = self.send(Method::DELETE, key, EMPTY_SHA256, None).await?;
        let status = response.status();
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(Self::upstream_status(status))
        }
    }

    async fn exists(&self, key: &str) -> Result<bool, BlobError> {
        validate_blob_key(key)?;
        let response = self.send(Method::HEAD, key, EMPTY_SHA256, None).await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            Ok(false)
        } else if status.is_success() {
            Ok(true)
        } else {
            Err(Self::upstream_status(status))
        }
    }
}

/// Hex-encoded SHA-256 of `data`.
fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Keyed HMAC-SHA256 of `data`.
fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, BlobError> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|err| BlobError::Upstream(err.to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Percent-encode `input` for a SigV4 canonical URI, preserving `/`.
fn uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}
