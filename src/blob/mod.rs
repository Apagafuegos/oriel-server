//! Pluggable streaming encrypted attachment storage (`FsBlobStore` and `S3BlobStore`).

pub mod fs;
pub mod s3;

pub use fs::FsBlobStore;
pub use s3::{S3BlobStore, S3Config};

/// A fallible stream of raw blob bytes.
pub type ByteStream = std::pin::Pin<
    Box<dyn futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send>,
>;

/// Errors produced by the pluggable blob storage layer.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// The blob key is not a valid, safe storage key.
    #[error("invalid blob key: {0}")]
    InvalidKey(String),

    /// The requested blob does not exist.
    #[error("blob not found")]
    NotFound,

    /// The blob exceeds the per-upload size limit.
    #[error("blob exceeds maximum size of {max_bytes} bytes")]
    SizeLimitExceeded { max_bytes: u64 },

    /// The owning user has no remaining quota.
    #[error("user quota of {quota_bytes} bytes exceeded")]
    QuotaExceeded { quota_bytes: u64 },

    /// The streamed content did not match the expected digest.
    #[error("checksum mismatch: expected {expected}, actual {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    /// Local filesystem or stream I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Remote object storage failure.
    #[error("blob upstream error: {0}")]
    Upstream(String),
}

/// Metadata describing a blob that has been persisted by a [`BlobStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlob {
    /// Storage key the blob was written under.
    pub key: String,
    /// Number of bytes persisted.
    pub size_bytes: u64,
    /// SHA-256 digest of the persisted content.
    pub sha256: [u8; 32],
}

/// Maximum accepted key length in bytes.
const MAX_KEY_LEN: usize = 128;

/// Validate a blob key: `1..=128` bytes of ASCII `[a-zA-Z0-9._-]`, no leading
/// dot and no `..` sequence.
pub fn validate_blob_key(key: &str) -> Result<(), BlobError> {
    if key.is_empty() || key.len() > MAX_KEY_LEN {
        return Err(BlobError::InvalidKey(key.to_owned()));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BlobError::InvalidKey(key.to_owned()));
    }
    if key.starts_with('.') || key.contains("..") {
        return Err(BlobError::InvalidKey(key.to_owned()));
    }
    Ok(())
}

/// Ensure a user's stored bytes plus the incoming blob stay within quota.
pub fn check_user_quota(
    used_bytes: u64,
    incoming_bytes: u64,
    quota_bytes: u64,
) -> Result<(), BlobError> {
    if used_bytes.saturating_add(incoming_bytes) > quota_bytes {
        return Err(BlobError::QuotaExceeded { quota_bytes });
    }
    Ok(())
}

/// Pluggable, streaming blob storage backend.
#[async_trait::async_trait]
pub trait BlobStore: Send + Sync {
    /// Stream `stream` into `key`, enforcing `max_bytes` and optionally verifying
    /// the SHA-256 digest of the content.
    async fn put_stream(
        &self,
        key: &str,
        stream: ByteStream,
        max_bytes: u64,
        expected_sha256: Option<[u8; 32]>,
    ) -> Result<StoredBlob, BlobError>;

    /// Open a streaming reader for `key`.
    async fn get_stream(&self, key: &str) -> Result<ByteStream, BlobError>;

    /// Delete `key`, succeeding when it is already absent.
    async fn delete(&self, key: &str) -> Result<(), BlobError>;

    /// Report whether `key` currently exists.
    async fn exists(&self, key: &str) -> Result<bool, BlobError>;
}
