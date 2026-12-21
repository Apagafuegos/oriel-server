//! Filesystem-backed [`BlobStore`] with sharded layout and atomic writes.

use std::path::{Path, PathBuf};

use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use super::{BlobError, BlobStore, ByteStream, StoredBlob, validate_blob_key};

/// Filesystem-backed blob store rooted at a single directory.
///
/// Blobs are sharded into `root/{first two key chars}/{key}` so a single
/// directory never accumulates an unbounded number of entries.
#[derive(Clone, Debug)]
pub struct FsBlobStore {
    root: PathBuf,
}

impl FsBlobStore {
    /// Create a store rooted at `root`. The directory is created lazily.
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Absolute path a validated `key` maps to.
    fn path_for(&self, key: &str) -> PathBuf {
        if key.len() < 2 {
            self.root.join(key)
        } else {
            self.root.join(&key[..2]).join(key)
        }
    }

    /// Stream chunks into `temp`, enforcing `max_bytes`, and return the byte
    /// count plus SHA-256 digest. The temp file is removed on any failure.
    async fn write_temp(
        temp: &Path,
        mut stream: ByteStream,
        max_bytes: u64,
    ) -> Result<(u64, [u8; 32]), BlobError> {
        let mut file = tokio::fs::File::create(temp).await?;
        let mut hasher = Sha256::new();
        let mut size: u64 = 0;
        let mut outcome: Result<(), BlobError> = Ok(());

        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => {
                    size = size.saturating_add(chunk.len() as u64);
                    if size > max_bytes {
                        outcome = Err(BlobError::SizeLimitExceeded { max_bytes });
                        break;
                    }
                    hasher.update(&chunk);
                    if let Err(err) = file.write_all(&chunk).await {
                        outcome = Err(BlobError::Io(err));
                        break;
                    }
                }
                Err(err) => {
                    outcome = Err(BlobError::Io(err));
                    break;
                }
            }
        }

        if outcome.is_ok() {
            if let Err(err) = file.flush().await {
                outcome = Err(BlobError::Io(err));
            } else if let Err(err) = file.sync_all().await {
                outcome = Err(BlobError::Io(err));
            }
        }

        drop(file);

        if let Err(err) = outcome {
            let _ = tokio::fs::remove_file(temp).await;
            return Err(err);
        }

        let digest = hasher.finalize();
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&digest);
        Ok((size, sha256))
    }
}

#[async_trait::async_trait]
impl BlobStore for FsBlobStore {
    async fn put_stream(
        &self,
        key: &str,
        stream: ByteStream,
        max_bytes: u64,
        expected_sha256: Option<[u8; 32]>,
    ) -> Result<StoredBlob, BlobError> {
        validate_blob_key(key)?;

        let final_path = self.path_for(key);
        let dir = match final_path.parent() {
            Some(parent) => parent.to_path_buf(),
            None => self.root.clone(),
        };
        tokio::fs::create_dir_all(&dir).await?;

        let temp = dir.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
        let (size_bytes, sha256) = Self::write_temp(&temp, stream, max_bytes).await?;

        if let Some(expected) = expected_sha256
            && expected != sha256
        {
            let _ = tokio::fs::remove_file(&temp).await;
            return Err(BlobError::ChecksumMismatch {
                expected: hex::encode(expected),
                actual: hex::encode(sha256),
            });
        }

        if let Err(err) = tokio::fs::rename(&temp, &final_path).await {
            let _ = tokio::fs::remove_file(&temp).await;
            return Err(BlobError::Io(err));
        }

        Ok(StoredBlob {
            key: key.to_owned(),
            size_bytes,
            sha256,
        })
    }

    async fn get_stream(&self, key: &str) -> Result<ByteStream, BlobError> {
        validate_blob_key(key)?;
        match tokio::fs::File::open(self.path_for(key)).await {
            Ok(file) => Ok(Box::pin(tokio_util::io::ReaderStream::new(file))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(BlobError::NotFound),
            Err(err) => Err(BlobError::Io(err)),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), BlobError> {
        validate_blob_key(key)?;
        match tokio::fs::remove_file(self.path_for(key)).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(BlobError::Io(err)),
        }
    }

    async fn exists(&self, key: &str) -> Result<bool, BlobError> {
        validate_blob_key(key)?;
        Ok(tokio::fs::try_exists(self.path_for(key)).await?)
    }
}
