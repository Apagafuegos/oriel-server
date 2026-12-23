//! Integration tests for the pluggable blob storage layer.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

use axum::{
    Router,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::put,
};
use bytes::Bytes as ChunkBytes;
use futures_util::StreamExt;
use oriel_server::blob::{
    BlobError, BlobStore, ByteStream, FsBlobStore, S3BlobStore, S3Config, StoredBlob,
    check_user_quota, validate_blob_key,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn stream_of(chunks: Vec<Vec<u8>>) -> ByteStream {
    futures_util::stream::iter(
        chunks
            .into_iter()
            .map(|chunk| Ok(ChunkBytes::from(chunk)))
            .collect::<Vec<_>>(),
    )
    .boxed()
}

async fn collect(mut stream: ByteStream) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        out.extend_from_slice(&item?);
    }
    Ok(out)
}

fn digest_of(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn count_files(root: &Path) -> Result<usize, std::io::Error> {
    let mut count = 0;
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            } else {
                count += 1;
            }
        }
    }
    Ok(count)
}

#[tokio::test]
async fn fs_blob_store_streams_multi_chunk_verifies_sha256_and_deletes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = FsBlobStore::new(dir.path().to_path_buf());

    let key = "attachments_01";
    let chunks = vec![b"alpha-".to_vec(), b"beta-".to_vec(), b"gamma".to_vec()];
    let payload: Vec<u8> = chunks.iter().flatten().copied().collect();

    let stored: StoredBlob = store
        .put_stream(
            key,
            stream_of(chunks.clone()),
            1024,
            Some(digest_of(&payload)),
        )
        .await?;
    assert_eq!(stored.key, key);
    assert_eq!(stored.size_bytes, payload.len() as u64);
    assert_eq!(stored.sha256, digest_of(&payload));

    // Sharded layout: root/{first two key chars}/{key}.
    assert!(dir.path().join("at").join(key).is_file());

    assert!(store.exists(key).await?);
    let fetched = collect(store.get_stream(key).await?).await?;
    assert_eq!(fetched, payload);

    store.delete(key).await?;
    assert!(!store.exists(key).await?);
    store.delete(key).await?;
    assert!(matches!(
        store.get_stream(key).await,
        Err(BlobError::NotFound)
    ));

    Ok(())
}

#[tokio::test]
async fn fs_blob_store_rejects_corrupted_sha256_oversize_and_path_traversal() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = FsBlobStore::new(dir.path().to_path_buf());

    let payload = b"some-content".to_vec();
    let wrong = digest_of(b"other-content");
    let err = store
        .put_stream(
            "blob_a",
            stream_of(vec![payload.clone()]),
            1024,
            Some(wrong),
        )
        .await;
    assert!(matches!(err, Err(BlobError::ChecksumMismatch { .. })));

    let big = vec![7u8; 4096];
    let err = store
        .put_stream("blob_b", stream_of(vec![big]), 1024, None)
        .await;
    assert!(matches!(
        err,
        Err(BlobError::SizeLimitExceeded { max_bytes: 1024 })
    ));

    for bad_key in ["../escape", ".hidden", "a..b", "", "has space", "slash/key"] {
        assert!(
            matches!(validate_blob_key(bad_key), Err(BlobError::InvalidKey(_))),
            "expected invalid key: {bad_key}"
        );
    }
    assert!(validate_blob_key("ok-key_1.2").is_ok());

    // No temp or partial files may survive any failure path.
    assert_eq!(count_files(dir.path())?, 0);

    Ok(())
}

#[tokio::test]
async fn quota_check_enforces_user_limits_without_overflow() {
    assert!(check_user_quota(0, 0, 0).is_ok());
    assert!(check_user_quota(100, 900, 1000).is_ok());
    assert!(matches!(
        check_user_quota(100, 901, 1000),
        Err(BlobError::QuotaExceeded { quota_bytes: 1000 })
    ));
    // Saturating arithmetic must not wrap into a false "within quota" answer.
    assert!(matches!(
        check_user_quota(u64::MAX, 1, u64::MAX - 1),
        Err(BlobError::QuotaExceeded { .. })
    ));
    assert!(check_user_quota(u64::MAX, 1, u64::MAX).is_ok());
}

#[derive(Clone, Default)]
struct MockS3 {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    authorizations: Arc<Mutex<Vec<String>>>,
    dates: Arc<Mutex<Vec<String>>>,
    payload_hashes: Arc<Mutex<Vec<String>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, StatusCode> {
    mutex.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn header(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn record(state: &MockS3, headers: &HeaderMap) -> Result<(), StatusCode> {
    lock(&state.authorizations)?.push(header(headers, "authorization"));
    lock(&state.dates)?.push(header(headers, "x-amz-date"));
    lock(&state.payload_hashes)?.push(header(headers, "x-amz-content-sha256"));
    Ok(())
}

async fn put_object(
    State(state): State<MockS3>,
    AxumPath((_bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    record(&state, &headers)?;
    lock(&state.objects)?.insert(key, body.to_vec());
    Ok(StatusCode::OK)
}

async fn get_object(
    State(state): State<MockS3>,
    AxumPath((_bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    record(&state, &headers)?;
    match lock(&state.objects)?.get(&key).cloned() {
        Some(body) => Ok(body.into_response()),
        None => Ok(StatusCode::NOT_FOUND.into_response()),
    }
}

async fn head_object(
    State(state): State<MockS3>,
    AxumPath((_bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    record(&state, &headers)?;
    Ok(if lock(&state.objects)?.contains_key(&key) {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    })
}

async fn delete_object(
    State(state): State<MockS3>,
    AxumPath((_bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    record(&state, &headers)?;
    lock(&state.objects)?.remove(&key);
    Ok(StatusCode::NO_CONTENT)
}

#[tokio::test]
async fn s3_blob_store_sigv4_put_get_exists_delete_against_mock_server() -> TestResult {
    let state = MockS3::default();
    let app = Router::new()
        .route(
            "/{bucket}/{key}",
            put(put_object)
                .get(get_object)
                .head(head_object)
                .delete(delete_object),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let config = S3Config {
        endpoint: format!("http://{addr}"),
        region: "us-east-1".to_owned(),
        bucket: "oriel-attachments".to_owned(),
        access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned(),
    };

    let debug = format!("{config:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(&config.secret_access_key));
    assert!(debug.contains("AKIAIOSFODNN7EXAMPLE"));

    let store = S3BlobStore::new(config)?;
    let key = "attachments_9f";
    let chunks = vec![b"first-".to_vec(), b"second-".to_vec()];
    let payload: Vec<u8> = chunks.iter().flatten().copied().collect();

    let stored = store
        .put_stream(key, stream_of(chunks), 1024, Some(digest_of(&payload)))
        .await?;
    assert_eq!(stored.key, key);
    assert_eq!(stored.size_bytes, payload.len() as u64);
    assert_eq!(stored.sha256, digest_of(&payload));

    let fetched = collect(store.get_stream(key).await?).await?;
    assert_eq!(fetched, payload);

    assert!(store.exists(key).await?);
    store.delete(key).await?;
    assert!(!store.exists(key).await?);
    assert!(matches!(
        store.get_stream(key).await,
        Err(BlobError::NotFound)
    ));

    // The mock recorded every signed request; verify SigV4 shape.
    let authorizations = lock(&state.authorizations)
        .map_err(|status| format!("mock lock poisoned: {status}"))?
        .clone();
    assert!(!authorizations.is_empty());
    for value in &authorizations {
        assert!(
            value.starts_with("AWS4-HMAC-SHA256 "),
            "unexpected authorization header: {value}"
        );
        assert!(value.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
        assert!(value.contains("Signature="));
    }
    for value in lock(&state.dates)
        .map_err(|status| format!("mock lock poisoned: {status}"))?
        .iter()
    {
        assert_eq!(value.len(), 16, "unexpected x-amz-date: {value}");
    }
    let hashes = lock(&state.payload_hashes)
        .map_err(|status| format!("mock lock poisoned: {status}"))?
        .clone();
    let expected_put_hash = hex::encode(digest_of(&payload));
    let empty_hash = hex::encode(digest_of(b""));
    assert_eq!(
        hashes.first().map(String::as_str),
        Some(expected_put_hash.as_str())
    );
    assert!(hashes.iter().any(|value| value == &empty_hash));

    Ok(())
}
