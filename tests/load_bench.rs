//! Automated load & performance benchmark harness (Task 5.3).
//!
//! [`load_bench_smoke_small_scale`] is a fast, non-ignored smoke test that keeps
//! the harness exercised in normal CI. [`load_bench_1000_ws_and_100_writes_per_sec`]
//! is the full benchmark, gated behind `#[ignore]` and intended to run in release
//! mode:
//!
//! ```text
//! cargo test --release --test load_bench -- --ignored --nocapture
//! ```

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use axum::{Router, routing::get};
use futures_util::{StreamExt, future::join_all};
use oriel_server::{
    db::{SqliteRepo, UpsertVaultItem, UserRecord, VaultRepository, connect_sqlite},
    ws::{DEFAULT_TICKET_TTL, SyncEvent, SyncHub, ws_handler},
};
use tokio::{net::TcpListener, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message as ClientMessage, protocol::WebSocketConfig},
};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

/// p99 latency budget for a single vault write (+ broadcast).
const WRITE_P99_BUDGET_MS: f64 = 50.0;
/// SQLite cold-boot budget.
const SQLITE_BOOT_BUDGET_MS: f64 = 100.0;
/// RSS ceiling for the full benchmark (150 MiB expressed in kB).
const RSS_LIMIT_KB: u64 = 150 * 1024;
/// Full-scale benchmark shape: 10 users x 100 devices = 1,000 sessions.
const BENCH_USERS: usize = 10;
const BENCH_DEVICES_PER_USER: usize = 100;
const BENCH_TOTAL_SESSIONS: usize = BENCH_USERS * BENCH_DEVICES_PER_USER;
/// Connections are established in batches so ephemeral ports and the accept
/// queue stay smooth.
const BENCH_CONNECT_CHUNK: usize = 100;
/// Writes performed by the throughput/latency phase.
const BENCH_WRITES: usize = 200;
/// Target sustained write throughput.
const BENCH_TARGET_WRITES_PER_SEC: f64 = 100.0;

const NOW_MS: i64 = 1_700_000_000_000;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn user_record(id: Uuid, now_ms: i64) -> UserRecord {
    UserRecord {
        id,
        email: format!("load-{id}@example.test"),
        opaque_record: vec![1, 2, 3, 4],
        kdf_params_json: "{\"kdf\":\"argon2id\"}".to_owned(),
        account_wrap: vec![5, 6, 7, 8],
        public_xwing: vec![7; 32],
        public_ed25519: vec![8; 32],
        public_mldsa65: vec![9; 32],
        auth_epoch: 1,
        wrapped_keypair: None,
        mfa_totp_encrypted: None,
        quota_bytes: 1_073_741_824,
        created_at: now_ms,
        updated_at: now_ms,
    }
}

fn vault_write(owner_id: Uuid, seq: usize) -> UpsertVaultItem {
    UpsertVaultItem {
        id: Uuid::new_v4(),
        owner_id,
        folder_id: None,
        collection_id: None,
        expected_revision: None,
        schema_version: 1,
        envelope: vec![(seq % 251) as u8; 256],
        now_ms: NOW_MS + seq as i64,
    }
}

/// Client-side per-session WebSocket buffer size matching the server's 4 KiB
/// sync-frame configuration so the in-process load generator doesn't inflate RSS.
const WS_BUFFER_BYTES: usize = 4 * 1024;

async fn spawn_sync_server(hub: SyncHub) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let app = Router::new()
        .route("/api/v1/sync/ws", get(ws_handler))
        .with_state(hub);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

async fn connect_ticket(
    addr: SocketAddr,
    ticket: &str,
) -> Result<Socket, Box<dyn std::error::Error>> {
    let config = WebSocketConfig::default()
        .read_buffer_size(WS_BUFFER_BYTES)
        .write_buffer_size(WS_BUFFER_BYTES);
    let (socket, _) = connect_async_with_config(
        format!("ws://{addr}/api/v1/sync/ws?ticket={ticket}"),
        Some(config),
        false,
    )
    .await?;
    Ok(socket)
}

async fn wait_for_connections(hub: &SyncHub, expected: usize) -> TestResult {
    for _ in 0..1200 {
        if hub.active_connections() >= expected {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!(
        "timed out waiting for {expected} live connections (have {})",
        hub.active_connections()
    )
    .into())
}

async fn wait_for_disconnect(hub: &SyncHub) -> TestResult {
    for _ in 0..1200 {
        if hub.active_connections() == 0 {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!(
        "timed out waiting for connections to drain (have {})",
        hub.active_connections()
    )
    .into())
}

async fn next_text(
    socket: &mut Socket,
    budget: Duration,
) -> Result<String, Box<dyn std::error::Error>> {
    let message = timeout(budget, socket.next())
        .await?
        .ok_or("websocket stream ended unexpectedly")??;
    match message {
        ClientMessage::Text(text) => Ok(text.to_string()),
        other => Err(format!("expected a text frame, received {other:?}").into()),
    }
}

fn sort_samples(samples: &mut [f64]) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
}

fn percentile_of_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * (sorted.len() as f64 - 1.0)).ceil() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

/// Reads `VmRSS` (in kB) from `/proc/self/status`; returns `0` off Linux.
fn read_vm_rss_kb() -> Result<u64, Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status")?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb = rest
                    .split_whitespace()
                    .next()
                    .ok_or("VmRSS line missing value")?;
                return Ok(kb.parse::<u64>()?);
            }
        }
        Err("VmRSS not found in /proc/self/status".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// Smoke test (runs in normal CI)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn load_bench_smoke_small_scale() -> TestResult {
    const SESSIONS: usize = 20;
    const WRITES: usize = 50;

    let dir = tempfile::tempdir()?;
    let db_url = format!("sqlite://{}", dir.path().join("smoke.db").display());
    let pool = connect_sqlite(&db_url).await?;
    let repo = SqliteRepo::new(pool.clone());
    let user_id = Uuid::new_v4();
    repo.create_user(&user_record(user_id, NOW_MS)).await?;

    let hub = SyncHub::new();
    let addr = spawn_sync_server(hub.clone()).await?;

    // 20 concurrent authenticated sessions (one device each).
    let mut tickets = Vec::with_capacity(SESSIONS);
    for _ in 0..SESSIONS {
        tickets.push(
            hub.tickets()
                .issue(user_id, Uuid::new_v4(), DEFAULT_TICKET_TTL)?,
        );
    }
    let connects = tickets.iter().map(|ticket| connect_ticket(addr, ticket));
    let mut sockets: Vec<Socket> = Vec::with_capacity(SESSIONS);
    for socket in join_all(connects).await {
        sockets.push(socket?);
    }
    wait_for_connections(&hub, SESSIONS).await?;
    assert_eq!(hub.active_connections(), SESSIONS);

    // 50 writes, each followed by a broadcast; p99 must stay under 50 ms.
    let mut latencies = Vec::with_capacity(WRITES);
    let mut last_revision = 0_i64;
    for seq in 0..WRITES {
        let started = Instant::now();
        let record = repo.upsert_vault_item(&vault_write(user_id, seq)).await?;
        last_revision = record.revision_id;
        let delivered = hub.publish(
            user_id,
            SyncEvent::VaultChanged {
                revision_id: record.revision_id,
            },
        );
        latencies.push(started.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(
            delivered, SESSIONS,
            "every live session must receive the broadcast"
        );
    }

    sort_samples(&mut latencies);
    let p99 = percentile_of_sorted(&latencies, 99.0);
    assert!(
        p99 < WRITE_P99_BUDGET_MS,
        "p99 write latency {p99:.2} ms exceeds the {WRITE_P99_BUDGET_MS} ms budget"
    );

    // Broadcast delivery: every session sees the final revision.
    let expected = format!(r#"{{"type":"vault_changed","revision_id":{last_revision}}}"#);
    for socket in &mut sockets {
        let mut seen = false;
        for _ in 0..WRITES {
            if next_text(socket, Duration::from_secs(5)).await? == expected {
                seen = true;
                break;
            }
        }
        assert!(seen, "session did not receive the final broadcast");
    }

    for socket in &mut sockets {
        socket.close(None).await.ok();
    }
    wait_for_disconnect(&hub).await?;
    pool.close().await;

    println!("[smoke] {SESSIONS} sessions, {WRITES} writes, p99 {p99:.2} ms — OK");
    Ok(())
}

// ---------------------------------------------------------------------------
// Full benchmark (release, ignored)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
#[ignore = "heavy benchmark; run with `cargo test --release --test load_bench -- --ignored --nocapture`"]
async fn load_bench_1000_ws_and_100_writes_per_sec() -> TestResult {
    let dir = tempfile::tempdir()?;

    // ---- 1. SQLite boot < 100 ms -----------------------------------------
    let boot_url = format!("sqlite://{}", dir.path().join("boot.db").display());
    let boot_started = Instant::now();
    let pool = connect_sqlite(&boot_url).await?;
    let boot_ms = boot_started.elapsed().as_secs_f64() * 1000.0;
    assert!(
        boot_ms < SQLITE_BOOT_BUDGET_MS,
        "SQLite boot took {boot_ms:.2} ms (budget {SQLITE_BOOT_BUDGET_MS} ms)"
    );

    let repo = SqliteRepo::new(pool.clone());

    // ---- 2. 1,000 concurrent authenticated WebSocket sessions -------------
    let hub = SyncHub::new();
    let addr = spawn_sync_server(hub.clone()).await?;

    let mut user_ids = Vec::with_capacity(BENCH_USERS);
    for _ in 0..BENCH_USERS {
        user_ids.push(Uuid::new_v4());
    }
    // The first WS user also owns the benchmark vault rows, so each write is
    // broadcast to that user's 100 live devices.
    let writer_id = user_ids[0];
    repo.create_user(&user_record(writer_id, NOW_MS)).await?;

    let mut tickets = Vec::with_capacity(BENCH_TOTAL_SESSIONS);
    for user_id in &user_ids {
        for _ in 0..BENCH_DEVICES_PER_USER {
            tickets.push(
                hub.tickets()
                    .issue(*user_id, Uuid::new_v4(), DEFAULT_TICKET_TTL)?,
            );
        }
    }

    let mut sockets: Vec<Socket> = Vec::with_capacity(BENCH_TOTAL_SESSIONS);
    for chunk in tickets.chunks(BENCH_CONNECT_CHUNK) {
        let connects = chunk.iter().map(|ticket| connect_ticket(addr, ticket));
        for socket in join_all(connects).await {
            sockets.push(socket?);
        }
    }
    wait_for_connections(&hub, BENCH_TOTAL_SESSIONS).await?;
    let sessions = hub.active_connections();
    assert_eq!(
        sessions, BENCH_TOTAL_SESSIONS,
        "expected {BENCH_TOTAL_SESSIONS} concurrent sessions, got {sessions}"
    );

    // ---- 3. 100 writes/s at p99 < 50 ms -----------------------------------
    let mut latencies = Vec::with_capacity(BENCH_WRITES);
    let writes_started = Instant::now();
    for seq in 0..BENCH_WRITES {
        let started = Instant::now();
        let record = repo.upsert_vault_item(&vault_write(writer_id, seq)).await?;
        hub.publish(
            writer_id,
            SyncEvent::VaultChanged {
                revision_id: record.revision_id,
            },
        );
        latencies.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    let writes_elapsed = writes_started.elapsed().as_secs_f64();
    let writes_per_sec = BENCH_WRITES as f64 / writes_elapsed;

    sort_samples(&mut latencies);
    let p50 = percentile_of_sorted(&latencies, 50.0);
    let p95 = percentile_of_sorted(&latencies, 95.0);
    let p99 = percentile_of_sorted(&latencies, 99.0);

    assert!(
        p99 < WRITE_P99_BUDGET_MS,
        "p99 write latency {p99:.2} ms exceeds the {WRITE_P99_BUDGET_MS} ms budget"
    );
    assert!(
        writes_per_sec >= BENCH_TARGET_WRITES_PER_SEC,
        "sustained {writes_per_sec:.1} writes/s is below the {BENCH_TARGET_WRITES_PER_SEC} writes/s target"
    );

    // ---- 4. RSS < 150 MB --------------------------------------------------
    let rss_kb = read_vm_rss_kb()?;
    let rss_mib = rss_kb as f64 / 1024.0;
    #[cfg(target_os = "linux")]
    assert!(
        rss_kb < RSS_LIMIT_KB,
        "RSS {rss_mib:.1} MiB exceeds the {} MiB budget",
        RSS_LIMIT_KB / 1024
    );

    // ---- 5. Clean shutdown + summary --------------------------------------
    let closes = sockets.iter_mut().map(|socket| socket.close(None));
    let _ = join_all(closes).await;
    drop(sockets);
    let drained = wait_for_disconnect(&hub).await;
    pool.close().await;

    let status = |ok: bool| if ok { "PASS" } else { "FAIL" };
    println!();
    println!("=== oriel-server load & performance benchmark (Task 5.3) ===");
    println!(
        "{:<24} {:>14} {:>14} {:>6}",
        "metric", "measured", "budget", "status"
    );
    println!("{:-<24} {:-<14} {:-<14} {:-<6}", "", "", "", "");
    println!(
        "{:<24} {:>11.2} ms {:>11.0} ms {:>6}",
        "SQLite boot",
        boot_ms,
        SQLITE_BOOT_BUDGET_MS,
        status(boot_ms < SQLITE_BOOT_BUDGET_MS)
    );
    println!(
        "{:<24} {:>14} {:>14} {:>6}",
        "concurrent WS sessions",
        sessions,
        BENCH_TOTAL_SESSIONS,
        status(sessions == BENCH_TOTAL_SESSIONS)
    );
    println!(
        "{:<24} {:>11.2} ms {:>11} {:>6}",
        "write p50", p50, "-", "INFO"
    );
    println!(
        "{:<24} {:>11.2} ms {:>11} {:>6}",
        "write p95", p95, "-", "INFO"
    );
    println!(
        "{:<24} {:>11.2} ms {:>11.0} ms {:>6}",
        "write p99",
        p99,
        WRITE_P99_BUDGET_MS,
        status(p99 < WRITE_P99_BUDGET_MS)
    );
    println!(
        "{:<24} {:>14.1} {:>14.0} {:>6}",
        "sustained writes/s",
        writes_per_sec,
        BENCH_TARGET_WRITES_PER_SEC,
        status(writes_per_sec >= BENCH_TARGET_WRITES_PER_SEC)
    );
    println!(
        "{:<24} {:>11.1} MiB {:>11} MiB {:>6}",
        "process RSS",
        rss_mib,
        RSS_LIMIT_KB / 1024,
        status(rss_kb < RSS_LIMIT_KB)
    );
    println!(
        "{:<24} {:>14} {:>14} {:>6}",
        "connections drained",
        if drained.is_ok() { "yes" } else { "timeout" },
        "0",
        status(drained.is_ok())
    );
    println!("{:-<24} {:-<14} {:-<14} {:-<6}", "", "", "", "");
    println!("note: RSS measured via /proc/self/status VmRSS (Linux); off Linux it reports 0.");

    Ok(())
}
