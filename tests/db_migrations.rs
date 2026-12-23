//! Integration tests for the initial SQLite and PostgreSQL schema migrations.

use std::collections::BTreeSet;

use oriel_server::db::{POSTGRES_MIGRATOR, SQLITE_MIGRATOR, connect_sqlite};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALL_TABLES: [&str; 15] = [
    "users",
    "devices",
    "refresh_tokens",
    "vault_revisions",
    "folders",
    "organizations",
    "collections",
    "collection_members",
    "vault_items",
    "attachments",
    "sends",
    "emergency_access",
    "agent_principals",
    "agent_revocations",
    "audit_events",
];

const EXPECTED_INDEXES: [&str; 5] = [
    "idx_vault_items_owner_rev",
    "idx_folders_owner_rev",
    "idx_refresh_tokens_family",
    "idx_sends_expires",
    "idx_audit_events_owner_seq",
];

#[tokio::test]
async fn sqlite_migrations_enable_wal_foreign_keys_and_create_all_tables() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("oriel-server-test.db");
    let url = format!("sqlite://{}", db_path.display());

    let pool = connect_sqlite(&url).await?;

    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&pool)
        .await?;
    assert_eq!(journal_mode.to_lowercase(), "wal");

    let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&pool)
        .await?;
    assert_eq!(foreign_keys, 1);

    let tables: BTreeSet<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
            .fetch_all(&pool)
            .await?
            .into_iter()
            .collect();

    for table in ALL_TABLES {
        assert!(tables.contains(table), "missing table: {table}");
    }

    let indexes: BTreeSet<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'index'")
            .fetch_all(&pool)
            .await?
            .into_iter()
            .collect();

    for index in EXPECTED_INDEXES {
        assert!(indexes.contains(index), "missing index: {index}");
    }

    // Re-running the migrator against an already-migrated database is a no-op.
    SQLITE_MIGRATOR.run(&pool).await?;

    let table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(ALL_TABLES[0])
    .bind(ALL_TABLES[1])
    .bind(ALL_TABLES[2])
    .bind(ALL_TABLES[3])
    .bind(ALL_TABLES[4])
    .bind(ALL_TABLES[5])
    .bind(ALL_TABLES[6])
    .bind(ALL_TABLES[7])
    .bind(ALL_TABLES[8])
    .bind(ALL_TABLES[9])
    .bind(ALL_TABLES[10])
    .bind(ALL_TABLES[11])
    .bind(ALL_TABLES[12])
    .bind(ALL_TABLES[13])
    .bind(ALL_TABLES[14])
    .fetch_one(&pool)
    .await?;
    assert_eq!(table_count, 15);

    pool.close().await;
    Ok(())
}

#[test]
fn postgres_migrator_contains_all_tables() -> TestResult {
    let migrations: Vec<_> = POSTGRES_MIGRATOR.iter().collect();
    assert!(
        !migrations.is_empty(),
        "postgres migrator must contain at least one migration"
    );

    let sql: String = migrations
        .iter()
        .map(|migration| migration.sql.as_ref())
        .collect::<Vec<&str>>()
        .join("\n");

    for table in ALL_TABLES {
        let needle = format!("CREATE TABLE {table} (");
        assert!(
            sql.contains(&needle),
            "postgres migration missing: {needle}"
        );
    }

    for index in EXPECTED_INDEXES {
        let needle = format!("CREATE INDEX {index} ");
        assert!(
            sql.contains(&needle),
            "postgres migration missing: {needle}"
        );
    }

    Ok(())
}
