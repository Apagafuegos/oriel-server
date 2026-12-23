# oriel-server

Self-hosted zero-knowledge backend server for Oriel.

## Highlights
- **Zero-Knowledge Architecture:** Stores strictly client-encrypted `CipherEnvelope` blobs and minimal routing metadata.
- **Post-Quantum Hybrid TLS 1.3:** Native `rustls` (`aws-lc-rs`) listener advertising `X25519MLKEM768` first and rejecting TLS `< 1.3`.
- **Dual Database Backend:** Embedded SQLite (WAL mode, zero external dependencies) by default, with PostgreSQL 16+ via `ORIEL_DATABASE_URL`.
- **Privacy & Security First:** Structured JSON log scrubbing, SSRF-hardened Favicon proxy, HIBP k-anonymity breach proxy, and Day-1 agent principal/revocation/audit scaffolding.

## Accounts

People create their account in the app. Set `ORIEL_REGISTRATION_ENABLED=false` once everybody has one: then the server takes no new accounts.

A password change signs out every other device at once. So does signing out a device from the list in the app.

## Backups

The server makes a backup when it first starts and then every 24 hours, and keeps the last 14. They are in `backups` inside the data folder. `ORIEL_BACKUP_DIR`, `ORIEL_BACKUP_INTERVAL_HOURS` and `ORIEL_BACKUP_KEEP` change that.

**Copy them to another machine.** A backup on the same disk does not help when the disk fails:

```bash
docker compose cp oriel-server:/data/backups ./oriel-backups
```

A backup holds the database, the attachments and the server's keys. The vaults in it are encrypted, but whoever has it can try to guess master passwords, so keep it private. TLS certificates and the settings are not in it.

To make one now:

```bash
docker compose exec oriel-server oriel-server backup
```

To restore one, stop the server first:

```bash
docker compose stop oriel-server
docker compose run --rm oriel-server restore /data/backups/pk-backup-20260101T030000000Z
docker compose start oriel-server
```

The data from before moves to `before-restore-…` in the data folder. Delete it when you no longer need it. After a restore:

- Passwords and two-step sign-in are those of the backup, and some devices have to sign in again.
- A device may still show items saved after the backup. Sign out on that device and in again to see exactly what the server has.

With PostgreSQL, a backup holds the keys and the attachments only. Back up the database itself with `pg_dump`, right before the server's backup, and restore both.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

[MIT](LICENSE). Parts by others keep their own licenses.
