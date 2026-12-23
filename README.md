# pk-server

Self-hosted zero-knowledge backend server for Password Keeper (`pk`).

## Highlights
- **Zero-Knowledge Architecture:** Stores strictly client-encrypted `CipherEnvelope` blobs and minimal routing metadata.
- **Post-Quantum Hybrid TLS 1.3:** Native `rustls` (`aws-lc-rs`) listener advertising `X25519MLKEM768` first and rejecting TLS `< 1.3`.
- **Dual Database Backend:** Embedded SQLite (WAL mode, zero external dependencies) by default, with PostgreSQL 16+ via `PK_DATABASE_URL`.
- **Privacy & Security First:** Structured JSON log scrubbing, SSRF-hardened Favicon proxy, HIBP k-anonymity breach proxy, and Day-1 agent principal/revocation/audit scaffolding.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

[MIT](LICENSE). Parts by others keep their own licenses.
