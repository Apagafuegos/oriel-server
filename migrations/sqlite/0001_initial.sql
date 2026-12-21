-- Password Keeper (pk) server: initial SQLite schema.
-- All timestamps are unix epoch milliseconds stored as INTEGER.
-- UUIDs are stored as TEXT, encrypted envelopes and key material as BLOB.

CREATE TABLE users (
    id                   TEXT PRIMARY KEY,
    email                TEXT NOT NULL UNIQUE,
    opaque_record        BLOB NOT NULL,
    kdf_params_json      TEXT NOT NULL,
    account_wrap         BLOB NOT NULL,
    public_xwing         BLOB NOT NULL,
    public_ed25519       BLOB NOT NULL,
    public_mldsa65       BLOB NOT NULL,
    auth_epoch           INTEGER NOT NULL DEFAULT 1,
    mfa_totp_encrypted   BLOB,
    quota_bytes          INTEGER NOT NULL,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL
);

CREATE TABLE devices (
    id             TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    platform       TEXT NOT NULL,
    push_endpoint  TEXT,
    last_seen_at   INTEGER NOT NULL,
    revoked_at     INTEGER,
    created_at     INTEGER NOT NULL
);

CREATE TABLE refresh_tokens (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    family_id    TEXT NOT NULL,
    generation   INTEGER NOT NULL,
    token_hash   BLOB NOT NULL UNIQUE,
    expires_at   INTEGER NOT NULL,
    used_at      INTEGER,
    revoked_at   INTEGER,
    created_at   INTEGER NOT NULL
);

CREATE TABLE vault_revisions (
    owner_id          TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    current_revision  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE folders (
    id              TEXT PRIMARY KEY,
    owner_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    revision_id     INTEGER NOT NULL,
    schema_version  INTEGER NOT NULL,
    envelope        BLOB NOT NULL,
    deleted_at      INTEGER,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE organizations (
    id             TEXT PRIMARY KEY,
    name_envelope  BLOB NOT NULL,
    owner_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at     INTEGER NOT NULL
);

CREATE TABLE collections (
    id               TEXT PRIMARY KEY,
    organization_id  TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name_envelope    BLOB NOT NULL,
    created_at       INTEGER NOT NULL
);

CREATE TABLE collection_members (
    collection_id           TEXT NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    user_id                 TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role                    TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    wrapped_collection_key  BLOB NOT NULL,
    admin_signature         BLOB NOT NULL,
    invited_by              TEXT REFERENCES users(id),
    created_at              INTEGER NOT NULL,
    PRIMARY KEY (collection_id, user_id)
);

CREATE TABLE vault_items (
    id              TEXT PRIMARY KEY,
    owner_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder_id       TEXT REFERENCES folders(id) ON DELETE SET NULL,
    collection_id   TEXT REFERENCES collections(id) ON DELETE CASCADE,
    revision_id     INTEGER NOT NULL,
    schema_version  INTEGER NOT NULL,
    envelope        BLOB NOT NULL,
    deleted_at      INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE attachments (
    id          TEXT PRIMARY KEY,
    item_id     TEXT NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
    owner_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blob_key    TEXT NOT NULL UNIQUE,
    size_bytes  INTEGER NOT NULL,
    sha256      BLOB NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE sends (
    id                  TEXT PRIMARY KEY,
    owner_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    share_token_hash    BLOB NOT NULL UNIQUE,
    kind                TEXT NOT NULL CHECK (kind IN ('text', 'file')),
    envelope            BLOB NOT NULL,
    blob_key            TEXT,
    password_verifier   BLOB,
    max_access_count    INTEGER,
    access_count        INTEGER NOT NULL DEFAULT 0,
    expires_at          INTEGER NOT NULL,
    created_at          INTEGER NOT NULL
);

CREATE TABLE emergency_access (
    id                 TEXT PRIMARY KEY,
    grantor_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    grantee_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wait_hours         INTEGER NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('invited', 'confirmed', 'requested', 'approved', 'rejected')),
    requested_at       INTEGER,
    recovery_envelope  BLOB,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

CREATE TABLE agent_principals (
    id               TEXT PRIMARY KEY,
    owner_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label            TEXT NOT NULL,
    public_ed25519   BLOB NOT NULL,
    public_mldsa65   BLOB NOT NULL,
    policy_envelope  BLOB NOT NULL,
    revoked_at       INTEGER,
    created_at       INTEGER NOT NULL
);

CREATE TABLE agent_revocations (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    principal_id  TEXT REFERENCES agent_principals(id) ON DELETE CASCADE,
    grant_id      TEXT,
    reason        TEXT NOT NULL,
    signature     BLOB NOT NULL,
    revoked_at    INTEGER NOT NULL,
    CHECK (principal_id IS NOT NULL OR grant_id IS NOT NULL)
);

CREATE TABLE audit_events (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    principal_id     TEXT,
    pk_ref           TEXT,
    operation        TEXT NOT NULL,
    target_host      TEXT,
    decision         TEXT NOT NULL,
    redaction_count  INTEGER NOT NULL DEFAULT 0,
    prev_hash        BLOB NOT NULL,
    entry_hash       BLOB NOT NULL,
    timestamp_ms     INTEGER NOT NULL
);

CREATE INDEX idx_vault_items_owner_rev ON vault_items (owner_id, revision_id);
CREATE INDEX idx_folders_owner_rev ON folders (owner_id, revision_id);
CREATE INDEX idx_refresh_tokens_family ON refresh_tokens (family_id);
CREATE INDEX idx_sends_expires ON sends (expires_at);
CREATE INDEX idx_audit_events_owner_seq ON audit_events (owner_id, seq);
