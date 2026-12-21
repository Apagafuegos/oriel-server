-- Password Keeper (pk) server: initial PostgreSQL 16+ schema.
-- All timestamps are unix epoch milliseconds stored as BIGINT.
-- UUIDs use the native UUID type, encrypted envelopes and key material BYTEA.

CREATE TABLE users (
    id                   UUID PRIMARY KEY,
    email                TEXT NOT NULL UNIQUE,
    opaque_record        BYTEA NOT NULL,
    kdf_params_json      TEXT NOT NULL,
    account_wrap         BYTEA NOT NULL,
    public_xwing         BYTEA NOT NULL,
    public_ed25519       BYTEA NOT NULL,
    public_mldsa65       BYTEA NOT NULL,
    auth_epoch           BIGINT NOT NULL DEFAULT 1,
    mfa_totp_encrypted   BYTEA,
    quota_bytes          BIGINT NOT NULL,
    created_at           BIGINT NOT NULL,
    updated_at           BIGINT NOT NULL
);

CREATE TABLE devices (
    id             UUID PRIMARY KEY,
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    platform       TEXT NOT NULL,
    push_endpoint  TEXT,
    last_seen_at   BIGINT NOT NULL,
    revoked_at     BIGINT,
    created_at     BIGINT NOT NULL
);

CREATE TABLE refresh_tokens (
    id           UUID PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id    UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    family_id    UUID NOT NULL,
    generation   BIGINT NOT NULL,
    token_hash   BYTEA NOT NULL UNIQUE,
    expires_at   BIGINT NOT NULL,
    used_at      BIGINT,
    revoked_at   BIGINT,
    created_at   BIGINT NOT NULL
);

CREATE TABLE vault_revisions (
    owner_id          UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    current_revision  BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE folders (
    id              UUID PRIMARY KEY,
    owner_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    revision_id     BIGINT NOT NULL,
    schema_version  INTEGER NOT NULL,
    envelope        BYTEA NOT NULL,
    deleted_at      BIGINT,
    updated_at      BIGINT NOT NULL
);

CREATE TABLE organizations (
    id             UUID PRIMARY KEY,
    name_envelope  BYTEA NOT NULL,
    owner_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at     BIGINT NOT NULL
);

CREATE TABLE collections (
    id               UUID PRIMARY KEY,
    organization_id  UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name_envelope    BYTEA NOT NULL,
    created_at       BIGINT NOT NULL
);

CREATE TABLE collection_members (
    collection_id           UUID NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role                    TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    wrapped_collection_key  BYTEA NOT NULL,
    admin_signature         BYTEA NOT NULL,
    invited_by              UUID REFERENCES users(id),
    created_at              BIGINT NOT NULL,
    PRIMARY KEY (collection_id, user_id)
);

CREATE TABLE vault_items (
    id              UUID PRIMARY KEY,
    owner_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder_id       UUID REFERENCES folders(id) ON DELETE SET NULL,
    collection_id   UUID REFERENCES collections(id) ON DELETE CASCADE,
    revision_id     BIGINT NOT NULL,
    schema_version  INTEGER NOT NULL,
    envelope        BYTEA NOT NULL,
    deleted_at      BIGINT,
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL
);

CREATE TABLE attachments (
    id          UUID PRIMARY KEY,
    item_id     UUID NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
    owner_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blob_key    TEXT NOT NULL UNIQUE,
    size_bytes  BIGINT NOT NULL,
    sha256      BYTEA NOT NULL,
    created_at  BIGINT NOT NULL
);

CREATE TABLE sends (
    id                  UUID PRIMARY KEY,
    owner_id            UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    share_token_hash    BYTEA NOT NULL UNIQUE,
    kind                TEXT NOT NULL CHECK (kind IN ('text', 'file')),
    envelope            BYTEA NOT NULL,
    blob_key            TEXT,
    password_verifier   BYTEA,
    max_access_count    INTEGER,
    access_count        INTEGER NOT NULL DEFAULT 0,
    expires_at          BIGINT NOT NULL,
    created_at          BIGINT NOT NULL
);

CREATE TABLE emergency_access (
    id                 UUID PRIMARY KEY,
    grantor_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    grantee_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wait_hours         INTEGER NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('invited', 'confirmed', 'requested', 'approved', 'rejected')),
    requested_at       BIGINT,
    recovery_envelope  BYTEA,
    created_at         BIGINT NOT NULL,
    updated_at         BIGINT NOT NULL
);

CREATE TABLE agent_principals (
    id               UUID PRIMARY KEY,
    owner_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label            TEXT NOT NULL,
    public_ed25519   BYTEA NOT NULL,
    public_mldsa65   BYTEA NOT NULL,
    policy_envelope  BYTEA NOT NULL,
    revoked_at       BIGINT,
    created_at       BIGINT NOT NULL
);

CREATE TABLE agent_revocations (
    seq           BIGSERIAL PRIMARY KEY,
    owner_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    principal_id  UUID REFERENCES agent_principals(id) ON DELETE CASCADE,
    grant_id      TEXT,
    reason        TEXT NOT NULL,
    signature     BYTEA NOT NULL,
    revoked_at    BIGINT NOT NULL,
    CHECK (principal_id IS NOT NULL OR grant_id IS NOT NULL)
);

CREATE TABLE audit_events (
    seq              BIGSERIAL PRIMARY KEY,
    owner_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    principal_id     TEXT,
    pk_ref           TEXT,
    operation        TEXT NOT NULL,
    target_host      TEXT,
    decision         TEXT NOT NULL,
    redaction_count  INTEGER NOT NULL DEFAULT 0,
    prev_hash        BYTEA NOT NULL,
    entry_hash       BYTEA NOT NULL,
    timestamp_ms     BIGINT NOT NULL
);

CREATE INDEX idx_vault_items_owner_rev ON vault_items (owner_id, revision_id);
CREATE INDEX idx_folders_owner_rev ON folders (owner_id, revision_id);
CREATE INDEX idx_refresh_tokens_family ON refresh_tokens (family_id);
CREATE INDEX idx_sends_expires ON sends (expires_at);
CREATE INDEX idx_audit_events_owner_seq ON audit_events (owner_id, seq);
