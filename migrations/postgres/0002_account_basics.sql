-- The key pair of an account, encrypted with its vault key. Accounts from
-- before this migration have none.
ALTER TABLE users ADD COLUMN wrapped_keypair BYTEA;

-- The time step of the last accepted one-time code, so that none works twice.
ALTER TABLE users ADD COLUMN mfa_totp_last_step BIGINT;

CREATE TABLE mfa_recovery_codes (
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  BYTEA NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

CREATE INDEX idx_devices_user ON devices (user_id);
CREATE INDEX idx_refresh_tokens_device ON refresh_tokens (device_id);
