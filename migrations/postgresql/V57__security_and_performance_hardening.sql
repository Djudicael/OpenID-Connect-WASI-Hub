-- V57: Security and performance hardening
-- - Preserve original auth_time across refresh token rotations
-- - Track matched TOTP step to prevent future-window code replay
-- - Persist DPoP proof jti values to prevent replay within the iat window
-- - Add pg_trgm GIN indexes for user ILIKE search performance
-- - Add indexes for brute-force and cross-ceremony MFA rate-limit lookups

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS auth_time TIMESTAMPTZ;

UPDATE sessions
SET auth_time = created_at
WHERE auth_time IS NULL;

ALTER TABLE user_totp_credentials
    ADD COLUMN IF NOT EXISTS last_used_step BIGINT;

CREATE TABLE IF NOT EXISTS dpop_jti_replays (
    jti_hash TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_dpop_jti_replays_expires_at
    ON dpop_jti_replays (expires_at);

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX IF NOT EXISTS idx_users_email_trgm
    ON users USING gin (email gin_trgm_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_users_username_trgm
    ON users USING gin (username gin_trgm_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_users_given_name_trgm
    ON users USING gin (given_name gin_trgm_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_users_family_name_trgm
    ON users USING gin (family_name gin_trgm_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_audit_events_realm_type_created
    ON audit_events (realm_id, event_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_mfa_ceremonies_user_created
    ON mfa_ceremonies (user_id, created_at DESC);
