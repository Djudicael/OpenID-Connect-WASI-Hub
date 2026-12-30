-- V59: SOTA security & performance indexes, redundant index cleanup, and ceremony TTL indexes.

-- Hot lookup & cascade indexes on sessions (previously missing user_id & client_id indexes).
CREATE INDEX IF NOT EXISTS idx_sessions_user_id
    ON sessions (user_id)
    WHERE user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_client_id
    ON sessions (client_id);

-- Functional case-insensitive B-tree indexes for login & brute-force lookups on users.
CREATE INDEX IF NOT EXISTS idx_users_realm_lower_username
    ON users (realm_id, LOWER(username))
    WHERE deleted_at IS NULL AND username IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_users_realm_lower_email
    ON users (realm_id, LOWER(email))
    WHERE deleted_at IS NULL;

-- TTL cleanup indexes for MFA ceremonies and required action sessions.
CREATE INDEX IF NOT EXISTS idx_mfa_ceremonies_expires
    ON mfa_ceremonies (expires_at);

CREATE INDEX IF NOT EXISTS idx_required_action_sessions_expires
    ON required_action_sessions (expires_at);

-- Remove redundant duplicate indexes that amplify write overhead without aiding queries.
DROP INDEX IF EXISTS idx_sessions_expires;
DROP INDEX IF EXISTS idx_auth_codes_code;
DROP INDEX IF EXISTS idx_auth_codes_expires;
DROP INDEX IF EXISTS idx_par_token;
