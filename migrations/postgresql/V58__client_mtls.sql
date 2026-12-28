-- RFC 8705: OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens
ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS tls_client_auth_subject_dn TEXT,
    ADD COLUMN IF NOT EXISTS tls_client_auth_san_dns TEXT,
    ADD COLUMN IF NOT EXISTS tls_client_auth_san_uri TEXT,
    ADD COLUMN IF NOT EXISTS tls_client_auth_san_ip TEXT,
    ADD COLUMN IF NOT EXISTS tls_client_auth_san_email TEXT,
    ADD COLUMN IF NOT EXISTS tls_client_certificate_bound_access_tokens BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE clients
    DROP CONSTRAINT IF EXISTS clients_token_endpoint_auth_method_check;

ALTER TABLE clients
    ADD CONSTRAINT clients_token_endpoint_auth_method_check
    CHECK (token_endpoint_auth_method IN (
        'none',
        'client_secret_basic',
        'client_secret_post',
        'client_secret_jwt',
        'private_key_jwt',
        'tls_client_auth',
        'self_signed_tls_client_auth'
    ));
