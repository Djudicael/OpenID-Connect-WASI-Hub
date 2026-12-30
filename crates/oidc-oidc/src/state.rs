use base64::Engine;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::sync::Arc;

use oidc_core::traits::Hasher;
use oidc_core::traits::email::EmailSender;
use oidc_core::traits::token_service::TokenService;
use oidc_repository::Connection;
use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;

use crate::tokens::JwtTokenService;

/// Shared state for OIDC handlers.
#[derive(Clone)]
pub struct OidcState {
    /// Effective issuer URL for the current request context.
    pub issuer: String,
    /// Base issuer URL for the deployment, without realm scoping.
    pub base_issuer: String,
    /// JWT token service (global fallback for realms without custom keys).
    pub token_service: Arc<JwtTokenService>,
    /// Password/API-key hasher.
    pub hasher: Arc<dyn Hasher>,
    /// Email sender service.
    pub email_sender: Arc<dyn EmailSender>,
    /// Database configuration for per-request connections.
    pub db_config: wasi_pg_client::Config,
    /// Primary encryption key (hex-encoded 32 bytes).
    pub encryption_key: String,
    /// Optional previous encryption keys (hex-encoded 32 bytes each) retained for
    /// zero-downtime decryption during key rotation.
    pub previous_encryption_keys: Vec<String>,
    /// Per-realm token services loaded on demand and keyed by `(realm_id, issuer)`.
    pub realm_token_services:
        Arc<std::sync::Mutex<HashMap<(uuid::Uuid, String), Arc<JwtTokenService>>>>,
    /// Salt for pairwise subject identifier computation.
    pub pairwise_salt: String,
    /// Mutual-TLS (RFC 8705) reverse-proxy certificate extraction & alias config.
    pub mtls: crate::tokens::mtls::MtlsConfig,
    /// Request-scoped `x5t#S256` thumbprint for binding newly issued access tokens.
    pub request_mtls_x5t_s256: Option<String>,
    /// Enforce Pushed Authorization Requests (RFC 9126) and `response_type=code` (FAPI 2.0).
    pub require_par: bool,
}

impl OidcState {
    /// Open a new database connection.
    pub async fn connect(&self) -> Result<Connection, oidc_core::OidcError> {
        let conn = wasi_pg_client::Connection::connect(&self.db_config)
            .await
            .map_err(|e| oidc_core::OidcError::Internal(e.to_string()))?;
        Ok(Connection::from_pg_client(conn))
    }

    /// Return a clone of this state with a different effective issuer.
    pub fn with_issuer(&self, issuer: impl Into<String>) -> Self {
        let mut cloned = self.clone();
        cloned.issuer = issuer.into();
        cloned
    }

    /// Return a clone of this state carrying the request's mTLS certificate thumbprint
    /// for certificate-bound access token issuance (RFC 8705 §3).
    pub fn with_request_mtls_x5t_s256(&self, x5t_s256: Option<String>) -> Self {
        let mut cloned = self.clone();
        cloned.request_mtls_x5t_s256 = x5t_s256;
        cloned
    }

    fn is_realm_scoped_issuer(&self) -> bool {
        let base = self.base_issuer.trim_end_matches('/');
        self.issuer != self.base_issuer && self.issuer.starts_with(&format!("{base}/realms/"))
    }

    fn protocol_endpoint(&self, global_path: &str, realm_path: &str) -> String {
        if self.is_realm_scoped_issuer() {
            format!("{}{}", self.issuer, realm_path)
        } else {
            format!("{}{}", self.issuer, global_path)
        }
    }

    pub fn token_endpoint_uri(&self) -> String {
        self.protocol_endpoint("/oidc/token", "/protocol/openid-connect/token")
    }

    pub fn userinfo_endpoint_uri(&self) -> String {
        self.protocol_endpoint("/oidc/userinfo", "/protocol/openid-connect/userinfo")
    }

    pub fn par_endpoint_uri(&self) -> String {
        self.protocol_endpoint("/oidc/par", "/protocol/openid-connect/par")
    }

    pub fn device_authorization_endpoint_uri(&self) -> String {
        self.protocol_endpoint(
            "/oidc/device/authorize",
            "/protocol/openid-connect/device/authorize",
        )
    }

    pub fn backchannel_authentication_endpoint_uri(&self) -> String {
        self.protocol_endpoint(
            "/oidc/backchannel-authentication",
            "/protocol/openid-connect/ext/ciba/auth",
        )
    }

    pub fn introspection_endpoint_uri(&self) -> String {
        self.protocol_endpoint("/oidc/introspect", "/protocol/openid-connect/introspect")
    }

    pub fn revocation_endpoint_uri(&self) -> String {
        self.protocol_endpoint("/oidc/revoke", "/protocol/openid-connect/revoke")
    }

    pub fn logout_endpoint_uri(&self) -> String {
        self.protocol_endpoint("/oidc/logout", "/protocol/openid-connect/logout")
    }

    /// Decode the primary hex-encoded encryption key into raw bytes.
    /// Returns an error if the key is not valid hex or is not 32 bytes.
    pub fn decode_encryption_key(&self) -> Result<[u8; 32], oidc_core::OidcError> {
        oidc_core::utils::parse_encryption_key_hex(&self.encryption_key)
    }

    /// Decode the primary key followed by any configured previous rotation keys.
    pub fn decode_encryption_key_ring(&self) -> Result<Vec<[u8; 32]>, oidc_core::OidcError> {
        oidc_core::utils::decode_key_ring(&self.encryption_key, &self.previous_encryption_keys)
    }

    /// Get the token service for a specific realm using the current request issuer.
    pub async fn token_service_for_realm(
        &self,
        realm_id: uuid::Uuid,
    ) -> Result<Arc<JwtTokenService>, oidc_core::OidcError> {
        self.token_service_for_realm_with_issuer(realm_id, &self.issuer)
            .await
    }

    /// Get the token service for a specific realm using an existing database connection.
    pub async fn token_service_for_realm_with_conn(
        &self,
        conn: &mut Connection,
        realm_id: uuid::Uuid,
    ) -> Result<Arc<JwtTokenService>, oidc_core::OidcError> {
        self.token_service_for_realm_with_issuer_conn(conn, realm_id, &self.issuer)
            .await
    }

    /// Maximum number of `(realm_id, issuer)` entries held in the token-service cache.
    const MAX_REALM_TOKEN_SERVICES_CACHE: usize = 256;

    /// Invalidate all cached token services for a specific realm (e.g. on key rotation or deletion).
    pub fn invalidate_realm_token_service(&self, realm_id: uuid::Uuid) {
        if let Ok(mut cache) = self.realm_token_services.lock() {
            cache.retain(|(cached_realm_id, _), _| *cached_realm_id != realm_id);
        }
    }

    /// Clear all cached realm token services (e.g. after bulk secret re-encryption).
    pub fn clear_realm_token_services(&self) {
        if let Ok(mut cache) = self.realm_token_services.lock() {
            cache.clear();
        }
    }

    fn insert_cached_token_service(
        &self,
        cache_key: (uuid::Uuid, String),
        svc: Arc<JwtTokenService>,
    ) -> Result<(), oidc_core::OidcError> {
        let mut cache = self
            .realm_token_services
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !cache.contains_key(&cache_key)
            && cache.len() >= Self::MAX_REALM_TOKEN_SERVICES_CACHE
            && let Some(evict_key) = cache.keys().next().cloned()
        {
            cache.remove(&evict_key);
        }
        cache.insert(cache_key, svc);
        Ok(())
    }

    /// Get the token service for a specific realm using an explicit issuer.
    pub async fn token_service_for_realm_with_issuer(
        &self,
        realm_id: uuid::Uuid,
        issuer: &str,
    ) -> Result<Arc<JwtTokenService>, oidc_core::OidcError> {
        let cache_key = (realm_id, issuer.to_string());
        {
            let cache = self
                .realm_token_services
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(svc) = cache.get(&cache_key) {
                return Ok(svc.clone());
            }
        }

        let mut conn = self.connect().await?;
        self.token_service_for_realm_with_issuer_conn(&mut conn, realm_id, issuer)
            .await
    }

    /// Get the token service for a specific realm using an explicit issuer and
    /// an existing database connection (avoids opening a redundant TCP+SCRAM
    /// connection within the same request).
    pub async fn token_service_for_realm_with_issuer_conn(
        &self,
        conn: &mut Connection,
        realm_id: uuid::Uuid,
        issuer: &str,
    ) -> Result<Arc<JwtTokenService>, oidc_core::OidcError> {
        let cache_key = (realm_id, issuer.to_string());

        {
            let cache = self
                .realm_token_services
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(svc) = cache.get(&cache_key) {
                return Ok(svc.clone());
            }
        }

        match oidc_repository::repositories::realm_signing_keys_repo::RealmSigningKeysRepo
            .find_by_realm_id(conn, realm_id)
            .await
        {
            Ok(Some(keys)) => {
                let rsa_private_pem = self.decrypt_sensitive_string(&keys.rsa_private_pem)?;
                let ed25519_private_pem =
                    self.decrypt_sensitive_string(&keys.ed25519_private_pem)?;
                let mldsa65_private_pem = keys
                    .ml_dsa_65_private_pem
                    .as_deref()
                    .map(|enc| self.decrypt_sensitive_string(enc))
                    .transpose()?;
                let svc = Arc::new(JwtTokenService::from_pems_with_mldsa65(
                    issuer,
                    &rsa_private_pem,
                    &keys.rsa_kid,
                    &ed25519_private_pem,
                    &keys.ed25519_kid,
                    mldsa65_private_pem.as_deref(),
                    keys.ml_dsa_65_kid.as_deref(),
                )?);
                self.insert_cached_token_service(cache_key, svc.clone())?;
                Ok(svc)
            }
            Ok(None) => {
                let svc = Arc::new(self.token_service.clone_with_issuer(issuer));
                self.insert_cached_token_service(cache_key, svc.clone())?;
                Ok(svc)
            }
            Err(error) => Err(error),
        }
    }

    /// Verify an access token while honoring either global or realm-scoped issuers.
    pub async fn verify_access_token_with_claims_any_issuer(
        &self,
        token: &str,
    ) -> Result<oidc_core::traits::token_service::VerifiedAccessToken, oidc_core::OidcError> {
        let claims: crate::tokens::jwt_service::AccessTokenClaims =
            Self::decode_jwt_payload_unverified(token)?;
        let client_id = Self::client_id_from_aud(&claims.aud);
        let token_service = self
            .token_service_for_token_context(&claims.iss, client_id.as_deref())
            .await?;
        token_service.verify_access_token_with_claims(token).await
    }

    /// Verify an access token using an existing database connection, avoiding
    /// extra TCP+SCRAM handshakes when the caller already holds a connection.
    pub async fn verify_access_token_with_claims_any_issuer_conn(
        &self,
        conn: &mut Connection,
        token: &str,
    ) -> Result<oidc_core::traits::token_service::VerifiedAccessToken, oidc_core::OidcError> {
        let claims: crate::tokens::jwt_service::AccessTokenClaims =
            Self::decode_jwt_payload_unverified(token)?;
        let client_id = Self::client_id_from_aud(&claims.aud);
        let token_service = self
            .token_service_for_token_context_conn(conn, &claims.iss, client_id.as_deref())
            .await?;
        token_service.verify_access_token_with_claims(token).await
    }

    /// Verify an ID token while honoring either global or realm-scoped issuers.
    pub async fn verify_id_token_any_issuer(
        &self,
        token: &str,
    ) -> Result<String, oidc_core::OidcError> {
        let claims: crate::tokens::jwt_service::IdTokenClaims =
            Self::decode_jwt_payload_unverified(token)?;
        let client_id = Self::client_id_from_aud(&claims.aud);
        let token_service = self
            .token_service_for_token_context(&claims.iss, client_id.as_deref())
            .await?;
        token_service.verify_id_token(token).await
    }

    /// Verify an ID token's signature and issuer while allowing expired tokens
    /// (required for OIDC RP-Initiated Logout §2 `id_token_hint`).
    pub async fn verify_id_token_any_issuer_ignore_exp(
        &self,
        token: &str,
    ) -> Result<String, oidc_core::OidcError> {
        let claims: crate::tokens::jwt_service::IdTokenClaims =
            Self::decode_jwt_payload_unverified(token)?;
        let client_id = Self::client_id_from_aud(&claims.aud);
        let token_service = self
            .token_service_for_token_context(&claims.iss, client_id.as_deref())
            .await?;
        token_service.verify_id_token_ignore_exp(token)
    }

    async fn token_service_for_token_context(
        &self,
        issuer: &str,
        client_id: Option<&str>,
    ) -> Result<Arc<JwtTokenService>, oidc_core::OidcError> {
        let mut conn = self.connect().await?;
        self.token_service_for_token_context_conn(&mut conn, issuer, client_id)
            .await
    }

    async fn token_service_for_token_context_conn(
        &self,
        conn: &mut Connection,
        issuer: &str,
        client_id: Option<&str>,
    ) -> Result<Arc<JwtTokenService>, oidc_core::OidcError> {
        if let Some(realm_id) = self.resolve_realm_id_from_issuer_conn(conn, issuer).await? {
            return self
                .token_service_for_realm_with_issuer_conn(conn, realm_id, issuer)
                .await;
        }

        let normalized_base = self.base_issuer.trim_end_matches('/');
        let normalized_issuer = issuer.trim_end_matches('/');
        if normalized_issuer != normalized_base {
            return Err(oidc_core::OidcError::InvalidTokenSignature);
        }

        if let Some(client_id) = client_id
            && let Some(client) = ClientRepo.find_by_client_id(conn, client_id).await?
        {
            return self
                .token_service_for_realm_with_issuer_conn(conn, client.realm_id, &self.base_issuer)
                .await;
        }

        Ok(self.token_service.clone())
    }

    async fn resolve_realm_id_from_issuer_conn(
        &self,
        conn: &mut Connection,
        issuer: &str,
    ) -> Result<Option<uuid::Uuid>, oidc_core::OidcError> {
        let normalized_base = self.base_issuer.trim_end_matches('/');
        let normalized_issuer = issuer.trim_end_matches('/');
        if normalized_issuer == normalized_base {
            return Ok(None);
        }

        let prefix = format!("{normalized_base}/realms/");
        let Some(realm_name) = normalized_issuer.strip_prefix(&prefix) else {
            return Ok(None);
        };

        if realm_name.is_empty() || realm_name.contains('/') {
            return Err(oidc_core::OidcError::InvalidTokenSignature);
        }

        let realm = RealmRepo
            .find_by_name(conn, realm_name)
            .await?
            .ok_or(oidc_core::OidcError::InvalidTokenSignature)?;
        Ok(Some(realm.id))
    }

    fn client_id_from_aud(aud: &serde_json::Value) -> Option<String> {
        match aud {
            serde_json::Value::String(value) => Some(value.clone()),
            serde_json::Value::Array(values) => values
                .first()
                .and_then(|value| value.as_str())
                .map(|value| value.to_string()),
            _ => None,
        }
    }

    pub(crate) fn decode_jwt_payload_unverified<T: DeserializeOwned>(
        token: &str,
    ) -> Result<T, oidc_core::OidcError> {
        let payload_segment = token
            .split('.')
            .nth(1)
            .ok_or(oidc_core::OidcError::InvalidTokenSignature)?;

        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_segment)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_segment))
            .map_err(|_| oidc_core::OidcError::InvalidTokenSignature)?;

        serde_json::from_slice(&payload_bytes)
            .map_err(|_| oidc_core::OidcError::InvalidTokenSignature)
    }

    /// Decrypt an arbitrary sensitive value using the server's encryption key ring
    /// (supports both versioned HKDF-derived `v1:` envelopes and legacy ciphertexts).
    pub fn decrypt_sensitive_value(
        &self,
        encrypted: &str,
    ) -> Result<Vec<u8>, oidc_core::OidcError> {
        self.decrypt_sensitive_value_for(oidc_core::utils::PURPOSE_SENSITIVE_VALUE, encrypted)
    }

    /// Decrypt a value bound to a specific HKDF purpose across the key ring.
    pub fn decrypt_sensitive_value_for(
        &self,
        purpose: &str,
        encrypted: &str,
    ) -> Result<Vec<u8>, oidc_core::OidcError> {
        let keys = self.decode_encryption_key_ring()?;
        oidc_core::utils::decrypt_with_purpose(&keys, purpose, encrypted)
    }

    /// Encrypt an arbitrary sensitive value using a domain-separated HKDF-SHA256
    /// subkey and versioned `v1:<key_id>:<b64>` envelope.
    pub fn encrypt_sensitive_value(&self, raw_key: &[u8]) -> Result<String, oidc_core::OidcError> {
        self.encrypt_sensitive_value_for(oidc_core::utils::PURPOSE_SENSITIVE_VALUE, raw_key)
    }

    /// Encrypt a value bound to a specific HKDF purpose using the primary key.
    pub fn encrypt_sensitive_value_for(
        &self,
        purpose: &str,
        raw_key: &[u8],
    ) -> Result<String, oidc_core::OidcError> {
        let master = self.decode_encryption_key()?;
        oidc_core::utils::encrypt_with_purpose(&master, purpose, raw_key)
    }

    /// Decrypt a client's JWE symmetric key using the server's encryption key.
    pub fn decrypt_client_encryption_key(
        &self,
        encrypted: &str,
    ) -> Result<Vec<u8>, oidc_core::OidcError> {
        self.decrypt_sensitive_value(encrypted)
    }

    /// Encrypt a client's JWE symmetric key using the server's encryption key.
    pub fn encrypt_client_encryption_key(
        &self,
        raw_key: &[u8],
    ) -> Result<String, oidc_core::OidcError> {
        self.encrypt_sensitive_value(raw_key)
    }

    /// Decrypt an encrypted UTF-8 secret.
    pub fn decrypt_sensitive_string(&self, value: &str) -> Result<String, oidc_core::OidcError> {
        let bytes = self.decrypt_sensitive_value(value)?;
        String::from_utf8(bytes).map_err(|_| {
            oidc_core::OidcError::Internal("decrypted secret is not valid UTF-8".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn test_state() -> OidcState {
        let realm_keys = crate::tokens::keygen::generate_realm_keys(uuid::Uuid::new_v4())
            .expect("test signing key generation should succeed");
        OidcState {
            issuer: "http://localhost:8080".to_string(),
            base_issuer: "http://localhost:8080".to_string(),
            token_service: Arc::new(
                JwtTokenService::from_pems(
                    "http://localhost:8080",
                    &realm_keys.rsa_private_pem,
                    &realm_keys.rsa_kid,
                    &realm_keys.ed25519_private_pem,
                    &realm_keys.ed25519_kid,
                )
                .expect("token service should initialize"),
            ),
            hasher: Arc::new(oidc_core::traits::hasher::Argon2idHasher::new()),
            email_sender: Arc::new(oidc_core::traits::noop_email::NoOpEmailSender),
            db_config: wasi_pg_client::Config::from_uri(
                "postgresql://localhost/oidc_hub?sslmode=prefer",
            )
            .expect("test database URL should parse"),
            encryption_key: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                .to_string(),
            previous_encryption_keys: Vec::new(),
            realm_token_services: Arc::new(Mutex::new(HashMap::new())),
            pairwise_salt: "test-pairwise-salt".to_string(),
            mtls: crate::tokens::mtls::MtlsConfig::default(),
            request_mtls_x5t_s256: None,
            require_par: false,
        }
    }

    #[test]
    fn sensitive_value_roundtrip_encrypts_and_decrypts() {
        let state = test_state();
        let plaintext = b"secret-value";
        let encrypted = state
            .encrypt_sensitive_value(plaintext)
            .expect("encryption should succeed");

        assert_ne!(encrypted, String::from_utf8_lossy(plaintext));
        let decrypted = state
            .decrypt_sensitive_value(&encrypted)
            .expect("decryption should succeed");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn decode_jwt_helpers_switch_endpoint_shape_for_realm_issuers() {
        let state = test_state().with_issuer("http://localhost:8080/realms/master");

        assert_eq!(
            state.token_endpoint_uri(),
            "http://localhost:8080/realms/master/protocol/openid-connect/token"
        );
        assert_eq!(
            state.userinfo_endpoint_uri(),
            "http://localhost:8080/realms/master/protocol/openid-connect/userinfo"
        );
    }

    #[test]
    fn decrypt_sensitive_string_requires_valid_ciphertext() {
        let state = test_state();
        let err = state
            .decrypt_sensitive_string("plain-secret")
            .expect_err("plaintext should no longer be accepted");
        assert!(
            matches!(err, oidc_core::OidcError::Internal(_)),
            "expected internal error for invalid ciphertext"
        );
    }
}
