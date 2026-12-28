//! Application state shared across all request handlers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use uuid::Uuid;

type RealmTokenServiceCache =
    Arc<Mutex<HashMap<(Uuid, String), Arc<oidc_oidc::tokens::JwtTokenService>>>>;

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    /// Application configuration.
    pub config: Arc<AppConfig>,
    /// JWT token service.
    pub token_service: Arc<oidc_oidc::tokens::JwtTokenService>,
    /// Password/API-key hasher.
    pub hasher: Arc<dyn oidc_core::traits::Hasher>,
    /// Email sender service.
    pub email_sender: Arc<dyn oidc_core::traits::EmailSender>,
    /// Database configuration for per-request connections.
    pub db_config: wasi_pg_client::Config,
    /// Shared per-realm token-service cache reused across request-scoped `OidcState` clones.
    pub oidc_realm_token_services: RealmTokenServiceCache,
}

/// Returns `true` when a PostgreSQL connection URI does not enforce TLS
/// (`require`, `verify-ca`, or `verify-full`), allowing silent downgrade to plaintext.
pub fn database_url_lacks_enforced_tls(url: &str) -> bool {
    let Some((_, query)) = url.split_once('?') else {
        return true;
    };
    let query = query.split('#').next().unwrap_or(query);
    let sslmode = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| k.eq_ignore_ascii_case("sslmode"))
        .map(|(_, v)| v.to_ascii_lowercase());
    !matches!(
        sslmode.as_deref(),
        Some("require" | "verify-ca" | "verify-full")
    )
}

fn validate_encryption_key_hex(value: &str) {
    if value.len() != 64 {
        panic!(
            "invalid OIDC_ENCRYPTION_KEY: expected 64 hex characters (32 bytes), got {} characters",
            value.len()
        );
    }

    for pair in value.as_bytes().as_chunks::<2>().0 {
        let pair_str = std::str::from_utf8(pair).expect("hex input should remain valid UTF-8");
        u8::from_str_radix(pair_str, 16).unwrap_or_else(|e| {
            panic!(
                "invalid OIDC_ENCRYPTION_KEY: expected 64 hex characters (32 bytes), got decode error at '{pair_str}': {e}"
            )
        });
    }
}

/// Runtime configuration.
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// Database connection URL.
    pub database_url: String,
    /// Server bind address.
    pub bind_address: String,
    /// Server port.
    pub port: u16,
    /// Base URL for the issuer.
    pub issuer: String,
    /// Primary encryption key for cookies/JWE/secrets (64 hex chars / 32 bytes).
    pub encryption_key: String,
    /// Optional previous encryption keys (64 hex chars / 32 bytes each) retained
    /// for zero-downtime decryption during key rotation (`OIDC_ENCRYPTION_KEY_PREVIOUS`).
    pub previous_encryption_keys: Vec<String>,
    /// Salt for pairwise subject identifier computation.
    pub pairwise_salt: String,
    /// RSA signing key in PKCS#1 PEM format (optional, falls back to env var).
    pub signing_key: Option<String>,
    /// Ed25519 signing key in PKCS#8 PEM format (optional, falls back to env var).
    pub ed25519_key: Option<String>,
    /// Mutual-TLS (RFC 8705) reverse-proxy certificate extraction & discovery alias config.
    pub mtls: oidc_oidc::tokens::mtls::MtlsConfig,
    /// Enforce Pushed Authorization Requests (RFC 9126) and `response_type=code` (FAPI 2.0).
    pub require_par: bool,
}

impl oidc_apikey::ApiKeyVerifierState for AppState {
    fn db_config(&self) -> &wasi_pg_client::Config {
        &self.db_config
    }
}

impl AppState {
    /// Decode the primary configured encryption key into raw bytes.
    pub fn decode_encryption_key(&self) -> Result<[u8; 32], oidc_core::OidcError> {
        oidc_core::utils::parse_encryption_key_hex(&self.config.encryption_key)
    }

    /// Decode the primary key followed by any previous rotation keys.
    pub fn decode_encryption_key_ring(&self) -> Result<Vec<[u8; 32]>, oidc_core::OidcError> {
        oidc_core::utils::decode_key_ring(
            &self.config.encryption_key,
            &self.config.previous_encryption_keys,
        )
    }

    /// Encrypt an arbitrary sensitive value using a domain-separated HKDF-SHA256
    /// subkey and versioned `v1:<key_id>:<b64>` envelope.
    pub fn encrypt_sensitive_value(
        &self,
        plaintext: &[u8],
    ) -> Result<String, oidc_core::OidcError> {
        let master = self.decode_encryption_key()?;
        oidc_core::utils::encrypt_with_purpose(
            &master,
            oidc_core::utils::PURPOSE_SENSITIVE_VALUE,
            plaintext,
        )
    }

    /// Decrypt an arbitrary sensitive value using the encryption key ring
    /// (supports both versioned `v1:` envelopes and legacy ciphertexts).
    pub fn decrypt_sensitive_value(
        &self,
        encrypted: &str,
    ) -> Result<Vec<u8>, oidc_core::OidcError> {
        let keys = self.decode_encryption_key_ring()?;
        oidc_core::utils::decrypt_with_purpose(
            &keys,
            oidc_core::utils::PURPOSE_SENSITIVE_VALUE,
            encrypted,
        )
    }

    /// Build state directly from a config struct (no env vars).
    pub fn from_config(config: AppConfig) -> Self {
        validate_encryption_key_hex(&config.encryption_key);
        for prev in &config.previous_encryption_keys {
            validate_encryption_key_hex(prev);
        }
        if config.issuer.starts_with("https://")
            && database_url_lacks_enforced_tls(&config.database_url)
        {
            tracing::warn!(
                "OIDC_ISSUER uses HTTPS while OIDC_DATABASE_URL does not enforce TLS (use sslmode=verify-full or sslmode=require to prevent silent downgrade off post-quantum TLS)"
            );
        }

        let token_service = Arc::new(
            oidc_oidc::tokens::JwtTokenService::with_keys(
                &config.issuer,
                config.signing_key.clone(),
                config.ed25519_key.clone(),
            )
            .unwrap_or_else(|e| {
                panic!(
                    "failed to initialize JWT token service with issuer '{}': {e}",
                    config.issuer
                )
            }),
        );
        let hasher = Arc::new(oidc_core::traits::hasher::Argon2idHasher::new());
        let email_sender = Arc::new(oidc_core::traits::noop_email::NoOpEmailSender);

        let db_config = wasi_pg_client::Config::from_uri(&config.database_url)
            .unwrap_or_else(|e| panic!("invalid OIDC_DATABASE_URL '{}': {e}", config.database_url));

        Self {
            config: Arc::new(config),
            token_service,
            hasher,
            email_sender,
            db_config,
            oidc_realm_token_services: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Load state from environment variables.
    pub fn from_env() -> Self {
        let database_url = std::env::var("OIDC_DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://localhost/oidc_hub?sslmode=prefer".into());
        if std::env::var("OIDC_DATABASE_URL").is_err() {
            tracing::warn!(
                "OIDC_DATABASE_URL not set — using default (not suitable for production)"
            );
        }

        let issuer =
            std::env::var("OIDC_ISSUER").unwrap_or_else(|_| "http://localhost:8080".into());
        if std::env::var("OIDC_ISSUER").is_err() {
            tracing::warn!(
                "OIDC_ISSUER not set — using default localhost (not suitable for production)"
            );
        }

        let config = AppConfig {
            database_url,
            bind_address: std::env::var("OIDC_SERVER_BIND_ADDRESS")
                .unwrap_or_else(|_| "0.0.0.0".into()),
            port: std::env::var("OIDC_SERVER_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(8080),
            issuer,
            encryption_key: std::env::var("OIDC_ENCRYPTION_KEY").expect(
                "OIDC_ENCRYPTION_KEY environment variable must be set (64 hex chars / 32 bytes)",
            ),
            previous_encryption_keys: oidc_core::utils::parse_previous_encryption_keys(
                std::env::var("OIDC_ENCRYPTION_KEY_PREVIOUS").ok().as_deref(),
            )
            .expect(
                "invalid OIDC_ENCRYPTION_KEY_PREVIOUS: expected comma-separated 64-hex-char keys",
            ),
            pairwise_salt: std::env::var("OIDC_PAIRWISE_SALT").expect(
                "OIDC_PAIRWISE_SALT environment variable must be set — a predictable salt breaks pairwise subject identifier privacy guarantees",
            ),
            signing_key: None,
            ed25519_key: None,
            mtls: oidc_oidc::tokens::mtls::MtlsConfig {
                trust_proxy_cert_header: std::env::var("OIDC_MTLS_TRUST_PROXY_CERT_HEADER")
                    .ok()
                    .is_some_and(|v| {
                        let v = v.trim();
                        v.eq_ignore_ascii_case("true") || v == "1"
                    }),
                cert_header_name: std::env::var("OIDC_MTLS_CERT_HEADER")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "client-cert".to_string()),
                verify_header_name: std::env::var("OIDC_MTLS_VERIFY_HEADER")
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
                mtls_base_url: std::env::var("OIDC_MTLS_BASE_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
            },
            require_par: std::env::var("OIDC_REQUIRE_PAR").ok().is_some_and(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("true") || v == "1"
            }),
        };
        let mut state = Self::from_config(config);
        match (
            std::env::var("OIDC_RESEND_API_KEY"),
            std::env::var("OIDC_EMAIL_FROM"),
        ) {
            (Ok(api_key), Ok(from)) if !api_key.is_empty() && !from.is_empty() => {
                state.email_sender = Arc::new(crate::email_sender::ResendEmailSender::new(
                    api_key,
                    from,
                    std::env::var("OIDC_RESEND_ENDPOINT").ok(),
                ));
            }
            _ => tracing::debug!(
                "OIDC_RESEND_API_KEY and OIDC_EMAIL_FROM are not both set; email delivery uses the development logger"
            ),
        }
        state
    }

    /// Build the OIDC state used by `oidc-oidc` handlers.
    pub fn oidc_state(&self) -> oidc_oidc::state::OidcState {
        oidc_oidc::state::OidcState {
            issuer: self.config.issuer.clone(),
            base_issuer: self.config.issuer.clone(),
            token_service: self.token_service.clone(),
            hasher: self.hasher.clone(),
            email_sender: self.email_sender.clone(),
            db_config: self.db_config.clone(),
            encryption_key: self.config.encryption_key.clone(),
            previous_encryption_keys: self.config.previous_encryption_keys.clone(),
            realm_token_services: self.oidc_realm_token_services.clone(),
            pairwise_salt: self.config.pairwise_salt.clone(),
            mtls: self.config.mtls.clone(),
            request_mtls_x5t_s256: None,
            require_par: self.config.require_par,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> AppConfig {
        let realm_keys = oidc_oidc::tokens::keygen::generate_realm_keys(Uuid::new_v4())
            .expect("test signing key generation should succeed");
        AppConfig {
            database_url: "postgresql://localhost/oidc_hub?sslmode=prefer".to_string(),
            bind_address: "127.0.0.1".to_string(),
            port: 8080,
            issuer: "http://localhost:8080".to_string(),
            encryption_key: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                .to_string(),
            previous_encryption_keys: Vec::new(),
            pairwise_salt: "test-pairwise-salt".to_string(),
            signing_key: Some(realm_keys.rsa_private_pem.clone()),
            ed25519_key: Some(realm_keys.ed25519_private_pem.clone()),
            mtls: oidc_oidc::tokens::mtls::MtlsConfig::default(),
            require_par: false,
        }
    }

    #[test]
    fn oidc_state_reuses_realm_token_service_cache_across_requests() {
        let state = AppState::from_config(test_config());

        let oidc_state_a = state.oidc_state();
        let oidc_state_b = state.oidc_state();

        assert!(Arc::ptr_eq(
            &oidc_state_a.realm_token_services,
            &oidc_state_b.realm_token_services,
        ));

        let realm_id = Uuid::new_v4();
        let cache_key = (realm_id, oidc_state_a.issuer.clone());
        oidc_state_a
            .realm_token_services
            .lock()
            .expect("cache lock should succeed")
            .insert(cache_key.clone(), state.token_service.clone());

        assert!(
            oidc_state_b
                .realm_token_services
                .lock()
                .expect("cache lock should succeed")
                .contains_key(&cache_key)
        );
    }

    #[test]
    fn oidc_state_cache_keys_distinguish_realm_issuer_contexts() {
        let state = AppState::from_config(test_config());
        let base_state = state.oidc_state();
        let realm_state = base_state.with_issuer("http://localhost:8080/realms/master");
        let realm_id = Uuid::new_v4();

        {
            let mut cache = base_state
                .realm_token_services
                .lock()
                .expect("cache lock should succeed");
            cache.insert(
                (realm_id, base_state.issuer.clone()),
                state.token_service.clone(),
            );
            cache.insert(
                (realm_id, realm_state.issuer.clone()),
                state.token_service.clone(),
            );
        }

        let cache = base_state
            .realm_token_services
            .lock()
            .expect("cache lock should succeed");
        assert!(cache.contains_key(&(realm_id, "http://localhost:8080".to_string())));
        assert!(cache.contains_key(&(realm_id, "http://localhost:8080/realms/master".to_string())));
        assert_eq!(base_state.base_issuer, "http://localhost:8080");
        assert_eq!(realm_state.base_issuer, "http://localhost:8080");
    }

    #[test]
    #[should_panic(expected = "invalid OIDC_ENCRYPTION_KEY")]
    fn from_config_rejects_non_hex_encryption_key() {
        let mut config = test_config();
        config.encryption_key = "not-hex".to_string();
        let _ = AppState::from_config(config);
    }

    #[test]
    #[should_panic(expected = "expected 64 hex characters")]
    fn from_config_rejects_wrong_length_encryption_key() {
        let mut config = test_config();
        config.encryption_key = "00112233".to_string();
        let _ = AppState::from_config(config);
    }

    #[test]
    fn sensitive_value_roundtrip_encrypts_and_decrypts() {
        let state = AppState::from_config(test_config());
        let plaintext = b"secret-value";
        let encrypted = state
            .encrypt_sensitive_value(plaintext)
            .expect("encryption should succeed");

        assert_ne!(encrypted, String::from_utf8_lossy(plaintext));
        let decrypted = state
            .decrypt_sensitive_value(&encrypted)
            .expect("decryption should succeed");
        assert_eq!(decrypted, plaintext);
        assert!(encrypted.starts_with("v1:"));
    }

    #[test]
    fn key_rotation_decrypts_previous_encryption_key() {
        let old_state = AppState::from_config(test_config());
        let encrypted = old_state
            .encrypt_sensitive_value(b"rotated-secret")
            .expect("encryption should succeed");

        let mut rotated_config = test_config();
        rotated_config.previous_encryption_keys = vec![rotated_config.encryption_key.clone()];
        rotated_config.encryption_key =
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100".to_string();
        let rotated_state = AppState::from_config(rotated_config);

        assert_eq!(
            rotated_state
                .decrypt_sensitive_value(&encrypted)
                .expect("rotated state should decrypt previous ciphertext"),
            b"rotated-secret"
        );
    }

    #[test]
    fn database_url_lacks_enforced_tls_detects_downgradable_modes() {
        assert!(database_url_lacks_enforced_tls(
            "postgresql://localhost/oidc_hub"
        ));
        assert!(database_url_lacks_enforced_tls(
            "postgresql://localhost/oidc_hub?sslmode=disable"
        ));
        assert!(database_url_lacks_enforced_tls(
            "postgresql://localhost/oidc_hub?sslmode=prefer"
        ));
        assert!(!database_url_lacks_enforced_tls(
            "postgresql://localhost/oidc_hub?sslmode=require"
        ));
        assert!(!database_url_lacks_enforced_tls(
            "postgresql://localhost/oidc_hub?sslmode=verify-ca"
        ));
        assert!(!database_url_lacks_enforced_tls(
            "postgresql://localhost/oidc_hub?sslmode=verify-full"
        ));
    }
}
