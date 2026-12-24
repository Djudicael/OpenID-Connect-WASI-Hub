use crate::errors::OidcError;
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Versioned prefix for high-entropy machine `client_secret` hashes.
///
/// Format: `hmac-sha256-v1:<32-char-hex-salt>:<64-char-hex-digest>`
/// where `<digest> = HMAC-SHA256(key = salt_bytes, msg = secret_bytes)`.
pub const CLIENT_SECRET_HASH_PREFIX: &str = "hmac-sha256-v1:";
/// Minimum byte length required for a manually supplied `client_secret` to use
/// the fast salted HMAC-SHA256 verifier instead of Argon2id.
///
/// Server-generated secrets carry 256 bits of CSPRNG entropy (43–44 base64
/// characters), giving 128-bit post-quantum security against Grover's algorithm.
/// Shorter manually supplied secrets automatically fall back to Argon2id so
/// offline brute-force resistance is never weakened.
pub const MIN_HIGH_ENTROPY_CLIENT_SECRET_LEN: usize = 32;
const CLIENT_SECRET_SALT_BYTES: usize = 16;
const CLIENT_SECRET_DIGEST_BYTES: usize = 32;

/// Hash a `client_secret` adaptively:
/// - Secrets with length >= [`MIN_HIGH_ENTROPY_CLIENT_SECRET_LEN`] (including
///   all server-generated 256-bit secrets) use [`hash_client_secret`]
///   (`hmac-sha256-v1:`).
/// - Shorter manually supplied secrets fall back to `fallback_hasher` (Argon2id)
///   so security is never weaker than Argon2id for low-entropy values.
pub fn hash_client_secret_or_argon2(
    secret: &str,
    fallback_hasher: &dyn Hasher,
) -> Result<String, OidcError> {
    if secret.len() >= MIN_HIGH_ENTROPY_CLIENT_SECRET_LEN {
        hash_client_secret(secret)
    } else {
        fallback_hasher.hash(secret)
    }
}

/// Hash a high-entropy machine `client_secret` using salted HMAC-SHA256.
///
/// Unlike human passwords (which MUST use [`Argon2idHasher`]), machine
/// `client_secret` values are high-entropy random tokens. Using Argon2id on
/// every `POST /token` request consumes ~170–220 ms of single-threaded WASM32
/// CPU and tens of MiB of linear memory without adding meaningful resistance
/// against brute force on 256-bit random secrets.
pub fn hash_client_secret(secret: &str) -> Result<String, OidcError> {
    let mut salt = [0u8; CLIENT_SECRET_SALT_BYTES];
    getrandom::fill(&mut salt)
        .map_err(|e| OidcError::Internal(format!("client secret salt generation failed: {e}")))?;

    let mut mac = HmacSha256::new_from_slice(&salt)
        .map_err(|e| OidcError::Internal(format!("client secret HMAC init failed: {e}")))?;
    mac.update(secret.as_bytes());
    let digest = mac.finalize().into_bytes();

    Ok(format!(
        "{CLIENT_SECRET_HASH_PREFIX}{}:{}",
        hex::encode(salt),
        hex::encode(digest)
    ))
}

/// Verify a machine `client_secret` against a stored hash.
///
/// - If `stored_hash` uses the fast versioned `hmac-sha256-v1:` format, verifies
///   in constant time using [`subtle::ConstantTimeEq`].
/// - Otherwise (including legacy `$argon2...` hashes already persisted in
///   PostgreSQL and mock hashes in unit tests), delegates to `fallback_hasher`.
pub fn verify_client_secret(
    secret: &str,
    stored_hash: &str,
    fallback_hasher: &dyn Hasher,
) -> Result<bool, OidcError> {
    if let Some(rest) = stored_hash.strip_prefix(CLIENT_SECRET_HASH_PREFIX) {
        let Some((salt_hex, digest_hex)) = rest.split_once(':') else {
            return Err(OidcError::Internal(
                "invalid client secret hash format".into(),
            ));
        };
        let salt = hex::decode(salt_hex)
            .map_err(|e| OidcError::Internal(format!("invalid client secret salt: {e}")))?;
        let expected_digest = hex::decode(digest_hex)
            .map_err(|e| OidcError::Internal(format!("invalid client secret digest: {e}")))?;
        if salt.len() != CLIENT_SECRET_SALT_BYTES
            || expected_digest.len() != CLIENT_SECRET_DIGEST_BYTES
        {
            return Err(OidcError::Internal(
                "invalid client secret hash length".into(),
            ));
        }

        let mut mac = HmacSha256::new_from_slice(&salt)
            .map_err(|e| OidcError::Internal(format!("client secret HMAC init failed: {e}")))?;
        mac.update(secret.as_bytes());
        let actual_digest = mac.finalize().into_bytes();
        return Ok(bool::from(actual_digest.as_slice().ct_eq(&expected_digest)));
    }

    fallback_hasher.verify(secret, stored_hash)
}

/// Abstract password/API-key hasher.
pub trait Hasher: Send + Sync {
    /// Hash a plaintext secret.
    fn hash(&self, plaintext: &str) -> Result<String, OidcError>;

    /// Verify a plaintext secret against a stored hash.
    fn verify(&self, plaintext: &str, hash: &str) -> Result<bool, OidcError>;
}

/// Production-grade Argon2id password/API-key hasher.
pub struct Argon2idHasher {
    inner: Argon2<'static>,
}

impl Default for Argon2idHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Argon2idHasher {
    /// Create a new hasher with default parameters.
    /// Uses m=64MB, t=3, p=1 for a balance of security and speed (~10ms).
    pub fn new() -> Self {
        Self {
            inner: Argon2::default(),
        }
    }
}

impl Hasher for Argon2idHasher {
    fn hash(&self, plaintext: &str) -> Result<String, OidcError> {
        self.inner
            .hash_password(plaintext.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| OidcError::Internal(format!("hashing failed: {e}")))
    }

    fn verify(&self, plaintext: &str, hash: &str) -> Result<bool, OidcError> {
        let parsed_hash = PasswordHash::new(hash)
            .map_err(|e| OidcError::Internal(format!("invalid hash: {e}")))?;
        Ok(self
            .inner
            .verify_password(plaintext.as_bytes(), &parsed_hash)
            .is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2id_hash_and_verify() {
        let hasher = Argon2idHasher::new();
        let password = "SuperSecret123!";
        let hash = hasher.hash(password).unwrap();
        assert!(hasher.verify(password, &hash).unwrap());
        assert!(!hasher.verify("wrong", &hash).unwrap());
    }

    #[test]
    fn test_argon2id_empty_password() {
        let hasher = Argon2idHasher::new();
        let hash = hasher.hash("").unwrap();
        assert!(hasher.verify("", &hash).unwrap());
    }

    #[test]
    fn test_client_secret_hash_and_verify_roundtrip() {
        let fallback = Argon2idHasher::new();
        let secret = "super-high-entropy-machine-secret-256-bit";
        let hash_a = hash_client_secret(secret).unwrap();
        let hash_b = hash_client_secret(secret).unwrap();

        assert!(hash_a.starts_with(CLIENT_SECRET_HASH_PREFIX));
        assert_ne!(hash_a, hash_b, "random salt must produce distinct hashes");
        assert!(verify_client_secret(secret, &hash_a, &fallback).unwrap());
        assert!(verify_client_secret(secret, &hash_b, &fallback).unwrap());
        assert!(!verify_client_secret("wrong-secret", &hash_a, &fallback).unwrap());
    }

    #[test]
    fn test_client_secret_verify_rejects_single_byte_mutations() {
        let fallback = Argon2idHasher::new();
        let secret = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let hash = hash_client_secret(secret).unwrap();

        for i in 0..secret.len() {
            let mut mutated = secret.as_bytes().to_vec();
            mutated[i] ^= 0x01;
            let mutated = String::from_utf8(mutated).unwrap();
            assert!(
                !verify_client_secret(&mutated, &hash, &fallback).unwrap(),
                "mutation at byte {i} must fail verification"
            );
        }
    }

    #[test]
    fn test_client_secret_verify_supports_legacy_argon2_hash() {
        let fallback = Argon2idHasher::new();
        let secret = "legacy-machine-secret";
        let legacy_hash = fallback.hash(secret).unwrap();
        assert!(legacy_hash.starts_with("$argon2"));

        assert!(verify_client_secret(secret, &legacy_hash, &fallback).unwrap());
        assert!(!verify_client_secret("wrong-secret", &legacy_hash, &fallback).unwrap());
    }

    #[test]
    fn test_client_secret_verify_rejects_malformed_v1_hash() {
        let fallback = Argon2idHasher::new();
        assert!(verify_client_secret("secret", "hmac-sha256-v1:broken", &fallback).is_err());
        assert!(verify_client_secret("secret", "hmac-sha256-v1:00:11", &fallback).is_err());
        assert!(verify_client_secret("secret", "hmac-sha256-v1:zzzz:zzzz", &fallback).is_err());
    }

    #[test]
    fn test_adaptive_client_secret_uses_argon2_for_short_secrets() {
        let fallback = Argon2idHasher::new();
        let short_secret = "short-manual-secret";
        assert!(short_secret.len() < MIN_HIGH_ENTROPY_CLIENT_SECRET_LEN);
        let short_hash = hash_client_secret_or_argon2(short_secret, &fallback).unwrap();
        assert!(short_hash.starts_with("$argon2"));
        assert!(verify_client_secret(short_secret, &short_hash, &fallback).unwrap());

        let strong_secret = "high-entropy-secret-with-at-least-32-chars!";
        assert!(strong_secret.len() >= MIN_HIGH_ENTROPY_CLIENT_SECRET_LEN);
        let strong_hash = hash_client_secret_or_argon2(strong_secret, &fallback).unwrap();
        assert!(strong_hash.starts_with(CLIENT_SECRET_HASH_PREFIX));
        assert!(verify_client_secret(strong_secret, &strong_hash, &fallback).unwrap());
    }
}
