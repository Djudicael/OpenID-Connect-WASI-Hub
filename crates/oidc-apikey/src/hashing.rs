//! API key hashing utilities.
//!
//! API keys carry 288 bits of cryptographic randomness, so SHA-256 with
//! constant-time comparison is both cryptographically strong and avoids
//! Argon2id's 19 MiB per-request memory allocation on WASI. Legacy Argon2id
//! hashes (`$argon2...`) remain verifiable for backwards compatibility.

use argon2::{
    Argon2,
    password_hash::{PasswordVerifier, phc::PasswordHash},
};
use oidc_core::errors::OidcError;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const SHA256_PREFIX: &str = "sha256$";

/// Hash a high-entropy API key secret using SHA-256 (`sha256$<hex>`).
pub fn hash_secret(secret: &str) -> Result<String, OidcError> {
    let digest = Sha256::digest(secret.as_bytes());
    Ok(format!("{SHA256_PREFIX}{}", hex::encode(digest)))
}

/// Verify an API key secret against a stored hash (`sha256$<hex>` or legacy `$argon2...`).
pub fn verify_secret(secret: &str, hash: &str) -> Result<bool, OidcError> {
    if let Some(expected_hex) = hash.strip_prefix(SHA256_PREFIX) {
        let expected = hex::decode(expected_hex)
            .map_err(|e| OidcError::Internal(format!("invalid sha256 API key hash: {e}")))?;
        if expected.len() != 32 {
            return Err(OidcError::Internal(
                "invalid sha256 API key hash length".into(),
            ));
        }
        let actual = Sha256::digest(secret.as_bytes());
        return Ok(bool::from(actual.as_slice().ct_eq(&expected)));
    }

    if hash.starts_with("$argon2") {
        let parsed_hash =
            PasswordHash::new(hash).map_err(|e| OidcError::Internal(e.to_string()))?;
        let argon2 = Argon2::default();
        return Ok(argon2
            .verify_password(secret.as_bytes(), &parsed_hash)
            .is_ok());
    }

    Err(OidcError::Internal(
        "unsupported API key hash format".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::password_hash::PasswordHasher;

    #[test]
    fn hash_secret_uses_sha256_and_roundtrips() {
        let hash = hash_secret("test-secret").expect("hashing should succeed");
        assert!(hash.starts_with(SHA256_PREFIX));

        let verified = verify_secret("test-secret", &hash).expect("verification should succeed");

        assert!(
            verified,
            "the original secret should verify against its hash"
        );
    }

    #[test]
    fn verify_secret_supports_legacy_argon2_hashes() {
        let legacy_hash = Argon2::default()
            .hash_password(b"legacy-secret")
            .expect("argon2 hash should succeed")
            .to_string();

        assert!(verify_secret("legacy-secret", &legacy_hash).expect("verify should succeed"));
        assert!(!verify_secret("wrong-secret", &legacy_hash).expect("verify should succeed"));
    }

    #[test]
    fn verify_secret_rejects_wrong_secret() {
        let hash = hash_secret("test-secret").expect("hashing should succeed");

        let verified = verify_secret("wrong-secret", &hash).expect("verification should succeed");

        assert!(!verified, "a different secret must not verify");
    }

    #[test]
    fn verify_secret_rejects_same_length_mutations_at_every_position() {
        let secret = "oidc_prod.abcd1234.ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijkl";
        let hash = hash_secret(secret).expect("hashing should succeed");
        let secret_offset = secret.rfind('.').unwrap() + 1;

        for index in secret_offset..secret.len() {
            let mut altered = secret.as_bytes().to_vec();
            altered[index] = if altered[index] == b'a' { b'b' } else { b'a' };
            let altered = String::from_utf8(altered).unwrap();
            assert!(
                !verify_secret(&altered, &hash).expect("verification should succeed"),
                "a secret altered at position {index} must be rejected"
            );
        }
    }

    #[test]
    fn verify_secret_rejects_malformed_hash() {
        let err = verify_secret("test-secret", "not-a-password-hash")
            .expect_err("malformed hashes should be rejected");

        assert!(matches!(err, OidcError::Internal(_)));
    }
}
