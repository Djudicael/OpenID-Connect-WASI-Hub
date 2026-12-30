//! Domain-separated, versioned symmetric encryption and HKDF-SHA256 key derivation.
//!
//! Ciphertext format (`v1`):
//! `v1:<key_id>:<base64(nonce_12_bytes || ciphertext || gcm_tag_16_bytes)>`
//!
//! - `<key_id>` is a non-secret 8-hex-char fingerprint of the master key so
//!   decryption can select the right key during zero-downtime key rotation.
//! - Each purpose uses an independent 256-bit subkey derived via RFC 5869
//!   HKDF-SHA256 (`oidc-hub:enc:v1:<purpose>`).
//! - The string `v1:<key_id>:<purpose>` is authenticated as AES-256-GCM AAD so
//!   ciphertexts cannot be transplanted across purposes or key versions.
//! - Legacy unprefixed base64 ciphertexts (encrypted directly with the raw
//!   master key and empty AAD) remain transparently decryptable.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as AeadKeyInit, Nonce};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::OidcError;

type HmacSha256 = Hmac<Sha256>;

/// Default encryption purpose for persisted application secrets.
pub const PURPOSE_SENSITIVE_VALUE: &str = "sensitive-value";
/// Purpose for sealing ephemeral SAML login tracker payloads.
pub const PURPOSE_SAML_TRACKER: &str = "saml-login-tracker";
/// Purpose for HMAC-protecting browser SSO session cookies.
pub const PURPOSE_SESSION_COOKIE: &str = "session-cookie";

const V1_PREFIX: &str = "v1:";

/// Parse a 64-hex-character (32-byte) encryption key.
pub fn parse_encryption_key_hex(value: &str) -> Result<[u8; 32], OidcError> {
    let bytes = Zeroizing::new(
        hex::decode(value.trim())
            .map_err(|e| OidcError::Internal(format!("Invalid encryption key hex: {e}")))?,
    );
    if bytes.len() != 32 {
        return Err(OidcError::Internal(
            "Encryption key must be 32 bytes (64 hex chars)".to_string(),
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Parse an optional comma-separated list of previous 64-hex encryption keys
/// used for zero-downtime key rotation.
pub fn parse_previous_encryption_keys(raw: Option<&str>) -> Result<Vec<String>, OidcError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut keys = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Validate format immediately at startup.
        parse_encryption_key_hex(trimmed)?;
        keys.push(trimmed.to_string());
    }
    Ok(keys)
}

/// Decode a primary key and optional previous rotation keys into raw 32-byte keys.
pub fn decode_key_ring(primary: &str, previous: &[String]) -> Result<Vec<[u8; 32]>, OidcError> {
    let mut ring = Vec::with_capacity(1 + previous.len());
    ring.push(parse_encryption_key_hex(primary)?);
    for prev in previous {
        ring.push(parse_encryption_key_hex(prev)?);
    }
    Ok(ring)
}

/// RFC 5869 HKDF-SHA256 extract-and-expand producing a 32-byte domain-separated subkey.
pub fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let effective_salt: &[u8] = if salt.is_empty() { &[0u8; 32] } else { salt };
    let mut extract =
        HmacSha256::new_from_slice(effective_salt).expect("HMAC-SHA256 accepts keys of any length");
    extract.update(ikm);
    let prk = Zeroizing::new(<[u8; 32]>::from(extract.finalize().into_bytes()));

    // T(1) = HMAC-Hash(PRK, info || 0x01) — 32 bytes for SHA-256.
    let mut expand =
        HmacSha256::new_from_slice(&*prk).expect("HMAC-SHA256 accepts keys of any length");
    expand.update(info);
    expand.update(&[0x01]);
    expand.finalize().into_bytes().into()
}

/// Derive a 32-byte purpose-scoped subkey from a 32-byte master key.
pub fn derive_subkey(master_key: &[u8; 32], purpose: &str) -> [u8; 32] {
    let info = format!("oidc-hub:hkdf:v1:{purpose}");
    hkdf_sha256_32(b"oidc-hub-master-key-v1", master_key, info.as_bytes())
}

/// Compute a short, non-secret 8-hex-char fingerprint for a master key.
pub fn key_id(master_key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oidc-hub:key-id:v1:");
    hasher.update(master_key);
    let digest = hasher.finalize();
    hex::encode(&digest[..4])
}

/// Encrypt `plaintext` with a purpose-scoped HKDF subkey and versioned envelope.
pub fn encrypt_with_purpose(
    master_key: &[u8; 32],
    purpose: &str,
    plaintext: &[u8],
) -> Result<String, OidcError> {
    let subkey = Zeroizing::new(derive_subkey(master_key, purpose));
    let kid = key_id(master_key);
    let aad = format!("v1:{kid}:{purpose}");

    let cipher = Aes256Gcm::new_from_slice(&*subkey)
        .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;

    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| OidcError::Internal(format!("getrandom failed: {e}")))?;
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|e| OidcError::Internal(format!("AES-GCM encrypt error: {e}")))?;

    let mut combined = Vec::with_capacity(12 + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);

    let encoded = base64::engine::general_purpose::STANDARD.encode(&combined);
    Ok(format!("{V1_PREFIX}{kid}:{encoded}"))
}

/// Decrypt a `v1:` domain-separated ciphertext or a legacy unprefixed ciphertext
/// across the configured key ring (primary key followed by previous rotation keys).
pub fn decrypt_with_purpose(
    keys: &[[u8; 32]],
    purpose: &str,
    encrypted: &str,
) -> Result<Vec<u8>, OidcError> {
    if keys.is_empty() {
        return Err(OidcError::Internal("Encryption key ring is empty".into()));
    }

    if let Some(rest) = encrypted.strip_prefix(V1_PREFIX) {
        let Some((kid, payload_b64)) = rest.split_once(':') else {
            return Err(OidcError::Internal(
                "Malformed v1 encrypted envelope".into(),
            ));
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(payload_b64)
            .map_err(|e| OidcError::Internal(format!("Invalid base64 in secret: {e}")))?;
        if bytes.len() < 28 {
            return Err(OidcError::Internal("Encrypted secret too short".into()));
        }
        let (nonce_bytes, ct_and_tag) = bytes.split_at(12);
        let nonce_arr: [u8; 12] = nonce_bytes
            .try_into()
            .map_err(|_| OidcError::Internal("Invalid nonce length".into()))?;
        let nonce = Nonce::from(nonce_arr);
        let aad = format!("v1:{kid}:{purpose}");

        // Try key(s) matching `kid` first, then any remaining keys in ring order.
        let ordered = keys
            .iter()
            .filter(|k| key_id(k) == kid)
            .chain(keys.iter().filter(|k| key_id(k) != kid));

        for master_key in ordered {
            let subkey = Zeroizing::new(derive_subkey(master_key, purpose));
            let cipher = Aes256Gcm::new_from_slice(&*subkey)
                .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;
            if let Ok(plaintext) = cipher.decrypt(
                &nonce,
                Payload {
                    msg: ct_and_tag,
                    aad: aad.as_bytes(),
                },
            ) {
                return Ok(plaintext);
            }
        }
        return Err(OidcError::Internal("Decryption error".into()));
    }

    // Legacy fallback: raw base64(nonce_12 || ciphertext || tag_16) using raw master key, empty AAD.
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encrypted)
        .map_err(|e| OidcError::Internal(format!("Invalid base64 in secret: {e}")))?;
    if bytes.len() < 28 {
        return Err(OidcError::Internal("Encrypted secret too short".into()));
    }
    let (nonce_bytes, ct_and_tag) = bytes.split_at(12);
    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| OidcError::Internal("Invalid nonce length".into()))?;
    let nonce = Nonce::from(nonce_arr);

    for master_key in keys {
        let cipher = Aes256Gcm::new_from_slice(master_key)
            .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;
        if let Ok(plaintext) = cipher.decrypt(&nonce, ct_and_tag) {
            return Ok(plaintext);
        }
    }

    Err(OidcError::Internal("Decryption error".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: [u8; 32] = [0x11; 32];
    const KEY_B: [u8; 32] = [0x22; 32];

    #[test]
    fn v1_roundtrip_and_purpose_isolation() {
        let ciphertext =
            encrypt_with_purpose(&KEY_A, PURPOSE_SENSITIVE_VALUE, b"top-secret").unwrap();
        assert!(ciphertext.starts_with("v1:"));

        let plaintext = decrypt_with_purpose(&[KEY_A], PURPOSE_SENSITIVE_VALUE, &ciphertext)
            .expect("same purpose should decrypt");
        assert_eq!(plaintext, b"top-secret");

        // Wrong purpose must fail authentication.
        assert!(decrypt_with_purpose(&[KEY_A], PURPOSE_SAML_TRACKER, &ciphertext).is_err());
    }

    #[test]
    fn key_rotation_decrypts_previous_and_encrypts_with_primary() {
        let old_ct =
            encrypt_with_purpose(&KEY_A, PURPOSE_SENSITIVE_VALUE, b"rotated-secret").unwrap();

        // Rotate primary to KEY_B while retaining KEY_A as previous.
        let plaintext = decrypt_with_purpose(&[KEY_B, KEY_A], PURPOSE_SENSITIVE_VALUE, &old_ct)
            .expect("rotation ring should decrypt ciphertext from previous key");
        assert_eq!(plaintext, b"rotated-secret");

        // New encryptions use KEY_B's key_id.
        let new_ct = encrypt_with_purpose(&KEY_B, PURPOSE_SENSITIVE_VALUE, b"fresh").unwrap();
        assert!(new_ct.starts_with(&format!("v1:{}:", key_id(&KEY_B))));
    }

    #[test]
    fn legacy_unprefixed_ciphertext_remains_decryptable() {
        let cipher = Aes256Gcm::new_from_slice(&KEY_A).unwrap();
        let nonce_bytes = [0x42u8; 12];
        let nonce = Nonce::from(nonce_bytes);
        let ct = cipher.encrypt(&nonce, b"legacy-payload".as_ref()).unwrap();
        let mut combined = Vec::from(nonce_bytes);
        combined.extend_from_slice(&ct);
        let legacy_b64 = base64::engine::general_purpose::STANDARD.encode(combined);

        let plaintext = decrypt_with_purpose(&[KEY_B, KEY_A], PURPOSE_SENSITIVE_VALUE, &legacy_b64)
            .expect("legacy ciphertext should decrypt across rotation ring");
        assert_eq!(plaintext, b"legacy-payload");
    }

    #[test]
    fn hkdf_subkeys_are_deterministic_and_distinct_per_purpose() {
        let k1 = derive_subkey(&KEY_A, PURPOSE_SENSITIVE_VALUE);
        let k2 = derive_subkey(&KEY_A, PURPOSE_SENSITIVE_VALUE);
        let k3 = derive_subkey(&KEY_A, PURPOSE_SESSION_COOKIE);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, KEY_A);
    }

    #[test]
    fn parse_previous_encryption_keys_handles_csv_and_rejects_invalid() {
        let hex_a = hex::encode(KEY_A);
        let hex_b = hex::encode(KEY_B);
        let parsed = parse_previous_encryption_keys(Some(&format!(" {hex_a} , , {hex_b} ")))
            .expect("valid CSV should parse");
        assert_eq!(parsed, vec![hex_a, hex_b]);

        assert!(parse_previous_encryption_keys(Some("not-hex")).is_err());
        assert!(parse_previous_encryption_keys(None).unwrap().is_empty());
    }
}
