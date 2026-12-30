//! JWE (JSON Web Encryption) utilities for encrypting and decrypting ID tokens.
//!
//! Supports:
//! - `dir` algorithm with A256GCM content encryption (shared symmetric key, quantum-resistant)
//! - `ML-KEM-768` algorithm with A256GCM content encryption (FIPS 203 post-quantum KEM key wrapping)
//! - `RSA-OAEP-256` algorithm with A256GCM content encryption (classical RSA key wrapping; legacy)
//!
//! JWE compact serialization format:
//! `base64url(header).base64url(encrypted_key).base64url(iv).base64url(ciphertext).base64url(auth_tag)`

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsa::Oaep;
use rsa::PrivateKey;
use rsa::PublicKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::pkcs8::DecodePublicKey;
use serde_json::json;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::OidcError;

/// Encrypt a payload using JWE with `dir` algorithm (direct symmetric key).
///
/// The key must be exactly 32 bytes (for A256GCM).
/// Returns the compact JWE serialization.
pub fn encrypt_jwe_dir(payload: &str, symmetric_key: &[u8]) -> Result<String, OidcError> {
    if symmetric_key.len() != 32 {
        return Err(OidcError::InvalidInput(
            "JWE dir key must be 32 bytes".into(),
        ));
    }

    let header = json!({
        "alg": "dir",
        "enc": "A256GCM",
        "typ": "JWT"
    });
    let header_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).map_err(|e| OidcError::Internal(e.to_string()))?);

    // Generate random IV (96 bits for GCM)
    let iv: [u8; 12] = rand::random();
    let iv_b64 = URL_SAFE_NO_PAD.encode(iv);

    // Encrypt with RFC 7516 §5.1 AAD = ASCII(base64url(protected_header))
    let cipher = Aes256Gcm::new_from_slice(symmetric_key)
        .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;
    let nonce = Nonce::from(iv);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: payload.as_bytes(),
                aad: header_b64.as_bytes(),
            },
        )
        .map_err(|e| OidcError::Internal(format!("AES-GCM encrypt error: {e}")))?;

    // ciphertext from aes-gcm includes the tag appended (last 16 bytes)
    let (ct, tag) = ciphertext.split_at(ciphertext.len() - 16);
    let ct_b64 = URL_SAFE_NO_PAD.encode(ct);
    let tag_b64 = URL_SAFE_NO_PAD.encode(tag);

    // dir: encrypted_key is empty
    Ok(format!("{header_b64}..{iv_b64}.{ct_b64}.{tag_b64}"))
}

/// Decrypt a JWE compact serialization using `dir` algorithm (direct symmetric key) with A256GCM.
///
/// The key must be exactly 32 bytes (for A256GCM).
/// Returns the decrypted plaintext as a UTF-8 string.
pub fn decrypt_jwe_dir(jwe: &str, symmetric_key: &[u8]) -> Result<String, OidcError> {
    if symmetric_key.len() != 32 {
        return Err(OidcError::InvalidInput(
            "JWE dir key must be 32 bytes".into(),
        ));
    }

    let parts: Vec<&str> = jwe.split('.').collect();
    if parts.len() != 5 {
        return Err(OidcError::InvalidInput(
            "JWE compact serialization must have 5 parts".into(),
        ));
    }

    // Decode and verify header
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE header base64: {e}")))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE header JSON: {e}")))?;

    if header["alg"] != "dir" {
        return Err(OidcError::InvalidInput(format!(
            "JWE alg mismatch: expected 'dir', got '{}'",
            header["alg"]
        )));
    }
    if header["enc"] != "A256GCM" {
        return Err(OidcError::InvalidInput(format!(
            "JWE enc mismatch: expected 'A256GCM', got '{}'",
            header["enc"]
        )));
    }

    // For dir, encrypted_key (part 1) must be empty
    if !parts[1].is_empty() {
        return Err(OidcError::InvalidInput(
            "JWE dir algorithm requires empty encrypted_key".into(),
        ));
    }

    // Decode IV (nonce)
    let iv_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE IV base64: {e}")))?;
    let iv_array: [u8; 12] = iv_bytes.as_slice().try_into().map_err(|_| {
        OidcError::InvalidInput(format!("JWE IV must be 12 bytes, got {}", iv_bytes.len()))
    })?;

    // Decode ciphertext
    let ct_bytes = URL_SAFE_NO_PAD
        .decode(parts[3])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE ciphertext base64: {e}")))?;

    // Decode auth tag
    let tag_bytes = URL_SAFE_NO_PAD
        .decode(parts[4])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE auth tag base64: {e}")))?;
    if tag_bytes.len() != 16 {
        return Err(OidcError::InvalidInput(format!(
            "JWE auth tag must be 16 bytes, got {}",
            tag_bytes.len()
        )));
    }

    // Reconstruct ciphertext + tag for AES-GCM decryption
    let mut ciphertext_with_tag = Vec::with_capacity(ct_bytes.len() + tag_bytes.len());
    ciphertext_with_tag.extend_from_slice(&ct_bytes);
    ciphertext_with_tag.extend_from_slice(&tag_bytes);

    // Decrypt authenticating RFC 7516 §5.1 AAD = ASCII(base64url(protected_header))
    let cipher = Aes256Gcm::new_from_slice(symmetric_key)
        .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;
    let nonce = Nonce::from(iv_array);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext_with_tag.as_ref(),
                aad: parts[0].as_bytes(),
            },
        )
        .map_err(|e| OidcError::Internal(format!("AES-GCM decrypt error: {e}")))?;

    String::from_utf8(plaintext)
        .map_err(|e| OidcError::Internal(format!("Decrypted payload is not valid UTF-8: {e}")))
}

/// Encrypt a payload using JWE with RSA-OAEP-256 key wrapping and A256GCM content encryption.
///
/// The RSA public key must be in PEM format.
pub fn encrypt_jwe_rsa_oaep_256(
    payload: &str,
    rsa_public_key_pem: &str,
) -> Result<String, OidcError> {
    let header = json!({
        "alg": "RSA-OAEP-256",
        "enc": "A256GCM",
        "typ": "JWT"
    });
    let header_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).map_err(|e| OidcError::Internal(e.to_string()))?);

    // Generate random CEK (content encryption key) — 32 bytes for A256GCM
    let cek = Zeroizing::new(rand::random::<[u8; 32]>());

    // Encrypt CEK with RSA-OAEP-256
    let public_key = PublicKey::from_public_key_pem(rsa_public_key_pem)
        .map_err(|e| OidcError::InvalidInput(format!("Invalid RSA public key PEM: {e}")))?;
    let mut rng = rand::rng();
    let encrypted_cek = public_key
        .encrypt(&mut rng, Oaep::<Sha256>::new(), &*cek)
        .map_err(|e| OidcError::Internal(format!("RSA encryption error: {e}")))?;
    let encrypted_key_b64 = URL_SAFE_NO_PAD.encode(&encrypted_cek);

    // Generate random IV
    let iv: [u8; 12] = rand::random();
    let iv_b64 = URL_SAFE_NO_PAD.encode(iv);

    // Encrypt payload with AES-256-GCM using CEK and RFC 7516 §5.1 AAD
    let cipher = Aes256Gcm::new_from_slice(&*cek)
        .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;
    let nonce = Nonce::from(iv);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: payload.as_bytes(),
                aad: header_b64.as_bytes(),
            },
        )
        .map_err(|e| OidcError::Internal(format!("AES-GCM encrypt error: {e}")))?;

    let (ct, tag) = ciphertext.split_at(ciphertext.len() - 16);
    let ct_b64 = URL_SAFE_NO_PAD.encode(ct);
    let tag_b64 = URL_SAFE_NO_PAD.encode(tag);

    Ok(format!(
        "{header_b64}.{encrypted_key_b64}.{iv_b64}.{ct_b64}.{tag_b64}"
    ))
}

/// Decrypt a JWE compact serialization using RSA-OAEP-256 key wrapping with A256GCM content encryption.
///
/// The RSA private key must be in PEM format.
/// Returns the decrypted plaintext as a UTF-8 string.
pub fn decrypt_jwe_rsa_oaep_256(jwe: &str, rsa_private_key_pem: &str) -> Result<String, OidcError> {
    let parts: Vec<&str> = jwe.split('.').collect();
    if parts.len() != 5 {
        return Err(OidcError::InvalidInput(
            "JWE compact serialization must have 5 parts".into(),
        ));
    }

    // Decode and verify header
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE header base64: {e}")))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE header JSON: {e}")))?;

    if header["alg"] != "RSA-OAEP-256" {
        return Err(OidcError::InvalidInput(format!(
            "JWE alg mismatch: expected 'RSA-OAEP-256', got '{}'",
            header["alg"]
        )));
    }
    if header["enc"] != "A256GCM" {
        return Err(OidcError::InvalidInput(format!(
            "JWE enc mismatch: expected 'A256GCM', got '{}'",
            header["enc"]
        )));
    }

    // Decode encrypted CEK
    let encrypted_cek = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE encrypted key base64: {e}")))?;

    // Decrypt CEK using RSA-OAEP-256
    let private_key = PrivateKey::from_pkcs8_pem(rsa_private_key_pem)
        .map_err(|e| OidcError::InvalidInput(format!("Invalid RSA private key PEM: {e}")))?;
    let cek = Zeroizing::new(
        private_key
            .decrypt(Oaep::<Sha256>::new(), &encrypted_cek)
            .map_err(|e| OidcError::Internal(format!("RSA-OAEP-256 decryption error: {e}")))?,
    );

    // Decode IV (nonce)
    let iv_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE IV base64: {e}")))?;
    let iv_array: [u8; 12] = iv_bytes.as_slice().try_into().map_err(|_| {
        OidcError::InvalidInput(format!("JWE IV must be 12 bytes, got {}", iv_bytes.len()))
    })?;

    // Decode ciphertext
    let ct_bytes = URL_SAFE_NO_PAD
        .decode(parts[3])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE ciphertext base64: {e}")))?;

    // Decode auth tag
    let tag_bytes = URL_SAFE_NO_PAD
        .decode(parts[4])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE auth tag base64: {e}")))?;
    if tag_bytes.len() != 16 {
        return Err(OidcError::InvalidInput(format!(
            "JWE auth tag must be 16 bytes, got {}",
            tag_bytes.len()
        )));
    }

    // Reconstruct ciphertext + tag for AES-GCM decryption
    let mut ciphertext_with_tag = Vec::with_capacity(ct_bytes.len() + tag_bytes.len());
    ciphertext_with_tag.extend_from_slice(&ct_bytes);
    ciphertext_with_tag.extend_from_slice(&tag_bytes);

    // Decrypt with AES-256-GCM using the CEK and RFC 7516 §5.1 AAD
    let cipher = Aes256Gcm::new_from_slice(&cek[..])
        .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;
    let nonce = Nonce::from(iv_array);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext_with_tag.as_ref(),
                aad: parts[0].as_bytes(),
            },
        )
        .map_err(|e| OidcError::Internal(format!("AES-GCM decrypt error: {e}")))?;

    String::from_utf8(plaintext)
        .map_err(|e| OidcError::Internal(format!("Decrypted payload is not valid UTF-8: {e}")))
}

/// Generate an ML-KEM-768 keypair encoded as `(private_pkcs8_pem, public_spki_pem)`.
pub fn generate_ml_kem_768_keypair_pem() -> Result<(String, String), OidcError> {
    use ml_kem::{DecapsulationKey, MlKem768, Seed};
    use pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    let mut seed_bytes = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut *seed_bytes)
        .map_err(|e| OidcError::Internal(format!("getrandom failed: {e}")))?;
    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed_bytes));
    let ek = dk.encapsulation_key();

    let priv_pem = dk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| OidcError::Internal(format!("ML-KEM-768 private PEM encode failed: {e}")))?
        .to_string();
    let pub_pem = ek
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| OidcError::Internal(format!("ML-KEM-768 public PEM encode failed: {e}")))?;
    Ok((priv_pem, pub_pem))
}

/// Encrypt a payload using compact JWE with `ML-KEM-768` (FIPS 203) key encapsulation
/// and `A256GCM` content encryption.
///
/// The recipient public key must be an ML-KEM-768 SPKI PEM.
/// The 32-byte CEK is derived via HKDF-SHA256 from the ML-KEM shared secret bound
/// to the base64url protected header, and the protected header is authenticated as
/// AES-256-GCM AAD per RFC 7516 §5.1.
pub fn encrypt_jwe_ml_kem_768(
    payload: &str,
    ml_kem_public_key_pem: &str,
) -> Result<String, OidcError> {
    use ml_kem::{B32, EncapsulationKey, MlKem768};
    use pkcs8::DecodePublicKey;

    let ek = EncapsulationKey::<MlKem768>::from_public_key_pem(ml_kem_public_key_pem)
        .map_err(|e| OidcError::InvalidInput(format!("Invalid ML-KEM-768 public key PEM: {e}")))?;

    let header = json!({
        "alg": "ML-KEM-768",
        "enc": "A256GCM",
        "typ": "JWT"
    });
    let header_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).map_err(|e| OidcError::Internal(e.to_string()))?);

    let mut m_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *m_bytes)
        .map_err(|e| OidcError::Internal(format!("getrandom failed: {e}")))?;
    let (kem_ct, shared_secret) = ek.encapsulate_deterministic(&B32::from(*m_bytes));
    let enc_key_b64 = URL_SAFE_NO_PAD.encode(kem_ct.as_slice());

    let cek = Zeroizing::new(crate::utils::hkdf_sha256_32(
        b"oidc-hub:jwe:ML-KEM-768:A256GCM",
        shared_secret.as_slice(),
        header_b64.as_bytes(),
    ));

    let mut iv = [0u8; 12];
    getrandom::fill(&mut iv).map_err(|e| OidcError::Internal(format!("getrandom failed: {e}")))?;
    let iv_b64 = URL_SAFE_NO_PAD.encode(iv);

    let cipher = Aes256Gcm::new_from_slice(&*cek)
        .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;
    let nonce = Nonce::from(iv);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: payload.as_bytes(),
                aad: header_b64.as_bytes(),
            },
        )
        .map_err(|e| OidcError::Internal(format!("AES-GCM encrypt error: {e}")))?;

    let (ct, tag) = ciphertext.split_at(ciphertext.len() - 16);
    let ct_b64 = URL_SAFE_NO_PAD.encode(ct);
    let tag_b64 = URL_SAFE_NO_PAD.encode(tag);

    Ok(format!(
        "{header_b64}.{enc_key_b64}.{iv_b64}.{ct_b64}.{tag_b64}"
    ))
}

/// Decrypt a compact JWE produced by [`encrypt_jwe_ml_kem_768`].
///
/// The private key must be an ML-KEM-768 PKCS#8 PEM.
pub fn decrypt_jwe_ml_kem_768(
    jwe: &str,
    ml_kem_private_key_pem: &str,
) -> Result<String, OidcError> {
    use ml_kem::{Ciphertext, Decapsulate, DecapsulationKey, MlKem768};
    use pkcs8::DecodePrivateKey;

    let parts: Vec<&str> = jwe.split('.').collect();
    if parts.len() != 5 {
        return Err(OidcError::InvalidInput(
            "JWE compact serialization must have 5 parts".into(),
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE header base64: {e}")))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE header JSON: {e}")))?;

    if header["alg"] != "ML-KEM-768" {
        return Err(OidcError::InvalidInput(format!(
            "JWE alg mismatch: expected 'ML-KEM-768', got '{}'",
            header["alg"]
        )));
    }
    if header["enc"] != "A256GCM" {
        return Err(OidcError::InvalidInput(format!(
            "JWE enc mismatch: expected 'A256GCM', got '{}'",
            header["enc"]
        )));
    }

    let kem_ct_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE encrypted key base64: {e}")))?;
    let kem_ct: Ciphertext<MlKem768> = kem_ct_bytes
        .as_slice()
        .try_into()
        .map_err(|_| OidcError::InvalidInput("Invalid ML-KEM-768 ciphertext length".into()))?;

    let dk = DecapsulationKey::<MlKem768>::from_pkcs8_pem(ml_kem_private_key_pem)
        .map_err(|e| OidcError::InvalidInput(format!("Invalid ML-KEM-768 private key PEM: {e}")))?;
    let shared_secret = dk.decapsulate(&kem_ct);
    let cek = Zeroizing::new(crate::utils::hkdf_sha256_32(
        b"oidc-hub:jwe:ML-KEM-768:A256GCM",
        shared_secret.as_slice(),
        parts[0].as_bytes(),
    ));

    let iv_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE IV base64: {e}")))?;
    let iv_array: [u8; 12] = iv_bytes.as_slice().try_into().map_err(|_| {
        OidcError::InvalidInput(format!("JWE IV must be 12 bytes, got {}", iv_bytes.len()))
    })?;

    let ct_bytes = URL_SAFE_NO_PAD
        .decode(parts[3])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE ciphertext base64: {e}")))?;
    let tag_bytes = URL_SAFE_NO_PAD
        .decode(parts[4])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE auth tag base64: {e}")))?;
    if tag_bytes.len() != 16 {
        return Err(OidcError::InvalidInput(format!(
            "JWE auth tag must be 16 bytes, got {}",
            tag_bytes.len()
        )));
    }

    let mut ciphertext_with_tag = Vec::with_capacity(ct_bytes.len() + tag_bytes.len());
    ciphertext_with_tag.extend_from_slice(&ct_bytes);
    ciphertext_with_tag.extend_from_slice(&tag_bytes);

    let cipher = Aes256Gcm::new_from_slice(&*cek)
        .map_err(|e| OidcError::Internal(format!("AES key error: {e}")))?;
    let nonce = Nonce::from(iv_array);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext_with_tag.as_ref(),
                aad: parts[0].as_bytes(),
            },
        )
        .map_err(|e| OidcError::Internal(format!("AES-GCM decrypt error: {e}")))?;

    String::from_utf8(plaintext)
        .map_err(|e| OidcError::Internal(format!("Decrypted payload is not valid UTF-8: {e}")))
}

/// Decrypt a JWE compact serialization by inspecting the header and dispatching
/// to the appropriate decryption function.
///
/// Provide `symmetric_key` for `dir` algorithm, or `rsa_private_key_pem` for `RSA-OAEP-256`.
/// Returns an error if the required key material is not provided for the detected algorithm.
pub fn decrypt_jwe(
    jwe: &str,
    symmetric_key: Option<&[u8]>,
    rsa_private_key_pem: Option<&str>,
) -> Result<String, OidcError> {
    let parts: Vec<&str> = jwe.split('.').collect();
    if parts.len() != 5 {
        return Err(OidcError::InvalidInput(
            "JWE compact serialization must have 5 parts".into(),
        ));
    }

    // Decode header to determine algorithm
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE header base64: {e}")))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| OidcError::InvalidInput(format!("Invalid JWE header JSON: {e}")))?;

    let alg = header["alg"]
        .as_str()
        .ok_or_else(|| OidcError::InvalidInput("JWE header missing 'alg' field".into()))?;

    match alg {
        "dir" => {
            let key = symmetric_key.ok_or_else(|| {
                OidcError::InvalidInput("JWE dir algorithm requires a symmetric key".into())
            })?;
            decrypt_jwe_dir(jwe, key)
        }
        "ML-KEM-768" => {
            let pem = rsa_private_key_pem.ok_or_else(|| {
                OidcError::InvalidInput(
                    "JWE ML-KEM-768 algorithm requires an ML-KEM-768 private key PEM".into(),
                )
            })?;
            decrypt_jwe_ml_kem_768(jwe, pem)
        }
        "RSA-OAEP-256" => {
            let pem = rsa_private_key_pem.ok_or_else(|| {
                OidcError::InvalidInput(
                    "JWE RSA-OAEP-256 algorithm requires an RSA private key PEM".into(),
                )
            })?;
            decrypt_jwe_rsa_oaep_256(jwe, pem)
        }
        _ => Err(OidcError::InvalidInput(format!(
            "Unsupported JWE alg: {alg}. Supported: dir, ML-KEM-768, RSA-OAEP-256"
        ))),
    }
}

/// Encrypt a JWT payload using the client's configured encryption settings.
///
/// Returns `Ok(None)` if the client doesn't have encryption configured (meaning the
/// payload should be returned as a regular signed JWT, not encrypted).
/// Returns `Ok(Some(jwe_string))` if encryption was applied.
pub fn encrypt_id_token_if_configured(
    signed_id_token: &str,
    enc_alg: Option<&str>,
    enc_enc: Option<&str>,
    enc_key: Option<&[u8]>,
    enc_key_pem: Option<&str>,
) -> Result<Option<String>, OidcError> {
    let alg = match enc_alg {
        Some(a) => a,
        None => return Ok(None),
    };

    // Verify enc is A256GCM (only supported content encryption)
    if let Some(enc) = enc_enc
        && enc != "A256GCM"
    {
        return Err(OidcError::InvalidInput(format!(
            "Unsupported JWE enc: {enc}. Only A256GCM is supported."
        )));
    }

    match alg {
        "dir" => {
            let key = enc_key.ok_or_else(|| {
                OidcError::InvalidInput("JWE dir requires a symmetric key".into())
            })?;
            Ok(Some(encrypt_jwe_dir(signed_id_token, key)?))
        }
        "ML-KEM-768" => {
            let pem = enc_key_pem.ok_or_else(|| {
                OidcError::InvalidInput(
                    "JWE ML-KEM-768 requires an ML-KEM-768 public key PEM".into(),
                )
            })?;
            Ok(Some(encrypt_jwe_ml_kem_768(signed_id_token, pem)?))
        }
        "RSA-OAEP-256" => {
            let pem = enc_key_pem.ok_or_else(|| {
                OidcError::InvalidInput("JWE RSA-OAEP-256 requires an RSA public key PEM".into())
            })?;
            Ok(Some(encrypt_jwe_rsa_oaep_256(signed_id_token, pem)?))
        }
        _ => Err(OidcError::InvalidInput(format!(
            "Unsupported JWE alg: {alg}. Supported: dir, ML-KEM-768, RSA-OAEP-256"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generate an RSA-2048 key pair for testing.
    fn generate_rsa_keypair() -> (PrivateKey, String, String) {
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let public_key = private_key.to_public_key();

        let private_pem =
            rsa::pkcs8::EncodePrivateKey::to_pkcs8_pem(&private_key, rsa::pkcs8::LineEnding::LF)
                .unwrap()
                .to_string();
        let public_pem =
            rsa::pkcs8::EncodePublicKey::to_public_key_pem(&public_key, rsa::pkcs8::LineEnding::LF)
                .unwrap();

        (private_key, private_pem, public_pem)
    }

    // ---- Encryption-only tests (existing) ----

    #[test]
    fn test_encrypt_jwe_dir_round_trip_format() {
        let key: [u8; 32] = rand::random();
        let jwe = encrypt_jwe_dir("hello world", &key).unwrap();

        let parts: Vec<&str> = jwe.split('.').collect();
        assert_eq!(
            parts.len(),
            5,
            "JWE compact serialization must have 5 parts"
        );
        assert!(!parts[0].is_empty(), "header must not be empty");
        assert!(parts[1].is_empty(), "encrypted_key must be empty for dir");
        assert!(!parts[2].is_empty(), "iv must not be empty");
        assert!(!parts[3].is_empty(), "ciphertext must not be empty");
        assert!(!parts[4].is_empty(), "tag must not be empty");
    }

    #[test]
    fn test_encrypt_jwe_dir_rejects_wrong_key_length() {
        let short_key = [0u8; 16];
        let result = encrypt_jwe_dir("test", &short_key);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("32 bytes")));
    }

    #[test]
    fn test_encrypt_jwe_dir_header_contains_alg_dir() {
        let key: [u8; 32] = rand::random();
        let jwe = encrypt_jwe_dir("payload", &key).unwrap();
        let header_b64 = jwe.split('.').next().unwrap();
        let header_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
        assert_eq!(header_json["alg"], "dir");
        assert_eq!(header_json["enc"], "A256GCM");
        assert_eq!(header_json["typ"], "JWT");
    }

    #[test]
    fn test_encrypt_id_token_if_configured_returns_none_when_no_alg() {
        let result = encrypt_id_token_if_configured("token", None, None, None, None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_encrypt_id_token_if_configured_unsupported_enc() {
        let key: [u8; 32] = rand::random();
        let result = encrypt_id_token_if_configured(
            "token",
            Some("dir"),
            Some("A128CBC-HS256"),
            Some(&key),
            None,
        );
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("Unsupported JWE enc")));
    }

    #[test]
    fn test_encrypt_id_token_if_configured_unsupported_alg() {
        let result = encrypt_id_token_if_configured("token", Some("RSA1_5"), None, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("Unsupported JWE alg")));
    }

    #[test]
    fn test_encrypt_id_token_if_configured_dir_missing_key() {
        let result = encrypt_id_token_if_configured("token", Some("dir"), None, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("symmetric key")));
    }

    #[test]
    fn test_encrypt_id_token_if_configured_rsa_missing_pem() {
        let result =
            encrypt_id_token_if_configured("token", Some("RSA-OAEP-256"), None, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("RSA public key PEM")));
    }

    #[test]
    fn test_encrypt_jwe_dir_different_keys_produce_different_ciphertexts() {
        let key1: [u8; 32] = rand::random();
        let key2: [u8; 32] = rand::random();
        let jwe1 = encrypt_jwe_dir("same payload", &key1).unwrap();
        let jwe2 = encrypt_jwe_dir("same payload", &key2).unwrap();
        assert_ne!(jwe1, jwe2);
    }

    #[test]
    fn test_encrypt_jwe_dir_same_key_different_ivs() {
        let key: [u8; 32] = rand::random();
        let jwe1 = encrypt_jwe_dir("same payload", &key).unwrap();
        let jwe2 = encrypt_jwe_dir("same payload", &key).unwrap();
        assert_ne!(jwe1, jwe2);
    }

    // ---- Decryption round-trip tests ----

    #[test]
    fn test_decrypt_jwe_dir_round_trip() {
        let key: [u8; 32] = rand::random();
        let payload = "hello world";
        let jwe = encrypt_jwe_dir(payload, &key).unwrap();
        let decrypted = decrypt_jwe_dir(&jwe, &key).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_decrypt_jwe_dir_round_trip_empty_payload() {
        let key: [u8; 32] = rand::random();
        let payload = "";
        let jwe = encrypt_jwe_dir(payload, &key).unwrap();
        let decrypted = decrypt_jwe_dir(&jwe, &key).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_decrypt_jwe_dir_round_trip_json_payload() {
        let key: [u8; 32] = rand::random();
        let payload = r#"{"sub":"1234567890","name":"John Doe","iat":1516239022}"#;
        let jwe = encrypt_jwe_dir(payload, &key).unwrap();
        let decrypted = decrypt_jwe_dir(&jwe, &key).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_decrypt_jwe_dir_wrong_key_fails() {
        let key1: [u8; 32] = rand::random();
        let key2: [u8; 32] = rand::random();
        let jwe = encrypt_jwe_dir("secret data", &key1).unwrap();
        let result = decrypt_jwe_dir(&jwe, &key2);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_jwe_dir_rejects_wrong_key_length() {
        let short_key = [0u8; 16];
        let result = decrypt_jwe_dir("a.b.c.d.e", &short_key);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("32 bytes")));
    }

    #[test]
    fn test_decrypt_jwe_dir_rejects_malformed_jwe() {
        let key: [u8; 32] = rand::random();
        let result = decrypt_jwe_dir("not.enough.parts", &key);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_jwe_dir_rejects_wrong_alg() {
        let key: [u8; 32] = rand::random();
        // Encrypt with dir, then tamper the header to say RSA-OAEP-256
        let jwe = encrypt_jwe_dir("test", &key).unwrap();
        let parts: Vec<&str> = jwe.split('.').collect();
        let fake_header = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({"alg": "RSA-OAEP-256", "enc": "A256GCM"})).unwrap());
        let tampered_jwe = format!(
            "{}.{}.{}.{}.{}",
            fake_header, parts[1], parts[2], parts[3], parts[4]
        );
        let result = decrypt_jwe_dir(&tampered_jwe, &key);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("alg mismatch")));
    }

    #[test]
    fn test_decrypt_jwe_rsa_oaep_256_round_trip() {
        let (_priv_key, private_pem, public_pem) = generate_rsa_keypair();
        let payload = "hello RSA world";
        let jwe = encrypt_jwe_rsa_oaep_256(payload, &public_pem).unwrap();
        let decrypted = decrypt_jwe_rsa_oaep_256(&jwe, &private_pem).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_decrypt_jwe_rsa_oaep_256_round_trip_empty_payload() {
        let (_priv_key, private_pem, public_pem) = generate_rsa_keypair();
        let payload = "";
        let jwe = encrypt_jwe_rsa_oaep_256(payload, &public_pem).unwrap();
        let decrypted = decrypt_jwe_rsa_oaep_256(&jwe, &private_pem).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_decrypt_jwe_rsa_oaep_256_round_trip_json_payload() {
        let (_priv_key, private_pem, public_pem) = generate_rsa_keypair();
        let payload = r#"{"sub":"1234567890","name":"Jane Doe","iat":1516239022}"#;
        let jwe = encrypt_jwe_rsa_oaep_256(payload, &public_pem).unwrap();
        let decrypted = decrypt_jwe_rsa_oaep_256(&jwe, &private_pem).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_decrypt_jwe_rsa_oaep_256_wrong_key_fails() {
        let mut rng = rand::rng();
        let private_key_1 = PrivateKey::new(&mut rng, 2048).unwrap();
        let private_key_2 = PrivateKey::new(&mut rng, 2048).unwrap();
        let public_pem_1 = rsa::pkcs8::EncodePublicKey::to_public_key_pem(
            &private_key_1.to_public_key(),
            rsa::pkcs8::LineEnding::LF,
        )
        .unwrap();
        let private_pem_2 =
            rsa::pkcs8::EncodePrivateKey::to_pkcs8_pem(&private_key_2, rsa::pkcs8::LineEnding::LF)
                .unwrap();

        let jwe = encrypt_jwe_rsa_oaep_256("secret", &public_pem_1).unwrap();
        let result = decrypt_jwe_rsa_oaep_256(&jwe, &private_pem_2);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_jwe_rsa_oaep_256_rejects_malformed_jwe() {
        let (_priv_key, private_pem, _public_pem) = generate_rsa_keypair();
        let result = decrypt_jwe_rsa_oaep_256("not.enough.parts", &private_pem);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_jwe_rsa_oaep_256_rejects_wrong_alg() {
        let (_priv_key, private_pem, public_pem) = generate_rsa_keypair();
        let jwe = encrypt_jwe_rsa_oaep_256("test", &public_pem).unwrap();
        let parts: Vec<&str> = jwe.split('.').collect();
        let fake_header = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({"alg": "dir", "enc": "A256GCM"})).unwrap());
        let tampered_jwe = format!(
            "{}.{}.{}.{}.{}",
            fake_header, parts[1], parts[2], parts[3], parts[4]
        );
        let result = decrypt_jwe_rsa_oaep_256(&tampered_jwe, &private_pem);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("alg mismatch")));
    }

    // ---- Orchestrator (decrypt_jwe) tests ----

    #[test]
    fn test_decrypt_jwe_dispatches_dir() {
        let key: [u8; 32] = rand::random();
        let payload = "dispatch test dir";
        let jwe = encrypt_jwe_dir(payload, &key).unwrap();
        let decrypted = decrypt_jwe(&jwe, Some(&key), None).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_decrypt_jwe_dispatches_rsa_oaep_256() {
        let (_priv_key, private_pem, public_pem) = generate_rsa_keypair();
        let payload = "dispatch test rsa";
        let jwe = encrypt_jwe_rsa_oaep_256(payload, &public_pem).unwrap();
        let decrypted = decrypt_jwe(&jwe, None, Some(&private_pem)).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_decrypt_jwe_dir_missing_key() {
        let key: [u8; 32] = rand::random();
        let jwe = encrypt_jwe_dir("test", &key).unwrap();
        let result = decrypt_jwe(&jwe, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("symmetric key")));
    }

    #[test]
    fn test_decrypt_jwe_rsa_missing_pem() {
        let (_priv_key, _private_pem, public_pem) = generate_rsa_keypair();
        let jwe = encrypt_jwe_rsa_oaep_256("test", &public_pem).unwrap();
        let result = decrypt_jwe(&jwe, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("RSA private key PEM")));
    }

    #[test]
    fn test_decrypt_jwe_unsupported_alg() {
        let fake_header = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({"alg": "RSA1_5", "enc": "A256GCM"})).unwrap());
        let fake_jwe = format!("{fake_header}.key.iv.ct.tag");
        let result = decrypt_jwe(&fake_jwe, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("Unsupported JWE alg")));
    }

    #[test]
    fn test_decrypt_jwe_malformed() {
        let result = decrypt_jwe("not.enough.parts", None, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_jwe_ml_kem_768_roundtrip_and_tamper_resistance() {
        let (priv_pem, pub_pem) = generate_ml_kem_768_keypair_pem().unwrap();
        let (other_priv_pem, _) = generate_ml_kem_768_keypair_pem().unwrap();
        let payload = "eyJhbGciOiJNTC1EU0EtNjUifQ.eyJzdWIiOiJ1c2VyLTEifQ.sig";

        let jwe = encrypt_jwe_ml_kem_768(payload, &pub_pem).unwrap();
        let parts: Vec<&str> = jwe.split('.').collect();
        assert_eq!(parts.len(), 5);

        let decrypted = decrypt_jwe_ml_kem_768(&jwe, &priv_pem).unwrap();
        assert_eq!(decrypted, payload);

        // Unified dispatch works too
        let via_dispatch = encrypt_id_token_if_configured(
            payload,
            Some("ML-KEM-768"),
            Some("A256GCM"),
            None,
            Some(&pub_pem),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            decrypt_jwe(&via_dispatch, None, Some(&priv_pem)).unwrap(),
            payload
        );

        // Wrong ML-KEM private key must fail AEAD authentication (implicit rejection -> wrong shared secret)
        assert!(decrypt_jwe_ml_kem_768(&jwe, &other_priv_pem).is_err());

        // Tampered header must fail AAD check
        let tampered_header =
            URL_SAFE_NO_PAD.encode(r#"{"alg":"ML-KEM-768","enc":"A256GCM","typ":"OTHER"}"#);
        let tampered = format!(
            "{tampered_header}.{}.{}.{}.{}",
            parts[1], parts[2], parts[3], parts[4]
        );
        assert!(decrypt_jwe_ml_kem_768(&tampered, &priv_pem).is_err());
    }

    #[test]
    fn test_jwe_dir_and_rsa_reject_tampered_protected_header_aad() {
        let key: [u8; 32] = rand::random();
        let dir_jwe = encrypt_jwe_dir("aad-protected-dir", &key).unwrap();
        let dir_parts: Vec<&str> = dir_jwe.split('.').collect();
        let tampered_dir_hdr =
            URL_SAFE_NO_PAD.encode(r#"{"alg":"dir","enc":"A256GCM","typ":"OTHER"}"#);
        let tampered_dir = format!(
            "{tampered_dir_hdr}.{}.{}.{}.{}",
            dir_parts[1], dir_parts[2], dir_parts[3], dir_parts[4]
        );
        assert!(
            decrypt_jwe_dir(&tampered_dir, &key).is_err(),
            "dir JWE must authenticate protected header via RFC 7516 AAD"
        );

        let (_priv_key, private_pem, public_pem) = generate_rsa_keypair();
        let rsa_jwe = encrypt_jwe_rsa_oaep_256("aad-protected-rsa", &public_pem).unwrap();
        let rsa_parts: Vec<&str> = rsa_jwe.split('.').collect();
        let tampered_rsa_hdr =
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RSA-OAEP-256","enc":"A256GCM","typ":"OTHER"}"#);
        let tampered_rsa = format!(
            "{tampered_rsa_hdr}.{}.{}.{}.{}",
            rsa_parts[1], rsa_parts[2], rsa_parts[3], rsa_parts[4]
        );
        assert!(
            decrypt_jwe_rsa_oaep_256(&tampered_rsa, &private_pem).is_err(),
            "RSA-OAEP-256 JWE must authenticate protected header via RFC 7516 AAD"
        );
    }
}
