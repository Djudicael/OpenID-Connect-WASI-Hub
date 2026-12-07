use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A signing key for JWT token issuance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SigningKey {
    /// Unique identifier.
    pub id: Uuid,
    /// The realm this key belongs to.
    pub realm_id: Uuid,
    /// Key ID for JWKS.
    pub kid: String,
    /// Algorithm (RS256 or EdDSA).
    pub algorithm: Algorithm,
    /// Public key in PEM format.
    pub public_key_pem: String,
    /// AES-256-GCM encrypted private key PEM; None for HSM-backed keys.
    pub private_key_pem_encrypted: Option<String>,
    /// Whether this key is currently active for signing.
    pub active: bool,
    /// When the key was created.
    pub created_at: jiff::Timestamp,
    /// Optional expiration timestamp.
    pub expires_at: Option<jiff::Timestamp>,
    /// When the key was retired (no longer used for signing new tokens).
    pub retired_at: Option<jiff::Timestamp>,
}

/// Supported signing algorithms.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Algorithm {
    /// RS256 (RSA with SHA-256).
    #[serde(rename = "RS256")]
    Rs256,
    /// EdDSA (Ed25519).
    #[serde(rename = "EdDSA", alias = "EDDSA")]
    EdDSA,
    /// ML-DSA-65 (FIPS 204 post-quantum signature, opt-in).
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Algorithm::Rs256 => write!(f, "RS256"),
            Algorithm::EdDSA => write!(f, "EdDSA"),
            Algorithm::MlDsa65 => write!(f, "ML-DSA-65"),
        }
    }
}
