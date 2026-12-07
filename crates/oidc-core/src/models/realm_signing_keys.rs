use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Cryptographic signing keys for a realm.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct RealmSigningKeys {
    pub realm_id: Uuid,
    #[serde(skip_serializing)]
    pub rsa_private_pem: String,
    pub rsa_kid: String,
    pub rsa_public_n: String,
    pub rsa_public_e: String,
    #[serde(skip_serializing)]
    pub ed25519_private_pem: String,
    pub ed25519_kid: String,
    pub ed25519_public_x: String,
    /// Optional FIPS 204 ML-DSA-65 private key (PKCS#8 PEM, encrypted at rest).
    #[serde(default, skip_serializing)]
    pub ml_dsa_65_private_pem: Option<String>,
    /// Optional ML-DSA-65 JWK key ID.
    #[serde(default)]
    pub ml_dsa_65_kid: Option<String>,
    /// Optional base64url-encoded raw FIPS 204 ML-DSA-65 public verifying key (`pub`).
    #[serde(default)]
    pub ml_dsa_65_public_key: Option<String>,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
}

impl std::fmt::Debug for RealmSigningKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmSigningKeys")
            .field("realm_id", &self.realm_id)
            .field("rsa_private_pem", &"<redacted>")
            .field("rsa_kid", &self.rsa_kid)
            .field("rsa_public_n", &self.rsa_public_n)
            .field("rsa_public_e", &self.rsa_public_e)
            .field("ed25519_private_pem", &"<redacted>")
            .field("ed25519_kid", &self.ed25519_kid)
            .field("ed25519_public_x", &self.ed25519_public_x)
            .field(
                "ml_dsa_65_private_pem",
                &self.ml_dsa_65_private_pem.as_ref().map(|_| "<redacted>"),
            )
            .field("ml_dsa_65_kid", &self.ml_dsa_65_kid)
            .field("ml_dsa_65_public_key", &self.ml_dsa_65_public_key)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}
