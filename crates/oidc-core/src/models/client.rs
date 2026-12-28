#![allow(clippy::items_after_test_module)]

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::OidcError;

/// An OAuth2/OIDC client registered within a realm.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Client {
    /// Unique identifier.
    pub id: Uuid,
    /// The realm this client belongs to.
    pub realm_id: Uuid,
    /// OAuth2 client_id (unique globally).
    pub client_id: String,
    /// Client type: confidential or public.
    pub client_type: ClientType,
    /// Argon2id hash of the client_secret (None for public clients).
    #[serde(skip_serializing)]
    pub client_secret_hash: Option<String>,
    /// Human-readable name.
    pub name: String,
    /// Registered redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Allowed OAuth2 scopes.
    pub allowed_scopes: Vec<String>,
    /// Allowed grant types.
    pub allowed_grant_types: Vec<String>,
    /// Whether PKCE is required.
    pub pkce_required: bool,
    /// Whether the client is enabled.
    pub enabled: bool,
    /// When the client was soft-deleted.
    #[serde(skip_serializing)]
    pub deleted_at: Option<jiff::Timestamp>,
    /// Token endpoint authentication method.
    pub token_endpoint_auth_method: String,
    /// URL for the client's JSON Web Key Set.
    pub jwks_uri: Option<String>,
    /// Client's JSON Web Key Set (inline).
    pub jwks: Option<serde_json::Value>,
    /// Registered request URIs (e.g. for request objects).
    pub request_uris: Vec<String>,
    /// Encrypted client secret for `client_secret_jwt` authentication.
    #[serde(skip_serializing)]
    pub client_secret_encrypted: Option<String>,
    /// Front-channel logout URI (Front-Channel Logout §6).
    /// The OP sends an iframe to this URI when the user logs out.
    pub frontchannel_logout_uri: Option<String>,
    /// Whether to include the `sid` claim in front-channel logout notifications.
    pub frontchannel_logout_session_required: bool,
    /// Back-channel logout URI (Back-Channel Logout §7).
    /// The OP sends a signed logout token to this URI via HTTP POST.
    pub backchannel_logout_uri: Option<String>,
    /// Whether to include the `sid` claim in back-channel logout tokens.
    pub backchannel_logout_session_required: bool,
    /// Registered post-logout redirect URIs (Session §5).
    pub post_logout_redirect_uris: Vec<String>,
    /// Subject identifier type: "public" (default) or "pairwise" (per-sector pseudonyms).
    pub subject_type: String,
    /// Sector identifier URI for pairwise subject identifiers (OIDC Core §8).
    /// When set, this is used instead of the redirect_uri host for sector identification.
    pub sector_identifier_uri: Option<String>,
    /// Supported response modes for this client (RFC 9101 JARM).
    pub response_modes: Vec<String>,
    /// JWE encryption algorithm for ID tokens. None = no encryption.
    /// Supported: "dir" (direct symmetric key), "RSA-OAEP-256" (RSA key wrapping)
    pub id_token_encrypted_response_alg: Option<String>,
    /// JWE content encryption algorithm for ID tokens. Default: "A256GCM"
    pub id_token_encrypted_response_enc: Option<String>,
    /// Symmetric key for JWE "dir" encryption, encrypted with the server's encryption key.
    /// At rest, the raw 32-byte key is encrypted (not hashed) because we need it for encryption.
    #[serde(skip_serializing)]
    pub id_token_encryption_key_encrypted: Option<String>,
    /// Client's RSA public key for JWE "RSA-OAEP-256" encryption (PEM format).
    /// Stored as-is (public information, no need to encrypt).
    pub id_token_encryption_key_pem: Option<String>,
    /// JWE encryption algorithm for request objects. None = no encryption.
    /// Supported: "dir" (direct symmetric key), "RSA-OAEP-256" (RSA key wrapping)
    pub request_object_encryption_alg: Option<String>,
    /// JWE content encryption algorithm for request objects. Default: "A256GCM"
    pub request_object_encryption_enc: Option<String>,
    /// Symmetric key for JWE "dir" encryption of request objects, encrypted with the server's encryption key.
    #[serde(skip_serializing)]
    pub request_object_encryption_key_encrypted: Option<String>,
    /// Client's RSA public key for JWE "RSA-OAEP-256" encryption of request objects (PEM format).
    pub request_object_encryption_key_pem: Option<String>,
    /// RFC 8705 §2.1.2: Expected certificate subject DN for `tls_client_auth`.
    #[serde(default)]
    pub tls_client_auth_subject_dn: Option<String>,
    /// RFC 8705 §2.1.2: Expected SAN dNSName for `tls_client_auth`.
    #[serde(default)]
    pub tls_client_auth_san_dns: Option<String>,
    /// RFC 8705 §2.1.2: Expected SAN uniformResourceIdentifier for `tls_client_auth`.
    #[serde(default)]
    pub tls_client_auth_san_uri: Option<String>,
    /// RFC 8705 §2.1.2: Expected SAN iPAddress for `tls_client_auth`.
    #[serde(default)]
    pub tls_client_auth_san_ip: Option<String>,
    /// RFC 8705 §2.1.2: Expected SAN rfc822Name (email) for `tls_client_auth`.
    #[serde(default)]
    pub tls_client_auth_san_email: Option<String>,
    /// RFC 8705 §3.4: Bind issued access tokens to the client's X.509 certificate (`cnf.x5t#S256`).
    #[serde(default)]
    pub tls_client_certificate_bound_access_tokens: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("id", &self.id)
            .field("realm_id", &self.realm_id)
            .field("client_id", &self.client_id)
            .field("client_type", &self.client_type)
            .field("client_secret_hash", &"<redacted>")
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("deleted_at", &"<redacted>")
            .field("client_secret_encrypted", &"<redacted>")
            .field("id_token_encryption_key_encrypted", &"<redacted>")
            .field("request_object_encryption_key_encrypted", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// The type of OAuth2 client.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    /// Can keep secrets (server-side app).
    Confidential,
    /// Cannot keep secrets (SPA, mobile).
    Public,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_client() -> Client {
        Client {
            id: Uuid::now_v7(),
            realm_id: Uuid::now_v7(),
            client_id: "my-app".into(),
            client_type: ClientType::Confidential,
            client_secret_hash: Some("$argon2id$...".into()),
            name: "My App".into(),
            redirect_uris: vec!["https://example.com/callback".into()],
            allowed_scopes: vec!["openid".into()],
            allowed_grant_types: vec!["authorization_code".into()],
            pkce_required: true,
            enabled: true,
            deleted_at: None,
            token_endpoint_auth_method: "client_secret_basic".into(),
            jwks_uri: None,
            jwks: None,
            request_uris: vec![],
            client_secret_encrypted: None,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            post_logout_redirect_uris: vec![],
            subject_type: "public".into(),
            sector_identifier_uri: None,
            response_modes: vec!["query".to_string(), "fragment".to_string()],
            id_token_encrypted_response_alg: None,
            id_token_encrypted_response_enc: None,
            id_token_encryption_key_encrypted: None,
            id_token_encryption_key_pem: None,
            request_object_encryption_alg: None,
            request_object_encryption_enc: None,
            request_object_encryption_key_encrypted: None,
            request_object_encryption_key_pem: None,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_ip: None,
            tls_client_auth_san_email: None,
            tls_client_certificate_bound_access_tokens: false,
        }
    }

    #[test]
    fn test_client_validate_valid() {
        let client = valid_client();
        assert!(client.validate().is_ok());
    }

    #[test]
    fn test_client_validate_empty_client_id() {
        let mut client = valid_client();
        client.client_id = "".into();
        let err = client.validate().unwrap_err();
        assert!(matches!(err, OidcError::InvalidInput(ref s) if s.contains("client_id")));
    }

    #[test]
    fn test_client_validate_empty_name() {
        // The current validate() only checks client_id and redirect_urIs,
        // so an empty name should still pass validation.
        let mut client = valid_client();
        client.name = "".into();
        // Name is not validated by validate(), so this should succeed
        assert!(client.validate().is_ok());
    }
}

impl Client {
    /// Validate the client fields.
    pub fn validate(&self) -> Result<(), OidcError> {
        if self.client_id.trim().is_empty() {
            return Err(OidcError::InvalidInput(
                "client_id must not be empty".into(),
            ));
        }
        for uri in &self.redirect_uris {
            if uri.parse::<url::Url>().is_err() {
                return Err(OidcError::InvalidInput(format!(
                    "Invalid redirect URI: {}",
                    uri
                )));
            }
        }
        // RFC 8705 §2.1.2: a client MUST NOT specify more than one tls_client_auth_* metadata field.
        let mtls_subject_count = [
            self.tls_client_auth_subject_dn.as_deref(),
            self.tls_client_auth_san_dns.as_deref(),
            self.tls_client_auth_san_uri.as_deref(),
            self.tls_client_auth_san_ip.as_deref(),
            self.tls_client_auth_san_email.as_deref(),
        ]
        .into_iter()
        .filter(|v| v.is_some_and(|s| !s.trim().is_empty()))
        .count();
        if mtls_subject_count > 1 {
            return Err(OidcError::InvalidInput(
                "at most one tls_client_auth_* subject identifier may be configured".into(),
            ));
        }
        if self.token_endpoint_auth_method == "tls_client_auth" && mtls_subject_count == 0 {
            return Err(OidcError::InvalidInput(
                "tls_client_auth requires exactly one tls_client_auth_* subject identifier".into(),
            ));
        }
        Ok(())
    }
}
