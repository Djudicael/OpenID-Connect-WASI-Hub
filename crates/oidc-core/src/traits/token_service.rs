//! Token service trait and related types.

use crate::errors::OidcError;
use async_trait::async_trait;

/// Claims to include in an ID token.
#[derive(Debug, Clone, Default)]
pub struct IdTokenExtraClaims {
    /// Additional top-level claims produced by assigned client-scope mappers.
    pub custom_claims: serde_json::Map<String, serde_json::Value>,
    /// Additional audiences produced by assigned client-scope mappers.
    pub additional_audiences: Vec<String>,
    /// `nonce` from the authorization request.
    pub nonce: Option<String>,
    /// `at_hash` — left-half hash of access token.
    pub at_hash: Option<String>,
    /// `c_hash` — left-half hash of authorization code.
    pub c_hash: Option<String>,
    /// `auth_time` — when the user authenticated (Unix seconds).
    pub auth_time: Option<i64>,
    /// `sid` — Session ID per OIDC Session Management §3.
    /// Included when the client supports front/back-channel logout.
    pub sid: Option<String>,
    /// User email.
    pub email: Option<String>,
    /// Whether email is verified.
    pub email_verified: Option<bool>,
    /// User display name.
    pub name: Option<String>,
    /// User given name.
    pub given_name: Option<String>,
    /// User family name.
    pub family_name: Option<String>,
    /// User middle name.
    pub middle_name: Option<String>,
    /// User nickname.
    pub nickname: Option<String>,
    /// User preferred username.
    pub preferred_username: Option<String>,
    /// User profile URL.
    pub profile: Option<String>,
    /// User picture URL.
    pub picture: Option<String>,
    /// User website URL.
    pub website: Option<String>,
    /// User gender.
    pub gender: Option<String>,
    /// User birthdate (ISO-8601).
    pub birthdate: Option<String>,
    /// User zoneinfo (IANA TZ).
    pub zoneinfo: Option<String>,
    /// User locale.
    pub locale: Option<String>,
    /// User phone number.
    pub phone_number: Option<String>,
    /// Whether phone number is verified.
    pub phone_number_verified: Option<bool>,
    /// When the user record was last updated (Unix seconds).
    pub updated_at: Option<i64>,
    /// ACR (Authentication Context Class Reference) value.
    pub acr: Option<String>,
    /// AMR (Authentication Methods References) — list of methods used.
    pub amr: Option<Vec<String>>,
    /// Authorized party — the party to which the ID Token was issued.
    /// REQUIRED per OIDC Core §2 when `aud` contains multiple audiences.
    /// Set to `client_id` when resource indicators are present (RFC 8707).
    pub azp: Option<String>,
    /// Structured address claim (OIDC Core §5.1.1).
    /// Returned when the `address` scope is requested.
    pub address: Option<crate::models::AddressClaim>,
    /// User roles (RBAC). Included when the client has `roles` scope or always for ID tokens.
    pub roles: Option<Vec<String>>,
    /// Effective realm roles in Keycloak-compatible shape.
    pub realm_access: Option<serde_json::Value>,
    /// Effective client roles keyed by OAuth client identifier.
    pub resource_access: Option<serde_json::Value>,
    /// User groups. Included when the client has `groups` scope or always for ID tokens.
    pub groups: Option<Vec<String>>,
    /// Organizations selected by the granted `organization` scope.
    pub organization: Option<serde_json::Value>,
    /// RFC 8693 §4.1: Actor claim representing delegation chain (`{"sub": "...", "act": ...}`).
    pub act: Option<serde_json::Value>,
}

/// Optional claims to include in an access token.
#[derive(Debug, Clone, Default)]
pub struct AccessTokenExtraClaims {
    /// Additional top-level claims produced by assigned client-scope mappers.
    pub custom_claims: serde_json::Map<String, serde_json::Value>,
    /// Additional audiences produced by assigned client-scope mappers.
    pub additional_audiences: Vec<String>,
    /// Organizations selected by the granted `organization` scope.
    pub organization: Option<serde_json::Value>,
    /// Effective realm roles in Keycloak-compatible shape.
    pub realm_access: Option<serde_json::Value>,
    /// Effective client roles keyed by OAuth client identifier.
    pub resource_access: Option<serde_json::Value>,
    /// RFC 8705 §3: X.509 certificate SHA-256 thumbprint for `cnf["x5t#S256"]`.
    pub mtls_x5t_s256: Option<String>,
    /// RFC 8693 §4.1: Actor claim representing delegation chain (`{"sub": "...", "act": ...}`).
    pub act: Option<serde_json::Value>,
}

/// Build the `cnf` confirmation claim combining DPoP (`jkt`, RFC 9449) and/or
/// Mutual-TLS (`x5t#S256`, RFC 8705) sender constraints.
pub fn build_cnf_claim(
    dpop_jkt: Option<&str>,
    mtls_x5t_s256: Option<&str>,
) -> Option<serde_json::Value> {
    let mut map = serde_json::Map::new();
    if let Some(jkt) = dpop_jkt
        && !jkt.is_empty()
    {
        map.insert(
            "jkt".to_string(),
            serde_json::Value::String(jkt.to_string()),
        );
    }
    if let Some(thumbprint) = mtls_x5t_s256
        && !thumbprint.is_empty()
    {
        map.insert(
            "x5t#S256".to_string(),
            serde_json::Value::String(thumbprint.to_string()),
        );
    }
    if map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(map))
    }
}

/// Verified access token claims returned by the token service.
#[derive(Debug, Clone)]
pub struct VerifiedAccessToken {
    /// Subject (user or client identifier).
    pub sub: String,
    /// Audience — client_id and/or resource server URIs (RFC 8707).
    /// Stored as a JSON array internally; single-value case is `[client_id]`.
    pub aud: serde_json::Value,
    /// Issuer.
    pub iss: String,
    /// Expiration timestamp (seconds since epoch).
    pub exp: i64,
    /// Issued-at timestamp (seconds since epoch).
    pub iat: i64,
    /// Space-separated scope string.
    pub scope: String,
    /// Confirmation claim for sender-constrained tokens (RFC 9449 `jkt`, RFC 8705 `x5t#S256`).
    pub cnf: Option<serde_json::Value>,
    /// RFC 8693 §4.1: Actor claim representing delegation chain.
    pub act: Option<serde_json::Value>,
    /// RFC 9396 RAR authorization details granted to this token.
    pub authorization_details: Option<serde_json::Value>,
    /// Organizations selected when the token was issued.
    pub organization: Option<serde_json::Value>,
    /// Effective realm roles.
    pub realm_access: Option<serde_json::Value>,
    /// Effective client roles.
    pub resource_access: Option<serde_json::Value>,
    /// Additional claims carried by the access token.
    pub custom_claims: serde_json::Map<String, serde_json::Value>,
}

/// Abstract token issuance and verification service.
#[async_trait]
pub trait TokenService: Send + Sync {
    /// Issue an access token for the given subject and audience.
    /// When `dpop_jkt` is provided, the token is bound to the DPoP key
    /// via a `cnf` claim containing `{"jkt": "<thumbprint>"}` (RFC 9449).
    /// When `authorization_details` is provided, the RAR details are included
    /// as a top-level claim in the access token (RFC 9396).
    async fn issue_access_token(
        &self,
        subject: &str,
        audience: &str,
        scopes: &[String],
        dpop_jkt: Option<&str>,
        authorization_details: Option<&serde_json::Value>,
        resource: Option<&[String]>,
    ) -> Result<String, OidcError>;

    /// Issue an access token with optional application claims.
    async fn issue_access_token_with_extra(
        &self,
        subject: &str,
        audience: &str,
        scopes: &[String],
        dpop_jkt: Option<&str>,
        authorization_details: Option<&serde_json::Value>,
        resource: Option<&[String]>,
        _extra: Option<AccessTokenExtraClaims>,
    ) -> Result<String, OidcError> {
        self.issue_access_token(
            subject,
            audience,
            scopes,
            dpop_jkt,
            authorization_details,
            resource,
        )
        .await
    }

    /// Verify an access token and return the subject.
    async fn verify_access_token(&self, token: &str) -> Result<String, OidcError>;

    /// Verify an access token and return the full claims.
    async fn verify_access_token_with_claims(
        &self,
        token: &str,
    ) -> Result<VerifiedAccessToken, OidcError>;

    /// Issue an ID token.
    async fn issue_id_token(
        &self,
        subject: &str,
        audience: &str,
        extra: Option<IdTokenExtraClaims>,
    ) -> Result<String, OidcError>;

    /// Verify an ID token and return the subject.
    async fn verify_id_token(&self, token: &str) -> Result<String, OidcError>;
}
