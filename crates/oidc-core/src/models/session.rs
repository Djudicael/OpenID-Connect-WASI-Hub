use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An OAuth2 session / token issuance record.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Session {
    /// Unique identifier.
    pub id: Uuid,
    /// OIDC Session ID — stable identifier used in ID tokens (`sid` claim)
    /// and back-channel/front-channel logout tokens. Per Session Management §3,
    /// this is opaque to RPs and used for session state computation.
    pub sid: String,
    /// The user this session belongs to (None for client_credentials grant).
    pub user_id: Option<Uuid>,
    /// The realm.
    pub realm_id: Uuid,
    /// The client that requested the tokens.
    pub client_id: Uuid,
    /// The grant type used.
    pub grant_type: String,
    /// SHA-256 hash of the access token.
    #[serde(skip_serializing)]
    pub access_token_hash: String,
    /// SHA-256 hash of the refresh token (optional).
    #[serde(skip_serializing)]
    pub refresh_token_hash: Option<String>,
    /// JWT ID of the ID token.
    pub id_token_jti: Option<String>,
    /// Granted scopes.
    pub scope: Vec<String>,
    /// Whether the session has been revoked.
    pub revoked: bool,
    /// When the access token expires.
    pub expires_at: jiff::Timestamp,
    /// When the refresh token expires.
    pub refresh_expires_at: Option<jiff::Timestamp>,
    /// Whether this token family was issued for the `offline_access` scope.
    pub offline_session: bool,
    /// Absolute expiry shared by every token in an offline token family.
    pub offline_max_expires_at: Option<jiff::Timestamp>,
    /// When the session was created.
    pub created_at: jiff::Timestamp,
    /// When the end-user originally authenticated (preserved across refresh rotations).
    #[serde(default)]
    pub auth_time: Option<jiff::Timestamp>,
    /// When the session was last used.
    pub last_used_at: Option<jiff::Timestamp>,
    /// Token family ID for refresh token rotation.
    pub token_family_id: Option<Uuid>,
    /// Previous session ID in the rotation chain.
    pub previous_session_id: Option<Uuid>,
    /// When this session was created by rotation.
    pub rotated_at: Option<jiff::Timestamp>,
    /// When a rotated token was reused (theft detection).
    pub reused_at: Option<jiff::Timestamp>,
    /// Whether the entire token family has been revoked.
    pub family_revoked: bool,
    /// RFC 9396 RAR authorization_details granted during authorization.
    pub authorization_details: Option<serde_json::Value>,
    /// RFC 8707 Resource Indicators — target resource server URIs.
    pub resource: Vec<String>,
    /// Authentication Context Class Reference achieved for this session.
    pub acr: String,
    /// Authentication methods used to establish this session.
    pub amr: Vec<String>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("sid", &self.sid)
            .field("user_id", &self.user_id)
            .field("realm_id", &self.realm_id)
            .field("client_id", &self.client_id)
            .field("grant_type", &self.grant_type)
            .field("access_token_hash", &"<redacted>")
            .field("refresh_token_hash", &"<redacted>")
            .field("revoked", &self.revoked)
            .field("family_revoked", &self.family_revoked)
            .field("expires_at", &self.expires_at)
            .field("auth_time", &self.auth_time)
            .field("offline_session", &self.offline_session)
            .field("offline_max_expires_at", &self.offline_max_expires_at)
            .finish_non_exhaustive()
    }
}
