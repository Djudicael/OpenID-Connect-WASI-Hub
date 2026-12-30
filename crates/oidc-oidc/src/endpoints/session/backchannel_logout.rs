//! Back-Channel Logout (OIDC Back-Channel Logout §7).
//!
//! When a session is terminated, the OP sends a signed logout token via
//! HTTP POST to each RP's `backchannel_logout_uri`. The logout token is
//! a JWT with the following claims:
//!
//! - `iss`: The OP issuer URL (scoped to the client's realm)
//! - `sub`: The subject (pairwise if the client uses pairwise subjects, otherwise user ID)
//! - `aud`: The client_id of the RP
//! - `iat`: Issued at timestamp
//! - `jti`: Unique token ID (for replay protection)
//! - `events`: `{"http://schemas.openid.net/event/backchannel-logout": {}}`
//! - `sid`: The client's OIDC session ID (if `backchannel_logout_session_required` is true)
//!
//! Deliveries run concurrently with a bounded timeout so a slow or unresponsive
//! relying party cannot block the user's logout or other relying parties.

use std::sync::Arc;
use std::time::Duration;

use futures_concurrency::future::Join;
use oidc_core::OidcError;
use oidc_core::models::Client;
use oidc_core::utils::{compute_pairwise_sub, extract_sector_identifier, generate_uuid_v7};
use serde::Serialize;

use crate::tokens::JwtTokenService;

/// Maximum time to wait for a relying party's back-channel logout endpoint.
pub const BACKCHANNEL_LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

/// Logout token claims per Back-Channel Logout §2.1.
#[derive(Debug, Serialize)]
pub struct LogoutTokenClaims {
    /// Issuer — the OP's issuer URL.
    pub iss: String,
    /// Subject — the user's identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Audience — the client_id of the RP.
    pub aud: String,
    /// Issued at timestamp (seconds since epoch).
    pub iat: i64,
    /// JWT ID — unique identifier for replay protection.
    pub jti: String,
    /// Events claim — must contain the backchannel-logout event type.
    pub events: serde_json::Value,
    /// Session ID — the OIDC session ID (optional, per client config).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

/// Per-client back-channel logout delivery specification.
pub struct BackchannelLogoutTarget<'a> {
    pub client: &'a Client,
    pub token_service: Arc<JwtTokenService>,
    pub issuer: String,
    pub subject: String,
    pub sid: String,
}

/// Result of a back-channel logout attempt for a single client.
#[derive(Debug)]
pub struct BackchannelLogoutResult {
    /// The client_id of the RP.
    pub client_id: String,
    /// The backchannel_logout_uri that was called.
    pub uri: String,
    /// Whether the logout token was successfully delivered.
    pub success: bool,
    /// HTTP status code from the RP (if the request was made).
    pub status: Option<u16>,
    /// Error message (if the delivery failed).
    pub error: Option<String>,
}

/// Compute the `sub` claim for a back-channel logout token, honoring pairwise
/// subject identifiers so internal user UUIDs are never leaked to pairwise RPs.
pub fn compute_logout_subject(user_id: uuid::Uuid, client: &Client, pairwise_salt: &str) -> String {
    let raw_id = user_id.to_string();
    if client.subject_type == "pairwise" {
        let sector = extract_sector_identifier(
            client.sector_identifier_uri.as_deref(),
            &client.redirect_uris,
        )
        .unwrap_or_default();
        compute_pairwise_sub(&raw_id, &sector, pairwise_salt)
    } else {
        raw_id
    }
}

/// Issue a signed logout token for a client.
///
/// The logout token is a JWT signed with the OP's signing key (RS256 or EdDSA).
/// Per Back-Channel Logout §2.1, it MUST contain:
/// - `iss`, `aud`, `iat`, `jti`, `events`
/// - `sid` if `backchannel_logout_session_required` is true
/// - `sub` if the subject is known
pub fn issue_logout_token(
    token_service: &JwtTokenService,
    issuer: &str,
    subject: &str,
    audience: &str,
    sid: &str,
    include_sid: bool,
) -> Result<String, OidcError> {
    let now = jiff::Timestamp::now().as_second();
    let claims = LogoutTokenClaims {
        iss: issuer.to_string(),
        sub: Some(subject.to_string()),
        aud: audience.to_string(),
        iat: now,
        jti: generate_uuid_v7().to_string(),
        events: serde_json::json!({
            "http://schemas.openid.net/event/backchannel-logout": {}
        }),
        sid: if include_sid {
            Some(sid.to_string())
        } else {
            None
        },
    };

    // Encode and sign the logout token using the same JWT infrastructure
    token_service.encode_logout_token(&claims)
}

/// Send a back-channel logout token to a client's `backchannel_logout_uri`.
///
/// Per Back-Channel Logout §7, the OP sends the logout token via HTTP POST
/// with `Content-Type: application/x-www-form-urlencoded` and the token
/// in the `logout_token` form parameter.
pub async fn send_backchannel_logout(uri: &str, logout_token: &str) -> BackchannelLogoutResult {
    let result = send_logout_token_http(uri, logout_token).await;

    match result {
        Ok(status) => BackchannelLogoutResult {
            client_id: String::new(), // filled in by caller
            uri: uri.to_string(),
            success: status == 200 || status == 204,
            status: Some(status),
            error: if status == 200 || status == 204 {
                None
            } else {
                Some(format!("RP returned HTTP {}", status))
            },
        },
        Err(e) => BackchannelLogoutResult {
            client_id: String::new(), // filled in by caller
            uri: uri.to_string(),
            success: false,
            status: None,
            error: Some(e),
        },
    }
}

/// Send a logout token via HTTP POST to the RP's backchannel_logout_uri
/// with a strict [`BACKCHANNEL_LOGOUT_TIMEOUT`] deadline.
async fn send_logout_token_http(uri: &str, logout_token: &str) -> Result<u16, String> {
    crate::tokens::client_jwks::validate_jwks_uri(uri)
        .map_err(|e| format!("Forbidden backchannel_logout_uri: {e}"))?;
    let body = format!("logout_token={}", urlencoding::encode(logout_token));

    #[cfg(not(target_arch = "wasm32"))]
    {
        static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        let client = CLIENT.get_or_init(|| {
            reqwest::Client::builder()
                .timeout(BACKCHANNEL_LOGOUT_TIMEOUT)
                .connect_timeout(Duration::from_secs(3))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        });
        let response = client
            .post(uri)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;
        Ok(response.status().as_u16())
    }

    #[cfg(target_arch = "wasm32")]
    {
        let request = oidc_wasi_http::Request::post(uri)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(oidc_wasi_http::Body::from(body))
            .map_err(|e| format!("Failed to build request: {e}"))?;

        let response = oidc_wasi_http::send_with_timeout(request, BACKCHANNEL_LOGOUT_TIMEOUT)
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;

        Ok(response.status().as_u16())
    }
}

/// Perform concurrent back-channel logout across per-client targets, where each
/// target carries its own session `sid`, realm-scoped signing keys/issuer, and
/// pairwise-aware `sub`.
pub async fn perform_backchannel_logout_targets(
    targets: &[BackchannelLogoutTarget<'_>],
) -> Vec<BackchannelLogoutResult> {
    let mut delivery_futs = Vec::new();
    let mut immediate_failures = Vec::new();

    for target in targets {
        let Some(ref uri) = target.client.backchannel_logout_uri else {
            continue;
        };
        let include_sid = target.client.backchannel_logout_session_required;
        match issue_logout_token(
            &target.token_service,
            &target.issuer,
            &target.subject,
            &target.client.client_id,
            &target.sid,
            include_sid,
        ) {
            Ok(logout_token) => {
                let client_id = target.client.client_id.clone();
                let uri_owned = uri.clone();
                delivery_futs.push(async move {
                    let mut result = send_backchannel_logout(&uri_owned, &logout_token).await;
                    result.client_id = client_id;
                    result
                });
            }
            Err(e) => {
                tracing::error!(
                    "Failed to issue logout token for client {}: {e}",
                    target.client.client_id
                );
                immediate_failures.push(BackchannelLogoutResult {
                    client_id: target.client.client_id.clone(),
                    uri: uri.clone(),
                    success: false,
                    status: None,
                    error: Some(format!("Token issuance failed: {e}")),
                });
            }
        }
    }

    let mut results = delivery_futs.join().await;
    results.extend(immediate_failures);
    results
}

/// Perform back-channel logout for clients sharing a common token service, issuer,
/// subject, and session ID. Prefer [`perform_backchannel_logout_targets`] when
/// logging out multiple sessions across clients or realms.
pub async fn perform_backchannel_logout(
    token_service: &JwtTokenService,
    issuer: &str,
    subject: &str,
    sid: &str,
    clients: &[&Client],
) -> Vec<BackchannelLogoutResult> {
    let shared_svc = Arc::new(token_service.clone());
    let targets: Vec<BackchannelLogoutTarget<'_>> = clients
        .iter()
        .map(|client| BackchannelLogoutTarget {
            client,
            token_service: Arc::clone(&shared_svc),
            issuer: issuer.to_string(),
            subject: subject.to_string(),
            sid: sid.to_string(),
        })
        .collect();
    perform_backchannel_logout_targets(&targets).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use oidc_core::models::ClientType;
    use uuid::Uuid;

    fn sample_client(subject_type: &str) -> Client {
        Client {
            id: Uuid::now_v7(),
            realm_id: Uuid::now_v7(),
            client_id: "rp-client".to_string(),
            client_secret_hash: None,
            client_type: ClientType::Confidential,
            name: "RP Client".to_string(),
            redirect_uris: vec!["https://rp.example.com/callback".to_string()],
            allowed_scopes: vec!["openid".to_string()],
            allowed_grant_types: vec!["authorization_code".to_string()],
            pkce_required: true,
            enabled: true,
            deleted_at: None,
            client_secret_encrypted: None,
            subject_type: subject_type.to_string(),
            sector_identifier_uri: None,
            token_endpoint_auth_method: "client_secret_basic".to_string(),
            jwks_uri: None,
            jwks: None,
            request_uris: vec![],
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            backchannel_logout_uri: Some("https://rp.example.com/logout".to_string()),
            backchannel_logout_session_required: true,
            post_logout_redirect_uris: vec![],
            response_modes: vec![],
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
    fn compute_logout_subject_uses_pairwise_sub_for_pairwise_clients() {
        let user_id = Uuid::now_v7();
        let public_client = sample_client("public");
        let pairwise_client = sample_client("pairwise");

        let public_sub = compute_logout_subject(user_id, &public_client, "test-salt");
        let pairwise_sub = compute_logout_subject(user_id, &pairwise_client, "test-salt");

        assert_eq!(public_sub, user_id.to_string());
        assert_ne!(pairwise_sub, user_id.to_string());
        assert_eq!(
            pairwise_sub,
            compute_pairwise_sub(&user_id.to_string(), "rp.example.com", "test-salt")
        );
    }

    #[test]
    fn test_logout_token_claims_serialization() {
        let claims = LogoutTokenClaims {
            iss: "https://op.example.com".to_string(),
            sub: Some("user123".to_string()),
            aud: "client456".to_string(),
            iat: 1700000000,
            jti: "unique-jti-123".to_string(),
            events: serde_json::json!({
                "http://schemas.openid.net/event/backchannel-logout": {}
            }),
            sid: Some("sid789".to_string()),
        };

        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["iss"], "https://op.example.com");
        assert_eq!(json["sub"], "user123");
        assert_eq!(json["aud"], "client456");
        assert_eq!(json["iat"], 1700000000);
        assert_eq!(json["jti"], "unique-jti-123");
        assert!(json["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
        assert_eq!(json["sid"], "sid789");
    }

    #[test]
    fn test_logout_token_claims_without_sid() {
        let claims = LogoutTokenClaims {
            iss: "https://op.example.com".to_string(),
            sub: Some("user123".to_string()),
            aud: "client456".to_string(),
            iat: 1700000000,
            jti: "unique-jti-123".to_string(),
            events: serde_json::json!({
                "http://schemas.openid.net/event/backchannel-logout": {}
            }),
            sid: None,
        };

        let json = serde_json::to_value(&claims).unwrap();
        assert!(json.get("sid").is_none(), "sid should be omitted when None");
    }

    #[test]
    fn test_logout_token_events_claim_structure() {
        let claims = LogoutTokenClaims {
            iss: "https://op.example.com".to_string(),
            sub: None,
            aud: "client456".to_string(),
            iat: 1700000000,
            jti: "unique-jti-123".to_string(),
            events: serde_json::json!({
                "http://schemas.openid.net/event/backchannel-logout": {}
            }),
            sid: None,
        };

        let json = serde_json::to_value(&claims).unwrap();
        let events = &json["events"];
        assert!(
            events["http://schemas.openid.net/event/backchannel-logout"].is_object(),
            "events claim must contain the backchannel-logout event type"
        );
    }
}
