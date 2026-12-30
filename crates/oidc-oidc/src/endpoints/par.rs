//! Pushed Authorization Requests (PAR) endpoint handler.
//!
//! Implements RFC 9126 — pushes authorization request parameters to the
//! authorization server, which stores them and returns a `request_uri`.
//! The client later presents the `request_uri` at the authorize endpoint.

use axum::Json;
use serde_json::{Value, json};
use std::collections::HashMap;

use oidc_core::OidcError;
use oidc_core::models::{ClientType, PushedAuthorizationRequest};
use oidc_core::utils::{generate_opaque_token, generate_uuid_v7};
use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::par_repo::ParRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;

use crate::state::OidcState;
use crate::tokens::JwtTokenService;

/// PAR endpoint handler.
///
/// RFC 9126 allows any OAuth2/OIDC authorization request parameter to be
/// pushed. We accept them as a flat form-urlencoded HashMap.
/// Client authentication supports `client_secret_basic` (Authorization
/// header), `client_secret_post` (form body), `private_key_jwt`
/// (client_assertion JWT), and `client_secret_jwt` (client_assertion JWT
/// signed with HMAC) per RFC 7523.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PresentedParAuthMethod {
    None,
    ClientSecretBasic,
    ClientSecretPost,
    ClientAssertion,
}

pub async fn par_handler(
    state: OidcState,
    headers: axum::http::HeaderMap,
    mut params: HashMap<String, String>,
) -> Result<Json<Value>, OidcError> {
    let has_basic_auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|auth| auth.starts_with("Basic "));
    let has_client_assertion = params.contains_key("client_assertion");
    let has_client_secret_post = params.contains_key("client_secret");

    let presented_auth_method = match (has_basic_auth, has_client_assertion, has_client_secret_post)
    {
        (true, false, false) => PresentedParAuthMethod::ClientSecretBasic,
        (false, true, false) => PresentedParAuthMethod::ClientAssertion,
        (false, false, true) => PresentedParAuthMethod::ClientSecretPost,
        (false, false, false) => PresentedParAuthMethod::None,
        _ => return Err(OidcError::InvalidClient),
    };

    // Extract client_secret_basic from Authorization header if present (RFC 6749 §2.3.1)
    if let Some(auth_header) = headers.get(axum::http::header::AUTHORIZATION)
        && let Ok(auth_str) = auth_header.to_str()
        && let Some(credentials) = auth_str.strip_prefix("Basic ")
    {
        use base64::{Engine, engine::general_purpose::STANDARD};
        if let Ok(decoded) = STANDARD.decode(credentials)
            && let Ok(cred_str) = String::from_utf8(decoded)
            && let Some((raw_id, raw_secret)) = cred_str.split_once(':')
        {
            let client_id = urlencoding::decode(&raw_id.replace('+', " "))
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| raw_id.to_string());
            let client_secret = urlencoding::decode(&raw_secret.replace('+', " "))
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| raw_secret.to_string());
            if params
                .get("client_id")
                .is_some_and(|provided| provided != &client_id)
            {
                return Err(OidcError::InvalidClient);
            }
            params.entry("client_id".to_string()).or_insert(client_id);
            params
                .entry("client_secret".to_string())
                .or_insert(client_secret);
        }
    }

    // ── Client authentication ──────────────────────────────────────────
    let client = authenticate_client_par(&state, &headers, &params, presented_auth_method).await?;

    // RFC 9126 §2.1: The `request_uri` parameter MUST NOT be provided to the PAR endpoint.
    if params.contains_key("request_uri") {
        return Err(OidcError::InvalidRequest);
    }

    // Resolve realm (needed for the PAR record)
    let realm_id = if client.realm_id.is_nil() {
        // Fallback: try to infer from a realm parameter if present
        if let Some(realm_name) = params.get("realm") {
            let mut conn = state.connect().await?;
            RealmRepo
                .find_by_name(&mut conn, realm_name)
                .await?
                .map(|r| r.id)
                .unwrap_or_else(uuid::Uuid::nil)
        } else {
            uuid::Uuid::nil()
        }
    } else {
        client.realm_id
    };

    // Store all pushed parameters as JSON (excluding client_secret / client_assertion for security)
    let mut stored_params = params.clone();
    stored_params.remove("client_secret");
    stored_params.remove("client_assertion");
    stored_params.remove("client_assertion_type");

    let request_uri_token = generate_opaque_token()?;
    let expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(90);

    let par = PushedAuthorizationRequest {
        id: generate_uuid_v7(),
        client_id: client.id,
        realm_id,
        request_uri_token: request_uri_token.clone(),
        request_params: serde_json::to_value(&stored_params)
            .map_err(|e| OidcError::Internal(format!("JSON serialization failed: {e}")))?,
        expires_at,
        used: false,
        created_at: jiff::Timestamp::now(),
    };

    let mut conn = state.connect().await?;
    ParRepo.create(&mut conn, &par).await?;

    let request_uri = format!("urn:ietf:params:oauth:request_uri:{}", request_uri_token);

    Ok(Json(json!({
        "request_uri": request_uri,
        "expires_in": 90,
    })))
}

/// Authenticate the client at the PAR endpoint strictly enforcing
/// `client.token_endpoint_auth_method` (RFC 9126 §2).
async fn authenticate_client_par(
    state: &OidcState,
    headers: &axum::http::HeaderMap,
    params: &HashMap<String, String>,
    presented_auth_method: PresentedParAuthMethod,
) -> Result<oidc_core::models::Client, OidcError> {
    if let Some(assertion) = params.get("client_assertion") {
        if presented_auth_method != PresentedParAuthMethod::ClientAssertion {
            return Err(OidcError::InvalidClient);
        }
        let assertion_type = params
            .get("client_assertion_type")
            .ok_or(OidcError::InvalidClient)?;
        if assertion_type != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
            return Err(OidcError::InvalidClient);
        }

        let (_, claims, _, _) = JwtTokenService::parse_client_assertion_unverified(assertion)?;
        if let Some(provided_client_id) = params.get("client_id")
            && provided_client_id != &claims.iss
        {
            return Err(OidcError::InvalidClient);
        }
        let client_id = claims.iss;

        let mut conn = state.connect().await?;
        let client = ClientRepo
            .find_by_client_id(&mut conn, &client_id)
            .await?
            .ok_or(OidcError::InvalidClient)?;

        if !client.enabled {
            return Err(OidcError::InvalidClient);
        }

        match client.token_endpoint_auth_method.as_str() {
            "private_key_jwt" => {
                let jwks = crate::tokens::client_jwks::resolve_client_jwks(&client).await?;

                let par_endpoint = state.par_endpoint_uri();
                let now = jiff::Timestamp::now().as_second();
                JwtTokenService::verify_client_assertion(
                    assertion,
                    &jwks,
                    &par_endpoint,
                    &client_id,
                    now,
                )?;
            }
            "client_secret_jwt" => {
                let encrypted_secret =
                    client.client_secret_encrypted.as_ref().ok_or_else(|| {
                        OidcError::InvalidClientAssertion(
                            "client has no encrypted secret for client_secret_jwt".into(),
                        )
                    })?;

                let client_secret_bytes = state
                    .decrypt_client_encryption_key(encrypted_secret)
                    .map_err(|_| {
                        OidcError::InvalidClientAssertion("failed to decrypt client secret".into())
                    })?;
                let client_secret = String::from_utf8(client_secret_bytes).map_err(|_| {
                    OidcError::InvalidClientAssertion("invalid client secret encoding".into())
                })?;

                let par_endpoint = state.par_endpoint_uri();
                let now = jiff::Timestamp::now().as_second();
                crate::tokens::jwt_service::verify_client_secret_jwt(
                    assertion,
                    &client_secret,
                    &par_endpoint,
                    &client_id,
                    now,
                )?;
            }
            _ => {
                return Err(OidcError::InvalidClient);
            }
        }

        return Ok(client);
    }

    // --- non-assertion methods ---
    let client_id = params
        .get("client_id")
        .ok_or(OidcError::InvalidClient)?
        .clone();

    let mut conn = state.connect().await?;
    let client = ClientRepo
        .find_by_client_id(&mut conn, &client_id)
        .await?
        .ok_or(OidcError::InvalidClient)?;

    if !client.enabled {
        return Err(OidcError::InvalidClient);
    }

    match client.token_endpoint_auth_method.as_str() {
        "none" => {
            if presented_auth_method != PresentedParAuthMethod::None
                || matches!(client.client_type, ClientType::Confidential)
            {
                return Err(OidcError::InvalidClient);
            }
        }
        "client_secret_basic" => {
            if presented_auth_method != PresentedParAuthMethod::ClientSecretBasic {
                return Err(OidcError::InvalidClient);
            }
            let secret = params
                .get("client_secret")
                .ok_or(OidcError::InvalidClient)?;
            let hash = client
                .client_secret_hash
                .as_ref()
                .ok_or(OidcError::InvalidClient)?;
            if !oidc_core::traits::verify_client_secret(secret, hash, state.hasher.as_ref())? {
                return Err(OidcError::InvalidClient);
            }
        }
        "client_secret_post" => {
            if presented_auth_method != PresentedParAuthMethod::ClientSecretPost {
                return Err(OidcError::InvalidClient);
            }
            let secret = params
                .get("client_secret")
                .ok_or(OidcError::InvalidClient)?;
            let hash = client
                .client_secret_hash
                .as_ref()
                .ok_or(OidcError::InvalidClient)?;
            if !oidc_core::traits::verify_client_secret(secret, hash, state.hasher.as_ref())? {
                return Err(OidcError::InvalidClient);
            }
        }
        "tls_client_auth" => {
            if presented_auth_method != PresentedParAuthMethod::None {
                return Err(OidcError::InvalidClient);
            }
            let cert = crate::tokens::mtls::extract_client_certificate(headers, &state.mtls)?
                .ok_or(OidcError::InvalidClient)?;
            crate::tokens::mtls::verify_tls_client_auth(&client, &cert)?;
        }
        "self_signed_tls_client_auth" => {
            if presented_auth_method != PresentedParAuthMethod::None {
                return Err(OidcError::InvalidClient);
            }
            let cert = crate::tokens::mtls::extract_client_certificate(headers, &state.mtls)?
                .ok_or(OidcError::InvalidClient)?;
            let jwks = crate::tokens::client_jwks::resolve_client_jwks(&client).await?;
            crate::tokens::mtls::verify_self_signed_tls_client_auth_with_jwks(&jwks, &cert)?;
        }
        "private_key_jwt" | "client_secret_jwt" => {
            // Must authenticate via client_assertion above; never fall through.
            return Err(OidcError::InvalidClient);
        }
        _ => return Err(OidcError::InvalidClient),
    }

    Ok(client)
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_request_uri_format() {
        let token = oidc_core::utils::generate_opaque_token().unwrap();
        let uri = format!("urn:ietf:params:oauth:request_uri:{}", token);
        assert!(uri.starts_with("urn:ietf:params:oauth:request_uri:"));
        assert!(!token.is_empty());
    }
}
