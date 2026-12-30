//! UserInfo endpoint handler.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use oidc_repository::repositories::group_repo::GroupRepo;
use oidc_repository::repositories::session_repo::SessionRepo;
use oidc_repository::repositories::user_repo::UserRepo;

use crate::state::OidcState;
use crate::tokens::dpop::verify_dpop_proof;

/// UserInfo endpoint handler.
/// Returns claims scoped to the access token's granted scopes.
/// Per RFC 6750, returns 401 with `WWW-Authenticate: Bearer error="invalid_token"`
/// when the token is missing or invalid.
///
/// When the access token is DPoP-bound (has a `cnf.jkt` claim), the `DPoP`
/// header must be present and valid per RFC 9449. The proof's `jwk_thumbprint`
/// must match the `cnf.jkt` in the token, and the `ath` must match the
/// SHA-256 hash of the access token.
pub async fn userinfo_handler(
    State(state): State<OidcState>,
    authorization: Option<axum::http::HeaderValue>,
    dpop_header: Option<axum::http::HeaderValue>,
) -> Response {
    let mut headers = axum::http::HeaderMap::new();
    if let Some(auth) = authorization {
        headers.insert(header::AUTHORIZATION, auth);
    }
    if let Some(dpop) = dpop_header {
        headers.insert("DPoP", dpop);
    }
    userinfo_handler_with_headers(State(state), headers).await
}

/// POST UserInfo endpoint handler (OIDC Core §5.3.1 / RFC 6750 §2.2).
///
/// Accepts the Bearer access token either in the `Authorization` header or as
/// the `access_token` form-urlencoded body parameter (never both).
pub async fn userinfo_post_handler(
    State(state): State<OidcState>,
    mut headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let body_token = if !body.is_empty()
        && headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.to_ascii_lowercase()
                    .starts_with("application/x-www-form-urlencoded")
            }) {
        serde_urlencoded::from_bytes::<std::collections::HashMap<String, String>>(&body)
            .ok()
            .and_then(|mut map| map.remove("access_token"))
            .filter(|t| !t.trim().is_empty())
    } else {
        None
    };

    if headers.contains_key(header::AUTHORIZATION) {
        if body_token.is_some() {
            return unauthorized_response(Some(
                "Multiple access token presentation methods are not allowed",
            ));
        }
    } else if let Some(tok) = body_token
        && let Ok(val) = HeaderValue::from_str(&format!("Bearer {tok}"))
    {
        headers.insert(header::AUTHORIZATION, val);
    }

    userinfo_handler_with_method_and_headers(State(state), "POST", headers).await
}

/// UserInfo endpoint handler accepting the full request `HeaderMap` so both
/// DPoP (`cnf.jkt`, RFC 9449) and Mutual-TLS (`cnf.x5t#S256`, RFC 8705)
/// sender-constrained access tokens can be verified.
pub async fn userinfo_handler_with_headers(
    State(state): State<OidcState>,
    headers: axum::http::HeaderMap,
) -> Response {
    userinfo_handler_with_method_and_headers(State(state), "GET", headers).await
}

async fn userinfo_handler_with_method_and_headers(
    State(state): State<OidcState>,
    http_method: &str,
    headers: axum::http::HeaderMap,
) -> Response {
    let authorization = headers.get(header::AUTHORIZATION).cloned();
    let dpop_header = headers.get("DPoP").cloned();
    let (auth_scheme, token) = match extract_access_token(authorization) {
        Ok(pair) => pair,
        Err(()) => return unauthorized_response(None),
    };

    let mut conn = match state.connect().await {
        Ok(c) => c,
        Err(_) => return internal_error_response(),
    };

    // Verify the access token and extract full claims (including cnf for DPoP)
    let claims = match state
        .verify_access_token_with_claims_any_issuer_conn(&mut conn, &token)
        .await
    {
        Ok(c) => c,
        Err(_) => return unauthorized_response(None),
    };

    // ── Sender-constrained token validation (DPoP RFC 9449 & mTLS RFC 8705) ──
    let mut verified_dpop_proof = None;
    let has_dpop_binding = claims.cnf.as_ref().and_then(|c| c.get("jkt")).is_some();
    if auth_scheme == UserInfoAuthScheme::Dpop && !has_dpop_binding {
        return unauthorized_response(Some("DPoP scheme requires a DPoP-bound token"));
    }
    if let Some(ref cnf) = claims.cnf {
        // 1. Mutual-TLS certificate-bound token (`cnf.x5t#S256`, RFC 8705 §3)
        if let Some(expected_x5t) = cnf.get("x5t#S256").and_then(|v| v.as_str()) {
            if expected_x5t.is_empty() {
                return unauthorized_response(Some("mTLS-bound token has empty x5t#S256"));
            }
            let client_cert =
                match crate::tokens::mtls::extract_client_certificate(&headers, &state.mtls) {
                    Ok(c) => c,
                    Err(_) => {
                        return unauthorized_response(Some("Invalid client certificate"));
                    }
                };
            if crate::tokens::mtls::verify_mtls_token_binding(expected_x5t, client_cert.as_ref())
                .is_err()
            {
                return unauthorized_response(Some(
                    "Client certificate does not match token binding",
                ));
            }
        }

        // 2. DPoP-bound token (`cnf.jkt`, RFC 9449)
        if let Some(jkt) = cnf.get("jkt").and_then(|v| v.as_str()) {
            if jkt.is_empty() {
                return unauthorized_response(Some("DPoP-bound token has no jkt"));
            }

            let dpop_value = match dpop_header {
                Some(ref h) => match h.to_str() {
                    Ok(v) => v,
                    Err(_) => return unauthorized_response(Some("DPoP header is not valid UTF-8")),
                },
                None => {
                    return unauthorized_response(Some("DPoP proof required for DPoP-bound token"));
                }
            };

            let userinfo_endpoint = state.userinfo_endpoint_uri();
            let now = jiff::Timestamp::now().as_second();

            let proof = match verify_dpop_proof(
                dpop_value,
                http_method,
                &userinfo_endpoint,
                Some(&token),
                now,
            ) {
                Ok(p) => p,
                Err(_) => return unauthorized_response(Some("Invalid DPoP proof")),
            };

            // The thumbprint in the proof must match the cnf.jkt in the token (constant-time)
            use subtle::ConstantTimeEq;
            if proof.jwk_thumbprint.len() != jkt.len()
                || !bool::from(proof.jwk_thumbprint.as_bytes().ct_eq(jkt.as_bytes()))
            {
                return unauthorized_response(Some("DPoP proof key does not match token binding"));
            }
            verified_dpop_proof = Some(proof);
        }
    }

    if let Some(ref proof) = verified_dpop_proof
        && crate::tokens::dpop::check_and_record_dpop_replay(&mut conn, proof)
            .await
            .is_err()
    {
        return unauthorized_response(Some("DPoP proof replay detected"));
    }

    // Look up the session to get granted scopes
    let access_hash = oidc_core::utils::sha2_256_hex(&token);
    let session = match SessionRepo
        .find_by_access_token_hash(&mut conn, &access_hash)
        .await
    {
        Ok(Some(s)) => s,
        Ok(None) => return unauthorized_response(None),
        Err(_) => return internal_error_response(),
    };

    if session.revoked || session.family_revoked || session.expires_at <= jiff::Timestamp::now() {
        return unauthorized_response(None);
    }
    match oidc_repository::repositories::realm_repo::RealmRepo
        .find_by_id(&mut conn, session.realm_id)
        .await
    {
        Ok(Some(realm)) if realm.enabled => {}
        Ok(_) => return unauthorized_response(None),
        Err(_) => return internal_error_response(),
    }

    // The public `sub` can be pairwise and therefore is not necessarily a UUID.
    // The server-side session always carries the internal user identifier.
    let Some(user_id) = session.user_id else {
        return unauthorized_response(None);
    };
    let user = match UserRepo.find_by_id(&mut conn, user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return unauthorized_response(None),
        Err(_) => return internal_error_response(),
    };
    if !user.enabled {
        return unauthorized_response(None);
    }
    match oidc_repository::repositories::organization_repo::OrganizationRepo
        .is_managed_user_blocked(&mut conn, user.id)
        .await
    {
        Ok(true) => return unauthorized_response(None),
        Ok(false) => {}
        Err(_) => return internal_error_response(),
    }

    let scopes: std::collections::HashSet<String> = session.scope.into_iter().collect();

    let mut claims = json!({
        "sub": claims.sub,
    });

    if scopes.contains("email")
        && let Some(obj) = claims.as_object_mut()
    {
        obj.insert("email".to_string(), json!(user.email));
        obj.insert("email_verified".to_string(), json!(user.email_verified));
    }

    if scopes.contains("profile")
        && let Some(obj) = claims.as_object_mut()
    {
        if let Some(ref name) = user.given_name {
            obj.insert("given_name".to_string(), json!(name));
        }
        if let Some(ref name) = user.family_name {
            obj.insert("family_name".to_string(), json!(name));
        }
        if let Some(ref name) = user.middle_name {
            obj.insert("middle_name".to_string(), json!(name));
        }
        if let Some(ref name) = user.username {
            obj.insert("name".to_string(), json!(name));
        }
        if let Some(ref v) = user.nickname {
            obj.insert("nickname".to_string(), json!(v));
        }
        if let Some(ref v) = user.preferred_username {
            obj.insert("preferred_username".to_string(), json!(v));
        }
        if let Some(ref v) = user.profile {
            obj.insert("profile".to_string(), json!(v));
        }
        if let Some(ref v) = user.picture {
            obj.insert("picture".to_string(), json!(v));
        }
        if let Some(ref v) = user.website {
            obj.insert("website".to_string(), json!(v));
        }
        if let Some(ref v) = user.gender {
            obj.insert("gender".to_string(), json!(v));
        }
        if let Some(ref v) = user.birthdate {
            obj.insert("birthdate".to_string(), json!(v));
        }
        if let Some(ref v) = user.zoneinfo {
            obj.insert("zoneinfo".to_string(), json!(v));
        }
        obj.insert("locale".to_string(), json!(user.locale));
        obj.insert("updated_at".to_string(), json!(user.updated_at.as_second()));
    }

    if scopes.contains("address")
        && let Some(obj) = claims.as_object_mut()
        && let Some(addr) = user.address_claim()
    {
        obj.insert(
            "address".to_string(),
            serde_json::to_value(&addr).unwrap_or_default(),
        );
    }

    if scopes.contains("phone")
        && let Some(obj) = claims.as_object_mut()
    {
        if let Some(ref v) = user.phone_number {
            obj.insert("phone_number".to_string(), json!(v));
        }
        if let Some(v) = user.phone_number_verified {
            obj.insert("phone_number_verified".to_string(), json!(v));
        }
    }

    // Include effective realm and client roles, including composite inheritance.
    if let Ok(role_claims) = crate::role_claims::resolve_role_claims(&mut conn, user.id).await
        && let Some(obj) = claims.as_object_mut()
    {
        if let Some(roles) = role_claims.roles {
            obj.insert("roles".to_string(), json!(roles));
        }
        if let Some(realm_access) = role_claims.realm_access {
            obj.insert("realm_access".to_string(), realm_access);
        }
        if let Some(resource_access) = role_claims.resource_access {
            obj.insert("resource_access".to_string(), resource_access);
        }
    }
    if let Ok(groups) = GroupRepo.find_by_user_id(&mut conn, user.id).await
        && !groups.is_empty()
        && let Some(obj) = claims.as_object_mut()
    {
        obj.insert(
            "groups".to_string(),
            json!(groups.iter().map(|g| g.name.clone()).collect::<Vec<_>>()),
        );
    }

    if scopes
        .iter()
        .any(|scope| scope == "organization" || scope.starts_with("organization:"))
    {
        let organization = match crate::organization_claims::resolve_organization_claim(
            &mut conn,
            user.id,
            session.client_id,
            &scopes.iter().cloned().collect::<Vec<_>>(),
        )
        .await
        {
            Ok(value) => value.unwrap_or_else(|| json!({})),
            Err(oidc_core::OidcError::InvalidScope(_)) => json!({}),
            Err(_) => return internal_error_response(),
        };
        let Some(obj) = claims.as_object_mut() else {
            return internal_error_response();
        };
        obj.insert("organization".to_string(), organization);
    }

    let granted_scopes = scopes.iter().cloned().collect::<Vec<_>>();
    match crate::protocol_mappers::resolve_mapped_claims(
        &mut conn,
        session.client_id,
        Some(&user),
        &granted_scopes,
    )
    .await
    {
        Ok(mapped) => {
            if let Some(obj) = claims.as_object_mut() {
                for (name, value) in mapped.userinfo {
                    obj.insert(name, value);
                }
            }
        }
        Err(error) => {
            tracing::error!("userinfo protocol mapper error: {error}");
            return internal_error_response();
        }
    }

    let _ = conn.close().await;

    Json(claims).into_response()
}

/// Build a 401 Unauthorized response with the required `WWW-Authenticate` header.
///
/// Per RFC 6750 §3, the error response MUST include:
/// `WWW-Authenticate: Bearer error="invalid_token"`
///
/// When `detail` is provided, it is included as `error_description`.
fn unauthorized_response(detail: Option<&str>) -> Response {
    let error_description = detail.unwrap_or("The access token is missing, invalid, or expired.");

    let mut response = (
        StatusCode::UNAUTHORIZED,
        axum::Json(json!({
            "error": "invalid_token",
            "error_description": error_description,
        })),
    )
        .into_response();

    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer error=\"invalid_token\""),
    );

    response
}

/// Build a 500 Internal Server Error response.
fn internal_error_response() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        axum::Json(json!({
            "error": "server_error",
            "error_description": "An internal error occurred."
        })),
    )
        .into_response()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserInfoAuthScheme {
    Bearer,
    Dpop,
}

fn extract_access_token(
    header: Option<axum::http::HeaderValue>,
) -> Result<(UserInfoAuthScheme, String), ()> {
    let header = header.ok_or(())?;
    let header_str = header.to_str().map_err(|_| ())?;
    let (scheme, token) = header_str.split_once(' ').ok_or(())?;
    let token = token.trim();
    if token.is_empty() {
        return Err(());
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        Ok((UserInfoAuthScheme::Bearer, token.to_string()))
    } else if scheme.eq_ignore_ascii_case("dpop") {
        Ok((UserInfoAuthScheme::Dpop, token.to_string()))
    } else {
        Err(())
    }
}
