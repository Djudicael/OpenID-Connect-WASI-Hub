//! Authorization endpoint handler.
//!
//! Supports RFC 9101 JARM (JWT-Secured Authorization Response Mode) in addition
//! to the standard OIDC response modes (query, fragment, form_post).

use axum::extract::Query;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;

use oidc_core::OidcError;
use oidc_core::models::{AuthCode, ResponseType};
use oidc_core::traits::TokenService;
use oidc_core::utils::{generate_uuid_v7, html_escape};
use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;
use oidc_repository::repositories::session_repo::SessionRepo;
use oidc_repository::repositories::user_consent_repo::UserConsentRepo;
use oidc_repository::repositories::user_repo::UserRepo;

use crate::session_cookie;
use crate::state::OidcState;

// ---------------------------------------------------------------------------
// Response mode types (RFC 9101 JARM)
// ---------------------------------------------------------------------------

/// The effective delivery mode for an authorization response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseMode {
    /// Parameters in the query string (default for `code` flow)
    Query,
    /// Parameters in the URI fragment (default for implicit/hybrid)
    Fragment,
    /// Auto-submitting HTML form POST (OIDC Core §3.1.5.3)
    FormPost,
}

/// Parsed `response_mode` parameter from the authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedResponseMode {
    Query,
    Fragment,
    FormPost,
    Jwt,
    QueryJwt,
    FragmentJwt,
    FormPostJwt,
}

impl ParsedResponseMode {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "query" => Some(Self::Query),
            "fragment" => Some(Self::Fragment),
            "form_post" => Some(Self::FormPost),
            "jwt" => Some(Self::Jwt),
            "query.jwt" => Some(Self::QueryJwt),
            "fragment.jwt" => Some(Self::FragmentJwt),
            "form_post.jwt" => Some(Self::FormPostJwt),
            _ => None,
        }
    }

    /// Returns true if this is a JARM mode (ends with `.jwt`).
    fn is_jarm(&self) -> bool {
        matches!(
            self,
            Self::Jwt | Self::QueryJwt | Self::FragmentJwt | Self::FormPostJwt
        )
    }

    /// Returns the base delivery mode for a JARM response.
    /// For non-JARM modes, returns `None`.
    fn jarm_base_mode(&self) -> Option<ResponseMode> {
        match self {
            Self::Jwt => None, // resolved later based on response_type
            Self::QueryJwt => Some(ResponseMode::Query),
            Self::FragmentJwt => Some(ResponseMode::Fragment),
            Self::FormPostJwt => Some(ResponseMode::FormPost),
            _ => None,
        }
    }

    /// Returns the base delivery mode for a non-JARM response.
    fn base_mode(&self) -> ResponseMode {
        match self {
            Self::Query => ResponseMode::Query,
            Self::Fragment => ResponseMode::Fragment,
            Self::FormPost => ResponseMode::FormPost,
            _ => unreachable!("base_mode called on JARM mode"),
        }
    }
}

/// The result of `authorize_inner`: either a redirect URL or an HTML form page.
#[derive(Debug)]
enum AuthorizeResult {
    /// Standard HTTP redirect (query or fragment mode).
    Redirect(String),
    /// HTML auto-submitting form (form_post mode).
    FormPost { html: String },
    /// Interactive server-rendered page used to select an organization.
    Page { html: String },
}

impl IntoResponse for AuthorizeResult {
    fn into_response(self) -> Response {
        match self {
            Self::Redirect(url) => Redirect::temporary(&url).into_response(),
            Self::FormPost { html, .. } => Html(html).into_response(),
            Self::Page { html } => Html(html).into_response(),
        }
    }
}

fn merge_protected_authorize_params(
    params: &mut HashMap<String, String>,
    protected_params: impl IntoIterator<Item = (String, String)>,
    error_code: &str,
) -> Result<(), (String, String, String)> {
    for (key, value) in protected_params {
        if matches!(key.as_str(), "client_id" | "redirect_uri")
            && params.get(&key).is_some_and(|existing| existing != &value)
        {
            return Err((
                "/oidc/error".to_string(),
                error_code.to_string(),
                format!("{key} in protected request data must match the outer request"),
            ));
        }
        params.insert(key, value);
    }

    Ok(())
}

#[derive(Serialize, Deserialize)]
struct ConsentToken {
    user_id: uuid::Uuid,
    client_id: uuid::Uuid,
    scopes: Vec<String>,
    expires_at: i64,
}

fn create_consent_token(
    state: &OidcState,
    user_id: uuid::Uuid,
    client_id: uuid::Uuid,
    scopes: &[String],
) -> Result<String, OidcError> {
    let payload = ConsentToken {
        user_id,
        client_id,
        scopes: scopes.to_vec(),
        expires_at: jiff::Timestamp::now().as_second() + 300,
    };
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&payload).map_err(|error| OidcError::Internal(error.to_string()))?,
    );
    let key = state.decode_encryption_key()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)
        .map_err(|error| OidcError::Internal(error.to_string()))?;
    mac.update(encoded.as_bytes());
    Ok(format!(
        "{encoded}.{}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

fn verify_consent_token(
    state: &OidcState,
    value: &str,
    user_id: uuid::Uuid,
    client_id: uuid::Uuid,
    scopes: &[String],
) -> bool {
    let Some((encoded, signature)) = value.rsplit_once('.') else {
        return false;
    };
    let Ok(signature) = hex::decode(signature) else {
        return false;
    };
    let Ok(key) = state.decode_encryption_key() else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&key) else {
        return false;
    };
    mac.update(encoded.as_bytes());
    if mac.verify_slice(&signature).is_err() {
        return false;
    }
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded) else {
        return false;
    };
    let Ok(payload) = serde_json::from_slice::<ConsentToken>(&bytes) else {
        return false;
    };
    payload.user_id == user_id
        && payload.client_id == client_id
        && payload.scopes == scopes
        && payload.expires_at >= jiff::Timestamp::now().as_second()
}

fn render_consent_html(
    action: &str,
    params: &HashMap<String, String>,
    client_name: &str,
    scopes: &[String],
    token: &str,
) -> String {
    let hidden = params
        .iter()
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "request" | "request_uri" | "consent_action" | "consent_token"
            )
        })
        .map(|(key, value)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                html_escape(key),
                html_escape(value)
            )
        })
        .collect::<String>();
    let scope_items = scopes
        .iter()
        .map(|scope| {
            let description = match scope.as_str() {
                "openid" => "Sign you in and identify your account",
                "profile" => "View your name and profile information",
                "email" => "View your email address",
                "address" => "View your postal address",
                "phone" => "View your phone number",
                "offline_access" => "Keep access when you are away",
                _ => scope.as_str(),
            };
            format!("<li>{}</li>", html_escape(description))
        })
        .collect::<String>();
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Approve access</title><style>body{{font:16px system-ui;background:#f4f6f8;color:#182230;margin:0}}main{{max-width:560px;margin:8vh auto;background:white;padding:2rem;border-radius:12px;box-shadow:0 8px 30px #0002}}h1{{margin-top:0}}li{{margin:.75rem 0}}.actions{{display:flex;gap:.75rem;justify-content:flex-end;margin-top:2rem}}button{{padding:.7rem 1rem;border-radius:6px;border:1px solid #98a2b3;background:white;font-weight:600}}button[name=consent_action][value=allow]{{background:#175cd3;color:white;border-color:#175cd3}}</style></head><body><main><h1>Approve access</h1><p><strong>{}</strong> wants permission to:</p><ul>{}</ul><p>You can remove this access later from your account.</p><form method="get" action="{}">{}<input type="hidden" name="consent_token" value="{}"><div class="actions"><button name="consent_action" value="deny">Deny</button><button name="consent_action" value="allow">Allow</button></div></form></main></body></html>"#,
        html_escape(client_name),
        scope_items,
        html_escape(action),
        hidden,
        html_escape(token),
    )
}

/// Authorization endpoint handler.
/// Validates the request, generates an authorization code, and redirects back to the client.
///
/// Supports OIDC Core `prompt` and `max_age` parameters:
/// - `prompt=none`: Returns `login_required` if no authenticated session exists.
///   If a valid session cookie is present, the user is authenticated silently (SSO).
/// - `prompt=login`: Forces re-authentication (ignores session cookie, proceeds to login page).
/// - `prompt=consent`: Always asks the user to approve the requested access.
/// - `max_age`: If the user's auth_time exceeds max_age, requires re-authentication.
pub async fn authorize_handler(
    state: OidcState,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let state_param = params.get("state").cloned();
    match authorize_inner(state, &headers, params, None).await {
        Ok(result) => result.into_response(),
        Err((redirect_uri, error, description)) => {
            tracing::warn!("authorize failed: {} - {}", error, description);
            let url = build_error_url(
                &redirect_uri,
                &error,
                &description,
                state_param.as_deref(),
                ResponseMode::Query,
            );
            Redirect::temporary(&url).into_response()
        }
    }
}

/// Per-realm authorization endpoint handler (Keycloak-compatible).
///
/// Resolves the realm by name, then delegates to authorize_inner.
/// Path: /realms/{realm}/protocol/openid-connect/auth
pub async fn realm_authorize_handler(
    state: OidcState,
    realm: String,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let state_param = params.get("state").cloned();
    match authorize_inner(state, &headers, params, Some(&realm)).await {
        Ok(result) => result.into_response(),
        Err((redirect_uri, error, description)) => {
            tracing::warn!(
                "authorize failed for realm {}: {} - {}",
                realm,
                error,
                description
            );
            let url = build_error_url(
                &redirect_uri,
                &error,
                &description,
                state_param.as_deref(),
                ResponseMode::Query,
            );
            Redirect::temporary(&url).into_response()
        }
    }
}

async fn authorize_inner(
    state: OidcState,
    headers: &HeaderMap,
    params: HashMap<String, String>,
    realm_name: Option<&str>,
) -> Result<AuthorizeResult, (String, String, String)> {
    // Helper to build the correct login URL based on whether a realm is present
    let authorize_path = realm_name
        .map(|r| format!("/realms/{r}/protocol/openid-connect/auth"))
        .unwrap_or_else(|| "/oidc/authorize".to_string());
    let build_login_url = |return_to: &str, state: Option<&String>| {
        let mut url = if let Some(name) = realm_name {
            format!(
                "/realms/{}/login?return_to={}",
                name,
                urlencoding::encode(return_to)
            )
        } else {
            format!("/login?return_to={}", urlencoding::encode(return_to))
        };
        if let Some(s) = state {
            url.push_str(&format!("&state={}", urlencoding::encode(s)));
        }
        url
    };

    // A caller-supplied redirect URI is untrusted until the corresponding
    // client has been loaded and the URI is matched exactly against its
    // registration. Every error before that point stays on the local error
    // endpoint.
    let redirect_uri_param = params.get("redirect_uri").cloned();
    if redirect_uri_param
        .as_deref()
        .is_some_and(|uri| !uri.is_empty() && url::Url::parse(uri).is_err())
    {
        return Err((
            "/oidc/error".to_string(),
            "invalid_request".to_string(),
            "Invalid redirect_uri format".to_string(),
        ));
    }
    let redirect_uri = "/oidc/error".to_string();

    // --- Pushed Authorization Request (PAR) resolution ---
    let mut params = params;
    let original_par_params = params
        .get("request_uri")
        .is_some_and(|u| u.starts_with("urn:ietf:params:oauth:request_uri:"))
        .then(|| params.clone());
    let used_par = original_par_params.is_some();
    let is_consent_return = params.contains_key("consent_token");
    let mut par_id_to_consume: Option<uuid::Uuid> = None;
    let mut par_client_id: Option<uuid::Uuid> = None;
    if params.contains_key("request") && params.contains_key("request_uri") {
        return Err((
            "/oidc/error".to_string(),
            "invalid_request".to_string(),
            "request and request_uri MUST NOT be used together".to_string(),
        ));
    }
    if let Some(request_uri) = params.get("request_uri").cloned() {
        if let Some(token) = request_uri.strip_prefix("urn:ietf:params:oauth:request_uri:") {
            let mut conn = match state.connect().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("DB connection failed in authorize PAR lookup: {e}");
                    return Err((
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    ));
                }
            };

            match oidc_repository::repositories::par_repo::ParRepo
                .find_by_request_uri_token(&mut conn, token)
                .await
            {
                Ok(Some(par)) if !par.used && par.expires_at > jiff::Timestamp::now() => {
                    // RFC 9126 §4: discard untrusted outer query parameters when resolving PAR
                    // (keep only `client_id` for mismatch check and internal `consent_token` /
                    // `login_hint` browser-session helpers).
                    let outer_client_id = params.get("client_id").cloned();
                    let outer_consent_token = params.get("consent_token").cloned();
                    let outer_login_hint = params.get("login_hint").cloned();
                    params.clear();
                    if let Some(cid) = outer_client_id {
                        params.insert("client_id".to_string(), cid);
                    }
                    if let Some(ct) = outer_consent_token {
                        params.insert("consent_token".to_string(), ct);
                    }
                    if let Some(lh) = outer_login_hint {
                        params.insert("login_hint".to_string(), lh);
                    }
                    if let Some(stored) = par.request_params.as_object() {
                        let protected_params = stored
                            .iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())));
                        merge_protected_authorize_params(
                            &mut params,
                            protected_params,
                            "invalid_request",
                        )?;
                    }
                    params.remove("request_uri");
                    par_id_to_consume = Some(par.id);
                    par_client_id = Some(par.client_id);
                }
                Ok(Some(_)) => {
                    return Err((
                        redirect_uri.clone(),
                        "invalid_request".to_string(),
                        "The request_uri is expired or has already been used".to_string(),
                    ));
                }
                Ok(None) => {
                    return Err((
                        redirect_uri.clone(),
                        "invalid_request".to_string(),
                        "The request_uri was not found".to_string(),
                    ));
                }
                Err(e) => {
                    tracing::error!("DB error looking up PAR: {e}");
                    return Err((
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    ));
                }
            }
        } else {
            return Err((
                redirect_uri.clone(),
                "invalid_request".to_string(),
                "Invalid request_uri format".to_string(),
            ));
        }
    }

    // --- Encrypted Request Object resolution (OIDC Core §10) ---
    if let Some(request_jwe) = params.get("request").cloned() {
        let jwe_parts: Vec<&str> = request_jwe.split('.').collect();
        if jwe_parts.len() == 5 {
            // This is an encrypted request object (JWE)
            // Per OIDC Core §6.1: If both request and request_uri are present, return an error.
            if params.contains_key("request_uri") {
                return Err((
                    redirect_uri.clone(),
                    "invalid_request".to_string(),
                    "request and request_uri MUST NOT be used together".to_string(),
                ));
            }

            // The client_id must be present either in params or we need it to look up the client
            let request_client_id = params.get("client_id").cloned();

            let effective_client_id = request_client_id.ok_or_else(|| {
                (
                    redirect_uri.clone(),
                    "invalid_request".to_string(),
                    "Missing client_id".to_string(),
                )
            })?;

            // Look up the client to get its encryption keys
            let mut conn_for_enc = match state.connect().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("DB connection failed in authorize request object lookup: {e}");
                    return Err((
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    ));
                }
            };

            let client_for_enc = ClientRepo
                .find_by_client_id(&mut conn_for_enc, &effective_client_id)
                .await
                .map_err(|_| {
                    (
                        redirect_uri.clone(),
                        "invalid_client".to_string(),
                        "Client not found".to_string(),
                    )
                })?
                .ok_or_else(|| {
                    (
                        redirect_uri.clone(),
                        "invalid_client".to_string(),
                        "Client not found".to_string(),
                    )
                })?;

            // Decrypt the JWE using the client's configured encryption keys
            let enc_alg = client_for_enc.request_object_encryption_alg.as_deref();
            if enc_alg.is_none() {
                return Err((
                    redirect_uri.clone(),
                    "invalid_request_object".to_string(),
                    "Client has no request object encryption configured".to_string(),
                ));
            }

            // Get the appropriate decryption key based on algorithm
            let symmetric_key: Option<Vec<u8>> = match enc_alg {
                Some("dir") => match &client_for_enc.request_object_encryption_key_encrypted {
                    Some(encrypted) => Some(
                        state
                            .decrypt_client_encryption_key(encrypted)
                            .map_err(|e| {
                                (
                                    redirect_uri.clone(),
                                    "invalid_request_object".to_string(),
                                    format!("Failed to decrypt request object key: {e}"),
                                )
                            })?,
                    ),
                    None => {
                        return Err((
                            redirect_uri.clone(),
                            "invalid_request_object".to_string(),
                            "Client has dir encryption configured but no encryption key"
                                .to_string(),
                        ));
                    }
                },
                _ => None,
            };

            let rsa_pem = client_for_enc.request_object_encryption_key_pem.as_deref();

            // Enforce that the JWE protected header `alg` strictly matches the client's
            // configured `request_object_encryption_alg` (prevents algorithm confusion).
            if let Some(expected_alg) = enc_alg {
                use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
                let hdr_bytes = URL_SAFE_NO_PAD.decode(jwe_parts[0]).map_err(|_| {
                    (
                        redirect_uri.clone(),
                        "invalid_request_object".to_string(),
                        "Invalid JWE protected header".to_string(),
                    )
                })?;
                let hdr: serde_json::Value = serde_json::from_slice(&hdr_bytes).map_err(|_| {
                    (
                        redirect_uri.clone(),
                        "invalid_request_object".to_string(),
                        "Invalid JWE protected header JSON".to_string(),
                    )
                })?;
                if hdr.get("alg").and_then(|v| v.as_str()) != Some(expected_alg) {
                    return Err((
                        redirect_uri.clone(),
                        "invalid_request_object".to_string(),
                        "Request object JWE alg does not match client configuration".to_string(),
                    ));
                }
            }

            // Decrypt the JWE
            let decrypted =
                oidc_core::utils::decrypt_jwe(&request_jwe, symmetric_key.as_deref(), rsa_pem)
                    .map_err(|e| {
                        (
                            redirect_uri.clone(),
                            "invalid_request_object".to_string(),
                            format!("Request object decryption failed: {e}"),
                        )
                    })?;

            // The decrypted content should be a signed JWT (nested JWT: sign then encrypt)
            // Replace the request parameter with the decrypted signed JWT
            params.insert("request".to_string(), decrypted);
        }
    }

    // --- Signed Request Object resolution (OIDC Core §6) ---
    if let Some(request_jwt) = params.get("request").cloned() {
        // Per OIDC Core §6.1: If both request and request_uri are present, return an error.
        // Since request_uri was already resolved above, if we reach here with both,
        // it means request_uri was present and resolved — reject.
        if params.contains_key("request_uri") {
            return Err((
                redirect_uri.clone(),
                "invalid_request".to_string(),
                "request and request_uri MUST NOT be used together".to_string(),
            ));
        }

        // The client_id must be present either in params or in the JWT
        let request_client_id = params.get("client_id").cloned();

        // Parse the request object header/claims without verification to get client_id if missing
        let (_header, unverified_claims, _signing_input, _signature) =
            crate::tokens::jwt_service::JwtTokenService::parse_client_assertion_unverified(
                &request_jwt,
            )
            .map_err(|e| {
                (
                    redirect_uri.clone(),
                    "invalid_request_object".to_string(),
                    format!("Request object parse error: {e}"),
                )
            })?;

        if let Some(client_id) = request_client_id.as_deref()
            && !unverified_claims.iss.is_empty()
            && client_id != unverified_claims.iss
        {
            return Err((
                "/oidc/error".to_string(),
                "invalid_request_object".to_string(),
                "client_id in request object must match the outer request".to_string(),
            ));
        }

        // Determine client_id: from params first, then from JWT iss
        let effective_client_id = request_client_id
            .as_deref()
            .or(Some(unverified_claims.iss.as_str()))
            .ok_or_else(|| {
                (
                    redirect_uri.clone(),
                    "invalid_request".to_string(),
                    "Missing client_id".to_string(),
                )
            })?;

        // Look up the client to get its JWKS
        let mut conn_for_jwks = match state.connect().await {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("DB connection failed in authorize request object lookup: {e}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".to_string(),
                    "An internal error occurred".to_string(),
                ));
            }
        };

        let client_for_jwks = ClientRepo
            .find_by_client_id(&mut conn_for_jwks, effective_client_id)
            .await
            .map_err(|_| {
                (
                    redirect_uri.clone(),
                    "invalid_client".to_string(),
                    "Client not found".to_string(),
                )
            })?
            .ok_or_else(|| {
                (
                    redirect_uri.clone(),
                    "invalid_client".to_string(),
                    "Client not found".to_string(),
                )
            })?;

        let client_jwks = client_for_jwks.jwks.as_ref().ok_or_else(|| {
            (
                redirect_uri.clone(),
                "invalid_request".to_string(),
                "Client has no JWKS for request object verification".to_string(),
            )
        })?;

        // Verify and extract claims from the request object
        let request_claims = crate::tokens::request_object::verify_request_object(
            &request_jwt,
            client_jwks,
            &state.issuer,
            effective_client_id,
            jiff::Timestamp::now().as_second(),
        )
        .map_err(|e| {
            (
                redirect_uri.clone(),
                "invalid_request_object".to_string(),
                format!("Request object verification failed: {e}"),
            )
        })?;

        // Merge: request object claims override query params per OIDC Core §6.2
        // But certain parameters (client_id, redirect_uri) must match between query and JWT.
        merge_protected_authorize_params(&mut params, request_claims, "invalid_request_object")?;
    }

    // Validate the final client_id/redirect_uri pair after PAR/JAR protected
    // parameters have been resolved, but before any error may be redirected
    // to a relying party.
    let requested_redirect_uri = params
        .get("redirect_uri")
        .filter(|uri| !uri.is_empty() && url::Url::parse(uri).is_ok())
        .cloned()
        .ok_or_else(|| {
            (
                "/oidc/error".to_string(),
                "invalid_request".to_string(),
                "Missing or invalid redirect_uri".to_string(),
            )
        })?;
    let client_id_str = params.get("client_id").ok_or_else(|| {
        (
            "/oidc/error".to_string(),
            "invalid_request".to_string(),
            "Missing client_id".to_string(),
        )
    })?;

    let mut conn = match state.connect().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("DB connection failed in authorize: {e}");
            return Err((
                "/oidc/error".to_string(),
                "server_error".to_string(),
                "An internal error occurred".to_string(),
            ));
        }
    };

    let realm_id = if let Some(name) = realm_name {
        let realm = match RealmRepo.find_by_name(&mut conn, name).await {
            Ok(Some(realm)) => realm,
            _ => {
                return Err((
                    "/oidc/error".to_string(),
                    "invalid_request".to_string(),
                    "Realm not found".to_string(),
                ));
            }
        };
        if !realm.enabled {
            return Err((
                "/oidc/error".to_string(),
                "access_denied".to_string(),
                "Realm is disabled".to_string(),
            ));
        }
        realm.id
    } else {
        uuid::Uuid::nil()
    };
    let client = if realm_id != uuid::Uuid::nil() {
        ClientRepo
            .find_by_client_id_in_realm(&mut conn, client_id_str, realm_id)
            .await
    } else {
        ClientRepo.find_by_client_id(&mut conn, client_id_str).await
    }
    .map_err(|e| {
        tracing::error!("DB error finding client in authorize: {e}");
        (
            "/oidc/error".to_string(),
            "server_error".to_string(),
            "An internal error occurred".to_string(),
        )
    })?
    .ok_or_else(|| {
        (
            "/oidc/error".to_string(),
            "invalid_client".to_string(),
            "Client not found".to_string(),
        )
    })?;

    if !client.enabled {
        return Err((
            "/oidc/error".to_string(),
            "unauthorized_client".to_string(),
            "Client is disabled".to_string(),
        ));
    }
    if !client.redirect_uris.contains(&requested_redirect_uri) {
        return Err((
            "/oidc/error".to_string(),
            "invalid_request".to_string(),
            "Invalid redirect_uri".to_string(),
        ));
    }
    let redirect_uri = requested_redirect_uri;

    // --- Parameter extraction ---
    let response_type_raw = params.get("response_type").ok_or_else(|| {
        (
            redirect_uri.clone(),
            "invalid_request".to_string(),
            "Missing response_type".to_string(),
        )
    })?;

    let response_type = match ResponseType::parse(response_type_raw) {
        Ok(rt) => rt,
        Err(_) => {
            return Err((
                redirect_uri.clone(),
                "unsupported_response_type".to_string(),
                "Invalid or unsupported response_type".to_string(),
            ));
        }
    };

    // --- response_mode parameter (RFC 9101 JARM) ---
    let response_mode_param = params.get("response_mode").cloned();
    let parsed_response_mode = match response_mode_param.as_deref() {
        Some(rm) => match ParsedResponseMode::parse(rm) {
            Some(prm) => Some(prm),
            None => {
                return Err((
                    redirect_uri.clone(),
                    "invalid_request".to_string(),
                    format!("Unsupported response_mode: {}", rm),
                ));
            }
        },
        None => None,
    };

    // Determine whether this is a JARM request
    let is_jarm = parsed_response_mode
        .as_ref()
        .is_some_and(|prm| prm.is_jarm());

    // Determine the effective delivery mode
    let effective_mode = match &parsed_response_mode {
        Some(prm) if prm.is_jarm() => {
            // For JARM, resolve the base delivery mode
            match prm.jarm_base_mode() {
                Some(mode) => mode,
                None => {
                    // `jwt` without prefix: use default based on response_type
                    if response_type.is_implicit_or_hybrid() {
                        ResponseMode::Fragment
                    } else {
                        ResponseMode::Query
                    }
                }
            }
        }
        Some(prm) => prm.base_mode(),
        None => {
            // No response_mode specified: use default based on response_type
            if response_type.is_implicit_or_hybrid() {
                ResponseMode::Fragment
            } else {
                ResponseMode::Query
            }
        }
    };

    let scope = params.get("scope").unwrap_or(&"openid".to_string()).clone();
    let state_param = params.get("state").cloned();
    // PKCE is required for authorization-code and hybrid flows (with code).
    // It is optional for pure implicit flows (no code), but we require it
    // for all flows that issue a code.
    let code_challenge = params.get("code_challenge").cloned();
    let code_challenge_method = params.get("code_challenge_method").cloned();

    // When a client supplies PKCE parameters, validate that only S256 is used.
    // Mandatory PKCE is enforced below based on `client.pkce_required`.
    if response_type.has_code() && code_challenge.is_some() {
        let ccm = code_challenge_method.as_ref().ok_or_else(|| {
            (
                redirect_uri.clone(),
                "invalid_request".to_string(),
                "Missing code_challenge_method".to_string(),
            )
        })?;
        if ccm != "S256" {
            return Err((
                redirect_uri.clone(),
                "invalid_request".to_string(),
                "Only S256 code_challenge_method is supported".to_string(),
            ));
        }
    }

    let nonce = params.get("nonce").cloned();

    // --- display parameter handling (OIDC Core §3.1.2.1) ---
    let display = params.get("display").cloned();

    // --- claims parameter handling (OIDC Core §5.5) ---
    let claims_request: Option<serde_json::Value> = params
        .get("claims")
        .and_then(|c| serde_json::from_str(c).ok());

    // --- acr_values parameter handling (OIDC Core §3.1.2.1) ---
    let acr_values: Vec<String> = params
        .get("acr_values")
        .map(|v| v.split(' ').map(|s| s.to_string()).collect())
        .unwrap_or_default();

    // --- claims_locales parameter handling (OIDC Core §3.1.2.1 / §5.2) ---
    let claims_locales: Vec<String> = params
        .get("claims_locales")
        .map(|v| v.split(' ').map(|s| s.to_string()).collect())
        .unwrap_or_default();

    // --- id_token_hint parameter handling (OIDC Core §3.1.2.1) ---
    // Per OIDC Core §3.1.2.1: "id_token_hint" is a hint about the identity
    // of the end-user the RP wants to authenticate. If present, the OP
    // should check if the authenticated user matches the hint.
    let id_token_hint_subject: Option<String> = if let Some(hint) =
        params.get("id_token_hint").cloned()
    {
        // Best-effort verification: extract the `sub` claim from the hint.
        // Per OIDC Core §3.1.2.1, the OP MAY verify the signature.
        match state.verify_id_token_any_issuer(&hint).await {
            Ok(subject) => Some(subject),
            Err(e) => {
                tracing::warn!("id_token_hint verification failed (proceeding without hint): {e}");
                // If verification fails, try to extract sub from the JWT payload
                // without verification (the hint is advisory per spec)
                extract_sub_from_jwt_payload(&hint)
            }
        }
    } else {
        None
    };

    // --- authorization_details parameter handling (RFC 9396 RAR) ---
    let authorization_details: Option<serde_json::Value> = params
        .get("authorization_details")
        .and_then(|v| serde_json::from_str(v).ok())
        .filter(|v: &serde_json::Value| v.is_array());
    if let Some(ref details) = authorization_details {
        // Validate each element has a "type" field per RFC 9396 §2
        if let Some(arr) = details.as_array() {
            for item in arr {
                if !item.is_object()
                    || !item.get("type").is_some_and(|t| {
                        t.is_string() && !t.as_str().unwrap_or_default().is_empty()
                    })
                {
                    return Err((
                        redirect_uri.clone(),
                        "invalid_request".to_string(),
                        "Each authorization_detail must have a non-empty 'type' field".to_string(),
                    ));
                }
            }
        }
    }

    // --- resource parameter handling (RFC 8707 Resource Indicators) ---
    // The `resource` parameter can appear multiple times.
    // Each value must be an absolute URI per RFC 8707 §2.
    let resource_params: Vec<String> = params
        .iter()
        .filter(|(k, _)| k.as_str() == "resource")
        .map(|(_, v)| v.clone())
        .collect();
    for res in &resource_params {
        if url::Url::parse(res).is_err() || !res.contains(':') {
            return Err((
                redirect_uri.clone(),
                "invalid_target".to_string(),
                "Each resource must be an absolute URI".to_string(),
            ));
        }
        if res.len() > 512 {
            return Err((
                redirect_uri.clone(),
                "invalid_target".to_string(),
                "Resource URI must not exceed 512 characters".to_string(),
            ));
        }
    }

    if state.require_par && !used_par && !is_consent_return {
        return Err((
            redirect_uri.clone(),
            "invalid_request".to_string(),
            "Pushed authorization request (request_uri) is required".to_string(),
        ));
    }
    if state.require_par
        && (!response_type.has_code() || response_type.has_token() || response_type.has_id_token())
    {
        return Err((
            redirect_uri.clone(),
            "unsupported_response_type".to_string(),
            "Only response_type=code is permitted when PAR enforcement is enabled".to_string(),
        ));
    }

    if client.pkce_required {
        let ccm = code_challenge_method.as_deref().unwrap_or("");
        if ccm != "S256" {
            return Err((
                redirect_uri.clone(),
                "invalid_request".to_string(),
                "PKCE S256 required".to_string(),
            ));
        }
    }

    // --- Scope validation ---
    let requested_scopes: Vec<String> = scope.split(' ').map(|s| s.to_string()).collect();
    let requested_scopes = oidc_repository::repositories::scope_repo::ScopeRepo
        .resolve_names_for_client(
            &mut conn,
            client.id,
            &requested_scopes,
            &client.allowed_scopes,
        )
        .await
        .map_err(|_| {
            (
                redirect_uri.clone(),
                "invalid_scope".to_string(),
                "A requested scope is not allowed for this client".to_string(),
            )
        })?;

    // Require "openid" scope for OIDC
    if !requested_scopes.contains(&"openid".to_string()) {
        return Err((
            redirect_uri.clone(),
            "invalid_scope".to_string(),
            "The 'openid' scope is required".to_string(),
        ));
    }
    let offline_access_requested = requested_scopes
        .iter()
        .any(|scope| scope == "offline_access");
    if offline_access_requested && !response_type.has_code() {
        return Err((
            redirect_uri.clone(),
            "invalid_scope".to_string(),
            "The 'offline_access' scope requires an authorization code flow".to_string(),
        ));
    }

    // --- prompt parameter handling (OIDC Core §3.1.2.1) ---
    let prompt_values: Vec<&str> = params
        .get("prompt")
        .map(|p| p.split(' ').collect())
        .unwrap_or_default();

    // prompt=login forces re-authentication — skip session cookie lookup.
    let force_login = prompt_values.contains(&"login");

    // Try to resolve the user from the session cookie (supports HKDF + key rotation ring).
    let cookie_session_id = if !force_login {
        match state.decode_encryption_key_ring() {
            Ok(ring) => session_cookie::extract_session_id_from_headers_with_ring(headers, &ring),
            Err(e) => {
                tracing::warn!("Failed to decode encryption key ring: {e}");
                None
            }
        }
    } else {
        None
    };

    // Look up the session and user from the cookie.
    let cookie_user = if let Some(ref session_id_str) = cookie_session_id {
        if let Ok(sid) = uuid::Uuid::parse_str(session_id_str) {
            match SessionRepo.find_by_id(&mut conn, sid).await {
                Ok(Some(session))
                    if !session.revoked
                        && !session.family_revoked
                        && session.expires_at > jiff::Timestamp::now()
                        && session.realm_id == client.realm_id =>
                {
                    // Session is valid and belongs to the target client's realm.
                    if let Some(user_id) = session.user_id {
                        match UserRepo.find_by_id(&mut conn, user_id).await {
                            Ok(Some(u)) if u.enabled && u.realm_id == client.realm_id => Some(u),
                            Ok(Some(_)) => {
                                tracing::warn!(
                                    "User {} is disabled, ignoring session cookie",
                                    user_id
                                );
                                None
                            }
                            Ok(None) => {
                                tracing::warn!(
                                    "User {} not found, ignoring session cookie",
                                    user_id
                                );
                                None
                            }
                            Err(e) => {
                                tracing::error!("DB error finding user from session cookie: {e}");
                                None
                            }
                        }
                    } else {
                        tracing::debug!(
                            "Session {} has no user (client_credentials grant), ignoring",
                            session.id
                        );
                        None
                    }
                }
                Ok(Some(_)) => {
                    tracing::debug!("Session {} is revoked or expired, ignoring", sid);
                    None
                }
                Ok(None) => {
                    tracing::debug!("Session {} not found, ignoring", sid);
                    None
                }
                Err(e) => {
                    tracing::error!("DB error finding session from cookie: {e}");
                    None
                }
            }
        } else {
            tracing::debug!("Invalid UUID in session cookie: {session_id_str}");
            None
        }
    } else {
        None
    };

    // prompt=none: If the user is not authenticated, return login_required.
    if prompt_values.contains(&"none") && cookie_user.is_none() {
        return Err((
            redirect_uri.clone(),
            "login_required".to_string(),
            "The Authorization Server requires End-User authentication.".to_string(),
        ));
    }
    // prompt=consent: Pass-through — we auto-consent for now.

    // --- max_age parameter handling (OIDC Core §3.1.2.1) ---
    // If max_age is specified and the user's auth_time exceeds it, require
    // re-authentication.
    if let Some(max_age_str) = params.get("max_age")
        && let Ok(max_age) = max_age_str.parse::<i64>()
        && max_age >= 0
    {
        // If we have a session cookie, check auth_time via session creation time.
        if cookie_user.is_some() {
            // The session's created_at serves as a proxy for auth_time.
            // We look up the session again to check the time.
            if let Some(ref session_id_str) = cookie_session_id
                && let Ok(sid) = uuid::Uuid::parse_str(session_id_str)
                && let Ok(Some(session)) = SessionRepo.find_by_id(&mut conn, sid).await
            {
                let auth_age = (jiff::Timestamp::now() - session.created_at).as_secs();
                if auth_age > max_age {
                    // Session is too old — require re-authentication.
                    let login_url = build_login_url(
                        &format!(
                            "{authorize_path}?{}",
                            serde_urlencoded::to_string(
                                original_par_params.as_ref().unwrap_or(&params),
                            )
                            .unwrap_or_default()
                        ),
                        state_param.as_ref(),
                    );
                    return Ok(AuthorizeResult::Redirect(login_url));
                }
            }
        } else {
            let login_url = build_login_url(
                &format!(
                    "{authorize_path}?{}",
                    serde_urlencoded::to_string(original_par_params.as_ref().unwrap_or(&params))
                        .unwrap_or_default()
                ),
                state_param.as_ref(),
            );
            return Ok(AuthorizeResult::Redirect(login_url));
        }
    }

    // --- User authentication ---
    // Account hints do not authenticate a user. A valid server session is required.
    let user = if let Some(ref user) = cookie_user {
        user.clone()
    } else {
        let login_url = build_login_url(
            &format!(
                "{authorize_path}?{}",
                serde_urlencoded::to_string(original_par_params.as_ref().unwrap_or(&params))
                    .unwrap_or_default()
            ),
            state_param.as_ref(),
        );
        return Ok(AuthorizeResult::Redirect(login_url));
    };
    if !user.enabled {
        return Err((
            redirect_uri.clone(),
            "access_denied".to_string(),
            "User account is disabled".to_string(),
        ));
    }
    if let Ok(Some(user_realm)) = RealmRepo.find_by_id(&mut conn, user.realm_id).await {
        match crate::endpoints::required_actions::pending_actions(&mut conn, &user, &user_realm)
            .await
        {
            Ok(actions) if !actions.is_empty() => {
                if prompt_values.contains(&"none") {
                    return Err((
                        redirect_uri.clone(),
                        "interaction_required".into(),
                        "The user must complete required account actions".into(),
                    ));
                }
                let login_url = build_login_url(
                    &format!(
                        "{authorize_path}?{}",
                        serde_urlencoded::to_string(
                            original_par_params.as_ref().unwrap_or(&params),
                        )
                        .unwrap_or_default()
                    ),
                    state_param.as_ref(),
                );
                return Ok(AuthorizeResult::Redirect(login_url));
            }
            Err(error) => {
                tracing::error!("Failed to evaluate required actions: {error}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".into(),
                    "An internal error occurred".into(),
                ));
            }
            _ => {}
        }
    }
    if oidc_repository::repositories::organization_repo::OrganizationRepo
        .is_managed_user_blocked(&mut conn, user.id)
        .await
        .map_err(|error| {
            tracing::error!("Failed to validate managed organization membership: {error}");
            (
                redirect_uri.clone(),
                "server_error".to_string(),
                "An internal error occurred".to_string(),
            )
        })?
    {
        return Err((
            redirect_uri.clone(),
            "access_denied".to_string(),
            "The account organization is disabled".to_string(),
        ));
    }

    if let Err(error) = crate::organization_claims::resolve_organization_claim(
        &mut conn,
        user.id,
        client.id,
        &requested_scopes,
    )
    .await
    {
        if matches!(error, oidc_core::OidcError::AccountSelectionRequired(_))
            && !prompt_values.contains(&"none")
        {
            let organizations = oidc_repository::repositories::organization_repo::OrganizationRepo
                .find_enabled_by_user_id(&mut conn, user.id)
                .await
                .map_err(|error| {
                    tracing::error!("Failed to list organizations for selection: {error}");
                    (
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    )
                })?;
            return Ok(AuthorizeResult::Page {
                html: render_organization_selection_html(&params, &organizations),
            });
        }
        let (code, description) = match error {
            oidc_core::OidcError::InvalidScope(message) => ("invalid_scope", message),
            oidc_core::OidcError::AccountSelectionRequired(message) => {
                ("account_selection_required", message)
            }
            error => {
                tracing::error!("Failed to validate organization scope: {error}");
                ("server_error", "An internal error occurred".to_string())
            }
        };
        return Err((redirect_uri.clone(), code.to_string(), description));
    }

    // --- id_token_hint validation (OIDC Core §3.1.2.1) ---
    // If id_token_hint was provided, check if the authenticated user matches the hint.
    // Per OIDC Core §3.1.2.2: If the end-user identified by the hint is not already
    // logged in or is logged in with a different account, the OP SHOULD return
    // login_required or account_selection_required.
    if let Some(ref hint_subject) = id_token_hint_subject {
        let user_subject = user.id.to_string();
        if hint_subject != &user_subject {
            tracing::warn!(
                "id_token_hint subject ({}) does not match authenticated user ({})",
                hint_subject,
                user_subject
            );
            if prompt_values.contains(&"none") {
                return Err((
                    redirect_uri.clone(),
                    "account_selection_required".to_string(),
                    "The end-user identified by the id_token_hint is not the currently authenticated user.".to_string(),
                ));
            }
            // Without prompt=none, redirect to login so the user can select the correct account
            let login_url = build_login_url(
                &format!(
                    "{authorize_path}?{}",
                    serde_urlencoded::to_string(original_par_params.as_ref().unwrap_or(&params))
                        .unwrap_or_default()
                ),
                state_param.as_ref(),
            );
            return Ok(AuthorizeResult::Redirect(login_url));
        }
    }

    // --- User consent ---
    let saved_consent = UserConsentRepo
        .find(&mut conn, user.id, client.id)
        .await
        .map_err(|error| {
            tracing::error!("Failed to load user consent: {error}");
            (
                redirect_uri.clone(),
                "server_error".to_string(),
                "An internal error occurred".to_string(),
            )
        })?;
    let already_granted = saved_consent.as_ref().is_some_and(|consent| {
        requested_scopes
            .iter()
            .all(|scope| consent.scopes.contains(scope))
    });
    let consent_token = params.get("consent_token");
    let consent_action = params.get("consent_action").map(String::as_str);
    let submitted = consent_token.is_some() || consent_action.is_some();
    let valid_submission = consent_token.is_some_and(|token| {
        verify_consent_token(&state, token, user.id, client.id, &requested_scopes)
    });
    if submitted && !valid_submission {
        return Err((
            redirect_uri.clone(),
            "invalid_request".to_string(),
            "The consent request is invalid or expired".to_string(),
        ));
    }
    match consent_action {
        Some("deny") if valid_submission => {
            return Err((
                redirect_uri.clone(),
                "access_denied".to_string(),
                "The user denied the request".to_string(),
            ));
        }
        Some("allow") if valid_submission => {
            UserConsentRepo
                .grant(
                    &mut conn,
                    user.id,
                    user.realm_id,
                    client.id,
                    &requested_scopes,
                )
                .await
                .map_err(|error| {
                    tracing::error!("Failed to save user consent: {error}");
                    (
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    )
                })?;
        }
        _ if prompt_values.contains(&"none") && (offline_access_requested || !already_granted) => {
            return Err((
                redirect_uri.clone(),
                "consent_required".to_string(),
                "The user has not approved the requested access".to_string(),
            ));
        }
        _ if offline_access_requested || prompt_values.contains(&"consent") || !already_granted => {
            let token = create_consent_token(&state, user.id, client.id, &requested_scopes)
                .map_err(|error| {
                    tracing::error!("Failed to create consent token: {error}");
                    (
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    )
                })?;
            let action = realm_name
                .map(|realm| format!("/realms/{realm}/protocol/openid-connect/auth"))
                .unwrap_or_else(|| "/oidc/authorize".into());
            return Ok(AuthorizeResult::Page {
                html: render_consent_html(
                    &action,
                    &params,
                    &client.name,
                    &requested_scopes,
                    &token,
                ),
            });
        }
        _ => {}
    }

    // --- acr_values validation and resolution (OIDC Core §3.1.2.1 / §3.1.2.2) ---
    // Retain the assurance established by the authenticated browser session.
    let assurance_session = if let Some(ref id) = cookie_session_id {
        match uuid::Uuid::parse_str(id) {
            Ok(id) => SessionRepo.find_by_id(&mut conn, id).await.ok().flatten(),
            Err(_) => None,
        }
    } else {
        None
    };
    let auth_flow = RealmRepo
        .find_by_id(&mut conn, user.realm_id)
        .await
        .ok()
        .flatten()
        .map(|realm| oidc_core::models::AuthenticationFlowConfig::from_realm_config(&realm.config))
        .unwrap_or_default();
    let step_up = auth_flow.enabled
        && auth_flow.step_up.enabled
        && (auth_flow.step_up.client_ids.is_empty()
            || auth_flow
                .step_up
                .client_ids
                .iter()
                .any(|v| v == &client.client_id))
        && (auth_flow.step_up.scopes.is_empty()
            || auth_flow
                .step_up
                .scopes
                .iter()
                .any(|v| requested_scopes.contains(v)));
    let step_up_satisfied = assurance_session.as_ref().is_some_and(|session| {
        session.acr == oidc_core::utils::ACR_SILVER
            && auth_flow
                .step_up
                .max_auth_age_seconds
                .is_none_or(|max| (jiff::Timestamp::now() - session.created_at).as_secs() <= max)
    });
    if step_up && !step_up_satisfied {
        if prompt_values.contains(&"none") {
            return Err((
                redirect_uri.clone(),
                "interaction_required".into(),
                "Multi-factor authentication is required for this request".into(),
            ));
        }
        let login_url = build_login_url(
            &format!(
                "{authorize_path}?{}",
                serde_urlencoded::to_string(original_par_params.as_ref().unwrap_or(&params))
                    .unwrap_or_default()
            ),
            state_param.as_ref(),
        );
        return Ok(AuthorizeResult::Redirect(login_url));
    }
    let auth_method = if assurance_session
        .as_ref()
        .is_some_and(|session| session.acr == oidc_core::utils::ACR_SILVER)
    {
        "mfa"
    } else {
        "pwd"
    };
    let mut resolved_acr_amr = match oidc_core::utils::resolve_acr_amr(auth_method, &acr_values) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("ACR resolution failed: {e}");
            // Per OIDC Core §3.1.2.2, if the requested ACR cannot be satisfied,
            // the OP MUST return login_required.
            return Err((
                redirect_uri.clone(),
                "login_required".to_string(),
                format!("Cannot satisfy requested ACR values: {e}"),
            ));
        }
    };

    if let Some(session) = assurance_session {
        resolved_acr_amr.amr = session.amr;
    }

    // --- claims_locales resolution (OIDC Core §5.2) ---
    // Select the best matching locale for the user's claims.
    let resolved_locale = oidc_core::utils::resolve_locale(&user.locale, &claims_locales);

    // Consume PAR request_uri atomically only once authentication & consent have completed
    // (RFC 9126 §2.2: single-use enforcement under concurrency + client binding check).
    if let Some(expected_par_client_id) = par_client_id
        && expected_par_client_id != client.id
    {
        return Err((
            redirect_uri.clone(),
            "invalid_request".to_string(),
            "The request_uri was not issued to this client".to_string(),
        ));
    }
    if let Some(par_id) = par_id_to_consume {
        match oidc_repository::repositories::par_repo::ParRepo
            .mark_used(&mut conn, par_id)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return Err((
                    redirect_uri.clone(),
                    "invalid_request".to_string(),
                    "The request_uri is expired or has already been used".to_string(),
                ));
            }
            Err(e) => {
                tracing::error!("DB error consuming PAR: {e}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".to_string(),
                    "An internal error occurred".to_string(),
                ));
            }
        }
    }

    // --- Generate authorization code ---
    let code_value = generate_auth_code().map_err(|e| {
        tracing::error!("Failed to generate auth code: {e}");
        (
            redirect_uri.clone(),
            "server_error".to_string(),
            "An internal error occurred".to_string(),
        )
    })?;
    let expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(60); // 60 seconds per plan

    // --- For implicit/hybrid flows, issue tokens directly ---
    // For pure authorization code flow, persist a code.
    let mut redirect_fragments: Vec<String> = Vec::new();

    if response_type.has_code() {
        let auth_code = AuthCode {
            id: generate_uuid_v7(),
            code: code_value.clone(),
            client_id: client.id,
            user_id: user.id,
            realm_id: client.realm_id,
            redirect_uri: redirect_uri.clone(),
            scope: requested_scopes.clone(),
            code_challenge: code_challenge.clone().unwrap_or_default(),
            code_challenge_method: oidc_core::models::CodeChallengeMethod::S256,
            nonce: nonce.clone(),
            used: false,
            claims_request,
            display,
            response_type,
            acr_values,
            claims_locales,
            expires_at,
            response_mode: response_mode_param.clone(),
            authorization_details: authorization_details.clone(),
            resource: resource_params.clone(),
            auth_acr: Some(resolved_acr_amr.acr.clone()),
            auth_amr: resolved_acr_amr.amr.clone(),
        };

        match oidc_repository::repositories::auth_code_repo::AuthCodeRepo
            .create(&mut conn, &auth_code)
            .await
        {
            Ok(()) => {}
            Err(e) => {
                tracing::error!("DB error creating auth code in authorize: {e}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".to_string(),
                    "An internal error occurred".to_string(),
                ));
            }
        };

        redirect_fragments.push(format!("code={}", urlencoding::encode(&code_value)));
    }

    // Generate sid for session management (used in both implicit/hybrid ID tokens and session_state)
    let implicit_sid = oidc_core::utils::generate_sid().unwrap_or_default();

    if response_type.is_implicit_or_hybrid() {
        let token_svc = match state.token_service_for_realm(client.realm_id).await {
            Ok(svc) => svc,
            Err(e) => {
                tracing::error!("Token service error in authorize: {e}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".to_string(),
                    "An internal error occurred".to_string(),
                ));
            }
        };

        let subject = if client.subject_type == "pairwise" {
            let sector = oidc_core::utils::extract_sector_identifier(
                client.sector_identifier_uri.as_deref(),
                &client.redirect_uris,
            )
            .unwrap_or_default();
            oidc_core::utils::compute_pairwise_sub(
                &user.id.to_string(),
                &sector,
                &state.pairwise_salt,
            )
        } else {
            user.id.to_string()
        };
        let audience = client.client_id.clone();
        let organization = match crate::organization_claims::resolve_organization_claim(
            &mut conn,
            user.id,
            client.id,
            &requested_scopes,
        )
        .await
        {
            Ok(value) => value,
            Err(oidc_core::OidcError::InvalidScope(message)) => {
                return Err((redirect_uri.clone(), "invalid_scope".to_string(), message));
            }
            Err(oidc_core::OidcError::AccountSelectionRequired(message)) => {
                return Err((
                    redirect_uri.clone(),
                    "account_selection_required".to_string(),
                    message,
                ));
            }
            Err(error) => {
                tracing::error!("Failed to resolve organization claim: {error}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".to_string(),
                    "An internal error occurred".to_string(),
                ));
            }
        };
        let role_claims = match crate::role_claims::resolve_role_claims(&mut conn, user.id).await {
            Ok(value) => value,
            Err(error) => {
                tracing::error!("Failed to resolve effective role claims: {error}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".to_string(),
                    "An internal error occurred".to_string(),
                ));
            }
        };
        let include_access_roles = requested_scopes.iter().any(|scope| scope == "roles");
        let mapped_claims = crate::protocol_mappers::resolve_mapped_claims(
            &mut conn,
            client.id,
            Some(&user),
            &requested_scopes,
        )
        .await
        .map_err(|error| {
            tracing::error!("Failed to resolve protocol mappers: {error}");
            (
                redirect_uri.clone(),
                "server_error".to_string(),
                "An internal error occurred".to_string(),
            )
        })?;

        if response_type.has_token() {
            let access_token = match token_svc
                .issue_access_token_with_extra(
                    &subject,
                    &audience,
                    &requested_scopes,
                    None,
                    authorization_details.as_ref(),
                    Some(resource_params.as_slice()),
                    Some(oidc_core::traits::token_service::AccessTokenExtraClaims {
                        custom_claims: mapped_claims.access_token.clone(),
                        additional_audiences: mapped_claims.access_audiences.clone(),
                        organization: organization.clone(),
                        realm_access: include_access_roles
                            .then(|| role_claims.realm_access.clone())
                            .flatten(),
                        resource_access: include_access_roles
                            .then(|| role_claims.resource_access.clone())
                            .flatten(),
                        mtls_x5t_s256: None,
                        act: None,
                    }),
                )
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::error!("Failed to issue access token in authorize: {e}");
                    return Err((
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    ));
                }
            };

            let access_hash = oidc_core::utils::sha2_256_hex(&access_token);
            let session = oidc_core::models::Session {
                id: oidc_core::utils::generate_uuid_v7(),
                sid: implicit_sid.clone(),
                user_id: Some(user.id),
                realm_id: client.realm_id,
                client_id: client.id,
                grant_type: "implicit".to_string(),
                access_token_hash: access_hash,
                refresh_token_hash: None,
                id_token_jti: None,
                scope: requested_scopes.clone(),
                revoked: false,
                expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_mins(15),
                refresh_expires_at: None,
                offline_session: false,
                offline_max_expires_at: None,
                created_at: jiff::Timestamp::now(),
                auth_time: Some(jiff::Timestamp::now()),
                last_used_at: None,
                token_family_id: None,
                previous_session_id: None,
                rotated_at: None,
                reused_at: None,
                family_revoked: false,
                authorization_details: authorization_details.clone(),
                resource: resource_params.clone(),
                acr: resolved_acr_amr.acr.clone(),
                amr: resolved_acr_amr.amr.clone(),
            };

            if let Err(e) = oidc_repository::repositories::session_repo::SessionRepo
                .create(&mut conn, &session)
                .await
            {
                tracing::error!("DB error creating implicit session: {e}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".to_string(),
                    "An internal error occurred".to_string(),
                ));
            }

            redirect_fragments.push(format!(
                "access_token={}",
                urlencoding::encode(&access_token)
            ));
            redirect_fragments.push("token_type=Bearer".to_string());
            redirect_fragments.push("expires_in=900".to_string());
        }

        if response_type.has_id_token() {
            if nonce.as_deref().is_none_or(str::is_empty) {
                return Err((
                    redirect_uri.clone(),
                    "invalid_request".to_string(),
                    "nonce is required for implicit and hybrid id_token responses".to_string(),
                ));
            }
            let at_hash = if response_type.has_token() && !redirect_fragments.is_empty() {
                redirect_fragments.iter().find_map(|frag| {
                    frag.strip_prefix("access_token=").map(|at| {
                        token_svc.compute_token_hash(&urlencoding::decode(at).unwrap_or_default())
                    })
                })
            } else {
                None
            };
            let c_hash = response_type
                .has_code()
                .then(|| token_svc.compute_token_hash(&code_value));

            let id_token_extra = oidc_core::traits::token_service::IdTokenExtraClaims {
                custom_claims: mapped_claims.id_token,
                additional_audiences: mapped_claims.id_audiences,
                nonce: nonce.clone(),
                at_hash,
                c_hash,
                auth_time: Some(jiff::Timestamp::now().as_second()),
                sid: Some(implicit_sid.clone()),
                email: Some(user.email.clone()),
                email_verified: Some(user.email_verified),
                name: user.username.clone(),
                given_name: user.given_name.clone(),
                family_name: user.family_name.clone(),
                middle_name: user.middle_name.clone(),
                nickname: user.nickname.clone(),
                preferred_username: user.preferred_username.clone(),
                profile: user.profile.clone(),
                picture: user.picture.clone(),
                website: user.website.clone(),
                gender: user.gender.clone(),
                birthdate: user.birthdate.clone(),
                zoneinfo: user.zoneinfo.clone(),
                locale: Some(resolved_locale.clone()),
                phone_number: user.phone_number.clone(),
                phone_number_verified: user.phone_number_verified,
                updated_at: Some(user.updated_at.as_second()),
                acr: Some(resolved_acr_amr.acr.clone()),
                amr: Some(resolved_acr_amr.amr.clone()),
                // Set azp when resource indicators are present (OIDC Core §2, RFC 8707)
                azp: if resource_params.is_empty() {
                    None
                } else {
                    Some(client_id_str.to_string())
                },
                address: if requested_scopes.contains(&"address".to_string()) {
                    user.address_claim()
                } else {
                    None
                },
                roles: role_claims.roles,
                realm_access: role_claims.realm_access,
                resource_access: role_claims.resource_access,
                groups: None,
                organization,
                act: None,
            };

            let id_token = match token_svc
                .issue_id_token(&subject, &audience, Some(id_token_extra))
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::error!("Failed to issue ID token in authorize: {e}");
                    return Err((
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    ));
                }
            };

            // Optionally encrypt the ID token if the client has JWE configured
            let id_token = match crate::flows::maybe_encrypt_id_token(&state, &id_token, &client) {
                Ok(encrypted) => encrypted,
                Err(e) => {
                    tracing::error!("Failed to encrypt ID token in authorize: {e}");
                    return Err((
                        redirect_uri.clone(),
                        "server_error".to_string(),
                        "An internal error occurred".to_string(),
                    ));
                }
            };

            redirect_fragments.push(format!("id_token={}", urlencoding::encode(&id_token)));
        }
    }

    if let Some(s) = state_param {
        redirect_fragments.push(format!("state={}", urlencoding::encode(&s)));
    }

    // RFC 9207: OAuth 2.0 Authorization Server Issuer Identification (mandatory in FAPI 2.0)
    redirect_fragments.push(format!("iss={}", urlencoding::encode(&state.issuer)));

    // --- session_state (OIDC Session Management §3) ---
    // Compute session_state = SHA256(client_id + " " + sid + " " + origin) base64url
    // The sid comes from the session cookie (for SSO) or is derived from the session.
    // For the authorize endpoint, we use the cookie session's sid if available,
    // otherwise we generate a new one for the response.
    //
    // Note: The "OP browser session ID" in the spec maps to our `sid` field.
    // The RP will compare this session_state with the one computed by the
    // check session iframe to detect session changes.
    if let Some(op_browser_session_id) = cookie_session_id.as_ref() {
        // We have a session cookie — look up the sid from the session
        // For now, use the session_id from the cookie as the op_browser_session_id
        // (the actual sid is stored in the session record in the DB, but for
        // session_state computation, we use the same value the check_session
        // iframe will use — which is the cookie's session_id part)
        if let Some(origin) = oidc_core::utils::extract_origin(&redirect_uri) {
            let session_state = oidc_core::utils::compute_session_state(
                client_id_str,
                op_browser_session_id,
                &origin,
            );
            redirect_fragments.push(format!(
                "session_state={}",
                urlencoding::encode(&session_state)
            ));
        }
    }

    // --- Build the response based on response_mode ---
    if is_jarm {
        // JARM: wrap all response parameters in a JWT signed by the OP
        let jarm_jwt = match issue_jarm_jwt(
            &state,
            client.realm_id,
            &state.issuer,
            client_id_str,
            &redirect_fragments,
        )
        .await
        {
            Ok(jwt) => jwt,
            Err(e) => {
                tracing::error!("Failed to issue JARM JWT: {e}");
                return Err((
                    redirect_uri.clone(),
                    "server_error".to_string(),
                    "An internal error occurred".to_string(),
                ));
            }
        };

        match effective_mode {
            ResponseMode::Query => {
                let redirect = format!(
                    "{}?response={}",
                    redirect_uri,
                    urlencoding::encode(&jarm_jwt)
                );
                Ok(AuthorizeResult::Redirect(redirect))
            }
            ResponseMode::Fragment => {
                let redirect = format!(
                    "{}#response={}",
                    redirect_uri,
                    urlencoding::encode(&jarm_jwt)
                );
                Ok(AuthorizeResult::Redirect(redirect))
            }
            ResponseMode::FormPost => {
                let html = render_form_post_html(&redirect_uri, "response", &jarm_jwt);
                Ok(AuthorizeResult::FormPost { html })
            }
        }
    } else {
        // Non-JARM: deliver parameters directly
        match effective_mode {
            ResponseMode::Query => {
                let redirect = format!("{}?{}", redirect_uri, redirect_fragments.join("&"));
                Ok(AuthorizeResult::Redirect(redirect))
            }
            ResponseMode::Fragment => {
                let redirect = format!("{}#{}", redirect_uri, redirect_fragments.join("&"));
                Ok(AuthorizeResult::Redirect(redirect))
            }
            ResponseMode::FormPost => {
                // Build hidden input fields from the response parameters
                let fields: Vec<(String, String)> = redirect_fragments
                    .iter()
                    .filter_map(|frag| {
                        let (name, value) = frag.split_once('=')?;

                        Some((
                            name.to_string(),
                            urlencoding::decode(value).unwrap_or_default().to_string(),
                        ))
                    })
                    .collect();
                let html = render_form_post_multi_html(&redirect_uri, &fields);
                Ok(AuthorizeResult::FormPost { html })
            }
        }
    }
}

fn render_organization_selection_html(
    params: &HashMap<String, String>,
    organizations: &[oidc_core::models::Organization],
) -> String {
    let hidden = params
        .iter()
        .filter(|(name, _)| name.as_str() != "scope")
        .map(|(name, value)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                html_escape(name),
                html_escape(value)
            )
        })
        .collect::<String>();
    let base_scopes: Vec<String> = params
        .get("scope")
        .map(String::as_str)
        .unwrap_or("")
        .split_whitespace()
        .filter(|scope| *scope != "organization")
        .map(str::to_string)
        .collect();
    let choices = organizations.iter().map(|organization| {
        let mut scopes = base_scopes.clone();
        let organization_scope = format!("organization:{}", organization.alias);
        scopes.push(organization_scope);
        format!(
            "<button type=\"submit\" name=\"scope\" value=\"{}\"><strong>{}</strong><span>{}</span></button>",
            html_escape(&scopes.join(" ")), html_escape(&organization.name), html_escape(&organization.alias)
        )
    }).collect::<String>();
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Select organization</title><style>
body{{font-family:system-ui,sans-serif;background:#f8fafc;min-height:100vh;margin:0;display:grid;place-items:center}}main{{background:#fff;width:min(30rem,calc(100% - 2rem));padding:2rem;border-radius:.75rem;box-shadow:0 4px 18px #0001}}h1{{margin-top:0}}p{{color:#475569}}button{{display:flex;flex-direction:column;gap:.25rem;width:100%;text-align:left;padding:1rem;margin:.75rem 0;border:1px solid #cbd5e1;border-radius:.5rem;background:#fff;cursor:pointer}}button:hover{{border-color:#2563eb;background:#eff6ff}}span{{color:#64748b}}
</style></head><body><main><h1>Select an organization</h1><p>Choose the organization to use for this sign-in.</p><form method="get">{hidden}{choices}</form></main></body></html>"#
    )
}

fn generate_auth_code() -> Result<String, OidcError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| OidcError::Internal(format!("getrandom failed: {e}")))?;
    Ok(base64_encode_url_safe_no_pad(&buf))
}

fn base64_encode_url_safe_no_pad(data: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(data)
}

// ---------------------------------------------------------------------------
// JARM JWT issuance (RFC 9101)
// ---------------------------------------------------------------------------

/// Issue a JARM JWT containing all authorization response parameters.
///
/// The JWT is signed by the OP using its signing key (RS256 preferred for
/// broadest compatibility). Claims include:
/// - All response parameters (code, access_token, id_token, state, etc.)
/// - `iss` = OP issuer
/// - `aud` = client_id
/// - `exp` = now + 5 minutes
/// - `iat` = now
async fn issue_jarm_jwt(
    state: &OidcState,
    realm_id: uuid::Uuid,
    issuer: &str,
    client_id: &str,
    response_params: &[String],
) -> Result<String, oidc_core::OidcError> {
    let token_svc = state.token_service_for_realm(realm_id).await?;
    let now = jiff::Timestamp::now().as_second();

    // Build claims from response parameters
    let mut claims = serde_json::Map::new();
    claims.insert(
        "iss".to_string(),
        serde_json::Value::String(issuer.to_string()),
    );
    claims.insert(
        "aud".to_string(),
        serde_json::Value::String(client_id.to_string()),
    );
    claims.insert(
        "exp".to_string(),
        serde_json::Value::Number((now + 300).into()),
    );
    claims.insert("iat".to_string(), serde_json::Value::Number(now.into()));

    // Parse each response parameter (key=value) and add as claim
    for param in response_params {
        if let Some((key, value)) = param.split_once('=') {
            let decoded_value = urlencoding::decode(value).unwrap_or_default();
            claims.insert(
                key.to_string(),
                serde_json::Value::String(decoded_value.to_string()),
            );
        }
    }

    let claims_value = serde_json::Value::Object(claims);
    token_svc.encode_jwt(&claims_value)
}

// ---------------------------------------------------------------------------
// form_post HTML rendering
// ---------------------------------------------------------------------------

/// Render an auto-submitting HTML form with a single hidden field.
/// Used for JARM `form_post.jwt` responses.
fn render_form_post_html(redirect_uri: &str, param_name: &str, value: &str) -> String {
    let escaped_uri = html_escape(redirect_uri);
    let escaped_name = html_escape(param_name);
    let escaped_value = html_escape(value);
    format!(
        r#"<!DOCTYPE html>
<html>
<head><title>Redirecting...</title></head>
<body>
<form method="POST" action="{escaped_uri}">
<input type="hidden" name="{escaped_name}" value="{escaped_value}" />
</form>
<script>document.forms[0].submit();</script>
</body>
</html>"#
    )
}

/// Render an auto-submitting HTML form with multiple hidden fields.
/// Used for non-JARM `form_post` responses.
fn render_form_post_multi_html(redirect_uri: &str, fields: &[(String, String)]) -> String {
    let escaped_uri = html_escape(redirect_uri);
    let mut inputs = String::new();
    for (name, value) in fields {
        let escaped_name = html_escape(name);
        let escaped_value = html_escape(value);
        inputs.push_str(&format!(
            r#"<input type="hidden" name="{escaped_name}" value="{escaped_value}" />
"#
        ));
    }
    format!(
        r#"<!DOCTYPE html>
<html>
<head><title>Redirecting...</title></head>
<body>
<form method="POST" action="{escaped_uri}">
{inputs}</form>
<script>document.forms[0].submit();</script>
</body>
</html>"#
    )
}

// ---------------------------------------------------------------------------
// Error URL builder
// ---------------------------------------------------------------------------

/// Build an error redirect URL with error, error_description, and state.
/// For form_post mode this would need a different approach, but errors
/// are always delivered via query string per spec.
fn build_error_url(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
    _mode: ResponseMode,
) -> String {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut url = format!(
        "{}{}error={}&error_description={}",
        redirect_uri,
        sep,
        urlencoding::encode(error),
        urlencoding::encode(description)
    );
    if let Some(s) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(s)));
    }
    url
}

// ---------------------------------------------------------------------------
// JWT payload extraction (for id_token_hint advisory parsing)
// ---------------------------------------------------------------------------

/// Extract the `sub` claim from a JWT payload without signature verification.
///
/// This is used for the `id_token_hint` parameter, which is advisory per
/// OIDC Core §3.1.2.1. If the token cannot be verified (e.g., expired,
/// wrong audience), we still want to extract the subject to check if the
/// currently authenticated user matches the hint.
fn extract_sub_from_jwt_payload(jwt: &str) -> Option<String> {
    // JWT format: header.payload.signature
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    payload
        .get("sub")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}
