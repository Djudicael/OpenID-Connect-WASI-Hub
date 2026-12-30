//! Social login / federation endpoints.
//!
//! Allows the OIDC Hub to act as a Relying Party (RP) to upstream
//! identity providers (Google, GitHub, generic OIDC).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use oidc_core::models::{
    AuthCode, CodeChallengeMethod, FederatedIdentity, IdentityProvider, ResponseType,
    SocialLoginState, User,
};
use oidc_core::traits::token_service::{AccessTokenExtraClaims, TokenService};
use oidc_core::utils::{generate_opaque_token, generate_uuid_v7, sha2_256_hex};
use oidc_repository::repositories::auth_code_repo::AuthCodeRepo;
use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::federated_identity_repo::FederatedIdentityRepo;
use oidc_repository::repositories::identity_provider_repo::IdentityProviderRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;
use oidc_repository::repositories::session_repo::SessionRepo;
use oidc_repository::repositories::social_login_state_repo::SocialLoginStateRepo;
use oidc_repository::repositories::user_repo::UserRepo;

use crate::session_cookie;
use crate::state::OidcState;

/// Request parameters for initiating social login.
#[derive(Debug, Deserialize)]
pub struct SocialLoginParams {
    /// The client_id of the local RP.
    pub client_id: Option<String>,
    /// The redirect_uri to return to after login.
    pub redirect_uri: Option<String>,
    /// The state parameter to pass through.
    pub state: Option<String>,
    /// The nonce for the local OIDC flow.
    pub nonce: Option<String>,
    /// PKCE code_challenge for the local auth code that will be issued.
    pub code_challenge: Option<String>,
    /// PKCE code_challenge_method for the local auth code.
    pub code_challenge_method: Option<String>,
    /// Requested local scopes.
    pub scope: Option<String>,
}

/// Callback parameters from the upstream IdP.
#[derive(Debug, Deserialize)]
pub struct SocialLoginCallbackParams {
    /// Authorization code from the upstream IdP.
    pub code: String,
    /// Opaque one-time state parameter echoed back by the upstream IdP.
    pub state: String,
}

const SOCIAL_STATE_COOKIE_NAME: &str = "oidc_social_state";

fn social_state_cookie_header(value: &str) -> String {
    format!(
        "{}={}; HttpOnly; Secure; SameSite=Lax; Max-Age=600; Path=/",
        SOCIAL_STATE_COOKIE_NAME, value
    )
}

fn clear_social_state_cookie_header() -> String {
    format!(
        "{}=; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Path=/",
        SOCIAL_STATE_COOKIE_NAME
    )
}

fn extract_social_state_from_headers(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for cookie_pair in cookie_header.split(';') {
        let cookie_pair = cookie_pair.trim();
        if let Some(value) = cookie_pair.strip_prefix(&format!("{}=", SOCIAL_STATE_COOKIE_NAME)) {
            return Some(value.to_string());
        }
    }
    None
}

/// Initiate social login with an upstream identity provider.
///
/// Redirects the user's browser to the upstream IdP's authorization URL.
pub async fn social_login_initiate_handler(
    State(state): State<OidcState>,
    Path((realm_name, provider_alias)): Path<(String, String)>,
    Query(params): Query<SocialLoginParams>,
) -> Response {
    let mut conn = match state.connect().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("DB connection failed in social login: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            )
                .into_response();
        }
    };

    let realm = match RealmRepo.find_by_name(&mut conn, &realm_name).await {
        Ok(Some(r)) if r.enabled => r,
        _ => return (axum::http::StatusCode::NOT_FOUND, "Realm not found").into_response(),
    };

    let provider = match IdentityProviderRepo
        .find_by_alias(&mut conn, realm.id, &provider_alias)
        .await
    {
        Ok(Some(p)) if p.enabled => p,
        _ => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                "Identity provider not found",
            )
                .into_response();
        }
    };

    let client_id = match params.client_id.as_deref() {
        Some(client_id) if !client_id.is_empty() => client_id,
        _ => {
            return (axum::http::StatusCode::BAD_REQUEST, "Missing client_id").into_response();
        }
    };

    let redirect_uri = match params.redirect_uri.as_deref() {
        Some(uri) if !uri.is_empty() => uri,
        _ => {
            return (axum::http::StatusCode::BAD_REQUEST, "Missing redirect_uri").into_response();
        }
    };

    let client = match ClientRepo
        .find_by_client_id_in_realm(&mut conn, client_id, realm.id)
        .await
    {
        Ok(Some(c)) if c.enabled => c,
        _ => return (axum::http::StatusCode::BAD_REQUEST, "Invalid client_id").into_response(),
    };

    if !client.redirect_uris.contains(&redirect_uri.to_string()) {
        return (axum::http::StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    }

    let code_challenge = match params.code_challenge.as_deref() {
        Some(challenge) if !challenge.is_empty() => challenge,
        _ => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "Missing code_challenge",
            )
                .into_response();
        }
    };

    match params.code_challenge_method.as_deref() {
        Some("S256") | None => {}
        _ => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "Unsupported code_challenge_method",
            )
                .into_response();
        }
    }

    let requested_scopes: Vec<String> = params
        .scope
        .as_deref()
        .unwrap_or("openid profile email")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if !requested_scopes.iter().any(|scope| scope == "openid") {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "The 'openid' scope is required",
        )
            .into_response();
    }
    let requested_scopes = match oidc_repository::repositories::scope_repo::ScopeRepo
        .resolve_names_for_client(
            &mut conn,
            client.id,
            &requested_scopes,
            &client.allowed_scopes,
        )
        .await
    {
        Ok(scopes) => scopes,
        Err(_) => return (axum::http::StatusCode::BAD_REQUEST, "Invalid scope").into_response(),
    };

    let internal_state = match generate_opaque_token() {
        Ok(state) => state,
        Err(e) => {
            tracing::error!("Failed to generate social login state: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            )
                .into_response();
        }
    };
    let state_hash = sha2_256_hex(&internal_state);

    let persisted_state = SocialLoginState {
        id: generate_uuid_v7(),
        state_token_hash: state_hash,
        realm_id: realm.id,
        identity_provider_id: provider.id,
        client_id: client.id,
        redirect_uri: redirect_uri.to_string(),
        original_state: params.state.clone(),
        nonce: params.nonce.clone(),
        code_challenge: code_challenge.to_string(),
        requested_scopes,
        expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10),
        used: false,
        created_at: jiff::Timestamp::now(),
    };

    if let Err(e) = SocialLoginStateRepo
        .create(&mut conn, &persisted_state)
        .await
    {
        tracing::error!("Failed to persist social login state: {e}");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Internal error",
        )
            .into_response();
    }

    // Build the upstream authorization URL
    let redirect_uri_for_upstream = format!(
        "{}/realms/{}/protocol/openid-connect/social/{}/callback",
        state.issuer, realm_name, provider_alias
    );

    let scopes = provider.scopes.join(" ");
    let upstream_auth_url = format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}",
        provider.authorization_url,
        urlencoding::encode(&provider.client_id),
        urlencoding::encode(&redirect_uri_for_upstream),
        urlencoding::encode(&scopes),
        urlencoding::encode(&internal_state),
    );

    let mut response = axum::response::Redirect::temporary(&upstream_auth_url).into_response();
    session_cookie::append_set_cookie(
        response.headers_mut(),
        social_state_cookie_header(&internal_state),
    );
    response
}

/// Callback handler for social login.
///
/// Exchanges the upstream authorization code for tokens, creates or links
/// the local user, and issues local OIDC tokens.
pub async fn social_login_callback_handler(
    State(state): State<OidcState>,
    Path((realm_name, provider_alias)): Path<(String, String)>,
    headers: HeaderMap,
    Query(params): Query<SocialLoginCallbackParams>,
) -> Response {
    let mut conn = match state.connect().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("DB connection failed in social login callback: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            )
                .into_response();
        }
    };

    let realm = match RealmRepo.find_by_name(&mut conn, &realm_name).await {
        Ok(Some(r)) if r.enabled => r,
        _ => return (axum::http::StatusCode::BAD_REQUEST, "Invalid realm").into_response(),
    };

    let provider = match IdentityProviderRepo
        .find_by_alias(&mut conn, realm.id, &provider_alias)
        .await
    {
        Ok(Some(p)) if p.enabled => p,
        _ => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "Invalid identity provider",
            )
                .into_response();
        }
    };

    let expected_state = match extract_social_state_from_headers(&headers) {
        Some(state) => state,
        None => {
            return (axum::http::StatusCode::BAD_REQUEST, "Missing state cookie").into_response();
        }
    };

    if expected_state != params.state {
        return (axum::http::StatusCode::BAD_REQUEST, "Invalid state").into_response();
    }

    let social_state = match SocialLoginStateRepo
        .consume_valid(
            &mut conn,
            &sha2_256_hex(&params.state),
            realm.id,
            provider.id,
        )
        .await
    {
        Ok(Some(s)) => s,
        Ok(None) => return (axum::http::StatusCode::BAD_REQUEST, "Invalid state").into_response(),
        Err(e) => {
            tracing::error!("Failed to consume social login state: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            )
                .into_response();
        }
    };

    let local_client = match ClientRepo
        .find_by_id(&mut conn, social_state.client_id)
        .await
    {
        Ok(Some(c)) if c.enabled => c,
        _ => return (axum::http::StatusCode::BAD_REQUEST, "Invalid client_id").into_response(),
    };

    if !local_client
        .redirect_uris
        .contains(&social_state.redirect_uri)
    {
        return (axum::http::StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    }

    let redirect_uri = social_state.redirect_uri.clone();
    let original_state = social_state.original_state.clone();
    let nonce = social_state.nonce.clone();
    let scopes = social_state.requested_scopes.clone();
    let code_challenge = social_state.code_challenge.clone();

    // Exchange the upstream authorization code for tokens
    let token_response = match exchange_code_for_tokens(
        &state,
        &provider,
        &params.code,
        &realm_name,
        &provider_alias,
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => {
            tracing::error!("Failed to exchange code for tokens: {e}");
            return (axum::http::StatusCode::BAD_REQUEST, "Token exchange failed").into_response();
        }
    };

    // Extract the upstream access token
    let upstream_access_token = token_response
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    // Get user info from the upstream provider
    let upstream_userinfo =
        match get_upstream_userinfo(&state, &provider, upstream_access_token).await {
            Ok(info) => info,
            Err(e) => {
                tracing::error!("Failed to get upstream userinfo: {e}");
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    "Failed to get user info",
                )
                    .into_response();
            }
        };

    let upstream_subject = upstream_userinfo
        .get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let upstream_email = upstream_userinfo
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let upstream_email_verified = upstream_userinfo
        .get("email_verified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let upstream_name = upstream_userinfo
        .get("name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if upstream_subject.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "No subject from upstream provider",
        )
            .into_response();
    }

    // Find or create the local user
    let (user, account_created) = match find_or_create_local_user(
        &mut conn,
        &provider,
        &upstream_subject,
        upstream_email.as_deref(),
        upstream_email_verified,
        upstream_name.as_deref(),
        realm.id,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("Failed to find/create local user: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "User creation failed",
            )
                .into_response();
        }
    };

    if !user.enabled {
        return (
            axum::http::StatusCode::FORBIDDEN,
            "User account is disabled",
        )
            .into_response();
    }
    if oidc_repository::repositories::organization_repo::OrganizationRepo
        .is_managed_user_blocked(&mut conn, user.id)
        .await
        .unwrap_or(true)
    {
        return (
            axum::http::StatusCode::FORBIDDEN,
            "Account organization is disabled",
        )
            .into_response();
    }

    // Issue local OIDC tokens for the browser session and create a local authorization code.
    // Never let an upstream login bypass locally enrolled second factors.
    let has_local_mfa = oidc_repository::repositories::mfa_repo::MfaRepo
        .find_totp(&mut conn, user.id)
        .await
        .ok()
        .flatten()
        .is_some()
        || oidc_repository::repositories::mfa_repo::MfaRepo
            .list_webauthn(&mut conn, user.id)
            .await
            .map(|items| !items.is_empty())
            .unwrap_or(true);
    if has_local_mfa {
        return (
            axum::http::StatusCode::FORBIDDEN,
            "This account requires multi-factor verification. Use the standard sign-in page.",
        )
            .into_response();
    }

    let subject = if local_client.subject_type == "pairwise" {
        let sector = oidc_core::utils::extract_sector_identifier(
            local_client.sector_identifier_uri.as_deref(),
            &local_client.redirect_uris,
        )
        .unwrap_or_default();
        oidc_core::utils::compute_pairwise_sub(&user.id.to_string(), &sector, &state.pairwise_salt)
    } else {
        user.id.to_string()
    };
    let audience = local_client.client_id.clone();

    let sid = oidc_core::utils::generate_sid().unwrap_or_default();

    // A verified organization domain linked to this provider enrolls the user
    // as a managed member when the provider created the realm account.
    if let Some((_, domain)) = user.email.rsplit_once('@')
        && let Ok(Some(link)) = oidc_repository::repositories::organization_repo::OrganizationRepo
            .find_identity_provider_for_domain(&mut conn, realm.id, domain)
            .await
        && link.identity_provider_id == provider.id
    {
        let _ = oidc_repository::repositories::organization_repo::OrganizationRepo
            .add_member(
                &mut conn,
                &oidc_core::models::OrganizationMembership {
                    organization_id: link.organization_id,
                    user_id: user.id,
                    kind: if account_created {
                        oidc_core::models::OrganizationMembershipKind::Managed
                    } else {
                        oidc_core::models::OrganizationMembershipKind::Unmanaged
                    },
                    joined_at: jiff::Timestamp::now(),
                },
            )
            .await;
    }

    let organization = match crate::organization_claims::resolve_organization_claim(
        &mut conn,
        user.id,
        local_client.id,
        &scopes,
    )
    .await
    {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!("Failed to resolve social-login organization claim: {error}");
            return (
                axum::http::StatusCode::FORBIDDEN,
                "Requested organization membership is unavailable",
            )
                .into_response();
        }
    };
    let role_claims = match crate::role_claims::resolve_role_claims(&mut conn, user.id).await {
        Ok(value) => value,
        Err(error) => {
            tracing::error!("Failed to resolve effective role claims: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Token issuance failed",
            )
                .into_response();
        }
    };
    let include_access_roles = scopes.iter().any(|scope| scope == "roles");
    let mapped_claims = match crate::protocol_mappers::resolve_mapped_claims(
        &mut conn,
        local_client.id,
        Some(&user),
        &scopes,
    )
    .await
    {
        Ok(value) => value,
        Err(error) => {
            tracing::error!("Failed to resolve protocol mappers: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Token issuance failed",
            )
                .into_response();
        }
    };

    let token_svc = match state.token_service_for_realm(realm.id).await {
        Ok(svc) => svc,
        Err(e) => {
            tracing::error!("Token service error: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Token service error",
            )
                .into_response();
        }
    };

    let access_token = match token_svc
        .issue_access_token_with_extra(
            &subject,
            &audience,
            &scopes,
            None,
            None,
            None,
            Some(AccessTokenExtraClaims {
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
            tracing::error!("Failed to issue access token: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Token issuance failed",
            )
                .into_response();
        }
    };

    let at_hash = oidc_core::utils::compute_at_hash(&access_token);

    let id_token_extra = oidc_core::traits::token_service::IdTokenExtraClaims {
        custom_claims: mapped_claims.id_token,
        additional_audiences: mapped_claims.id_audiences,
        nonce: nonce.clone(),
        at_hash: Some(at_hash),
        auth_time: Some(jiff::Timestamp::now().as_second()),
        sid: Some(sid.clone()),
        acr: Some(oidc_core::utils::ACR_BRONZE.to_string()),
        amr: Some(vec![oidc_core::utils::AMR_SOCIAL.to_string()]),
        email: Some(user.email.clone()),
        email_verified: Some(user.email_verified),
        name: user.username.clone(),
        given_name: user.given_name.clone(),
        family_name: user.family_name.clone(),
        roles: role_claims.roles,
        realm_access: role_claims.realm_access,
        resource_access: role_claims.resource_access,
        organization,
        ..Default::default()
    };

    let id_token = match token_svc
        .issue_id_token(&subject, &audience, Some(id_token_extra))
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("Failed to issue ID token: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Token issuance failed",
            )
                .into_response();
        }
    };

    // Store session
    let refresh_token = match generate_opaque_token() {
        Ok(token) => token,
        Err(e) => {
            tracing::error!("Failed to generate refresh token: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Token issuance failed",
            )
                .into_response();
        }
    };
    let now = jiff::Timestamp::now();
    let session = oidc_core::models::Session {
        id: generate_uuid_v7(),
        sid,
        user_id: Some(user.id),
        realm_id: realm.id,
        client_id: local_client.id,
        grant_type: "social_login".to_string(),
        access_token_hash: sha2_256_hex(&access_token),
        refresh_token_hash: Some(sha2_256_hex(&refresh_token)),
        id_token_jti: None,
        scope: scopes.clone(),
        revoked: false,
        expires_at: now + jiff::SignedDuration::from_mins(15),
        refresh_expires_at: Some(now + jiff::SignedDuration::from_hours((7) * 24)),
        offline_session: false,
        offline_max_expires_at: None,
        created_at: now,
        auth_time: Some(now),
        last_used_at: None,
        token_family_id: Some(generate_uuid_v7()),
        previous_session_id: None,
        rotated_at: None,
        reused_at: None,
        family_revoked: false,
        authorization_details: None,
        resource: vec![],
        acr: oidc_core::utils::ACR_BRONZE.to_string(),
        amr: vec![oidc_core::utils::AMR_SOCIAL.to_string()],
    };

    if let Err(e) = SessionRepo.create(&mut conn, &session).await {
        tracing::error!("Failed to create session: {e}");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Session creation failed",
        )
            .into_response();
    }

    // Set session cookie
    let encryption_key = match state.decode_encryption_key() {
        Ok(k) => k,
        Err(_) => {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Encryption key error",
            )
                .into_response();
        }
    };

    let auth_code_value = match generate_opaque_token() {
        Ok(code) => code,
        Err(e) => {
            tracing::error!("Failed to generate authorization code: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Authorization code generation failed",
            )
                .into_response();
        }
    };

    let auth_code = AuthCode {
        id: generate_uuid_v7(),
        code: auth_code_value.clone(),
        client_id: local_client.id,
        user_id: user.id,
        realm_id: realm.id,
        redirect_uri: redirect_uri.clone(),
        scope: scopes.clone(),
        code_challenge,
        code_challenge_method: CodeChallengeMethod::S256,
        nonce,
        used: false,
        claims_request: None,
        display: None,
        response_type: ResponseType::CODE,
        acr_values: vec![],
        claims_locales: vec![],
        expires_at: now + jiff::SignedDuration::from_secs(60),
        response_mode: None,
        authorization_details: None,
        resource: vec![],
        auth_acr: Some(oidc_core::utils::ACR_BRONZE.to_string()),
        auth_amr: vec![oidc_core::utils::AMR_SOCIAL.to_string()],
    };

    if let Err(e) = AuthCodeRepo.create(&mut conn, &auth_code).await {
        tracing::error!("Failed to create auth code: {e}");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Authorization code creation failed",
        )
            .into_response();
    }

    let mut redirect = match url::Url::parse(&redirect_uri) {
        Ok(url) => url,
        Err(e) => {
            tracing::error!("Validated redirect_uri became unparsable: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Redirect construction failed",
            )
                .into_response();
        }
    };
    {
        let mut query = redirect.query_pairs_mut();
        query.append_pair("code", &auth_code_value);
        if let Some(state_value) = original_state.as_deref() {
            query.append_pair("state", state_value);
        }
    }

    let mut response = axum::response::Redirect::temporary(redirect.as_ref()).into_response();
    session_cookie::append_set_cookie(
        response.headers_mut(),
        session_cookie::session_cookie_header(&session.id.to_string(), &encryption_key),
    );
    session_cookie::append_set_cookie(response.headers_mut(), clear_social_state_cookie_header());

    let _ = access_token;
    let _ = id_token;
    let _ = refresh_token;

    response
}

/// List available identity providers for a realm.
pub async fn list_identity_providers_handler(
    State(state): State<OidcState>,
    Path(realm_name): Path<String>,
) -> Response {
    let mut conn = match state.connect().await {
        Ok(c) => c,
        Err(_) => {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            )
                .into_response();
        }
    };

    let realm = match RealmRepo.find_by_name(&mut conn, &realm_name).await {
        Ok(Some(r)) if r.enabled => r,
        _ => return (axum::http::StatusCode::NOT_FOUND, "Realm not found").into_response(),
    };

    let providers = match IdentityProviderRepo
        .find_by_realm(&mut conn, realm.id)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("Failed to list identity providers: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            )
                .into_response();
        }
    };

    let items: Vec<serde_json::Value> = providers
        .iter()
        .map(|p| {
            json!({
                "id": p.id.to_string(),
                "alias": p.alias,
                "display_name": p.display_name,
                "provider_type": p.provider_type.to_string(),
            })
        })
        .collect();

    Json(json!({"items": items})).into_response()
}

#[cfg(not(target_arch = "wasm32"))]
fn native_http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .connect_timeout(std::time::Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// Exchange an authorization code for tokens with the upstream IdP.
async fn exchange_code_for_tokens(
    state: &OidcState,
    provider: &IdentityProvider,
    code: &str,
    realm_name: &str,
    provider_alias: &str,
) -> Result<serde_json::Value, oidc_core::OidcError> {
    crate::tokens::client_jwks::validate_jwks_uri(&provider.token_url)
        .map_err(|_| oidc_core::OidcError::InvalidInput("Forbidden upstream token_url".into()))?;
    let redirect_uri = format!(
        "{}/realms/{}/protocol/openid-connect/social/{}/callback",
        state.issuer, realm_name, provider_alias
    );

    let client_secret = state.decrypt_sensitive_string(&provider.client_secret)?;

    let body = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", &redirect_uri),
        ("client_id", &provider.client_id),
        ("client_secret", &client_secret),
    ])
    .map_err(|e| oidc_core::OidcError::Internal(format!("URL encoding failed: {e}")))?;

    #[cfg(not(target_arch = "wasm32"))]
    {
        let client = native_http_client();
        let response = client
            .post(&provider.token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| {
                oidc_core::OidcError::Internal(format!("Upstream token request failed: {e}"))
            })?;
        if !response.status().is_success() {
            return Err(oidc_core::OidcError::AuthenticationFailed(format!(
                "Upstream token endpoint returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let json: serde_json::Value = response.json().await.map_err(|e| {
            oidc_core::OidcError::Internal(format!("Upstream token response parse failed: {e}"))
        })?;

        Ok(json)
    }

    #[cfg(target_arch = "wasm32")]
    {
        let request = oidc_wasi_http::Request::post(&provider.token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(oidc_wasi_http::Body::from(body.into_bytes()))
            .map_err(|e| oidc_core::OidcError::Internal(format!("Request build failed: {e}")))?;

        let response =
            oidc_wasi_http::send_with_timeout(request, std::time::Duration::from_secs(10))
                .await
                .map_err(|e| {
                    oidc_core::OidcError::Internal(format!("Upstream token request failed: {e}"))
                })?;
        if !response.status().is_success() {
            return Err(oidc_core::OidcError::AuthenticationFailed(format!(
                "Upstream token endpoint returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let body_bytes =
            oidc_wasi_http::read_body_with_timeout(response, std::time::Duration::from_secs(10))
                .await
                .map_err(|e| {
                    oidc_core::OidcError::Internal(format!("Upstream token body read failed: {e}"))
                })?;

        let json: serde_json::Value = serde_json::from_slice(&body_bytes).map_err(|e| {
            oidc_core::OidcError::Internal(format!("Upstream token response parse failed: {e}"))
        })?;

        Ok(json)
    }
}

/// Get user info from the upstream provider.
async fn get_upstream_userinfo(
    state: &OidcState,
    provider: &IdentityProvider,
    access_token: &str,
) -> Result<serde_json::Value, oidc_core::OidcError> {
    crate::tokens::client_jwks::validate_jwks_uri(&provider.userinfo_url).map_err(|_| {
        oidc_core::OidcError::InvalidInput("Forbidden upstream userinfo_url".into())
    })?;
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _state = state; // suppress unused warning
        let client = native_http_client();
        let response = client
            .get(&provider.userinfo_url)
            .header("Authorization", format!("Bearer {}", access_token))
            .send()
            .await
            .map_err(|e| {
                oidc_core::OidcError::Internal(format!("Upstream userinfo request failed: {e}"))
            })?;
        if !response.status().is_success() {
            return Err(oidc_core::OidcError::AuthenticationFailed(format!(
                "Upstream userinfo endpoint returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let json: serde_json::Value = response.json().await.map_err(|e| {
            oidc_core::OidcError::Internal(format!("Upstream userinfo parse failed: {e}"))
        })?;

        Ok(json)
    }

    #[cfg(target_arch = "wasm32")]
    {
        let _state = state; // suppress unused warning
        let request = oidc_wasi_http::Request::get(&provider.userinfo_url)
            .header("Authorization", format!("Bearer {}", access_token))
            .body(oidc_wasi_http::Body::from(Vec::new()))
            .map_err(|e| oidc_core::OidcError::Internal(format!("Request build failed: {e}")))?;

        let response =
            oidc_wasi_http::send_with_timeout(request, std::time::Duration::from_secs(10))
                .await
                .map_err(|e| {
                    oidc_core::OidcError::Internal(format!("Upstream userinfo request failed: {e}"))
                })?;
        if !response.status().is_success() {
            return Err(oidc_core::OidcError::AuthenticationFailed(format!(
                "Upstream userinfo endpoint returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let body_bytes =
            oidc_wasi_http::read_body_with_timeout(response, std::time::Duration::from_secs(10))
                .await
                .map_err(|e| {
                    oidc_core::OidcError::Internal(format!(
                        "Upstream userinfo body read failed: {e}"
                    ))
                })?;

        let json: serde_json::Value = serde_json::from_slice(&body_bytes).map_err(|e| {
            oidc_core::OidcError::Internal(format!("Upstream userinfo parse failed: {e}"))
        })?;

        Ok(json)
    }
}

/// Find or create a local user based on the federated identity.
pub(crate) async fn find_or_create_local_user(
    conn: &mut oidc_repository::Connection,
    provider: &IdentityProvider,
    upstream_subject: &str,
    upstream_email: Option<&str>,
    upstream_email_verified: bool,
    upstream_name: Option<&str>,
    realm_id: uuid::Uuid,
) -> Result<(User, bool), oidc_core::OidcError> {
    // 1. Check if a federated identity already exists for this upstream subject
    if let Some(fi) = FederatedIdentityRepo
        .find_by_upstream_subject(conn, provider.id, upstream_subject)
        .await?
    {
        // Update last_used
        let _ = FederatedIdentityRepo.update_last_used(conn, fi.id).await;

        // Return the linked user
        return UserRepo
            .find_by_id(conn, fi.user_id)
            .await?
            .map(|user| (user, false))
            .ok_or_else(|| oidc_core::OidcError::NotFound("linked user not found".into()));
    }

    // 2. If link_users_by_email is enabled, require verified upstream email before auto-linking
    // to prevent account takeover via unverified email claims.
    if provider.link_users_by_email
        && upstream_email_verified
        && let Some(email) = upstream_email
        && let Some(user) = UserRepo.find_by_email(conn, realm_id, email).await?
    {
        // Link the federated identity to this user
        let fi = FederatedIdentity {
            id: generate_uuid_v7(),
            user_id: user.id,
            realm_id,
            identity_provider_id: provider.id,
            upstream_subject: upstream_subject.to_string(),
            upstream_username: upstream_name.map(|s| s.to_string()),
            upstream_email: Some(email.to_string()),
            created_at: jiff::Timestamp::now(),
            last_used_at: Some(jiff::Timestamp::now()),
        };
        FederatedIdentityRepo.create(conn, &fi).await?;
        return Ok((user, false));
    }

    // 3. If auto_create_users is enabled, create a new user
    if provider.auto_create_users {
        let email = match upstream_email {
            Some(e) => e.to_string(),
            None => format!("{}@federated.{}", upstream_subject, provider.alias),
        };
        let username = upstream_name.map(|s| s.to_string());

        let user = User {
            id: generate_uuid_v7(),
            realm_id,
            email: email.clone(),
            email_verified: upstream_email.is_some() && upstream_email_verified,
            username,
            password_hash: None, // Federated users don't have local passwords
            given_name: upstream_name.map(|s| s.to_string()),
            family_name: None,
            middle_name: None,
            nickname: None,
            preferred_username: None,
            profile: None,
            picture: None,
            website: None,
            gender: None,
            birthdate: None,
            zoneinfo: None,
            phone_number: None,
            phone_number_verified: None,
            street_address: None,
            locality: None,
            region: None,
            postal_code: None,
            country: None,
            locale: "en".to_string(),
            attributes: serde_json::Value::Object(serde_json::Map::new()),
            enabled: true,
            deleted_at: None,
            updated_at: jiff::Timestamp::now(),
        };

        UserRepo.create(conn, &user).await?;

        // Create the federated identity link
        let fi = FederatedIdentity {
            id: generate_uuid_v7(),
            user_id: user.id,
            realm_id,
            identity_provider_id: provider.id,
            upstream_subject: upstream_subject.to_string(),
            upstream_username: upstream_name.map(|s| s.to_string()),
            upstream_email: upstream_email.map(|s| s.to_string()),
            created_at: jiff::Timestamp::now(),
            last_used_at: Some(jiff::Timestamp::now()),
        };
        FederatedIdentityRepo.create(conn, &fi).await?;

        return Ok((user, true));
    }

    Err(oidc_core::OidcError::NotFound(
        "No local user found and auto-creation is disabled".into(),
    ))
}
