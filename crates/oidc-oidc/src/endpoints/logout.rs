//! RP-Initiated Logout endpoint (OIDC Session Management §5)
//! with Front-Channel Logout (§6) and Back-Channel Logout (§7) support.

use axum::extract::Query;
use axum::http::header::SET_COOKIE;
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;

use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;
use oidc_repository::repositories::session_repo::SessionRepo;

use crate::endpoints::session::backchannel_logout::{
    BackchannelLogoutTarget, compute_logout_subject, perform_backchannel_logout_targets,
};
use crate::endpoints::session::frontchannel_logout::build_frontchannel_logout_html;
use crate::session_cookie;
use crate::state::OidcState;

/// Logout endpoint handler.
///
/// Supports:
/// - **RP-Initiated Logout** (Session §5): Validates `id_token_hint`, revokes session,
///   clears cookie, redirects to `post_logout_redirect_uri`.
/// - **Front-Channel Logout** (Front-Channel §6): If any client has a `frontchannel_logout_uri`,
///   returns an HTML page with iframes to each RP's logout URI.
/// - **Back-Channel Logout** (Back-Channel §7): Sends signed logout tokens concurrently with a
///   per-request timeout to each client's `backchannel_logout_uri`, using each session's own
///   `sid`, each client's realm signing keys/issuer, and pairwise `sub` when configured.
///
/// The `post_logout_redirect_uri` is validated against the client's registered
/// `post_logout_redirect_uris` (preferred) or `redirect_uris` (fallback).
pub async fn logout_handler(
    state: OidcState,
    headers: axum::http::HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let post_logout_redirect_uri = params.get("post_logout_redirect_uri").cloned();
    let state_param = params.get("state").cloned();
    let client_id_param = params.get("client_id").cloned();

    // Extract user_id and per-client session IDs from id_token_hint or session cookie
    let mut user_id_opt: Option<uuid::Uuid> = None;
    let mut primary_sid_opt: Option<String> = None;
    let mut logout_client_sessions: Vec<(uuid::Uuid, String)> = Vec::new();
    let mut seen_clients: HashMap<uuid::Uuid, usize> = HashMap::new();
    let mut conn = state.connect().await.ok();

    let mut record_client_session = |client_id: uuid::Uuid, sid: String| {
        if primary_sid_opt.is_none() {
            primary_sid_opt = Some(sid.clone());
        }
        if let std::collections::hash_map::Entry::Vacant(e) = seen_clients.entry(client_id) {
            e.insert(logout_client_sessions.len());
            logout_client_sessions.push((client_id, sid));
        }
    };

    if let Some(id_token_hint) = params.get("id_token_hint")
        && let Some(ref mut c) = conn
    {
        // Best-effort transaction: begin, revoke, commit (ignore errors).
        // Per OIDC RP-Initiated Logout §2, expired `id_token_hint` values remain valid
        // hints as long as their signature and issuer verify.
        if c.begin().await.is_ok() {
            if let Ok(subject) = state
                .verify_id_token_any_issuer_ignore_exp(id_token_hint)
                .await
                && let Ok(user_id) = subject.parse::<uuid::Uuid>()
            {
                user_id_opt = Some(user_id);

                // Find active sessions for this user to get each client's own sid
                if let Ok(sessions) = SessionRepo.find_active_by_user_id(c, user_id).await {
                    for session in sessions {
                        record_client_session(session.client_id, session.sid);
                    }
                }

                // Browser logout preserves grants explicitly approved for offline access.
                let _ = SessionRepo.revoke_online_by_user_id(c, user_id).await;
            }
            let _ = c.commit().await;
        }
    }

    // Also try to extract session from cookie if id_token_hint wasn't provided
    if user_id_opt.is_none()
        && let Ok(ring) = state.decode_encryption_key_ring()
        && let Some(session_id_str) =
            session_cookie::extract_session_id_from_headers_with_ring(&headers, &ring)
        && let Ok(sid_uuid) = uuid::Uuid::parse_str(&session_id_str)
        && let Some(ref mut c) = conn
        && let Ok(Some(session)) = SessionRepo.find_by_id(c, sid_uuid).await
        && !session.revoked
    {
        user_id_opt = session.user_id;
        record_client_session(session.client_id, session.sid.clone());

        // Find all sessions for this user (for multi-client logout)
        if let Some(uid) = session.user_id {
            if let Ok(all_sessions) = SessionRepo.find_active_by_user_id(c, uid).await {
                for s in all_sessions {
                    record_client_session(s.client_id, s.sid);
                }
            }
            let _ = SessionRepo.revoke_online_by_user_id(c, uid).await;
        } else {
            let _ = SessionRepo.revoke(c, session.id).await;
        }
    }

    // --- Collect clients for front-channel and back-channel logout ---
    let mut frontchannel_clients: Vec<oidc_core::models::Client> = Vec::new();
    let mut backchannel_clients: Vec<(oidc_core::models::Client, String)> = Vec::new();
    let mut realm_issuers: HashMap<uuid::Uuid, String> = HashMap::new();

    if !logout_client_sessions.is_empty()
        && let Some(ref mut c) = conn
    {
        let base_issuer = state.base_issuer.trim_end_matches('/');
        for (client_db_id, sid) in &logout_client_sessions {
            if let Ok(Some(client)) = ClientRepo.find_by_id(c, *client_db_id).await {
                if let std::collections::hash_map::Entry::Vacant(e) =
                    realm_issuers.entry(client.realm_id)
                {
                    let issuer = match RealmRepo.find_by_id(c, client.realm_id).await {
                        Ok(Some(realm)) if realm.name != "master" => {
                            format!("{base_issuer}/realms/{}", realm.name)
                        }
                        _ => state.issuer.clone(),
                    };
                    e.insert(issuer);
                }
                if client.frontchannel_logout_uri.is_some() {
                    frontchannel_clients.push(client.clone());
                }
                if client.backchannel_logout_uri.is_some() {
                    backchannel_clients.push((client, sid.clone()));
                }
            }
        }
    }

    // --- Back-Channel Logout (concurrent with bounded timeout) ---
    if !backchannel_clients.is_empty()
        && let Some(user_id) = user_id_opt
    {
        let mut targets: Vec<BackchannelLogoutTarget<'_>> =
            Vec::with_capacity(backchannel_clients.len());
        for (client, sid) in &backchannel_clients {
            let issuer = realm_issuers
                .get(&client.realm_id)
                .cloned()
                .unwrap_or_else(|| state.issuer.clone());
            let token_service = match state
                .token_service_for_realm_with_issuer(client.realm_id, &issuer)
                .await
            {
                Ok(svc) => svc,
                Err(error) => {
                    tracing::warn!(
                        realm_id = %client.realm_id,
                        client_id = %client.client_id,
                        "Failed to load realm token service for back-channel logout: {error}"
                    );
                    continue;
                }
            };
            let subject = compute_logout_subject(user_id, client, &state.pairwise_salt);
            targets.push(BackchannelLogoutTarget {
                client,
                token_service,
                issuer,
                subject,
                sid: sid.clone(),
            });
        }

        let results = perform_backchannel_logout_targets(&targets).await;
        for result in &results {
            if result.success {
                tracing::info!(
                    "Back-channel logout delivered to {} ({})",
                    result.client_id,
                    result.uri
                );
            } else {
                tracing::warn!(
                    "Back-channel logout FAILED for {} ({}): {:?}",
                    result.client_id,
                    result.uri,
                    result.error
                );
            }
        }
    }

    let validated_uri = validate_redirect_uri(
        &state,
        conn.as_mut(),
        post_logout_redirect_uri.as_deref(),
        client_id_param.as_deref(),
    )
    .await;

    // --- Front-Channel Logout ---
    // If any clients have frontchannel_logout_uri, return the HTML page with iframes
    if !frontchannel_clients.is_empty()
        && let (Some(_user_id), Some(sid)) = (&user_id_opt, &primary_sid_opt)
    {
        let fc_refs: Vec<&oidc_core::models::Client> = frontchannel_clients.iter().collect();
        let mut response = build_frontchannel_logout_html(
            &state.issuer,
            sid,
            &fc_refs,
            validated_uri.as_deref(),
            state_param.as_deref(),
        );

        // Clear the session cookie
        let clear_header = session_cookie::clear_session_cookie_header();
        if let Ok(value) = clear_header.parse() {
            response.headers_mut().insert(SET_COOKIE, value);
        }

        return response;
    }

    // --- Standard redirect-based logout (no front-channel clients) ---

    let redirect = build_redirect(validated_uri, state_param);
    let mut response = redirect.into_response();

    // Clear the session cookie
    let clear_header = session_cookie::clear_session_cookie_header();
    if let Ok(value) = clear_header.parse() {
        response.headers_mut().insert(SET_COOKIE, value);
    }

    response
}

/// Validate the post_logout_redirect_uri against the client's registered URIs.
/// Checks `post_logout_redirect_uris` first (preferred), then falls back to `redirect_uris`.
/// Returns the URI if valid, None if invalid.
async fn validate_redirect_uri(
    state: &OidcState,
    existing_conn: Option<&mut oidc_repository::Connection>,
    uri: Option<&str>,
    client_id: Option<&str>,
) -> Option<String> {
    let uri = uri?;
    let client_id = client_id?;

    let client = match existing_conn {
        Some(conn) => ClientRepo.find_by_client_id(conn, client_id).await.ok()??,
        None => {
            let mut conn = state.connect().await.ok()?;
            ClientRepo
                .find_by_client_id(&mut conn, client_id)
                .await
                .ok()??
        }
    };

    // Check post_logout_redirect_uris first (preferred per Session §5)
    if client.post_logout_redirect_uris.contains(&uri.to_string()) {
        return Some(uri.to_string());
    }

    // Fallback: check redirect_uris
    if client.redirect_uris.contains(&uri.to_string()) {
        return Some(uri.to_string());
    }

    None
}

fn build_redirect(uri: Option<String>, state: Option<String>) -> Response {
    let redirect = match uri {
        Some(mut u) => {
            if let Some(s) = state {
                u.push_str(&format!("?state={}", urlencoding::encode(&s)));
            }
            u
        }
        None => "/".to_string(),
    };
    // Return a redirect response
    axum::response::Redirect::temporary(&redirect).into_response()
}
