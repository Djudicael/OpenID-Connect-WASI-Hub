use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use serde_json::{Value, json};
use std::collections::HashMap;

use oidc_repository::repositories::authorization_service_repo::AuthorizationServiceRepo;
use oidc_repository::repositories::session_repo::SessionRepo;
use oidc_repository::repositories::user_repo::UserRepo;

use crate::endpoints::client_auth::{
    authenticate_client_for_endpoint, detect_presented_client_auth_method,
    inject_basic_auth_credentials,
};
use crate::errors::OidcErrorResponse;
use crate::state::OidcState;

/// Token introspection endpoint handler.
/// Requires client authentication (`client_secret_basic`, `client_secret_post`,
/// `private_key_jwt`, or `client_secret_jwt` per RFC 7523).
/// Per RFC 7662, returns `active`, `sub`, `client_id`, `scope`, `token_type`,
/// `exp`, and `iat` from the verified JWT claims.
///
/// When the access token is DPoP-bound (has a `cnf` claim), the `cnf` claim
/// is included in the introspection response per RFC 9449.
pub async fn introspect_handler(
    State(state): State<OidcState>,
    headers: HeaderMap,
    axum::extract::Form(mut params): axum::extract::Form<HashMap<String, String>>,
) -> Result<Json<Value>, OidcErrorResponse> {
    let presented_auth_method =
        detect_presented_client_auth_method(&headers, &params, &state.mtls)?;
    inject_basic_auth_credentials(&headers, &mut params)?;

    let token = params
        .get("token")
        .ok_or_else(|| OidcErrorResponse::invalid_request("Missing token"))?;

    let mut conn = state
        .connect()
        .await
        .map_err(OidcErrorResponse::from_internal)?;

    // Read-only introspection does not need a write transaction (and avoids holding
    // a DB transaction open during optional remote `jwks_uri` HTTP resolution).
    let endpoint_uri = state.introspection_endpoint_uri();
    let client = authenticate_client_for_endpoint(
        &state,
        &headers,
        &params,
        &mut conn,
        presented_auth_method,
        &endpoint_uri,
    )
    .await?;

    // Verify the token signature, expiry, and extract full claims (reusing `conn`)
    let claims = match state
        .verify_access_token_with_claims_any_issuer_conn(&mut conn, token)
        .await
    {
        Ok(c) => c,
        Err(_) => {
            let _ = conn.close().await;
            return Ok(Json(json!({"active": false})));
        }
    };

    // RPTs use their own durable grant record. Other access tokens use sessions.
    let session_opt =
        if let Some(rpt_id) = claims.custom_claims.get("rpt_id").and_then(Value::as_str) {
            let Ok(rpt_id) = uuid::Uuid::parse_str(rpt_id) else {
                let _ = conn.close().await;
                return Ok(Json(json!({"active": false})));
            };
            let grant = AuthorizationServiceRepo
                .find_active_rpt(&mut conn, rpt_id)
                .await
                .map_err(OidcErrorResponse::from_internal)?;
            let Some(grant) = grant else {
                let _ = conn.close().await;
                return Ok(Json(json!({"active": false})));
            };
            if grant.client_id != client.id && grant.resource_server_id != client.id {
                let _ = conn.close().await;
                return Ok(Json(json!({"active": false})));
            }
            None
        } else {
            let access_hash = oidc_core::utils::sha2_256_hex(token);
            let session = match SessionRepo
                .find_by_access_token_hash(&mut conn, &access_hash)
                .await
            {
                Ok(Some(s))
                    if !s.revoked && !s.family_revoked && s.expires_at > jiff::Timestamp::now() =>
                {
                    s
                }
                Ok(Some(_)) | Ok(None) => {
                    let _ = conn.close().await;
                    return Ok(Json(json!({"active": false})));
                }
                Err(e) => {
                    let _ = conn.close().await;
                    return Err(OidcErrorResponse::from_internal(e));
                }
            };
            if session.client_id != client.id {
                let _ = conn.close().await;
                return Ok(Json(json!({"active": false})));
            }
            // Verify realm is enabled
            match oidc_repository::repositories::realm_repo::RealmRepo
                .find_by_id(&mut conn, session.realm_id)
                .await
            {
                Ok(Some(realm)) if realm.enabled => {}
                _ => {
                    let _ = conn.close().await;
                    return Ok(Json(json!({"active": false})));
                }
            }
            Some(session)
        };

    // Look up the user (preferring session.user_id to support pairwise subjects),
    // ensuring disabled or organization-blocked users are reported as inactive.
    let resolved_user_id = session_opt
        .as_ref()
        .and_then(|s| s.user_id)
        .or_else(|| uuid::Uuid::parse_str(&claims.sub).ok());
    let username = if let Some(user_id) = resolved_user_id {
        match UserRepo.find_by_id(&mut conn, user_id).await {
            Ok(Some(u)) if u.enabled => {
                let blocked = oidc_repository::repositories::organization_repo::OrganizationRepo
                    .is_managed_user_blocked(&mut conn, u.id)
                    .await
                    .unwrap_or(true);
                if blocked {
                    let _ = conn.close().await;
                    return Ok(Json(json!({"active": false})));
                }
                u.username.clone().or(Some(u.email.clone()))
            }
            Ok(Some(_)) => {
                let _ = conn.close().await;
                return Ok(Json(json!({"active": false})));
            }
            _ => None,
        }
    } else {
        None
    };

    // Determine token_type: DPoP if cnf.jkt is present (RFC 9449), Bearer otherwise
    // (mTLS certificate-bound tokens use token_type="Bearer" per RFC 8705 §3).
    let token_type = if claims.cnf.as_ref().and_then(|c| c.get("jkt")).is_some() {
        "DPoP"
    } else {
        "Bearer"
    };

    // Extract audience — may be a string or array (RFC 8707)
    let aud_value = &claims.aud;
    let client_id_from_aud = match aud_value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => arr
            .first()
            .and_then(|v| v.as_str())
            .unwrap_or(&claims.aud.to_string())
            .to_string(),
        _ => claims.aud.to_string(),
    };

    let mut response = json!({
        "active": true,
        "sub": claims.sub,
        "client_id": client_id_from_aud,
        "aud": claims.aud,
        "scope": claims.scope,
        "token_type": token_type,
        "exp": claims.exp,
        "iat": claims.iat,
        "username": username,
    });

    // Include cnf claim for sender-constrained tokens (RFC 9449 / RFC 8705)
    if let Some(cnf) = claims.cnf
        && let Some(obj) = response.as_object_mut()
    {
        obj.insert("cnf".to_string(), cnf);
    }

    // Include act claim for RFC 8693 delegated tokens
    if let Some(act) = claims.act
        && let Some(obj) = response.as_object_mut()
    {
        obj.insert("act".to_string(), act);
    }

    // Include authorization_details for RAR tokens (RFC 9396)
    if let Some(auth_details) = claims.authorization_details
        && let Some(obj) = response.as_object_mut()
    {
        obj.insert("authorization_details".to_string(), auth_details);
    }

    if let Some(organization) = claims.organization
        && let Some(obj) = response.as_object_mut()
    {
        obj.insert("organization".to_string(), organization);
    }
    if let Some(realm_access) = claims.realm_access
        && let Some(obj) = response.as_object_mut()
    {
        obj.insert("realm_access".to_string(), realm_access);
    }
    if let Some(resource_access) = claims.resource_access
        && let Some(obj) = response.as_object_mut()
    {
        obj.insert("resource_access".to_string(), resource_access);
    }
    if let Some(obj) = response.as_object_mut() {
        const RESERVED: &[&str] = &[
            "active",
            "sub",
            "client_id",
            "aud",
            "scope",
            "token_type",
            "exp",
            "iat",
            "nbf",
            "iss",
            "cnf",
            "act",
            "username",
            "authorization_details",
            "organization",
            "realm_access",
            "resource_access",
        ];
        for (name, value) in claims.custom_claims {
            if !RESERVED.contains(&name.as_str()) {
                obj.insert(name, value);
            }
        }
    }

    let _ = conn.close().await;
    Ok(Json(response))
}
