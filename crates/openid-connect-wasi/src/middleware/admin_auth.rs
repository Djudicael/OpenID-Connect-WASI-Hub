//! Admin authentication extractor.
//!
//! Supports both API key (`X-API-Key` or `Authorization: Bearer <api_key>`)
//! and OIDC access token (`Authorization: Bearer <jwt>` or `Authorization: DPoP <jwt>`)
//! authentication.
//! The broad `admin` permission grants all routes. Every management route also
//! accepts a resource/action permission supplied by API-key scopes or user roles.

use std::sync::{Arc, Mutex};

use axum::extract::FromRequestParts;
use axum::http::Method;
use axum::http::request::Parts;
use axum::response::IntoResponse;
use oidc_apikey::auth::{ApiKeyAuth, ApiKeyError, extract_raw_key_from_headers};
use oidc_oidc::tokens::dpop::{check_and_record_dpop_replay, verify_dpop_proof};
use oidc_repository::Connection;
use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::group_repo::GroupRepo;
use oidc_repository::repositories::identity_provider_repo::IdentityProviderRepo;
use oidc_repository::repositories::organization_repo::OrganizationRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;
use oidc_repository::repositories::role_repo::RoleRepo;
use oidc_repository::repositories::scope_repo::ScopeRepo;
use oidc_repository::repositories::session_repo::SessionRepo;
use oidc_repository::repositories::user_repo::UserRepo;
use oidc_repository::repositories::user_role_repo::UserRoleRepo;

use crate::state::AppState;

/// Authenticated admin identity.
///
/// Accepts either:
/// - An API key with a permission valid for the requested route
/// - A valid, active OIDC user access token whose user roles grant the route permission
#[derive(Clone)]
pub struct AdminAuth {
    /// The authenticated subject (user ID or API key ID).
    pub subject: String,
    /// Whether this is an API key authentication.
    pub is_api_key: bool,
    /// The realm ID associated with this authentication.
    pub realm_id: Option<uuid::Uuid>,
    /// Whether this authenticated caller belongs to the privileged `master` realm.
    pub is_master_realm: bool,
    /// API-key scopes or effective permissions granted through user roles.
    pub permissions: Vec<String>,
    pub route_authorized: bool,
    /// Optional open PostgreSQL connection reused across authentication,
    /// realm authorization, and the route handler to avoid opening multiple
    /// TCP/TLS/SCRAM connections per admin request.
    pub(crate) db_conn: Option<Arc<Mutex<Option<Connection>>>>,
}

impl std::fmt::Debug for AdminAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminAuth")
            .field("subject", &self.subject)
            .field("is_api_key", &self.is_api_key)
            .field("realm_id", &self.realm_id)
            .field("is_master_realm", &self.is_master_realm)
            .field("permissions", &self.permissions)
            .field("route_authorized", &self.route_authorized)
            .finish()
    }
}

impl AdminAuth {
    /// Take the reusable DB connection opened during authentication, if any.
    pub fn take_connection(&self) -> Option<Connection> {
        self.db_conn
            .as_ref()
            .and_then(|slot| slot.lock().ok().and_then(|mut guard| guard.take()))
    }

    pub fn is_global_admin(&self) -> bool {
        self.is_master_realm
            && !self.is_api_key
            && self
                .permissions
                .iter()
                .any(|value| value == "admin" || value == "*")
    }

    /// Return `true` iff the caller is authorized to grant every permission in
    /// `requested` (prevents privilege escalation via role creation/assignment
    /// or API key minting).
    pub fn can_grant_permissions(&self, requested: &[String]) -> bool {
        if self.is_global_admin() {
            return true;
        }
        requested.iter().all(|perm| {
            let trimmed = perm.trim();
            if trimmed.is_empty() {
                return false;
            }
            if self.has_permission(trimmed) {
                return true;
            }
            // Allow granting an organization-scoped permission when the caller holds
            // the corresponding realm-wide organization action (e.g. `organizations:write`).
            let parts: Vec<&str> = trimmed.split(':').collect();
            if parts.len() == 3
                && parts[0] == "organizations"
                && uuid::Uuid::parse_str(parts[1]).is_ok()
                && !parts[2].is_empty()
            {
                return self.has_permission(&format!("organizations:{}", parts[2]));
            }
            false
        })
    }

    pub fn has_permission(&self, permission: &str) -> bool {
        let wildcard = permission
            .rsplit_once(':')
            .map(|(resource, _)| format!("{resource}:*"));
        self.permissions.iter().any(|value| {
            value == "admin"
                || value == "*"
                || value == permission
                || wildcard.as_ref().is_some_and(|wildcard| value == wildcard)
        })
    }

    pub fn has_any_organization_permission(&self) -> bool {
        self.permissions
            .iter()
            .any(|value| value == "admin" || value.starts_with("organizations:"))
    }

    pub fn has_organization_permission(&self, action: &str, organization_id: uuid::Uuid) -> bool {
        self.has_permission("organizations:*")
            || self.has_permission(&format!("organizations:{action}"))
            || self.has_permission(&format!("organizations:{organization_id}:{action}"))
    }

    pub fn organization_ids_with_permission(&self, action: &str) -> Vec<uuid::Uuid> {
        self.permissions
            .iter()
            .filter_map(|permission| {
                let parts: Vec<&str> = permission.split(':').collect();
                (parts.len() == 3 && parts[0] == "organizations" && parts[2] == action)
                    .then(|| parts[1].parse().ok())
                    .flatten()
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthScheme {
    Bearer,
    Dpop,
}

fn extract_authorization_token(parts: &Parts) -> Option<(AuthScheme, &str)> {
    let auth_header = parts.headers.get(axum::http::header::AUTHORIZATION)?;
    let auth_str = auth_header.to_str().ok()?;
    let (scheme, token) = auth_str.split_once(' ')?;
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("Bearer") {
        Some((AuthScheme::Bearer, token))
    } else if scheme.eq_ignore_ascii_case("DPoP") {
        Some((AuthScheme::Dpop, token))
    } else {
        None
    }
}

fn aud_contains(aud: &serde_json::Value, target: &str) -> bool {
    match aud {
        serde_json::Value::String(s) => s == target,
        serde_json::Value::Array(items) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|s| s == target)),
        _ => false,
    }
}

fn aud_matches_admin_api(
    aud: &serde_json::Value,
    client_id: &str,
    session_resources: &[String],
    issuer: &str,
) -> bool {
    if session_resources.is_empty() {
        return aud_contains(aud, client_id);
    }
    let issuer_trimmed = issuer.trim_end_matches('/');
    let api_prefix = format!("{issuer_trimmed}/api");
    let matches_hub = |value: &str| {
        let v = value.trim_end_matches('/');
        v == issuer_trimmed || v == api_prefix || v.starts_with(&format!("{api_prefix}/"))
    };
    match aud {
        serde_json::Value::String(s) => matches_hub(s),
        serde_json::Value::Array(items) => items
            .iter()
            .any(|item| item.as_str().is_some_and(matches_hub)),
        _ => false,
    }
}

fn route_is_authorized(method: &Method, path: &str, auth: &AdminAuth) -> bool {
    if auth.has_permission("admin") {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/api/organizations") {
        let segments: Vec<&str> = rest
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let organization_id = segments.first().and_then(|value| value.parse().ok());
        let action = if method == Method::GET {
            "view"
        } else if segments
            .get(1)
            .is_some_and(|value| matches!(*value, "members" | "invitations"))
        {
            "members"
        } else {
            "manage"
        };
        return match organization_id {
            Some(id) => auth.has_organization_permission(action, id),
            None if method == Method::GET => {
                auth.has_permission("organizations:view")
                    || auth.has_permission("organizations:*")
                    || !auth.organization_ids_with_permission("view").is_empty()
            }
            None => auth.has_permission("organizations:manage"),
        };
    }

    let read = method == Method::GET || method == Method::HEAD;
    let permission = if path == "/api/stats" {
        "stats:read"
    } else if path == "/api/authorization" || path.starts_with("/api/authorization/") {
        if read {
            "authorization:read"
        } else {
            "authorization:write"
        }
    } else if path.starts_with("/api/users/") && path.ends_with("/impersonate") {
        "users:impersonate"
    } else if path.starts_with("/api/users/") && path.contains("/roles") {
        if read { "roles:read" } else { "roles:write" }
    } else if path.starts_with("/api/users/") && path.contains("/groups") {
        if read { "groups:read" } else { "groups:write" }
    } else if path == "/api/users" || path.starts_with("/api/users/") {
        if read { "users:read" } else { "users:write" }
    } else if path == "/api/clients" || path.starts_with("/api/clients/") {
        if read {
            "clients:read"
        } else {
            "clients:write"
        }
    } else if path.starts_with("/api/realms/") && path.contains("/workflows") {
        if read {
            "workflows:read"
        } else if path.ends_with("/run-due")
            || path.ends_with("/activate")
            || path.ends_with("/retry")
            || path.ends_with("/cancel")
        {
            "workflows:execute"
        } else {
            "workflows:write"
        }
    } else if path.starts_with("/api/realms/")
        && (path.contains("/client-policies") || path.contains("/client-policy-profiles"))
    {
        if read || path.ends_with("/evaluate") {
            "clients:read"
        } else {
            "clients:write"
        }
    } else if path.starts_with("/api/realms/")
        && (path.ends_with("/export") || path.ends_with("/email-template-preview"))
    {
        "realms:read"
    } else if path == "/api/realms" || path.starts_with("/api/realms/") {
        if read { "realms:read" } else { "realms:write" }
    } else if path == "/api/sessions" || path.starts_with("/api/sessions/") {
        if read {
            "sessions:read"
        } else {
            "sessions:revoke"
        }
    } else if path == "/api/audit/events" {
        "audit:read"
    } else if path == "/api/scopes" || path.starts_with("/api/scopes/") {
        if read { "scopes:read" } else { "scopes:write" }
    } else if path == "/api/roles" || path.starts_with("/api/roles/") {
        if read { "roles:read" } else { "roles:write" }
    } else if path == "/api/groups" || path.starts_with("/api/groups/") {
        if read { "groups:read" } else { "groups:write" }
    } else if path == "/api/user-federation" || path.starts_with("/api/user-federation/") {
        if read {
            "user_federation:read"
        } else {
            "user_federation:write"
        }
    } else if path == "/api/saml/clients" || path.starts_with("/api/saml/clients/") {
        if read {
            "clients:read"
        } else {
            "clients:write"
        }
    } else if path == "/api/identity-providers" || path.starts_with("/api/identity-providers/") {
        if read {
            "identity_providers:read"
        } else {
            "identity_providers:write"
        }
    } else if path == "/api/keys" || path.starts_with("/api/keys/") {
        if read {
            "api_keys:read"
        } else {
            "api_keys:write"
        }
    } else if path.starts_with("/api/maintenance/") {
        "maintenance:execute"
    } else if path == "/oidc/register" {
        "clients:write"
    } else {
        return false;
    };
    auth.has_permission(permission)
}

async fn route_realm_is_authorized(
    path: &str,
    auth: &AdminAuth,
    conn: &mut Connection,
) -> Result<bool, ApiKeyError> {
    let Some(auth_realm) = auth.realm_id else {
        return Ok(true);
    };
    if auth.is_global_admin() {
        return Ok(true);
    }
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    if segments.first() != Some(&"api") || segments.len() < 3 {
        return Ok(true);
    }
    let Ok(resource_id) = segments[2].parse::<uuid::Uuid>() else {
        return Ok(true);
    };
    if segments[1] == "realms" {
        return Ok(resource_id == auth_realm);
    }

    let resource_realm = match segments[1] {
        "users" => UserRepo
            .find_by_id(conn, resource_id)
            .await
            .map_err(|_| ApiKeyError::Invalid)?
            .map(|item| item.realm_id),
        "clients" => ClientRepo
            .find_by_id(conn, resource_id)
            .await
            .map_err(|_| ApiKeyError::Invalid)?
            .map(|item| item.realm_id),
        "sessions" => SessionRepo
            .find_by_id(conn, resource_id)
            .await
            .map_err(|_| ApiKeyError::Invalid)?
            .map(|item| item.realm_id),
        "scopes" => ScopeRepo
            .find_by_id(conn, resource_id)
            .await
            .map_err(|_| ApiKeyError::Invalid)?
            .map(|item| item.realm_id),
        "roles" => RoleRepo
            .find_by_id(conn, resource_id)
            .await
            .map_err(|_| ApiKeyError::Invalid)?
            .map(|item| item.realm_id),
        "groups" => GroupRepo
            .find_by_id(conn, resource_id)
            .await
            .map_err(|_| ApiKeyError::Invalid)?
            .map(|item| item.realm_id),
        "identity-providers" => IdentityProviderRepo
            .find_by_id(conn, resource_id)
            .await
            .map_err(|_| ApiKeyError::Invalid)?
            .map(|item| item.realm_id),
        "organizations" => OrganizationRepo
            .find_by_id(conn, resource_id)
            .await
            .map_err(|_| ApiKeyError::Invalid)?
            .map(|item| item.realm_id),
        // API-key records perform this check after loading the record so the
        // extractor never tries to authenticate and query the same key twice.
        "keys" => None,
        _ => None,
    };
    Ok(resource_realm.is_none_or(|realm_id| realm_id == auth_realm))
}

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = ApiKeyError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // 1. Only attempt API-key authentication if a syntactically valid API key
        // header is present — avoids opening and dropping an unused DB connection
        // on every JWT-authenticated request.
        if let Some(raw_key) = extract_raw_key_from_headers(&parts.headers) {
            let pg = wasi_pg_client::Connection::connect(&state.db_config)
                .await
                .map_err(|_| ApiKeyError::Invalid)?;
            let mut conn = Connection::from_pg_client(pg);
            let api_key_auth = ApiKeyAuth::verify_on_connection(&mut conn, &raw_key).await?;
            let mut auth = AdminAuth {
                subject: api_key_auth.api_key.id.to_string(),
                is_api_key: true,
                realm_id: Some(api_key_auth.api_key.realm_id),
                is_master_realm: false,
                permissions: api_key_auth.api_key.scopes,
                route_authorized: false,
                db_conn: None,
            };
            auth.route_authorized = route_is_authorized(&parts.method, parts.uri.path(), &auth);
            if auth.route_authorized {
                auth.route_authorized =
                    route_realm_is_authorized(parts.uri.path(), &auth, &mut conn).await?;
            }
            if auth.route_authorized {
                auth.db_conn = Some(Arc::new(Mutex::new(Some(conn))));
                return Ok(auth);
            }
            let _ = conn.close().await;
            return Err(ApiKeyError::InsufficientScope);
        }

        // If the caller explicitly sent X-API-Key with a malformed value, reject as Invalid.
        if parts.headers.contains_key("x-api-key") {
            return Err(ApiKeyError::Invalid);
        }

        // 2. Try OIDC Bearer / DPoP access token authentication.
        let Some((scheme, token)) = extract_authorization_token(parts) else {
            return Err(ApiKeyError::Missing);
        };

        // Open ONE DB connection up front and reuse it for JWT key lookup, DPoP
        // replay check, session, realm, client, user, permissions, realm-scope
        // check, and the downstream handler.
        let pg = wasi_pg_client::Connection::connect(&state.db_config)
            .await
            .map_err(|_| ApiKeyError::Invalid)?;
        let mut conn = Connection::from_pg_client(pg);

        let oidc_state = state.oidc_state();
        let claims = match oidc_state
            .verify_access_token_with_claims_any_issuer_conn(&mut conn, token)
            .await
        {
            Ok(claims) => claims,
            Err(e) => {
                tracing::debug!("OIDC token verification failed: {e}");
                let _ = conn.close().await;
                return Err(ApiKeyError::Invalid);
            }
        };

        // Enforce sender-constrained token bindings:
        // - `cnf["x5t#S256"]` (Mutual-TLS, RFC 8705)
        // - `cnf["jkt"]` (DPoP, RFC 9449)
        let mut verified_dpop_proof = None;
        let has_dpop_binding = claims.cnf.as_ref().and_then(|c| c.get("jkt")).is_some();

        if let Some(ref cnf) = claims.cnf {
            if let Some(expected_x5t) = cnf.get("x5t#S256").and_then(|v| v.as_str()) {
                if expected_x5t.is_empty() {
                    let _ = conn.close().await;
                    return Err(ApiKeyError::Invalid);
                }
                let client_cert = match oidc_oidc::tokens::mtls::extract_client_certificate(
                    &parts.headers,
                    &state.config.mtls,
                ) {
                    Ok(cert) => cert,
                    Err(_) => {
                        let _ = conn.close().await;
                        return Err(ApiKeyError::Invalid);
                    }
                };
                if oidc_oidc::tokens::mtls::verify_mtls_token_binding(
                    expected_x5t,
                    client_cert.as_ref(),
                )
                .is_err()
                {
                    let _ = conn.close().await;
                    return Err(ApiKeyError::Invalid);
                }
            }

            if let Some(jkt) = cnf.get("jkt").and_then(|v| v.as_str()) {
                if scheme != AuthScheme::Dpop || jkt.is_empty() {
                    let _ = conn.close().await;
                    return Err(ApiKeyError::Invalid);
                }
                let Some(dpop_header) = parts.headers.get("dpop").and_then(|h| h.to_str().ok())
                else {
                    let _ = conn.close().await;
                    return Err(ApiKeyError::Invalid);
                };
                let expected_htu = format!(
                    "{}{}",
                    state.config.issuer.trim_end_matches('/'),
                    parts.uri.path()
                );
                let now_secs = jiff::Timestamp::now().as_second();
                let proof = match verify_dpop_proof(
                    dpop_header,
                    parts.method.as_str(),
                    &expected_htu,
                    Some(token),
                    now_secs,
                ) {
                    Ok(proof) => proof,
                    Err(_) => {
                        let _ = conn.close().await;
                        return Err(ApiKeyError::Invalid);
                    }
                };
                use subtle::ConstantTimeEq;
                if proof.jwk_thumbprint.len() != jkt.len()
                    || !bool::from(proof.jwk_thumbprint.as_bytes().ct_eq(jkt.as_bytes()))
                {
                    let _ = conn.close().await;
                    return Err(ApiKeyError::Invalid);
                }
                verified_dpop_proof = Some(proof);
            }
        }

        if scheme == AuthScheme::Dpop && !has_dpop_binding {
            let _ = conn.close().await;
            return Err(ApiKeyError::Invalid);
        }

        if let Some(ref proof) = verified_dpop_proof
            && check_and_record_dpop_replay(&mut conn, proof)
                .await
                .is_err()
        {
            let _ = conn.close().await;
            return Err(ApiKeyError::Invalid);
        }

        let access_hash = oidc_core::utils::sha2_256_hex(token);
        let session = match SessionRepo
            .find_by_access_token_hash(&mut conn, &access_hash)
            .await
        {
            Ok(Some(s)) => s,
            _ => {
                let _ = conn.close().await;
                return Err(ApiKeyError::Invalid);
            }
        };

        let now = jiff::Timestamp::now();
        if session.revoked || session.family_revoked || session.expires_at <= now {
            let _ = conn.close().await;
            return Err(ApiKeyError::Invalid);
        }

        let mut realm_soft_deleted = false;
        let is_master_realm = match RealmRepo.find_by_id(&mut conn, session.realm_id).await {
            Ok(Some(realm)) if realm.enabled => realm.name == "master",
            Ok(None) if parts.uri.path() == "/api/realms/import" => {
                // Allow a master-realm global admin to restore a soft-deleted
                // realm (including `master`) via `/api/realms/import`.
                let deleted_master = conn
                    .query_one_params(
                        "SELECT name, enabled FROM realms WHERE id = $1",
                        &[&session.realm_id],
                    )
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|row| {
                        let name = row.get::<String>(0).unwrap_or_default();
                        let enabled = row.get::<bool>(1).unwrap_or(false);
                        enabled && name == "master"
                    });
                if !deleted_master {
                    let _ = conn.close().await;
                    return Err(ApiKeyError::Invalid);
                }
                realm_soft_deleted = true;
                true
            }
            _ => {
                let _ = conn.close().await;
                return Err(ApiKeyError::Invalid);
            }
        };

        let client = match ClientRepo.find_by_id(&mut conn, session.client_id).await {
            Ok(Some(c)) => c,
            _ => {
                let _ = conn.close().await;
                return Err(ApiKeyError::Invalid);
            }
        };

        if !aud_matches_admin_api(
            &claims.aud,
            &client.client_id,
            &session.resource,
            &state.config.issuer,
        ) {
            let _ = conn.close().await;
            return Err(ApiKeyError::Invalid);
        }

        // Resolve the caller from the server-side session rather than parsing `sub`.
        // This handles pairwise subjects accurately, prevents `client_id == user_uuid`
        // impersonation, and ensures `client_credentials` tokens cannot escalate via `scope`.
        let (subject, realm_id, permissions) = if let Some(user_id) = session.user_id {
            let user = match UserRepo.find_by_id(&mut conn, user_id).await {
                Ok(Some(u)) if u.enabled => u,
                _ => {
                    let _ = conn.close().await;
                    return Err(ApiKeyError::Invalid);
                }
            };
            match OrganizationRepo
                .is_managed_user_blocked(&mut conn, user.id)
                .await
            {
                Ok(false) => {}
                _ => {
                    let _ = conn.close().await;
                    return Err(ApiKeyError::Invalid);
                }
            }
            let effective_permissions = UserRoleRepo
                .find_effective_permissions(&mut conn, user.id)
                .await
                .map_err(|_| ApiKeyError::Invalid)?;
            (
                user.id.to_string(),
                Some(user.realm_id),
                effective_permissions,
            )
        } else {
            // Non-user (client_credentials) sessions never gain admin authority
            // from token scopes and stay scoped to their session's realm.
            (claims.sub, Some(session.realm_id), Vec::new())
        };

        let mut auth = AdminAuth {
            subject,
            is_api_key: false,
            realm_id,
            is_master_realm,
            permissions,
            route_authorized: false,
            db_conn: None,
        };
        if realm_soft_deleted && !auth.is_global_admin() {
            let _ = conn.close().await;
            return Err(ApiKeyError::Invalid);
        }
        auth.route_authorized = route_is_authorized(&parts.method, parts.uri.path(), &auth);
        if auth.route_authorized {
            auth.route_authorized =
                route_realm_is_authorized(parts.uri.path(), &auth, &mut conn).await?;
        }
        if auth.route_authorized {
            auth.db_conn = Some(Arc::new(Mutex::new(Some(conn))));
            Ok(auth)
        } else {
            let _ = conn.close().await;
            Err(ApiKeyError::InsufficientScope)
        }
    }
}

/// Convert AdminAuth extraction failure into an HTTP response.
pub fn admin_auth_rejection(err: ApiKeyError) -> axum::response::Response {
    err.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(permissions: &[String]) -> AdminAuth {
        AdminAuth {
            subject: "user".into(),
            is_api_key: false,
            realm_id: None,
            is_master_realm: false,
            permissions: permissions.to_vec(),
            route_authorized: false,
            db_conn: None,
        }
    }

    #[test]
    fn global_admin_is_strictly_restricted_to_master_realm() {
        let tenant_admin = AdminAuth {
            subject: "tenant-user".into(),
            is_api_key: false,
            realm_id: Some(uuid::Uuid::now_v7()),
            is_master_realm: false,
            permissions: vec!["admin".into()],
            route_authorized: false,
            db_conn: None,
        };
        assert!(!tenant_admin.is_global_admin());

        let master_admin = AdminAuth {
            is_master_realm: true,
            ..tenant_admin.clone()
        };
        assert!(master_admin.is_global_admin());

        let master_api_key = AdminAuth {
            is_api_key: true,
            ..master_admin
        };
        assert!(!master_api_key.is_global_admin());
    }

    #[test]
    fn can_grant_permissions_blocks_privilege_escalation() {
        let role_writer = auth(&["roles:write".into(), "users:read".into()]);
        assert!(role_writer.can_grant_permissions(&["roles:write".into()]));
        assert!(!role_writer.can_grant_permissions(&["admin".into()]));
        assert!(!role_writer.can_grant_permissions(&["*".into()]));
        assert!(!role_writer.can_grant_permissions(&["users:write".into()]));
        assert!(!role_writer.can_grant_permissions(&["users:*".into()]));
    }

    #[test]
    fn organization_permissions_are_action_and_resource_scoped() {
        let id = uuid::Uuid::now_v7();
        let value = auth(&[
            format!("organizations:{id}:view"),
            format!("organizations:{id}:members"),
        ]);
        assert!(route_is_authorized(
            &Method::GET,
            &format!("/api/organizations/{id}"),
            &value
        ));
        assert!(route_is_authorized(
            &Method::POST,
            &format!("/api/organizations/{id}/members"),
            &value
        ));
        assert!(!route_is_authorized(
            &Method::PUT,
            &format!("/api/organizations/{id}"),
            &value
        ));
        assert!(!route_is_authorized(
            &Method::GET,
            &format!("/api/organizations/{}", uuid::Uuid::now_v7()),
            &value
        ));
    }

    #[test]
    fn realm_manage_permission_can_create_organizations() {
        let value = auth(&["organizations:manage".into()]);
        assert!(route_is_authorized(
            &Method::POST,
            "/api/organizations",
            &value
        ));
        assert!(!route_is_authorized(&Method::GET, "/api/users", &value));
    }

    #[test]
    fn aud_matches_admin_api_rejects_external_resource_tokens() {
        let client_aud = serde_json::json!(["admin-ui"]);
        assert!(aud_matches_admin_api(
            &client_aud,
            "admin-ui",
            &[],
            "https://auth.example.com"
        ));
        assert!(!aud_matches_admin_api(
            &client_aud,
            "other-client",
            &[],
            "https://auth.example.com"
        ));

        let external_aud = serde_json::json!(["https://billing.example.com"]);
        assert!(!aud_matches_admin_api(
            &external_aud,
            "admin-ui",
            &["https://billing.example.com".to_string()],
            "https://auth.example.com"
        ));

        let hub_api_aud = serde_json::json!(["https://auth.example.com/api"]);
        assert!(aud_matches_admin_api(
            &hub_api_aud,
            "admin-ui",
            &["https://auth.example.com/api".to_string()],
            "https://auth.example.com"
        ));
    }

    #[test]
    fn every_admin_resource_requires_its_action_permission() {
        let cases = [
            (Method::GET, "/api/stats", "stats:read"),
            (Method::GET, "/api/users", "users:read"),
            (Method::POST, "/api/users", "users:write"),
            (
                Method::POST,
                "/api/users/01990000-0000-7000-8000-000000000001/impersonate",
                "users:impersonate",
            ),
            (Method::GET, "/api/clients", "clients:read"),
            (Method::POST, "/api/clients", "clients:write"),
            (
                Method::GET,
                "/api/realms/01990000-0000-7000-8000-000000000001/client-policies",
                "clients:read",
            ),
            (
                Method::POST,
                "/api/realms/01990000-0000-7000-8000-000000000001/client-policies/evaluate",
                "clients:read",
            ),
            (
                Method::POST,
                "/api/realms/01990000-0000-7000-8000-000000000001/client-policy-profiles",
                "clients:write",
            ),
            (
                Method::GET,
                "/api/realms/01990000-0000-7000-8000-000000000001/workflows",
                "workflows:read",
            ),
            (
                Method::POST,
                "/api/realms/01990000-0000-7000-8000-000000000001/workflows",
                "workflows:write",
            ),
            (
                Method::POST,
                "/api/realms/01990000-0000-7000-8000-000000000001/workflows/run-due",
                "workflows:execute",
            ),
            (Method::GET, "/api/realms", "realms:read"),
            (
                Method::POST,
                "/api/realms/01990000-0000-7000-8000-000000000001/export",
                "realms:read",
            ),
            (
                Method::POST,
                "/api/realms/01990000-0000-7000-8000-000000000001/email-template-preview",
                "realms:read",
            ),
            (Method::POST, "/api/realms/import", "realms:write"),
            (
                Method::PUT,
                "/api/realms/01990000-0000-7000-8000-000000000001",
                "realms:write",
            ),
            (Method::GET, "/api/sessions", "sessions:read"),
            (
                Method::POST,
                "/api/sessions/01990000-0000-7000-8000-000000000001/revoke",
                "sessions:revoke",
            ),
            (Method::GET, "/api/audit/events", "audit:read"),
            (Method::GET, "/api/scopes", "scopes:read"),
            (Method::POST, "/api/scopes", "scopes:write"),
            (Method::GET, "/api/roles", "roles:read"),
            (Method::POST, "/api/roles", "roles:write"),
            (Method::GET, "/api/groups", "groups:read"),
            (Method::POST, "/api/groups", "groups:write"),
            (
                Method::GET,
                "/api/identity-providers",
                "identity_providers:read",
            ),
            (
                Method::POST,
                "/api/identity-providers",
                "identity_providers:write",
            ),
            (Method::GET, "/api/user-federation", "user_federation:read"),
            (
                Method::POST,
                "/api/user-federation",
                "user_federation:write",
            ),
            (
                Method::POST,
                "/api/user-federation/01990000-0000-7000-8000-000000000001/sync",
                "user_federation:write",
            ),
            (Method::GET, "/api/keys", "api_keys:read"),
            (Method::POST, "/api/keys", "api_keys:write"),
            (
                Method::POST,
                "/api/maintenance/cleanup",
                "maintenance:execute",
            ),
            (Method::POST, "/oidc/register", "clients:write"),
        ];
        for (method, path, permission) in cases {
            let allowed = auth(&[permission.to_string()]);
            let denied = auth(&["unrelated:read".into()]);
            assert!(
                route_is_authorized(&method, path, &allowed),
                "{method} {path} must accept {permission}"
            );
            assert!(
                !route_is_authorized(&method, path, &denied),
                "{method} {path} must reject unrelated permissions"
            );
        }
    }

    #[test]
    fn resource_wildcards_do_not_cross_resource_boundaries() {
        let value = auth(&["users:*".into()]);
        assert!(route_is_authorized(&Method::GET, "/api/users", &value));
        assert!(route_is_authorized(
            &Method::DELETE,
            "/api/users/01990000-0000-7000-8000-000000000001",
            &value
        ));
        assert!(!route_is_authorized(&Method::GET, "/api/clients", &value));
        assert!(route_is_authorized(
            &Method::POST,
            "/api/users/01990000-0000-7000-8000-000000000001/impersonate",
            &value
        ));
    }
}
