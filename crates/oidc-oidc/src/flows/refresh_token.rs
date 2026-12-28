//! Refresh Token flow.

use oidc_core::OidcError;
use oidc_core::models::Session;
use oidc_core::traits::token_service::{AccessTokenExtraClaims, IdTokenExtraClaims, TokenService};
use oidc_core::utils::{generate_opaque_token, generate_uuid_v7, sha2_256_hex};
use oidc_repository::mapper::pg_err;
use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::organization_repo::OrganizationRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;
use oidc_repository::repositories::session_repo::SessionRepo;
use oidc_repository::repositories::user_repo::UserRepo;
use oidc_repository::with_transaction;
use serde_json::{Value, json};

use crate::state::OidcState;

/// Refresh Token flow handler.
pub struct RefreshTokenFlow;

impl RefreshTokenFlow {
    /// Execute the refresh token flow with rotation and family detection.
    ///
    /// When `dpop_jkt` is provided, the access token is bound to the DPoP
    /// key via a `cnf.jkt` claim and `token_type` is `"DPoP"` (RFC 9449).
    pub async fn execute(
        state: &OidcState,
        refresh_token: &str,
        authenticated_client_id: uuid::Uuid,
        dpop_jkt: Option<&str>,
    ) -> Result<Value, OidcError> {
        // Reuse a single database connection across both phases to avoid a
        // redundant TCP + TLS + SCRAM handshake on every refresh.
        let mut conn = state.connect().await?;
        Self::execute_with_conn(
            state,
            &mut conn,
            refresh_token,
            authenticated_client_id,
            dpop_jkt,
        )
        .await
    }

    /// Execute the refresh token flow reusing an existing database connection.
    pub async fn execute_with_conn(
        state: &OidcState,
        conn: &mut oidc_repository::Connection,
        refresh_token: &str,
        authenticated_client_id: uuid::Uuid,
        dpop_jkt: Option<&str>,
    ) -> Result<Value, OidcError> {
        let refresh_hash = sha2_256_hex(refresh_token);

        // --- Phase 1: Check for replay / theft detection ---
        // This runs in its own transaction so that revocation changes are
        // committed even though we return an error.
        {
            conn.begin().await.map_err(pg_err)?;

            let session = match SessionRepo
                .find_by_refresh_token_hash(conn, &refresh_hash)
                .await?
            {
                Some(s) => s,
                None => {
                    let _ = conn.rollback().await;
                    return Err(OidcError::InvalidRequest);
                }
            };

            if session.client_id != authenticated_client_id {
                let _ = conn.rollback().await;
                return Err(OidcError::InvalidClient);
            }

            if session.revoked || session.family_revoked {
                let _ = conn.rollback().await;
                return Err(OidcError::InvalidRequest);
            }

            let now = jiff::Timestamp::now();
            let refresh_expired = session
                .refresh_expires_at
                .is_none_or(|expiry| expiry <= now);
            let maximum_expired = session
                .offline_max_expires_at
                .is_some_and(|expiry| expiry <= now);
            if refresh_expired || maximum_expired {
                if let Some(family_id) = session.token_family_id {
                    SessionRepo.revoke_family(conn, family_id).await?;
                } else {
                    SessionRepo.revoke(conn, session.id).await?;
                }
                conn.commit().await.map_err(pg_err)?;
                return Err(OidcError::InvalidRequest);
            }

            // --- Token theft detection ---
            // If this session was already rotated (has a successor), it's a reuse.
            // Commit the revocation before returning the error.
            if session.rotated_at.is_some() {
                SessionRepo.mark_reused(conn, session.id).await?;
                if let Some(family_id) = session.token_family_id {
                    SessionRepo.revoke_family(conn, family_id).await?;
                }
                conn.commit().await.map_err(pg_err)?;
                return Err(OidcError::InvalidRequest);
            }

            // No theft — rollback to release the FOR UPDATE lock.
            let _ = conn.rollback().await;
        }

        // --- Phase 2: Normal rotation ---
        with_transaction!(conn, pg_err, {
            // Re-fetch the session (we verified above it's not revoked/rotated).
            let session = match SessionRepo
                .find_by_refresh_token_hash(conn, &refresh_hash)
                .await?
            {
                Some(s)
                    if s.client_id == authenticated_client_id
                        && !s.revoked
                        && !s.family_revoked
                        && s.rotated_at.is_none() =>
                {
                    s
                }
                Some(s) if s.client_id != authenticated_client_id => {
                    return Err(OidcError::InvalidClient);
                }
                Some(_) => return Err(OidcError::InvalidRequest),
                None => return Err(OidcError::InvalidRequest),
            };
            let now = jiff::Timestamp::now();
            if session
                .refresh_expires_at
                .is_none_or(|expiry| expiry <= now)
                || session
                    .offline_max_expires_at
                    .is_some_and(|expiry| expiry <= now)
            {
                return Err(OidcError::InvalidRequest);
            }

            // --- Fetch user for ID token claims ---
            let user_id = session.user_id.ok_or(OidcError::NotFound("user".into()))?;
            let user = match UserRepo.find_by_id(conn, user_id).await? {
                Some(u) => u,
                None => return Err(OidcError::NotFound("user".into())),
            };
            if !user.enabled {
                return Err(OidcError::AuthorizationDenied(
                    "Account disabled".to_string(),
                ));
            }
            if OrganizationRepo
                .is_managed_user_blocked(conn, user.id)
                .await?
            {
                return Err(OidcError::AuthorizationDenied(
                    "Account organization is disabled".to_string(),
                ));
            }

            // --- Issue new tokens ---
            // Compute subject based on client's subject_type
            // We need to look up the client to check subject_type
            let client = match ClientRepo.find_by_id(conn, session.client_id).await? {
                Some(c) if c.enabled => c,
                Some(_) => return Err(OidcError::InvalidClient),
                None => return Err(OidcError::InvalidClient),
            };
            let offline_policy = if session.offline_session {
                let realm = RealmRepo
                    .find_by_id(conn, session.realm_id)
                    .await?
                    .ok_or_else(|| OidcError::NotFound("realm".into()))?;
                Some(oidc_core::models::OfflineSessionPolicy::from_realm_config(
                    &realm.config,
                ))
            } else {
                None
            };

            let subject = if client.subject_type == "pairwise" {
                let sector = oidc_core::utils::extract_sector_identifier(
                    client.sector_identifier_uri.as_deref(),
                    &client.redirect_uris,
                )
                .unwrap_or_default();
                oidc_core::utils::compute_pairwise_sub(
                    &user_id.to_string(),
                    &sector,
                    &state.pairwise_salt,
                )
            } else {
                user_id.to_string()
            };
            let audience = client.client_id.clone();
            let scopes = session.scope.clone();
            let organization = crate::organization_claims::resolve_organization_claim(
                conn, user_id, client.id, &scopes,
            )
            .await?;
            let role_claims = crate::role_claims::resolve_role_claims(conn, user_id).await?;
            let mapped_claims = crate::protocol_mappers::resolve_mapped_claims(
                conn,
                client.id,
                Some(&user),
                &scopes,
            )
            .await?;
            let include_access_roles = scopes.iter().any(|scope| scope == "roles");

            // Generate sid early so it can be included in both the ID token and session
            let sid = oidc_core::utils::generate_sid().unwrap_or_default();

            let token_svc = state
                .token_service_for_realm_with_conn(conn, session.realm_id)
                .await?;
            let access_token = token_svc
                .issue_access_token_with_extra(
                    &subject,
                    &audience,
                    &scopes,
                    dpop_jkt,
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
                        mtls_x5t_s256: state.request_mtls_x5t_s256.clone(),
                    }),
                )
                .await?;

            let at_hash = token_svc.compute_token_hash(&access_token);

            let original_auth_time = session.auth_time.unwrap_or(session.created_at);
            let id_token_extra = IdTokenExtraClaims {
                custom_claims: mapped_claims.id_token,
                additional_audiences: mapped_claims.id_audiences,
                at_hash: Some(at_hash),
                auth_time: Some(original_auth_time.as_second()),
                sid: Some(sid.clone()),
                email: Some(user.email.clone()),
                email_verified: Some(user.email_verified),
                name: user.username.clone(),
                given_name: user.given_name.clone(),
                family_name: user.family_name.clone(),
                acr: Some(session.acr.clone()),
                amr: Some(session.amr.clone()),
                organization,
                roles: role_claims.roles,
                realm_access: role_claims.realm_access,
                resource_access: role_claims.resource_access,
                ..Default::default()
            };

            let id_token = token_svc
                .issue_id_token(&subject, &audience, Some(id_token_extra))
                .await?;

            // Optionally encrypt the ID token if the client has JWE configured
            let id_token = crate::flows::maybe_encrypt_id_token(state, &id_token, &client)?;

            // --- Store new session with rotation chain ---
            let new_access_hash = sha2_256_hex(&access_token);
            let new_refresh_token_value = generate_opaque_token()?;
            let new_refresh_hash = Some(sha2_256_hex(&new_refresh_token_value));
            let now = jiff::Timestamp::now();
            let refresh_expires_at = if let Some(policy) = offline_policy {
                let maximum = session
                    .offline_max_expires_at
                    .ok_or(OidcError::InvalidRequest)?;
                Some(std::cmp::min(
                    now + jiff::SignedDuration::from_secs(policy.idle_seconds),
                    maximum,
                ))
            } else {
                Some(now + jiff::SignedDuration::from_hours((7) * 24))
            };

            let new_session = Session {
                id: generate_uuid_v7(),
                sid,
                user_id: Some(user_id),
                realm_id: session.realm_id,
                client_id: session.client_id,
                grant_type: "refresh_token".to_string(),
                access_token_hash: new_access_hash,
                refresh_token_hash: new_refresh_hash,
                id_token_jti: None,
                scope: scopes.clone(),
                revoked: false,
                expires_at: now + jiff::SignedDuration::from_mins(15),
                refresh_expires_at,
                offline_session: session.offline_session,
                offline_max_expires_at: session.offline_max_expires_at,
                created_at: now,
                auth_time: Some(original_auth_time),
                last_used_at: None,
                token_family_id: session.token_family_id,
                previous_session_id: Some(session.id),
                rotated_at: None,
                reused_at: None,
                family_revoked: false,
                authorization_details: session.authorization_details.clone(),
                resource: session.resource.clone(),
                acr: session.acr.clone(),
                amr: session.amr.clone(),
            };

            SessionRepo.create(conn, &new_session).await?;

            // Mark the old session as rotated via the repository
            SessionRepo.mark_rotated(conn, session.id).await?;

            let token_type = if dpop_jkt.is_some() { "DPoP" } else { "Bearer" };

            Ok(json!({
                "access_token": access_token,
                "token_type": token_type,
                "expires_in": 900,
                "refresh_token": new_refresh_token_value,
                "refresh_expires_in": refresh_expires_at.map(|expiry| (expiry - now).as_secs()),
                "id_token": id_token,
                "scope": scopes.join(" "),
            }))
        })
    }
}
