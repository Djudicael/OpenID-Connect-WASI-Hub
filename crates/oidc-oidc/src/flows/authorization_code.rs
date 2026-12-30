//! Authorization Code + PKCE flow.

use oidc_core::OidcError;
use oidc_core::models::Session;
use oidc_core::traits::token_service::{AccessTokenExtraClaims, IdTokenExtraClaims, TokenService};
use oidc_core::utils::{generate_opaque_token, generate_uuid_v7, sha2_256_hex, verify_s256};
use oidc_repository::mapper::pg_err;
use oidc_repository::repositories::auth_code_repo::AuthCodeRepo;
use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;
use oidc_repository::repositories::session_repo::SessionRepo;
use oidc_repository::repositories::user_repo::UserRepo;
use oidc_repository::with_transaction;
use serde_json::{Value, json};

use crate::state::OidcState;

/// Authorization Code flow handler.
pub struct AuthorizationCodeFlow;

impl AuthorizationCodeFlow {
    /// Execute the authorization code flow.
    ///
    /// When `dpop_jkt` is provided, the access token is bound to the DPoP
    /// key via a `cnf.jkt` claim and `token_type` is `"DPoP"` (RFC 9449).
    pub async fn execute(
        state: &OidcState,
        code: &str,
        redirect_uri: &str,
        client_id: &str,
        code_verifier: &str,
        dpop_jkt: Option<&str>,
    ) -> Result<Value, OidcError> {
        let mut conn = state.connect().await?;
        Self::execute_with_conn(
            state,
            &mut conn,
            code,
            redirect_uri,
            client_id,
            code_verifier,
            dpop_jkt,
        )
        .await
    }

    /// Execute the authorization code flow reusing an existing database connection.
    pub async fn execute_with_conn(
        state: &OidcState,
        conn: &mut oidc_repository::Connection,
        code: &str,
        redirect_uri: &str,
        client_id: &str,
        code_verifier: &str,
        dpop_jkt: Option<&str>,
    ) -> Result<Value, OidcError> {
        enum CodeOutcome {
            Reused,
            Issued(Value),
        }

        let outcome: CodeOutcome = with_transaction!(conn, pg_err, {
            // --- Look up and lock the authorization code (including already-used rows) ---
            let auth_code = match AuthCodeRepo
                .find_by_code_any_state_for_update(conn, code)
                .await?
            {
                Some(ac) => ac,
                None => {
                    return Err(OidcError::AuthenticationFailed(
                        "Invalid authorization code".into(),
                    ));
                }
            };

            // RFC 6749 §4.1.2: If an authorization code is used more than once,
            // revoke all tokens previously issued based on that authorization code
            // and COMMIT the revocation before returning `invalid_grant`.
            if auth_code.used {
                let _ = SessionRepo
                    .revoke_by_user_and_client(conn, auth_code.user_id, auth_code.client_id)
                    .await;
                return Ok(CodeOutcome::Reused);
            }

            if auth_code.expires_at <= jiff::Timestamp::now() {
                return Err(OidcError::AuthenticationFailed(
                    "Authorization code has expired".into(),
                ));
            }

            if auth_code.redirect_uri != redirect_uri {
                return Err(OidcError::InvalidRequest);
            }

            // --- Validate client ---
            let client = match ClientRepo.find_by_client_id(conn, client_id).await? {
                Some(c) if c.enabled => c,
                Some(_) | None => return Err(OidcError::InvalidClient),
            };
            // RFC 6749 §5.2: if the authorization code was issued to a different client,
            // return `invalid_grant` (400), not `invalid_client` (401).
            if client.id != auth_code.client_id {
                return Err(OidcError::AuthenticationFailed(
                    "Authorization code was not issued to this client".into(),
                ));
            }

            // --- PKCE verification ---
            // Enforce S256 whenever a code_challenge was bound to the authorization code
            // or the client requires PKCE (RFC 7636).
            if (!auth_code.code_challenge.is_empty() || client.pkce_required)
                && (code_verifier.is_empty()
                    || !verify_s256(code_verifier, &auth_code.code_challenge))
            {
                return Err(OidcError::AuthenticationFailed(
                    "Invalid PKCE code_verifier".into(),
                ));
            }

            // --- Verify realm and user are still enabled and unblocked ---
            match oidc_repository::repositories::realm_repo::RealmRepo
                .find_by_id(conn, auth_code.realm_id)
                .await?
            {
                Some(realm) if realm.enabled => {}
                _ => {
                    return Err(OidcError::AuthenticationFailed("Realm is disabled".into()));
                }
            }

            // --- Mark code as used ---
            AuthCodeRepo.mark_used(conn, auth_code.id).await?;

            // --- Fetch user for ID token claims ---
            let user = match UserRepo.find_by_id(conn, auth_code.user_id).await? {
                Some(u) if u.enabled => u,
                Some(_) => {
                    return Err(OidcError::AuthenticationFailed("User is disabled".into()));
                }
                None => return Err(OidcError::NotFound("user".into())),
            };
            if oidc_repository::repositories::organization_repo::OrganizationRepo
                .is_managed_user_blocked(conn, user.id)
                .await?
            {
                return Err(OidcError::AuthorizationDenied(
                    "User is blocked by organization policy".into(),
                ));
            }

            // --- Issue tokens ---
            // Compute subject based on client's subject_type
            let subject = if client.subject_type == "pairwise" {
                let sector = oidc_core::utils::extract_sector_identifier(
                    client.sector_identifier_uri.as_deref(),
                    &client.redirect_uris,
                )
                .unwrap_or_default();
                oidc_core::utils::compute_pairwise_sub(
                    &auth_code.user_id.to_string(),
                    &sector,
                    &state.pairwise_salt,
                )
            } else {
                auth_code.user_id.to_string()
            };
            let audience = client.client_id.clone();
            let scopes = auth_code.scope.clone();
            let offline_session = scopes.iter().any(|scope| scope == "offline_access");
            let offline_policy = if offline_session {
                let realm = RealmRepo
                    .find_by_id(conn, auth_code.realm_id)
                    .await?
                    .ok_or_else(|| OidcError::NotFound("realm".into()))?;
                Some(oidc_core::models::OfflineSessionPolicy::from_realm_config(
                    &realm.config,
                ))
            } else {
                None
            };
            let organization = crate::organization_claims::resolve_organization_claim(
                conn, user.id, client.id, &scopes,
            )
            .await?;
            let role_claims = crate::role_claims::resolve_role_claims(conn, user.id).await?;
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
                .token_service_for_realm_with_conn(conn, auth_code.realm_id)
                .await?;
            let access_token = token_svc
                .issue_access_token_with_extra(
                    &subject,
                    &audience,
                    &scopes,
                    dpop_jkt,
                    auth_code.authorization_details.as_ref(),
                    Some(auth_code.resource.as_slice()),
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
                        act: None,
                    }),
                )
                .await?;

            let at_hash = token_svc.compute_token_hash(&access_token);
            let c_hash = token_svc.compute_token_hash(code);

            // Use the assurance established before the code was issued.
            let resolved_acr_amr = oidc_core::utils::ResolvedAcrAmr {
                acr: auth_code
                    .auth_acr
                    .clone()
                    .unwrap_or_else(|| oidc_core::utils::ACR_BRONZE.to_string()),
                amr: if auth_code.auth_amr.is_empty() {
                    vec![oidc_core::utils::AMR_PWD.to_string()]
                } else {
                    auth_code.auth_amr.clone()
                },
            };

            // Resolve claims locale based on user preference and requested claims_locales
            let resolved_locale =
                oidc_core::utils::resolve_locale(&user.locale, &auth_code.claims_locales);

            // Preserve the user's original authentication timestamp across SSO
            // flows (OIDC Core §2 / §3.1.2.1 `prompt=none`, `max_age`, `id_token_hint`).
            let auth_time = SessionRepo
                .find_active_by_user_id(conn, user.id)
                .await
                .ok()
                .and_then(|sessions| {
                    sessions
                        .into_iter()
                        .filter_map(|s| s.auth_time.or(Some(s.created_at)))
                        .max()
                })
                .unwrap_or_else(jiff::Timestamp::now);

            let id_token_extra = IdTokenExtraClaims {
                custom_claims: mapped_claims.id_token,
                additional_audiences: mapped_claims.id_audiences,
                nonce: auth_code.nonce.clone(),
                at_hash: Some(at_hash),
                c_hash: Some(c_hash),
                auth_time: Some(auth_time.as_second()),
                sid: Some(sid.clone()),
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
                locale: Some(resolved_locale),
                phone_number: user.phone_number.clone(),
                phone_number_verified: user.phone_number_verified,
                updated_at: Some(user.updated_at.as_second()),
                acr: Some(resolved_acr_amr.acr.clone()),
                amr: Some(resolved_acr_amr.amr.clone()),
                // Set azp when resource indicators are present (OIDC Core §2, RFC 8707)
                azp: if auth_code.resource.is_empty() {
                    None
                } else {
                    Some(client.client_id.clone())
                },
                address: if auth_code.scope.contains(&"address".to_string()) {
                    user.address_claim()
                } else {
                    None
                },
                roles: role_claims.roles,
                realm_access: role_claims.realm_access,
                resource_access: role_claims.resource_access,
                groups: {
                    let groups = oidc_repository::repositories::group_repo::GroupRepo
                        .find_by_user_id(conn, user.id)
                        .await
                        .unwrap_or_default();
                    if groups.is_empty() {
                        None
                    } else {
                        Some(groups.iter().map(|g| g.name.clone()).collect())
                    }
                },
                organization,
                act: None,
            };

            let id_token = token_svc
                .issue_id_token(&subject, &audience, Some(id_token_extra))
                .await?;

            // Optionally encrypt the ID token if the client has JWE configured
            let id_token = crate::flows::maybe_encrypt_id_token(state, &id_token, &client)?;

            // --- Store session with token family ---
            let access_hash = sha2_256_hex(&access_token);
            let refresh_token_value = generate_opaque_token()?;
            let refresh_hash = Some(sha2_256_hex(&refresh_token_value));
            let token_family_id = generate_uuid_v7();
            let now = jiff::Timestamp::now();
            let offline_max_expires_at = offline_policy
                .map(|policy| now + jiff::SignedDuration::from_secs(policy.max_seconds));
            let refresh_expires_at = offline_policy
                .map(|policy| now + jiff::SignedDuration::from_secs(policy.idle_seconds))
                .or_else(|| Some(now + jiff::SignedDuration::from_hours((7) * 24)));

            let session = Session {
                id: generate_uuid_v7(),
                sid,
                user_id: Some(auth_code.user_id),
                realm_id: auth_code.realm_id,
                client_id: client.id,
                grant_type: "authorization_code".to_string(),
                access_token_hash: access_hash,
                refresh_token_hash: refresh_hash,
                id_token_jti: None,
                scope: scopes.clone(),
                revoked: false,
                expires_at: now + jiff::SignedDuration::from_mins(15),
                refresh_expires_at,
                offline_session,
                offline_max_expires_at,
                created_at: now,
                auth_time: Some(auth_time),
                last_used_at: None,
                token_family_id: Some(token_family_id),
                previous_session_id: None,
                rotated_at: None,
                reused_at: None,
                family_revoked: false,
                authorization_details: auth_code.authorization_details.clone(),
                resource: auth_code.resource.clone(),
                acr: resolved_acr_amr.acr.clone(),
                amr: resolved_acr_amr.amr.clone(),
            };

            SessionRepo.create(conn, &session).await?;

            let token_type = if dpop_jkt.is_some() { "DPoP" } else { "Bearer" };

            Ok(CodeOutcome::Issued(json!({
                "access_token": access_token,
                "token_type": token_type,
                "expires_in": 900,
                "refresh_token": refresh_token_value,
                "refresh_expires_in": refresh_expires_at.map(|expiry| (expiry - now).as_secs()),
                "id_token": id_token,
                "scope": scopes.join(" "),
            })))
        })?;

        match outcome {
            CodeOutcome::Reused => Err(OidcError::AuthenticationFailed(
                "Authorization code has already been used".into(),
            )),
            CodeOutcome::Issued(response) => Ok(response),
        }
    }
}
