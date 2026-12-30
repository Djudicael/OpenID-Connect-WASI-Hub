//! Token Exchange flow (RFC 8693).

use base64::Engine;
use oidc_core::OidcError;
use oidc_core::models::Session;
use oidc_core::traits::token_service::{AccessTokenExtraClaims, IdTokenExtraClaims, TokenService};
use oidc_core::utils::{generate_opaque_token, generate_uuid_v7, sha2_256_hex};
use oidc_repository::mapper::pg_err;
use oidc_repository::repositories::client_repo::ClientRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;
use oidc_repository::repositories::session_repo::SessionRepo;
use oidc_repository::repositories::user_repo::UserRepo;
use oidc_repository::with_transaction;
use serde_json::{Map, Value, json};

use crate::state::OidcState;

/// RFC 8693 token type URNs.
const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
const TOKEN_TYPE_REFRESH_TOKEN: &str = "urn:ietf:params:oauth:token-type:refresh_token";
const TOKEN_TYPE_ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const TOKEN_TYPE_SAML2: &str = "urn:ietf:params:oauth:token-type:saml2";

/// Maximum nesting depth allowed for RFC 8693 §4.1 `act` delegation chains.
const MAX_ACT_CHAIN_DEPTH: usize = 8;

/// Verified claims extracted from `subject_token`.
#[derive(Debug, Clone)]
struct VerifiedSubjectToken {
    subject: String,
    realm_id: uuid::Uuid,
    user_id: Option<uuid::Uuid>,
    issuer: Option<String>,
    act: Option<Value>,
    raw_org_id: Option<Value>,
    raw_organization_id: Option<Value>,
    organization: Option<Value>,
}

/// Verified claims extracted from `actor_token`.
#[derive(Debug, Clone)]
struct VerifiedActorToken {
    subject: String,
    previous_act: Option<Value>,
}

/// Canonical `(org_id, run_id)` extracted from a run-grant RFC 8707 `resource` URI:
/// `https://<host>[:port]/v1/organizations/<org_uuid>/run-grants/<run_uuid>`
/// (or loopback `http://127.0.0.1[:port]/...` / `http://localhost[:port]/...` / `http://[::1][:port]/...`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RunGrantResource {
    org_id: String,
    run_id: String,
}

/// Token Exchange flow handler (RFC 8693).
pub struct TokenExchangeFlow;

impl TokenExchangeFlow {
    /// Execute the token exchange flow per RFC 8693.
    ///
    /// Allows a client to exchange one token for another, optionally with
    /// delegation/impersonation semantics via an `actor_token` (projected as
    /// the RFC 8693 §4.1 `act` claim in the issued JWT).
    ///
    /// When `resource` matches the canonical run-grant URI pattern
    /// `/v1/organizations/<org_uuid>/run-grants/<run_uuid>`, `org_id` consistency
    /// is enforced against `subject_token` and both `run_id` and `org_id` are
    /// projected into the exchanged access token.
    ///
    /// When `dpop_jkt` is provided, the access token is bound to the DPoP
    /// key via a `cnf.jkt` claim and `token_type` is `"DPoP"` (RFC 9449).
    #[allow(clippy::too_many_arguments)]
    pub async fn execute(
        state: &OidcState,
        subject_token: &str,
        subject_token_type: &str,
        actor_token: Option<&str>,
        actor_token_type: Option<&str>,
        resource: Option<&str>,
        audience: Option<&str>,
        scopes: Option<&[String]>,
        requested_token_type: Option<&str>,
        client_id: &str,
        dpop_jkt: Option<&str>,
    ) -> Result<Value, OidcError> {
        // ── 1. Validate subject_token_type ──────────────────────────────
        Self::validate_subject_token_type(subject_token_type)?;

        // ── 2. Validate requested_token_type (defaults to access_token) ─
        let requested_type = requested_token_type.unwrap_or(TOKEN_TYPE_ACCESS_TOKEN);
        Self::validate_requested_token_type(requested_type)?;

        // ── 3. Verify subject_token and extract subject + claims ─────────
        let verified_subject =
            Self::verify_subject_token(state, subject_token, subject_token_type).await?;

        // ── 4. Verify actor_token if provided (RFC 8693 §2.1 & §4.1) ────
        let verified_actor = match (actor_token, actor_token_type) {
            (Some(at), Some(att)) => Some(
                Self::verify_actor_token(
                    state,
                    at,
                    att,
                    verified_subject.realm_id,
                    verified_subject.issuer.as_deref(),
                )
                .await?,
            ),
            (Some(_), None) => {
                return Err(OidcError::InvalidActorToken(
                    "actor_token_type is required when actor_token is provided".into(),
                ));
            }
            (None, Some(_)) => {
                return Err(OidcError::InvalidRequest);
            }
            (None, None) => None,
        };

        // ── 4b. Build RFC 8693 §4.1 `act` claim (bounded nesting depth) ─
        let act_claim =
            Self::build_act_claim(verified_actor.as_ref(), verified_subject.act.as_ref())?;

        // ── 4c. Parse optional run-grant `resource` and enforce org match ─
        let run_grant = resource
            .map(Self::parse_run_grant_resource)
            .transpose()?
            .flatten();
        if let Some(ref rg) = run_grant {
            Self::validate_subject_org_matches_run_grant(&verified_subject, rg)?;
        }

        // ── 5. Look up the client and validate it is confidential ────────
        let mut conn = state.connect().await?;

        with_transaction!(conn, pg_err, {
            let client = match ClientRepo.find_by_client_id(&mut conn, client_id).await? {
                Some(c) if c.enabled => c,
                Some(_) => return Err(OidcError::InvalidClient),
                None => return Err(OidcError::InvalidClient),
            };

            // Enforce strict realm isolation: a client in realm B must never
            // exchange a subject_token issued by realm A.
            if client.realm_id != verified_subject.realm_id {
                tracing::warn!(
                    client_id = client_id,
                    client_realm = %client.realm_id,
                    subject_realm = %verified_subject.realm_id,
                    "Cross-realm token exchange rejected"
                );
                return Err(OidcError::InvalidSubjectToken(
                    "subject_token realm does not match client realm".into(),
                ));
            }

            // Token exchange requires a confidential client
            if client.client_type != oidc_core::models::client::ClientType::Confidential {
                tracing::warn!(
                    client_id = client_id,
                    "Token exchange attempted with public client"
                );
                return Err(OidcError::UnauthorizedClient);
            }

            // ── 6. Resolve scopes (non-escalation: result ⊆ allowed_scopes) ─
            let requested_scopes = scopes
                .filter(|value| !value.is_empty())
                .map(<[String]>::to_vec)
                .unwrap_or_else(|| client.allowed_scopes.clone());
            let resolved_scopes = oidc_repository::repositories::scope_repo::ScopeRepo
                .resolve_names_for_client(
                    &mut conn,
                    client.id,
                    &requested_scopes,
                    &client.allowed_scopes,
                )
                .await?;
            if resolved_scopes
                .iter()
                .any(|scope| scope == "offline_access")
            {
                return Err(OidcError::InvalidScope(
                    "offline_access cannot be granted through token exchange".into(),
                ));
            }

            // ── 7. Compute audience ──────────────────────────────────────
            let resolved_audience = audience
                .map(|a| a.to_string())
                .unwrap_or_else(|| client.client_id.clone());

            // ── 8. Issue the requested token type ────────────────────────
            let token_svc = state
                .token_service_for_realm(verified_subject.realm_id)
                .await?;

            match requested_type {
                TOKEN_TYPE_ACCESS_TOKEN => {
                    Self::issue_access_token(
                        state,
                        &token_svc,
                        &mut conn,
                        &verified_subject.subject,
                        &resolved_audience,
                        &resolved_scopes,
                        &client,
                        verified_subject.realm_id,
                        verified_subject.user_id,
                        act_claim.as_ref(),
                        run_grant.as_ref(),
                        resource,
                        dpop_jkt,
                    )
                    .await
                }
                TOKEN_TYPE_REFRESH_TOKEN => {
                    Self::issue_refresh_token(
                        state,
                        &token_svc,
                        &mut conn,
                        &verified_subject.subject,
                        &resolved_audience,
                        &resolved_scopes,
                        &client,
                        verified_subject.realm_id,
                        verified_subject.user_id,
                        act_claim.as_ref(),
                        run_grant.as_ref(),
                        resource,
                        dpop_jkt,
                    )
                    .await
                }
                TOKEN_TYPE_ID_TOKEN => {
                    Self::issue_id_token(
                        state,
                        &token_svc,
                        &mut conn,
                        &verified_subject.subject,
                        &resolved_audience,
                        &resolved_scopes,
                        &client,
                        verified_subject.realm_id,
                        verified_subject.user_id,
                        act_claim.as_ref(),
                        run_grant.as_ref(),
                        resource,
                        dpop_jkt,
                    )
                    .await
                }
                _ => Err(OidcError::InvalidRequest),
            }
        })
    }

    /// Validate the `subject_token_type` parameter.
    fn validate_subject_token_type(ty: &str) -> Result<(), OidcError> {
        match ty {
            TOKEN_TYPE_ACCESS_TOKEN | TOKEN_TYPE_REFRESH_TOKEN | TOKEN_TYPE_ID_TOKEN => Ok(()),
            TOKEN_TYPE_SAML2 => Err(OidcError::InvalidSubjectToken(
                "SAML2 tokens are not supported".to_string(),
            )),
            _ => Err(OidcError::InvalidSubjectToken(format!(
                "Unknown subject_token_type: {ty}"
            ))),
        }
    }

    /// Validate the `requested_token_type` parameter.
    fn validate_requested_token_type(ty: &str) -> Result<(), OidcError> {
        match ty {
            TOKEN_TYPE_ACCESS_TOKEN | TOKEN_TYPE_REFRESH_TOKEN | TOKEN_TYPE_ID_TOKEN => Ok(()),
            _ => Err(OidcError::InvalidRequest),
        }
    }

    /// Verify the `subject_token` and return its verified subject and claims.
    async fn verify_subject_token(
        state: &OidcState,
        token: &str,
        token_type: &str,
    ) -> Result<VerifiedSubjectToken, OidcError> {
        if token.trim().is_empty() {
            return Err(OidcError::InvalidSubjectToken(
                "subject_token is empty".to_string(),
            ));
        }
        match token_type {
            TOKEN_TYPE_ACCESS_TOKEN => {
                let claims = state
                    .verify_access_token_with_claims_any_issuer(token)
                    .await?;
                if claims.sub.trim().is_empty() {
                    return Err(OidcError::InvalidSubjectToken(
                        "subject_token has empty subject".to_string(),
                    ));
                }
                let raw_jwt: crate::tokens::jwt_service::AccessTokenClaims =
                    Self::decode_jwt_payload_unverified(token)?;
                let realm_id = Self::resolve_realm_id_from_issuer_or_audience(
                    state,
                    &claims.iss,
                    Some(&claims.aud),
                    raw_jwt.azp.as_deref(),
                )
                .await?;
                // Reject revoked sessions when the access token has a backing session row.
                let access_hash = sha2_256_hex(token);
                let mut conn = state.connect().await?;
                if let Some(session) = SessionRepo
                    .find_by_access_token_hash(&mut conn, &access_hash)
                    .await?
                    && (session.revoked || session.family_revoked)
                {
                    return Err(OidcError::InvalidSubjectToken(
                        "subject access token has been revoked".to_string(),
                    ));
                }
                Ok(VerifiedSubjectToken {
                    subject: claims.sub,
                    realm_id,
                    user_id: None,
                    issuer: Some(claims.iss),
                    act: claims.act,
                    raw_org_id: claims.custom_claims.get("org_id").cloned(),
                    raw_organization_id: claims.custom_claims.get("organization_id").cloned(),
                    organization: claims.organization,
                })
            }
            TOKEN_TYPE_REFRESH_TOKEN => {
                let refresh_hash = sha2_256_hex(token);
                let mut conn = state.connect().await?;
                let now = jiff::Timestamp::now();
                let session = match SessionRepo
                    .find_by_refresh_token_hash(&mut conn, &refresh_hash)
                    .await?
                {
                    Some(s)
                        if !s.revoked
                            && !s.family_revoked
                            && s.refresh_expires_at.is_none_or(|exp| exp > now) =>
                    {
                        s
                    }
                    Some(_) => {
                        return Err(OidcError::InvalidSubjectToken(
                            "Refresh token is revoked or expired".to_string(),
                        ));
                    }
                    None => {
                        return Err(OidcError::InvalidSubjectToken(
                            "Refresh token not found".to_string(),
                        ));
                    }
                };
                let user_id = session.user_id;
                let subject = match user_id {
                    Some(uid) => match UserRepo.find_by_id(&mut conn, uid).await? {
                        Some(u) => u.id.to_string(),
                        None => uid.to_string(),
                    },
                    None => {
                        return Err(OidcError::InvalidSubjectToken(
                            "Refresh token has no associated user".to_string(),
                        ));
                    }
                };
                Ok(VerifiedSubjectToken {
                    subject,
                    realm_id: session.realm_id,
                    user_id,
                    issuer: None,
                    act: None,
                    raw_org_id: None,
                    raw_organization_id: None,
                    organization: None,
                })
            }
            TOKEN_TYPE_ID_TOKEN => {
                let sub = state.verify_id_token_any_issuer(token).await?;
                if sub.trim().is_empty() {
                    return Err(OidcError::InvalidSubjectToken(
                        "subject ID token has empty subject".to_string(),
                    ));
                }
                let claims: crate::tokens::jwt_service::IdTokenClaims =
                    Self::decode_jwt_payload_unverified(token)?;
                let realm_id = Self::resolve_realm_id_from_issuer_or_audience(
                    state,
                    &claims.iss,
                    Some(&claims.aud),
                    claims.azp.as_deref(),
                )
                .await?;
                let user_id = uuid::Uuid::parse_str(&sub).ok();
                Ok(VerifiedSubjectToken {
                    subject: sub,
                    realm_id,
                    user_id,
                    issuer: Some(claims.iss),
                    act: claims.act,
                    raw_org_id: claims.custom_claims.get("org_id").cloned(),
                    raw_organization_id: claims.custom_claims.get("organization_id").cloned(),
                    organization: claims.organization,
                })
            }
            _ => Err(OidcError::InvalidSubjectToken(format!(
                "Unsupported subject_token_type: {token_type}"
            ))),
        }
    }

    /// Verify the `actor_token` (signature, `exp`/`nbf`, issuer, realm, `sub`, and
    /// optional nested `act`) and return its verified actor identity.
    async fn verify_actor_token(
        state: &OidcState,
        token: &str,
        token_type: &str,
        subject_realm_id: uuid::Uuid,
        subject_issuer: Option<&str>,
    ) -> Result<VerifiedActorToken, OidcError> {
        if token.trim().is_empty() {
            return Err(OidcError::InvalidActorToken(
                "actor_token is empty".to_string(),
            ));
        }

        match token_type {
            TOKEN_TYPE_ACCESS_TOKEN => {
                let claims = state
                    .verify_access_token_with_claims_any_issuer(token)
                    .await?;
                if claims.sub.trim().is_empty() {
                    return Err(OidcError::InvalidActorToken(
                        "actor_token has empty subject".to_string(),
                    ));
                }
                Self::verify_actor_issuer_realm(
                    state,
                    &claims.iss,
                    subject_realm_id,
                    subject_issuer,
                )
                .await?;
                // Reject revoked sessions when the actor access token has a backing session row.
                let access_hash = sha2_256_hex(token);
                let mut conn = state.connect().await?;
                if let Some(session) = SessionRepo
                    .find_by_access_token_hash(&mut conn, &access_hash)
                    .await?
                    && (session.revoked || session.family_revoked)
                {
                    return Err(OidcError::InvalidActorToken(
                        "actor access token has been revoked".to_string(),
                    ));
                }
                if let Some(ref prev_act) = claims.act {
                    Self::validate_act_claim(prev_act, MAX_ACT_CHAIN_DEPTH - 1)?;
                }
                Ok(VerifiedActorToken {
                    subject: claims.sub,
                    previous_act: claims.act,
                })
            }
            TOKEN_TYPE_ID_TOKEN => {
                let sub = state.verify_id_token_any_issuer(token).await?;
                if sub.trim().is_empty() {
                    return Err(OidcError::InvalidActorToken(
                        "actor ID token has empty subject".to_string(),
                    ));
                }
                let claims: crate::tokens::jwt_service::IdTokenClaims =
                    Self::decode_jwt_payload_unverified(token)?;
                Self::verify_actor_issuer_realm(
                    state,
                    &claims.iss,
                    subject_realm_id,
                    subject_issuer,
                )
                .await?;
                // Reject revoked sessions when the actor access token has a backing session row.
                let access_hash = sha2_256_hex(token);
                let mut conn = state.connect().await?;
                if let Some(session) = SessionRepo
                    .find_by_access_token_hash(&mut conn, &access_hash)
                    .await?
                    && (session.revoked || session.family_revoked)
                {
                    return Err(OidcError::InvalidActorToken(
                        "actor access token has been revoked".to_string(),
                    ));
                }
                if let Some(ref prev_act) = claims.act {
                    Self::validate_act_claim(prev_act, MAX_ACT_CHAIN_DEPTH - 1)?;
                }
                Ok(VerifiedActorToken {
                    subject: sub,
                    previous_act: claims.act,
                })
            }
            TOKEN_TYPE_REFRESH_TOKEN => {
                let refresh_hash = sha2_256_hex(token);
                let mut conn = state.connect().await?;
                let now = jiff::Timestamp::now();
                let session = match SessionRepo
                    .find_by_refresh_token_hash(&mut conn, &refresh_hash)
                    .await?
                {
                    Some(s)
                        if !s.revoked
                            && !s.family_revoked
                            && s.refresh_expires_at.is_none_or(|exp| exp > now) =>
                    {
                        s
                    }
                    Some(_) => {
                        return Err(OidcError::InvalidActorToken(
                            "Actor refresh token is revoked or expired".to_string(),
                        ));
                    }
                    None => {
                        return Err(OidcError::InvalidActorToken(
                            "Actor refresh token not found".to_string(),
                        ));
                    }
                };
                if session.realm_id != subject_realm_id {
                    return Err(OidcError::InvalidActorToken(
                        "Actor token realm does not match subject token realm".to_string(),
                    ));
                }
                match session.user_id {
                    Some(uid) => Ok(VerifiedActorToken {
                        subject: uid.to_string(),
                        previous_act: None,
                    }),
                    None => Err(OidcError::InvalidActorToken(
                        "Actor refresh token has no associated user".to_string(),
                    )),
                }
            }
            _ => Err(OidcError::InvalidActorToken(format!(
                "Unsupported actor_token_type: {token_type}"
            ))),
        }
    }

    /// Ensure that a realm-scoped `actor_token` issuer belongs to the same realm
    /// as `subject_token` (prevents cross-realm actor injection).
    async fn verify_actor_issuer_realm(
        state: &OidcState,
        actor_issuer: &str,
        subject_realm_id: uuid::Uuid,
        subject_issuer: Option<&str>,
    ) -> Result<(), OidcError> {
        let normalized_actor = actor_issuer.trim_end_matches('/');
        if let Some(subj_iss) = subject_issuer
            && normalized_actor == subj_iss.trim_end_matches('/')
        {
            return Ok(());
        }

        let normalized_base = state.base_issuer.trim_end_matches('/');
        if normalized_actor == normalized_base {
            // Base issuer tokens are valid only when the subject realm is `master`
            // (prevents a base/master actor token from acting inside an isolated tenant realm).
            let mut conn = state.connect().await?;
            let is_master = RealmRepo
                .find_by_id(&mut conn, subject_realm_id)
                .await?
                .is_some_and(|r| r.name == "master");
            if !is_master {
                return Err(OidcError::InvalidActorToken(
                    "Actor token from base issuer cannot act in a non-master realm".into(),
                ));
            }
            return Ok(());
        }

        let prefix = format!("{normalized_base}/realms/");
        if let Some(realm_name) = normalized_actor.strip_prefix(&prefix)
            && !realm_name.is_empty()
            && !realm_name.contains('/')
        {
            let mut conn = state.connect().await?;
            let realm = RealmRepo
                .find_by_name(&mut conn, realm_name)
                .await?
                .ok_or_else(|| {
                    OidcError::InvalidActorToken("Unknown actor token issuer realm".into())
                })?;
            if realm.id != subject_realm_id {
                return Err(OidcError::InvalidActorToken(
                    "Actor token realm does not match subject token realm".into(),
                ));
            }
            return Ok(());
        }

        Err(OidcError::InvalidActorToken(
            "Untrusted actor token issuer".into(),
        ))
    }

    /// Validate an RFC 8693 §4.1 `act` claim object iteratively and return its
    /// nesting depth (1 for `{"sub": "a"}`, 2 for `{"sub": "b", "act": {"sub": "a"}}`, ...).
    ///
    /// Rejects non-object values, missing/empty/non-string `sub`, malformed nested
    /// `act`, or chains exceeding `max_depth`.
    fn validate_act_claim(value: &Value, max_depth: usize) -> Result<usize, OidcError> {
        if max_depth == 0 {
            return Err(OidcError::InvalidActorToken(
                "Actor delegation chain depth limit exceeded".into(),
            ));
        }

        let mut current = value;
        let mut depth = 0usize;

        loop {
            depth += 1;
            if depth > max_depth {
                return Err(OidcError::InvalidActorToken(
                    "Actor delegation chain depth limit exceeded".into(),
                ));
            }

            let obj = current.as_object().ok_or_else(|| {
                OidcError::InvalidActorToken("act claim must be a JSON object".into())
            })?;

            match obj.get("sub").and_then(Value::as_str) {
                Some(sub) if !sub.trim().is_empty() => {}
                _ => {
                    return Err(OidcError::InvalidActorToken(
                        "act claim must contain a non-empty string sub".into(),
                    ));
                }
            }

            match obj.get("act") {
                None => return Ok(depth),
                Some(nested) => current = nested,
            }
        }
    }

    /// Compose the RFC 8693 §4.1 `act` claim for the exchanged token.
    ///
    /// - When `actor` is present and carries a prior `act` (or `subject_token`
    ///   carries a prior `act`), produces `{"sub": "<actor_sub>", "act": <previous_act>}`
    ///   bounded by [`MAX_ACT_CHAIN_DEPTH`].
    /// - When `actor` is present without prior `act`, produces `{"sub": "<actor_sub>"}`.
    /// - When `actor` is absent but `subject_token` carries an `act`, preserves it
    ///   after validation.
    fn build_act_claim(
        actor: Option<&VerifiedActorToken>,
        subject_act: Option<&Value>,
    ) -> Result<Option<Value>, OidcError> {
        match actor {
            Some(actor_tok) => {
                if actor_tok.subject.trim().is_empty() {
                    return Err(OidcError::InvalidActorToken(
                        "actor_token has empty subject".into(),
                    ));
                }
                let previous = actor_tok.previous_act.as_ref().or(subject_act);
                if let Some(prev) = previous {
                    Self::validate_act_claim(prev, MAX_ACT_CHAIN_DEPTH - 1)?;
                    Ok(Some(json!({
                        "sub": actor_tok.subject,
                        "act": prev,
                    })))
                } else {
                    Ok(Some(json!({
                        "sub": actor_tok.subject,
                    })))
                }
            }
            None => {
                if let Some(subj_act) = subject_act {
                    Self::validate_act_claim(subj_act, MAX_ACT_CHAIN_DEPTH)?;
                    Ok(Some(subj_act.clone()))
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Parse an RFC 8707 `resource` URI to detect the canonical run-grant shape:
    /// `https://<host>[:port]/v1/organizations/<org_uuid>/run-grants/<run_uuid>`
    /// (or loopback `http://127.0.0.1[:port]/...`, `http://localhost[:port]/...`,
    /// `http://[::1][:port]/...`).
    ///
    /// Returns:
    /// - `Ok(Some(RunGrantResource))` when `resource` matches the exact pattern
    ///   with two canonical lowercase hyphenated UUIDs and an allowed scheme/host.
    /// - `Err(OidcError::InvalidSubjectToken(_))` (mapped to HTTP 400 `invalid_grant`)
    ///   when `resource` targets the `/v1/organizations/.../run-grants/...` path
    ///   but violates scheme/host rules, contains query/fragment/userinfo/extra
    ///   segments, or has a non-UUID / non-canonical UUID.
    /// - `Ok(None)` for any other generic RFC 8707 resource URI.
    fn parse_run_grant_resource(resource: &str) -> Result<Option<RunGrantResource>, OidcError> {
        let Ok(url) = url::Url::parse(resource) else {
            if resource.contains("/v1/organizations/") && resource.contains("/run-grants") {
                return Err(OidcError::InvalidSubjectToken(
                    "Malformed run-grant resource URI".into(),
                ));
            }
            return Ok(None);
        };

        let raw_path = url.path();
        let trimmed = raw_path.strip_prefix('/').unwrap_or(raw_path);
        let segments: Vec<&str> = trimmed.split('/').collect();

        // Check whether this URI targets the run-grant path pattern.
        let targets_run_grant = segments.len() >= 4
            && segments[0] == "v1"
            && segments[1] == "organizations"
            && segments[3] == "run-grants";
        if !targets_run_grant {
            return Ok(None);
        }

        // Scheme & host policy: HTTPS everywhere; HTTP strictly loopback-only.
        let host = url.host_str().unwrap_or("");
        let scheme_allowed = match url.scheme() {
            "https" => !host.is_empty(),
            "http" => matches!(host, "127.0.0.1" | "localhost" | "[::1]"),
            _ => false,
        };
        if !scheme_allowed {
            return Err(OidcError::InvalidSubjectToken(
                "Run-grant resource URI must use HTTPS (or loopback HTTP)".into(),
            ));
        }

        // Reject userinfo, query parameters, fragments, and extra/missing path segments.
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || segments.len() != 5
        {
            return Err(OidcError::InvalidSubjectToken(
                "Run-grant resource URI must match /v1/organizations/<org_uuid>/run-grants/<run_uuid>"
                    .into(),
            ));
        }

        let org_seg = segments[2];
        let run_seg = segments[4];

        if !Self::is_canonical_uuid(org_seg) {
            return Err(OidcError::InvalidSubjectToken(
                "Run-grant resource organization identifier must be a canonical UUID".into(),
            ));
        }
        if !Self::is_canonical_uuid(run_seg) {
            return Err(OidcError::InvalidSubjectToken(
                "Run-grant resource run identifier must be a canonical UUID".into(),
            ));
        }

        Ok(Some(RunGrantResource {
            org_id: org_seg.to_string(),
            run_id: run_seg.to_string(),
        }))
    }

    /// Check that `s` is a canonical lowercase hyphenated UUID (`8-4-4-4-12`).
    fn is_canonical_uuid(s: &str) -> bool {
        s.len() == 36
            && uuid::Uuid::parse_str(s).is_ok_and(|parsed| parsed.hyphenated().to_string() == s)
    }

    /// Fail-closed check: if `subject_token` already carries an organization
    /// identifier (`org_id`, `organization_id`, or `organization`), it must match
    /// `run_grant.org_id` exactly.
    fn validate_subject_org_matches_run_grant(
        subject: &VerifiedSubjectToken,
        run_grant: &RunGrantResource,
    ) -> Result<(), OidcError> {
        if let Some(ref val) = subject.raw_org_id {
            match val.as_str() {
                Some(org) if org == run_grant.org_id => {}
                _ => {
                    return Err(OidcError::InvalidSubjectToken(
                        "subject_token org_id does not match resource organization".into(),
                    ));
                }
            }
        }

        if let Some(ref val) = subject.raw_organization_id {
            match val.as_str() {
                Some(org) if org == run_grant.org_id => {}
                _ => {
                    return Err(OidcError::InvalidSubjectToken(
                        "subject_token organization_id does not match resource organization".into(),
                    ));
                }
            }
        }

        if let Some(Value::Object(orgs)) = subject.organization.as_ref()
            && !orgs.is_empty()
        {
            let org_ids: Vec<&str> = orgs
                .values()
                .filter_map(|entry| entry.get("id").and_then(Value::as_str))
                .collect();
            if !org_ids.is_empty() && !org_ids.contains(&run_grant.org_id.as_str()) {
                return Err(OidcError::InvalidSubjectToken(
                    "subject_token organization claim does not match resource organization".into(),
                ));
            }
        }

        Ok(())
    }

    /// Project verified `run_id` and `org_id` into access-token custom claims.
    fn apply_run_grant_claims(
        custom_claims: &mut Map<String, Value>,
        run_grant: Option<&RunGrantResource>,
    ) {
        if let Some(rg) = run_grant {
            custom_claims.insert("run_id".to_string(), Value::String(rg.run_id.clone()));
            custom_claims.insert("org_id".to_string(), Value::String(rg.org_id.clone()));
        }
    }

    /// Resolve a realm_id from token issuer and, when necessary, the client audience or azp.
    async fn resolve_realm_id_from_issuer_or_audience(
        state: &OidcState,
        issuer: &str,
        audience: Option<&serde_json::Value>,
        azp: Option<&str>,
    ) -> Result<uuid::Uuid, OidcError> {
        let normalized_base = state.base_issuer.trim_end_matches('/');
        let normalized_issuer = issuer.trim_end_matches('/');

        if normalized_issuer != normalized_base {
            let prefix = format!("{normalized_base}/realms/");
            if let Some(realm_name) = normalized_issuer.strip_prefix(&prefix)
                && !realm_name.is_empty()
                && !realm_name.contains('/')
            {
                let mut conn = state.connect().await?;
                if let Some(realm) = RealmRepo.find_by_name(&mut conn, realm_name).await? {
                    return Ok(realm.id);
                }
            }
        }

        let mut conn = state.connect().await?;
        if let Some(client_id) = audience.and_then(Self::client_id_from_audience)
            && let Some(client) = ClientRepo.find_by_client_id(&mut conn, &client_id).await?
        {
            return Ok(client.realm_id);
        }

        if let Some(azp_client_id) = azp
            && let Some(client) = ClientRepo
                .find_by_client_id(&mut conn, azp_client_id)
                .await?
        {
            return Ok(client.realm_id);
        }

        Err(OidcError::InvalidSubjectToken(
            "unable to resolve realm from token issuer or audience".into(),
        ))
    }

    fn client_id_from_audience(audience: &serde_json::Value) -> Option<String> {
        match audience {
            serde_json::Value::String(value) => Some(value.clone()),
            serde_json::Value::Array(values) => values
                .first()
                .and_then(|value| value.as_str())
                .map(|value| value.to_string()),
            _ => None,
        }
    }

    fn decode_jwt_payload_unverified<T: serde::de::DeserializeOwned>(
        token: &str,
    ) -> Result<T, OidcError> {
        let payload_segment = token
            .split('.')
            .nth(1)
            .ok_or(OidcError::InvalidTokenSignature)?;
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_segment)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_segment))
            .map_err(|_| OidcError::InvalidTokenSignature)?;
        serde_json::from_slice(&payload_bytes).map_err(|_| OidcError::InvalidTokenSignature)
    }

    /// Issue an access token in response to a token exchange.
    #[allow(clippy::too_many_arguments)]
    async fn issue_access_token(
        state: &OidcState,
        token_svc: &crate::tokens::JwtTokenService,
        conn: &mut oidc_repository::Connection,
        subject: &str,
        audience: &str,
        scopes: &[String],
        client: &oidc_core::models::Client,
        realm_id: uuid::Uuid,
        user_id: Option<uuid::Uuid>,
        act_claim: Option<&Value>,
        run_grant: Option<&RunGrantResource>,
        resource: Option<&str>,
        dpop_jkt: Option<&str>,
    ) -> Result<Value, OidcError> {
        let role_claims = match user_id {
            Some(uid) => crate::role_claims::resolve_role_claims(conn, uid).await?,
            None => Default::default(),
        };
        let include_roles = scopes.iter().any(|scope| scope == "roles");
        let mapped_user = match user_id {
            Some(uid) => UserRepo.find_by_id(conn, uid).await?,
            None => None,
        };
        let mut mapped_claims = crate::protocol_mappers::resolve_mapped_claims(
            conn,
            client.id,
            mapped_user.as_ref(),
            scopes,
        )
        .await?;
        Self::apply_run_grant_claims(&mut mapped_claims.access_token, run_grant);

        let access_token = token_svc
            .issue_access_token_with_extra(
                subject,
                audience,
                scopes,
                dpop_jkt,
                None,
                resource.map(|r| vec![r.to_string()]).as_deref(),
                Some(AccessTokenExtraClaims {
                    custom_claims: mapped_claims.access_token,
                    additional_audiences: mapped_claims.access_audiences,
                    realm_access: include_roles.then_some(role_claims.realm_access).flatten(),
                    resource_access: include_roles
                        .then_some(role_claims.resource_access)
                        .flatten(),
                    mtls_x5t_s256: state.request_mtls_x5t_s256.clone(),
                    act: act_claim.cloned(),
                    ..Default::default()
                }),
            )
            .await?;

        let access_hash = sha2_256_hex(&access_token);
        let now = jiff::Timestamp::now();
        let sid = oidc_core::utils::generate_sid().unwrap_or_default();

        let session = Session {
            id: generate_uuid_v7(),
            sid,
            user_id,
            realm_id,
            client_id: client.id,
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            access_token_hash: access_hash,
            refresh_token_hash: None,
            id_token_jti: None,
            scope: scopes.to_vec(),
            revoked: false,
            expires_at: now + jiff::SignedDuration::from_mins(15),
            refresh_expires_at: None,
            offline_session: false,
            offline_max_expires_at: None,
            created_at: now,
            auth_time: user_id.map(|_| now),
            last_used_at: None,
            token_family_id: None,
            previous_session_id: None,
            rotated_at: None,
            reused_at: None,
            family_revoked: false,
            authorization_details: None,
            resource: resource.map(|r| vec![r.to_string()]).unwrap_or_default(),
            acr: oidc_core::utils::ACR_BRONZE.to_string(),
            amr: vec!["token_exchange".to_string()],
        };

        SessionRepo.create(conn, &session).await?;

        let token_type = if dpop_jkt.is_some() { "DPoP" } else { "Bearer" };

        let mut response = json!({
            "access_token": access_token,
            "issued_token_type": TOKEN_TYPE_ACCESS_TOKEN,
            "token_type": token_type,
            "expires_in": 900,
            "scope": scopes.join(" "),
        });

        if let Some(act) = act_claim {
            response["act"] = act.clone();
            if let Some(actor_sub) = act.get("sub").and_then(Value::as_str) {
                response["may_act"] = json!({"sub": actor_sub});
            }
        }

        if let Some(res) = resource {
            response["resource"] = json!(res);
        }

        Ok(response)
    }

    /// Issue a refresh token in response to a token exchange.
    #[allow(clippy::too_many_arguments)]
    async fn issue_refresh_token(
        state: &OidcState,
        token_svc: &crate::tokens::JwtTokenService,
        conn: &mut oidc_repository::Connection,
        subject: &str,
        audience: &str,
        scopes: &[String],
        client: &oidc_core::models::Client,
        realm_id: uuid::Uuid,
        user_id: Option<uuid::Uuid>,
        act_claim: Option<&Value>,
        run_grant: Option<&RunGrantResource>,
        resource: Option<&str>,
        dpop_jkt: Option<&str>,
    ) -> Result<Value, OidcError> {
        let role_claims = match user_id {
            Some(uid) => crate::role_claims::resolve_role_claims(conn, uid).await?,
            None => Default::default(),
        };
        let include_roles = scopes.iter().any(|scope| scope == "roles");
        let mapped_user = match user_id {
            Some(uid) => UserRepo.find_by_id(conn, uid).await?,
            None => None,
        };
        let mut mapped_claims = crate::protocol_mappers::resolve_mapped_claims(
            conn,
            client.id,
            mapped_user.as_ref(),
            scopes,
        )
        .await?;
        Self::apply_run_grant_claims(&mut mapped_claims.access_token, run_grant);

        let access_token = token_svc
            .issue_access_token_with_extra(
                subject,
                audience,
                scopes,
                dpop_jkt,
                None,
                resource.map(|r| vec![r.to_string()]).as_deref(),
                Some(AccessTokenExtraClaims {
                    custom_claims: mapped_claims.access_token,
                    additional_audiences: mapped_claims.access_audiences,
                    realm_access: include_roles.then_some(role_claims.realm_access).flatten(),
                    resource_access: include_roles
                        .then_some(role_claims.resource_access)
                        .flatten(),
                    mtls_x5t_s256: state.request_mtls_x5t_s256.clone(),
                    act: act_claim.cloned(),
                    ..Default::default()
                }),
            )
            .await?;

        let refresh_token_value = generate_opaque_token()?;
        let access_hash = sha2_256_hex(&access_token);
        let refresh_hash = sha2_256_hex(&refresh_token_value);
        let now = jiff::Timestamp::now();
        let token_family_id = generate_uuid_v7();
        let sid = oidc_core::utils::generate_sid().unwrap_or_default();

        let session = Session {
            id: generate_uuid_v7(),
            sid,
            user_id,
            realm_id,
            client_id: client.id,
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            access_token_hash: access_hash,
            refresh_token_hash: Some(refresh_hash),
            id_token_jti: None,
            scope: scopes.to_vec(),
            revoked: false,
            expires_at: now + jiff::SignedDuration::from_mins(15),
            refresh_expires_at: Some(now + jiff::SignedDuration::from_hours((7) * 24)),
            offline_session: false,
            offline_max_expires_at: None,
            created_at: now,
            auth_time: user_id.map(|_| now),
            last_used_at: None,
            token_family_id: Some(token_family_id),
            previous_session_id: None,
            rotated_at: None,
            reused_at: None,
            family_revoked: false,
            authorization_details: None,
            resource: resource.map(|r| vec![r.to_string()]).unwrap_or_default(),
            acr: oidc_core::utils::ACR_BRONZE.to_string(),
            amr: vec!["token_exchange".to_string()],
        };

        SessionRepo.create(conn, &session).await?;

        let token_type = if dpop_jkt.is_some() { "DPoP" } else { "Bearer" };

        let mut response = json!({
            "access_token": access_token,
            "issued_token_type": TOKEN_TYPE_REFRESH_TOKEN,
            "token_type": token_type,
            "expires_in": 900,
            "refresh_token": refresh_token_value,
            "scope": scopes.join(" "),
        });

        if let Some(act) = act_claim {
            response["act"] = act.clone();
            if let Some(actor_sub) = act.get("sub").and_then(Value::as_str) {
                response["may_act"] = json!({"sub": actor_sub});
            }
        }

        if let Some(res) = resource {
            response["resource"] = json!(res);
        }

        Ok(response)
    }

    /// Issue an ID token in response to a token exchange.
    #[allow(clippy::too_many_arguments)]
    async fn issue_id_token(
        state: &OidcState,
        token_svc: &crate::tokens::JwtTokenService,
        conn: &mut oidc_repository::Connection,
        subject: &str,
        audience: &str,
        scopes: &[String],
        client: &oidc_core::models::Client,
        realm_id: uuid::Uuid,
        user_id: Option<uuid::Uuid>,
        act_claim: Option<&Value>,
        run_grant: Option<&RunGrantResource>,
        resource: Option<&str>,
        dpop_jkt: Option<&str>,
    ) -> Result<Value, OidcError> {
        let role_claims = match user_id {
            Some(uid) => crate::role_claims::resolve_role_claims(conn, uid).await?,
            None => Default::default(),
        };
        let include_roles = scopes.iter().any(|scope| scope == "roles");
        let mapped_user = match user_id {
            Some(uid) => UserRepo.find_by_id(conn, uid).await?,
            None => None,
        };
        let mut mapped_claims = crate::protocol_mappers::resolve_mapped_claims(
            conn,
            client.id,
            mapped_user.as_ref(),
            scopes,
        )
        .await?;
        Self::apply_run_grant_claims(&mut mapped_claims.access_token, run_grant);

        // Also issue an access token for the session
        let access_token = token_svc
            .issue_access_token_with_extra(
                subject,
                audience,
                scopes,
                dpop_jkt,
                None,
                resource.map(|r| vec![r.to_string()]).as_deref(),
                Some(AccessTokenExtraClaims {
                    custom_claims: mapped_claims.access_token.clone(),
                    additional_audiences: mapped_claims.access_audiences.clone(),
                    realm_access: include_roles
                        .then(|| role_claims.realm_access.clone())
                        .flatten(),
                    resource_access: include_roles
                        .then(|| role_claims.resource_access.clone())
                        .flatten(),
                    mtls_x5t_s256: state.request_mtls_x5t_s256.clone(),
                    act: act_claim.cloned(),
                    ..Default::default()
                }),
            )
            .await?;

        let at_hash = oidc_core::utils::compute_at_hash(&access_token);

        // Build ID token extra claims
        let mut id_token_extra = IdTokenExtraClaims {
            custom_claims: mapped_claims.id_token,
            additional_audiences: mapped_claims.id_audiences,
            at_hash: Some(at_hash),
            auth_time: Some(jiff::Timestamp::now().as_second()),
            acr: Some(oidc_core::utils::ACR_BRONZE.to_string()),
            amr: Some(vec![oidc_core::utils::AMR_TOKEN_EXCHANGE.to_string()]),
            // Set azp when resource indicator is present (OIDC Core §2, RFC 8707)
            azp: resource.map(|_| audience.to_string()),
            roles: role_claims.roles,
            realm_access: role_claims.realm_access,
            resource_access: role_claims.resource_access,
            act: act_claim.cloned(),
            ..Default::default()
        };

        // Populate user claims if we have a user_id
        if let Some(user) = mapped_user {
            id_token_extra.email = Some(user.email.clone());
            id_token_extra.email_verified = Some(user.email_verified);
            id_token_extra.name = user.username.clone();
            id_token_extra.given_name = user.given_name.clone();
            id_token_extra.family_name = user.family_name.clone();
            id_token_extra.locale = Some(user.locale.clone());
        }

        let id_token = token_svc
            .issue_id_token(subject, audience, Some(id_token_extra))
            .await?;

        // Optionally encrypt the ID token if the client has JWE configured
        let id_token = crate::flows::maybe_encrypt_id_token(state, &id_token, client)?;

        let access_hash = sha2_256_hex(&access_token);
        let now = jiff::Timestamp::now();
        let sid = oidc_core::utils::generate_sid().unwrap_or_default();

        let session = Session {
            id: generate_uuid_v7(),
            sid,
            user_id,
            realm_id,
            client_id: client.id,
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            access_token_hash: access_hash,
            refresh_token_hash: None,
            id_token_jti: None,
            scope: scopes.to_vec(),
            revoked: false,
            expires_at: now + jiff::SignedDuration::from_mins(15),
            refresh_expires_at: None,
            offline_session: false,
            offline_max_expires_at: None,
            created_at: now,
            auth_time: user_id.map(|_| now),
            last_used_at: None,
            token_family_id: None,
            previous_session_id: None,
            rotated_at: None,
            reused_at: None,
            family_revoked: false,
            authorization_details: None,
            resource: resource.map(|r| vec![r.to_string()]).unwrap_or_default(),
            acr: oidc_core::utils::ACR_BRONZE.to_string(),
            amr: vec!["token_exchange".to_string()],
        };

        SessionRepo.create(conn, &session).await?;

        let token_type = if dpop_jkt.is_some() { "DPoP" } else { "Bearer" };

        let mut response = json!({
            "access_token": access_token,
            "issued_token_type": TOKEN_TYPE_ID_TOKEN,
            "token_type": token_type,
            "expires_in": 900,
            "id_token": id_token,
            "scope": scopes.join(" "),
        });

        if let Some(act) = act_claim {
            response["act"] = act.clone();
        }

        if let Some(res) = resource {
            response["resource"] = json!(res);
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokens::JwtTokenService;
    use crate::tokens::jwt_service::AccessTokenClaims;

    const ORG_A: &str = "11111111-2222-4333-8444-555555555555";
    const ORG_B: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const RUN_1: &str = "99999999-8888-4777-8666-abcdef012345";

    fn sample_subject(
        raw_org_id: Option<Value>,
        raw_organization_id: Option<Value>,
        organization: Option<Value>,
    ) -> VerifiedSubjectToken {
        VerifiedSubjectToken {
            subject: "user-123".to_string(),
            realm_id: uuid::Uuid::nil(),
            user_id: None,
            issuer: Some("https://auth.example.com".to_string()),
            act: None,
            raw_org_id,
            raw_organization_id,
            organization,
        }
    }

    fn make_jwt_service() -> JwtTokenService {
        let keys = crate::tokens::keygen::generate_realm_keys(uuid::Uuid::new_v4())
            .expect("keygen should succeed");
        JwtTokenService::from_pems(
            "https://auth.example.com",
            &keys.rsa_private_pem,
            &keys.rsa_kid,
            &keys.ed25519_private_pem,
            &keys.ed25519_kid,
        )
        .expect("token service should initialize")
    }

    #[test]
    fn parse_run_grant_accepts_https_and_loopback_http_canonical_uuids() {
        let https = format!("https://sm.example.com/v1/organizations/{ORG_A}/run-grants/{RUN_1}");
        assert_eq!(
            TokenExchangeFlow::parse_run_grant_resource(&https).unwrap(),
            Some(RunGrantResource {
                org_id: ORG_A.to_string(),
                run_id: RUN_1.to_string(),
            })
        );

        let https_port =
            format!("https://sm.example.com:8443/v1/organizations/{ORG_A}/run-grants/{RUN_1}");
        assert_eq!(
            TokenExchangeFlow::parse_run_grant_resource(&https_port).unwrap(),
            Some(RunGrantResource {
                org_id: ORG_A.to_string(),
                run_id: RUN_1.to_string(),
            })
        );

        for loopback in [
            format!("http://127.0.0.1:8443/v1/organizations/{ORG_A}/run-grants/{RUN_1}"),
            format!("http://localhost:8080/v1/organizations/{ORG_A}/run-grants/{RUN_1}"),
            format!("http://[::1]:9000/v1/organizations/{ORG_A}/run-grants/{RUN_1}"),
        ] {
            assert_eq!(
                TokenExchangeFlow::parse_run_grant_resource(&loopback).unwrap(),
                Some(RunGrantResource {
                    org_id: ORG_A.to_string(),
                    run_id: RUN_1.to_string(),
                })
            );
        }
    }

    #[test]
    fn parse_run_grant_ignores_generic_non_run_grant_resources() {
        for generic in [
            "https://api.example.com",
            "https://api.example.com/v1/billing",
            &format!("https://sm.example.com/v1/organizations/{ORG_A}/secrets"),
            "urn:example:service",
        ] {
            assert_eq!(
                TokenExchangeFlow::parse_run_grant_resource(generic).unwrap(),
                None,
                "generic resource should not produce run_id: {generic}"
            );
        }
    }

    #[test]
    fn parse_run_grant_rejects_invalid_uuid_non_canonical_or_unsafe_uris() {
        let bad_cases = [
            // Non-UUID run_id
            format!("https://sm.example.com/v1/organizations/{ORG_A}/run-grants/not-a-uuid"),
            // Non-UUID org_id
            format!("https://sm.example.com/v1/organizations/bad-org/run-grants/{RUN_1}"),
            // Non-canonical uppercase UUID
            format!(
                "https://sm.example.com/v1/organizations/{ORG_A}/run-grants/{}",
                RUN_1.to_uppercase()
            ),
            // Non-canonical unhyphenated UUID
            format!(
                "https://sm.example.com/v1/organizations/{ORG_A}/run-grants/{}",
                RUN_1.replace('-', "")
            ),
            // Non-loopback HTTP
            format!("http://sm.example.com/v1/organizations/{ORG_A}/run-grants/{RUN_1}"),
            // Query / fragment / extra segment / userinfo
            format!("https://sm.example.com/v1/organizations/{ORG_A}/run-grants/{RUN_1}?x=1"),
            format!("https://sm.example.com/v1/organizations/{ORG_A}/run-grants/{RUN_1}#frag"),
            format!("https://sm.example.com/v1/organizations/{ORG_A}/run-grants/{RUN_1}/extra"),
            format!("https://user@sm.example.com/v1/organizations/{ORG_A}/run-grants/{RUN_1}"),
        ];

        for uri in bad_cases {
            let err = TokenExchangeFlow::parse_run_grant_resource(&uri)
                .expect_err(&format!("expected invalid_grant for {uri}"));
            let oauth_err = crate::errors::from_oidc_error(&err);
            assert_eq!(
                oauth_err.error, "invalid_grant",
                "expected invalid_grant for {uri}"
            );
        }
    }

    #[test]
    fn subject_org_validation_matches_or_fails_closed() {
        let rg = RunGrantResource {
            org_id: ORG_A.to_string(),
            run_id: RUN_1.to_string(),
        };

        // No org claim on subject_token -> allowed
        assert!(
            TokenExchangeFlow::validate_subject_org_matches_run_grant(
                &sample_subject(None, None, None),
                &rg,
            )
            .is_ok()
        );

        // Matching org_id / organization_id / organization object -> allowed
        assert!(
            TokenExchangeFlow::validate_subject_org_matches_run_grant(
                &sample_subject(Some(json!(ORG_A)), None, None),
                &rg,
            )
            .is_ok()
        );
        assert!(
            TokenExchangeFlow::validate_subject_org_matches_run_grant(
                &sample_subject(None, Some(json!(ORG_A)), None),
                &rg,
            )
            .is_ok()
        );
        assert!(
            TokenExchangeFlow::validate_subject_org_matches_run_grant(
                &sample_subject(None, None, Some(json!({ "acme": { "id": ORG_A } }))),
                &rg,
            )
            .is_ok()
        );

        // Diverging org_id -> invalid_grant
        let err = TokenExchangeFlow::validate_subject_org_matches_run_grant(
            &sample_subject(Some(json!(ORG_B)), None, None),
            &rg,
        )
        .unwrap_err();
        assert_eq!(crate::errors::from_oidc_error(&err).error, "invalid_grant");

        // Diverging organization_id -> invalid_grant
        let err = TokenExchangeFlow::validate_subject_org_matches_run_grant(
            &sample_subject(None, Some(json!(ORG_B)), None),
            &rg,
        )
        .unwrap_err();
        assert_eq!(crate::errors::from_oidc_error(&err).error, "invalid_grant");

        // Non-string org_id -> fail-closed invalid_grant
        let err = TokenExchangeFlow::validate_subject_org_matches_run_grant(
            &sample_subject(Some(json!(12345)), None, None),
            &rg,
        )
        .unwrap_err();
        assert_eq!(crate::errors::from_oidc_error(&err).error, "invalid_grant");

        // Diverging native organization claim -> invalid_grant
        let err = TokenExchangeFlow::validate_subject_org_matches_run_grant(
            &sample_subject(None, None, Some(json!({ "other": { "id": ORG_B } }))),
            &rg,
        )
        .unwrap_err();
        assert_eq!(crate::errors::from_oidc_error(&err).error, "invalid_grant");
    }

    #[test]
    fn build_act_claim_supports_single_nested_and_bounded_depth() {
        // Single actor
        let actor = VerifiedActorToken {
            subject: "wcp-broker".to_string(),
            previous_act: None,
        };
        let act = TokenExchangeFlow::build_act_claim(Some(&actor), None)
            .unwrap()
            .unwrap();
        assert_eq!(act, json!({ "sub": "wcp-broker" }));

        // Nested from actor_token.act
        let nested_actor = VerifiedActorToken {
            subject: "wcp-broker".to_string(),
            previous_act: Some(json!({ "sub": "upstream-agent" })),
        };
        let nested = TokenExchangeFlow::build_act_claim(Some(&nested_actor), None)
            .unwrap()
            .unwrap();
        assert_eq!(
            nested,
            json!({ "sub": "wcp-broker", "act": { "sub": "upstream-agent" } })
        );

        // Nested from subject_token.act when actor_token has no act
        let chained =
            TokenExchangeFlow::build_act_claim(Some(&actor), Some(&json!({ "sub": "first-hop" })))
                .unwrap()
                .unwrap();
        assert_eq!(
            chained,
            json!({ "sub": "wcp-broker", "act": { "sub": "first-hop" } })
        );

        // Build chain at MAX_ACT_CHAIN_DEPTH - 1 -> wrapping succeeds (depth == MAX_ACT_CHAIN_DEPTH)
        let mut chain = json!({ "sub": "hop-1" });
        for i in 2..MAX_ACT_CHAIN_DEPTH {
            chain = json!({ "sub": format!("hop-{i}"), "act": chain });
        }
        let max_ok = VerifiedActorToken {
            subject: format!("hop-{MAX_ACT_CHAIN_DEPTH}"),
            previous_act: Some(chain.clone()),
        };
        let result = TokenExchangeFlow::build_act_claim(Some(&max_ok), None)
            .unwrap()
            .unwrap();
        assert_eq!(
            TokenExchangeFlow::validate_act_claim(&result, MAX_ACT_CHAIN_DEPTH).unwrap(),
            MAX_ACT_CHAIN_DEPTH
        );

        // One more hop exceeds MAX_ACT_CHAIN_DEPTH -> invalid_grant
        let overflow = VerifiedActorToken {
            subject: "hop-overflow".to_string(),
            previous_act: Some(result),
        };
        let err = TokenExchangeFlow::build_act_claim(Some(&overflow), None).unwrap_err();
        assert_eq!(crate::errors::from_oidc_error(&err).error, "invalid_grant");

        // Malformed previous_act (missing sub / non-object) -> invalid_grant
        for bad_act in [json!("string"), json!({}), json!({ "sub": "" })] {
            let bad = VerifiedActorToken {
                subject: "wcp-broker".to_string(),
                previous_act: Some(bad_act),
            };
            let err = TokenExchangeFlow::build_act_claim(Some(&bad), None).unwrap_err();
            assert_eq!(crate::errors::from_oidc_error(&err).error, "invalid_grant");
        }
    }

    #[tokio::test]
    async fn jwt_service_enforces_nbf_and_exp_and_roundtrips_act_and_run_grant_claims() {
        let svc = make_jwt_service();
        let now = jiff::Timestamp::now().as_second();

        // Token with future nbf must be rejected as invalid_grant
        let future_nbf_claims = AccessTokenClaims {
            sub: "actor-1".to_string(),
            aud: json!(["broker-client"]),
            iss: "https://auth.example.com".to_string(),
            exp: now + 900,
            iat: now,
            nbf: Some(now + 300),
            jti: None,
            scope: "openid".to_string(),
            azp: None,
            cnf: None,
            act: None,
            authorization_details: None,
            organization: None,
            realm_access: None,
            resource_access: None,
            custom_claims: Map::new(),
        };
        let future_nbf_jwt = svc.encode_jwt(&future_nbf_claims).unwrap();
        let err = svc
            .verify_access_token_with_claims(&future_nbf_jwt)
            .await
            .unwrap_err();
        assert_eq!(crate::errors::from_oidc_error(&err).error, "invalid_grant");

        // Expired token must be rejected as invalid_grant
        let expired_claims = AccessTokenClaims {
            sub: "actor-1".to_string(),
            aud: json!(["broker-client"]),
            iss: "https://auth.example.com".to_string(),
            exp: now - 10,
            iat: now - 600,
            nbf: None,
            jti: None,
            scope: "openid".to_string(),
            azp: None,
            cnf: None,
            act: None,
            authorization_details: None,
            organization: None,
            realm_access: None,
            resource_access: None,
            custom_claims: Map::new(),
        };
        let expired_jwt = svc.encode_jwt(&expired_claims).unwrap();
        let err = svc
            .verify_access_token_with_claims(&expired_jwt)
            .await
            .unwrap_err();
        assert_eq!(crate::errors::from_oidc_error(&err).error, "invalid_grant");

        // Roundtrip with act + run_id + org_id + cnf.x5t#S256 + resource aud
        let mut custom = Map::new();
        TokenExchangeFlow::apply_run_grant_claims(
            &mut custom,
            Some(&RunGrantResource {
                org_id: ORG_A.to_string(),
                run_id: RUN_1.to_string(),
            }),
        );
        let resource_uri =
            format!("https://sm.example.com/v1/organizations/{ORG_A}/run-grants/{RUN_1}");
        let issued = svc
            .issue_access_token_with_extra(
                "user-123",
                "broker-client",
                &["secrets:read".to_string()],
                None,
                None,
                Some(std::slice::from_ref(&resource_uri)),
                Some(AccessTokenExtraClaims {
                    custom_claims: custom,
                    mtls_x5t_s256: Some("thumbprint-abc".to_string()),
                    act: Some(json!({ "sub": "wcp-broker" })),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();

        let verified = svc.verify_access_token_with_claims(&issued).await.unwrap();
        assert_eq!(verified.sub, "user-123");
        assert_eq!(verified.act, Some(json!({ "sub": "wcp-broker" })));
        assert_eq!(verified.custom_claims.get("run_id"), Some(&json!(RUN_1)));
        assert_eq!(verified.custom_claims.get("org_id"), Some(&json!(ORG_A)));
        assert_eq!(verified.cnf, Some(json!({ "x5t#S256": "thumbprint-abc" })));
        assert_eq!(verified.aud, json!(["broker-client", resource_uri]));
        assert_eq!(verified.scope, "secrets:read");
    }
}
