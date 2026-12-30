//! Password reset endpoints for self-service password reset.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};

use oidc_core::OidcError;
use oidc_core::models::{PasswordResetToken, RealmPresentation};
use oidc_core::utils::{generate_opaque_token, generate_uuid_v7, sha2_256_hex};
use oidc_repository::mapper::pg_err;
use oidc_repository::repositories::password_reset_token_repo::PasswordResetTokenRepo;
use oidc_repository::repositories::realm_repo::RealmRepo;
use oidc_repository::repositories::user_repo::UserRepo;
use oidc_repository::with_transaction;

use crate::state::OidcState;

/// Request body for initiating a password reset.
#[derive(Debug, Deserialize)]
pub struct PasswordResetRequestRequest {
    /// The user's email address.
    pub email: String,
    /// Optional realm name. Defaults to "master".
    pub realm: Option<String>,
}

/// Response for a successful password reset request.
#[derive(Debug, Serialize)]
pub struct PasswordResetRequestResponse {
    /// A message indicating the request was processed.
    pub message: String,
}

/// Request body for confirming a password reset.
#[derive(Debug, Deserialize)]
pub struct PasswordResetConfirmRequest {
    /// The reset token received via email.
    pub token: String,
    /// The new password.
    pub new_password: String,
}

/// Response for a successful password reset confirmation.
#[derive(Debug, Serialize)]
pub struct PasswordResetConfirmResponse {
    /// A message indicating the password was reset.
    pub message: String,
}

/// Initiate a password reset.
///
/// This endpoint always returns success even if the email doesn't exist,
/// to prevent email enumeration attacks.
pub async fn password_reset_request_handler(
    State(state): State<OidcState>,
    Json(req): Json<PasswordResetRequestRequest>,
) -> Result<Json<PasswordResetRequestResponse>, OidcError> {
    let realm_name = req.realm.as_deref().unwrap_or("master");

    let mut conn = state.connect().await?;

    // Find the realm
    let realm = match RealmRepo.find_by_name(&mut conn, realm_name).await {
        Ok(Some(r)) if r.enabled => r,
        _ => {
            // Return success even if realm not found (prevent enumeration)
            return Ok(Json(PasswordResetRequestResponse {
                message: "If the email exists, a reset link has been sent.".to_string(),
            }));
        }
    };

    // Find the user
    let user = match UserRepo
        .find_by_email(&mut conn, realm.id, &req.email)
        .await
    {
        Ok(Some(u)) if u.enabled => u,
        _ => {
            // Return success even if user not found (prevent enumeration)
            return Ok(Json(PasswordResetRequestResponse {
                message: "If the email exists, a reset link has been sent.".to_string(),
            }));
        }
    };

    // Generate reset token
    let reset_token = generate_opaque_token()?;
    let token_hash = sha2_256_hex(&reset_token);
    let now = jiff::Timestamp::now();

    let password_reset = PasswordResetToken {
        id: generate_uuid_v7(),
        user_id: user.id,
        realm_id: realm.id,
        token_hash,
        used: false,
        expires_at: now + jiff::SignedDuration::from_mins(15),
        created_at: now,
    };

    with_transaction!(conn, pg_err, {
        PasswordResetTokenRepo
            .create(&mut conn, &password_reset)
            .await
    })?;

    // Send reset email
    let reset_url = format!(
        "{}/reset-password?token={}&email={}",
        state.issuer,
        urlencoding::encode(&reset_token),
        urlencoding::encode(&req.email),
    );

    // Best-effort email sending — don't fail the request if email fails
    let presentation = RealmPresentation::from_realm_config(&realm.config);
    let locale = presentation.resolve_locale(Some(&user.locale), None);
    let user_name = user.username.as_deref().unwrap_or(&user.email);
    let message = presentation.render_email(
        "password_reset",
        &locale,
        &[
            ("realm_name", realm.display_name.as_str()),
            ("user_name", user_name),
            ("action_url", reset_url.as_str()),
            ("expires_in", "15 minutes"),
        ],
    )?;
    if let Err(e) = state.email_sender.send_email(&req.email, &message).await {
        tracing::warn!(
            "Failed to send password reset email to {}: {}",
            req.email,
            e
        );
    }

    Ok(Json(PasswordResetRequestResponse {
        message: "If the email exists, a reset link has been sent.".to_string(),
    }))
}

/// Confirm a password reset.
///
/// Validates the reset token and updates the user's password.
pub async fn password_reset_confirm_handler(
    State(state): State<OidcState>,
    Json(req): Json<PasswordResetConfirmRequest>,
) -> Result<Json<PasswordResetConfirmResponse>, OidcError> {
    let token_hash = sha2_256_hex(&req.token);

    let mut conn = state.connect().await?;

    // Validate token, user, realm, and realm password policy before hashing (Argon2id runs outside tx).
    let (reset_token_id, user_id) = {
        let reset_token = PasswordResetTokenRepo
            .find_by_token_hash(&mut conn, &token_hash)
            .await
            .map_err(|e| OidcError::Internal(e.to_string()))?
            .ok_or(OidcError::InvalidRequest)?;

        let user = UserRepo
            .find_by_id(&mut conn, reset_token.user_id)
            .await
            .map_err(|e| OidcError::Internal(e.to_string()))?
            .ok_or_else(|| OidcError::NotFound("user".into()))?;
        if !user.enabled {
            return Err(OidcError::AuthorizationDenied("Account disabled".into()));
        }

        let realm = oidc_repository::repositories::realm_repo::RealmRepo
            .find_by_id(&mut conn, user.realm_id)
            .await
            .map_err(|e| OidcError::Internal(e.to_string()))?
            .ok_or_else(|| OidcError::NotFound("realm".into()))?;
        if !realm.enabled {
            return Err(OidcError::AuthorizationDenied("Realm disabled".into()));
        }

        // Enforce realm PasswordPolicy (not just hardcoded len >= 8)
        let policy = oidc_core::models::PasswordPolicy::from_realm_config(&realm.config);
        if let Err(violation) = policy.validate_password(&req.new_password) {
            return Err(OidcError::InvalidInput(violation.to_string()));
        }

        (reset_token.id, user.id)
    };

    // Hash the new password outside the DB transaction so PgBouncer slots aren't pinned
    let new_hash = state.hasher.hash(&req.new_password)?;

    with_transaction!(conn, pg_err, {
        let mut user = UserRepo
            .find_by_id(&mut conn, user_id)
            .await?
            .filter(|u| u.enabled)
            .ok_or_else(|| OidcError::NotFound("user".into()))?;

        user.password_hash = Some(new_hash);
        UserRepo.update(&mut conn, &user).await?;

        // Mark token as used and revoke all active sessions for security
        PasswordResetTokenRepo
            .mark_used(&mut conn, reset_token_id)
            .await?;
        oidc_repository::repositories::session_repo::SessionRepo
            .revoke_by_user_id(&mut conn, user.id)
            .await?;

        Ok(Json(PasswordResetConfirmResponse {
            message: "Password has been reset successfully.".to_string(),
        }))
    })
}
