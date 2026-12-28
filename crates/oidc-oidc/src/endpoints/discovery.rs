use axum::Json;
use serde_json::{Map, Value, json};

use oidc_core::models::ResponseType;

use crate::state::OidcState;

/// Build a `serde_json::Map<String, Value>` from key-value pairs.
///
/// This helper avoids the deep macro recursion of a single `json!({ ... })`
/// call with dozens of fields, which would otherwise require
/// `#![recursion_limit = "512"]`.
macro_rules! discovery_map {
    ($($key:expr => $val:expr),* $(,)?) => {{
        let mut m = Map::new();
        $(
            m.insert($key.into(), $val);
        )*
        m
    }};
}

/// OIDC Discovery document handler.
/// Returns a complete discovery document per OpenID Connect Discovery 1.0.
pub async fn discovery_handler(state: OidcState) -> Json<Value> {
    let response_types: Vec<String> = ResponseType::ALL_SUPPORTED
        .iter()
        .map(|rt| rt.to_string())
        .collect();
    let issuer = &state.issuer;

    let mut m = discovery_map! {
        "issuer" => json!(issuer),
        "authorization_endpoint" => json!(format!("{issuer}/oidc/authorize")),
        "token_endpoint" => json!(format!("{issuer}/oidc/token")),
        "userinfo_endpoint" => json!(format!("{issuer}/oidc/userinfo")),
        "jwks_uri" => json!(format!("{issuer}/oidc/jwks")),
        "introspection_endpoint" => json!(format!("{issuer}/oidc/introspect")),
        "revocation_endpoint" => json!(format!("{issuer}/oidc/revoke")),
        "pushed_authorization_request_endpoint" => json!(format!("{issuer}/oidc/par")),
        "require_pushed_authorization_requests" => json!(state.require_par),
        "device_authorization_endpoint" => json!(format!("{issuer}/oidc/device/authorize")),
        "backchannel_authentication_endpoint" => json!(format!("{issuer}/oidc/backchannel-authentication")),
        "backchannel_token_delivery_modes_supported" => json!(["poll", "ping"]),
        "backchannel_user_code_parameter_supported" => json!(false),
        "password_reset_endpoint" => json!(format!("{issuer}/oidc/password-reset/request")),
        "email_verification_endpoint" => json!(format!("{issuer}/oidc/email-verification/request")),
        "registration_endpoint" => json!(format!("{issuer}/oidc/register")),
        "end_session_endpoint" => json!(format!("{issuer}/oidc/logout")),
        "frontchannel_logout_supported" => json!(true),
        "frontchannel_logout_session_supported" => json!(true),
        "backchannel_logout_supported" => json!(true),
        "backchannel_logout_session_supported" => json!(true),
        "scopes_supported" => json!(["openid", "profile", "email", "phone", "address", "roles", "groups", "offline_access", "organization"]),
        "response_types_supported" => json!(response_types),
        "grant_types_supported" => json!([
            "authorization_code", "client_credentials", "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "urn:ietf:params:oauth:grant-type:token-exchange",
            "urn:ietf:params:oauth:grant-type:uma-ticket"
            ,"urn:openid:params:grant-type:ciba"
        ]),
        "token_endpoint_auth_methods_supported" => json!([
            "client_secret_basic", "client_secret_post", "client_secret_jwt", "private_key_jwt",
            "tls_client_auth", "self_signed_tls_client_auth"
        ]),
        "tls_client_certificate_bound_access_tokens" => json!(true),
        "token_endpoint_auth_signing_alg_values_supported" => json!(["HS256", "HS384", "HS512", "RS256", "EdDSA", "ML-DSA-65"]),
        "subject_types_supported" => json!(["public", "pairwise"]),
        "id_token_signing_alg_values_supported" => json!(["RS256", "EdDSA", "ML-DSA-65"]),
        "id_token_encryption_alg_values_supported" => json!(["dir", "RSA-OAEP-256", "ML-KEM-768"]),
        "id_token_encryption_enc_values_supported" => json!(["A256GCM"]),
        "dpop_signing_alg_values_supported" => json!(["RS256", "EdDSA"]),
        "account_recovery_endpoint" => json!(format!("{issuer}/oidc/account-recovery/confirm")),
        "claims_supported" => json!([
            "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "c_hash",
            "sid", "acr", "amr", "azp", "roles", "realm_access", "resource_access", "groups", "organization",
            "name", "given_name", "family_name", "middle_name", "nickname", "preferred_username",
            "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale",
            "email", "email_verified",
            "phone_number", "phone_number_verified",
            "address",
            "updated_at"
        ]),
        "acr_values_supported" => json!(["urn:mace:incommon:iap:bronze", "urn:mace:incommon:iap:silver"]),
        "amr_values_supported" => json!(["pwd", "mfa", "otp", "hwk", "user", "recovery", "device_code", "token_exchange", "social"]),
        "claims_locales_supported" => json!(["en", "fr", "de", "es"]),
        "display_values_supported" => json!(["page", "popup", "touch", "wap"]),
        "claims_parameter_supported" => json!(true),
        "request_parameter_supported" => json!(true),
        "request_object_signing_alg_values_supported" => json!(["RS256", "EdDSA"]),
        "request_object_encryption_alg_values_supported" => json!(["dir", "RSA-OAEP-256", "ML-KEM-768"]),
        "request_object_encryption_enc_values_supported" => json!(["A256GCM"]),
        "token_exchange_endpoint" => json!(format!("{issuer}/oidc/token")),
        "token_exchange_subject_token_types_supported" => json!([
            "urn:ietf:params:oauth:token-type:access_token",
            "urn:ietf:params:oauth:token-type:refresh_token",
            "urn:ietf:params:oauth:token-type:id_token"
        ]),
        "code_challenge_methods_supported" => json!(["S256"]),
        "authorization_response_iss_parameter_supported" => json!(true),
        "resource_parameter_supported" => json!(true),
        "response_modes_supported" => json!([
            "query", "fragment", "form_post", "jwt", "query.jwt", "fragment.jwt", "form_post.jwt"
        ]),
        "authorization_details_types_supported" => json!(["payment_initiation", "account_information", "custom"]),
    };

    if let Some(mtls_base) = state
        .mtls
        .mtls_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mtls_base = mtls_base.trim_end_matches('/');
        m.insert(
            "mtls_endpoint_aliases".into(),
            json!({
                "token_endpoint": format!("{mtls_base}/oidc/token"),
                "userinfo_endpoint": format!("{mtls_base}/oidc/userinfo"),
                "introspection_endpoint": format!("{mtls_base}/oidc/introspect"),
                "revocation_endpoint": format!("{mtls_base}/oidc/revoke"),
                "pushed_authorization_request_endpoint": format!("{mtls_base}/oidc/par"),
                "device_authorization_endpoint": format!("{mtls_base}/oidc/device/authorize"),
                "backchannel_authentication_endpoint": format!("{mtls_base}/oidc/backchannel-authentication"),
            }),
        );
    }

    Json(Value::Object(m))
}

/// Per-realm OIDC Discovery document handler.
///
/// Returns a discovery document scoped to a specific realm.
/// This is the Keycloak-compatible path: `/realms/{realm}/.well-known/openid-configuration`
pub async fn realm_discovery_handler(state: OidcState, realm: String) -> Json<Value> {
    let realm_base = format!("{}/realms/{}", state.issuer, realm);
    let response_types: Vec<String> = ResponseType::ALL_SUPPORTED
        .iter()
        .map(|rt| rt.to_string())
        .collect();

    let mut m = discovery_map! {
        "issuer" => json!(realm_base),
        "authorization_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/auth")),
        "token_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/token")),
        "userinfo_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/userinfo")),
        "jwks_uri" => json!(format!("{realm_base}/protocol/openid-connect/certs")),
        "introspection_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/introspect")),
        "revocation_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/revoke")),
        "pushed_authorization_request_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/par")),
        "require_pushed_authorization_requests" => json!(state.require_par),
        "device_authorization_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/device/authorize")),
        "backchannel_authentication_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/ext/ciba/auth")),
        "backchannel_token_delivery_modes_supported" => json!(["poll", "ping"]),
        "backchannel_user_code_parameter_supported" => json!(false),
        "password_reset_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/password-reset/request")),
        "email_verification_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/email-verification/request")),
        "registration_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/register")),
        "end_session_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/logout")),
        "frontchannel_logout_supported" => json!(true),
        "frontchannel_logout_session_supported" => json!(true),
        "backchannel_logout_supported" => json!(true),
        "backchannel_logout_session_supported" => json!(true),
        "scopes_supported" => json!(["openid", "profile", "email", "phone", "address", "roles", "groups", "offline_access", "organization"]),
        "response_types_supported" => json!(response_types),
        "grant_types_supported" => json!([
            "authorization_code", "client_credentials", "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "urn:ietf:params:oauth:grant-type:token-exchange",
            "urn:ietf:params:oauth:grant-type:uma-ticket"
            ,"urn:openid:params:grant-type:ciba"
        ]),
        "token_endpoint_auth_methods_supported" => json!([
            "client_secret_basic", "client_secret_post", "client_secret_jwt", "private_key_jwt",
            "tls_client_auth", "self_signed_tls_client_auth"
        ]),
        "tls_client_certificate_bound_access_tokens" => json!(true),
        "token_endpoint_auth_signing_alg_values_supported" => json!(["HS256", "HS384", "HS512", "RS256", "EdDSA", "ML-DSA-65"]),
        "subject_types_supported" => json!(["public", "pairwise"]),
        "id_token_signing_alg_values_supported" => json!(["RS256", "EdDSA", "ML-DSA-65"]),
        "id_token_encryption_alg_values_supported" => json!(["dir", "RSA-OAEP-256", "ML-KEM-768"]),
        "id_token_encryption_enc_values_supported" => json!(["A256GCM"]),
        "dpop_signing_alg_values_supported" => json!(["RS256", "EdDSA"]),
        "account_recovery_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/account-recovery/confirm")),
        "claims_supported" => json!([
            "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "c_hash",
            "sid", "acr", "amr", "azp", "roles", "realm_access", "resource_access", "groups", "organization",
            "name", "given_name", "family_name", "middle_name", "nickname", "preferred_username",
            "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale",
            "email", "email_verified",
            "phone_number", "phone_number_verified",
            "address",
            "updated_at"
        ]),
        "acr_values_supported" => json!(["urn:mace:incommon:iap:bronze", "urn:mace:incommon:iap:silver"]),
        "amr_values_supported" => json!(["pwd", "mfa", "otp", "hwk", "user", "recovery", "device_code", "token_exchange", "social"]),
        "claims_locales_supported" => json!(["en", "fr", "de", "es"]),
        "display_values_supported" => json!(["page", "popup", "touch", "wap"]),
        "claims_parameter_supported" => json!(true),
        "request_parameter_supported" => json!(true),
        "request_object_signing_alg_values_supported" => json!(["RS256", "EdDSA"]),
        "request_object_encryption_alg_values_supported" => json!(["dir", "RSA-OAEP-256", "ML-KEM-768"]),
        "request_object_encryption_enc_values_supported" => json!(["A256GCM"]),
        "token_exchange_endpoint" => json!(format!("{realm_base}/protocol/openid-connect/token")),
        "token_exchange_subject_token_types_supported" => json!([
            "urn:ietf:params:oauth:token-type:access_token",
            "urn:ietf:params:oauth:token-type:refresh_token",
            "urn:ietf:params:oauth:token-type:id_token"
        ]),
        "code_challenge_methods_supported" => json!(["S256"]),
        "authorization_response_iss_parameter_supported" => json!(true),
        "resource_parameter_supported" => json!(true),
        "response_modes_supported" => json!([
            "query", "fragment", "form_post", "jwt", "query.jwt", "fragment.jwt", "form_post.jwt"
        ]),
        "authorization_details_types_supported" => json!(["payment_initiation", "account_information", "custom"]),
    };

    if let Some(mtls_base) = state
        .mtls
        .mtls_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mtls_realm_base = format!("{}/realms/{}", mtls_base.trim_end_matches('/'), realm);
        m.insert(
            "mtls_endpoint_aliases".into(),
            json!({
                "token_endpoint": format!("{mtls_realm_base}/protocol/openid-connect/token"),
                "userinfo_endpoint": format!("{mtls_realm_base}/protocol/openid-connect/userinfo"),
                "introspection_endpoint": format!("{mtls_realm_base}/protocol/openid-connect/introspect"),
                "revocation_endpoint": format!("{mtls_realm_base}/protocol/openid-connect/revoke"),
                "pushed_authorization_request_endpoint": format!("{mtls_realm_base}/protocol/openid-connect/par"),
                "device_authorization_endpoint": format!("{mtls_realm_base}/protocol/openid-connect/device/authorize"),
                "backchannel_authentication_endpoint": format!("{mtls_realm_base}/protocol/openid-connect/ext/ciba/auth"),
            }),
        );
    }

    Json(Value::Object(m))
}
