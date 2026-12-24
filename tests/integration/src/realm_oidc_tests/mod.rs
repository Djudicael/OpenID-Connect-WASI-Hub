//! Realm-scoped OIDC integration tests (Phases 1–3).
//!
//! Tests per-realm login, discovery, authorization, and theming
//! introduced in the multi-tenancy phases.

use base64::Engine;
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::helpers::app::TestApp;
use crate::helpers::fixtures;

fn decode_jwt_payload(token: &str) -> Value {
    let payload_segment = token
        .split('.')
        .nth(1)
        .expect("token must contain a JWT payload segment");
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_segment)
        .expect("failed to base64url-decode JWT payload");
    serde_json::from_slice(&payload_bytes).expect("failed to parse JWT payload as JSON")
}

// ===================================================================
// Phase 1 — Per-Realm Login
// ===================================================================

#[tokio::test]
async fn test_per_realm_token_endpoint_client_credentials_form_semantics() {
    let app = TestApp::new().await;

    let client_id = "realm-cc-client";
    let client_secret = "RealmCCSecret123!";
    let redirect_uri = "https://app.example.com/callback";

    let _client_db_id = app
        .seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    {
        let mut conn = app.db_conn().await;
        let grant_types =
            serde_json::json!(["authorization_code", "refresh_token", "client_credentials"]);
        conn.execute_params(
            "UPDATE clients SET allowed_grant_types = $1 WHERE client_id = $2",
            &[&grant_types, &client_id],
        )
        .await
        .expect("failed to update grant types");
        let _ = conn.close().await;
    }

    let resp = app
        .client()
        .post(format!(
            "{}/realms/master/protocol/openid-connect/token",
            app.url()
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_id={}&client_secret={}",
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("per-realm token request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("response should be JSON");
    let access_token = body["access_token"]
        .as_str()
        .expect("access_token must be present");
    let access_claims = decode_jwt_payload(access_token);

    assert_eq!(body["token_type"], "Bearer");
    let issuer = access_claims["iss"]
        .as_str()
        .expect("issuer must be present");
    assert!(
        issuer.ends_with("/realms/master"),
        "realm-scoped access token issuer should end with /realms/master, got: {issuer}"
    );
}

#[tokio::test]
async fn test_per_realm_login_wrong_realm() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .post(format!("{}/realms/nonexistent/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("per-realm login request failed");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.expect("response should be JSON");
    assert_eq!(body["error"], "invalid_grant");
}

#[tokio::test]
async fn test_per_realm_convenience_login_post() {
    let app = TestApp::new().await;

    // POST /realms/{realm}/login (convenience path, same as token)
    let resp = app
        .client()
        .post(format!("{}/realms/master/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("per-realm convenience login failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("response should be JSON");
    assert!(body["access_token"].as_str().is_some());
}

// ===================================================================
// Phase 2 — Per-Realm Discovery & Authorize
// ===================================================================

#[tokio::test]
async fn test_realm_discovery_document() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .get(format!(
            "{}/realms/master/.well-known/openid-configuration",
            app.url()
        ))
        .send()
        .await
        .expect("realm discovery request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("response should be JSON");

    // Realm-scoped issuer
    let issuer = body["issuer"].as_str().expect("issuer must be present");
    assert!(
        issuer.ends_with("/realms/master"),
        "realm issuer should end with /realms/master, got: {issuer}"
    );

    // Realm-scoped endpoints
    let authz = body["authorization_endpoint"]
        .as_str()
        .expect("authorization_endpoint must be present");
    assert!(
        authz.contains("/realms/master/protocol/openid-connect/auth"),
        "authorization_endpoint should be realm-scoped, got: {authz}"
    );

    let token = body["token_endpoint"]
        .as_str()
        .expect("token_endpoint must be present");
    assert!(
        token.contains("/realms/master/protocol/openid-connect/token"),
        "token_endpoint should be realm-scoped, got: {token}"
    );

    let jwks_uri = body["jwks_uri"].as_str().expect("jwks_uri must be present");
    assert!(
        jwks_uri.contains("/realms/master/protocol/openid-connect/certs"),
        "jwks_uri should be realm-scoped, got: {jwks_uri}"
    );

    let introspection = body["introspection_endpoint"]
        .as_str()
        .expect("introspection_endpoint must be present");
    assert!(
        introspection.contains("/realms/master/protocol/openid-connect/introspect"),
        "introspection_endpoint should be realm-scoped, got: {introspection}"
    );

    let revocation = body["revocation_endpoint"]
        .as_str()
        .expect("revocation_endpoint must be present");
    assert!(
        revocation.contains("/realms/master/protocol/openid-connect/revoke"),
        "revocation_endpoint should be realm-scoped, got: {revocation}"
    );

    assert!(
        body.get("check_session_iframe").is_none(),
        "realm discovery must not advertise check_session_iframe until it is supported"
    );
    assert_eq!(body["frontchannel_logout_supported"], true);
    assert_eq!(body["frontchannel_logout_session_supported"], true);
    assert_eq!(body["backchannel_logout_supported"], true);
    assert_eq!(body["backchannel_logout_session_supported"], true);

    // Standard arrays still present
    assert!(body["scopes_supported"].as_array().is_some());
    assert!(body["response_types_supported"].as_array().is_some());
    assert!(body["grant_types_supported"].as_array().is_some());

    let response_types = body["response_types_supported"].as_array().unwrap();
    assert!(response_types.contains(&json!("code")));
    assert!(response_types.contains(&json!("token")));
    assert!(response_types.contains(&json!("id_token")));
    assert!(response_types.contains(&json!("code token")));
    assert!(response_types.contains(&json!("code id_token")));
    assert!(response_types.contains(&json!("id_token token")));
    assert!(response_types.contains(&json!("code id_token token")));
}

#[tokio::test]
async fn test_realm_authorize_redirects_to_realm_login() {
    let app = TestApp::new().await;

    // Use a public client (admin-ui) seeded by TestApp
    let client_id = fixtures::TEST_CLIENT_ID;
    let redirect_uri = "http://localhost:3000/callback";

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = crate::oidc_tests::pkce_s256_challenge(code_verifier);

    let authorize_url = format!(
        "{}/realms/master/protocol/openid-connect/auth?client_id={}&redirect_uri={}&response_type=code&scope=openid&state=xyz&code_challenge={}&code_challenge_method=S256",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&code_challenge),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("realm authorize request failed");

    // When no session cookie exists, the server redirects to the realm login page
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location must be valid UTF-8");

    assert!(
        location.starts_with("/realms/master/login"),
        "should redirect to realm-scoped login page, got: {location}"
    );
}

#[tokio::test]
async fn test_realm_authorize_with_session_and_login_hint_success() {
    let app = TestApp::new().await;

    let client_id = fixtures::TEST_CLIENT_ID;
    let redirect_uri = "http://localhost:3000/callback";

    // Build the realm-scoped authorize URL with login_hint
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = crate::oidc_tests::pkce_s256_challenge(code_verifier);
    let authorize_url = format!(
        "{}/realms/master/protocol/openid-connect/auth?client_id={}&redirect_uri={}&response_type=code&scope=openid&state=abc&login_hint={}&code_challenge={}&code_challenge_method=S256",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
        urlencoding::encode(&code_challenge),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("realm authorize request failed");

    // A valid browser session authorizes the user; login_hint only preselects the account.
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location must be valid UTF-8");

    assert!(
        location.starts_with(redirect_uri),
        "should redirect back to callback, got: {location}"
    );
    assert!(
        location.contains("code="),
        "redirect should contain authorization code, got: {location}"
    );
}

#[tokio::test]
async fn test_realm_authorization_code_flow_issues_realm_scoped_tokens_and_supports_userinfo() {
    let app = TestApp::new().await;

    let client_id = "realm-auth-code-client";
    let client_secret = "RealmAuthCodeSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = crate::oidc_tests::pkce_s256_challenge(code_verifier);
    let authorize_url = format!(
        "{}/realms/master/protocol/openid-connect/auth?client_id={}&redirect_uri={}&response_type=code&scope=openid+email&state=realm-flow&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let authorize_resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("realm authorize request failed");
    assert_eq!(authorize_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = authorize_resp
        .headers()
        .get("location")
        .expect("authorize redirect should include a location")
        .to_str()
        .expect("location should be valid UTF-8")
        .to_string();

    let redirect = url::Url::parse(&location).expect("authorize location should be a valid URL");
    let code = redirect
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .expect("authorize redirect should include a code");

    let token_resp = app
        .client()
        .post(format!(
            "{}/realms/master/protocol/openid-connect/token",
            app.url()
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
            urlencoding::encode(&code),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
            urlencoding::encode(code_verifier),
        ))
        .send()
        .await
        .expect("realm token request failed");
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body: Value = token_resp
        .json()
        .await
        .expect("token response should be JSON");

    let access_token = token_body["access_token"]
        .as_str()
        .expect("access_token must be present");
    let id_token = token_body["id_token"]
        .as_str()
        .expect("id_token must be present");
    let access_issuer = decode_jwt_payload(access_token)["iss"]
        .as_str()
        .expect("access token issuer must be present")
        .to_string();
    let id_issuer = decode_jwt_payload(id_token)["iss"]
        .as_str()
        .expect("id token issuer must be present")
        .to_string();
    assert!(
        access_issuer.ends_with("/realms/master"),
        "realm-scoped access token issuer should end with /realms/master, got: {access_issuer}"
    );
    assert!(
        id_issuer.ends_with("/realms/master"),
        "realm-scoped ID token issuer should end with /realms/master, got: {id_issuer}"
    );

    let userinfo_resp = app
        .client()
        .get(format!(
            "{}/realms/master/protocol/openid-connect/userinfo",
            app.url()
        ))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .expect("realm userinfo request failed");
    assert_eq!(userinfo_resp.status(), StatusCode::OK);
    let userinfo_body: Value = userinfo_resp
        .json()
        .await
        .expect("userinfo response should be JSON");
    assert_eq!(
        userinfo_body["email"],
        Value::String(fixtures::TEST_USER_EMAIL.to_string())
    );
}

// ===================================================================
// Phase 4 — Realm Branded Login Page
// ===================================================================

#[tokio::test]
async fn test_realm_login_page_html() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .get(format!("{}/realms/master/login", app.url()))
        .send()
        .await
        .expect("realm login page request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.text().await.expect("response should be text");

    // Should be a self-contained HTML page
    assert!(
        body.contains("<!DOCTYPE html>"),
        "should return HTML document"
    );
    assert!(body.contains("<form"), "should contain a login form");
    assert!(
        body.contains("/realms/master/login"),
        "login page script should post to the realm convenience login endpoint"
    );
}

#[tokio::test]
async fn test_realm_login_page_not_found() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .get(format!("{}/realms/nonexistent/login", app.url()))
        .send()
        .await
        .expect("realm login page request failed");

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_realm_login_page_disabled_realm() {
    let app = TestApp::new().await;

    // Seed a new realm and disable it
    let mut conn = app.db_conn().await;
    let disabled_realm = crate::helpers::fixtures::test_realm("disabled-realm");
    let _realm_id = disabled_realm.id;
    oidc_repository::repositories::realm_repo::RealmRepo
        .create(&mut conn, &disabled_realm)
        .await
        .expect("create realm");
    oidc_repository::repositories::realm_repo::RealmRepo
        .update(
            &mut conn,
            &oidc_core::models::Realm {
                enabled: false,
                ..disabled_realm
            },
        )
        .await
        .expect("disable realm");
    let _ = conn.close().await;

    let resp = app
        .client()
        .get(format!("{}/realms/disabled-realm/login", app.url()))
        .send()
        .await
        .expect("realm login page request failed");

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_realm_theme_localization_and_email_templates() {
    let app = TestApp::new().await;

    // Update master realm with a custom theme via admin API
    let admin_login = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("admin login failed");
    assert_eq!(admin_login.status(), StatusCode::OK);
    let admin_body: Value = admin_login.json().await.expect("json");
    let admin_token = admin_body["access_token"]
        .as_str()
        .expect("token")
        .to_string();

    // Get master realm ID
    let list_resp = app
        .client()
        .get(format!("{}/api/realms?limit=1", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .send()
        .await
        .expect("realm list failed");
    let list_body: Value = list_resp.json().await.expect("json");
    let master_id = list_body["items"][0]["id"].as_str().expect("realm id");

    // Update theme config
    let update_resp = app
        .client()
        .put(format!("{}/api/realms/{master_id}", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({
            "config": {
                "theme": {
                    "login_title": "Master Realm Custom Title",
                    "logo_url": "https://example.com/logo.png",
                    "primary_color": "#ff0000",
                    "background_color": "#000000",
                    "card_color": "#ffffff",
                    "text_color": "#111111",
                    "font_family": "Arial, sans-serif",
                    "footer_text": "Example Identity"
                },
                "localization": {
                    "default_locale": "en",
                    "supported_locales": ["en", "fr"],
                    "messages": {"fr": {"subtitle": "Connectez-vous pour continuer", "sign_in": "Se connecter"}}
                },
                "email_templates": {
                    "locales": {"fr": {"password_reset": {
                        "subject": "Mot de passe pour {{realm_name}}",
                        "text": "Bonjour {{user_name}} : {{action_url}}",
                        "html": "<p>Bonjour {{user_name}}</p><a href=\"{{action_url}}\">Continuer</a>"
                    }}}
                }
            }
        }))
        .send()
        .await
        .expect("realm update failed");
    assert_eq!(update_resp.status(), StatusCode::OK);

    // Fetch the login page and verify theme is applied
    let resp = app
        .client()
        .get(format!("{}/realms/master/login?ui_locales=fr", app.url()))
        .send()
        .await
        .expect("realm login page request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.text().await.expect("response should be text");

    assert!(
        body.contains("Master Realm Custom Title"),
        "login page should contain custom title"
    );
    assert!(
        body.contains("https://example.com/logo.png"),
        "login page should contain logo URL"
    );
    assert!(
        body.contains("#ff0000"),
        "login page should contain custom primary color"
    );
    assert!(
        body.contains("#000000"),
        "login page should contain custom bg color"
    );
    assert!(body.contains("lang=\"fr\""));
    assert!(body.contains("Connectez-vous pour continuer"));
    assert!(body.contains("Se connecter"));
    assert!(body.contains("Example Identity"));

    let preview = app
        .client()
        .post(format!(
            "{}/api/realms/{master_id}/email-template-preview",
            app.url()
        ))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({"template":"password_reset","locale":"fr"}))
        .send()
        .await
        .expect("email preview");
    assert_eq!(preview.status(), StatusCode::OK);
    let preview: Value = preview.json().await.expect("preview json");
    assert_eq!(preview["subject"], "Mot de passe pour master");
    assert!(preview["html"].as_str().unwrap().contains("Alex Morgan"));

    let invalid = app.client().put(format!("{}/api/realms/{master_id}", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({"config":{"localization":{"default_locale":"en","supported_locales":["en"]},"email_templates":{"locales":{"en":{"password_reset":{"subject":"{{secret}}","text":"","html":""}}}}}}))
        .send().await.expect("invalid template update");
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_realm_certs_endpoint() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .get(format!(
            "{}/realms/master/protocol/openid-connect/certs",
            app.url()
        ))
        .send()
        .await
        .expect("realm certs request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("certs should be JSON");

    let keys = body["keys"].as_array().expect("JWKS must have keys array");
    assert_eq!(
        keys.len(),
        2,
        "realm JWKS should contain 2 keys (RSA + EdDSA)"
    );

    let has_rsa = keys
        .iter()
        .any(|k| k["kty"] == "RSA" && k["alg"] == "RS256");
    let has_okp = keys
        .iter()
        .any(|k| k["kty"] == "OKP" && k["alg"] == "EdDSA");
    assert!(has_rsa, "realm certs should contain RSA key");
    assert!(has_okp, "realm certs should contain EdDSA key");
}

#[tokio::test]
async fn test_realm_certs_unknown_realm() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .get(format!(
            "{}/realms/nonexistent/protocol/openid-connect/certs",
            app.url()
        ))
        .send()
        .await
        .expect("realm certs request failed");

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_custom_realm_certs_includes_mldsa65_akp_key() {
    let app = TestApp::new().await;

    let admin_login = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("admin login failed");
    assert_eq!(admin_login.status(), StatusCode::OK);
    let admin_body: Value = admin_login.json().await.expect("json");
    let admin_token = admin_body["access_token"]
        .as_str()
        .expect("token")
        .to_string();

    let create_resp = app
        .client()
        .post(format!("{}/api/realms", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({
            "name": "pqc-certs-realm",
            "display_name": "PQC Certs Realm",
            "enabled": true,
        }))
        .send()
        .await
        .expect("create realm failed");
    assert_eq!(create_resp.status(), StatusCode::OK);

    let certs_resp = app
        .client()
        .get(format!(
            "{}/realms/pqc-certs-realm/protocol/openid-connect/certs",
            app.url()
        ))
        .send()
        .await
        .expect("custom realm certs request failed");
    assert_eq!(certs_resp.status(), StatusCode::OK);
    let body: Value = certs_resp.json().await.expect("certs should be JSON");
    let keys = body["keys"].as_array().expect("JWKS must have keys array");
    assert_eq!(
        keys.len(),
        3,
        "newly created realm JWKS should contain 3 keys (RSA + EdDSA + ML-DSA-65 AKP)"
    );
    assert!(
        keys.iter()
            .any(|k| k["kty"] == "RSA" && k["alg"] == "RS256")
    );
    assert!(
        keys.iter()
            .any(|k| k["kty"] == "OKP" && k["alg"] == "EdDSA")
    );
    assert!(keys.iter().any(|k| {
        k["kty"] == "AKP"
            && k["alg"] == "ML-DSA-65"
            && k["pub"].as_str().is_some_and(|s| !s.is_empty())
    }));
}

#[tokio::test]
async fn test_realm_discovery_and_certs_http_caching() {
    let app = TestApp::new().await;

    for path in [
        "/.well-known/openid-configuration",
        "/realms/master/.well-known/openid-configuration",
        "/oidc/jwks",
        "/realms/master/protocol/openid-connect/certs",
    ] {
        let url = format!("{}{path}", app.url());
        let resp = app
            .client()
            .get(&url)
            .send()
            .await
            .expect("public metadata request failed");
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");

        let cache_control = resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .expect("Cache-Control header must be present");
        assert_eq!(cache_control, "public, max-age=300", "path={path}");

        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .expect("ETag header must be present")
            .to_string();
        assert!(etag.starts_with('"') && etag.ends_with('"'));

        let body: Value = resp.json().await.expect("response should be JSON");
        if let Some(keys) = body.get("keys").and_then(|v| v.as_array()) {
            for key in keys {
                for private_field in ["d", "p", "q", "dp", "dq", "qi"] {
                    assert!(
                        key.get(private_field).is_none(),
                        "JWKS must never expose private field '{private_field}'"
                    );
                }
            }
        }

        // Conditional GET with matching ETag returns 304 Not Modified.
        let cached_resp = app
            .client()
            .get(&url)
            .header(reqwest::header::IF_NONE_MATCH, &etag)
            .send()
            .await
            .expect("conditional GET failed");
        assert_eq!(
            cached_resp.status(),
            StatusCode::NOT_MODIFIED,
            "path={path} should return 304 on matching If-None-Match"
        );
        assert_eq!(
            cached_resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some(etag.as_str())
        );
    }
}

#[tokio::test]
async fn test_client_credentials_fast_hash_and_legacy_argon2_compat() {
    use oidc_core::traits::Hasher;

    let app = TestApp::new().await;

    let admin_login = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("admin login failed");
    assert_eq!(admin_login.status(), StatusCode::OK);
    let admin_token = admin_login.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Provision a confidential client via Admin API — must store fast `hmac-sha256-v1:` hash.
    let create_resp = app
        .client()
        .post(format!("{}/api/clients", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({
            "realm_id": app.master_realm_id(),
            "client_id": "fast-hash-svc",
            "client_type": "confidential",
            "name": "Fast Hash Service",
            "allowed_grant_types": ["client_credentials"],
            "allowed_scopes": ["openid"],
            "token_endpoint_auth_method": "client_secret_post",
        }))
        .send()
        .await
        .expect("create client failed");
    assert_eq!(create_resp.status(), StatusCode::OK);
    let created: Value = create_resp.json().await.unwrap();
    let client_uuid = created["id"].as_str().unwrap().to_string();
    let client_secret = created["client_secret"].as_str().unwrap().to_string();

    {
        let mut conn = app.db_conn().await;
        let row = conn
            .query_one_params(
                "SELECT client_secret_hash FROM clients WHERE client_id = $1",
                &[&"fast-hash-svc"],
            )
            .await
            .unwrap()
            .unwrap();
        let stored_hash: String = row.get(0).unwrap();
        assert!(
            stored_hash.starts_with(oidc_core::traits::hasher::CLIENT_SECRET_HASH_PREFIX),
            "expected fast versioned client secret hash, got: {stored_hash}"
        );
        let _ = conn.close().await;
    }

    // 1. Valid secret succeeds with fast hash.
    let token_url = format!("{}/realms/master/protocol/openid-connect/token", app.url());
    let ok_resp = app
        .client()
        .post(&token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_id=fast-hash-svc&client_secret={}",
            urlencoding::encode(&client_secret),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // 2. Wrong secret is rejected.
    let bad_resp = app
        .client()
        .post(&token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&client_id=fast-hash-svc&client_secret=wrong-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Legacy Argon2id hash in DB remains readable and verifiable.
    let legacy_secret = "legacy-argon2-secret-value";
    let legacy_hash = oidc_core::traits::hasher::Argon2idHasher::new()
        .hash(legacy_secret)
        .unwrap();
    assert!(legacy_hash.starts_with("$argon2"));
    {
        let mut conn = app.db_conn().await;
        conn.execute_params(
            "UPDATE clients SET client_secret_hash = $1 WHERE client_id = $2",
            &[&legacy_hash, &"fast-hash-svc"],
        )
        .await
        .unwrap();
        let _ = conn.close().await;
    }
    let legacy_resp = app
        .client()
        .post(&token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_id=fast-hash-svc&client_secret={}",
            urlencoding::encode(legacy_secret),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_resp.status(), StatusCode::OK);

    // 4. Updating with a short manual secret (< 32 chars) stays on Argon2id.
    let short_manual_secret = "short-manual-secret";
    let short_update_resp = app
        .client()
        .put(format!("{}/api/clients/{client_uuid}", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({ "client_secret": short_manual_secret }))
        .send()
        .await
        .unwrap();
    assert_eq!(short_update_resp.status(), StatusCode::OK);
    {
        let mut conn = app.db_conn().await;
        let row = conn
            .query_one_params(
                "SELECT client_secret_hash FROM clients WHERE client_id = $1",
                &[&"fast-hash-svc"],
            )
            .await
            .unwrap()
            .unwrap();
        let stored_hash: String = row.get(0).unwrap();
        assert!(
            stored_hash.starts_with("$argon2"),
            "short manual secrets must stay protected by Argon2id, got: {stored_hash}"
        );
        let _ = conn.close().await;
    }

    // 5. Updating client_secret with a >= 32-char high-entropy secret migrates to fast format.
    let rotated_secret = "rotated-machine-secret-256-bit-high-entropy";
    let update_resp = app
        .client()
        .put(format!("{}/api/clients/{client_uuid}", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({ "client_secret": rotated_secret }))
        .send()
        .await
        .unwrap();
    assert_eq!(update_resp.status(), StatusCode::OK);

    {
        let mut conn = app.db_conn().await;
        let row = conn
            .query_one_params(
                "SELECT client_secret_hash FROM clients WHERE client_id = $1",
                &[&"fast-hash-svc"],
            )
            .await
            .unwrap()
            .unwrap();
        let stored_hash: String = row.get(0).unwrap();
        assert!(stored_hash.starts_with(oidc_core::traits::hasher::CLIENT_SECRET_HASH_PREFIX));
        let _ = conn.close().await;
    }

    let rotated_resp = app
        .client()
        .post(&token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_id=fast-hash-svc&client_secret={}",
            urlencoding::encode(rotated_secret),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(rotated_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_per_realm_token_endpoint_private_key_jwt_ed25519() {
    use ed25519_dalek::{Signer, SigningKey};

    let app = TestApp::new().await;

    let admin_login = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("admin login failed");
    assert_eq!(admin_login.status(), StatusCode::OK);
    let admin_token = admin_login.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Generate an Ed25519 keypair for the service client.
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verifying_key.to_bytes());
    let kid = "svc-ed25519-1";
    let client_id = "ed25519-pkjwt-service";

    let create_resp = app
        .client()
        .post(format!("{}/api/clients", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({
            "realm_id": app.master_realm_id(),
            "client_id": client_id,
            "client_type": "confidential",
            "name": "Ed25519 Private Key JWT Service",
            "allowed_grant_types": ["client_credentials"],
            "allowed_scopes": ["openid"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": {
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": "EdDSA",
                    "use": "sig",
                    "kid": kid,
                    "x": x_b64,
                }]
            }
        }))
        .send()
        .await
        .expect("create private_key_jwt client failed");
    assert_eq!(create_resp.status(), StatusCode::OK);

    let discovery: Value = app
        .client()
        .get(format!(
            "{}/realms/master/.well-known/openid-configuration",
            app.url()
        ))
        .send()
        .await
        .expect("discovery request failed")
        .json()
        .await
        .unwrap();
    let expected_aud = discovery["token_endpoint"]
        .as_str()
        .expect("token_endpoint in discovery")
        .to_string();

    let token_url = format!("{}/realms/master/protocol/openid-connect/token", app.url());
    let now = jiff::Timestamp::now().as_second();

    let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": kid,
        }))
        .unwrap(),
    );
    let claims_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": client_id,
            "sub": client_id,
            "aud": expected_aud,
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }))
        .unwrap(),
    );
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes());
    let assertion = format!("{signing_input}.{sig_b64}");

    let resp = app
        .client()
        .post(&token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_assertion_type={}&client_assertion={}",
            urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            urlencoding::encode(&assertion),
        ))
        .send()
        .await
        .expect("private_key_jwt token request failed");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let access_token = body["access_token"].as_str().expect("access_token present");
    let claims = decode_jwt_payload(access_token);
    assert!(
        claims["iss"]
            .as_str()
            .is_some_and(|iss| iss.ends_with("/realms/master"))
    );

    // Tampered assertion must be rejected.
    let bad_assertion = format!("{signing_input}.AAAA{}", &sig_b64[4..]);
    let bad_resp = app
        .client()
        .post(&token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_assertion_type={}&client_assertion={}",
            urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            urlencoding::encode(&bad_assertion),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_per_realm_token_endpoint_private_key_jwt_mldsa65() {
    use ml_dsa::{Keypair, MlDsa65, Seed, SigningKey, signature::Signer};

    let app = TestApp::new().await;

    let admin_login = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("admin login failed");
    assert_eq!(admin_login.status(), StatusCode::OK);
    let admin_token = admin_login.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let signing_key = SigningKey::<MlDsa65>::from_seed(&Seed::from([0x42u8; 32]));
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signing_key.verifying_key().encode().as_slice());
    let kid = "svc-mldsa65-1";
    let client_id = "mldsa65-pkjwt-service";

    let create_resp = app
        .client()
        .post(format!("{}/api/clients", app.url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&json!({
            "realm_id": app.master_realm_id(),
            "client_id": client_id,
            "client_type": "confidential",
            "name": "ML-DSA-65 Private Key JWT Service",
            "allowed_grant_types": ["client_credentials"],
            "allowed_scopes": ["openid"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": {
                "keys": [{
                    "kty": "AKP",
                    "alg": "ML-DSA-65",
                    "use": "sig",
                    "kid": kid,
                    "pub": pub_b64,
                }]
            }
        }))
        .send()
        .await
        .expect("create ML-DSA-65 private_key_jwt client failed");
    assert_eq!(create_resp.status(), StatusCode::OK);

    let discovery: Value = app
        .client()
        .get(format!(
            "{}/realms/master/.well-known/openid-configuration",
            app.url()
        ))
        .send()
        .await
        .expect("discovery request failed")
        .json()
        .await
        .unwrap();
    let algs = discovery["token_endpoint_auth_signing_alg_values_supported"]
        .as_array()
        .expect("token_endpoint_auth_signing_alg_values_supported array");
    assert!(
        algs.iter().any(|v| v == "ML-DSA-65"),
        "discovery must advertise ML-DSA-65 for token endpoint client assertions"
    );
    let expected_aud = discovery["token_endpoint"]
        .as_str()
        .expect("token_endpoint in discovery")
        .to_string();

    let token_url = format!("{}/realms/master/protocol/openid-connect/token", app.url());
    let now = jiff::Timestamp::now().as_second();

    let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "alg": "ML-DSA-65",
            "typ": "JWT",
            "kid": kid,
        }))
        .unwrap(),
    );
    let claims_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": client_id,
            "sub": client_id,
            "aud": expected_aud,
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }))
        .unwrap(),
    );
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig = signing_key
        .try_sign(signing_input.as_bytes())
        .expect("ML-DSA-65 sign should succeed");
    let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.encode().as_slice());
    let assertion = format!("{signing_input}.{sig_b64}");

    let resp = app
        .client()
        .post(&token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_assertion_type={}&client_assertion={}",
            urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            urlencoding::encode(&assertion),
        ))
        .send()
        .await
        .expect("ML-DSA-65 private_key_jwt token request failed");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let access_token = body["access_token"].as_str().expect("access_token present");
    let claims = decode_jwt_payload(access_token);
    assert!(
        claims["iss"]
            .as_str()
            .is_some_and(|iss| iss.ends_with("/realms/master"))
    );

    // Tampered ML-DSA-65 assertion must be rejected.
    let mut bad_sig = sig.encode().as_slice().to_vec();
    bad_sig[0] ^= 0xff;
    let bad_sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bad_sig);
    let bad_assertion = format!("{signing_input}.{bad_sig_b64}");
    let bad_resp = app
        .client()
        .post(&token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_assertion_type={}&client_assertion={}",
            urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            urlencoding::encode(&bad_assertion),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
}
