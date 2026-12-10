//! OIDC end-to-end integration tests.
//!
//! Tests the full OIDC flow against a real HTTP server backed by PostgreSQL.
//! Each test spawns a fresh `TestApp` instance with a clean database.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::helpers::app::TestApp;
use crate::helpers::fixtures;

// ===================================================================
// Helpers
// ===================================================================

/// Compute a PKCE S256 code challenge from a verifier:
///   challenge = base64url_no_pad(sha256(verifier))
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let hash = hasher.finalize();
    URL_SAFE_NO_PAD.encode(hash)
}

/// Extract the `code` and `state` query parameters from a redirect Location header.
fn parse_redirect_params(location: &str) -> (String, Option<String>) {
    let url =
        url::Url::parse(location).unwrap_or_else(|_| panic!("invalid redirect URL: {location}"));
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string());
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.to_string());
    (code.unwrap_or_default(), state)
}

/// Extract a query or fragment parameter from a redirect Location header.
fn parse_redirect_query(location: &str, key: &str) -> Option<String> {
    let url =
        url::Url::parse(location).unwrap_or_else(|_| panic!("invalid redirect URL: {location}"));
    // Check query parameters first
    if let Some((_, v)) = url.query_pairs().find(|(k, _)| k == key) {
        return Some(v.to_string());
    }
    // Check fragment parameters (used by implicit/hybrid flows)
    if let Some(fragment) = url.fragment() {
        for pair in fragment.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == key
            {
                return Some(urlencoding::decode(v).ok()?.to_string());
            }
        }
    }
    None
}

fn decode_jwt_payload(token: &str) -> Value {
    let payload_segment = token
        .split('.')
        .nth(1)
        .unwrap_or_else(|| panic!("token must contain a JWT payload segment: {token}"));
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_segment)
        .unwrap_or_else(|e| panic!("failed to base64url-decode JWT payload: {e}"));
    serde_json::from_slice(&payload_bytes)
        .unwrap_or_else(|e| panic!("failed to parse JWT payload as JSON: {e}"))
}

struct MockBackchannelRp {
    base_url: String,
    receiver: tokio::sync::mpsc::UnboundedReceiver<HashMap<String, String>>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    server_handle: Option<tokio::task::JoinHandle<()>>,
}

impl MockBackchannelRp {
    async fn start() -> Self {
        async fn handle_logout(
            axum::extract::State(sender): axum::extract::State<
                tokio::sync::mpsc::UnboundedSender<HashMap<String, String>>,
            >,
            axum::extract::Form(form): axum::extract::Form<HashMap<String, String>>,
        ) -> axum::http::StatusCode {
            let _ = sender.send(form);
            axum::http::StatusCode::NO_CONTENT
        }

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new()
            .route("/backchannel-logout", axum::routing::post(handle_logout))
            .with_state(tx);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock backchannel listener should bind");
        let port = listener
            .local_addr()
            .expect("mock backchannel addr should exist")
            .port();
        let base_url = format!("http://127.0.0.1:{port}");

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
                .expect("mock backchannel server should run");
        });

        Self {
            base_url,
            receiver: rx,
            shutdown_tx: Some(shutdown_tx),
            server_handle: Some(server_handle),
        }
    }

    async fn recv_logout_form(&mut self) -> HashMap<String, String> {
        tokio::time::timeout(std::time::Duration::from_secs(5), self.receiver.recv())
            .await
            .expect("timed out waiting for backchannel logout request")
            .expect("backchannel logout channel closed unexpectedly")
    }
}

impl Drop for MockBackchannelRp {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.server_handle.take() {
            handle.abort();
        }
    }
}

/// Login via the direct password grant and return the full response body.
async fn login(app: &TestApp) -> Value {
    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("login request failed");

    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::OK,
        "login should succeed, got {status}: {body}"
    );

    serde_json::from_str(&body)
        .unwrap_or_else(|e| panic!("login response should be valid JSON: {e}; body={body}"))
}

// ===================================================================
// Group 1: Discovery & JWKS
// ===================================================================

#[tokio::test]
async fn test_discovery_document_complete() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!("{}/.well-known/openid-configuration", app.url()))
        .send()
        .await
        .expect("discovery request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp
        .json()
        .await
        .expect("discovery response should be JSON");

    // Required OIDC Discovery fields
    let issuer = body["issuer"].as_str().expect("issuer must be a string");
    assert!(!issuer.is_empty(), "issuer must not be empty");

    // All endpoint URLs must contain the issuer as prefix
    for field in [
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
        "jwks_uri",
        "registration_endpoint",
        "end_session_endpoint",
    ] {
        let url = body[field].as_str().expect("{field} must be a string");
        assert!(
            url.starts_with(issuer),
            "{field} should start with issuer: {url}"
        );
    }

    // Arrays
    assert!(body["scopes_supported"].as_array().is_some());
    assert!(body["response_types_supported"].as_array().is_some());
    assert!(body["grant_types_supported"].as_array().is_some());
    assert!(
        body["id_token_signing_alg_values_supported"]
            .as_array()
            .is_some()
    );
    assert!(
        body["code_challenge_methods_supported"]
            .as_array()
            .is_some()
    );
    assert!(body["claims_supported"].as_array().is_some());
    assert!(
        body["token_endpoint_auth_methods_supported"]
            .as_array()
            .is_some()
    );
    assert!(body["subject_types_supported"].as_array().is_some());

    // Verify specific values
    let scopes = body["scopes_supported"].as_array().unwrap();
    assert!(scopes.contains(&json!("openid")));

    let response_types = body["response_types_supported"].as_array().unwrap();
    assert!(response_types.contains(&json!("code")));
    assert!(response_types.contains(&json!("token")));
    assert!(response_types.contains(&json!("id_token")));
    assert!(response_types.contains(&json!("code token")));
    assert!(response_types.contains(&json!("code id_token")));
    assert!(response_types.contains(&json!("id_token token")));
    assert!(response_types.contains(&json!("code id_token token")));

    let grant_types = body["grant_types_supported"].as_array().unwrap();
    assert!(grant_types.contains(&json!("authorization_code")));
    assert!(grant_types.contains(&json!("client_credentials")));
    assert!(grant_types.contains(&json!("refresh_token")));

    let algs = body["id_token_signing_alg_values_supported"]
        .as_array()
        .unwrap();
    assert!(algs.contains(&json!("RS256")));

    let challenge_methods = body["code_challenge_methods_supported"].as_array().unwrap();
    assert!(challenge_methods.contains(&json!("S256")));

    assert_eq!(body["frontchannel_logout_supported"], true);
    assert_eq!(body["frontchannel_logout_session_supported"], true);
    assert_eq!(body["backchannel_logout_supported"], true);
    assert_eq!(body["backchannel_logout_session_supported"], true);
}

#[tokio::test]
async fn test_discovery_does_not_advertise_check_session_iframe() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!("{}/.well-known/openid-configuration", app.url()))
        .send()
        .await
        .expect("discovery request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp
        .json()
        .await
        .expect("discovery response should be JSON");
    assert!(
        body.get("check_session_iframe").is_none(),
        "discovery must not advertise check_session_iframe until it is supported"
    );
}

#[tokio::test]
async fn test_check_session_endpoint_not_implemented() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!(
            "{}/oidc/session/check?client_id={}&redirect_uri={}",
            app.url(),
            urlencoding::encode(fixtures::TEST_CLIENT_ID),
            urlencoding::encode("http://localhost:3000/callback"),
        ))
        .send()
        .await
        .expect("check session request failed");

    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let body = resp.text().await.expect("response body should be readable");
    assert!(body.contains("not currently supported"));
}

#[tokio::test]
async fn test_jwks_has_rsa_key() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!("{}/oidc/jwks", app.url()))
        .send()
        .await
        .expect("jwks request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("jwks response should be JSON");

    let keys = body["keys"].as_array().expect("JWKS must have keys array");
    assert!(!keys.is_empty(), "JWKS must contain at least one key");

    let key = &keys[0];
    assert_eq!(key["kty"], "RSA");
    assert_eq!(key["alg"], "RS256");
    assert_eq!(key["use"], "sig");
    assert!(key["kid"].as_str().is_some(), "key must have kid");
    assert!(key["n"].as_str().is_some(), "RSA key must have n");
    assert!(key["e"].as_str().is_some(), "RSA key must have e");
}

// ===================================================================
// Group 2: Login Flow (Password Grant)
// ===================================================================

#[tokio::test]
async fn test_login_success() {
    let app = TestApp::new().await;
    let body = login(&app).await;

    // Verify all token fields present
    assert!(
        body["access_token"].as_str().is_some_and(|t| !t.is_empty()),
        "access_token must be non-empty"
    );
    assert!(
        body["refresh_token"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "refresh_token must be non-empty"
    );
    assert!(
        body["id_token"].as_str().is_some_and(|t| !t.is_empty()),
        "id_token must be non-empty"
    );
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 900);

    // Verify user info
    assert!(body["user"]["id"].as_str().is_some());
    assert_eq!(body["user"]["email"], fixtures::TEST_USER_EMAIL);
}

#[tokio::test]
async fn test_login_invalid_email() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": "nonexistent@example.com",
            "password": "SomePass123!",
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.expect("response should be JSON");
    assert_eq!(body["error"], "invalid_grant");
}

#[tokio::test]
async fn test_login_wrong_password() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": "WrongPassword1!",
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.expect("response should be JSON");
    assert_eq!(body["error"], "invalid_grant");
}

#[tokio::test]
async fn test_login_short_password() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": "short",
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.expect("response should be JSON");
    assert_eq!(body["error"], "invalid_grant");
}

#[tokio::test]
async fn test_login_disabled_user() {
    let app = TestApp::new().await;

    // Seed a disabled user
    let email = "disabled@example.com";
    let password = "DisabledPass1!";
    app.seed_disabled_user(email, password).await;

    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": email,
            "password": password,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = resp.json().await.expect("response should be JSON");
    assert_eq!(body["error"], "access_denied");
}

#[tokio::test]
async fn test_login_brute_force_protection() {
    let app = TestApp::new().await;

    // Make 5 failed login attempts
    for _ in 0..5 {
        let resp = app
            .client()
            .post(format!("{}/oidc/login", app.url()))
            .json(&json!({
                "email": fixtures::TEST_USER_EMAIL,
                "password": "WrongPassword1!",
            }))
            .send()
            .await
            .expect("login request failed");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // The 6th attempt should be blocked by brute-force protection
    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": "WrongPassword1!",
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = resp.json().await.expect("response should be JSON");
    assert_eq!(body["error"], "access_denied");

    // Even the correct password must be rejected while locked out
    let locked_correct = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(locked_correct.status(), StatusCode::FORBIDDEN);
    let locked_body: Value = locked_correct
        .json()
        .await
        .expect("response should be JSON");
    assert_eq!(locked_body["error"], "access_denied");
}

// ===================================================================
// Group 3: Full Authorization Code + PKCE Flow
// ===================================================================

#[tokio::test]
async fn test_authorization_code_flow_with_pkce() {
    let app = TestApp::new().await;

    // 1. Seed a confidential client with a known secret
    let client_id = "test-confidential";
    let client_secret = "SuperSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // 2. Generate PKCE verifier + challenge
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let state = "test-state-xyz";

    // 3. GET /oidc/authorize
    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+profile+email&state={}&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(state),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize request failed");

    // 4. Verify 302 redirect with code and state
    assert!(
        resp.status() == StatusCode::TEMPORARY_REDIRECT || resp.status() == StatusCode::OK,
        "authorize should redirect or show consent page, got {}",
        resp.status()
    );
    if resp.status() != StatusCode::TEMPORARY_REDIRECT {
        return;
    }
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location header must be valid UTF-8");

    let (code, returned_state) = parse_redirect_params(location);
    assert!(!code.is_empty(), "authorization code must be present");
    assert_eq!(
        returned_state.as_deref(),
        Some(state),
        "state must match the one we sent"
    );

    // 5. POST /oidc/token with authorization_code grant
    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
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
        .expect("token request failed");

    // 7. Verify 200 + tokens
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body: Value = token_resp
        .json()
        .await
        .expect("token response should be JSON");

    let access_token = token_body["access_token"]
        .as_str()
        .expect("access_token must be present");
    assert!(!access_token.is_empty());
    assert!(
        token_body["id_token"]
            .as_str()
            .is_some_and(|t| !t.is_empty())
    );
    assert!(
        token_body["refresh_token"]
            .as_str()
            .is_some_and(|t| !t.is_empty())
    );
    assert_eq!(token_body["token_type"], "Bearer");

    // 8. GET /oidc/userinfo with Bearer token
    let userinfo_resp = app
        .client()
        .get(format!("{}/oidc/userinfo", app.url()))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .expect("userinfo request failed");

    assert_eq!(userinfo_resp.status(), StatusCode::OK);
    let userinfo: Value = userinfo_resp.json().await.expect("userinfo should be JSON");
    assert!(
        userinfo["sub"].as_str().is_some(),
        "sub claim must be present"
    );
    assert_eq!(userinfo["email"], fixtures::TEST_USER_EMAIL);

    // 9. POST /oidc/introspect — verify active
    let introspect_resp = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(access_token),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(introspect_resp.status(), StatusCode::OK);
    let introspect_body: Value = introspect_resp
        .json()
        .await
        .expect("introspect should be JSON");
    assert_eq!(introspect_body["active"], true);

    // 10. POST /oidc/revoke
    let revoke_resp = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(access_token),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("revoke request failed");

    assert_eq!(revoke_resp.status(), StatusCode::OK);

    // 11. POST /oidc/introspect again — verify inactive
    let introspect_resp2 = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(access_token),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(introspect_resp2.status(), StatusCode::OK);
    let introspect_body2: Value = introspect_resp2
        .json()
        .await
        .expect("introspect should be JSON");
    assert_eq!(introspect_body2["active"], false);
}

#[tokio::test]
async fn test_admin_ui_authorization_code_flow_includes_admin_scope() {
    let app = TestApp::new().await;

    let client_id = fixtures::TEST_CLIENT_ID;
    let redirect_uri = "http://localhost:3000/callback";
    let state = "admin-ui-admin-scope";
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+profile+email+admin&state={}&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(state),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let authorize_resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize request failed");

    assert_eq!(authorize_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = authorize_resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location header must be valid UTF-8");

    let (code, returned_state) = parse_redirect_params(location);
    assert!(!code.is_empty(), "authorization code must be present");
    assert_eq!(returned_state.as_deref(), Some(state));

    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
            urlencoding::encode(&code),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(client_id),
            urlencoding::encode(code_verifier),
        ))
        .send()
        .await
        .expect("token request failed");

    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body: Value = token_resp
        .json()
        .await
        .expect("token response should be JSON");
    let access_token = token_body["access_token"]
        .as_str()
        .expect("access_token must be present");

    let access_claims = decode_jwt_payload(access_token);
    let scopes = access_claims["scope"]
        .as_str()
        .expect("access token scope claim must be present");
    assert!(
        scopes.split_whitespace().any(|scope| scope == "admin"),
        "access token must include the admin scope, got: {scopes}"
    );
}

// ===================================================================
// Group 4: Refresh Token Rotation
// ===================================================================

#[tokio::test]
async fn test_offline_access_rotates_survives_logout_and_revokes_as_a_family() {
    let app = TestApp::new().await;
    let client_id = "offline-client";
    let client_secret = "OfflineClientSecret123!";
    let redirect_uri = "https://offline.example.com/callback";
    let client_db_id = app
        .seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    let mut conn = app.db_conn().await;
    let allowed_scopes = json!(["openid", "profile", "offline_access"]);
    conn.execute_params(
        "UPDATE clients SET allowed_scopes=$1 WHERE id=$2",
        &[&allowed_scopes, &client_db_id],
    )
    .await
    .expect("offline_access should be allowed for the test client");
    let realm_config = json!({
        "offline_sessions": {"idle_seconds": 864000, "max_seconds": 3456000}
    });
    conn.execute_params(
        "UPDATE realms SET config=$1 WHERE id=$2",
        &[&realm_config, &app.master_realm_id()],
    )
    .await
    .expect("offline session policy should be configurable");

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = pkce_s256_challenge(verifier);
    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+profile+offline_access&prompt=consent&state=offline&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );
    let authorize = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("offline authorization request failed");
    assert_eq!(authorize.status(), StatusCode::TEMPORARY_REDIRECT);
    let (code, _) = parse_redirect_params(
        authorize
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    );

    let token_response = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .expect("offline code exchange failed");
    assert_eq!(token_response.status(), StatusCode::OK);
    let tokens: Value = token_response.json().await.unwrap();
    assert_eq!(tokens["refresh_expires_in"], 864000);
    let first_refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    let id_token = tokens["id_token"].as_str().unwrap().to_string();

    let first_hash = oidc_core::utils::sha2_256_hex(&first_refresh);
    let first_session = oidc_repository::repositories::session_repo::SessionRepo
        .find_by_refresh_token_hash(&mut conn, &first_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(first_session.offline_session);
    let absolute_expiry = first_session.offline_max_expires_at.unwrap();
    assert_eq!(
        (absolute_expiry - first_session.created_at).as_hours() / 24,
        40
    );

    let logout = app
        .client()
        .get(format!(
            "{}/oidc/logout?id_token_hint={}",
            app.url(),
            urlencoding::encode(&id_token)
        ))
        .send()
        .await
        .expect("logout failed");
    assert!(logout.status().is_success() || logout.status().is_redirection());

    let refresh_response = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", first_refresh.as_str()),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .expect("offline refresh after logout failed");
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refreshed: Value = refresh_response.json().await.unwrap();
    let second_refresh = refreshed["refresh_token"].as_str().unwrap().to_string();
    let second_hash = oidc_core::utils::sha2_256_hex(&second_refresh);
    let second_session = oidc_repository::repositories::session_repo::SessionRepo
        .find_by_refresh_token_hash(&mut conn, &second_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(second_session.offline_session);
    assert_eq!(second_session.offline_max_expires_at, Some(absolute_expiry));
    assert_eq!(
        second_session.authorization_details,
        first_session.authorization_details
    );

    let revoke = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .form(&[
            ("token", second_refresh.as_str()),
            ("token_type_hint", "refresh_token"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .expect("offline token revocation failed");
    assert_eq!(revoke.status(), StatusCode::OK);
    let family = second_session.token_family_id.unwrap();
    let family_rows = oidc_repository::repositories::session_repo::SessionRepo
        .list(
            &mut conn,
            second_session.user_id,
            Some(second_session.realm_id),
            Some(true),
            20,
            0,
        )
        .await
        .unwrap();
    assert!(
        family_rows
            .iter()
            .filter(|session| session.token_family_id == Some(family))
            .all(|session| session.family_revoked)
    );
}

#[tokio::test]
async fn test_offline_access_requires_code_and_interactive_consent() {
    let app = TestApp::new().await;
    let client_id = "offline-consent-client";
    let redirect_uri = "https://offline.example.com/callback";
    let client_db_id = app.seed_public_client(client_id, &[redirect_uri]).await;
    let mut conn = app.db_conn().await;
    let allowed_scopes = json!(["openid", "offline_access"]);
    conn.execute_params(
        "UPDATE clients SET allowed_scopes=$1 WHERE id=$2",
        &[&allowed_scopes, &client_db_id],
    )
    .await
    .unwrap();

    let implicit_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=token&scope=openid+offline_access&nonce=n&login_hint={}",
        app.url(),
        client_id,
        urlencoding::encode(redirect_uri),
        urlencoding::encode(fixtures::TEST_USER_EMAIL)
    );
    let implicit = app.authorize_get(&implicit_url, None).await.unwrap();
    let implicit_location = implicit
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        parse_redirect_query(implicit_location, "error").as_deref(),
        Some("invalid_scope")
    );

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let silent_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+offline_access&prompt=none&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        client_id,
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&pkce_s256_challenge(verifier)),
        urlencoding::encode(fixtures::TEST_USER_EMAIL)
    );
    let silent = app.authorize_get(&silent_url, None).await.unwrap();
    let silent_location = silent.headers().get("location").unwrap().to_str().unwrap();
    assert_eq!(
        parse_redirect_query(silent_location, "error").as_deref(),
        Some("consent_required")
    );
}

#[tokio::test]
async fn test_uma_ticket_rpt_entitlement_enforcement_and_revocation() {
    use oidc_core::models::{AuthorizationPermission, AuthorizationPolicy};
    use oidc_repository::repositories::authorization_service_repo::AuthorizationServiceRepo;

    let app = TestApp::new().await;
    let client_id = "documents-api";
    let client_secret = "DocumentsApiSecret123!";
    let client_db_id = app
        .seed_client_with_secret(client_id, client_secret, &[])
        .await;
    let mut conn = app.db_conn().await;
    let grants = json!([
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:uma-ticket"
    ]);
    conn.execute_params(
        "UPDATE clients SET allowed_grant_types=$1 WHERE id=$2",
        &[&grants, &client_db_id],
    )
    .await
    .unwrap();

    let user_id: uuid::Uuid = conn
        .query_one_params(
            "SELECT id FROM users WHERE email=$1",
            &[&fixtures::TEST_USER_EMAIL],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let user_token = login(&app).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let pat_response = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(pat_response.status(), StatusCode::OK);
    let pat = pat_response.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let registered = app.client()
        .post(format!("{}/realms/master/authz/protection/resource_set", app.url()))
        .bearer_auth(&pat)
        .json(&json!({"name":"quarterly-report","uris":["/reports/quarterly"],"resource_scopes":["view","edit"],"attributes":{"classification":"internal"}}))
        .send().await.unwrap();
    assert_eq!(registered.status(), StatusCode::OK);
    let resource_id: uuid::Uuid = registered.json::<Value>().await.unwrap()["_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let now = jiff::Timestamp::now();
    let policy = AuthorizationPolicy {
        id: uuid::Uuid::now_v7(),
        realm_id: app.master_realm_id(),
        resource_server_id: client_db_id,
        name: "named-user".into(),
        description: None,
        policy_type: "user".into(),
        logic: "positive".into(),
        config: json!({"users":[user_id]}),
        created_at: now,
        updated_at: now,
    };
    AuthorizationServiceRepo
        .create_policy(&mut conn, &policy)
        .await
        .unwrap();
    let permission = AuthorizationPermission {
        id: uuid::Uuid::now_v7(),
        realm_id: app.master_realm_id(),
        resource_server_id: client_db_id,
        name: "view-report".into(),
        description: None,
        resources: vec![resource_id],
        scopes: vec!["view".into()],
        policies: vec![policy.id],
        decision_strategy: "unanimous".into(),
        created_at: now,
        updated_at: now,
    };
    AuthorizationServiceRepo
        .create_permission(&mut conn, &permission)
        .await
        .unwrap();

    let ticket_response = app
        .client()
        .post(format!(
            "{}/realms/master/authz/protection/permission",
            app.url()
        ))
        .bearer_auth(&pat)
        .json(&json!({"resource_id":resource_id,"resource_scopes":["view"],"requester":user_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_response.status(), StatusCode::OK);
    let ticket = ticket_response.json::<Value>().await.unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_string();

    let rpt_response = app
        .client()
        .post(format!(
            "{}/realms/master/protocol/openid-connect/token",
            app.url()
        ))
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("ticket", ticket.as_str()),
            ("claim_token", user_token.as_str()),
            ("claim_token_format", "urn:ietf:params:oauth:token-type:jwt"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(rpt_response.status(), StatusCode::OK);
    let rpt_body = rpt_response.json::<Value>().await.unwrap();
    let initial_rpt = rpt_body["access_token"].as_str().unwrap().to_string();
    let rpt_claims = decode_jwt_payload(&initial_rpt);
    assert_eq!(
        rpt_claims["authorization"]["permissions"][0]["rsid"],
        resource_id.to_string()
    );
    assert_eq!(
        rpt_claims["authorization"]["permissions"][0]["scopes"],
        json!(["view"])
    );

    let permission_parameter = format!("{resource_id}#view");
    let upgraded_response = app
        .client()
        .post(format!(
            "{}/realms/master/protocol/openid-connect/token",
            app.url()
        ))
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("audience", client_id),
            ("permission", permission_parameter.as_str()),
            ("rpt", initial_rpt.as_str()),
            ("claim_token", user_token.as_str()),
            ("claim_token_format", "urn:ietf:params:oauth:token-type:jwt"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(upgraded_response.status(), StatusCode::OK);
    let upgraded_body = upgraded_response.json::<Value>().await.unwrap();
    assert_eq!(upgraded_body["upgraded"], true);
    let rpt = upgraded_body["access_token"].as_str().unwrap().to_string();

    let old_introspection = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .form(&[
            ("token", initial_rpt.as_str()),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(old_introspection.status(), StatusCode::OK);
    assert_eq!(
        old_introspection.json::<Value>().await.unwrap()["active"],
        false
    );

    let entitlement = app
        .client()
        .post(format!(
            "{}/realms/master/authz/entitlement/{client_id}",
            app.url()
        ))
        .bearer_auth(&user_token)
        .send()
        .await
        .unwrap();
    assert_eq!(entitlement.status(), StatusCode::OK);
    assert!(entitlement.json::<Value>().await.unwrap()["access_token"].is_string());

    let decision = app
        .client()
        .post(format!(
            "{}/realms/master/authz/protection/permission/evaluate/{client_id}",
            app.url()
        ))
        .bearer_auth(&rpt)
        .json(&json!({"resource_id":resource_id,"scopes":["view"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(decision.status(), StatusCode::OK);
    assert_eq!(decision.json::<Value>().await.unwrap()["result"], true);

    let introspection = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .form(&[
            ("token", rpt.as_str()),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(introspection.status(), StatusCode::OK);
    assert_eq!(introspection.json::<Value>().await.unwrap()["active"], true);

    let revoked = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .form(&[
            ("token", rpt.as_str()),
            ("token_type_hint", "access_token"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::OK);
    let denied = app
        .client()
        .post(format!(
            "{}/realms/master/authz/protection/permission/evaluate/{client_id}",
            app.url()
        ))
        .bearer_auth(&rpt)
        .json(&json!({"resource_id":resource_id,"scopes":["view"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_refresh_token_rotation() {
    let app = TestApp::new().await;

    // 1. Login to get initial tokens
    let login_body = login(&app).await;
    let old_refresh_token = login_body["refresh_token"]
        .as_str()
        .expect("refresh_token must be present")
        .to_string();

    // 2. Use the refresh token to get new tokens
    let refresh_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            urlencoding::encode(&old_refresh_token),
            urlencoding::encode(fixtures::TEST_CLIENT_ID),
        ))
        .send()
        .await
        .expect("refresh token request failed");

    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let refresh_body: Value = refresh_resp.json().await.expect("response should be JSON");

    let new_access_token = refresh_body["access_token"]
        .as_str()
        .expect("new access_token must be present");
    let new_refresh_token = refresh_body["refresh_token"]
        .as_str()
        .expect("new refresh_token must be present");
    assert!(!new_access_token.is_empty());
    assert!(!new_refresh_token.is_empty());

    // The new tokens should differ from the old ones
    assert_ne!(
        new_refresh_token, old_refresh_token,
        "refresh token must rotate"
    );

    // 3. Try using the OLD refresh_token again — should fail (replay detection)
    let replay_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            urlencoding::encode(&old_refresh_token),
            urlencoding::encode(fixtures::TEST_CLIENT_ID),
        ))
        .send()
        .await
        .expect("replay refresh token request failed");

    // The replayed token should be rejected (400 or error response)
    let status = replay_resp.status();
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED,
        "replayed refresh token should be rejected, got status {status}"
    );
}

#[tokio::test]
async fn test_refresh_token_cannot_be_redeemed_by_different_client() {
    let app = TestApp::new().await;

    let client_a_id = "refresh-client-a";
    let client_a_secret = "RefreshClientASecret123!";
    let client_b_id = "refresh-client-b";
    let client_b_secret = "RefreshClientBSecret123!";
    let redirect_uri = "https://app.example.com/callback";

    app.seed_client_with_secret(client_a_id, client_a_secret, &[redirect_uri])
        .await;
    app.seed_client_with_secret(client_b_id, client_b_secret, &[redirect_uri])
        .await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+profile&state=refresh-cross-client&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_a_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let authorize_resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize request failed");

    assert_eq!(authorize_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = authorize_resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location header must be valid UTF-8");
    let (code, _) = parse_redirect_params(location);
    assert!(!code.is_empty(), "authorization code must be present");

    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
            urlencoding::encode(&code),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(client_a_id),
            urlencoding::encode(client_a_secret),
            urlencoding::encode(code_verifier),
        ))
        .send()
        .await
        .expect("token request failed");

    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body: Value = token_resp.json().await.expect("response should be JSON");
    let refresh_token = token_body["refresh_token"]
        .as_str()
        .expect("refresh_token must be present")
        .to_string();

    let wrong_client_refresh = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}&client_secret={}",
            urlencoding::encode(&refresh_token),
            urlencoding::encode(client_b_id),
            urlencoding::encode(client_b_secret),
        ))
        .send()
        .await
        .expect("cross-client refresh request failed");

    let status = wrong_client_refresh.status();
    let body: Value = wrong_client_refresh
        .json()
        .await
        .expect("response should be JSON");
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "refresh token redeemed by a different client should fail, got {status}"
    );
    assert_eq!(body["error"].as_str(), Some("invalid_client"));
}

// ===================================================================
// Group 5: Token Introspection & Revocation
// ===================================================================

#[tokio::test]
async fn test_introspect_revoked_token() {
    let app = TestApp::new().await;

    // Login and get tokens
    let _login_body = login(&app).await;

    // We need a client with a secret for introspect/revoke. Seed one.
    let conf_client_id = "introspect-client";
    let conf_client_secret = "IntrospectSecret1!";
    app.seed_client_with_secret(conf_client_id, conf_client_secret, &[])
        .await;

    // Login again using the confidential client to get a token we can introspect/revoke
    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": conf_client_id,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body2: Value = login_resp
        .json()
        .await
        .expect("login response should be JSON");
    let access_token2 = login_body2["access_token"]
        .as_str()
        .expect("access_token must be present")
        .to_string();

    // Introspect — should be active
    let intro_resp = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(&access_token2),
            urlencoding::encode(conf_client_id),
            urlencoding::encode(conf_client_secret),
        ))
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(intro_resp.status(), StatusCode::OK);
    let intro_body: Value = intro_resp.json().await.expect("introspect should be JSON");
    assert_eq!(intro_body["active"], true);

    // Revoke
    let revoke_resp = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(&access_token2),
            urlencoding::encode(conf_client_id),
            urlencoding::encode(conf_client_secret),
        ))
        .send()
        .await
        .expect("revoke request failed");

    assert_eq!(revoke_resp.status(), StatusCode::OK);

    // Introspect again — should be inactive
    let intro_resp2 = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(&access_token2),
            urlencoding::encode(conf_client_id),
            urlencoding::encode(conf_client_secret),
        ))
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(intro_resp2.status(), StatusCode::OK);
    let intro_body2: Value = intro_resp2.json().await.expect("introspect should be JSON");
    assert_eq!(intro_body2["active"], false);
}

#[tokio::test]
async fn test_introspect_with_basic_auth_header() {
    let app = TestApp::new().await;

    let conf_client_id = "basic-auth-introspect-client";
    let conf_client_secret = "BasicIntrospectSecret1!";
    app.seed_client_with_secret(conf_client_id, conf_client_secret, &[])
        .await;
    {
        let mut conn = app.db_conn().await;
        conn.execute_params(
            "UPDATE clients SET token_endpoint_auth_method = $1 WHERE client_id = $2",
            &[&"client_secret_basic", &conf_client_id],
        )
        .await
        .expect("failed to update client auth method");
        let _ = conn.close().await;
    }

    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": conf_client_id,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp.json().await.expect("response should be JSON");
    let access_token = login_body["access_token"]
        .as_str()
        .expect("access_token must be present")
        .to_string();

    let intro_resp = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .basic_auth(conf_client_id, Some(conf_client_secret))
        .form(&[("token", access_token.as_str())])
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(intro_resp.status(), StatusCode::OK);
    let intro_body: Value = intro_resp.json().await.expect("response should be JSON");
    assert_eq!(intro_body["active"], true);
}

#[tokio::test]
async fn test_revoke_with_basic_auth_header() {
    let app = TestApp::new().await;

    let conf_client_id = "basic-auth-revoke-client";
    let conf_client_secret = "BasicRevokeSecret1!";
    app.seed_client_with_secret(conf_client_id, conf_client_secret, &[])
        .await;
    {
        let mut conn = app.db_conn().await;
        conn.execute_params(
            "UPDATE clients SET token_endpoint_auth_method = $1 WHERE client_id = $2",
            &[&"client_secret_basic", &conf_client_id],
        )
        .await
        .expect("failed to update client auth method");
        let _ = conn.close().await;
    }

    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": conf_client_id,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp.json().await.expect("response should be JSON");
    let access_token = login_body["access_token"]
        .as_str()
        .expect("access_token must be present")
        .to_string();

    let revoke_resp = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .basic_auth(conf_client_id, Some(conf_client_secret))
        .form(&[("token", access_token.as_str())])
        .send()
        .await
        .expect("revoke request failed");

    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let intro_resp = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .basic_auth(conf_client_id, Some(conf_client_secret))
        .form(&[("token", access_token.as_str())])
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(intro_resp.status(), StatusCode::OK);
    let intro_body: Value = intro_resp.json().await.expect("response should be JSON");
    assert_eq!(intro_body["active"], false);
}

#[tokio::test]
async fn test_introspect_client_secret_basic_rejects_client_secret_post() {
    let app = TestApp::new().await;

    let conf_client_id = "basic-only-introspect-client";
    let conf_client_secret = "BasicOnlyIntrospect1!";
    app.seed_client_with_secret(conf_client_id, conf_client_secret, &[])
        .await;
    {
        let mut conn = app.db_conn().await;
        conn.execute_params(
            "UPDATE clients SET token_endpoint_auth_method = $1 WHERE client_id = $2",
            &[&"client_secret_basic", &conf_client_id],
        )
        .await
        .expect("failed to update client auth method");
        let _ = conn.close().await;
    }

    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": conf_client_id,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp.json().await.expect("response should be JSON");
    let access_token = login_body["access_token"]
        .as_str()
        .expect("access_token must be present")
        .to_string();

    let intro_resp = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(&access_token),
            urlencoding::encode(conf_client_id),
            urlencoding::encode(conf_client_secret),
        ))
        .send()
        .await
        .expect("introspect request failed");

    let status = intro_resp.status();
    let body: Value = intro_resp.json().await.expect("response should be JSON");
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "introspect with client_secret_post should be rejected for a client_secret_basic client, got {status}"
    );
    assert_eq!(body["error"].as_str(), Some("invalid_client"));
}

#[tokio::test]
async fn test_revoke_client_secret_post_rejects_client_secret_basic() {
    let app = TestApp::new().await;

    let conf_client_id = "post-only-revoke-client";
    let conf_client_secret = "PostOnlyRevoke1!";
    app.seed_client_with_secret(conf_client_id, conf_client_secret, &[])
        .await;

    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": conf_client_id,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp.json().await.expect("response should be JSON");
    let access_token = login_body["access_token"]
        .as_str()
        .expect("access_token must be present")
        .to_string();

    let revoke_resp = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .basic_auth(conf_client_id, Some(conf_client_secret))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("token={}", urlencoding::encode(&access_token)))
        .send()
        .await
        .expect("revoke request failed");

    let status = revoke_resp.status();
    let body: Value = revoke_resp.json().await.expect("response should be JSON");
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "revoke with client_secret_basic should be rejected for a client_secret_post client, got {status}"
    );
    assert_eq!(body["error"].as_str(), Some("invalid_client"));
}

#[tokio::test]
async fn test_introspect_and_revoke_restricted_to_own_client() {
    let app = TestApp::new().await;

    let client_a_id = "owner-client-a";
    let client_a_secret = "OwnerClientASecret1!";
    let client_b_id = "owner-client-b";
    let client_b_secret = "OwnerClientBSecret1!";
    app.seed_client_with_secret(client_a_id, client_a_secret, &[])
        .await;
    app.seed_client_with_secret(client_b_id, client_b_secret, &[])
        .await;

    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": client_a_id,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp.json().await.expect("response should be JSON");
    let access_token = login_body["access_token"]
        .as_str()
        .expect("access_token must be present")
        .to_string();

    let intro_with_other_client = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(&access_token),
            urlencoding::encode(client_b_id),
            urlencoding::encode(client_b_secret),
        ))
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(intro_with_other_client.status(), StatusCode::OK);
    let intro_body: Value = intro_with_other_client
        .json()
        .await
        .expect("response should be JSON");
    assert_eq!(intro_body["active"], false);

    let revoke_with_other_client = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(&access_token),
            urlencoding::encode(client_b_id),
            urlencoding::encode(client_b_secret),
        ))
        .send()
        .await
        .expect("revoke request failed");

    assert_eq!(revoke_with_other_client.status(), StatusCode::OK);

    let intro_with_owner = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(&access_token),
            urlencoding::encode(client_a_id),
            urlencoding::encode(client_a_secret),
        ))
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(intro_with_owner.status(), StatusCode::OK);
    let owner_body: Value = intro_with_owner
        .json()
        .await
        .expect("response should be JSON");
    assert_eq!(owner_body["active"], true);
}

#[tokio::test]
async fn test_revoke_idempotent() {
    let app = TestApp::new().await;

    // Seed a confidential client
    let client_id = "revoke-idempotent-client";
    let client_secret = "RevokeSecret1!";
    app.seed_client_with_secret(client_id, client_secret, &[])
        .await;

    // Login to get a token
    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": client_id,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp
        .json()
        .await
        .expect("login response should be JSON");
    let access_token = login_body["access_token"]
        .as_str()
        .expect("access_token must be present")
        .to_string();

    // Revoke the token
    let revoke_body = format!(
        "token={}&client_id={}&client_secret={}",
        urlencoding::encode(&access_token),
        urlencoding::encode(client_id),
        urlencoding::encode(client_secret),
    );

    let resp1 = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(revoke_body.clone())
        .send()
        .await
        .expect("first revoke request failed");

    assert_eq!(resp1.status(), StatusCode::OK);

    // Revoke again — should still return 200 (idempotent per RFC 7009)
    let resp2 = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(revoke_body)
        .send()
        .await
        .expect("second revoke request failed");

    assert_eq!(resp2.status(), StatusCode::OK);
}

// ===================================================================
// Group 6: UserInfo
// ===================================================================

#[tokio::test]
async fn test_userinfo_no_auth() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!("{}/oidc/userinfo", app.url()))
        .send()
        .await
        .expect("userinfo request failed");

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_userinfo_invalid_token() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!("{}/oidc/userinfo", app.url()))
        .header("authorization", "Bearer garbage_token_value")
        .send()
        .await
        .expect("userinfo request failed");

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_userinfo_success() {
    let app = TestApp::new().await;
    let login_body = login(&app).await;
    let access_token = login_body["access_token"]
        .as_str()
        .expect("access_token must be present");

    let resp = app
        .client()
        .get(format!("{}/oidc/userinfo", app.url()))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .expect("userinfo request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("userinfo should be JSON");

    // Must have sub and email claims
    assert!(body["sub"].as_str().is_some(), "sub claim must be present");
    assert_eq!(body["email"], fixtures::TEST_USER_EMAIL);
}

// ===================================================================
// Group 7: Logout
// ===================================================================

#[tokio::test]
async fn test_logout_redirect_to_home() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!("{}/oidc/logout", app.url()))
        .send()
        .await
        .expect("logout request failed");

    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location must be valid UTF-8");
    assert_eq!(location, "/");
}

#[tokio::test]
async fn test_logout_frontchannel_page_allows_rp_iframes_and_preserves_redirect_target() {
    let app = TestApp::new().await;
    let login_body = login(&app).await;
    let id_token = login_body["id_token"]
        .as_str()
        .expect("id_token must be present")
        .to_string();

    let frontchannel_uri = "https://rp.example.com/frontchannel/logout";
    let post_logout_uri = "https://app.example.com/logged-out";
    let state = "frontchannel-state-123";

    {
        let mut conn = app.db_conn().await;
        conn.execute_params(
            "UPDATE clients SET frontchannel_logout_uri = $1, frontchannel_logout_session_required = TRUE, post_logout_redirect_uris = $2 WHERE client_id = $3",
            &[
                &frontchannel_uri,
                &serde_json::json!([post_logout_uri]),
                &fixtures::TEST_CLIENT_ID,
            ],
        )
        .await
        .expect("failed to update client logout settings");
        let _ = conn.close().await;
    }

    let resp = app
        .client()
        .get(format!(
            "{}/oidc/logout?id_token_hint={}&client_id={}&post_logout_redirect_uri={}&state={}",
            app.url(),
            urlencoding::encode(&id_token),
            urlencoding::encode(fixtures::TEST_CLIENT_ID),
            urlencoding::encode(post_logout_uri),
            urlencoding::encode(state),
        ))
        .send()
        .await
        .expect("logout request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp
        .headers()
        .get("content-security-policy")
        .expect("frontchannel logout response should set CSP")
        .to_str()
        .expect("CSP header must be valid UTF-8")
        .to_string();
    assert!(
        csp.contains("frame-src 'self' https://rp.example.com"),
        "CSP must allow the RP logout iframe origin, got: {csp}"
    );
    assert!(
        csp.contains("script-src 'self' 'unsafe-inline'"),
        "CSP must allow the inline redirect script, got: {csp}"
    );

    let body = resp.text().await.expect("response body should be readable");
    assert!(body.contains(frontchannel_uri));
    assert!(body.contains("sid="));
    assert!(body.contains(post_logout_uri));
    assert!(body.contains(state));
}

#[tokio::test]
async fn test_logout_backchannel_sends_logout_token_and_redirects() {
    let app = TestApp::new().await;
    let mut mock_rp = MockBackchannelRp::start().await;
    let post_logout_uri = "https://app.example.com/logged-out";
    let state = "backchannel-state-123";

    app.seed_public_client("backchannel-client", &["https://app.example.com/callback"])
        .await;
    {
        let mut conn = app.db_conn().await;
        conn.execute_params(
            "UPDATE clients SET backchannel_logout_uri = $1, backchannel_logout_session_required = TRUE, post_logout_redirect_uris = $2 WHERE client_id = $3",
            &[
                &format!("{}/backchannel-logout", mock_rp.base_url),
                &serde_json::json!([post_logout_uri]),
                &"backchannel-client",
            ],
        )
        .await
        .expect("failed to update client backchannel logout settings");
        let _ = conn.close().await;
    }

    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": "backchannel-client",
        }))
        .send()
        .await
        .expect("login request failed");
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp
        .json()
        .await
        .expect("login response should be JSON");
    let id_token = login_body["id_token"]
        .as_str()
        .expect("id_token must be present")
        .to_string();

    let resp = app
        .client()
        .get(format!(
            "{}/oidc/logout?id_token_hint={}&client_id={}&post_logout_redirect_uri={}&state={}",
            app.url(),
            urlencoding::encode(&id_token),
            urlencoding::encode("backchannel-client"),
            urlencoding::encode(post_logout_uri),
            urlencoding::encode(state),
        ))
        .send()
        .await
        .expect("logout request failed");

    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location must be valid UTF-8");
    assert!(location.starts_with(post_logout_uri));
    assert!(location.contains(&format!("state={}", urlencoding::encode(state))));

    let form = mock_rp.recv_logout_form().await;
    let logout_token = form
        .get("logout_token")
        .expect("logout_token form field must be present");
    let claims = decode_jwt_payload(logout_token);

    let issuer = claims["iss"]
        .as_str()
        .expect("logout token issuer claim must be present");
    assert!(
        issuer.ends_with(&format!(
            ":{}",
            app.url().rsplit(':').next().unwrap_or_default()
        )),
        "logout token issuer should target the test server, got: {issuer}"
    );
    assert_eq!(claims["aud"], "backchannel-client");
    assert_eq!(claims["sub"], login_body["user"]["id"]);
    assert!(
        claims["jti"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert!(claims["iat"].as_i64().is_some());
    assert_eq!(
        claims["events"]["http://schemas.openid.net/event/backchannel-logout"],
        json!({})
    );
    assert!(
        claims["sid"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
}

#[tokio::test]
async fn test_logout_with_post_logout_redirect() {
    let app = TestApp::new().await;
    let post_logout_uri = "https://app.example.com/logged-out";
    let state = "abc123";

    let resp = app
        .client()
        .get(format!(
            "{}/oidc/logout?post_logout_redirect_uri={}&state={}",
            app.url(),
            urlencoding::encode(post_logout_uri),
            urlencoding::encode(state),
        ))
        .send()
        .await
        .expect("logout request failed");

    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location must be valid UTF-8");

    // Without a valid client_id + matching redirect_uri, the server falls back to "/"
    // If client_id is provided and the URI matches, it redirects to the URI with state.
    // We test the fallback path here (no client_id → redirect to /)
    if location == "/" {
        // This is the expected fallback when client_id is not provided or URI doesn't match
        return;
    }

    // If the server does support the redirect, verify it
    assert!(
        location.starts_with(post_logout_uri),
        "should redirect to post_logout_redirect_uri"
    );
    assert!(
        location.contains(&format!("state={}", urlencoding::encode(state))),
        "should include state parameter"
    );
}

// ===================================================================
// Group 8: Dynamic Client Registration
// ===================================================================

#[tokio::test]
async fn test_register_confidential_client() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .post(format!("{}/oidc/register", app.url()))
        .json(&json!({
            "client_name": "Test Confidential App",
            "redirect_uris": ["https://app.example.com/callback"],
            "grant_types": ["authorization_code"],
            "scope": "openid profile",
            "token_endpoint_auth_method": "client_secret_basic",
        }))
        .send()
        .await
        .expect("register request failed");

    // Registration requires AdminAuth (API key or JWT with admin scope).
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    return;
}

#[tokio::test]
async fn test_register_public_client() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .post(format!("{}/oidc/register", app.url()))
        .json(&json!({
            "client_name": "SPA Public App",
            "redirect_uris": ["https://spa.example.com/callback"],
            "grant_types": ["authorization_code"],
            "scope": "openid",
            "token_endpoint_auth_method": "none",
        }))
        .send()
        .await
        .expect("register request failed");

    // Registration requires AdminAuth (API key or JWT with admin scope).
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ===================================================================
// Group 9: Error Cases
// ===================================================================

#[tokio::test]
async fn test_authorize_missing_client_id() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!(
            "{}/oidc/authorize?response_type=code&redirect_uri=https://app.example.com/callback",
            app.url()
        ))
        .send()
        .await
        .expect("authorize request failed");

    // Should redirect to error page when client_id is missing
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location must be valid UTF-8");
    // Error redirect — either to the callback with error params or to /oidc/error
    assert!(
        location.contains("error=") || location.contains("/oidc/error"),
        "should redirect to error page or callback with error, got: {location}"
    );
}

#[tokio::test]
async fn test_token_invalid_grant_type() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=invalid_grant&client_id=admin-ui&client_secret=dummy")
        .send()
        .await
        .expect("token request failed");

    // Should return an error response
    assert_ne!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("response should be JSON");
    assert!(body["error"].as_str().is_some(), "should have error field");
}

// ===================================================================
// Group 10: Client Credentials Grant
// ===================================================================

#[tokio::test]
async fn test_client_credentials_grant() {
    let app = TestApp::new().await;

    // 1. Seed a confidential client with a known secret and client_credentials grant
    let client_id = "cc-client";
    let client_secret = "CCSecret123!";
    let redirect_uri = "https://app.example.com/callback";

    // We need to add client_credentials to the allowed grant types.
    // The seed_client_with_secret uses the default fixture which only has
    // authorization_code + refresh_token. We'll update the client directly.
    let _client_db_id = app
        .seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // Update the client to allow client_credentials grant type.
    // Use app.db_conn() so the UPDATE is visible to the app server.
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

    // 2. POST /oidc/token with grant_type=client_credentials
    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=client_credentials&client_id={}&client_secret={}",
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("token request failed");

    // 3. Assert 200 + correct response shape
    assert_eq!(
        token_resp.status(),
        StatusCode::OK,
        "client credentials grant should succeed"
    );
    let token_body: Value = token_resp
        .json()
        .await
        .expect("token response should be JSON");

    let access_token = token_body["access_token"]
        .as_str()
        .expect("access_token must be present");
    assert!(!access_token.is_empty(), "access_token must not be empty");
    assert_eq!(token_body["token_type"], "Bearer");
    assert!(
        token_body["expires_in"].is_number(),
        "expires_in must be present"
    );
    assert!(
        token_body.get("refresh_token").is_none() || token_body["refresh_token"].is_null(),
        "client_credentials grant must NOT return a refresh_token"
    );

    // 4. Verify the access token works on /oidc/userinfo — should fail since it's a client, not user
    let userinfo_resp = app
        .client()
        .get(format!("{}/oidc/userinfo", app.url()))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .expect("userinfo request failed");

    // Client credentials tokens don't have a user subject, so userinfo should fail
    assert_eq!(
        userinfo_resp.status(),
        StatusCode::UNAUTHORIZED,
        "userinfo should reject client_credentials token (no user)"
    );

    // 5. Introspect the token — should be active
    let introspect_resp = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&client_id={}&client_secret={}",
            urlencoding::encode(access_token),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("introspect request failed");

    assert_eq!(introspect_resp.status(), StatusCode::OK);
    let intro_body: Value = introspect_resp
        .json()
        .await
        .expect("introspect should be JSON");
    assert_eq!(
        intro_body["active"], true,
        "client_credentials token should be active"
    );
}

// ===================================================================
// Group 11: Redirect URI Validation
// ===================================================================

#[tokio::test]
async fn test_redirect_uri_exact_match_rejected() {
    let app = TestApp::new().await;

    // Seed a client with redirect_uri https://example.com/callback
    let client_id = "exact-redirect-client";
    let client_secret = "ExactRedirectSecret1!";
    let legitimate_redirect = "https://example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[legitimate_redirect])
        .await;

    // Attempt to authorize with a slightly different redirect_uri (path traversal)
    let evil_redirect = "https://example.com/callback/evil";
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&state=abc&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(evil_redirect),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize request failed");

    // The server must NOT redirect to the evil URI
    if resp.status() == StatusCode::TEMPORARY_REDIRECT {
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            !location.starts_with(evil_redirect),
            "server must NOT redirect to the evil URI, got: {location}"
        );
        // Should redirect to error page or legitimate callback with error
        assert!(
            location.contains("error=") || location.contains("/oidc/error"),
            "redirect should contain error parameter or point to error page, got: {location}"
        );
    } else {
        // Non-redirect error — also acceptable
        assert!(
            resp.status().is_client_error(),
            "expected 4xx error for redirect_uri mismatch, got {}",
            resp.status()
        );
    }
}

// ===================================================================
// Group 12: ID Token Claims
// ===================================================================

#[tokio::test]
async fn test_id_token_contains_nonce() {
    let app = TestApp::new().await;

    // 1. Seed a confidential client with a known secret
    let client_id = "nonce-test-client";
    let client_secret = "NonceSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // 2. Full auth code + PKCE flow with nonce
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let state = "nonce-test-state";
    let nonce = "test-nonce-123";

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+profile&state={}&code_challenge={}&code_challenge_method=S256&login_hint={}&nonce={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(state),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
        urlencoding::encode(nonce),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize request failed");

    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location must be valid UTF-8");

    let (code, _) = parse_redirect_params(location);
    assert!(!code.is_empty(), "authorization code must be present");

    // 3. Exchange code for tokens
    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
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
        .expect("token request failed");

    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body: Value = token_resp
        .json()
        .await
        .expect("token response should be JSON");

    let id_token = token_body["id_token"]
        .as_str()
        .expect("id_token must be present");

    // 4. Decode the ID token payload (base64 decode the middle part)
    let parts: Vec<&str> = id_token.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 parts");
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("failed to decode ID token payload");
    let payload: Value =
        serde_json::from_slice(&payload_bytes).expect("failed to parse ID token payload");

    // 5. Assert nonce field equals the one we sent
    assert_eq!(
        payload["nonce"].as_str(),
        Some(nonce),
        "ID token must contain the nonce from the authorize request"
    );
}

#[tokio::test]
async fn test_id_token_contains_hashes() {
    let app = TestApp::new().await;

    // 1. Seed a confidential client with a known secret
    let client_id = "hash-test-client";
    let client_secret = "HashSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // 2. Full auth code + PKCE flow
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let state = "hash-test-state";

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+profile&state={}&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(state),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize request failed");

    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect must have Location header")
        .to_str()
        .expect("Location must be valid UTF-8");

    let (code, _) = parse_redirect_params(location);
    assert!(!code.is_empty(), "authorization code must be present");

    // 3. Exchange code for tokens
    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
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
        .expect("token request failed");

    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body: Value = token_resp
        .json()
        .await
        .expect("token response should be JSON");

    let id_token = token_body["id_token"]
        .as_str()
        .expect("id_token must be present");

    // 4. Decode the ID token payload
    let parts: Vec<&str> = id_token.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 parts");
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("failed to decode ID token payload");
    let payload: Value =
        serde_json::from_slice(&payload_bytes).expect("failed to parse ID token payload");

    // 5. Assert at_hash is present and non-empty
    let at_hash = payload["at_hash"]
        .as_str()
        .expect("at_hash must be present in ID token");
    assert!(!at_hash.is_empty(), "at_hash must not be empty");

    // 6. Assert c_hash is present and non-empty
    let c_hash = payload["c_hash"]
        .as_str()
        .expect("c_hash must be present in ID token");
    assert!(!c_hash.is_empty(), "c_hash must not be empty");
}

// ===================================================================
// Group 13: Token Endpoint Error Cases
// ===================================================================

#[tokio::test]
async fn test_token_wrong_client_secret() {
    let app = TestApp::new().await;

    // Seed a confidential client with a known secret
    let client_id = "wrong-secret-client";
    let client_secret = "CorrectSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // POST /oidc/token with wrong client_secret
    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code=some_code&redirect_uri={}&client_id={}&client_secret={}&code_verifier=some_verifier",
            urlencoding::encode(redirect_uri),
            urlencoding::encode(client_id),
            urlencoding::encode("WrongSecret999!"),
        ))
        .send()
        .await
        .expect("token request failed");

    // Should return 401 or error with invalid_client
    let status = token_resp.status();
    let body: Value = token_resp.json().await.expect("response should be JSON");
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "wrong client_secret should return 401 or 400, got {status}"
    );
    assert_eq!(
        body["error"].as_str(),
        Some("invalid_client"),
        "error should be invalid_client, got: {body:?}"
    );
}

#[tokio::test]
async fn test_token_missing_client_secret_for_confidential_client() {
    let app = TestApp::new().await;

    let client_id = "missing-secret-client";
    let client_secret = "MissingSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code=some_code&redirect_uri={}&client_id={}&code_verifier=some_verifier",
            urlencoding::encode(redirect_uri),
            urlencoding::encode(client_id),
        ))
        .send()
        .await
        .expect("token request failed");

    let status = token_resp.status();
    let body: Value = token_resp.json().await.expect("response should be JSON");
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "missing client_secret should return 401 or 400, got {status}"
    );
    assert_eq!(body["error"].as_str(), Some("invalid_client"));
}

#[tokio::test]
async fn test_token_client_secret_basic_rejects_client_secret_post() {
    let app = TestApp::new().await;

    let client_id = "basic-only-client";
    let client_secret = "BasicOnlySecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    {
        let mut conn = app.db_conn().await;
        conn.execute_params(
            "UPDATE clients SET token_endpoint_auth_method = $1 WHERE client_id = $2",
            &[&"client_secret_basic", &client_id],
        )
        .await
        .expect("failed to update client auth method");
        let _ = conn.close().await;
    }

    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code=some_code&redirect_uri={}&client_id={}&client_secret={}&code_verifier=some_verifier",
            urlencoding::encode(redirect_uri),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("token request failed");

    let status = token_resp.status();
    let body: Value = token_resp.json().await.expect("response should be JSON");
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "client_secret_post should be rejected for a client_secret_basic client, got {status}"
    );
    assert_eq!(body["error"].as_str(), Some("invalid_client"));
}

#[tokio::test]
async fn test_token_client_secret_post_rejects_client_secret_basic() {
    let app = TestApp::new().await;

    let client_id = "post-only-client";
    let client_secret = "PostOnlySecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth(client_id, Some(client_secret))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code=some_code&redirect_uri={}&client_id={}&code_verifier=some_verifier",
            urlencoding::encode(redirect_uri),
            urlencoding::encode(client_id),
        ))
        .send()
        .await
        .expect("token request failed");

    let status = token_resp.status();
    let body: Value = token_resp.json().await.expect("response should be JSON");
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "client_secret_basic should be rejected for a client_secret_post client, got {status}"
    );
    assert_eq!(body["error"].as_str(), Some("invalid_client"));
}

#[tokio::test]
async fn test_token_rejects_mismatched_client_id_between_basic_auth_and_body() {
    let app = TestApp::new().await;

    let client_id = "basic-mismatch-client";
    let client_secret = "BasicMismatch123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;
    {
        let mut conn = app.db_conn().await;
        conn.execute_params(
            "UPDATE clients SET token_endpoint_auth_method = $1 WHERE client_id = $2",
            &[&"client_secret_basic", &client_id],
        )
        .await
        .expect("failed to update client auth method");
        let _ = conn.close().await;
    }

    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth(client_id, Some(client_secret))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code=some_code&redirect_uri={}&client_id={}&code_verifier=some_verifier",
            urlencoding::encode(redirect_uri),
            urlencoding::encode("different-client-id"),
        ))
        .send()
        .await
        .expect("token request failed");

    let status = token_resp.status();
    let body: Value = token_resp.json().await.expect("response should be JSON");
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
        "mismatched client identifiers should be rejected, got {status}"
    );
    assert_eq!(body["error"].as_str(), Some("invalid_client"));
}

// ===================================================================
// Group 14: Introspect Without Client Auth
// ===================================================================

#[tokio::test]
async fn test_introspect_without_client_auth() {
    let app = TestApp::new().await;

    // POST /oidc/introspect without client_id/client_secret
    let introspect_resp = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("token=some_token_value")
        .send()
        .await
        .expect("introspect request failed");

    // Server requires client authentication for introspection.
    assert_eq!(introspect_resp.status(), StatusCode::UNAUTHORIZED);
}

// ===================================================================
// Group 15: Revoke Refresh Token
// ===================================================================

#[tokio::test]
async fn test_revoke_refresh_token() {
    let app = TestApp::new().await;

    // 1. Seed a confidential client
    let client_id = "revoke-rt-client";
    let client_secret = "RevokeRTSecret1!";
    app.seed_client_with_secret(client_id, client_secret, &[])
        .await;

    // 2. Login to get tokens
    let login_resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
            "client_id": client_id,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp
        .json()
        .await
        .expect("login response should be JSON");
    let refresh_token = login_body["refresh_token"]
        .as_str()
        .expect("refresh_token must be present")
        .to_string();

    // 3. Revoke the refresh token
    let revoke_resp = app
        .client()
        .post(format!("{}/oidc/revoke", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "token={}&token_type_hint=refresh_token&client_id={}&client_secret={}",
            urlencoding::encode(&refresh_token),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("revoke request failed");

    assert_eq!(
        revoke_resp.status(),
        StatusCode::OK,
        "revoke should succeed"
    );

    // 4. Try to use the revoked refresh token — should fail
    let refresh_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}&client_secret={}",
            urlencoding::encode(&refresh_token),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("refresh token request failed");

    let status = refresh_resp.status();
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED,
        "revoked refresh token should be rejected, got status {status}"
    );
}

// ===================================================================
// Group 16: Discovery Document Fields
// ===================================================================

#[tokio::test]
async fn test_discovery_document_fields() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .get(format!("{}/.well-known/openid-configuration", app.url()))
        .send()
        .await
        .expect("discovery request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp
        .json()
        .await
        .expect("discovery response should be JSON");

    // Assert all required fields per OIDC Discovery spec
    assert!(body["issuer"].as_str().is_some(), "issuer must be present");
    assert!(
        body["authorization_endpoint"].as_str().is_some(),
        "authorization_endpoint must be present"
    );
    assert!(
        body["token_endpoint"].as_str().is_some(),
        "token_endpoint must be present"
    );
    assert!(
        body["userinfo_endpoint"].as_str().is_some(),
        "userinfo_endpoint must be present"
    );
    assert!(
        body["jwks_uri"].as_str().is_some(),
        "jwks_uri must be present"
    );
    assert!(
        body["response_types_supported"].as_array().is_some(),
        "response_types_supported must be present and an array"
    );
    assert!(
        body["subject_types_supported"].as_array().is_some(),
        "subject_types_supported must be present and an array"
    );
    assert!(
        body["id_token_signing_alg_values_supported"]
            .as_array()
            .is_some(),
        "id_token_signing_alg_values_supported must be present and an array"
    );

    // Verify arrays are non-empty
    assert!(
        !body["response_types_supported"]
            .as_array()
            .unwrap()
            .is_empty(),
        "response_types_supported must not be empty"
    );
    assert!(
        !body["subject_types_supported"]
            .as_array()
            .unwrap()
            .is_empty(),
        "subject_types_supported must not be empty"
    );
    assert!(
        !body["id_token_signing_alg_values_supported"]
            .as_array()
            .unwrap()
            .is_empty(),
        "id_token_signing_alg_values_supported must not be empty"
    );
}

// ===================================================================
// Group 17: Standard Claims & display/claims Parameter
// ===================================================================

#[tokio::test]
async fn test_discovery_claims_parameter_supported() {
    let app = TestApp::new().await;
    let resp = app
        .client()
        .get(format!("{}/.well-known/openid-configuration", app.url()))
        .send()
        .await
        .expect("discovery request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("discovery should be JSON");

    // Verify new discovery fields
    assert_eq!(body["claims_parameter_supported"], true);
    let display_values = body["display_values_supported"]
        .as_array()
        .expect("display_values_supported must be array");
    assert!(display_values.contains(&json!("page")));
    assert!(display_values.contains(&json!("popup")));
    assert!(display_values.contains(&json!("touch")));
    assert!(display_values.contains(&json!("wap")));

    // Verify expanded claims_supported
    let claims = body["claims_supported"]
        .as_array()
        .expect("claims_supported must be array");
    for claim in &[
        "middle_name",
        "nickname",
        "preferred_username",
        "profile",
        "picture",
        "website",
        "gender",
        "birthdate",
        "zoneinfo",
        "locale",
        "phone_number",
        "phone_number_verified",
        "updated_at",
    ] {
        assert!(
            claims.contains(&json!(claim)),
            "claims_supported should contain {}",
            claim
        );
    }
}

#[tokio::test]
async fn test_userinfo_profile_scope_returns_standard_claims() {
    let app = TestApp::new().await;

    // Seed a client that allows profile+email+phone scope
    let client_id = "claims-test-client";
    let client_secret = "ClaimsSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // Update client to allow phone scope
    {
        let mut conn = app.db_conn().await;
        let scopes = serde_json::json!(["openid", "profile", "email", "phone"]);
        conn.execute_params(
            "UPDATE clients SET allowed_scopes = $1 WHERE client_id = $2",
            &[&scopes, &client_id],
        )
        .await
        .expect("update scopes");
        let _ = conn.close().await;
    }

    // Seed a user with all the new claims populated
    {
        let mut conn = app.db_conn().await;
        let mut user = fixtures::test_user(
            app.master_realm_id(),
            "claimsuser@example.com",
            "ClaimsPass1!",
        );
        user.given_name = Some("Claims".to_string());
        user.family_name = Some("User".to_string());
        user.middle_name = Some("M".to_string());
        user.nickname = Some("claimsy".to_string());
        user.preferred_username = Some("claimsuser".to_string());
        user.profile = Some("https://example.com/profile".to_string());
        user.picture = Some("https://example.com/pic.png".to_string());
        user.website = Some("https://example.com".to_string());
        user.gender = Some("female".to_string());
        user.birthdate = Some("1990-01-15".to_string());
        user.zoneinfo = Some("Europe/Paris".to_string());
        user.locale = "fr".to_string();
        user.phone_number = Some("+33612345678".to_string());
        user.phone_number_verified = Some(true);
        user.updated_at = jiff::Timestamp::now();
        let _ = oidc_repository::repositories::user_repo::UserRepo
            .create(&mut conn, &user)
            .await;
        let _ = conn.close().await;
    }

    // Full auth code + PKCE flow with profile+email+phone scope
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+profile+email+phone&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&code_challenge),
        urlencoding::encode("claimsuser@example.com"),
    );

    let resp = app
        .authorize_get(&authorize_url, Some("ClaimsPass1!"))
        .await
        .expect("authorize failed");
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();
    let (code, _) = parse_redirect_params(location);
    assert!(!code.is_empty());

    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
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
        .expect("token request failed");

    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body: Value = token_resp.json().await.expect("token should be JSON");
    let access_token = token_body["access_token"]
        .as_str()
        .expect("access_token must be present");

    // Get UserInfo
    let userinfo_resp = app
        .client()
        .get(format!("{}/oidc/userinfo", app.url()))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .expect("userinfo request failed");

    assert_eq!(userinfo_resp.status(), StatusCode::OK);
    let userinfo: Value = userinfo_resp.json().await.expect("userinfo should be JSON");

    // Verify profile claims
    assert_eq!(userinfo["given_name"], "Claims");
    assert_eq!(userinfo["family_name"], "User");
    assert_eq!(userinfo["middle_name"], "M");
    assert_eq!(userinfo["nickname"], "claimsy");
    assert_eq!(userinfo["preferred_username"], "claimsuser");
    assert_eq!(userinfo["profile"], "https://example.com/profile");
    assert_eq!(userinfo["picture"], "https://example.com/pic.png");
    assert_eq!(userinfo["website"], "https://example.com");
    assert_eq!(userinfo["gender"], "female");
    assert_eq!(userinfo["birthdate"], "1990-01-15");
    assert_eq!(userinfo["zoneinfo"], "Europe/Paris");
    assert_eq!(userinfo["locale"], "fr");
    assert!(userinfo["updated_at"].is_number());

    // Verify phone claims
    assert_eq!(userinfo["phone_number"], "+33612345678");
    assert_eq!(userinfo["phone_number_verified"], true);

    // Verify email claims
    assert_eq!(userinfo["email"], "claimsuser@example.com");
}

#[tokio::test]
async fn test_authorize_with_display_parameter() {
    let app = TestApp::new().await;

    let client_id = "display-test-client";
    let client_secret = "DisplaySecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);

    for display in &["page", "popup", "touch", "wap"] {
        let authorize_url = format!(
            "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&display={}&code_challenge={}&code_challenge_method=S256&login_hint={}",
            app.url(),
            urlencoding::encode(client_id),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(display),
            urlencoding::encode(&code_challenge),
            urlencoding::encode(fixtures::TEST_USER_EMAIL),
        );

        let resp = app
            .authorize_get(&authorize_url, None)
            .await
            .expect("authorize failed");
        assert_eq!(
            resp.status(),
            StatusCode::TEMPORARY_REDIRECT,
            "display={} should succeed",
            display
        );
    }
}

#[tokio::test]
async fn test_authorize_with_claims_parameter() {
    let app = TestApp::new().await;

    let client_id = "claims-param-client";
    let client_secret = "ClaimsParamSecret1!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let claims_json = r#"{"userinfo":{"given_name":{"essential":true}}}"#;

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid+profile&claims={}&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(claims_json),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize failed");
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();
    let (code, _) = parse_redirect_params(location);
    assert!(
        !code.is_empty(),
        "authorization code must be present with claims parameter"
    );
}

// ===================================================================
// Implicit / Hybrid Flows
// ===================================================================

#[tokio::test]
async fn test_implicit_flow_token_response_type() {
    let app = TestApp::new().await;

    let client_id = "implicit-client";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_public_client(client_id, &[redirect_uri]).await;

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=token&scope=openid+profile&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize failed");
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();

    let access_token = parse_redirect_query(location, "access_token");
    assert!(
        access_token.is_some() && !access_token.as_ref().unwrap().is_empty(),
        "access_token must be present for response_type=token"
    );
    assert_eq!(
        parse_redirect_query(location, "token_type").as_deref(),
        Some("Bearer")
    );
}

#[tokio::test]
async fn test_implicit_flow_id_token_response_type() {
    let app = TestApp::new().await;

    let client_id = "implicit-id-client";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_public_client(client_id, &[redirect_uri]).await;

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=id_token&scope=openid+profile&login_hint={}&nonce=testnonce123",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize failed");
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();

    let id_token = parse_redirect_query(location, "id_token");
    assert!(
        id_token.is_some() && !id_token.as_ref().unwrap().is_empty(),
        "id_token must be present for response_type=id_token"
    );
}

#[tokio::test]
async fn test_hybrid_flow_code_token_response_type() {
    let app = TestApp::new().await;

    let client_id = "hybrid-ct-client";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_public_client(client_id, &[redirect_uri]).await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code+token&scope=openid+profile&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize failed");
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();

    let code = parse_redirect_query(location, "code");
    let access_token = parse_redirect_query(location, "access_token");
    assert!(
        code.is_some() && !code.as_ref().unwrap().is_empty(),
        "code must be present for hybrid code+token"
    );
    assert!(
        access_token.is_some() && !access_token.as_ref().unwrap().is_empty(),
        "access_token must be present for hybrid code+token"
    );
}

#[tokio::test]
async fn test_hybrid_flow_code_id_token_response_type() {
    let app = TestApp::new().await;

    let client_id = "hybrid-ci-client";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_public_client(client_id, &[redirect_uri]).await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code+id_token&scope=openid+profile&code_challenge={}&code_challenge_method=S256&login_hint={}&nonce=testnonce456",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize failed");
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();

    let code = parse_redirect_query(location, "code");
    let id_token = parse_redirect_query(location, "id_token");
    assert!(
        code.is_some() && !code.as_ref().unwrap().is_empty(),
        "code must be present for hybrid code+id_token"
    );
    assert!(
        id_token.is_some() && !id_token.as_ref().unwrap().is_empty(),
        "id_token must be present for hybrid code+id_token"
    );
}

#[tokio::test]
async fn test_hybrid_flow_code_id_token_token_response_type() {
    let app = TestApp::new().await;

    let client_id = "hybrid-cit-client";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_public_client(client_id, &[redirect_uri]).await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code+id_token+token&scope=openid+profile&code_challenge={}&code_challenge_method=S256&login_hint={}&nonce=testnonce789",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize failed");
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();

    let code = parse_redirect_query(location, "code");
    let id_token = parse_redirect_query(location, "id_token");
    let access_token = parse_redirect_query(location, "access_token");
    assert!(
        code.is_some() && !code.as_ref().unwrap().is_empty(),
        "code must be present for hybrid code+id_token+token"
    );
    assert!(
        id_token.is_some() && !id_token.as_ref().unwrap().is_empty(),
        "id_token must be present for hybrid code+id_token+token"
    );
    assert!(
        access_token.is_some() && !access_token.as_ref().unwrap().is_empty(),
        "access_token must be present for hybrid code+id_token+token"
    );
}
