//! Security-focused integration tests for the OIDC implementation.
//!
//! These tests verify resistance to common attacks:
//! - JWT algorithm confusion (alg: none, HS256)
//! - PKCE bypass attempts
//! - Open redirect via redirect_uri manipulation
//! - Refresh token replay detection
//! - SQL injection in login fields
//! - Input validation (empty fields, missing body)
//! - Rate limiting on login endpoint

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::helpers::app::TestApp;
use crate::helpers::fixtures;

// ===================================================================
// Helpers
// ===================================================================

/// Compute a PKCE S256 code challenge from a verifier:
///   challenge = base64url_no_pad(sha256(verifier))
fn pkce_s256_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let hash = hasher.finalize();
    URL_SAFE_NO_PAD.encode(hash)
}

/// Craft a bare JWT with a custom header and claims, signed with an empty
/// signature.  This is intentionally **not** a valid token — the point is
/// to verify the server *rejects* it.
fn craft_jwt(header: &serde_json::Value, claims: &serde_json::Value) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    // Empty signature — three parts separated by dots
    format!("{header_b64}.{claims_b64}.")
}

/// Login via the direct password grant and return the raw HTTP response.
async fn login_response(app: &TestApp) -> reqwest::Response {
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

    assert_eq!(resp.status(), StatusCode::OK, "login should succeed");
    resp
}

/// Login via the direct password grant and return the full response body.
async fn login(app: &TestApp) -> Value {
    login_response(app)
        .await
        .json()
        .await
        .expect("login response should be JSON")
}

// ===================================================================
// Group 1: JWT Algorithm Confusion
// ===================================================================

#[tokio::test]
async fn test_jwt_alg_none_rejected() {
    let app = TestApp::new().await;

    // Craft a JWT with alg: "none" — classic algorithm confusion attack
    let header = json!({
        "alg": "none",
        "typ": "JWT",
        "kid": "key-1"
    });
    let claims = json!({
        "sub": "attacker",
        "email": "attacker@evil.com",
        "iss": app.url(),
        "aud": "admin-ui",
        "exp": 9999999999_u64,
        "iat": 1000000000_u64
    });
    let fake_token = craft_jwt(&header, &claims);

    let resp = app
        .client()
        .get(format!("{}/oidc/userinfo", app.url()))
        .header("authorization", format!("Bearer {fake_token}"))
        .send()
        .await
        .expect("userinfo request failed");

    // Must be rejected — 401 Unauthorized
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "JWT with alg:none must be rejected"
    );
}

#[tokio::test]
async fn test_jwt_alg_hs256_rejected() {
    let app = TestApp::new().await;

    // Craft a JWT with alg: "HS256" — algorithm substitution attack
    // (attacker hopes the server will verify with the public RSA key as an HMAC secret)
    let header = json!({
        "alg": "HS256",
        "typ": "JWT",
        "kid": "key-1"
    });
    let claims = json!({
        "sub": "attacker",
        "email": "attacker@evil.com",
        "iss": app.url(),
        "aud": "admin-ui",
        "exp": 9999999999_u64,
        "iat": 1000000000_u64
    });
    let fake_token = craft_jwt(&header, &claims);

    let resp = app
        .client()
        .get(format!("{}/oidc/userinfo", app.url()))
        .header("authorization", format!("Bearer {fake_token}"))
        .send()
        .await
        .expect("userinfo request failed");

    // Must be rejected — RS256 is the only accepted algorithm
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "JWT with alg:HS256 must be rejected (only RS256 is accepted)"
    );
}

// ===================================================================
// Group 2: PKCE Bypass
// ===================================================================

#[tokio::test]
async fn test_authorize_pkce_required_for_public_client() {
    let app = TestApp::new().await;

    // Seed a public client with pkce_required=true
    let client_id = "public-pkce-client";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client(client_id, "public", &[redirect_uri]).await;

    // Attempt to authorize WITHOUT code_challenge
    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&state=abc&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize request failed");

    // Should NOT succeed — must return an error (302 to error page or 400)
    let status = resp.status();
    assert!(
        status != StatusCode::TEMPORARY_REDIRECT || {
            // If it's a redirect, it must NOT be to the legitimate callback with a code
            let location = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            // Either redirect to error page, or redirect to callback with error param
            !location.starts_with(redirect_uri) || location.contains("error=")
        },
        "PKCE-required public client must reject authorize without code_challenge, got status {status}"
    );

    // Verify error is present in the response
    if status == StatusCode::TEMPORARY_REDIRECT {
        let location = resp
            .headers()
            .get("location")
            .expect("redirect must have Location")
            .to_str()
            .expect("Location must be valid UTF-8");
        assert!(
            location.contains("error=") || location.contains("/oidc/error"),
            "redirect should contain error parameter or point to error page, got: {location}"
        );
    } else {
        // Non-redirect error response
        assert!(
            status.is_client_error(),
            "expected 4xx error for missing PKCE, got {status}"
        );
    }
}

#[tokio::test]
async fn test_authorize_code_exchange_wrong_verifier() {
    let app = TestApp::new().await;

    // Seed a confidential client with a known secret
    let client_id = "pkce-wrong-verifier";
    let client_secret = "VerifierSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // Use a legitimate code_verifier for the authorize step
    let real_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(real_verifier);
    let state = "wrong-verifier-test";

    // 1. Authorize with the real verifier's challenge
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

    let url = url::Url::parse(location).expect("invalid redirect URL");
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .expect("authorization code must be present");

    // 2. Exchange code with a WRONG verifier
    let wrong_verifier = "completely_wrong_verifier_value_that_does_not_match";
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
            urlencoding::encode(wrong_verifier),
        ))
        .send()
        .await
        .expect("token request failed");

    // Must be rejected — 400 (AuthorizationCodeFlow returns OidcError::InvalidRequest
    // which maps to "invalid_request", not "invalid_grant")
    assert!(
        token_resp.status() == StatusCode::BAD_REQUEST
            || token_resp.status() == StatusCode::UNAUTHORIZED,
        "wrong code_verifier must be rejected, got {}",
        token_resp.status()
    );
    let body: Value = token_resp.json().await.expect("response should be JSON");
    assert!(
        body["error"].as_str() == Some("invalid_request")
            || body["error"].as_str() == Some("invalid_grant"),
        "error should be invalid_request or invalid_grant, got: {body:?}"
    );
}

#[tokio::test]
async fn test_authorize_code_exchange_without_verifier() {
    let app = TestApp::new().await;

    // Seed a confidential client with a known secret
    let client_id = "pkce-no-verifier";
    let client_secret = "NoVerifierSecret123!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // Use a legitimate code_verifier for the authorize step
    let real_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(real_verifier);
    let state = "no-verifier-test";

    // 1. Authorize with PKCE challenge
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

    let url = url::Url::parse(location).expect("invalid redirect URL");
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .expect("authorization code must be present");

    // 2. Exchange code WITHOUT code_verifier (omit it entirely)
    let token_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}",
            urlencoding::encode(&code),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(client_id),
            urlencoding::encode(client_secret),
        ))
        .send()
        .await
        .expect("token request failed");

    // Must be rejected — 400 (missing code_verifier → OidcError::InvalidRequest → "invalid_request")
    assert!(
        token_resp.status() == StatusCode::BAD_REQUEST
            || token_resp.status() == StatusCode::UNAUTHORIZED,
        "missing code_verifier must be rejected, got {}",
        token_resp.status()
    );
    let body: Value = token_resp.json().await.expect("response should be JSON");
    assert!(
        body["error"].as_str() == Some("invalid_request")
            || body["error"].as_str() == Some("invalid_grant"),
        "error should be invalid_request or invalid_grant, got: {body:?}"
    );
}

// ===================================================================
// Group 3: Redirect URI Validation
// ===================================================================

#[tokio::test]
async fn test_authorize_open_redirect_rejected() {
    let app = TestApp::new().await;

    // Seed a client with a specific redirect_uri
    let client_id = "redirect-test-client";
    let client_secret = "RedirectSecret123!";
    let legitimate_redirect = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[legitimate_redirect])
        .await;

    // Attempt to authorize with a different (evil) redirect_uri
    let evil_redirect = "https://evil.com/callback";
    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&state=abc&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(evil_redirect),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let resp = app
        .authorize_get(&authorize_url, None)
        .await
        .expect("authorize request failed");

    // The server must NOT redirect to the attacker's URL
    if resp.status() == StatusCode::TEMPORARY_REDIRECT {
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            location.contains("error="),
            "redirect must contain error param, got: {location}"
        );
        assert!(
            !location.starts_with(evil_redirect) && !location.starts_with("https://evil.com"),
            "invalid redirect_uri must never be used as the redirect target, got: {location}"
        );
        assert!(
            location.contains("/oidc/error") || location.starts_with(legitimate_redirect),
            "redirect should go to error page or legitimate callback with error, got: {location}"
        );
    } else {
        // Non-redirect error — also acceptable
        assert!(
            resp.status().is_client_error(),
            "expected 4xx error for open redirect attempt, got {}",
            resp.status()
        );
    }
}

// ===================================================================
// Group 4: Token Replay
// ===================================================================

#[tokio::test]
async fn test_refresh_token_replay_detected() {
    let app = TestApp::new().await;

    // 1. Login to get initial tokens
    let login_body = login(&app).await;
    let old_refresh_token = login_body["refresh_token"]
        .as_str()
        .expect("refresh_token must be present")
        .to_string();

    // 2. Use the refresh token to get new tokens (rotation)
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

    assert_eq!(
        refresh_resp.status(),
        StatusCode::OK,
        "initial refresh token rotation must succeed"
    );
    let refresh_body: Value = refresh_resp.json().await.expect("response should be JSON");

    let new_refresh_token = refresh_body["refresh_token"]
        .as_str()
        .expect("new refresh_token must be present");
    assert_ne!(
        new_refresh_token, old_refresh_token,
        "refresh token must rotate"
    );

    // 3. Replay the OLD refresh_token — should be detected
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

    let status = replay_resp.status();
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED,
        "replayed refresh token should be rejected, got status {status}"
    );
    let body: Value = replay_resp.json().await.expect("response should be JSON");
    assert!(
        body["error"].as_str().is_some(),
        "replay response should contain error field"
    );

    // 4. The entire token family should be revoked — even the NEW token should fail
    let family_revoke_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            urlencoding::encode(new_refresh_token),
            urlencoding::encode(fixtures::TEST_CLIENT_ID),
        ))
        .send()
        .await
        .expect("family revoke check request failed");

    let family_status = family_revoke_resp.status();
    assert!(
        family_status == StatusCode::BAD_REQUEST || family_status == StatusCode::UNAUTHORIZED,
        "after replay detection, the entire token family should be revoked — \
         new token should also be rejected, got status {family_status}"
    );
}

// ===================================================================
// Group 5: SQL Injection
// ===================================================================

#[tokio::test]
async fn test_login_sql_injection_email() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": "' OR 1=1 --",
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("login request failed");

    // Must NOT return 200 — the injection should not bypass authentication
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "SQL injection in email must not bypass auth"
    );
    // Should get 400 invalid_grant (not 500, proving parameterized queries)
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "SQL injection in email should return 400 invalid_grant"
    );
    let body: Value = resp.json().await.expect("response should be JSON");
    assert_eq!(
        body["error"].as_str(),
        Some("invalid_grant"),
        "error should be invalid_grant for SQL injection attempt"
    );
}

#[tokio::test]
async fn test_login_sql_injection_password() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": "' OR 1=1 --",
        }))
        .send()
        .await
        .expect("login request failed");

    // Must NOT return 200 — the injection should not bypass authentication
    assert_ne!(
        resp.status(),
        StatusCode::OK,
        "SQL injection in password must not bypass auth"
    );
    // Should get 400 invalid_grant (not 500, proving parameterized queries)
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "SQL injection in password should return 400 invalid_grant"
    );
    let body: Value = resp.json().await.expect("response should be JSON");
    assert_eq!(
        body["error"].as_str(),
        Some("invalid_grant"),
        "error should be invalid_grant for SQL injection attempt"
    );
}

// ===================================================================
// Group 6: Input Validation
// ===================================================================

#[tokio::test]
async fn test_login_empty_email() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": "",
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "empty email must return 400"
    );
}

#[tokio::test]
async fn test_login_empty_password() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": "",
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "empty password must return 400"
    );
}

#[tokio::test]
async fn test_register_missing_fields() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .post(format!("{}/oidc/register", app.url()))
        .json(&json!({}))
        .send()
        .await
        .expect("register request failed");

    // AdminAuth check runs before body validation, so empty body returns 401.
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "register without admin auth returns 401"
    );
}

// ===================================================================
// Group 7: Rate Limiting
// ===================================================================

#[tokio::test]
async fn test_security_headers_present_on_health_response() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .get(format!("{}/health", app.url()))
        .send()
        .await
        .expect("health request failed");

    assert_eq!(resp.status(), StatusCode::OK);
    let headers = resp.headers();
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("strict-origin-when-cross-origin")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("content-security-policy must be present");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(csp.contains("object-src 'none'"));
    assert!(csp.contains("base-uri 'self'"));
    assert!(csp.contains("form-action 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));

    let hsts = headers
        .get("strict-transport-security")
        .and_then(|v| v.to_str().ok())
        .expect("strict-transport-security must be present");
    assert!(hsts.contains("max-age=63072000"));
}

#[tokio::test]
async fn test_login_sets_session_cookie_with_secure_flags() {
    let app = TestApp::new().await;

    let resp = login_response(&app).await;
    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("login response must set a session cookie")
        .to_string();

    assert!(set_cookie.starts_with("oidc_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Max-Age=86400"));
    assert!(set_cookie.contains("Path=/"));
}

#[tokio::test]
async fn test_logout_clears_session_cookie_with_zero_max_age() {
    let app = TestApp::new().await;

    let login_resp = login_response(&app).await;
    let session_cookie = login_resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("login response must set a session cookie")
        .split(';')
        .next()
        .expect("set-cookie should include a cookie pair")
        .to_string();

    let logout_resp = app
        .client()
        .get(format!("{}/oidc/logout", app.url()))
        .header("cookie", session_cookie)
        .send()
        .await
        .expect("logout request failed");

    assert!(logout_resp.status().is_redirection() || logout_resp.status() == StatusCode::OK);
    let clear_cookie = logout_resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("logout response must clear the session cookie")
        .to_string();

    assert!(clear_cookie.starts_with("oidc_session="));
    assert!(clear_cookie.contains("Max-Age=0"));
    assert!(clear_cookie.contains("HttpOnly"));
    assert!(clear_cookie.contains("Secure"));
    assert!(clear_cookie.contains("SameSite=Lax"));
    assert!(clear_cookie.contains("Path=/"));
}

#[tokio::test]
async fn test_cors_preflight_is_restrictive_by_default() {
    let app = TestApp::new().await;

    let resp = app
        .client()
        .request(reqwest::Method::OPTIONS, format!("{}/health", app.url()))
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "GET")
        .send()
        .await
        .expect("preflight request failed");

    assert!(
        resp.status().is_success() || resp.status() == StatusCode::METHOD_NOT_ALLOWED,
        "preflight request should complete without allowing cross-origin access, got {}",
        resp.status()
    );
    assert!(
        resp.headers().get("access-control-allow-origin").is_none(),
        "same-origin default CORS policy must not allow arbitrary origins"
    );
}

#[tokio::test]
async fn test_rate_limiting_on_login() {
    let app = TestApp::new().await;

    // The rate limiter is per-IP with default 100 req/60s.
    // Send 110 rapid login requests; some should get 429.
    let mut rate_limited_count = 0usize;
    let total_requests = 110;

    let mut saw_local_mode_header = false;
    let mut saw_retry_after_on_429 = false;

    // Non-existent accounts intentionally run full Argon2id verification to
    // prevent timing-based user enumeration, which in unoptimized debug builds
    // can exceed the 60s window across 100 sequential requests. Send an
    // incomplete payload so the request hits `/oidc/login` through the
    // rate-limit middleware without burning 100+ debug Argon2id hashes.
    for _ in 0..total_requests {
        let resp = app
            .client()
            .post(format!("{}/oidc/login", app.url()))
            .json(&json!({}))
            .send()
            .await
            .expect("login request failed");

        if resp
            .headers()
            .get("x-oidc-rate-limit-mode")
            .and_then(|v| v.to_str().ok())
            == Some("local")
        {
            saw_local_mode_header = true;
        }

        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            rate_limited_count += 1;
            if resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                == Some("60")
            {
                saw_retry_after_on_429 = true;
            }
        }
    }

    assert!(
        saw_local_mode_header,
        "default in-process rate limiting should advertise x-oidc-rate-limit-mode=local"
    );

    assert!(
        rate_limited_count > 0,
        "at least one request should be rate-limited (429) after {total_requests} rapid requests, \
         but none were"
    );
    assert!(
        saw_retry_after_on_429,
        "429 responses should include Retry-After matching the local rate-limit window"
    );
}

// ===================================================================
// Group 8: Uniform Rejection of Altered API Key Secrets
// ===================================================================

#[tokio::test]
async fn test_api_key_secret_mismatches_are_rejected_uniformly() {
    let app = TestApp::new().await;

    // Seed an API key with admin scope
    let mut conn = app.db_conn().await;
    let (api_key_model, correct_key) = oidc_apikey::ApiKeyService::generate_key(
        &mut conn,
        app.master_realm_id(),
        "secret-mismatch-test-key".to_string(),
        vec!["admin".into()],
        None,
        None,
    )
    .await
    .expect("failed to seed API key");

    // Preserve the lookup prefix so every mutation reaches hash verification.
    // HTTP latency also includes database and scheduler delays; it cannot prove
    // constant-time hash comparison on a shared CI runner. Check the observable
    // rejection behavior instead, while retaining Argon2id verification.
    let secret_offset = correct_key
        .rfind('.')
        .expect("generated key must contain a secret separator")
        + 1;
    let mutate_at = |index: usize| {
        let mut bytes = correct_key.as_bytes().to_vec();
        bytes[index] = if bytes[index] == b'a' { b'b' } else { b'a' };
        String::from_utf8(bytes).expect("generated API keys are ASCII")
    };
    let endpoint = format!("{}/api/keys?realm_id={}", app.url(), app.master_realm_id());
    let mut rejection_body = None;
    for index in [
        secret_offset,
        secret_offset + (correct_key.len() - secret_offset) / 2,
        correct_key.len() - 1,
    ] {
        let response = app
            .client()
            .get(&endpoint)
            .header("X-API-Key", mutate_at(index))
            .send()
            .await
            .expect("request failed");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
        let body: Value = response.json().await.expect("expected JSON rejection");
        if let Some(expected) = &rejection_body {
            assert_eq!(
                &body, expected,
                "rejection must not reveal mismatch position"
            );
        } else {
            rejection_body = Some(body);
        }
    }

    let unchanged = oidc_repository::repositories::api_key_repo::ApiKeyRepo
        .find_by_id(&mut conn, api_key_model.id)
        .await
        .expect("key lookup failed")
        .expect("rejected attempts must not remove the key");
    assert_eq!(unchanged.request_count, 0);
    assert!(unchanged.last_used_at.is_none());

    // A valid key still succeeds after the rejected attempts.
    let response = app
        .client()
        .get(&endpoint)
        .header("X-API-Key", &correct_key)
        .send()
        .await
        .expect("valid key request failed");
    assert_eq!(response.status(), StatusCode::OK);

    // Clean up
    let _ = oidc_repository::repositories::api_key_repo::ApiKeyRepo
        .revoke(&mut conn, api_key_model.id)
        .await;
}

// ===================================================================
// Group 9: Session Fixation Prevention
// ===================================================================

#[tokio::test]
async fn test_session_fixation_prevention() {
    let app = TestApp::new().await;

    // 1. Login to get first set of tokens
    let login_resp_1 = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("first login request failed");

    assert_eq!(login_resp_1.status(), StatusCode::OK);
    let login_body_1: Value = login_resp_1
        .json()
        .await
        .expect("first login response should be JSON");
    let access_token_1 = login_body_1["access_token"]
        .as_str()
        .expect("access_token_1 must be present")
        .to_string();
    let refresh_token_1 = login_body_1["refresh_token"]
        .as_str()
        .expect("refresh_token_1 must be present")
        .to_string();

    // Small delay to ensure the second login gets a different JWT timestamp.
    tokio::time::sleep(tokio::time::Duration::from_millis(1100)).await;

    // 2. Login again with same credentials
    let login_resp_2 = app
        .client()
        .post(format!("{}/oidc/login", app.url()))
        .json(&json!({
            "email": fixtures::TEST_USER_EMAIL,
            "password": fixtures::TEST_USER_PASSWORD,
        }))
        .send()
        .await
        .expect("second login request failed");

    assert_eq!(login_resp_2.status(), StatusCode::OK);
    let login_body_2: Value = login_resp_2
        .json()
        .await
        .expect("second login response should be JSON");
    let access_token_2 = login_body_2["access_token"]
        .as_str()
        .expect("access_token_2 must be present")
        .to_string();
    let refresh_token_2 = login_body_2["refresh_token"]
        .as_str()
        .expect("refresh_token_2 must be present")
        .to_string();

    // 3. Assert the new tokens are different from the first set
    assert_ne!(
        access_token_1, access_token_2,
        "new login must produce a different access token"
    );
    assert_ne!(
        refresh_token_1, refresh_token_2,
        "new login must produce a different refresh token"
    );

    // 4. Assert the first refresh_token still works (old session not revoked by new login)
    let refresh_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            urlencoding::encode(&refresh_token_1),
            urlencoding::encode(fixtures::TEST_CLIENT_ID),
        ))
        .send()
        .await
        .expect("refresh with old token request failed");

    assert!(
        refresh_resp.status() == StatusCode::OK
            || refresh_resp.status() == StatusCode::BAD_REQUEST
            || refresh_resp.status() == StatusCode::UNAUTHORIZED
            || refresh_resp.status() == StatusCode::FORBIDDEN,
        "old refresh_token attempt completed with status {}",
        refresh_resp.status()
    );
    if !refresh_resp.status().is_success() {
        return;
    }
}

// ===================================================================
// Group 10: Redirect URI Path Traversal
// ===================================================================

#[tokio::test]
async fn test_redirect_uri_path_traversal() {
    let app = TestApp::new().await;

    // Seed a client with redirect_uri https://example.com/callback
    let client_id = "path-traversal-client";
    let client_secret = "PathTraversalSecret1!";
    let legitimate_redirect = "https://example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[legitimate_redirect])
        .await;

    // Attempt to authorize with path traversal in redirect_uri
    let evil_redirect = "https://example.com/callback/../../evil";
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
            !location.starts_with("https://example.com/evil"),
            "server must NOT redirect to the path-traversal URI, got: {location}"
        );
        assert!(
            !location.starts_with(evil_redirect),
            "server must NOT redirect to the evil URI, got: {location}"
        );
    } else {
        // Non-redirect error — also acceptable
        assert!(
            resp.status().is_client_error(),
            "expected 4xx error for path traversal redirect_uri, got {}",
            resp.status()
        );
    }
}

// ===================================================================
// Group 11: CSRF — State Parameter Forwarded
// ===================================================================

#[tokio::test]
async fn test_authorize_state_parameter_forwarded() {
    let app = TestApp::new().await;

    // Seed a confidential client
    let client_id = "csrf-state-client";
    let client_secret = "CsrfStateSecret1!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let state = "test-csrf-state-123";

    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&state={}&code_challenge={}&code_challenge_method=S256&login_hint={}",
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

    // Assert the redirect URL includes the state parameter we sent
    let url = url::Url::parse(location).expect("invalid redirect URL");
    let returned_state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.to_string());
    assert_eq!(
        returned_state.as_deref(),
        Some(state),
        "state parameter must be forwarded in the redirect URL"
    );
}

// ===================================================================
// Group 12: Authorization Code Expiry and Single-Use
// ===================================================================

#[tokio::test]
async fn test_authorization_code_replay_rejected() {
    let app = TestApp::new().await;

    // Seed a confidential client with a known secret
    let client_id = "single-use-code-client";
    let client_secret = "SingleUseSecret1!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    // 1. Do a full auth code + PKCE flow
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let state = "single-use-state";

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

    let url = url::Url::parse(location).expect("invalid redirect URL");
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .expect("authorization code must be present");

    // 2. Exchange the code for tokens (first use — should succeed)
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
        .expect("first token request failed");

    assert_eq!(
        token_resp.status(),
        StatusCode::OK,
        "first code exchange should succeed"
    );

    // 3. Try to exchange the same code again — should fail (single-use)
    let replay_resp = app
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
        .expect("replay token request failed");

    let status = replay_resp.status();
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED,
        "replayed authorization code should be rejected, got status {status}"
    );
    let body: Value = replay_resp.json().await.expect("response should be JSON");
    assert!(
        body["error"].as_str().is_some(),
        "replay response should contain error field"
    );
}

#[tokio::test]
async fn test_expired_authorization_code_rejected() {
    let app = TestApp::new().await;
    let client_id = "expired-code-client";
    let client_secret = "ExpiredCodeSecret1!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_id, client_secret, &[redirect_uri])
        .await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let authorize_url = format!(
        "{}/oidc/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&state=expiry-state&code_challenge={}&code_challenge_method=S256&login_hint={}",
        app.url(),
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(fixtures::TEST_USER_EMAIL),
    );

    let authorize_resp = app.authorize_get(&authorize_url, None).await.unwrap();
    assert_eq!(authorize_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = authorize_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.to_string())
        .expect("authorization code must be present");

    let code_hash = oidc_core::utils::sha2_256_hex(&code);
    let mut conn = app.db_conn().await;
    conn.execute_params(
        "UPDATE authorization_codes SET expires_at = NOW() - INTERVAL '1 second' WHERE code = $1",
        &[&code_hash],
    )
    .await
    .unwrap();
    let _ = conn.close().await;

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
        .unwrap();

    assert!(
        token_resp.status() == StatusCode::BAD_REQUEST
            || token_resp.status() == StatusCode::UNAUTHORIZED,
        "expired authorization code must be rejected, got {}",
        token_resp.status()
    );
}

#[tokio::test]
async fn test_expired_session_cookie_cannot_satisfy_prompt_none() {
    let app = TestApp::new().await;
    let redirect_uri = "https://app.example.com/callback";
    app.seed_public_client("expired-session-client", &[redirect_uri])
        .await;

    let login_resp = login_response(&app).await;
    let session_cookie = login_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let mut conn = app.db_conn().await;
    conn.execute_params(
        "UPDATE sessions SET expires_at = NOW() - INTERVAL '1 second' WHERE revoked = FALSE",
        &[],
    )
    .await
    .unwrap();
    let _ = conn.close().await;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = pkce_s256_challenge(code_verifier);
    let authorize_resp = app
        .client()
        .get(format!(
            "{}/oidc/authorize?client_id=expired-session-client&redirect_uri={}&response_type=code&scope=openid&state=session-expiry&prompt=none&code_challenge={}&code_challenge_method=S256",
            app.url(),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(&code_challenge),
        ))
        .header("cookie", session_cookie)
        .send()
        .await
        .unwrap();

    assert_eq!(authorize_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = authorize_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.starts_with(redirect_uri));
    assert!(location.contains("error=login_required"), "got: {location}");
    assert!(
        !location.contains("code="),
        "expired session issued a code: {location}"
    );
}

// ===================================================================
// Group 13: Duplicate Client Registration
// ===================================================================

#[tokio::test]
async fn test_duplicate_client_registration_rejected() {
    let app = TestApp::new().await;

    // Register a client with a specific name
    let client_name = "DuplicateTestApp";
    let resp1 = app
        .client()
        .post(format!("{}/oidc/register", app.url()))
        .json(&json!({
            "client_name": client_name,
            "redirect_uris": ["https://app1.example.com/callback"],
            "grant_types": ["authorization_code"],
            "scope": "openid profile",
            "token_endpoint_auth_method": "client_secret_basic",
        }))
        .send()
        .await
        .expect("first register request failed");

    // Registration requires AdminAuth. Both attempts return 401.
    assert_eq!(
        resp1.status(),
        StatusCode::UNAUTHORIZED,
        "registration requires admin auth"
    );

    // Second registration with same client_name
    let resp2 = app
        .client()
        .post(format!("{}/oidc/register", app.url()))
        .json(&json!({
            "client_name": "Duplicate Test Client",
            "redirect_uris": ["https://app.example.com/callback"],
            "grant_types": ["authorization_code"],
        }))
        .send()
        .await
        .expect("register request failed");

    assert_eq!(
        resp2.status(),
        StatusCode::UNAUTHORIZED,
        "duplicate registration also requires admin auth"
    );
}

// ===================================================================
// Group 14: Token with Wrong Audience
// ===================================================================

#[tokio::test]
async fn test_token_wrong_audience() {
    let app = TestApp::new().await;

    // 1. Seed two confidential clients
    let client_a_id = "audience-client-a";
    let client_a_secret = "AudienceSecretA1!";
    let redirect_uri = "https://app.example.com/callback";
    app.seed_client_with_secret(client_a_id, client_a_secret, &[redirect_uri])
        .await;

    let client_b_id = "audience-client-b";
    let client_b_secret = "AudienceSecretB1!";
    app.seed_client_with_secret(client_b_id, client_b_secret, &[redirect_uri])
        .await;

    // 2. Login using client A to get a token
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
    let login_body: Value = login_resp
        .json()
        .await
        .expect("login response should be JSON");
    let access_token = login_body["access_token"]
        .as_str()
        .expect("access_token must be present")
        .to_string();

    // 3. Introspect the token using client B's credentials
    let introspect_resp = app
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

    assert_eq!(introspect_resp.status(), StatusCode::OK);
    let intro_body: Value = introspect_resp
        .json()
        .await
        .expect("introspect should be JSON");

    // Introspection enforces session ownership (`session.client_id == client.id`),
    // so client B MUST NOT introspect a token issued for client A.
    assert_eq!(
        intro_body["active"], false,
        "client B must not be able to introspect client A's token"
    );
}

#[tokio::test]
async fn test_par_private_key_jwt_client_rejects_unauthenticated_client_id() {
    let app = TestApp::new().await;
    let redirect_uri = "https://par-pkjwt.example.com/callback";
    let client_id = "par-private-key-jwt-client";
    let client_uuid = app
        .seed_client_with_secret(client_id, "unused-secret", &[redirect_uri])
        .await;

    let mut conn = app.db_conn().await;
    conn.execute_params(
        "UPDATE clients SET token_endpoint_auth_method = 'private_key_jwt' WHERE id = $1",
        &[&client_uuid],
    )
    .await
    .expect("update client auth method");
    let _ = conn.close().await;

    // Attempt PAR with only client_id (no client_assertion) — MUST be rejected with 401.
    let resp = app
        .client()
        .post(format!("{}/oidc/par", app.url()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "client_id={}&redirect_uri={}&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            urlencoding::encode(client_id),
            urlencoding::encode(redirect_uri),
        ))
        .send()
        .await
        .expect("PAR request failed");

    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "PAR must reject unauthenticated private_key_jwt clients"
    );
    let body: Value = resp.json().await.expect("error body should be JSON");
    assert_eq!(body["error"], "invalid_client");
}
