//! Integration tests for OAuth 2.0 Mutual-TLS Client Authentication and
//! Certificate-Bound Access Tokens (RFC 8705) in WASI-first reverse-proxy mode.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oidc_core::models::{Client, ClientType};
use oidc_oidc::tokens::mtls::{MtlsConfig, compute_x5t_s256};
use oidc_repository::repositories::client_repo::ClientRepo;
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::helpers::app::TestApp;

fn make_cert(cn: &str, dns_san: Option<&str>) -> (Vec<u8>, String) {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, cn);
    if let Some(dns) = dns_san {
        params
            .subject_alt_names
            .push(SanType::DnsName(dns.try_into().expect("valid dns")));
    }
    let kp = KeyPair::generate().expect("keypair");
    let cert = params.self_signed(&kp).expect("self-signed cert");
    let der = cert.der().to_vec();
    let rfc9440 = format!(":{}:", STANDARD.encode(&der));
    (der, rfc9440)
}

fn decode_jwt_payload(token: &str) -> Value {
    let seg = token.split('.').nth(1).expect("jwt payload segment");
    let bytes = URL_SAFE_NO_PAD.decode(seg).expect("base64url decode");
    serde_json::from_slice(&bytes).expect("json payload")
}

fn base_mtls_client(realm_id: Uuid, client_id: &str, auth_method: &str) -> Client {
    Client {
        id: Uuid::now_v7(),
        realm_id,
        client_id: client_id.into(),
        client_type: ClientType::Confidential,
        client_secret_hash: None,
        name: format!("mTLS {client_id}"),
        redirect_uris: vec!["https://mtls-client.example.com/callback".into()],
        allowed_scopes: vec!["openid".into(), "profile".into(), "email".into()],
        allowed_grant_types: vec!["client_credentials".into(), "authorization_code".into()],
        pkce_required: true,
        enabled: true,
        deleted_at: None,
        token_endpoint_auth_method: auth_method.into(),
        jwks_uri: None,
        jwks: None,
        request_uris: vec![],
        client_secret_encrypted: None,
        frontchannel_logout_uri: None,
        frontchannel_logout_session_required: false,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        post_logout_redirect_uris: vec![],
        subject_type: "public".into(),
        sector_identifier_uri: None,
        response_modes: vec!["query".into()],
        id_token_encrypted_response_alg: None,
        id_token_encrypted_response_enc: None,
        id_token_encryption_key_encrypted: None,
        id_token_encryption_key_pem: None,
        request_object_encryption_alg: None,
        request_object_encryption_enc: None,
        request_object_encryption_key_encrypted: None,
        request_object_encryption_key_pem: None,
        tls_client_auth_subject_dn: None,
        tls_client_auth_san_dns: None,
        tls_client_auth_san_uri: None,
        tls_client_auth_san_ip: None,
        tls_client_auth_san_email: None,
        tls_client_certificate_bound_access_tokens: true,
    }
}

#[tokio::test]
async fn test_discovery_advertises_mtls_and_aliases() {
    let app = TestApp::new_with_mtls(MtlsConfig {
        trust_proxy_cert_header: true,
        cert_header_name: "client-cert".into(),
        verify_header_name: Some("x-ssl-client-verify".into()),
        mtls_base_url: Some("https://mtls.auth.example.com".into()),
    })
    .await;

    let resp = app
        .client()
        .get(format!("{}/.well-known/openid-configuration", app.url()))
        .send()
        .await
        .expect("discovery failed");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("json");

    let methods = body["token_endpoint_auth_methods_supported"]
        .as_array()
        .expect("auth methods");
    assert!(methods.contains(&json!("tls_client_auth")));
    assert!(methods.contains(&json!("self_signed_tls_client_auth")));
    assert_eq!(body["tls_client_certificate_bound_access_tokens"], true);
    assert_eq!(
        body["mtls_endpoint_aliases"]["token_endpoint"],
        "https://mtls.auth.example.com/oidc/token"
    );
}

#[tokio::test]
async fn test_tls_client_auth_and_certificate_bound_tokens_end_to_end() {
    let app = TestApp::new_with_mtls(MtlsConfig {
        trust_proxy_cert_header: true,
        cert_header_name: "client-cert".into(),
        verify_header_name: Some("x-ssl-client-verify".into()),
        mtls_base_url: None,
    })
    .await;

    let (der, rfc9440) = make_cert("billing-svc", Some("billing.internal"));
    let expected_x5t = compute_x5t_s256(&der);

    let mut client = base_mtls_client(app.master_realm_id(), "mtls-pki-client", "tls_client_auth");
    client.tls_client_auth_san_dns = Some("billing.internal".into());
    {
        let mut conn = app.db_conn().await;
        ClientRepo
            .create(&mut conn, &client)
            .await
            .expect("seed mtls client");
    }

    // 1. Missing verify header -> rejected
    let unverified = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("client-cert", &rfc9440)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "mtls-pki-client"),
        ])
        .send()
        .await
        .expect("token req");
    assert_eq!(unverified.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid cert + SUCCESS verify header -> issues certificate-bound Bearer token
    let ok = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("client-cert", &rfc9440)
        .header("x-ssl-client-verify", "SUCCESS")
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "mtls-pki-client"),
        ])
        .send()
        .await
        .expect("token req");
    assert_eq!(ok.status(), StatusCode::OK);
    let token_body: Value = ok.json().await.expect("token json");
    assert_eq!(token_body["token_type"], "Bearer");
    let access_token = token_body["access_token"].as_str().expect("access_token");
    let payload = decode_jwt_payload(access_token);
    assert_eq!(payload["cnf"]["x5t#S256"], expected_x5t);

    // 3. Introspection authenticated with the same mTLS cert returns active + Bearer + cnf.x5t#S256
    let introspect = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("client-cert", &rfc9440)
        .header("x-ssl-client-verify", "SUCCESS")
        .form(&[("token", access_token), ("client_id", "mtls-pki-client")])
        .send()
        .await
        .expect("introspect req");
    assert_eq!(introspect.status(), StatusCode::OK);
    let introspect_body: Value = introspect.json().await.expect("introspect json");
    assert_eq!(introspect_body["active"], true);
    assert_eq!(introspect_body["token_type"], "Bearer");
    assert_eq!(introspect_body["cnf"]["x5t#S256"], expected_x5t);
}

#[tokio::test]
async fn test_self_signed_tls_client_auth_and_fail_closed_proxy_header() {
    let (der, rfc9440) = make_cert("self-signed-svc", None);
    let expected_x5t = compute_x5t_s256(&der);

    // Fail-closed: default TestApp has trust_proxy_cert_header = false
    let untrusted_app = TestApp::new().await;
    let mut client = base_mtls_client(
        untrusted_app.master_realm_id(),
        "mtls-self-signed",
        "self_signed_tls_client_auth",
    );
    client.jwks = Some(json!({
        "keys": [{ "kty": "EC", "x5c": [STANDARD.encode(&der)] }]
    }));
    {
        let mut conn = untrusted_app.db_conn().await;
        ClientRepo
            .create(&mut conn, &client)
            .await
            .expect("seed self-signed client");
    }

    let spoofed = untrusted_app
        .client()
        .post(format!("{}/oidc/token", untrusted_app.url()))
        .header("client-cert", &rfc9440)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "mtls-self-signed"),
        ])
        .send()
        .await
        .expect("spoofed token req");
    assert_eq!(spoofed.status(), StatusCode::UNAUTHORIZED);

    // Trusted proxy mode: succeeds without requiring verify header
    let trusted_app = TestApp::new_with_mtls(MtlsConfig {
        trust_proxy_cert_header: true,
        cert_header_name: "client-cert".into(),
        verify_header_name: Some("x-ssl-client-verify".into()),
        mtls_base_url: None,
    })
    .await;
    client.id = Uuid::now_v7();
    client.realm_id = trusted_app.master_realm_id();
    {
        let mut conn = trusted_app.db_conn().await;
        ClientRepo
            .create(&mut conn, &client)
            .await
            .expect("seed self-signed client");
    }

    let ok = trusted_app
        .client()
        .post(format!("{}/oidc/token", trusted_app.url()))
        .header("client-cert", &rfc9440)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "mtls-self-signed"),
        ])
        .send()
        .await
        .expect("trusted token req");
    assert_eq!(ok.status(), StatusCode::OK);
    let body: Value = ok.json().await.expect("json");
    let claims = decode_jwt_payload(body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["x5t#S256"], expected_x5t);
}

#[tokio::test]
async fn test_self_signed_tls_client_auth_resolves_remote_jwks_uri() {
    let (der, rfc9440) = make_cert("remote-jwks-svc", None);
    let expected_x5t = compute_x5t_s256(&der);

    // Serve the client's JWKS from a local HTTP endpoint
    let jwks_doc = json!({
        "keys": [{ "kty": "EC", "x5c": [STANDARD.encode(&der)] }]
    });
    let jwks_router = axum::Router::new().route(
        "/jwks.json",
        axum::routing::get({
            let doc = jwks_doc.clone();
            move || {
                let doc = doc.clone();
                async move { axum::Json(doc) }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind jwks listener");
    let jwks_port = listener.local_addr().expect("jwks addr").port();
    let jwks_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, jwks_router).await;
    });

    let app = TestApp::new_with_mtls(MtlsConfig {
        trust_proxy_cert_header: true,
        cert_header_name: "client-cert".into(),
        verify_header_name: None,
        mtls_base_url: None,
    })
    .await;

    let mut client = base_mtls_client(
        app.master_realm_id(),
        "mtls-remote-jwks-client",
        "self_signed_tls_client_auth",
    );
    client.jwks = None;
    client.jwks_uri = Some(format!("http://127.0.0.1:{jwks_port}/jwks.json"));
    {
        let mut conn = app.db_conn().await;
        ClientRepo
            .create(&mut conn, &client)
            .await
            .expect("seed remote jwks client");
    }

    let resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("client-cert", &rfc9440)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "mtls-remote-jwks-client"),
        ])
        .send()
        .await
        .expect("token req");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("json");
    let claims = decode_jwt_payload(body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["x5t#S256"], expected_x5t);

    jwks_handle.abort();
}
