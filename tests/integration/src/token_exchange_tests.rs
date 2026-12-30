//! Integration tests for RFC 8693 Token Exchange (`act` + RFC 8707 `run_id`/`org_id`
//! projection + RFC 8705 mTLS binding).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oidc_core::models::{Client, ClientType};
use oidc_core::traits::token_service::{AccessTokenExtraClaims, TokenService};
use oidc_oidc::tokens::jwt_service::AccessTokenClaims;
use oidc_oidc::tokens::mtls::{MtlsConfig, compute_x5t_s256};
use oidc_repository::repositories::client_repo::ClientRepo;
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use reqwest::StatusCode;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::helpers::app::TestApp;

const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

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

fn make_mtls_exchange_client(realm_id: Uuid, client_id: &str, san_dns: &str) -> Client {
    Client {
        id: Uuid::now_v7(),
        realm_id,
        client_id: client_id.into(),
        client_type: ClientType::Confidential,
        client_secret_hash: None,
        name: format!("Exchange {client_id}"),
        redirect_uris: vec!["https://broker.internal/callback".into()],
        allowed_scopes: vec![
            "openid".into(),
            "secrets:read".into(),
            "runs:execute".into(),
        ],
        allowed_grant_types: vec![
            "client_credentials".into(),
            "authorization_code".into(),
            TOKEN_EXCHANGE_GRANT.into(),
        ],
        pkce_required: true,
        enabled: true,
        deleted_at: None,
        token_endpoint_auth_method: "tls_client_auth".into(),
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
        tls_client_auth_san_dns: Some(san_dns.into()),
        tls_client_auth_san_uri: None,
        tls_client_auth_san_ip: None,
        tls_client_auth_san_email: None,
        tls_client_certificate_bound_access_tokens: true,
    }
}

#[tokio::test]
async fn test_token_exchange_mtls_projects_act_run_id_org_id_and_cnf() {
    let app = TestApp::new_with_mtls(MtlsConfig {
        trust_proxy_cert_header: true,
        cert_header_name: "client-cert".into(),
        verify_header_name: Some("x-ssl-client-verify".into()),
        mtls_base_url: None,
    })
    .await;

    let (broker_der, broker_rfc9440) = make_cert("wcp-broker", Some("broker.internal"));
    let expected_x5t = compute_x5t_s256(&broker_der);

    let broker_client =
        make_mtls_exchange_client(app.master_realm_id(), "wcp-broker", "broker.internal");
    let subject_secret = "wcp-subject-secret";
    seed_basic_client(
        &app,
        "wcp-subject",
        subject_secret,
        &["openid", "runs:execute"],
        &["client_credentials"],
    )
    .await;
    {
        let mut conn = app.db_conn().await;
        ClientRepo
            .create(&mut conn, &broker_client)
            .await
            .expect("seed mtls broker client");
    }

    // 1. Obtain a real subject_token via client_credentials
    let subj_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("wcp-subject", Some(subject_secret))
        .form(&[("grant_type", "client_credentials"), ("scope", "openid")])
        .send()
        .await
        .expect("subject token request");
    assert_eq!(subj_resp.status(), StatusCode::OK);
    let subject_token = subj_resp.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Obtain a real actor_token via mTLS client_credentials
    let actor_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("client-cert", &broker_rfc9440)
        .header("x-ssl-client-verify", "SUCCESS")
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "wcp-broker"),
            ("scope", "secrets:read"),
        ])
        .send()
        .await
        .expect("actor token request");
    assert_eq!(actor_resp.status(), StatusCode::OK);
    let actor_token = actor_resp.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Perform RFC 8693 Token Exchange with run-grant resource + actor_token + mTLS
    let org_id = Uuid::new_v4().to_string();
    let run_id = Uuid::new_v4().to_string();
    let resource =
        format!("https://sm.internal:8443/v1/organizations/{org_id}/run-grants/{run_id}");

    let exch_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .header("client-cert", &broker_rfc9440)
        .header("x-ssl-client-verify", "SUCCESS")
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("client_id", "wcp-broker"),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("actor_token", actor_token.as_str()),
            ("actor_token_type", TOKEN_TYPE_ACCESS),
            ("resource", resource.as_str()),
            ("scope", "secrets:read"),
        ])
        .send()
        .await
        .expect("token exchange request");
    assert_eq!(exch_resp.status(), StatusCode::OK);
    let body: Value = exch_resp.json().await.expect("token exchange json");

    assert_eq!(body["issued_token_type"], TOKEN_TYPE_ACCESS);
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "secrets:read");
    assert_eq!(body["resource"], resource);

    let exchanged_jwt = body["access_token"].as_str().expect("access_token");
    let claims = decode_jwt_payload(exchanged_jwt);

    assert_eq!(claims["sub"], "wcp-subject");
    assert_eq!(claims["act"], json!({ "sub": "wcp-broker" }));
    assert_eq!(claims["run_id"], run_id);
    assert_eq!(claims["org_id"], org_id);
    assert_eq!(claims["cnf"]["x5t#S256"], expected_x5t);
    assert_eq!(claims["scope"], "secrets:read");
    assert_eq!(claims["aud"], json!(["wcp-broker", resource]));

    // 4. Introspection also returns act, run_id, org_id, and cnf.x5t#S256
    let introspect = app
        .client()
        .post(format!("{}/oidc/introspect", app.url()))
        .header("client-cert", &broker_rfc9440)
        .header("x-ssl-client-verify", "SUCCESS")
        .form(&[("token", exchanged_jwt), ("client_id", "wcp-broker")])
        .send()
        .await
        .expect("introspect req");
    assert_eq!(introspect.status(), StatusCode::OK);
    let ibody: Value = introspect.json().await.unwrap();
    assert_eq!(ibody["active"], true);
    assert_eq!(ibody["act"], json!({ "sub": "wcp-broker" }));
    assert_eq!(ibody["run_id"], run_id);
    assert_eq!(ibody["org_id"], org_id);
    assert_eq!(ibody["cnf"]["x5t#S256"], expected_x5t);
}

#[tokio::test]
async fn test_token_exchange_nested_act_and_rejects_org_mismatch_invalid_actor_and_bad_uuid() {
    let app = TestApp::new().await;
    let broker_secret = "broker-sec-secret";
    seed_basic_client(
        &app,
        "broker-sec",
        broker_secret,
        &["openid", "secrets:read"],
        &["client_credentials", TOKEN_EXCHANGE_GRANT],
    )
    .await;

    let svc = app.token_service();
    let org_a = Uuid::new_v4().to_string();
    let org_b = Uuid::new_v4().to_string();
    let run_id = Uuid::new_v4().to_string();

    // Subject token carrying org_id = org_a
    let mut subj_custom = Map::new();
    subj_custom.insert("org_id".to_string(), json!(org_a));
    let subject_token = svc
        .issue_access_token_with_extra(
            "user-42",
            "broker-sec",
            &["openid".to_string()],
            None,
            None,
            None,
            Some(AccessTokenExtraClaims {
                custom_claims: subj_custom,
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Actor token carrying a prior nested act claim
    let nested_actor_token = svc
        .issue_access_token_with_extra(
            "agent-hop-2",
            "broker-sec",
            &["openid".to_string()],
            None,
            None,
            None,
            Some(AccessTokenExtraClaims {
                act: Some(json!({ "sub": "agent-hop-1" })),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // 1. Matching org_id + loopback http resource + nested act -> HTTP 200
    let ok_resource = format!("http://127.0.0.1:9443/v1/organizations/{org_a}/run-grants/{run_id}");
    let ok_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("broker-sec", Some(broker_secret))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("actor_token", nested_actor_token.as_str()),
            ("actor_token_type", TOKEN_TYPE_ACCESS),
            ("resource", ok_resource.as_str()),
            ("scope", "secrets:read"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body: Value = ok_resp.json().await.unwrap();
    let ok_claims = decode_jwt_payload(ok_body["access_token"].as_str().unwrap());
    assert_eq!(
        ok_claims["act"],
        json!({ "sub": "agent-hop-2", "act": { "sub": "agent-hop-1" } })
    );
    assert_eq!(ok_claims["org_id"], org_a);
    assert_eq!(ok_claims["run_id"], run_id);

    // 2. Diverging org_uuid in resource -> HTTP 400 invalid_grant
    let wrong_org_resource =
        format!("https://sm.internal/v1/organizations/{org_b}/run-grants/{run_id}");
    let mismatch_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("broker-sec", Some(broker_secret))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("actor_token", nested_actor_token.as_str()),
            ("actor_token_type", TOKEN_TYPE_ACCESS),
            ("resource", wrong_org_resource.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::BAD_REQUEST);
    let mismatch_body: Value = mismatch_resp.json().await.unwrap();
    assert_eq!(mismatch_body["error"], "invalid_grant");

    // 3. Invalid run_uuid in resource -> HTTP 400 invalid_grant
    let bad_run_resource =
        format!("https://sm.internal/v1/organizations/{org_a}/run-grants/not-a-uuid");
    let bad_run_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("broker-sec", Some(broker_secret))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("resource", bad_run_resource.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_run_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_run_resp.json::<Value>().await.unwrap()["error"],
        "invalid_grant"
    );

    // 4. Expired actor_token -> HTTP 400 invalid_grant
    let now = jiff::Timestamp::now().as_second();
    let expired_actor = svc
        .encode_jwt(&AccessTokenClaims {
            sub: "expired-actor".to_string(),
            aud: json!(["broker-sec"]),
            iss: app.issuer().to_string(),
            exp: now - 30,
            iat: now - 300,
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
        })
        .unwrap();
    let expired_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("broker-sec", Some(broker_secret))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("actor_token", expired_actor.as_str()),
            ("actor_token_type", TOKEN_TYPE_ACCESS),
            ("resource", ok_resource.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(expired_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        expired_resp.json::<Value>().await.unwrap()["error"],
        "invalid_grant"
    );

    // 5. Future nbf actor_token -> HTTP 400 invalid_grant
    let future_nbf_actor = svc
        .encode_jwt(&AccessTokenClaims {
            sub: "future-actor".to_string(),
            aud: json!(["broker-sec"]),
            iss: app.issuer().to_string(),
            exp: now + 900,
            iat: now,
            nbf: Some(now + 120),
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
        })
        .unwrap();
    let nbf_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("broker-sec", Some(broker_secret))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("actor_token", future_nbf_actor.as_str()),
            ("actor_token_type", TOKEN_TYPE_ACCESS),
            ("resource", ok_resource.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(nbf_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        nbf_resp.json::<Value>().await.unwrap()["error"],
        "invalid_grant"
    );

    // 6. Malformed actor_token -> HTTP 400 invalid_grant
    let malformed_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("broker-sec", Some(broker_secret))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("actor_token", "not.a.valid-jwt"),
            ("actor_token_type", TOKEN_TYPE_ACCESS),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(malformed_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        malformed_resp.json::<Value>().await.unwrap()["error"],
        "invalid_grant"
    );

    // 7. Scope non-escalation -> disallowed scope rejected with invalid_scope
    let bad_scope_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("broker-sec", Some(broker_secret))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("scope", "admin:superpower"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_scope_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_scope_resp.json::<Value>().await.unwrap()["error"],
        "invalid_scope"
    );
}

#[tokio::test]
async fn test_token_exchange_without_run_grant_resource_preserves_generic_rfc8693() {
    let app = TestApp::new().await;
    let client_secret = "generic-exchanger-secret";
    seed_basic_client(
        &app,
        "generic-exchanger",
        client_secret,
        &["openid", "profile"],
        &["client_credentials", TOKEN_EXCHANGE_GRANT],
    )
    .await;

    let subj_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("generic-exchanger", Some(client_secret))
        .form(&[("grant_type", "client_credentials"), ("scope", "openid")])
        .send()
        .await
        .unwrap();
    assert_eq!(subj_resp.status(), StatusCode::OK);
    let subject_token = subj_resp.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Generic RFC 8707 resource (not /v1/organizations/.../run-grants/...)
    let generic_resource = "https://api.example.com/v1/billing";
    let exch_resp = app
        .client()
        .post(format!("{}/oidc/token", app.url()))
        .basic_auth("generic-exchanger", Some(client_secret))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", TOKEN_TYPE_ACCESS),
            ("resource", generic_resource),
            ("scope", "openid"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(exch_resp.status(), StatusCode::OK);
    let body: Value = exch_resp.json().await.unwrap();
    let claims = decode_jwt_payload(body["access_token"].as_str().unwrap());

    assert_eq!(claims["sub"], "generic-exchanger");
    assert_eq!(
        claims["aud"],
        json!(["generic-exchanger", generic_resource])
    );
    assert!(claims.get("run_id").is_none());
    assert!(claims.get("org_id").is_none());
    assert!(claims.get("act").is_none());
}

async fn seed_basic_client(
    app: &TestApp,
    client_id: &str,
    client_secret: &str,
    allowed_scopes: &[&str],
    allowed_grant_types: &[&str],
) {
    let hasher = oidc_core::traits::hasher::Argon2idHasher::new();
    let hash =
        <dyn oidc_core::traits::Hasher>::hash(&hasher, client_secret).expect("hash client secret");
    let client = Client {
        id: Uuid::now_v7(),
        realm_id: app.master_realm_id(),
        client_id: client_id.into(),
        client_type: ClientType::Confidential,
        client_secret_hash: Some(hash),
        name: format!("Test {client_id}"),
        redirect_uris: vec!["https://client.internal/callback".into()],
        allowed_scopes: allowed_scopes.iter().map(|s| (*s).to_string()).collect(),
        allowed_grant_types: allowed_grant_types
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        pkce_required: true,
        enabled: true,
        deleted_at: None,
        token_endpoint_auth_method: "client_secret_basic".into(),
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
        tls_client_certificate_bound_access_tokens: false,
    };
    let mut conn = app.db_conn().await;
    ClientRepo
        .create(&mut conn, &client)
        .await
        .expect("seed basic confidential client");
}
