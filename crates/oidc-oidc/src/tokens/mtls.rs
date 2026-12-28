//! OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens (RFC 8705).
//!
//! Designed WASI-first (`wasm32-wasip3`): inbound TLS termination is handled by the
//! edge reverse proxy (Nginx, Caddy, Traefik, HAProxy, Envoy), which strips any
//! untrusted incoming certificate headers and forwards the verified/presented client
//! certificate to the WASI component (RFC 9440 `Client-Cert`, URL-encoded PEM, or
//! raw PEM/DER). All X.509 parsing, subject/SAN matching, JWK matching, and
//! `x5t#S256` thumbprint calculation run in pure Rust inside the component.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

use oidc_core::OidcError;
use oidc_core::models::Client;

/// Runtime configuration for reverse-proxy mTLS certificate extraction and discovery aliases.
#[derive(Debug, Clone)]
pub struct MtlsConfig {
    /// Whether to trust client certificate headers forwarded by a first-hop reverse proxy.
    ///
    /// Defaults to `false` (fail-closed) so untrusted callers cannot spoof mTLS headers
    /// when the Hub is not behind a proxy configured to strip and inject them.
    pub trust_proxy_cert_header: bool,
    /// HTTP header carrying the client certificate (default: `client-cert`, RFC 9440).
    pub cert_header_name: String,
    /// Optional HTTP header carrying the proxy's PKI chain verification status
    /// (e.g. `x-ssl-client-verify` with value `SUCCESS`).
    ///
    /// When set, `tls_client_auth` requires this header to indicate a verified chain.
    /// `self_signed_tls_client_auth` does not require CA verification.
    pub verify_header_name: Option<String>,
    /// Optional base URL for the dedicated mTLS listener (e.g. `https://mtls.auth.example.com`)
    /// advertised via `mtls_endpoint_aliases` in OIDC Discovery (RFC 8705 §5).
    pub mtls_base_url: Option<String>,
}

impl Default for MtlsConfig {
    fn default() -> Self {
        Self {
            trust_proxy_cert_header: false,
            cert_header_name: "client-cert".to_string(),
            verify_header_name: None,
            mtls_base_url: None,
        }
    }
}

/// Parsed client X.509 certificate extracted from the reverse-proxy header.
#[derive(Debug, Clone)]
pub struct ParsedClientCertificate {
    /// Raw DER-encoded X.509 certificate bytes.
    pub der: Vec<u8>,
    /// RFC 8705 §3.1: `base64url(SHA-256(DER))` without padding.
    pub x5t_s256: String,
    /// Formatted X.500 Subject Distinguished Name.
    pub subject_dn: String,
    /// Subject Alternative Name `dNSName` entries.
    pub san_dns: Vec<String>,
    /// Subject Alternative Name `uniformResourceIdentifier` entries.
    pub san_uri: Vec<String>,
    /// Subject Alternative Name `iPAddress` entries.
    pub san_ip: Vec<String>,
    /// Subject Alternative Name `rfc822Name` (email) entries.
    pub san_email: Vec<String>,
    /// Raw SubjectPublicKeyInfo DER bytes.
    pub spki_der: Vec<u8>,
    /// Raw public key bit-string bytes (for Ed25519 / OKP matching).
    pub subject_public_key_bytes: Vec<u8>,
    /// Whether the proxy confirmed CA chain verification (or no verify header is configured).
    pub proxy_verified: bool,
}

/// Compute RFC 8705 §3.1 `x5t#S256` thumbprint: `base64url_nopad(SHA-256(DER))`.
pub fn compute_x5t_s256(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    URL_SAFE_NO_PAD.encode(digest)
}

/// Decode a proxy-forwarded client certificate header value into raw DER bytes.
///
/// Supports:
/// - RFC 9440 Structured Fields Byte Sequence: `:BASE64_DER:`
/// - URL-encoded PEM (Nginx `$ssl_client_escaped_cert`)
/// - Raw PEM (`-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----`)
/// - Raw Base64-encoded DER (HAProxy / Traefik / Caddy)
pub fn decode_certificate_header(raw_value: &str) -> Result<Vec<u8>, OidcError> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return Err(OidcError::InvalidClient);
    }

    // 1. RFC 9440 Byte Sequence: `:base64:`
    if trimmed.starts_with(':') && trimmed.ends_with(':') && trimmed.len() > 2 {
        let inner = &trimmed[1..trimmed.len() - 1];
        let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
        return STANDARD
            .decode(compact.as_bytes())
            .map_err(|_| OidcError::InvalidClient);
    }

    // 2. URL-encoded PEM or DER (e.g. Nginx `$ssl_client_escaped_cert`)
    let decoded_str = if trimmed.contains('%') {
        urlencoding::decode(trimmed)
            .map(|cow| cow.into_owned())
            .map_err(|_| OidcError::InvalidClient)?
    } else {
        trimmed.to_string()
    };

    // 3. PEM block
    if decoded_str.contains("-----BEGIN CERTIFICATE-----") {
        let start = decoded_str
            .find("-----BEGIN CERTIFICATE-----")
            .ok_or(OidcError::InvalidClient)?
            + "-----BEGIN CERTIFICATE-----".len();
        let end = decoded_str[start..]
            .find("-----END CERTIFICATE-----")
            .ok_or(OidcError::InvalidClient)?
            + start;
        let b64: String = decoded_str[start..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        return STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| OidcError::InvalidClient);
    }

    // 4. Raw Base64 DER
    let compact: String = decoded_str.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| OidcError::InvalidClient)
}

/// Extract and parse the client X.509 certificate from `headers` according to `config`.
///
/// Returns `Ok(None)` if proxy certificate headers are not trusted or no certificate
/// header was present on the request. Returns `Err(OidcError::InvalidClient)` if a
/// certificate header was present but malformed or expired.
pub fn extract_client_certificate(
    headers: &HeaderMap,
    config: &MtlsConfig,
) -> Result<Option<ParsedClientCertificate>, OidcError> {
    if !config.trust_proxy_cert_header {
        return Ok(None);
    }

    let Some(header_val) = headers.get(config.cert_header_name.as_str()) else {
        return Ok(None);
    };
    let raw_str = header_val.to_str().map_err(|_| OidcError::InvalidClient)?;
    if raw_str.trim().is_empty() {
        return Ok(None);
    }

    let der = decode_certificate_header(raw_str)?;
    let proxy_verified = match config.verify_header_name.as_deref() {
        Some(name) if !name.trim().is_empty() => headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                let s = v.trim();
                s.eq_ignore_ascii_case("SUCCESS") || s.eq_ignore_ascii_case("VERIFIED") || s == "0"
            }),
        _ => true,
    };

    let now = jiff::Timestamp::now().as_second();
    parse_client_certificate_der(der, proxy_verified, now).map(Some)
}

/// Parse DER bytes into a [`ParsedClientCertificate`] and check its validity window.
pub fn parse_client_certificate_der(
    der: Vec<u8>,
    proxy_verified: bool,
    now_unix: i64,
) -> Result<ParsedClientCertificate, OidcError> {
    let (_, cert) = X509Certificate::from_der(&der).map_err(|_| OidcError::InvalidClient)?;

    // Reject certificates outside their [not_before, not_after] validity window.
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    if now_unix < not_before || now_unix > not_after {
        return Err(OidcError::InvalidClient);
    }

    let subject_dn = cert.subject().to_string();
    let mut san_dns = Vec::new();
    let mut san_uri = Vec::new();
    let mut san_ip = Vec::new();
    let mut san_email = Vec::new();

    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                match name {
                    GeneralName::DNSName(d) => san_dns.push((*d).to_string()),
                    GeneralName::URI(u) => san_uri.push((*u).to_string()),
                    GeneralName::RFC822Name(e) => san_email.push((*e).to_string()),
                    GeneralName::IPAddress(bytes) => {
                        if let Some(ip) = parse_san_ip(bytes) {
                            san_ip.push(ip.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let x5t_s256 = compute_x5t_s256(&der);
    let spki_der = cert.public_key().raw.to_vec();
    let subject_public_key_bytes = cert.public_key().subject_public_key.data.to_vec();

    Ok(ParsedClientCertificate {
        der,
        x5t_s256,
        subject_dn,
        san_dns,
        san_uri,
        san_ip,
        san_email,
        spki_der,
        subject_public_key_bytes,
        proxy_verified,
    })
}

fn parse_san_ip(bytes: &[u8]) -> Option<IpAddr> {
    if bytes.len() == 4 {
        let octets: [u8; 4] = bytes.try_into().ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if bytes.len() == 16 {
        let octets: [u8; 16] = bytes.try_into().ok()?;
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
}

/// Normalize a Distinguished Name string for comparison (trim RDN components around `,`).
fn normalize_dn(dn: &str) -> String {
    dn.split(',')
        .map(|part| {
            if let Some((k, v)) = part.split_once('=') {
                format!("{}={}", k.trim().to_ascii_uppercase(), v.trim())
            } else {
                part.trim().to_string()
            }
        })
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// Verify PKI Mutual-TLS client authentication (`tls_client_auth`, RFC 8705 §2.1).
pub fn verify_tls_client_auth(
    client: &Client,
    cert: &ParsedClientCertificate,
) -> Result<(), OidcError> {
    if !cert.proxy_verified {
        return Err(OidcError::InvalidClient);
    }

    if let Some(expected_dn) = client
        .tls_client_auth_subject_dn
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if normalize_dn(&cert.subject_dn) == normalize_dn(expected_dn) {
            return Ok(());
        }
        return Err(OidcError::InvalidClient);
    }

    if let Some(expected_dns) = client
        .tls_client_auth_san_dns
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if cert
            .san_dns
            .iter()
            .any(|d| d.eq_ignore_ascii_case(expected_dns.trim()))
        {
            return Ok(());
        }
        return Err(OidcError::InvalidClient);
    }

    if let Some(expected_uri) = client
        .tls_client_auth_san_uri
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if cert.san_uri.iter().any(|u| u == expected_uri.trim()) {
            return Ok(());
        }
        return Err(OidcError::InvalidClient);
    }

    if let Some(expected_ip) = client
        .tls_client_auth_san_ip
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let expected_parsed: IpAddr = expected_ip
            .trim()
            .parse()
            .map_err(|_| OidcError::InvalidClient)?;
        if cert
            .san_ip
            .iter()
            .filter_map(|ip| ip.parse::<IpAddr>().ok())
            .any(|ip| ip == expected_parsed)
        {
            return Ok(());
        }
        return Err(OidcError::InvalidClient);
    }

    if let Some(expected_email) = client
        .tls_client_auth_san_email
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if cert
            .san_email
            .iter()
            .any(|e| e.eq_ignore_ascii_case(expected_email.trim()))
        {
            return Ok(());
        }
        return Err(OidcError::InvalidClient);
    }

    Err(OidcError::InvalidClient)
}

/// Verify Self-Signed Certificate Mutual-TLS client authentication
/// (`self_signed_tls_client_auth`, RFC 8705 §2.2).
///
/// Matches the presented X.509 certificate against the client's registered `jwks`:
/// 1. Exact DER match against `x5c[0]`
/// 2. Constant-time match against `x5t#S256`
/// 3. Public key match for RSA (`kty=RSA`, `n`/`e`) or Ed25519 (`kty=OKP`, `crv=Ed25519`, `x`)
pub fn verify_self_signed_tls_client_auth(
    client: &Client,
    cert: &ParsedClientCertificate,
) -> Result<(), OidcError> {
    let jwks = client.jwks.as_ref().ok_or(OidcError::InvalidClient)?;
    verify_self_signed_tls_client_auth_with_jwks(jwks, cert)
}

/// Verify Self-Signed Certificate Mutual-TLS against a resolved JWKS JSON document
/// (supports both inline `client.jwks` and dynamically fetched `client.jwks_uri`).
pub fn verify_self_signed_tls_client_auth_with_jwks(
    jwks: &serde_json::Value,
    cert: &ParsedClientCertificate,
) -> Result<(), OidcError> {
    let keys = jwks
        .get("keys")
        .and_then(|k| k.as_array())
        .ok_or(OidcError::InvalidClient)?;

    for jwk in keys {
        // 1. Match `x5c[0]` (standard base64 DER)
        if let Some(x5c_first) = jwk
            .get("x5c")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            && let Ok(jwk_der) = STANDARD.decode(x5c_first.trim().as_bytes())
            && jwk_der.len() == cert.der.len()
            && bool::from(jwk_der.as_slice().ct_eq(cert.der.as_slice()))
        {
            return Ok(());
        }

        // 2. Match `x5t#S256`
        if let Some(jwk_x5t) = jwk.get("x5t#S256").and_then(|v| v.as_str())
            && jwk_x5t.len() == cert.x5t_s256.len()
            && bool::from(jwk_x5t.as_bytes().ct_eq(cert.x5t_s256.as_bytes()))
        {
            return Ok(());
        }

        // 3. Match public key directly
        let kty = jwk.get("kty").and_then(|v| v.as_str()).unwrap_or("");
        if kty == "RSA"
            && let (Some(n_b64), Some(e_b64)) = (
                jwk.get("n").and_then(|v| v.as_str()),
                jwk.get("e").and_then(|v| v.as_str()),
            )
            && let (Ok(n_bytes), Ok(e_bytes), Ok(rsa_pub)) = (
                URL_SAFE_NO_PAD.decode(n_b64),
                URL_SAFE_NO_PAD.decode(e_b64),
                rsa::PublicKey::from_public_key_der(&cert.spki_der),
            )
        {
            let cert_n = rsa_pub.n_bytes();
            let cert_e = rsa_pub.e_bytes();
            if cert_n.len() == n_bytes.len()
                && cert_e.len() == e_bytes.len()
                && bool::from(cert_n.as_ref().ct_eq(n_bytes.as_slice()))
                && bool::from(cert_e.as_ref().ct_eq(e_bytes.as_slice()))
            {
                return Ok(());
            }
        } else if kty == "OKP"
            && jwk.get("crv").and_then(|v| v.as_str()) == Some("Ed25519")
            && let Some(x_b64) = jwk.get("x").and_then(|v| v.as_str())
            && let Ok(x_bytes) = URL_SAFE_NO_PAD.decode(x_b64)
            && x_bytes.len() == cert.subject_public_key_bytes.len()
            && bool::from(
                x_bytes
                    .as_slice()
                    .ct_eq(cert.subject_public_key_bytes.as_slice()),
            )
        {
            return Ok(());
        }
    }

    Err(OidcError::InvalidClient)
}

/// Verify that a presented client certificate matches an access token's `cnf["x5t#S256"]` claim.
pub fn verify_mtls_token_binding(
    expected_x5t_s256: &str,
    cert: Option<&ParsedClientCertificate>,
) -> Result<(), OidcError> {
    let cert = cert.ok_or(OidcError::InvalidTokenSignature)?;
    if expected_x5t_s256.len() != cert.x5t_s256.len() {
        return Err(OidcError::InvalidTokenSignature);
    }
    if bool::from(expected_x5t_s256.as_bytes().ct_eq(cert.x5t_s256.as_bytes())) {
        Ok(())
    } else {
        Err(OidcError::InvalidTokenSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use oidc_core::models::ClientType;
    use rcgen::{CertificateParams, DnType, KeyPair, SanType};
    use serde_json::json;
    use uuid::Uuid;

    fn generate_test_cert(cn: &str, dns_san: Option<&str>) -> (Vec<u8>, String, KeyPair) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        if let Some(dns) = dns_san {
            params
                .subject_alt_names
                .push(SanType::DnsName(dns.try_into().expect("valid DNS name")));
        }
        let key_pair = KeyPair::generate().expect("key pair");
        let cert = params.self_signed(&key_pair).expect("self-signed cert");
        (cert.der().to_vec(), cert.pem(), key_pair)
    }

    fn base_client(auth_method: &str) -> Client {
        Client {
            id: Uuid::now_v7(),
            realm_id: Uuid::now_v7(),
            client_id: "mtls-client".into(),
            client_type: ClientType::Confidential,
            client_secret_hash: None,
            name: "mTLS Client".into(),
            redirect_uris: vec![],
            allowed_scopes: vec!["openid".into()],
            allowed_grant_types: vec!["client_credentials".into()],
            pkce_required: false,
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
            response_modes: vec![],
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

    #[test]
    fn untrusted_proxy_header_is_ignored() {
        let (der, _, _) = generate_test_cert("service-a", None);
        let mut headers = HeaderMap::new();
        headers.insert(
            "client-cert",
            HeaderValue::from_str(&format!(":{}:", STANDARD.encode(&der))).unwrap(),
        );
        let cfg = MtlsConfig::default(); // trust_proxy_cert_header = false
        let extracted = extract_client_certificate(&headers, &cfg).unwrap();
        assert!(extracted.is_none());
    }

    #[test]
    fn parses_rfc9440_and_url_encoded_pem_headers() {
        let (der, pem, _) = generate_test_cert("service-a", Some("svc.example.com"));
        let expected_thumbprint = compute_x5t_s256(&der);
        let cfg = MtlsConfig {
            trust_proxy_cert_header: true,
            ..Default::default()
        };

        // RFC 9440 format `:base64:`
        let mut h1 = HeaderMap::new();
        h1.insert(
            "client-cert",
            HeaderValue::from_str(&format!(":{}:", STANDARD.encode(&der))).unwrap(),
        );
        let c1 = extract_client_certificate(&h1, &cfg).unwrap().unwrap();
        assert_eq!(c1.x5t_s256, expected_thumbprint);
        assert_eq!(c1.san_dns, vec!["svc.example.com".to_string()]);

        // URL-encoded PEM (Nginx `$ssl_client_escaped_cert`)
        let mut h2 = HeaderMap::new();
        h2.insert(
            "client-cert",
            HeaderValue::from_str(&urlencoding::encode(&pem)).unwrap(),
        );
        let c2 = extract_client_certificate(&h2, &cfg).unwrap().unwrap();
        assert_eq!(c2.x5t_s256, expected_thumbprint);
        assert_eq!(c2.der, der);
    }

    #[test]
    fn verifies_tls_client_auth_by_dn_and_san() {
        let (der, _, _) = generate_test_cert("billing-worker", Some("billing.internal"));
        let now = jiff::Timestamp::now().as_second();
        let parsed = parse_client_certificate_der(der, true, now).unwrap();

        let mut client_dn = base_client("tls_client_auth");
        client_dn.tls_client_auth_subject_dn = Some("CN=billing-worker".into());
        assert!(verify_tls_client_auth(&client_dn, &parsed).is_ok());

        let mut client_dns = base_client("tls_client_auth");
        client_dns.tls_client_auth_san_dns = Some("BILLING.INTERNAL".into());
        assert!(verify_tls_client_auth(&client_dns, &parsed).is_ok());

        let mut wrong_dns = base_client("tls_client_auth");
        wrong_dns.tls_client_auth_san_dns = Some("other.internal".into());
        assert!(verify_tls_client_auth(&wrong_dns, &parsed).is_err());

        // Reject when proxy verify header did not succeed
        let mut unverified = parsed.clone();
        unverified.proxy_verified = false;
        assert!(verify_tls_client_auth(&client_dn, &unverified).is_err());
    }

    #[test]
    fn verifies_self_signed_tls_client_auth_via_x5c_and_x5t() {
        let (der, _, _) = generate_test_cert("self-signed-app", None);
        let now = jiff::Timestamp::now().as_second();
        let parsed = parse_client_certificate_der(der.clone(), false, now).unwrap();

        let mut client = base_client("self_signed_tls_client_auth");
        client.jwks = Some(json!({
            "keys": [{
                "kty": "EC",
                "x5c": [STANDARD.encode(&der)]
            }]
        }));
        assert!(verify_self_signed_tls_client_auth(&client, &parsed).is_ok());

        let mut client_x5t = base_client("self_signed_tls_client_auth");
        client_x5t.jwks = Some(json!({
            "keys": [{
                "kty": "EC",
                "x5t#S256": parsed.x5t_s256
            }]
        }));
        assert!(verify_self_signed_tls_client_auth(&client_x5t, &parsed).is_ok());

        let (other_der, _, _) = generate_test_cert("attacker", None);
        let other_parsed = parse_client_certificate_der(other_der, false, now).unwrap();
        assert!(verify_self_signed_tls_client_auth(&client, &other_parsed).is_err());
    }

    #[test]
    fn verifies_mtls_token_binding() {
        let (der, _, _) = generate_test_cert("bound-client", None);
        let (other_der, _, _) = generate_test_cert("other-client", None);
        let now = jiff::Timestamp::now().as_second();
        let cert = parse_client_certificate_der(der, true, now).unwrap();
        let other = parse_client_certificate_der(other_der, true, now).unwrap();

        assert!(verify_mtls_token_binding(&cert.x5t_s256, Some(&cert)).is_ok());
        assert!(verify_mtls_token_binding(&cert.x5t_s256, Some(&other)).is_err());
        assert!(verify_mtls_token_binding(&cert.x5t_s256, None).is_err());
    }
}
