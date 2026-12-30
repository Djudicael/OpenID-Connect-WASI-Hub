//! Dynamic client JWKS resolution (`jwks` inline or remote `jwks_uri`) and
//! shared outbound SSRF URL/IP guard.
//!
//! Used by `private_key_jwt` (RFC 7523), `self_signed_tls_client_auth` (RFC 8705),
//! and outbound HTTP call sites (`backchannel_logout`, `ciba`, `social_login`,
//! `federation`). Works on both `wasm32-wasip3` (via `oidc_wasi_http`) and native
//! (via a shared `reqwest::Client` with redirects disabled and streaming byte cap).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde_json::Value;

use oidc_core::OidcError;
use oidc_core::models::Client;

const MAX_JWKS_BODY_BYTES: usize = 256 * 1024;
const JWKS_CACHE_TTL_SECS: i64 = 300;
const MAX_JWKS_CACHE_ENTRIES: usize = 128;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

fn jwks_cache() -> &'static Mutex<HashMap<String, (i64, Value)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (i64, Value)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn shared_no_redirect_http_client() -> Result<&'static reqwest::Client, OidcError> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(FETCH_TIMEOUT)
                .connect_timeout(Duration::from_secs(3))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("HTTP client error: {e}"))
        })
        .as_ref()
        .map_err(|e| OidcError::Internal(e.clone()))
}

/// Returns `true` if `ip` is a private, link-local, metadata (IMDS), CGNAT,
/// multicast, broadcast, or unspecified address that MUST NOT be contacted by
/// outbound server-side HTTP requests (SSRF protection).
pub fn is_forbidden_non_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_non_loopback_v4(v4),
        IpAddr::V6(v6) => is_forbidden_non_loopback_v6(v6),
    }
}

fn is_forbidden_non_loopback_v4(v4: Ipv4Addr) -> bool {
    if v4.is_loopback() {
        return false;
    }
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    v4.is_private()
        || v4.is_link_local() // covers AWS/GCP/Azure IMDS 169.254.169.254
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || v4.is_unspecified()
        || is_cgnat
}

fn is_forbidden_non_loopback_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() {
        return false;
    }
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_forbidden_non_loopback_v4(mapped_v4);
    }
    let seg0 = v6.segments()[0];
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    v6.is_unspecified() || v6.is_multicast() || is_unique_local || is_link_local
}

/// Validate an outbound URL against SSRF rules:
/// - Scheme must be `https` (or `http` strictly for loopback hosts when `allow_loopback` is true).
/// - Rejects embedded userinfo (`user:pass@host`).
/// - Rejects private/link-local/IMDS/CGNAT/ULA/multicast/unspecified IP literals and known
///   cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`).
pub fn validate_outbound_url(uri: &str, allow_loopback: bool) -> Result<url::Url, OidcError> {
    let parsed = url::Url::parse(uri)
        .map_err(|_| OidcError::InvalidClientAssertion("invalid outbound URL".into()))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OidcError::InvalidClientAssertion(
            "outbound URL must not contain userinfo".into(),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(OidcError::InvalidClientAssertion(
            "outbound URL missing host".into(),
        ));
    };

    let is_loopback = match &host {
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(v4) => v4.is_loopback(),
        url::Host::Ipv6(v6) => v6.is_loopback(),
    };

    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback && is_loopback => {}
        _ => {
            return Err(OidcError::InvalidClientAssertion(
                "outbound URL must use HTTPS".into(),
            ));
        }
    }

    if is_loopback && !allow_loopback {
        return Err(OidcError::InvalidClientAssertion(
            "outbound URL must not target loopback addresses".into(),
        ));
    }

    match host {
        url::Host::Ipv4(v4) if is_forbidden_non_loopback_v4(v4) => {
            return Err(OidcError::InvalidClientAssertion(
                "outbound URL targets a forbidden private or link-local IPv4 address".into(),
            ));
        }
        url::Host::Ipv6(v6) if is_forbidden_non_loopback_v6(v6) => {
            return Err(OidcError::InvalidClientAssertion(
                "outbound URL targets a forbidden private or link-local IPv6 address".into(),
            ));
        }
        url::Host::Domain(domain) => {
            let lower = domain.to_ascii_lowercase();
            if lower == "metadata.google.internal"
                || lower == "metadata.goog"
                || lower.ends_with(".internal") && lower.contains("metadata")
            {
                return Err(OidcError::InvalidClientAssertion(
                    "outbound URL targets a forbidden metadata host".into(),
                ));
            }
        }
        _ => {}
    }

    Ok(parsed)
}

/// Validate that a `jwks_uri` uses HTTPS (or loopback HTTP for local development/testing)
/// and does not target private/link-local/IMDS IP ranges.
pub fn validate_jwks_uri(uri: &str) -> Result<(), OidcError> {
    let allow_loopback = std::env::var("OIDC_BLOCK_LOOPBACK_OUTBOUND")
        .map(|v| v != "1" && !v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    validate_outbound_url(uri, allow_loopback).map(|_| ())
}

/// Resolve a client's JWKS from inline `client.jwks` or by fetching `client.jwks_uri`.
pub async fn resolve_client_jwks(client: &Client) -> Result<Value, OidcError> {
    if let Some(ref jwks) = client.jwks {
        return Ok(jwks.clone());
    }

    let uri = client
        .jwks_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            OidcError::InvalidClientAssertion("client has neither jwks nor jwks_uri".into())
        })?;

    fetch_jwks_uri(uri).await
}

/// Fetch and validate a remote JWKS document with bounded in-memory caching.
pub async fn fetch_jwks_uri(uri: &str) -> Result<Value, OidcError> {
    validate_jwks_uri(uri)?;

    let now = jiff::Timestamp::now().as_second();
    {
        let cache = jwks_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((expires_at, cached)) = cache.get(uri)
            && *expires_at > now
        {
            return Ok(cached.clone());
        }
    }

    let bytes = fetch_bytes(uri).await?;
    if bytes.len() > MAX_JWKS_BODY_BYTES {
        return Err(OidcError::InvalidClientAssertion(
            "client jwks_uri response exceeds size limit".into(),
        ));
    }

    let jwks: Value = serde_json::from_slice(&bytes).map_err(|_| {
        OidcError::InvalidClientAssertion("client jwks_uri returned invalid JSON".into())
    })?;
    if jwks.get("keys").and_then(Value::as_array).is_none() {
        return Err(OidcError::InvalidClientAssertion(
            "client jwks_uri document missing 'keys' array".into(),
        ));
    }

    {
        let mut cache = jwks_cache().lock().unwrap_or_else(|e| e.into_inner());
        if !cache.contains_key(uri) && cache.len() >= MAX_JWKS_CACHE_ENTRIES {
            // Purge expired entries first before evicting the soonest-to-expire entry.
            cache.retain(|_, (exp, _)| *exp > now);
            if cache.len() >= MAX_JWKS_CACHE_ENTRIES
                && let Some(evict) = cache
                    .iter()
                    .min_by_key(|(_, (exp, _))| *exp)
                    .map(|(k, _)| k.clone())
            {
                cache.remove(&evict);
            }
        }
        cache.insert(uri.to_string(), (now + JWKS_CACHE_TTL_SECS, jwks.clone()));
    }

    Ok(jwks)
}

#[cfg(not(target_arch = "wasm32"))]
async fn fetch_bytes(uri: &str) -> Result<Vec<u8>, OidcError> {
    let client = shared_no_redirect_http_client()?;

    let mut resp = client.get(uri).send().await.map_err(|e| {
        tracing::warn!(jwks_uri = %uri, error = %e, "failed to fetch client jwks_uri");
        OidcError::InvalidClientAssertion("failed to fetch client jwks_uri".into())
    })?;

    if !resp.status().is_success() {
        return Err(OidcError::InvalidClientAssertion(format!(
            "client jwks_uri returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    if let Some(len) = resp.content_length()
        && len as usize > MAX_JWKS_BODY_BYTES
    {
        return Err(OidcError::InvalidClientAssertion(
            "client jwks_uri response exceeds size limit".into(),
        ));
    }

    // Stream chunks up to MAX_JWKS_BODY_BYTES to prevent OOM from oversized responses.
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| {
        OidcError::InvalidClientAssertion("failed to read client jwks_uri body".into())
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_JWKS_BODY_BYTES {
            return Err(OidcError::InvalidClientAssertion(
                "client jwks_uri response exceeds size limit".into(),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(target_arch = "wasm32")]
async fn fetch_bytes(uri: &str) -> Result<Vec<u8>, OidcError> {
    let request = oidc_wasi_http::Request::get(uri)
        .body(oidc_wasi_http::Body::empty())
        .map_err(|e| OidcError::Internal(e.to_string()))?;

    let response = oidc_wasi_http::send_with_timeout(request, FETCH_TIMEOUT)
        .await
        .map_err(|e| {
            tracing::warn!(jwks_uri = %uri, error = ?e, "failed to fetch client jwks_uri");
            OidcError::InvalidClientAssertion("failed to fetch client jwks_uri".into())
        })?;

    if !response.status().is_success() {
        return Err(OidcError::InvalidClientAssertion(format!(
            "client jwks_uri returned HTTP {}",
            response.status().as_u16()
        )));
    }

    let bytes = oidc_wasi_http::read_body_with_timeout_max_bytes(
        response,
        FETCH_TIMEOUT,
        MAX_JWKS_BODY_BYTES,
    )
    .await
    .map_err(|_| OidcError::InvalidClientAssertion("failed to read client jwks_uri body".into()))?;
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_https_loopback_and_blocks_ssrf_targets() {
        assert!(validate_jwks_uri("https://client.example.com/.well-known/jwks.json").is_ok());
        assert!(validate_jwks_uri("http://localhost:9000/jwks.json").is_ok());
        assert!(validate_jwks_uri("http://127.0.0.1:9000/jwks.json").is_ok());
        assert!(validate_jwks_uri("http://client.example.com/jwks.json").is_err());
        assert!(validate_jwks_uri("file:///etc/passwd").is_err());
        // SSRF targets blocked unconditionally:
        assert!(validate_jwks_uri("https://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_jwks_uri("https://10.0.0.1/jwks.json").is_err());
        assert!(validate_jwks_uri("https://172.16.0.1/jwks.json").is_err());
        assert!(validate_jwks_uri("https://192.168.1.1/jwks.json").is_err());
        assert!(validate_jwks_uri("https://100.64.0.1/jwks.json").is_err());
        assert!(validate_jwks_uri("https://[fd00::1]/jwks.json").is_err());
        assert!(validate_jwks_uri("https://[fe80::1]/jwks.json").is_err());
        assert!(validate_jwks_uri("https://metadata.google.internal/computeMetadata/v1/").is_err());
        assert!(validate_jwks_uri("https://user:pass@client.example.com/jwks.json").is_err());
    }
}
