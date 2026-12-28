//! Dynamic client JWKS resolution (`jwks` inline or remote `jwks_uri`).
//!
//! Used by `private_key_jwt` (RFC 7523) and `self_signed_tls_client_auth` (RFC 8705)
//! so clients can rotate keys automatically via their published `jwks_uri`.
//! Works on both `wasm32-wasip3` (via `oidc_wasi_http`) and native (via `reqwest`).

use std::collections::HashMap;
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

/// Validate that a `jwks_uri` uses HTTPS (or loopback HTTP for local development/testing).
pub fn validate_jwks_uri(uri: &str) -> Result<(), OidcError> {
    let parsed = url::Url::parse(uri)
        .map_err(|_| OidcError::InvalidClientAssertion("invalid client jwks_uri".into()))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http"
            if matches!(
                parsed.host_str(),
                Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
            ) =>
        {
            Ok(())
        }
        _ => Err(OidcError::InvalidClientAssertion(
            "client jwks_uri must use HTTPS".into(),
        )),
    }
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
    if let Ok(cache) = jwks_cache().lock()
        && let Some((expires_at, cached)) = cache.get(uri)
        && *expires_at > now
    {
        return Ok(cached.clone());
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

    if let Ok(mut cache) = jwks_cache().lock() {
        if !cache.contains_key(uri)
            && cache.len() >= MAX_JWKS_CACHE_ENTRIES
            && let Some(evict) = cache.keys().next().cloned()
        {
            cache.remove(&evict);
        }
        cache.insert(uri.to_string(), (now + JWKS_CACHE_TTL_SECS, jwks.clone()));
    }

    Ok(jwks)
}

#[cfg(not(target_arch = "wasm32"))]
async fn fetch_bytes(uri: &str) -> Result<Vec<u8>, OidcError> {
    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| OidcError::Internal(format!("HTTP client error: {e}")))?;

    let resp = client.get(uri).send().await.map_err(|e| {
        tracing::warn!(jwks_uri = %uri, error = %e, "failed to fetch client jwks_uri");
        OidcError::InvalidClientAssertion("failed to fetch client jwks_uri".into())
    })?;

    if !resp.status().is_success() {
        return Err(OidcError::InvalidClientAssertion(format!(
            "client jwks_uri returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let bytes = resp.bytes().await.map_err(|_| {
        OidcError::InvalidClientAssertion("failed to read client jwks_uri body".into())
    })?;
    Ok(bytes.to_vec())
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

    let bytes = oidc_wasi_http::read_body_with_timeout(response, FETCH_TIMEOUT)
        .await
        .map_err(|_| {
            OidcError::InvalidClientAssertion("failed to read client jwks_uri body".into())
        })?;
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_https_and_loopback_jwks_uris() {
        assert!(validate_jwks_uri("https://client.example.com/.well-known/jwks.json").is_ok());
        assert!(validate_jwks_uri("http://localhost:9000/jwks.json").is_ok());
        assert!(validate_jwks_uri("http://127.0.0.1:9000/jwks.json").is_ok());
        assert!(validate_jwks_uri("http://client.example.com/jwks.json").is_err());
        assert!(validate_jwks_uri("file:///etc/passwd").is_err());
    }
}
