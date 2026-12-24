//! Per-IP rate limiting middleware.
//!
//! Tracks request counts per IP in a bounded in-memory `HashMap` protected by a
//! `std::sync::Mutex` (WASM-compatible — no background threads).
//!
//! This limiter is intentionally a **local safety net**, not a distributed
//! production-abuse control by itself. For multi-instance, edge, or WASI
//! deployments, prefer gateway/CDN/global rate limiting and use
//! `OIDC_RATE_LIMIT_MODE=proxy` (the default on `wasm32`) to make that upstream
//! layer the source of truth.
//!
//! Configuration via environment variables:
//! - `OIDC_RATE_LIMIT_MAX`: max requests per window (default: 100)
//! - `OIDC_RATE_LIMIT_WINDOW_SECS`: window duration in seconds (default: 60)
//! - `OIDC_RATE_LIMIT_MODE`: `local` (native default), `proxy` / `upstream` (WASM default), or `off`
//! - `OIDC_TRUST_PROXY_HEADERS`: trust sanitized proxy forwarding headers

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Instant;

/// Maximum number of distinct IP buckets kept in memory at any time.
const MAX_BUCKETS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateLimitMode {
    /// Enforce per-instance in-memory limits inside the app.
    Local,
    /// Rely on an upstream gateway/CDN or external layer as the source of truth.
    Proxy,
    /// Disable rate limiting entirely.
    Disabled,
}

impl RateLimitMode {
    fn parse(value: Option<&str>) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("local") => Self::Local,
            Some("proxy") | Some("proxy-only") | Some("upstream") | Some("gateway") => Self::Proxy,
            Some("off") | Some("disabled") | Some("none") => Self::Disabled,
            _ => Self::default_for_target(),
        }
    }

    const fn default_for_target() -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            Self::Proxy
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self::Local
        }
    }

    fn enforces_in_process(self) -> bool {
        matches!(self, Self::Local)
    }

    fn as_header_value(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Proxy => "proxy",
            Self::Disabled => "disabled",
        }
    }
}

/// Shared rate-limiter state.
#[derive(Debug)]
pub struct RateLimiter {
    inner: Option<Mutex<RateLimiterInner>>,
    max_requests: u32,
    window_secs: u64,
    trust_proxy_headers: bool,
    mode: RateLimitMode,
    max_buckets: usize,
}

#[derive(Debug)]
struct RateLimiterInner {
    /// IP → (window_start, request_count)
    buckets: HashMap<String, (Instant, u32)>,
}

impl RateLimiter {
    /// Create a new rate limiter, reading config from env vars.
    pub fn from_env() -> Self {
        let mode = RateLimitMode::parse(std::env::var("OIDC_RATE_LIMIT_MODE").ok().as_deref());
        if !mode.enforces_in_process() {
            return Self {
                inner: None,
                max_requests: 0,
                window_secs: 0,
                trust_proxy_headers: false,
                mode,
                max_buckets: 1,
            };
        }

        let max_requests = std::env::var("OIDC_RATE_LIMIT_MAX")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100);

        let window_secs = std::env::var("OIDC_RATE_LIMIT_WINDOW_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);

        let trust_proxy_headers = std::env::var("OIDC_TRUST_PROXY_HEADERS")
            .ok()
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false);

        #[cfg(target_arch = "wasm32")]
        if !trust_proxy_headers {
            tracing::warn!(
                "OIDC_RATE_LIMIT_MODE=local on wasm32 without OIDC_TRUST_PROXY_HEADERS=true: \
                 peer socket addresses are unavailable on WASI, so all requests will share one \
                 bucket unless an upstream proxy supplies forwarded IP headers or proxy mode is used"
            );
        }

        Self::with_limits(
            max_requests,
            window_secs,
            trust_proxy_headers,
            mode,
            MAX_BUCKETS,
        )
    }

    fn with_limits(
        max_requests: u32,
        window_secs: u64,
        trust_proxy_headers: bool,
        mode: RateLimitMode,
        max_buckets: usize,
    ) -> Self {
        let inner = mode.enforces_in_process().then(|| {
            Mutex::new(RateLimiterInner {
                buckets: HashMap::new(),
            })
        });
        Self {
            inner,
            max_requests,
            window_secs,
            trust_proxy_headers,
            mode,
            max_buckets: max_buckets.max(1),
        }
    }

    /// Check whether a request from the given IP should be allowed.
    /// Returns `Ok(remaining)` if allowed, `Err(())` if rate-limited.
    fn check(&self, ip: &str) -> Result<u32, ()> {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: &str, now: Instant) -> Result<u32, ()> {
        let Some(inner) = self.inner.as_ref() else {
            return Ok(self.max_requests);
        };
        let mut guard = inner.lock().map_err(|_| ())?;

        if let Some(entry) = guard.buckets.get_mut(ip) {
            if now.duration_since(entry.0).as_secs() >= self.window_secs {
                *entry = (now, 1);
                return Ok(self.max_requests.saturating_sub(1));
            }
            entry.1 = entry.1.saturating_add(1);
            return if entry.1 > self.max_requests {
                Err(())
            } else {
                Ok(self.max_requests.saturating_sub(entry.1))
            };
        }

        // Before inserting a new IP bucket, evict expired entries when approaching capacity.
        if guard.buckets.len() >= self.max_buckets {
            guard
                .buckets
                .retain(|_, (start, _)| now.duration_since(*start).as_secs() < self.window_secs);
        }
        // If still at capacity after pruning expired buckets, evict the oldest bucket
        // so memory stays strictly bounded even under distributed spoofed-IP traffic.
        if guard.buckets.len() >= self.max_buckets
            && let Some(oldest_key) = guard
                .buckets
                .iter()
                .min_by_key(|(_, (start, _))| *start)
                .map(|(k, _)| k.clone())
        {
            guard.buckets.remove(&oldest_key);
        }

        guard.buckets.insert(ip.to_string(), (now, 1));
        if self.max_requests == 0 {
            Err(())
        } else {
            Ok(self.max_requests.saturating_sub(1))
        }
    }
}

/// Axum middleware layer for rate limiting.
pub async fn rate_limit_middleware(request: Request<Body>, next: Next) -> Response {
    // Try to get the rate limiter from extensions; if not present, skip limiting.
    let mode_if_bypassed = match request.extensions().get::<std::sync::Arc<RateLimiter>>() {
        Some(l) if !l.mode.enforces_in_process() => Some(l.mode),
        Some(_) => None,
        None => {
            // No limiter configured — pass through
            return next.run(request).await;
        }
    };

    if let Some(mode) = mode_if_bypassed {
        let mut response = next.run(request).await;
        response.headers_mut().insert(
            HeaderName::from_static("x-oidc-rate-limit-mode"),
            HeaderValue::from_static(mode.as_header_value()),
        );
        return response;
    }

    let limiter = request
        .extensions()
        .get::<std::sync::Arc<RateLimiter>>()
        .expect("limiter presence checked above")
        .clone();

    // Extract the client IP from a trusted proxy header when configured,
    // otherwise fall back to the actual peer address if available.
    let ip = extract_client_ip(&request, limiter.trust_proxy_headers);

    match limiter.check(&ip) {
        Ok(remaining) => {
            let mut response = next.run(request).await;
            let headers = response.headers_mut();

            let limit_val = HeaderValue::from_str(&limiter.max_requests.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("100"));
            let remaining_val = HeaderValue::from_str(&remaining.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("0"));

            headers.insert(HeaderName::from_static("x-ratelimit-limit"), limit_val);
            headers.insert(
                HeaderName::from_static("x-ratelimit-remaining"),
                remaining_val,
            );
            headers.insert(
                HeaderName::from_static("x-oidc-rate-limit-mode"),
                HeaderValue::from_static(limiter.mode.as_header_value()),
            );

            response
        }
        Err(()) => {
            let mut response = (
                StatusCode::TOO_MANY_REQUESTS,
                axum::Json(serde_json::json!({
                    "error": "too_many_requests",
                    "error_description": "Rate limit exceeded. Please try again later."
                })),
            )
                .into_response();

            let headers = response.headers_mut();
            let limit_val = HeaderValue::from_str(&limiter.max_requests.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("100"));
            headers.insert(HeaderName::from_static("x-ratelimit-limit"), limit_val);
            headers.insert(
                HeaderName::from_static("x-ratelimit-remaining"),
                HeaderValue::from_static("0"),
            );
            let retry_after = HeaderValue::from_str(&limiter.window_secs.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("60"));
            headers.insert(HeaderName::from_static("retry-after"), retry_after);
            headers.insert(
                HeaderName::from_static("x-oidc-rate-limit-mode"),
                HeaderValue::from_static(limiter.mode.as_header_value()),
            );

            response
        }
    }
}

/// Extract the client IP from the request.
///
/// By default the middleware ignores forwarded headers to avoid trusting
/// spoofable values. If `OIDC_TRUST_PROXY_HEADERS=true` is configured, it will
/// consult `Forwarded`, `X-Forwarded-For`, and `X-Real-IP` in that order.
fn extract_client_ip(request: &Request<Body>, trust_proxy_headers: bool) -> String {
    if trust_proxy_headers {
        if let Some(ip) = forwarded_ip(request.headers()) {
            return ip;
        }
        if let Some(ip) = x_forwarded_for_ip(request.headers()) {
            return ip;
        }
        if let Some(ip) = x_real_ip(request.headers()) {
            return ip;
        }
    }

    peer_addr(request).unwrap_or_else(|| "unknown".to_string())
}

#[cfg(not(target_arch = "wasm32"))]
fn peer_addr(request: &Request<Body>) -> Option<String> {
    request
        .extensions()
        .get::<axum::extract::connect_info::ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
}

#[cfg(target_arch = "wasm32")]
fn peer_addr(_request: &Request<Body>) -> Option<String> {
    None
}

fn forwarded_ip(headers: &axum::http::HeaderMap) -> Option<String> {
    let header = headers.get("forwarded")?.to_str().ok()?;
    // Walk hops right-to-left so the IP appended by the closest trusted proxy wins
    // over any client-supplied prefix.
    for segment in header.rsplit(',') {
        for part in segment.split(';') {
            let part = part.trim();
            if part.len() < 4 || !part[..4].eq_ignore_ascii_case("for=") {
                continue;
            }
            let value = part[4..].trim().trim_matches('"');
            if let Some(ip) = normalize_forwarded_ip(value) {
                return Some(ip);
            }
        }
    }
    None
}

fn x_forwarded_for_ip(headers: &axum::http::HeaderMap) -> Option<String> {
    let header = headers.get("x-forwarded-for")?.to_str().ok()?;
    // Use the rightmost valid IP because the trusted reverse proxy appends
    // the real peer IP to the right of any client-controlled entries.
    for candidate in header.rsplit(',') {
        if let Some(ip) = normalize_forwarded_ip(candidate.trim()) {
            return Some(ip);
        }
    }
    None
}

fn x_real_ip(headers: &axum::http::HeaderMap) -> Option<String> {
    let header = headers.get("x-real-ip")?.to_str().ok()?;
    normalize_forwarded_ip(header.trim())
}

fn normalize_forwarded_ip(value: &str) -> Option<String> {
    let trimmed = value.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
        return None;
    }

    if let Some(stripped) = trimmed.strip_prefix('[') {
        let end = stripped.find(']')?;
        let ip_part = &stripped[..end];
        let rest = &stripped[end + 1..];
        if !rest.is_empty() && !rest.starts_with(':') {
            return None;
        }
        return ip_part.parse::<IpAddr>().ok().map(|ip| ip.to_string());
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }

    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Some(addr.ip().to_string());
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::connect_info::ConnectInfo;
    use axum::http::Request as HttpRequest;
    use std::time::Duration;

    #[test]
    fn extract_client_ip_uses_peer_addr_when_proxy_headers_untrusted() {
        let mut request = HttpRequest::builder()
            .uri("/")
            .body(Body::empty())
            .expect("request should build");
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("203.0.113.10"));
        request.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:8080".parse::<SocketAddr>().expect("socket addr"),
        ));

        assert_eq!(extract_client_ip(&request, false), "127.0.0.1");
    }

    #[test]
    fn extract_client_ip_uses_forwarded_headers_when_proxy_is_trusted() {
        let mut request = HttpRequest::builder()
            .uri("/")
            .body(Body::empty())
            .expect("request should build");
        request.headers_mut().insert(
            "forwarded",
            HeaderValue::from_static("proto=https;for=198.51.100.7:1234;by=10.0.0.1"),
        );
        request.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:8080".parse::<SocketAddr>().expect("socket addr"),
        ));

        assert_eq!(extract_client_ip(&request, true), "198.51.100.7");
    }

    #[test]
    fn x_forwarded_for_uses_rightmost_valid_ip() {
        let mut request = HttpRequest::builder()
            .uri("/")
            .body(Body::empty())
            .expect("request should build");
        request.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, spoofed-garbage, 198.51.100.42"),
        );
        assert_eq!(extract_client_ip(&request, true), "198.51.100.42");
    }

    #[test]
    fn normalize_forwarded_ip_handles_ipv6_brackets_and_rejects_non_ips() {
        assert_eq!(
            normalize_forwarded_ip("[2001:db8::1]:443").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(normalize_forwarded_ip("not-an-ip"), None);
        assert_eq!(normalize_forwarded_ip("fake-bucket-12345"), None);
        assert_eq!(normalize_forwarded_ip("[not-ipv6]:443"), None);
    }

    #[test]
    fn limiter_evicts_expired_and_caps_buckets() {
        let limiter = RateLimiter::with_limits(5, 60, false, RateLimitMode::Local, 3);
        let t0 = Instant::now();
        assert!(limiter.check_at("198.51.100.1", t0).is_ok());
        assert!(
            limiter
                .check_at("198.51.100.2", t0 + Duration::from_secs(1))
                .is_ok()
        );
        assert!(
            limiter
                .check_at("198.51.100.3", t0 + Duration::from_secs(2))
                .is_ok()
        );
        assert!(
            limiter
                .check_at("198.51.100.4", t0 + Duration::from_secs(3))
                .is_ok()
        );

        {
            let guard = limiter
                .inner
                .as_ref()
                .expect("local mode initializes buckets")
                .lock()
                .expect("lock");
            assert_eq!(guard.buckets.len(), 3);
            assert!(!guard.buckets.contains_key("198.51.100.1"));
        }

        // After window expires, expired buckets are purged on next insertion.
        assert!(
            limiter
                .check_at("198.51.100.5", t0 + Duration::from_secs(120))
                .is_ok()
        );
        let guard = limiter
            .inner
            .as_ref()
            .expect("local mode initializes buckets")
            .lock()
            .expect("lock");
        assert_eq!(guard.buckets.len(), 1);
        assert!(guard.buckets.contains_key("198.51.100.5"));
    }

    #[test]
    fn parse_rate_limit_mode_defaults_to_target_mode() {
        assert_eq!(
            RateLimitMode::parse(None),
            RateLimitMode::default_for_target()
        );
        assert_eq!(RateLimitMode::parse(Some("local")), RateLimitMode::Local);
        assert_eq!(
            RateLimitMode::parse(Some("unknown")),
            RateLimitMode::default_for_target()
        );
    }

    #[test]
    fn parse_rate_limit_mode_accepts_proxy_aliases() {
        assert_eq!(RateLimitMode::parse(Some("proxy")), RateLimitMode::Proxy);
        assert_eq!(RateLimitMode::parse(Some("upstream")), RateLimitMode::Proxy);
        assert_eq!(RateLimitMode::parse(Some("gateway")), RateLimitMode::Proxy);
    }

    #[test]
    fn parse_rate_limit_mode_accepts_disabled_aliases() {
        assert_eq!(RateLimitMode::parse(Some("off")), RateLimitMode::Disabled);
        assert_eq!(
            RateLimitMode::parse(Some("disabled")),
            RateLimitMode::Disabled
        );
        assert_eq!(RateLimitMode::parse(Some("none")), RateLimitMode::Disabled);
    }
}
