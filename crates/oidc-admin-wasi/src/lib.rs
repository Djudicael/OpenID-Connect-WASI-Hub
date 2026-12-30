//! WASI-first admin frontend server for the OpenID Connect Hub.
//! Serves the pre-built admin SPA entirely from compile-time embedded assets.

#![allow(missing_docs)]

use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

const ADMIN_INDEX_HTML: &str = include_str!("../../../front/admin/dist/index.html");
const ADMIN_BUNDLE_JS: &[u8] = include_bytes!("../../../front/admin/dist/js/index.js");
const ADMIN_BUNDLE_CSS: &[u8] = include_bytes!("../../../front/admin/dist/style/bundle.css");

/// Exact hashed bundle filenames extracted from `dist/index.html` at compile time.
const EXACT_JS_HASHED: &str = env!("OIDC_ADMIN_JS_HASHED");
const EXACT_CSS_HASHED: &str = env!("OIDC_ADMIN_CSS_HASHED");

const CACHE_CONTROL_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_CONTROL_UNHASHED: &str = "public, max-age=300";
const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';";
const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=()";

pub fn app_router() -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/health/live", get(health_handler))
        .route("/", get(admin_index_handler))
        .route("/index.html", get(admin_index_handler))
        .route("/admin", get(admin_index_handler))
        .route("/admin/", get(admin_index_handler))
        .route("/admin/{*path}", get(admin_subpath_handler))
        .route("/js/{*path}", get(admin_javascript_handler))
        .route("/style/{*path}", get(admin_stylesheet_handler))
        .route("/{*path}", get(admin_spa_fallback_handler))
}

async fn health_handler() -> Response {
    let mut response = (StatusCode::OK, "{\"status\":\"ok\"}").into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_common_security_headers(headers);
    response
}

async fn admin_index_handler() -> Response {
    admin_index_response()
}

async fn admin_subpath_handler(Path(path): Path<String>) -> Response {
    if is_admin_spa_path(&path) {
        admin_index_response()
    } else {
        not_found()
    }
}

async fn admin_spa_fallback_handler(Path(path): Path<String>) -> Response {
    if is_admin_spa_path(&path) {
        admin_index_response()
    } else {
        not_found()
    }
}

async fn admin_javascript_handler(Path(path): Path<String>, req_headers: HeaderMap) -> Response {
    if is_exact_hashed_asset(&path, EXACT_JS_HASHED) {
        static_asset_response(
            &req_headers,
            "text/javascript; charset=utf-8",
            ADMIN_BUNDLE_JS,
            CACHE_CONTROL_IMMUTABLE,
            EXACT_JS_HASHED,
        )
    } else if path == "index.js" {
        static_asset_response(
            &req_headers,
            "text/javascript; charset=utf-8",
            ADMIN_BUNDLE_JS,
            CACHE_CONTROL_UNHASHED,
            EXACT_JS_HASHED,
        )
    } else {
        not_found()
    }
}

async fn admin_stylesheet_handler(Path(path): Path<String>, req_headers: HeaderMap) -> Response {
    if is_exact_hashed_asset(&path, EXACT_CSS_HASHED) {
        static_asset_response(
            &req_headers,
            "text/css; charset=utf-8",
            ADMIN_BUNDLE_CSS,
            CACHE_CONTROL_IMMUTABLE,
            EXACT_CSS_HASHED,
        )
    } else if matches!(path.as_str(), "main.css" | "bundle.css") {
        static_asset_response(
            &req_headers,
            "text/css; charset=utf-8",
            ADMIN_BUNDLE_CSS,
            CACHE_CONTROL_UNHASHED,
            EXACT_CSS_HASHED,
        )
    } else {
        not_found()
    }
}

fn apply_common_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("x-xss-protection"),
        HeaderValue::from_static("0"),
    );
}

fn admin_index_response() -> Response {
    let mut response = axum::response::Html(ADMIN_INDEX_HTML).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ADMIN_CSP),
    );
    apply_common_security_headers(headers);
    response
}

fn static_asset_response(
    req_headers: &HeaderMap,
    content_type: &'static str,
    body: &'static [u8],
    cache_control: &'static str,
    etag_seed: &str,
) -> Response {
    let etag = if etag_seed.is_empty() {
        format!("\"{}\"", body.len())
    } else {
        format!("\"{etag_seed}\"")
    };

    if req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == etag || v.trim() == "*")
    {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(cache_control),
        );
        if let Ok(val) = HeaderValue::from_str(&etag) {
            headers.insert(header::ETAG, val);
        }
        apply_common_security_headers(headers);
        return response;
    }

    let mut response = Response::new(Body::from(body));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    if let Ok(val) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, val);
    }
    apply_common_security_headers(headers);
    response
}

fn not_found() -> Response {
    let mut response = (StatusCode::NOT_FOUND, "not found").into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_common_security_headers(headers);
    response
}

/// Only serve `immutable` hashed assets when the requested path matches the
/// exact compile-time hashed filename embedded in `dist/index.html` (prevents
/// rolling-update cache mismatch and CDN cache poisoning with arbitrary hex URLs).
fn is_exact_hashed_asset(path: &str, exact_filename: &str) -> bool {
    !exact_filename.is_empty() && !path.contains('/') && path == exact_filename
}

fn is_admin_spa_path(path: &str) -> bool {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return true;
    }

    let segments: Vec<&str> = trimmed
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.is_empty() {
        return true;
    }

    if segments
        .last()
        .is_some_and(|segment| segment.contains('.') && *segment != ".well-known")
    {
        return false;
    }

    match segments[0] {
        "api" | "oidc" | ".well-known" | "health" | "js" | "style" => false,
        "realms" => {
            !(segments.len() >= 3 && matches!(segments[2], "login" | ".well-known" | "protocol"))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::{EXACT_CSS_HASHED, EXACT_JS_HASHED, is_admin_spa_path, is_exact_hashed_asset};

    #[test]
    fn admin_spa_fallback_skips_backend_and_file_routes() {
        assert!(is_admin_spa_path("users"));
        assert!(is_admin_spa_path("users/123"));
        assert!(is_admin_spa_path("admin/callback"));
        assert!(is_admin_spa_path("realms"));
        assert!(is_admin_spa_path("realms/123"));
        assert!(!is_admin_spa_path("api/users"));
        assert!(!is_admin_spa_path("oidc/authorize"));
        assert!(!is_admin_spa_path("health/live"));
        assert!(!is_admin_spa_path("realms/master/login"));
        assert!(!is_admin_spa_path(
            "realms/master/.well-known/openid-configuration"
        ));
        assert!(!is_admin_spa_path(
            "realms/master/protocol/openid-connect/token"
        ));
        assert!(!is_admin_spa_path("favicon.ico"));
        assert!(!is_admin_spa_path("style/broken.css"));
    }

    #[test]
    fn hashed_assets_only_match_exact_compile_time_filename() {
        if !EXACT_JS_HASHED.is_empty() {
            assert!(is_exact_hashed_asset(EXACT_JS_HASHED, EXACT_JS_HASHED));
            assert!(!is_exact_hashed_asset("index.deadbeef.js", EXACT_JS_HASHED));
            assert!(!is_exact_hashed_asset(
                &format!("sub/{EXACT_JS_HASHED}"),
                EXACT_JS_HASHED
            ));
        }
        if !EXACT_CSS_HASHED.is_empty() {
            assert!(is_exact_hashed_asset(EXACT_CSS_HASHED, EXACT_CSS_HASHED));
            assert!(!is_exact_hashed_asset(
                "bundle.deadbeef.css",
                EXACT_CSS_HASHED
            ));
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn cached_router() -> &'static Router {
    static ROUTER: std::sync::OnceLock<Router> = std::sync::OnceLock::new();
    ROUTER.get_or_init(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .try_init();
        app_router()
    })
}

#[cfg(target_arch = "wasm32")]
wasip3::http::service::export!(HttpServer);

#[cfg(target_arch = "wasm32")]
struct HttpServer;

#[cfg(target_arch = "wasm32")]
impl wasip3::exports::http::handler::Guest for HttpServer {
    async fn handle(
        request: wasip3::http::types::Request,
    ) -> Result<wasip3::http::types::Response, wasip3::http::types::ErrorCode> {
        oidc_wasi_http::handle(cached_router().clone(), request).await
    }
}
