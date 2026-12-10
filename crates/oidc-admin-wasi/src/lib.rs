//! WASI-first admin frontend server for the OpenID Connect Hub.
//! Serves the pre-built admin SPA entirely from compile-time embedded assets.

#![allow(missing_docs)]

use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

const ADMIN_INDEX_HTML: &str = include_str!("../../../front/admin/dist/index.html");
const ADMIN_BUNDLE_JS: &[u8] = include_bytes!("../../../front/admin/dist/js/index.js");
const ADMIN_BUNDLE_CSS: &[u8] = include_bytes!("../../../front/admin/dist/style/bundle.css");

const CACHE_CONTROL_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_CONTROL_UNHASHED: &str = "public, max-age=300";
const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';";

pub fn app_router() -> Router {
    Router::new()
        .route("/", get(admin_index_handler))
        .route("/index.html", get(admin_index_handler))
        .route("/admin", get(admin_index_handler))
        .route("/admin/", get(admin_index_handler))
        .route("/admin/{*path}", get(admin_index_handler))
        .route("/js/{*path}", get(admin_javascript_handler))
        .route("/style/{*path}", get(admin_stylesheet_handler))
        .route("/{*path}", get(admin_spa_fallback_handler))
}

async fn admin_index_handler() -> Response {
    admin_index_response()
}

async fn admin_spa_fallback_handler(Path(path): Path<String>) -> Response {
    if is_admin_spa_path(&path) {
        admin_index_response()
    } else {
        not_found()
    }
}

async fn admin_javascript_handler(Path(path): Path<String>) -> Response {
    if is_hashed_admin_javascript_path(&path) {
        static_asset_response(
            "text/javascript; charset=utf-8",
            ADMIN_BUNDLE_JS,
            CACHE_CONTROL_IMMUTABLE,
        )
    } else if path == "index.js" {
        static_asset_response(
            "text/javascript; charset=utf-8",
            ADMIN_BUNDLE_JS,
            CACHE_CONTROL_UNHASHED,
        )
    } else {
        not_found()
    }
}

async fn admin_stylesheet_handler(Path(path): Path<String>) -> Response {
    if is_hashed_admin_stylesheet_path(&path) {
        static_asset_response(
            "text/css; charset=utf-8",
            ADMIN_BUNDLE_CSS,
            CACHE_CONTROL_IMMUTABLE,
        )
    } else if is_admin_stylesheet_path(&path) {
        static_asset_response(
            "text/css; charset=utf-8",
            ADMIN_BUNDLE_CSS,
            CACHE_CONTROL_UNHASHED,
        )
    } else {
        not_found()
    }
}

fn admin_index_response() -> Response {
    let mut response = axum::response::Html(ADMIN_INDEX_HTML).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ADMIN_CSP),
    );
    response
}

fn static_asset_response(
    content_type: &'static str,
    body: &'static [u8],
    cache_control: &'static str,
) -> Response {
    let mut response = Response::new(Body::from(body));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

fn is_hex_hash(segment: &str) -> bool {
    (6..=64).contains(&segment.len()) && segment.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_hashed_admin_javascript_path(path: &str) -> bool {
    let Some(file) = path.rsplit('/').next() else {
        return false;
    };
    file.strip_prefix("index.")
        .and_then(|rest| rest.strip_suffix(".js"))
        .is_some_and(is_hex_hash)
}

fn is_hashed_admin_stylesheet_path(path: &str) -> bool {
    let Some(file) = path.rsplit('/').next() else {
        return false;
    };
    file.strip_prefix("bundle.")
        .and_then(|rest| rest.strip_suffix(".css"))
        .is_some_and(is_hex_hash)
}

fn is_admin_stylesheet_path(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("main.css") | Some("bundle.css")
    ) || is_hashed_admin_stylesheet_path(path)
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
    use super::{
        is_admin_spa_path, is_admin_stylesheet_path, is_hashed_admin_javascript_path,
        is_hashed_admin_stylesheet_path,
    };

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
    fn stylesheet_handler_accepts_bundled_aliases() {
        assert!(is_admin_stylesheet_path("main.css"));
        assert!(is_admin_stylesheet_path("bundle.css"));
        assert!(is_admin_stylesheet_path("bundle.bfd6f784.css"));
        assert!(is_hashed_admin_stylesheet_path("bundle.bfd6f784.css"));
        assert!(!is_hashed_admin_stylesheet_path("bundle.css"));
        assert!(!is_admin_stylesheet_path("theme.css"));
    }

    #[test]
    fn javascript_handler_recognizes_hashed_bundles() {
        assert!(is_hashed_admin_javascript_path("index.a1b2c3d4.js"));
        assert!(!is_hashed_admin_javascript_path("index.js"));
        assert!(!is_hashed_admin_javascript_path("index.nothex!.js"));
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
