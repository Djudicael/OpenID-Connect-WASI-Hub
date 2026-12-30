//! WASI 0.3 HTTP adapters shared by the Hub and the embedded admin server.
//!
//! Components keep Rust's stable `wasm32-wasip3` target while HTTP, clocks,
//! and PostgreSQL run on the component model's native asynchronous P3 executor.

#![cfg(target_arch = "wasm32")]

use std::time::Duration;

pub use axum::body::Body;
use axum::body::HttpBody;
pub use axum::http::Request;
use axum::http::Response;
use futures_concurrency::future::Race;
use tower::ServiceExt;
use wasip3::http::types::{self, ErrorCode};
use wasip3::http_compat::{
    http_from_wasi_request, http_from_wasi_response, http_into_wasi_request,
    http_into_wasi_response,
};

/// Default timeout applied to outbound WASI HTTP requests and body reads.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

fn duration_to_wasi_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Dispatch an incoming P3 request through the existing Axum router.
pub async fn handle(
    router: axum::Router,
    request: types::Request,
) -> Result<types::Response, ErrorCode> {
    let request = http_from_wasi_request(request)?.map(Body::new);
    let response = router
        .oneshot(request)
        .await
        .unwrap_or_else(|never| match never {});
    http_into_wasi_response(response)
}

/// Send an HTTP request using the same P3 executor as the server and database,
/// bounded by [`DEFAULT_HTTP_TIMEOUT`].
pub async fn send(request: Request<Body>) -> Result<Response<Body>, ErrorCode> {
    send_with_timeout(request, DEFAULT_HTTP_TIMEOUT).await
}

/// Send an HTTP request using the P3 executor with an explicit timeout.
pub async fn send_with_timeout(
    mut request: Request<Body>,
    timeout: Duration,
) -> Result<Response<Body>, ErrorCode> {
    // Retain a known body length for upstreams that require Content-Length.
    if !request
        .headers()
        .contains_key(axum::http::header::CONTENT_LENGTH)
        && let Some(length) = request.body().size_hint().exact()
    {
        request.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            axum::http::HeaderValue::from(length),
        );
    }
    let request = http_into_wasi_request(request)?;
    let send_fut = async { wasip3::http::client::send(request).await };
    let timeout_fut = async {
        wasip3::clocks::monotonic_clock::wait_for(duration_to_wasi_nanos(timeout)).await;
        Err(ErrorCode::ConnectionReadTimeout)
    };
    let response = (send_fut, timeout_fut).race().await?;
    Ok(http_from_wasi_response(response)?.map(Body::new))
}

/// Read a control-plane HTTP response with a bounded allocation and [`DEFAULT_HTTP_TIMEOUT`].
pub async fn read_body(response: Response<Body>) -> Result<axum::body::Bytes, axum::Error> {
    read_body_with_timeout(response, DEFAULT_HTTP_TIMEOUT).await
}

/// Read an HTTP response body with a bounded allocation (16 MiB) and explicit timeout.
pub async fn read_body_with_timeout(
    response: Response<Body>,
    timeout: Duration,
) -> Result<axum::body::Bytes, axum::Error> {
    read_body_with_timeout_max_bytes(response, timeout, 16 * 1024 * 1024).await
}

/// Read an HTTP response body with a caller-specified maximum byte limit and explicit timeout.
pub async fn read_body_with_timeout_max_bytes(
    response: Response<Body>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<axum::body::Bytes, axum::Error> {
    let read_fut = async { axum::body::to_bytes(response.into_body(), max_bytes).await };
    let timeout_fut = async {
        wasip3::clocks::monotonic_clock::wait_for(duration_to_wasi_nanos(timeout)).await;
        Err(axum::Error::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP response body read timed out",
        )))
    };
    (read_fut, timeout_fut).race().await
}
