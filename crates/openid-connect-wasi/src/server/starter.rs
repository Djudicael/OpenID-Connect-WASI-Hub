//! Server startup logic for native and WASM runtimes.

use crate::router;
use crate::state::{AppConfig, AppState};
use axum::Router;
#[cfg(not(target_arch = "wasm32"))]
use std::net::SocketAddr;

/// Assemble all sub-routers into the application router from env vars.
pub fn build_router() -> Router {
    let state = AppState::from_env();
    build_router_with_state(state)
}

/// Assemble all sub-routers with an explicitly-provided config.
/// Used by integration tests so each `TestApp` is fully isolated.
pub fn build_router_with_config(config: AppConfig) -> Router {
    let state = AppState::from_config(config);
    build_router_with_state(state)
}

pub fn build_router_with_state(state: AppState) -> Router {
    // Rate limiter shared state. In `local` mode this is a per-instance in-memory
    // safety net; in `proxy` mode the upstream gateway is expected to be the
    // production source of truth.
    let rate_limiter = std::sync::Arc::new(crate::middleware::rate_limit::RateLimiter::from_env());

    let app = Router::new()
        .merge(router::oidc::router())
        .merge(router::apikey::router())
        .merge(router::health::router())
        .merge(router::observability::router())
        .merge(router::organization_authorization::router())
        .merge(router::admin::router())
        .with_state(state.clone())
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer(crate::middleware::cors::cors_layer())
        .layer(axum::middleware::from_fn(
            crate::middleware::security_headers::security_headers_middleware,
        ))
        .layer(axum::middleware::from_fn(
            crate::middleware::rate_limit::rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn(
            crate::middleware::logging::logging_middleware,
        ))
        // Make the RateLimiter available to the middleware via extensions
        .layer(axum::Extension(rate_limiter));
    crate::middleware::observability::instrument(
        app,
        std::env::var("OIDC_OBSERVABILITY_TIMING").as_deref() == Ok("1"),
    )
}

/// Run the axum server on a TCP listener with graceful shutdown on SIGTERM.
#[cfg(not(target_arch = "wasm32"))]
pub async fn run_tcp(app: Router, addr: &str, port: u16) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(format!("{}:{}", addr, port)).await?;
    tracing::info!("Listening on {}:{}", addr, port);

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received, starting graceful shutdown");
}
