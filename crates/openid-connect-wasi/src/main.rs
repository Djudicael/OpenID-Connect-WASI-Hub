//! Native server entry point for the OpenID Connect WASI Hub.

#[cfg(not(target_arch = "wasm32"))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use openid_connect_wasi::state::AppState;

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if std::env::var("OIDC_LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("json"))
        .unwrap_or(false)
    {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(env_filter)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .try_init();
    }

    let state = AppState::from_env();
    let bind_address = state.config.bind_address.clone();
    let port = state.config.port;

    openid_connect_wasi::server::starter::run_tcp(
        openid_connect_wasi::server::starter::build_router_with_state(state),
        &bind_address,
        port,
    )
    .await
}

#[cfg(target_arch = "wasm32")]
fn main() {
    // WASM entry point is in lib.rs via the asynchronous WASI P3 HTTP handler
    panic!("native main should not be called on wasm32");
}
