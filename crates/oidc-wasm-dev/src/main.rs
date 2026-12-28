//! OIDC WASM Dev Orchestrator — spins up PostgreSQL, seeds data,
//! builds the admin frontend, compiles two WASM components, and exposes
//! them through a stable proxy port.
//! This mimics the production deployment where a reverse proxy fronts
//! one frontend WASI app and one backend WASI app on the same origin.
//!
//! Usage:
//!   cargo run -p oidc-wasm-dev -- start    # Start DB + build front + build two WASM apps + proxy
//!   cargo run -p oidc-wasm-dev -- stop     # Stop everything
//!   cargo run -p oidc-wasm-dev -- status   # Show status
//!   cargo run -p oidc-wasm-dev -- test     # Run smoke tests against a running WASM server
//!   cargo run -p oidc-wasm-dev -- smoke    # One-shot start → smoke tests → shutdown
//!   cargo run -p oidc-wasm-dev -- runtime-test  # Verify P3 HTTP, PostgreSQL and deadlines
//!   cargo run -p oidc-wasm-dev -- e2e      # Run Playwright E2E against the running WASM proxy
//!
//! Dev Credentials (seeded on first start):
//!   Admin login:    DEFAULT_EMAIL / DEFAULT_PASSWORD
//!
//! When the process exits (Ctrl-C), the PostgreSQL container is automatically dropped.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use oidc_core::traits::Hasher;
use rustainers::ImageName;
use rustainers::runner::Runner;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

mod runtime_tests;

// ─── Configuration ──────────────────────────────────────────────────────────

const DB_IMAGE: &str = "docker.io/library/postgres";
const DB_TAG: &str = "16-alpine";
const DB_USER: &str = "postgres";
const DB_PASSWORD: &str = "postgres";
const DB_NAME: &str = "oidc_hub";

const BACKEND_WASM: &str = "openid-connect-wasi";
const FRONTEND_WASM: &str = "oidc-admin-wasi";
const FRONTEND_DIR: &str = "front/admin";
const MIGRATIONS_DIR: &str = "migrations/postgresql";

const BIND_ADDRESS: &str = "0.0.0.0";
const DEFAULT_EMAIL_FALLBACK: &str = "admin@example.com";
const DEFAULT_PASSWORD_FALLBACK: &str = "Admin123";
const WASM_DEV_RUNTIME_STATE_FILE: &str = "oidc-hub-wasm-dev-runtime.json";

// ─── State ──────────────────────────────────────────────────────────────────

#[derive(Debug)]
struct WasmDevState {
    db_url: String,
    db_container: Option<rustainers::Container<rustainers::images::GenericImage>>,
    backend_port: u16,
    frontend_port: u16,
    proxy_port: u16,
    backend_wasmtime: Option<Child>,
    frontend_wasmtime: Option<Child>,
    proxy: Option<Child>,
}

impl WasmDevState {
    fn new(db_url: String, backend_port: u16, frontend_port: u16, proxy_port: u16) -> Self {
        Self {
            db_url,
            db_container: None,
            backend_port,
            frontend_port,
            proxy_port,
            backend_wasmtime: None,
            frontend_wasmtime: None,
            proxy: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WasmDevRuntimeInfo {
    db_url: String,
    backend_port: u16,
    frontend_port: u16,
    proxy_port: u16,
    playwright_base_url: String,
    default_email: String,
    default_password: String,
}

fn default_email() -> String {
    std::env::var("DEFAULT_EMAIL").unwrap_or_else(|_| DEFAULT_EMAIL_FALLBACK.to_string())
}

fn default_password() -> String {
    std::env::var("DEFAULT_PASSWORD").unwrap_or_else(|_| DEFAULT_PASSWORD_FALLBACK.to_string())
}

fn runtime_state_path() -> PathBuf {
    std::env::temp_dir().join(WASM_DEV_RUNTIME_STATE_FILE)
}

async fn write_runtime_state(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    let s = state.lock().await;
    let runtime = WasmDevRuntimeInfo {
        db_url: s.db_url.clone(),
        backend_port: s.backend_port,
        frontend_port: s.frontend_port,
        proxy_port: s.proxy_port,
        playwright_base_url: format!("http://localhost:{}", s.proxy_port),
        default_email: default_email(),
        default_password: default_password(),
    };
    drop(s);

    let bytes = serde_json::to_vec_pretty(&runtime)?;
    tokio::fs::write(runtime_state_path(), bytes)
        .await
        .context("failed to write wasm dev runtime state file")?;
    Ok(())
}

fn read_runtime_state() -> Result<WasmDevRuntimeInfo> {
    let path = runtime_state_path();
    let bytes = std::fs::read(&path).with_context(|| {
        format!(
            "failed to read wasm dev runtime state file at {}",
            path.display()
        )
    })?;
    let runtime = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "failed to parse wasm dev runtime state file at {}",
            path.display()
        )
    })?;
    Ok(runtime)
}

async fn remove_runtime_state_file() {
    let _ = tokio::fs::remove_file(runtime_state_path()).await;
}

// ─── Main ───────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let mut args = std::env::args();
    let _bin = args.next();
    let cmd = args.next().unwrap_or_else(|| "start".into());
    let extra_args: Vec<String> = args.collect();

    let state = Arc::new(Mutex::new(WasmDevState::new(
        String::new(),
        pick_port(8080),
        pick_port(3001),
        pick_port(3000),
    )));

    match cmd.as_str() {
        "start" => cmd_start(&state).await,
        "stop" => cmd_stop(&state).await,
        "status" => cmd_status(&state).await,
        "test" => cmd_test(&state).await,
        "smoke" => cmd_smoke(&state).await,
        "runtime-test" => runtime_tests::run(&state, &extra_args).await,
        "seed" => cmd_seed().await,
        "e2e" => cmd_e2e(extra_args).await,
        _ => {
            eprintln!(
                "Usage: cargo run -p oidc-wasm-dev -- [start|stop|status|test|smoke|runtime-test [--skip-build]|seed|e2e]"
            );
            std::process::exit(1);
        }
    }
}

// ─── Commands ───────────────────────────────────────────────────────────────

async fn cmd_start(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    prepare_environment(state).await?;

    let db_url = state.lock().await.db_url.clone();
    let proxy_port = state.lock().await.proxy_port;
    let backend_port = state.lock().await.backend_port;
    let frontend_port = state.lock().await.frontend_port;

    info!("═══════════════════════════════════════════════════════════════");
    info!("  WASM dev environment ready!");
    info!("");
    info!("  Proxy (use this):  http://localhost:{}", proxy_port);
    info!("  Frontend WASI:     http://localhost:{}", frontend_port);
    info!("  Backend WASI:      http://localhost:{}", backend_port);
    info!(
        "  Discovery:         http://localhost:{}/.well-known/openid-configuration",
        proxy_port
    );
    info!(
        "  Realm login page:  http://localhost:{}/realms/master/login",
        proxy_port
    );
    info!("  Database:          {}", db_url);
    info!("  Playwright:        http://localhost:{}", proxy_port);
    info!("  DEFAULT_EMAIL:     {}", default_email());
    info!("  DEFAULT_PASSWORD:  {}", default_password());
    info!("  Runtime file:      {}", runtime_state_path().display());
    info!("");
    info!("  Press Ctrl-C to stop (container auto-drops)");
    info!("═══════════════════════════════════════════════════════════════");

    tokio::signal::ctrl_c().await?;
    info!("Shutting down...");
    shutdown_all(state).await;

    Ok(())
}

async fn cmd_stop(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    shutdown_all(state).await;
    info!("Stopped.");
    Ok(())
}

async fn cmd_status(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    if let Ok(runtime) = read_runtime_state() {
        info!("DB URL:        {}", runtime.db_url);
        info!("Frontend Port: {}", runtime.frontend_port);
        info!("Backend Port:  {}", runtime.backend_port);
        info!("Proxy Port:    {}", runtime.proxy_port);
        info!("Playwright: {}", runtime.playwright_base_url);
        info!("DEFAULT_EMAIL: {}", runtime.default_email);
        info!("DEFAULT_PASSWORD: {}", runtime.default_password);
        info!("Runtime file: {}", runtime_state_path().display());
        return Ok(());
    }

    let s = state.lock().await;
    info!("DB URL:        {}", s.db_url);
    info!("Frontend Port: {}", s.frontend_port);
    info!("Backend Port:  {}", s.backend_port);
    info!("Proxy Port:    {}", s.proxy_port);
    info!("Container:     none");
    info!("Frontend WASI: none");
    info!("Backend WASI:  none");
    info!("Proxy:         none");
    Ok(())
}

async fn cmd_test(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    let base_url = proxy_base_url(state).await;
    run_smoke_tests(&base_url).await
}

async fn cmd_smoke(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    info!("Running full WASI smoke flow (start → smoke tests → shutdown)...");
    prepare_environment(state).await?;
    let base_url = proxy_base_url(state).await;
    let result = run_smoke_tests(&base_url).await;
    shutdown_all(state).await;
    result
}

/// Apply migrations and seed a caller-provided PostgreSQL database without
/// starting the host-side dev proxy or either Wasmtime process.
async fn cmd_seed() -> Result<()> {
    let db_url = std::env::var("OIDC_DATABASE_URL")
        .context("OIDC_DATABASE_URL is required for the seed command")?;
    let proxy_port = std::env::var("OIDC_PROXY_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8088);
    run_migrations(&db_url).await?;
    seed_data(&db_url, proxy_port).await
}

async fn prepare_environment(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    check_tools().await?;

    info!("═══════════════════════════════════════════════════════════════");
    info!("  OIDC WASM Dev Environment (two WASI apps behind one proxy)");
    info!("  Target: wasm32-wasip3  |  Runtime: wasmtime serve");
    info!("  Frontend: dedicated admin WASI app with embedded assets");
    info!("  Backend: dedicated OIDC/API WASI app");
    info!("═══════════════════════════════════════════════════════════════");

    let db_url = start_database(state).await?;
    {
        let mut s = state.lock().await;
        s.db_url = db_url.clone();
    }

    run_migrations(&db_url).await?;
    let proxy_port = state.lock().await.proxy_port;
    seed_data(&db_url, proxy_port).await?;
    build_frontend().await?;
    build_wasm_package(FRONTEND_WASM).await?;
    build_wasm_package(BACKEND_WASM).await?;
    start_frontend_wasmtime(state).await?;
    start_backend_wasmtime(state).await?;
    start_proxy(state).await?;
    write_runtime_state(state).await?;

    Ok(())
}

async fn proxy_base_url(state: &Arc<Mutex<WasmDevState>>) -> String {
    let port: u16 = if let Some(port) = std::env::var("OIDC_PROXY_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        port
    } else if let Ok(runtime) = read_runtime_state() {
        runtime.proxy_port
    } else {
        state.lock().await.proxy_port
    };

    format!("http://localhost:{}", port)
}

async fn run_smoke_tests(base_url: &str) -> Result<()> {
    info!("Running smoke tests against {}...", base_url);

    let client = reqwest::Client::new();
    let admin_email = default_email();
    let admin_password = default_password();
    let mut passed = 0u32;
    let mut failed = 0u32;

    match client.get(format!("{}/health", base_url)).send().await {
        Ok(resp) if resp.status().is_success() => {
            info!("  ✓ GET /health → {}", resp.status());
            passed += 1;
        }
        Ok(resp) => {
            warn!("  ✗ GET /health → {} (expected 200)", resp.status());
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ GET /health → connection failed: {}", e);
            failed += 1;
        }
    }

    match client
        .get(format!("{}/.well-known/openid-configuration", base_url))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            let has_issuer = body.get("issuer").is_some();
            let has_algs = body.get("id_token_signing_alg_values_supported").is_some();
            if has_issuer && has_algs {
                info!("  ✓ GET /.well-known/openid-configuration → valid");
                passed += 1;
            } else {
                warn!("  ✗ GET /.well-known/openid-configuration → missing fields");
                failed += 1;
            }
        }
        Ok(resp) => {
            warn!(
                "  ✗ GET /.well-known/openid-configuration → {}",
                resp.status()
            );
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ GET /.well-known/openid-configuration → {}", e);
            failed += 1;
        }
    }

    match client.get(format!("{}/oidc/jwks", base_url)).send().await {
        Ok(resp) if resp.status().is_success() => {
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            let keys = body.get("keys").and_then(|k| k.as_array());
            if let Some(keys) = keys {
                let has_rsa = keys
                    .iter()
                    .any(|k| k.get("kty").map(|v| v == "RSA").unwrap_or(false));
                let has_okp = keys
                    .iter()
                    .any(|k| k.get("kty").map(|v| v == "OKP").unwrap_or(false));
                info!(
                    "  ✓ GET /oidc/jwks → {} keys (RSA: {}, EdDSA: {})",
                    keys.len(),
                    has_rsa,
                    has_okp
                );
                passed += 1;
            } else {
                warn!("  ✗ GET /oidc/jwks → no keys array");
                failed += 1;
            }
        }
        Ok(resp) => {
            warn!("  ✗ GET /oidc/jwks → {}", resp.status());
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ GET /oidc/jwks → {}", e);
            failed += 1;
        }
    }

    match client
        .post(format!("{}/oidc/login", base_url))
        .json(&serde_json::json!({
            "email": admin_email,
            "password": admin_password,
            "client_id": "admin-ui"
        }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            let has_tokens = body.get("access_token").is_some() && body.get("id_token").is_some();
            if has_tokens {
                info!("  ✓ POST /oidc/login → tokens issued");
                passed += 1;
            } else {
                warn!("  ✗ POST /oidc/login → missing tokens");
                failed += 1;
            }
        }
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            warn!("  ✗ POST /oidc/login → {} : {}", status, body);
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ POST /oidc/login → {}", e);
            failed += 1;
        }
    }

    match client
        .get(format!(
            "{}/realms/master/.well-known/openid-configuration",
            base_url
        ))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            let issuer = body.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
            if issuer.contains("/realms/master") {
                info!(
                    "  ✓ GET /realms/master/.well-known/openid-configuration → realm-scoped issuer"
                );
                passed += 1;
            } else {
                warn!("  ✗ realm discovery issuer missing realm path: {}", issuer);
                failed += 1;
            }
        }
        Ok(resp) => {
            warn!(
                "  ✗ GET /realms/master/.well-known/openid-configuration → {}",
                resp.status()
            );
            failed += 1;
        }
        Err(e) => {
            warn!(
                "  ✗ GET /realms/master/.well-known/openid-configuration → {}",
                e
            );
            failed += 1;
        }
    }

    match client
        .get(format!("{}/realms/master/login", base_url))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let body = resp.text().await.unwrap_or_default();
            if body.contains("<!DOCTYPE html>") && body.contains("<form") {
                info!("  ✓ GET /realms/master/login → branded HTML page");
                passed += 1;
            } else {
                warn!("  ✗ GET /realms/master/login → missing HTML or form");
                failed += 1;
            }
        }
        Ok(resp) => {
            warn!("  ✗ GET /realms/master/login → {}", resp.status());
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ GET /realms/master/login → {}", e);
            failed += 1;
        }
    }

    match client.get(format!("{}/", base_url)).send().await {
        Ok(resp) if resp.status().is_success() => {
            let body = resp.text().await.unwrap_or_default();
            if body.contains("<!DOCTYPE html>") {
                info!("  ✓ GET / → Admin UI HTML served");
                passed += 1;
            } else {
                warn!("  ✗ GET / → missing HTML");
                failed += 1;
            }
        }
        Ok(resp) => {
            warn!("  ✗ GET / → {}", resp.status());
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ GET / → {}", e);
            failed += 1;
        }
    }

    match client.get(format!("{}/users", base_url)).send().await {
        Ok(resp) if resp.status().is_success() => {
            let body = resp.text().await.unwrap_or_default();
            if body.contains("<!DOCTYPE html>") {
                info!("  ✓ GET /users → SPA fallback served by embedded admin UI");
                passed += 1;
            } else {
                warn!("  ✗ GET /users → missing HTML");
                failed += 1;
            }
        }
        Ok(resp) => {
            warn!("  ✗ GET /users → {}", resp.status());
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ GET /users → {}", e);
            failed += 1;
        }
    }

    match client.get(format!("{}/js/index.js", base_url)).send().await {
        Ok(resp) if resp.status().is_success() => {
            info!("  ✓ GET /js/index.js → embedded admin JS served");
            passed += 1;
        }
        Ok(resp) => {
            warn!("  ✗ GET /js/index.js → {}", resp.status());
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ GET /js/index.js → {}", e);
            failed += 1;
        }
    }

    match client
        .get(format!("{}/style/bundle.css", base_url))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            info!("  ✓ GET /style/bundle.css → embedded admin CSS served");
            passed += 1;
        }
        Ok(resp) => {
            warn!("  ✗ GET /style/bundle.css → {}", resp.status());
            failed += 1;
        }
        Err(e) => {
            warn!("  ✗ GET /style/bundle.css → {}", e);
            failed += 1;
        }
    }

    info!("");
    info!("═══════════════════════════════════════════════════════════════");
    info!("  Smoke test results: {} passed, {} failed", passed, failed);
    if failed == 0 {
        info!("  All tests passed! ✓");
    } else {
        warn!(
            "  Some tests failed. Is the server running? Try: cargo run -p oidc-wasm-dev -- start"
        );
    }
    info!("═══════════════════════════════════════════════════════════════");

    if failed > 0 {
        anyhow::bail!("WASI smoke tests failed: {failed} check(s) failed");
    }

    Ok(())
}

async fn cmd_e2e(extra_args: Vec<String>) -> Result<()> {
    check_tools().await?;

    let runtime = read_runtime_state().context(
        "No running oidc-wasm-dev runtime state found. Start the stack first with `cargo run -p oidc-wasm-dev -- start`.",
    )?;

    info!(
        "Running Playwright E2E against {} with DEFAULT_EMAIL={}...",
        runtime.playwright_base_url, runtime.default_email
    );

    let mut cmd = Command::new("npm");
    cmd.arg("exec")
        .arg("--")
        .arg("playwright")
        .arg("test")
        .arg("--config=playwright.config.js")
        .current_dir(std::path::Path::new(FRONTEND_DIR))
        .env("PLAYWRIGHT_BASE_URL", &runtime.playwright_base_url)
        .env("DEFAULT_EMAIL", &runtime.default_email)
        .env("DEFAULT_PASSWORD", &runtime.default_password)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    for arg in extra_args.into_iter().filter(|arg| arg != "--") {
        if let Some(stripped) = arg.strip_prefix("front/admin/") {
            cmd.arg(stripped);
        } else {
            cmd.arg(arg);
        }
    }

    let status = cmd.status().await.context("failed to run Playwright E2E")?;
    if !status.success() {
        anyhow::bail!("Playwright E2E failed with exit code {:?}", status.code());
    }

    Ok(())
}

// ─── Tool Checks ───────────────────────────────────────────────────────────

async fn check_tools() -> Result<()> {
    let podman_check = Command::new("podman")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    if podman_check.is_err() || !podman_check.unwrap().success() {
        anyhow::bail!(
            "podman is required but not found. Install it first:\n  sudo apt-get install -y podman"
        );
    }

    let wasmtime_check = Command::new("wasmtime")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    if wasmtime_check.is_err() || !wasmtime_check.unwrap().success() {
        anyhow::bail!(
            "wasmtime is required but not found. Install it first:\n  curl https://wasmtime.dev/install.sh -sSf | bash"
        );
    }

    Ok(())
}

// ─── Database ───────────────────────────────────────────────────────────────

async fn start_database(state: &Arc<Mutex<WasmDevState>>) -> Result<String> {
    info!("Starting PostgreSQL container via rustainers...");

    let runner = Runner::podman().context("Failed to create Podman runner")?;

    let image_name = ImageName::new_with_tag(DB_IMAGE, DB_TAG);
    let mut image = rustainers::images::GenericImage::new(image_name);
    image.add_env_var("POSTGRES_DB", DB_NAME);
    image.add_env_var("POSTGRES_USER", DB_USER);
    image.add_env_var("POSTGRES_PASSWORD", DB_PASSWORD);
    image.add_port_mapping(5432);
    image.set_container_name("oidc-hub-wasm-postgres");

    let container = runner
        .start(image)
        .await
        .context("Failed to start PostgreSQL container")?;

    let host_port = container
        .host_port(5432)
        .await
        .context("Failed to get host port from container")?;

    let db_url = format!(
        "postgresql://{DB_USER}:{DB_PASSWORD}@localhost:{host_port}/{DB_NAME}?sslmode=disable"
    );

    info!("Container started on host port {host_port}, waiting for PostgreSQL...");

    wait_for_postgres(&db_url).await?;

    {
        let mut s = state.lock().await;
        s.db_container = Some(container);
    }

    info!("PostgreSQL is ready: {}", db_url);
    Ok(db_url)
}

async fn wait_for_postgres(url: &str) -> Result<()> {
    let config = wasi_pg_client::Config::from_uri(url).context("invalid database URL")?;
    let start = std::time::Instant::now();
    let timeout = Duration::from_secs(60);

    loop {
        if start.elapsed() > timeout {
            anyhow::bail!("PostgreSQL did not become ready within 60s");
        }

        match wasi_pg_client::Connection::connect(&config).await {
            Ok(mut conn) => match conn.query("SELECT 1").await {
                Ok(_) => return Ok(()),
                Err(e) => {
                    debug!("query failed: {e}, retrying...");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            },
            Err(e) => {
                debug!("connect failed: {e}, retrying...");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}

// ─── Migrations ─────────────────────────────────────────────────────────────

async fn run_migrations(db_url: &str) -> Result<()> {
    info!("Running database migrations...");

    let config = wasi_pg_client::Config::from_uri(db_url).context("invalid database URL")?;
    let mut conn = wasi_pg_client::Connection::connect(&config)
        .await
        .context("failed to connect to database for migrations")?;
    conn.execute("SET lock_timeout = '10s'")
        .await
        .context("failed to configure the migration lock timeout")?;
    conn.query("SELECT pg_advisory_lock(734662019)")
        .await
        .context("failed to acquire the migration lock within 10s")?;

    let migrations_dir = std::path::Path::new(MIGRATIONS_DIR);
    if !migrations_dir.exists() {
        anyhow::bail!(
            "migrations directory not found: {}",
            migrations_dir.display()
        );
    }

    conn.query(
        r#"
        CREATE TABLE IF NOT EXISTS _migrations (
            id SERIAL PRIMARY KEY,
            filename TEXT NOT NULL UNIQUE,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    "#,
    )
    .await
    .context("failed to create _migrations table")?;

    let mut entries: Vec<_> = std::fs::read_dir(migrations_dir)?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.ends_with(".sql")
        })
        .collect();

    entries.sort_by_key(|e| {
        let name = e.file_name().to_string_lossy().to_string();
        name.split_once('_')
            .and_then(|(prefix, _)| prefix.strip_prefix('V'))
            .and_then(|num| num.parse::<u32>().ok())
            .unwrap_or(0)
    });

    for entry in entries {
        let filename = entry.file_name().to_string_lossy().to_string();

        let check = conn
            .query_params(
                "SELECT 1 FROM _migrations WHERE filename = $1",
                &[&filename],
            )
            .await?;
        if !check.into_rows().is_empty() {
            debug!("skip {filename} (already applied)");
            continue;
        }

        let path = entry.path();
        let sql = std::fs::read_to_string(&path)?;

        info!("apply {filename}");
        conn.execute("BEGIN").await?;
        let migration_result: Result<()> = async {
            conn.batch_execute(&sql)
                .await
                .with_context(|| format!("failed to apply {filename}"))?;
            conn.execute_params(
                "INSERT INTO _migrations (filename) VALUES ($1)",
                &[&filename],
            )
            .await?;
            Ok(())
        }
        .await;
        if let Err(error) = migration_result {
            let _ = conn.execute("ROLLBACK").await;
            return Err(error);
        }
        conn.execute("COMMIT").await?;

        info!("applied {filename} ok");
    }

    info!("Migrations complete.");
    Ok(())
}

// ─── Seed Data ──────────────────────────────────────────────────────────────

async fn seed_data(db_url: &str, proxy_port: u16) -> Result<()> {
    info!("Seeding dev data...");

    let config = wasi_pg_client::Config::from_uri(db_url).context("invalid database URL")?;
    let hasher = oidc_core::traits::hasher::Argon2idHasher::new();
    let seeded_admin_email = default_email();
    let seeded_admin_password = default_password();

    // 1. Realm
    info!("Step 1/5: realm...");
    let realm_id = {
        let pg_conn = wasi_pg_client::Connection::connect(&config)
            .await
            .context("seed: connect for realm")?;
        let mut conn = oidc_repository::Connection::from_pg_client(pg_conn);
        let repo = oidc_repository::repositories::realm_repo::RealmRepo;
        match repo.find_by_name(&mut conn, "master").await {
            Ok(Some(realm)) => realm.id,
            Ok(None) => {
                let id = oidc_core::utils::generate_uuid_v7();
                let realm = oidc_core::models::Realm {
                    id,
                    name: "master".into(),
                    display_name: "Master Realm".into(),
                    enabled: true,
                    config: serde_json::Value::Object(serde_json::Map::new()),
                    deleted_at: None,
                };
                repo.create(&mut conn, &realm)
                    .await
                    .map_err(|e| anyhow::anyhow!("realm create: {e}"))?;
                info!("Created 'master' realm");
                id
            }
            Err(e) => return Err(anyhow::anyhow!("realm lookup: {e}")),
        }
    };

    // 2. Admin user
    info!("Step 2/5: admin user...");
    let user_id = {
        let pg_conn = wasi_pg_client::Connection::connect(&config)
            .await
            .context("seed: connect for user")?;
        let mut conn = oidc_repository::Connection::from_pg_client(pg_conn);
        let repo = oidc_repository::repositories::user_repo::UserRepo;
        match repo
            .find_by_email(&mut conn, realm_id, &seeded_admin_email)
            .await
        {
            Ok(Some(mut user)) => {
                user.password_hash = Some(
                    hasher
                        .hash(&seeded_admin_password)
                        .map_err(|e| anyhow::anyhow!("hash failed: {e}"))?,
                );
                user.email_verified = true;
                user.enabled = true;
                user.updated_at = jiff::Timestamp::now();
                repo.update(&mut conn, &user)
                    .await
                    .map_err(|e| anyhow::anyhow!("user update: {e}"))?;
                info!(
                    "Updated admin user ({} / {})",
                    seeded_admin_email, seeded_admin_password
                );
                user.id
            }
            Ok(None) => {
                let id = oidc_core::utils::generate_uuid_v7();
                let password_hash = hasher
                    .hash(&seeded_admin_password)
                    .map_err(|e| anyhow::anyhow!("hash failed: {e}"))?;
                let user = oidc_core::models::User {
                    id,
                    realm_id,
                    email: seeded_admin_email.clone(),
                    email_verified: true,
                    username: Some("admin".into()),
                    password_hash: Some(password_hash),
                    given_name: Some("Admin".into()),
                    family_name: Some("User".into()),
                    middle_name: None,
                    nickname: None,
                    preferred_username: None,
                    profile: None,
                    picture: None,
                    website: None,
                    gender: None,
                    birthdate: None,
                    zoneinfo: None,
                    phone_number: None,
                    phone_number_verified: None,
                    street_address: None,
                    locality: None,
                    region: None,
                    postal_code: None,
                    country: None,
                    locale: "en".into(),
                    attributes: serde_json::Value::Object(serde_json::Map::new()),
                    enabled: true,
                    deleted_at: None,
                    updated_at: jiff::Timestamp::now(),
                };
                repo.create(&mut conn, &user)
                    .await
                    .map_err(|e| anyhow::anyhow!("user create: {e}"))?;
                info!(
                    "Created admin user ({} / {})",
                    seeded_admin_email, seeded_admin_password
                );
                id
            }
            Err(e) => return Err(anyhow::anyhow!("user lookup: {e}")),
        }
    };

    // Assign full realm-admin role to the seeded admin user (matches oidc-dev).
    {
        let pg_conn = wasi_pg_client::Connection::connect(&config)
            .await
            .context("seed: connect for admin role")?;
        let mut conn = oidc_repository::Connection::from_pg_client(pg_conn);
        let role_repo = oidc_repository::repositories::role_repo::RoleRepo;
        let role = match role_repo
            .find_by_name(&mut conn, realm_id, "realm-admin")
            .await?
        {
            Some(role) => role,
            None => {
                let now = jiff::Timestamp::now();
                let role = oidc_core::models::Role {
                    id: oidc_core::utils::generate_uuid_v7(),
                    realm_id,
                    name: "realm-admin".into(),
                    description: Some("Full realm administrator".into()),
                    permissions: vec!["admin".into()],
                    created_at: now,
                    updated_at: now,
                    client_id: None,
                };
                role_repo.create(&mut conn, &role).await?;
                role
            }
        };
        oidc_repository::repositories::user_role_repo::UserRoleRepo
            .assign(&mut conn, user_id, role.id)
            .await?;
    }

    // 3. Clients
    info!("Step 3/5: OIDC clients...");
    {
        let pg_conn = wasi_pg_client::Connection::connect(&config)
            .await
            .context("seed: connect for client")?;
        let mut conn = oidc_repository::Connection::from_pg_client(pg_conn);
        let repo = oidc_repository::repositories::client_repo::ClientRepo;

        // Public client (admin-ui)
        if let Some(mut existing_client) = repo.find_by_client_id(&mut conn, "admin-ui").await? {
            if !existing_client
                .allowed_scopes
                .iter()
                .any(|scope| scope == "admin")
            {
                existing_client.allowed_scopes.push("admin".into());
                repo.update(&mut conn, &existing_client)
                    .await
                    .map_err(|e| anyhow::anyhow!("client update: {e}"))?;
                info!("Updated 'admin-ui' public OIDC client to include the admin scope");
            }
        } else {
            let id = oidc_core::utils::generate_uuid_v7();
            let client = oidc_core::models::Client {
                id,
                realm_id,
                client_id: "admin-ui".into(),
                client_type: oidc_core::models::ClientType::Public,
                client_secret_hash: None,
                name: "Admin UI".into(),
                redirect_uris: vec![
                    format!("http://localhost:{}/callback", proxy_port),
                    format!("http://localhost:{}/admin/callback", proxy_port),
                ],
                allowed_scopes: vec![
                    "openid".into(),
                    "profile".into(),
                    "email".into(),
                    "admin".into(),
                ],
                allowed_grant_types: vec!["authorization_code".into(), "refresh_token".into()],
                pkce_required: true,
                enabled: true,
                deleted_at: None,
                token_endpoint_auth_method: "none".into(),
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
                response_modes: vec!["query".to_string(), "fragment".to_string()],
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
            repo.create(&mut conn, &client)
                .await
                .map_err(|e| anyhow::anyhow!("client create: {e}"))?;
            info!("Created 'admin-ui' public OIDC client");
        }

        // Confidential client (for client_credentials flow / load testing)
        if repo
            .find_by_client_id(&mut conn, "test-service")
            .await?
            .is_none()
        {
            let id = oidc_core::utils::generate_uuid_v7();
            let client_secret_hash = oidc_core::traits::hash_client_secret("test-service-secret")
                .map_err(|e| anyhow::anyhow!("hash failed: {e}"))?;
            let client = oidc_core::models::Client {
                id,
                realm_id,
                client_id: "test-service".into(),
                client_type: oidc_core::models::ClientType::Confidential,
                client_secret_hash: Some(client_secret_hash),
                name: "Test Service (client_credentials)".into(),
                redirect_uris: vec![],
                allowed_scopes: vec!["openid".into(), "profile".into(), "email".into()],
                allowed_grant_types: vec!["client_credentials".into()],
                pkce_required: false,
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
                response_modes: vec!["query".to_string(), "fragment".to_string()],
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
            repo.create(&mut conn, &client)
                .await
                .map_err(|e| anyhow::anyhow!("client create: {e}"))?;
            info!(
                "Created 'test-service' confidential client (client_id: test-service, client_secret: test-service-secret)"
            );
        }
    }

    // 4. API key — best effort
    info!("Step 4/5: admin API key...");
    let api_key_result = tokio::time::timeout(Duration::from_secs(10), async {
        let pg_conn = wasi_pg_client::Connection::connect(&config)
            .await
            .context("seed: connect for api key")?;
        let mut conn = oidc_repository::Connection::from_pg_client(pg_conn);

        let repo = oidc_repository::repositories::api_key_repo::ApiKeyRepo;
        let existing = repo
            .find_by_realm(&mut conn, realm_id, false)
            .await
            .map_err(|e| anyhow::anyhow!("api key lookup: {e}"))?;
        if !existing.is_empty() {
            info!("Admin API key already exists.");
            return Ok::<_, anyhow::Error>(());
        }

        let (_api_key, raw_key) = oidc_apikey::ApiKeyService::generate_key(
            &mut conn,
            realm_id,
            "WASM Dev Admin Key".into(),
            vec!["admin".into()],
            None,
            Some(user_id),
        )
        .await
        .map_err(|e| anyhow::anyhow!("api key generate: {e}"))?;

        info!("═══════════════════════════════════════════════════════════════");
        info!("  ADMIN API KEY (save this — shown only once):");
        info!("  {}", raw_key);
        info!("═══════════════════════════════════════════════════════════════");
        Ok::<_, anyhow::Error>(())
    })
    .await;

    match api_key_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("API key seed failed (non-fatal): {e}"),
        Err(_) => warn!("API key seed timed out (non-fatal), continuing..."),
    }

    // 5. Print dev credentials summary
    info!("Step 5/5: dev credentials summary...");
    info!("═══════════════════════════════════════════════════════════════");
    info!("  Dev Credentials:");
    info!("");
    info!("  Admin login:");
    info!("    Email:    {}", default_email());
    info!("    Password: {}", default_password());
    info!("");
    info!("  Confidential client (client_credentials):");
    info!("    Client ID:     test-service");
    info!("    Client Secret: test-service-secret");
    info!("");
    info!("  Note: JWT signing keys are auto-generated on startup.");
    info!("  Tokens are invalidated on server restart.");
    info!("═══════════════════════════════════════════════════════════════");

    info!("Seed data complete.");
    Ok(())
}

// ─── WASM Build ─────────────────────────────────────────────────────────────

async fn build_wasm_package(package: &str) -> Result<()> {
    info!("Building WASM component `{package}` (wasm32-wasip3)...");

    let build = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "-p",
            package,
            "--target",
            "wasm32-wasip3",
            "--release",
        ])
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to build WASM component `{package}`"))?;

    let output = build.wait_with_output().await?;
    if !output.status.success() {
        anyhow::bail!(
            "WASM build failed for `{package}` (exit code: {:?})",
            output.status.code()
        );
    }
    info!("WASM component `{package}` built.");
    Ok(())
}

fn wasm_component_path(package: &str) -> String {
    format!(
        "target/wasm32-wasip3/release/{}.wasm",
        package.replace('-', "_")
    )
}

// ─── Wasmtime Serve ─────────────────────────────────────────────────────────

fn wasmtime_serve_command(bind_address: &str, port: u16) -> Command {
    let mut command = Command::new("wasmtime");
    command
        .arg("serve")
        .args(["-W", "component-model-async=y"])
        .arg("--addr")
        .arg(format!("{bind_address}:{port}"))
        .args(["--max-instance-reuse-count", "1000"])
        .args(["--idle-instance-timeout", "300s"])
        .args(["-S", "cli=y", "-S", "p3=y"])
        .args(["-S", "inherit-env=y", "-S", "inherit-network=y"])
        .args(["-S", "tcp=y", "-S", "allow-ip-name-lookup=y"]);
    command
}

async fn start_backend_wasmtime(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    let port = {
        let s = state.lock().await;
        s.backend_port
    };
    let (db_url, proxy_port) = {
        let s = state.lock().await;
        (s.db_url.clone(), s.proxy_port)
    };

    let encryption_key =
        "2a3131371e4b5559606b70777e858f969da4acb3babec5ccc3cdd5dddbe3e9f0".to_string();
    let pairwise_salt =
        "0000000000000000000000000000000000000000000000000000000000000000".to_string();

    // Generate deterministic dev signing keys so all backend WASM instances share the
    // same keys. Without this, wasmtime serve creates fresh instances per
    // request and random startup keys break token verification (SSO fails).
    let (rsa_pem, ed25519_pem) = generate_dev_signing_keys().await?;

    let wasm_path = wasm_component_path(BACKEND_WASM);

    info!("Starting backend WASM via wasmtime serve on port {port}...");

    let mut cmd = wasmtime_serve_command(BIND_ADDRESS, port);
    cmd.arg("--env")
        .arg(format!("OIDC_DATABASE_URL={db_url}"))
        .arg("--env")
        .arg(format!("OIDC_SERVER_PORT={}", port))
        .arg("--env")
        .arg(format!("OIDC_SERVER_BIND_ADDRESS={}", BIND_ADDRESS))
        .arg("--env")
        .arg(format!("OIDC_ENCRYPTION_KEY={encryption_key}"))
        .arg("--env")
        .arg(format!("OIDC_PAIRWISE_SALT={pairwise_salt}"))
        .arg("--env")
        .arg(format!("OIDC_SIGNING_KEY={rsa_pem}"))
        .arg("--env")
        .arg("OIDC_SIGNING_KID=key-1")
        .arg("--env")
        .arg(format!("OIDC_ED25519_KEY={ed25519_pem}"))
        .arg("--env")
        .arg("OIDC_ED25519_KID=ed-key-1")
        .arg("--env")
        .arg(format!("OIDC_ISSUER=http://localhost:{}", proxy_port))
        .arg("--env")
        .arg("OIDC_RATE_LIMIT_MAX=1000")
        .arg("--env")
        .arg("OIDC_RATE_LIMIT_WINDOW_SECS=60")
        .arg("--env")
        .arg("RUST_LOG=trace")
        .arg(&wasm_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to start backend wasmtime serve")?;

    let stderr = child.stderr.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    tokio::spawn(stream_logs("backend-wasm", stderr));
    tokio::spawn(stream_logs("backend-wasm-out", stdout));

    let health_url = format!("http://127.0.0.1:{port}/health");
    wait_for_http(&health_url, 30).await?;

    {
        let mut s = state.lock().await;
        s.backend_wasmtime = Some(child);
    }

    info!("Backend WASM ready at http://localhost:{port}");
    Ok(())
}

async fn start_frontend_wasmtime(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    let port = {
        let s = state.lock().await;
        s.frontend_port
    };

    let wasm_path = wasm_component_path(FRONTEND_WASM);

    info!("Starting frontend WASM via wasmtime serve on port {port}...");

    let mut cmd = wasmtime_serve_command(BIND_ADDRESS, port);
    cmd.arg("--env")
        .arg("RUST_LOG=trace")
        .arg(&wasm_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to start frontend wasmtime serve")?;

    let stderr = child.stderr.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    tokio::spawn(stream_logs("frontend-wasm", stderr));
    tokio::spawn(stream_logs("frontend-wasm-out", stdout));

    let url = format!("http://127.0.0.1:{port}/");
    wait_for_http(&url, 30).await?;

    {
        let mut s = state.lock().await;
        s.frontend_wasmtime = Some(child);
    }

    info!("Frontend WASM ready at http://localhost:{port}");
    Ok(())
}

// ─── Frontend Build ─────────────────────────────────────────────────────────

async fn build_frontend() -> Result<()> {
    info!("Building frontend for compile-time embedding...");

    let frontend_dir = std::path::Path::new(FRONTEND_DIR);
    if !frontend_dir.exists() {
        anyhow::bail!("frontend directory not found: {}", frontend_dir.display());
    }

    info!("Running npm install (this may take a while on first run)...");
    let npm_install = Command::new("npm")
        .arg("install")
        .current_dir(frontend_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("failed to run npm install")?;

    let output = npm_install.wait_with_output().await?;
    if !output.status.success() {
        anyhow::bail!("npm install failed (exit code: {:?})", output.status.code());
    }
    info!("npm install complete.");

    info!("Running node buildJs.js...");
    let build = Command::new("node")
        .arg("buildJs.js")
        .current_dir(frontend_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("failed to run node buildJs.js")?;

    let output = build.wait_with_output().await?;
    if !output.status.success() {
        anyhow::bail!(
            "frontend build failed (exit code: {:?})",
            output.status.code()
        );
    }
    info!("node buildJs.js complete.");

    info!("Frontend built to {}/dist/", FRONTEND_DIR);
    Ok(())
}

// ─── Proxy ──────────────────────────────────────────────────────────────────

async fn start_proxy(state: &Arc<Mutex<WasmDevState>>) -> Result<()> {
    let (backend_port, frontend_port, proxy_port) = {
        let s = state.lock().await;
        (s.backend_port, s.frontend_port, s.proxy_port)
    };

    info!("Starting proxy on port {proxy_port}...");

    let proxy_modules_dir = std::env::temp_dir().join("oidc-wasm-proxy-modules");
    if !proxy_modules_dir.join("node_modules/http-proxy").exists() {
        info!("Installing http-proxy into temp directory...");
        let npm_install = Command::new("npm")
            .args([
                "install",
                "--prefix",
                &proxy_modules_dir.to_string_lossy(),
                "http-proxy",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("failed to run npm install http-proxy")?;

        let output = npm_install.wait_with_output().await?;
        if !output.status.success() {
            warn!(
                "npm install http-proxy failed (exit code: {:?})",
                output.status.code()
            );
        }
    }

    let proxy_script = format!(
        r#"
const path = require('path');
const nodePaths = (process.env.NODE_PATH || '').split(path.delimiter).filter(Boolean);
nodePaths.forEach(p => {{ if (!module.paths.includes(p)) module.paths.unshift(p); }});

const http = require('http');
const httpProxy = require('http-proxy');

const proxy = httpProxy.createProxyServer({{}});
const PROXY_PORT = {proxy_port};
const BACKEND_PORT = {backend_port};
const FRONTEND_PORT = {frontend_port};
const BIND_ADDRESS = '{bind}';

const server = http.createServer((req, res) => {{
    if (req.method === 'OPTIONS') {{
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-CSRF-Token');
        res.setHeader('Access-Control-Max-Age', '86400');
        res.writeHead(200);
        res.end();
        return;
    }}

    const realmSegments = req.url.split('?')[0].split('/').filter(Boolean);
    const isRealmBackendRoute = realmSegments[0] === 'realms'
        && realmSegments.length >= 3
        && ['login', '.well-known', 'protocol'].includes(realmSegments[2]);
    const isBackend = req.url.startsWith('/api/')
        || req.url.startsWith('/oidc/')
        || req.url.startsWith('/.well-known/')
        || req.url.startsWith('/health')
        || isRealmBackendRoute;
    const target = isBackend ? `http://127.0.0.1:${{BACKEND_PORT}}` : `http://127.0.0.1:${{FRONTEND_PORT}}`;
    console.log(`[proxy] ${{req.method}} ${{req.url}} -> ${{isBackend ? 'BACKEND' : 'FRONTEND'}} (${{target}})`);
    proxy.web(req, res, {{ target }}, (err) => {{
        console.error('Proxy error:', err.message);
        if (!res.headersSent) {{
            res.writeHead(502);
            res.end('Bad Gateway');
        }}
    }});
}});

proxy.on('proxyRes', (proxyRes, req, res) => {{
    proxyRes.headers['access-control-allow-origin'] = '*';
    proxyRes.headers['access-control-allow-methods'] = 'GET, POST, PUT, DELETE, OPTIONS';
    proxyRes.headers['access-control-allow-headers'] = 'Content-Type, Authorization, X-API-Key, X-CSRF-Token';
}});

server.on('upgrade', (req, socket, head) => {{
    proxy.ws(req, socket, head, {{ target: `http://127.0.0.1:${{FRONTEND_PORT}}` }});
}});

proxy.on('error', (err, req, res) => {{
    if (res && !res.headersSent) {{
        res.writeHead(502);
        res.end('Bad Gateway');
    }}
}});

server.listen(PROXY_PORT, BIND_ADDRESS, () => {{
    console.log(`Proxy running at http://${{BIND_ADDRESS}}:${{PROXY_PORT}}`);
    console.log(`Routing frontend to http://127.0.0.1:${{FRONTEND_PORT}}`);
    console.log(`Routing backend to http://127.0.0.1:${{BACKEND_PORT}}`);
}});
"#,
        proxy_port = proxy_port,
        backend_port = backend_port,
        frontend_port = frontend_port,
        bind = BIND_ADDRESS,
    );

    let proxy_path = std::env::temp_dir().join("oidc-wasm-proxy.js");
    tokio::fs::write(&proxy_path, proxy_script)
        .await
        .context("failed to write proxy script")?;

    let mut cmd = Command::new("node");
    cmd.arg(&proxy_path)
        .env(
            "NODE_PATH",
            proxy_modules_dir
                .join("node_modules")
                .to_string_lossy()
                .to_string(),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("failed to start proxy")?;

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    tokio::spawn(stream_logs("proxy", stderr));
    tokio::spawn(stream_logs("proxy-out", stdout));

    let url = format!("http://127.0.0.1:{proxy_port}");
    wait_for_http(&url, 10).await?;

    {
        let mut s = state.lock().await;
        s.proxy = Some(child);
    }

    info!("Proxy ready at http://localhost:{proxy_port}");
    Ok(())
}

// ─── Shutdown ───────────────────────────────────────────────────────────────

async fn shutdown_all(state: &Arc<Mutex<WasmDevState>>) {
    let mut s = state.lock().await;

    if let Some(mut proxy) = s.proxy.take() {
        info!("Stopping proxy...");
        let _ = proxy.kill().await;
    }

    if let Some(mut frontend_wasmtime) = s.frontend_wasmtime.take() {
        info!("Stopping frontend WASM...");
        let _ = frontend_wasmtime.kill().await;
    }

    if let Some(mut backend_wasmtime) = s.backend_wasmtime.take() {
        info!("Stopping backend WASM...");
        let _ = backend_wasmtime.kill().await;
    }

    if s.db_container.take().is_some() {
        info!("PostgreSQL container dropped.");
    }

    let proxy_path = std::env::temp_dir().join("oidc-wasm-proxy.js");
    let _ = tokio::fs::remove_file(&proxy_path).await;
    remove_runtime_state_file().await;

    info!("Shutdown complete.");
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn pick_port(start: u16) -> u16 {
    portpicker::pick_unused_port().unwrap_or(start)
}

async fn wait_for_http(url: &str, timeout_secs: u64) -> Result<()> {
    let client = reqwest::Client::new();
    let start = std::time::Instant::now();

    loop {
        if start.elapsed().as_secs() > timeout_secs {
            anyhow::bail!("HTTP endpoint {url} did not become ready within {timeout_secs}s");
        }

        match client.get(url).send().await {
            Ok(_) => return Ok(()),
            Err(e) => {
                debug!("HTTP check failed: {e}, retrying...");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}

async fn stream_logs(name: &str, output: impl tokio::io::AsyncRead + Unpin) {
    let reader = BufReader::new(output);
    let mut lines = reader.lines();

    while let Ok(Some(line)) = lines.next_line().await {
        info!("[{name}] {line}");
    }
}

/// Generate or reuse cached dev signing keys (RSA 2048 + Ed25519) via openssl.
/// Keys are stored in the system temp directory so they survive across restarts.
async fn generate_dev_signing_keys() -> Result<(String, String)> {
    let tmp = std::env::temp_dir();
    let rsa_path = tmp.join("oidc-wasm-dev-rsa.pem");
    let ed25519_path = tmp.join("oidc-wasm-dev-ed25519.pem");

    // If both files exist and look valid, reuse them.
    if rsa_path.exists() && ed25519_path.exists() {
        let rsa_pem = tokio::fs::read_to_string(&rsa_path)
            .await
            .with_context(|| format!("reading cached RSA key: {}", rsa_path.display()))?;
        let ed25519_pem = tokio::fs::read_to_string(&ed25519_path)
            .await
            .with_context(|| format!("reading cached Ed25519 key: {}", ed25519_path.display()))?;

        // Sanity-check: RSA PEM must contain the PKCS#1 label.
        if rsa_pem.contains("RSA PRIVATE KEY") && ed25519_pem.contains("PRIVATE KEY") {
            return Ok((rsa_pem, ed25519_pem));
        }
        // Corrupted / wrong-format cache — delete and regenerate.
        let _ = tokio::fs::remove_file(&rsa_path).await;
        let _ = tokio::fs::remove_file(&ed25519_path).await;
    }

    // Generate RSA key in PKCS#1 format (required by the `rsa` crate).
    // We use a two-step approach for compatibility with both OpenSSL 1.x and 3.x:
    // 1. genpkey always outputs PKCS#8
    // 2. `openssl rsa -traditional` converts PKCS#8 → PKCS#1
    let rsa_pkcs8_path = tmp.join("oidc-wasm-dev-rsa-pkcs8.pem");
    let gen_status = Command::new("openssl")
        .arg("genpkey")
        .arg("-algorithm")
        .arg("RSA")
        .arg("-pkeyopt")
        .arg("rsa_keygen_bits:2048")
        .arg("-out")
        .arg(&rsa_pkcs8_path)
        .status()
        .await
        .context("spawning openssl genpkey -algorithm RSA")?;
    if !gen_status.success() {
        anyhow::bail!(
            "openssl genpkey -algorithm RSA failed (exit code: {:?})",
            gen_status.code()
        );
    }
    let conv_status = Command::new("openssl")
        .arg("rsa")
        .arg("-in")
        .arg(&rsa_pkcs8_path)
        .arg("-out")
        .arg(&rsa_path)
        .arg("-traditional")
        .status()
        .await
        .context("spawning openssl rsa -traditional")?;
    if !conv_status.success() {
        anyhow::bail!(
            "openssl rsa -traditional failed (exit code: {:?})",
            conv_status.code()
        );
    }
    let _ = tokio::fs::remove_file(&rsa_pkcs8_path).await;

    // Generate Ed25519 key (PKCS#8 format — required by ed25519-dalek)
    let ed25519_status = Command::new("openssl")
        .arg("genpkey")
        .arg("-algorithm")
        .arg("Ed25519")
        .arg("-out")
        .arg(&ed25519_path)
        .status()
        .await
        .context("spawning openssl genpkey -algorithm Ed25519")?;
    if !ed25519_status.success() {
        anyhow::bail!(
            "openssl genpkey -algorithm Ed25519 failed (exit code: {:?})",
            ed25519_status.code()
        );
    }

    let rsa_pem = tokio::fs::read_to_string(&rsa_path)
        .await
        .with_context(|| format!("reading generated RSA key: {}", rsa_path.display()))?;
    let ed25519_pem = tokio::fs::read_to_string(&ed25519_path)
        .await
        .with_context(|| format!("reading generated Ed25519 key: {}", ed25519_path.display()))?;

    Ok((rsa_pem, ed25519_pem))
}
