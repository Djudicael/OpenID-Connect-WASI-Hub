# OpenID Connect WASI Hub

A multi-tenant OpenID Connect / OAuth2 identity provider built in Rust on the stable **WASI 0.3 (`wasm32-wasip3`)** target with asynchronous HTTP, PostgreSQL, and post-quantum cryptography.

## Features

- **OIDC Core & FAPI 2.0** — Authorization Code + PKCE (`S256`), PAR, JAR, JARM, DPoP (RFC 9449), Mutual-TLS & certificate-bound tokens (RFC 8705), RFC 8693 Token Exchange (`act` + `run_id`), RFC 9068 `at+jwt` access tokens, Client Credentials, Refresh Token rotation with theft detection, and ID Tokens (`RS256` / `EdDSA` / `ML-DSA-65`). See the [mTLS guide](docs/mtls.md) and [OIDF Conformance guide](docs/oidf-conformance.md).
- **Multi-Tenancy** — Per-realm users, clients, sessions, scopes, and branded login pages
- **WASI 0.3 async** — Runs as a WASM component via `wasmtime serve` with no filesystem access
- **Admin Console** — Native Web Components management UI (no React/Vue/Angular), primarily tested behind a same-origin proxy deployment
- **User Account Console** — Self-service profile, password, session, approved application, linked identity, and MFA management. See the [account guide](docs/user-account-console.md).
- **Authentication Flows** — Ordered required actions, realm-wide profile and security checks, versioned terms acceptance, and policy-driven MFA step-up. See the [authentication flow guide](docs/authentication-flows.md).
- **Security** — Argon2id password hashing, TOTP, passkeys, one-time recovery codes, protected session cookies, brute-force protection, and CSRF tokens. See the [MFA guide](docs/multi-factor-authentication.md).
- **PostgreSQL** — All state persisted in PostgreSQL via `wasi-pg-client`
- **Organizations** — B2B tenants with invitations, verified domains, identity providers, groups, roles, and OIDC claims. See the [organization guide](docs/organizations.md).

- **Client and Composite Roles** — Application-specific roles, nested role inheritance, group assignments, and structured token claims. See the [roles guide](docs/client-and-composite-roles.md).
- **Client Scopes and Protocol Mappers** — Reusable default or optional scopes with configurable user, role, fixed, and audience claims. See the [client scopes guide](docs/client-scopes-and-protocol-mappers.md).
- **Authorization Services**: Protected resources, contextual policies, permission tickets, entitlements, and revocable RPTs. See the [Authorization Services guide](docs/authorization-services.md).
- **User federation**: Direct LDAP and Active Directory password authentication, directory synchronization, group mapping, and gateway-backed Kerberos browser sign-in. See the [User Federation guide](docs/user-federation.md).
- **SAML 2.0**: Signed and encrypted SAML application sign-in, upstream identity brokering, metadata exchange, and single logout. See the [SAML guide](docs/saml.md).
- **Realm portability**: Password-protected realm backup, restore, and transfer including users, credentials, applications, roles, organizations, and signing keys. See the [realm import and export guide](docs/realm-import-export.md).
- **CIBA**: Applications can start a sign-in that the user approves from a separate signed-in device, using poll or ping delivery. See the [CIBA guide](docs/ciba.md).
- **Client Policies**: Ordered conditions and reusable security profiles enforce approved client settings for administration and dynamic registration. See the [client policies guide](docs/client-policies.md).
- **Workflows**: Event, scheduled, and manual triggers run durable user lifecycle actions with conditions, delays, retries, cancellation, and execution history. See the [workflows guide](docs/workflows.md).
- **Realm presentation**: Customize sign-in and account colors, logos, fonts, localized labels, and HTML or plain-text email templates. See the [themes, localization, and email guide](docs/realm-themes-localization-email.md).

## Documentation

Open the [documentation home](docs/README.md) to navigate by goal, feature, or operational task. New deployments should begin with [core concepts](docs/concepts.md) and [the first-realm walkthrough](docs/getting-started.md).

Common end-to-end journeys include:

- [managing a workforce user lifecycle](docs/use-cases/workforce-user-lifecycle.md);
- [building B2B organization multi-tenancy](docs/use-cases/b2b-organization-multitenancy.md);
- [connecting a web application](docs/use-cases/web-application-sso.md);
- [connecting a backend service](docs/use-cases/backend-service.md);
- [choosing credentials and authorization for an agent](docs/use-cases/agent-identity.md);
- [setting up a delegated helpdesk](docs/use-cases/delegated-helpdesk.md);
- [operating a customer identity realm](docs/use-cases/customer-identity.md).

The documentation home also includes production launch, API authorization, enterprise federation, MFA rollout, incident response, lifecycle automation, privacy, emergency access, and disaster-recovery journeys.

## Request correlation and tracing

The backend preserves a valid W3C `traceparent` trace ID or platform-provided
`X-Trace-Id`, normalizes it to lowercase, and generates a UUID-based fallback
when neither header is valid. The request span covers the complete handler, so
database-client logs emitted during a request inherit the same trace context.
The response returns that correlation value as `X-Request-ID`.

Do not put secrets, tokens, cookies, connection strings, or request bodies in
correlation headers or telemetry fields. The deployment proxy must strip or
validate untrusted correlation headers before relying on them for security
investigation.

Opt-in, request-local handler timing for a trusted gateway is documented in
[observability export](docs/observability-export.md). It requires no process-wide
guest counters, telemetry tables or background tasks in WASI.

## Quick Start

### `.env` setup for dev / E2E

The repository now includes:

- `.env.template` — tracked template you can copy/share
- `.env` — ignored local file for your machine

Both `oidc-dev` and `oidc-wasm-dev` load `.env` automatically via `dotenv`, so you do not need to export the variables manually every time.

Typical setup:

```bash
cp .env.template .env
# edit .env if needed
```

### Prerequisites

- Rust 1.100+ (pinned to `1.100.1`) with `wasm32-wasip3` target
- WASI SDK 34 (C sysroot for `aws-lc-sys` post-quantum TLS on `wasm32-wasip3`, with `CC_wasm32_wasip3` and `CFLAGS_wasm32_wasip3`)
- Podman (for PostgreSQL container)
- Wasmtime 48.0.1 or a compatible P3 runtime (validated with `wasip3 0.11` / `wasi-0.3.2`)
- Node.js 20+ (for frontend dev server)

```bash
# Add WASM target
rustup target add wasm32-wasip3

# Install wasmtime
curl https://wasmtime.dev/install.sh -sSf | bash
```

### 1. Native Development

```bash
# Start everything: PostgreSQL + native backend + frontend + proxy
cargo run -p oidc-dev -- start

# Open the proxy URL printed by oidc-dev
# Admin login defaults to DEFAULT_EMAIL / DEFAULT_PASSWORD from .env
```

### 2. WASM Development

```bash
# Start everything: PostgreSQL + frontend build + two WASM builds + proxy
cargo run -p oidc-wasm-dev -- start

# Open the proxy URL printed by oidc-wasm-dev
# Admin login defaults to DEFAULT_EMAIL / DEFAULT_PASSWORD from .env

# Run smoke tests against the already running WASM server
cargo run -p oidc-wasm-dev -- test

# Or run the full one-shot WASI smoke flow
cargo run -p oidc-wasm-dev -- smoke
```

### 3. Production Build

```bash
# Native binary
cargo build --release -p openid-connect-wasi

# WASM component
cargo build --release -p openid-connect-wasi --target wasm32-wasip3
```

## Project Structure

| Path | Description |
|------|-------------|
| `crates/oidc-core/` | Pure domain logic. No I/O. No framework deps. |
| `crates/oidc-repository/` | PostgreSQL via `wasi-pg-client`: P3 sockets on WASM, Tokio transport on native. |
| `crates/oidc-oidc/` | OIDC/OAuth2 endpoints (Axum). |
| `crates/oidc-apikey/` | API key service + Axum extractor. |
| `crates/openid-connect-wasi/` | Backend server. Asynchronous `wasip3` HTTP handler for WASM, `#[tokio::main]` for native. |
| `crates/oidc-wasi-http/` | Shared P3 HTTP server/client adapters for Axum, including bounded response reads. |
| `crates/oidc-admin-wasi/` | Frontend WASI server for the admin SPA. Serves embedded HTML/CSS/JS. |
| `crates/oidc-dev/` | Native dev orchestrator (DB + backend + frontend + proxy). |
| `crates/oidc-wasm-dev/` | WASM dev orchestrator (DB + frontend WASI + backend WASI + proxy). |
| `front/admin/` | Management UI. Native Web Components + `lit-html`. Built with `esbuild`. |
| `tests/integration/` | Integration tests against real PostgreSQL + HTTP server. |

## Environment Variables

### Runtime

| Variable | Default | Description |
|----------|---------|-------------|
| `OIDC_DATABASE_URL` | `postgresql://localhost/oidc_hub` | PostgreSQL connection string |
| `OIDC_SERVER_BIND_ADDRESS` | `0.0.0.0` | HTTP bind address |
| `OIDC_SERVER_PORT` | `8080` | HTTP server port |
| `OIDC_ISSUER` | `http://localhost:8080` | Base URL for OIDC issuer |
| `OIDC_ENCRYPTION_KEY` | *(required)* | 64 hex chars / 32-byte key for HKDF-derived encryption, session cookie HMAC, and JWE encryption |
| `OIDC_ENCRYPTION_KEY_PREVIOUS` | *(none)* | Optional comma-separated list of previous 64-hex keys for zero-downtime key rotation |
| `OIDC_LOG_FORMAT` | `text` | Set to `json` for structured JSON request/application logs |
| `OIDC_BLOCK_LOOPBACK_OUTBOUND` | `false` | Set to `true` in production to block outbound HTTP calls to loopback (`127.0.0.1`/`::1`/`localhost`) in addition to private/metadata IPs |
| `OIDC_MTLS_TRUST_PROXY_CERT_HEADER` | `false` | Opt-in to trust proxy-forwarded RFC 8705 mTLS client certificate headers (`OIDC_MTLS_CERT_HEADER`, `OIDC_MTLS_VERIFY_HEADER`, `OIDC_MTLS_BASE_URL`) |
| `OIDC_CORS_ORIGINS` | *(none)* | Comma-separated allowed CORS origins. This only affects backend CORS responses; it does not by itself make the admin UI cross-origin-ready. |
| `OIDC_RATE_LIMIT_MODE` | `local` | `local` = in-process safety-net limiter, `proxy` / `upstream` = rely on gateway/CDN/global rate limiting, `off` = disable app-local limiting |
| `OIDC_RATE_LIMIT_MAX` | `100` | Max requests per in-process rate-limit window when `OIDC_RATE_LIMIT_MODE=local` |
| `OIDC_RATE_LIMIT_WINDOW_SECS` | `60` | Window size in seconds for the in-process limiter |
| `OIDC_TRUST_PROXY_HEADERS` | `false` | Trust `Forwarded` / `X-Forwarded-For` / `X-Real-IP` only when running behind a proxy that strips and rewrites them |
| `OIDC_SIGNING_KEY` | *(auto-generated)* | RSA private key in PKCS#1 PEM format (global fallback; per-realm keys preferred in production) |
| `OIDC_SIGNING_KID` | `key-1` | Key ID for the global RSA signing key |
| `OIDC_ED25519_KEY` | *(auto-generated)* | Ed25519 private key in PKCS#8 PEM format (global fallback; per-realm keys preferred in production) |
| `OIDC_ED25519_KID` | `ed-key-1` | Key ID for the global Ed25519 signing key |
| `OIDC_ACCESS_TOKEN_SIGNING_ALG` | `RS256` | Access-token signature: `RS256` or `EdDSA`; see [access-token signing](docs/access-token-signing.md) |
| `OIDC_RESEND_API_KEY` | *(none)* | Resend API key; requires `OIDC_EMAIL_FROM` to enable delivery |
| `OIDC_EMAIL_FROM` | *(none)* | Verified sender for reset, verification, and organization invitation email |
| `OIDC_RESEND_ENDPOINT` | `https://api.resend.com/emails` | Resend-compatible email API URL |
| `OIDC_DNS_OVER_HTTPS_URL` | `https://cloudflare-dns.com/dns-query` | JSON DNS-over-HTTPS endpoint used to verify organization domains |

### Dev / E2E

| Variable | Default | Description |
|----------|---------|-------------|
| `DEFAULT_EMAIL` | `admin@example.com` | Seeded admin email used by `oidc-dev`, `oidc-wasm-dev`, and Playwright E2E helpers |
| `DEFAULT_PASSWORD` | `Admin123` | Seeded admin password used by `oidc-dev`, `oidc-wasm-dev`, and Playwright E2E helpers |
| `PLAYWRIGHT_BASE_URL` | `http://localhost:3000` | Base URL used by Playwright when you run tests directly; `oidc-dev e2e` and `oidc-wasm-dev e2e` set this automatically from the running proxy |

## API Overview

### OIDC Protocol Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /.well-known/openid-configuration` | Discovery document |
| `GET /oidc/jwks` | JSON Web Key Set |
| `GET /oidc/authorize` | Authorization endpoint (with PKCE) |
| `POST /oidc/token` | Token endpoint |
| `GET /oidc/userinfo` | UserInfo endpoint |
| `POST /oidc/introspect` | Token introspection |
| `POST /oidc/revoke` | Token revocation |
| `GET /oidc/logout` | RP-initiated logout |

### Per-Realm Endpoints (Keycloak-compatible)

| Endpoint | Description |
|----------|-------------|
| `GET /realms/{realm}/.well-known/openid-configuration` | Realm-scoped discovery |
| `GET /realms/{realm}/protocol/openid-connect/auth` | Realm-scoped authorize |
| `POST /realms/{realm}/protocol/openid-connect/token` | Realm-scoped token |
| `GET /realms/{realm}/login` | Branded HTML login page |
| `POST /realms/{realm}/login` | Realm-scoped JSON login |

### Per-Realm JWKS (Keycloak-compatible)

| Endpoint | Auth Required | Description |
|----------|---------------|-------------|
| `GET /realms/{realm}/protocol/openid-connect/certs` | **No** | Realm-specific public signing keys (RSA + Ed25519). Each realm has its own isolated keypair. Tokens from `realm-a` will **fail** signature verification against `realm-b`'s certs. |

### Admin API

| Endpoint | Auth |
|----------|------|
| `GET /api/stats` | Admin JWT or API key |
| `CRUD /api/realms` | Admin JWT or API key |
| `CRUD /api/users` | Admin JWT or API key |
| `CRUD /api/clients` | Admin JWT or API key |
| `CRUD /api/scopes` | Admin JWT or API key |
| `GET /api/sessions` | Admin JWT or API key |
| `GET /api/audit/events` | Admin JWT or API key |

## Authentication

The server accepts **two** authentication methods on protected admin endpoints:

1. **Bearer Token** — OIDC access token for a user whose direct or group roles grant the required administration permission.
2. **API Key** — `X-API-Key: <key>` or `Authorization: Bearer <api_key>` header

The `admin` permission grants full administration. Delegated roles and API keys can use independent resource/action permissions such as `users:read`, `users:write`, and `sessions:revoke`. See the [delegated administration guide](docs/delegated-administration.md) for the complete permission reference. Organization administration also supports resource-scoped permissions such as `organizations:<organization-uuid>:view`.

## Deployment Posture

### Recommended browser-facing deployment

The primary supported browser deployment model today is:

- **one browser origin** for the admin UI and OIDC/browser-facing routes
- a reverse proxy or gateway in front of the hub
- the proxy serves or fronts the admin UI and forwards `/api`, `/oidc`, `/.well-known`, `/health`, and `/realms/*` to the backend

This matches the current frontend/runtime assumptions:

- frontend OIDC authority uses relative `/oidc`
- browser admin requests use `credentials: 'same-origin'`
- the frontend CSP is same-origin by default
- CSRF handling is designed around same-origin browser/admin traffic

### Two-WASI deployment mode

If you do not want to host `front/admin/dist/` on S3/CDN/object storage, you can run the browser-facing stack as **two separate WASI apps** behind one reverse proxy:

- a dedicated **frontend WASI** app serves the built admin SPA from compile-time embedded assets
- a dedicated **backend WASI** app serves `/api`, `/oidc`, `/.well-known`, `/health`, and protocol `realms/*` routes
- build the frontend first with `npm --prefix front/admin run build`
- compile the frontend WASI and backend WASI after that; the frontend binary embeds `front/admin/dist/index.html`, `dist/js/index.js`, and the bundled CSS at compile time
- at runtime, the frontend WASI serves `/`, `/admin`, `/js/index.js`, `/style/*`, and SPA fallback routes directly from memory, with no runtime filesystem access
- the reverse proxy keeps everything on one browser origin while routing frontend paths to the frontend WASI and protocol/API paths to the backend WASI
- see `deploy/proxy-cookbook.md` for example configurations for Nginx, Caddy, Traefik, and HAProxy

### Separate-origin frontend/API deployments

Separate-origin hosting is **not the primary tested posture** today. If you host the admin UI on a different origin from the API, you must review and test at least:

- frontend OIDC authority / API base configuration
- CSP `connect-src`
- CORS policy (`OIDC_CORS_ORIGINS`)
- CSRF and cookie behavior through the chosen proxy/origin setup

### Production rate limiting

The built-in rate limiter is a **per-instance, in-memory safety net**. For real multi-instance or edge deployments, the recommended production control is a **gateway/CDN/shared upstream rate limiter**.

Suggested production approach:

- enforce the real rate limit at the gateway/CDN/load balancer
- run the app with `OIDC_RATE_LIMIT_MODE=proxy` when that upstream layer is the source of truth
- only enable `OIDC_TRUST_PROXY_HEADERS=true` behind a trusted first-hop proxy that strips and rebuilds forwarding headers

## Testing

The workspace uses `wasi-pg-client 0.3.0` and `wasip3 0.11` (`wasi-0.3.2`) on
Rust's stable `wasm32-wasip3` target. HTTP handlers, outbound HTTP, PostgreSQL
sockets, and operation deadlines share the native WASI 0.3 async executor, and
TLS uses `rustls` (`prefer-post-quantum` + `aws-lc-rs`, preferring
`X25519MLKEM768` with `ring` banned). `wstd` and `wstd-axum` are not used.
Run both production components with Wasmtime 48.0.1 or a runtime compatible with
the same P3 ABI and with the capabilities shown below.

```bash
# Lint the entire workspace, including integration test code
cargo clippy --locked --workspace --all-targets -- -D warnings

# Unit tests (native only, no DB needed)
cargo test --locked --workspace --exclude integration-tests

# Integration tests (requires Podman for PostgreSQL container)
cargo test --locked -p integration-tests -- --test-threads=1

# WASM build check
cargo build --locked -p openid-connect-wasi --target wasm32-wasip3 --release
```

CI runs formatting, native and WASI strict Clippy checks, unit tests, release
`wasm32-wasip3` builds (with WASI SDK 34), post-quantum TLS checks, and P3 runtime probes against a PostgreSQL service.
`Cargo.lock` is versioned and CI uses `--locked` to validate the same dependency
versions as local development. CI limits test execution to four threads to bound
CPU and memory use on shared runners.
Integration tests require Podman and run separately. API-key rejection tests
check altered secrets and identical error responses without asserting HTTP
latency thresholds, which are unreliable on shared runners. These functional
checks do not establish constant-time execution.

To reproduce the P3 runtime checks locally, use the existing WASM development CLI:

```bash
cargo run --locked -p oidc-wasm-dev -- runtime-test
```

The command reuses the CLI's frontend/WASM builds, PostgreSQL container helper,
development signing keys, and Wasmtime launcher. It checks database readiness,
cancellation of an unresponsive database, live `X25519MLKEM768` post-quantum
TLS 1.3 negotiation from the WASI guest, embedded admin assets, outbound HTTP
streams, duplicate headers, error statuses, and the 16 MiB limit on collected
WASI response bodies. It stops the test processes and any database it created
without changing the normal development stack's runtime-state file.

For CI or prebuilt artifacts, pass `--skip-build`. Set `OIDC_DATABASE_URL` to use
an existing test PostgreSQL server instead of starting a container. Wasmtime and
OpenSSL must be on `PATH`; Podman is needed only when starting a database. The
command saves component logs under `target/wasi-runtime-*.log`. Browser E2E tests
require a running development stack and remain separate from these protocol checks.

Dependency policy and post-quantum posture can be checked with
`cargo deny --locked check advisories bans licenses sources` (with zero tracked
advisory exceptions in `deny.toml`). Upstream `passkey-auth 0.3.2` (with `pqc`
/ ML-DSA), `saml 0.1.0-alpha.5`, and `rsa 0.10.0` resolve a single
`crypto-bigint 0.7.12` (fixing
[`RUSTSEC-2026-0387`](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)
and [`RUSTSEC-2023-0071`](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)
without local patches), `jiff` replaces `chrono` workspace-wide (clearing
`RUSTSEC-2026-0543`), and `ring` is banned in `deny.toml`.
For release checks and PQC verification commands, follow
[dependency security checks](docs/dependency-security.md).

### Browser E2E via the dev orchestrators

You can run Playwright against either the native proxy (`oidc-dev`) or the WASM proxy (`oidc-wasm-dev`).

#### Native stack

Start the native dev stack in one terminal:

```bash
cargo run -p oidc-dev -- start
```

Then run Playwright in another terminal:

```bash
# Run the whole Playwright suite using the proxy URL discovered by oidc-dev
cargo run -p oidc-dev -- e2e

# Chromium only
cargo run -p oidc-dev -- e2e --project=chromium

# Single spec file
cargo run -p oidc-dev -- e2e front/admin/e2e/login.spec.js --project=chromium
```

#### WASM stack

Start the WASM dev stack in one terminal:

```bash
cargo run -p oidc-wasm-dev -- start
```

Then run Playwright in another terminal:

```bash
# Run the whole Playwright suite using the proxy URL discovered by oidc-wasm-dev
cargo run -p oidc-wasm-dev -- e2e

# Chromium only
cargo run -p oidc-wasm-dev -- e2e --project=chromium

# Single spec file
cargo run -p oidc-wasm-dev -- e2e front/admin/e2e/login.spec.js --project=chromium
```

Both orchestrators automatically inject:

- `PLAYWRIGHT_BASE_URL`
- `DEFAULT_EMAIL`
- `DEFAULT_PASSWORD`

from their running runtime state file.

### Direct Playwright commands

If you want to run Playwright directly instead of through `oidc-dev`:

```bash
# One-time browser install
npm --prefix front/admin run e2e:install

# Run directly against a chosen base URL
PLAYWRIGHT_BASE_URL=http://localhost:3000 \
DEFAULT_EMAIL=admin@example.com \
DEFAULT_PASSWORD=Admin123 \
npm --prefix front/admin run e2e:chromium
```

This is especially useful when running against a manually started proxy or any custom target where you want to bypass the orchestrator-level `e2e` command and set `PLAYWRIGHT_BASE_URL` yourself.

## Production Deployment

### WASM Runtime (`wasmtime serve`)

When running as a WASI HTTP component, **every HTTP request may instantiate a fresh WASM component** (depending on `--max-instance-reuse-count`). If signing keys are randomly generated at startup, tokens issued by instance *N* will fail verification on instance *N+1* because the keys differ.

This deployment mode is production-appropriate only when all instances share deterministic key/config material and when abuse controls such as rate limiting are enforced at the gateway/CDN or another shared upstream layer.

**You must provide deterministic signing keys via environment variables:**

```bash
# Generate keys once and store them in your secrets manager
openssl genrsa -out rsa.pem 2048
openssl genpkey -algorithm Ed25519 -out ed25519.pem

# Export for the WASM runtime
export OIDC_SIGNING_KEY="$(cat rsa.pem)"
export OIDC_SIGNING_KID="key-1"
export OIDC_ED25519_KEY="$(cat ed25519.pem)"
export OIDC_ED25519_KID="ed-key-1"
```

Then start `wasmtime serve` with the required WASI worlds enabled:

```bash
wasmtime serve \
  -W component-model-async=y \
  -S cli=y \
  -S p3=y \
  -S inherit-env=y \
  -S inherit-network=y \
  -S tcp=y \
  -S allow-ip-name-lookup=y \
  --env OIDC_DATABASE_URL="postgresql://..." \
  --env OIDC_SIGNING_KEY="$OIDC_SIGNING_KEY" \
  --env OIDC_ED25519_KEY="$OIDC_ED25519_KEY" \
  --env OIDC_ENCRYPTION_KEY="<64-hex-chars>" \
  target/wasm32-wasip3/release/openid_connect_wasi.wasm
```

### Per-Realm Signing Keys (Recommended for Multi-Tenant)

For **enterprise multi-tenancy**, each realm should have its own isolated RSA + Ed25519 keypair. This provides **cryptographic isolation**: a compromised `realm-a` key does not affect `realm-b`, and an API gateway can reject cross-realm tokens at the signature layer.

**How it works:**
- When a realm is created (via `POST /api/realms`), the hub auto-generates a unique keypair and stores it in the `realm_signing_keys` table.
- Tokens issued for that realm are signed with the realm's private keys.
- The `iss` claim in the JWT becomes `https://hub.example.com/realms/{realm}`.
- The public keys are served at `/realms/{realm}/protocol/openid-connect/certs`.

**Gateway validation:**
```nginx
# Example: Nginx JWT validation for a downstream portfolio app
auth_jwt "Portfolio App";
auth_jwt_key_request https://hub.example.com/realms/portfolio/protocol/openid-connect/certs;
```

If per-realm keys are **not** set for a realm, the hub falls back to the global `OIDC_SIGNING_KEY` / `OIDC_ED25519_KEY` for backward compatibility.

### Native Binary

The native binary (`cargo build --release -p openid-connect-wasi`) runs as a single long-lived process, so random key generation at startup is safe. However, for high-availability deployments with multiple replicas, you should still share the same signing keys across all instances so tokens remain valid after load-balancer routing.

## Multi-Tenant Architecture

Realms (tenants) are fully isolated:
- **Users** — per-realm user directories with independent email namespaces
- **Clients** — OAuth2/OIDC clients scoped to a single realm
- **Sessions** — login sessions tied to a realm
- **Offline access** — user-approved application grants with idle and maximum lifetimes
- **Scopes** — realm-specific permission definitions
- **API Keys** — realm-scoped admin keys
- **Signing Keys** — each realm can have its own RSA + Ed25519 keypair for cryptographic isolation
- **Branding** — per-realm login page theming (`login_title`, `logo_url`, `primary_color`, `bg_color`)

## Security Notes

- **Session cookies** are HMAC-SHA256 protected (`session_id.hmac_hex`). Tampered cookies are rejected.
- **CSRF protection** uses a double-submit cookie pattern (`oidc_csrf_token` cookie + `X-CSRF-Token` header).
- **Passwords** are hashed with Argon2id (pure Rust, WASM-compatible).
- **Tokens** use RS256 (RSA) and EdDSA (Ed25519) for signing. Global keys are auto-generated on first startup; per-realm keys are auto-generated when a realm is created.
- **Brute-force protection** locks accounts after 5 failed login attempts within a short window.
- **Built-in rate limiting** is local/in-memory unless you intentionally place the app in `proxy` mode and rely on upstream shared enforcement.
- **Proxy headers** are ignored by default. Only enable `OIDC_TRUST_PROXY_HEADERS=true` behind a trusted proxy that strips and rewrites forwarding headers.
- **No filesystem access** in WASM mode — all configuration, theming, and signing keys live in PostgreSQL.
- **Key isolation** — per-realm signing keys prevent cross-tenant token forgery at the cryptographic layer.

## License

MIT OR Apache-2.0
