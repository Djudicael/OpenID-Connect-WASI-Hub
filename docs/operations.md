# Operate and recover the identity platform

[Documentation home](README.md) · [Realm backup and restore](realm-import-export.md) · [Deployment proxy](../deploy/proxy-cookbook.md)

This guide covers the recurring tasks visible in the administration console. Deployment-specific monitoring, database backup, and secret management should also follow your hosting platform's procedures.

For the WASI deployment, both the Hub and admin frontend use P3 HTTP handlers on
the `wasm32-wasip3` compiler target. Use Wasmtime 48.0.1 or a compatible P3 runtime
and enable `component-model-async`, `p3`, and the documented network capabilities.
See the [runtime setup](../README.md#wasm-runtime-wasmtime-serve) and
[runtime validation commands](../README.md#testing) before upgrading an instance.

Before releasing dependency updates, follow [dependency security checks](dependency-security.md).
That guide covers `cargo-deny` policy checks, post-quantum TLS verification
(`rustls` with `prefer-post-quantum` and `aws-lc-rs`), and tracked advisory exceptions.

## Monitor availability

Use these unauthenticated health endpoints on both the Hub backend and the Admin UI component:

| Endpoint | Use |
|---|---|
| `/health/live` | Process or component liveness |
| `/health/ready` | Readiness to receive traffic (checks PostgreSQL connectivity on the Hub) |
| `/health` | General health check |

Set `OIDC_LOG_FORMAT=json` for structured JSON logs in log-aggregation pipelines (default: compact text). Keep health checks separate from user sign-in checks; a successful liveness response does not prove that an application callback, email provider, or external identity provider is configured correctly.

### HTTP caching and database connections in WASI

- Public discovery and JWKS endpoints (`/.well-known/openid-configuration`, `/realms/{realm}/.well-known/openid-configuration`, `/oidc/jwks`, and `/realms/{realm}/protocol/openid-connect/certs`) return `Cache-Control: public, max-age=300` and a strong `ETag`, and answer conditional `If-None-Match` requests with `304 Not Modified`. Upstream proxies and resource servers can safely cache these documents.
- The WASI component stays stateless with no internal connection pool, reusing a single PostgreSQL connection per request on hot OIDC endpoints (`/token`, `/introspect`, `/userinfo`, `/certs`). Use an external transaction-mode pooler such as PgBouncer in front of PostgreSQL for high-concurrency deployments.

## Review sessions

For continuous realm-scoped session and audit gauges, see
[Export internal realm metrics](observability-export.md). This opt-in endpoint
requires a separate export secret and works inside WASI instances.

Open **Sessions** to see client, grant, scopes, expiry, and status. Revoke one session or select several and choose **Revoke Selected** when users must authenticate again.

Revoking a browser session does not remove a durable offline grant. Review [offline access](offline-access.md) separately.

## Investigate audit events

Open **Audit** and filter by event type or actor ID. Events identify the actor type, actor, target type, target, and time. Use this information to answer who changed an object and when.

Keep application and gateway request logs with the response `X-Request-ID` so an administration or protocol request can be correlated with backend activity. Never place credentials, cookies, or token values in correlation fields.

## Remove expired records

Open **Maintenance** and choose **Run Cleanup Now**. The operation permanently removes expired records in bounded batches across all ephemeral tables: sessions, password-reset tokens, email-verification tokens, account-recovery tokens, device codes, CIBA requests, authorization codes, pushed authorization requests (PAR), authorization grants, SAML state, DPoP replay entries, MFA ceremonies, required action sessions, and social login states. The page reports the total records removed and a per-category breakdown.

![The Maintenance page showing the Cleanup Results summary and per-table counts](assets/operations/maintenance-cleanup.png)

Run cleanup according to your data-volume and retention needs (or trigger `POST /api/maintenance/cleanup` on a schedule with a `maintenance:execute` API key). Review the result rather than repeatedly running it when no expired data exists.

## Process workflow timers

Scheduled workflows and delayed actions need a periodic authenticated call. Follow [Process scheduled and delayed actions](workflows.md#process-scheduled-and-delayed-actions) to create the dedicated key and configure the scheduler.

## Back up realms

Use [password-protected realm export](realm-import-export.md) before significant configuration changes and on a regular schedule that matches your recovery objective. Store the archive password separately from the archive.

Realm export is a portable identity configuration and data archive. Continue to back up PostgreSQL with database-native tooling for full operational recovery, including runtime history and data intentionally excluded from realm transfer.

## Enforce transport TLS on PostgreSQL and direct LDAP

- Set `sslmode=verify-full` (or at minimum `verify-ca` / `require` with a trusted CA) in `OIDC_DATABASE_URL` for every production deployment. Leaving `sslmode` unset or set to `prefer` / `allow` / `disable` allows a silent downgrade to cleartext; when `OIDC_ISSUER` starts with `https://`, the Hub logs a startup warning if `OIDC_DATABASE_URL` does not enforce TLS.
- For direct LDAPS or StartTLS user federation against TLS 1.3-capable directories, set `"tls_1_3_only": true` in the provider configuration to prevent silent TLS 1.2 downgrade and guarantee `X25519MLKEM768` eligibility.
- Terminate inbound HTTPS with `X25519MLKEM768` TLS 1.3 at the reverse proxy; see [Deployment proxy](../deploy/proxy-cookbook.md#post-quantum-tls-13-x25519mlkem768-termination).
- Outbound HTTP requests (dynamic `jwks_uri`, external identity providers, CIBA ping callbacks, back-channel logout, and federation gateways) block private, link-local, and cloud metadata IP ranges by default and disable HTTP redirects. Set `OIDC_BLOCK_LOOPBACK_OUTBOUND=true` in production to also forbid loopback (`127.0.0.1` / `::1` / `localhost`) outbound targets.

## Rotate secrets and keys

- Rotate administration API keys from **API Keys** and update each workload secret.
- Replace confidential-client credentials according to application policy. The console cannot recover or reset an existing generated secret, so create a replacement client, switch the application, verify it, and then disable the old client.
- Rotate `OIDC_ENCRYPTION_KEY` without downtime:
  1. Generate a new 32-byte (64-hex) key and set it as `OIDC_ENCRYPTION_KEY`.
  2. Move the previous 64-hex key(s) into `OIDC_ENCRYPTION_KEY_PREVIOUS` (comma-separated) across all replicas. Newly encrypted secrets are written in versioned HKDF-SHA256 `v1:<kid>:<b64>` format with the new primary key, while existing versioned and legacy unprefixed ciphertexts continue to decrypt cleanly using the previous key ring.
  3. Re-encrypt stored secrets (for example via **Maintenance** or a realm export/import cycle), verify sign-in and secret reads, then remove the retired key from `OIDC_ENCRYPTION_KEY_PREVIOUS`.
- Keep deterministic runtime encryption and signing material in the deployment secret manager and consistent across replicas.
- Test token validation and sign-in after any signing-key or public issuer change.

## Incident checklist

1. Disable or revoke the affected user, client, API key, or session.
2. Preserve relevant audit events, request IDs, gateway logs, and timestamps.
3. Rotate any credential that may have been exposed.
4. Review realm boundaries, client redirect URIs, role assignments, active sessions, and offline grants.
5. Restore configuration from a verified realm archive only when rollback is required.
6. Exercise sign-in, token validation, administration, and email journeys before closing the incident.
