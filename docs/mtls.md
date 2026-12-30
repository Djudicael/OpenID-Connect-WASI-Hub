# Mutual-TLS client authentication and certificate-bound tokens (RFC 8705)

[Documentation home](README.md) · [Proxy cookbook](../deploy/proxy-cookbook.md)

The OpenID Connect Hub supports **RFC 8705** Mutual-TLS (mTLS) client authentication and certificate-bound access tokens for confidential applications and backend services.

## Overview

Mutual-TLS is terminated at your reverse proxy (Nginx, Caddy, Traefik, HAProxy, or Envoy) and forwarded to the Hub over HTTP headers:

1. Expose a dedicated mTLS hostname (for example `https://mtls.auth.example.com`) for back-channel OIDC endpoints so end-user browser sign-ins on `https://auth.example.com` do not trigger client-certificate prompts.
2. Configure the reverse proxy to strip any caller-supplied certificate headers and inject the verified client certificate in `Client-Cert` (RFC 9440 `:base64(DER):`, URL-encoded PEM, or raw PEM/DER) and, for PKI mode, the verification status header (for example `X-SSL-Client-Verify: SUCCESS`).
3. The Hub validates the certificate's validity window, verifies the client's identity, and binds issued access tokens to the certificate's SHA-256 thumbprint (`x5t#S256`).

## Supported modes

| Mode | `token_endpoint_auth_method` | How the client is verified |
|---|---|---|
| PKI Mutual-TLS (RFC 8705 §2.1) | `tls_client_auth` | Requires proxy CA verification (when `OIDC_MTLS_VERIFY_HEADER` is configured) and matches **exactly one** subject identifier: `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip`, or `tls_client_auth_san_email`. |
| Self-Signed Mutual-TLS (RFC 8705 §2.2) | `self_signed_tls_client_auth` | Matches the presented X.509 certificate against the client's registered `jwks` or dynamically fetched `jwks_uri` (`x5c[0]`, `x5t#S256`, or RSA/Ed25519 public key). No shared CA is required, and `jwks_uri` enables automatic key rotation. |
| Certificate-Bound Access Tokens (RFC 8705 §3) | Any auth method with `tls_client_certificate_bound_access_tokens: true` | Embeds `cnf: {"x5t#S256": "<thumbprint>"}` in issued JWT access tokens (`token_type: "Bearer"`). `/oidc/userinfo`, `/realms/{realm}/protocol/openid-connect/userinfo`, `/oidc/account/*`, `/oidc/token` (Token Exchange), UMA protection APIs, and admin API calls reject requests whose client certificate does not match. |

## Prerequisites and runtime configuration

Set these environment variables on the Hub:

- `OIDC_MTLS_TRUST_PROXY_CERT_HEADER=true` — **required opt-in** (defaults to `false`). Only enable behind a reverse proxy that strips and overwrites the certificate headers on every incoming request.
- `OIDC_MTLS_CERT_HEADER=client-cert` — header carrying the client certificate (default: `client-cert`).
- `OIDC_MTLS_VERIFY_HEADER=x-ssl-client-verify` — optional header indicating proxy PKI chain verification (`SUCCESS`, `VERIFIED`, or `0`).
- `OIDC_MTLS_BASE_URL=https://mtls.auth.example.com` — optional base URL advertised under `mtls_endpoint_aliases` in OpenID Connect Discovery (RFC 8705 §5).

See [deploy/proxy-cookbook.md](../deploy/proxy-cookbook.md) for copy-ready Nginx, Caddy, and HAProxy configurations.

## Configure a client in the Admin Console

1. Open **Clients** and select the application.
2. Under **OIDC Settings**, set **Token Endpoint Auth Method** to `tls_client_auth` or `self_signed_tls_client_auth`.
3. Under **Mutual-TLS (RFC 8705)**:
   - Enable **Certificate-Bound Access Tokens (`cnf.x5t#S256`)** to require the same client certificate when the token is used.
   - For `tls_client_auth`, fill in **exactly one** of Subject DN, SAN DNS, SAN URI, SAN IP, or SAN Email (the console warns immediately if zero or more than one identifier is configured).
   - For `self_signed_tls_client_auth`, configure a `JWKS URI` for automatic key rotation, or paste the client's PEM certificate in **Import PEM Certificate into Inline JWKS** and click **Add Certificate to Inline JWKS**.
4. Click **Save Changes**. The client's **Security Posture** badges at the top of the page confirm active mTLS authentication and certificate-bound tokens.

![Mutual-TLS (RFC 8705) settings on a client detail page](assets/mtls/client-mtls.png)

## Troubleshooting

- **`401 invalid_client` even with a valid certificate**:
  - Verify `OIDC_MTLS_TRUST_PROXY_CERT_HEADER=true` is set on the Hub.
  - Check that `OIDC_MTLS_CERT_HEADER` matches the exact header injected by your proxy.
  - For `tls_client_auth`, confirm `OIDC_MTLS_VERIFY_HEADER` is sent with `SUCCESS` (or `0`) and that the configured Subject DN or SAN matches the certificate.
  - Check that the certificate is within its `NotBefore` / `NotAfter` validity window.
- **`401 invalid_token` on `/oidc/userinfo` or admin API**:
  - The access token contains `cnf["x5t#S256"]` and must be presented over an mTLS connection using the same client certificate that requested the token.
