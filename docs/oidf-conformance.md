# OpenID Foundation (OIDF) Conformance & FAPI 2.0

[Documentation home](README.md) · [Mutual-TLS (RFC 8705)](mtls.md) · [Client policies](client-policies.md)

This guide explains how to configure a **FAPI 2.0 Security Profile** in the Admin Console and how to run the official **OpenID Foundation Conformance Suite** against a deployed Hub.

## Enable the FAPI 2.0 Security Profile

1. Open **Client Policies** in the Admin Console and select your realm.
2. In the **Security profiles** tab, click **Load FAPI 2.0 preset**.
   The preset enforces:
   - Confidential clients only (`require_client_type: confidential`)
   - PKCE `S256` required (`require_pkce`)
   - HTTPS-only redirect URIs (`secure_redirect_uris`, loopback HTTP disabled)
   - Strong client authentication (`private_key_jwt`, `tls_client_auth`, or `self_signed_tls_client_auth`)
   - Certificate-bound access tokens (`require_certificate_bound_access_tokens`)
   - Full FAPI 2.0 check (`fapi2_security_profile`, also blocking legacy `password` and `implicit` grant types)
3. Click **Create profile**.
4. Switch to the **Policies** tab, create a policy targeting your realm's clients (or a client ID pattern such as `fapi-*`), attach the **FAPI 2.0 Security Profile**, and save.

## Dynamic client key rotation (`jwks_uri`)

Clients using `private_key_jwt` or `self_signed_tls_client_auth` can publish a `jwks_uri` instead of an inline `jwks`. The Hub fetches and validates the remote JWKS document over HTTPS (with a 5-second timeout, 256 KiB body limit, and 5-minute in-memory cache).

## Run the OpenID Foundation Conformance Suite

### Option 1: Run 100% locally with Podman (no public URL required)

A turnkey local stack is provided in `deploy/oidf-conformance/` (`compose.yml`, `nginx.conf`, `generate-local-certs.sh`, `run-local-conformance.sh`):

```bash
# Run automated local OIDF discovery/metadata + live Nginx mTLS checks and clean up:
bash deploy/oidf-conformance/run-local-conformance.sh

# Or keep the OIDF Conformance Suite UI running on https://localhost:8443
# to execute interactive browser plans (OIDC Core Basic, FAPI 2.0):
bash deploy/oidf-conformance/run-local-conformance.sh --keep
```

The script starts PostgreSQL, the Hub, an Nginx HTTPS + mTLS reverse proxy (`auth.localtest.me` and `mtls.auth.localtest.me` with a local CA), MongoDB 6.0, and the official `registry.gitlab.com/openid/conformance-suite` container.

### Option 2: Run against a deployed HTTPS environment

1. Deploy the Hub behind an HTTPS reverse proxy with mTLS enabled on a dedicated alias (see [deploy/proxy-cookbook.md](../deploy/proxy-cookbook.md)) and set:
   ```text
   OIDC_ISSUER=https://auth.example.com
   OIDC_MTLS_TRUST_PROXY_CERT_HEADER=true
   OIDC_MTLS_CERT_HEADER=client-cert
   OIDC_MTLS_VERIFY_HEADER=x-ssl-client-verify
   OIDC_MTLS_BASE_URL=https://mtls.auth.example.com
   # For FAPI 2.0 strict profile:
   OIDC_ID_TOKEN_SIGNING_ALG=EdDSA
   OIDC_ACCESS_TOKEN_SIGNING_ALG=EdDSA
   OIDC_REQUIRE_PAR=true
   ```
2. Start from one of the configuration templates in `deploy/oidf-conformance/`:
   - [oidc-core-basic.json](../deploy/oidf-conformance/oidc-core-basic.json) — OpenID Connect Core 1.0 Basic OP
   - [fapi2-security-profile.json](../deploy/oidf-conformance/fapi2-security-profile.json) — FAPI 2.0 Security Profile OP
3. Upload the filled configuration to the hosted [OpenID Foundation Conformance Suite](https://www.certification.openid.net/) (or run the official `registry.gitlab.com/openid/conformance-suite` container locally against a publicly reachable test URL) and execute the test plan:
   - `oidcc-basic-certification-test-plan` (OpenID Connect Core Basic OP)
   - `fapi2-security-profile-id2-test-plan` (FAPI 2.0 Security Profile OP, with `client_auth_type=mtls` or `private_key_jwt` and `sender_constrain=mtls` or `dpop`)
