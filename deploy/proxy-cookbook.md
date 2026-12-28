# Proxy cookbook for the two-WASI deployment

[Documentation home](../docs/README.md) · [Operations](../docs/operations.md)

This document provides copy-ready reverse-proxy examples for the browser-facing deployment where:

- `oidc_admin_wasi.wasm` serves the admin SPA
- `openid_connect_wasi.wasm` serves the OIDC/API/backend routes
- one public origin sits in front of both

## Assumed upstreams

Adjust these to your environment:

- public host: `auth.example.com`
- frontend WASI upstream: `127.0.0.1:3001`
- backend WASI upstream: `127.0.0.1:8080`

## Routing model

### Send to backend WASI

- `/api/*`
- `/oidc/*`
- `/.well-known/*`
- `/health`
- `/health/*`
- `/realms/{realm}/login`
- `/realms/{realm}/protocol/*`
- `/realms/{realm}/.well-known/*`

### Send to frontend WASI

- `/`
- `/admin`
- `/admin/*`
- `/js/*`
- `/style/*`
- SPA routes like `/users`, `/clients`, `/roles`, `/groups`, `/realms`, `/realms/{id}`
- any browser-facing route not matched by the backend rules above

## Important routing nuance

Do **not** route every `/realms/*` path to the backend.

Examples:

- `/realms/master/login` -> backend WASI
- `/realms/master/protocol/openid-connect/token` -> backend WASI
- `/realms/master/.well-known/openid-configuration` -> backend WASI
- `/realms/123` -> frontend WASI (admin SPA page)

The backend rule for realm paths should only match:

- `/realms/<realm>/login`
- `/realms/<realm>/protocol/...`
- `/realms/<realm>/.well-known/...`

---

## Recommended backend env behind the proxy

For the backend WASI app, prefer something like:

```text
OIDC_ISSUER=https://auth.example.com
OIDC_RATE_LIMIT_MODE=proxy
```

If you trust the first-hop proxy and want forwarded headers to be honored, also review:

```text
OIDC_TRUST_PROXY_HEADERS=true
```

Only enable that when the upstream proxy strips and rebuilds forwarded headers itself.

---

## Nginx example

```nginx
server {
    listen 80;
    server_name auth.example.com;

    # TLS termination can be added here or handled by another layer.

    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_http_version 1.1;

    # Backend: top-level protocol/API routes
    location ^~ /api/ {
        proxy_pass http://127.0.0.1:8080;
    }

    location ^~ /oidc/ {
        proxy_pass http://127.0.0.1:8080;
    }

    location ^~ /.well-known/ {
        proxy_pass http://127.0.0.1:8080;
    }

    location ^~ /health {
        proxy_pass http://127.0.0.1:8080;
    }

    # Backend: realm protocol routes
    location ~ ^/realms/[^/]+/login$ {
        proxy_pass http://127.0.0.1:8080;
    }

    location ~ ^/realms/[^/]+/protocol/ {
        proxy_pass http://127.0.0.1:8080;
    }

    location ~ ^/realms/[^/]+/\.well-known/ {
        proxy_pass http://127.0.0.1:8080;
    }

    # Frontend WASI: everything else
    location / {
        proxy_pass http://127.0.0.1:3001;
    }
}
```

---

## Caddy example

```caddy
auth.example.com {
    @backend_api path /api/* /oidc/* /.well-known/* /health /health/*
    reverse_proxy @backend_api 127.0.0.1:8080

    @realm_login path_regexp realm_login ^/realms/[^/]+/login$
    reverse_proxy @realm_login 127.0.0.1:8080

    @realm_protocol path_regexp realm_protocol ^/realms/[^/]+/protocol/.+
    reverse_proxy @realm_protocol 127.0.0.1:8080

    @realm_well_known path_regexp realm_well_known ^/realms/[^/]+/\.well-known/.+
    reverse_proxy @realm_well_known 127.0.0.1:8080

    # Frontend WASI for everything else
    reverse_proxy 127.0.0.1:3001
}
```

---

## Traefik dynamic-file example

```yaml
http:
  routers:
    oidc-backend-api:
      rule: >
        Host(`auth.example.com`) &&
        (
          PathPrefix(`/api/`) ||
          PathPrefix(`/oidc/`) ||
          PathPrefix(`/.well-known/`) ||
          PathPrefix(`/health`)
        )
      service: oidc-backend
      priority: 200

    oidc-backend-realms-login:
      rule: Host(`auth.example.com`) && PathRegexp(`^/realms/[^/]+/login$`)
      service: oidc-backend
      priority: 210

    oidc-backend-realms-protocol:
      rule: Host(`auth.example.com`) && PathRegexp(`^/realms/[^/]+/protocol/.*`)
      service: oidc-backend
      priority: 210

    oidc-backend-realms-wellknown:
      rule: Host(`auth.example.com`) && PathRegexp(`^/realms/[^/]+/\\.well-known/.*`)
      service: oidc-backend
      priority: 210

    oidc-frontend:
      rule: Host(`auth.example.com`)
      service: oidc-frontend
      priority: 10

  services:
    oidc-backend:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8080"

    oidc-frontend:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:3001"
```

Higher priority on backend routes is important so the catch-all frontend router does not win.

---

## HAProxy example

```haproxy
frontend oidc_front
    bind *:80
    mode http

    option forwardfor
    http-request set-header X-Forwarded-Proto http if !{ ssl_fc }
    http-request set-header X-Forwarded-Proto https if { ssl_fc }
    http-request set-header X-Forwarded-Host %[req.hdr(host)]

    acl is_api path_beg /api/ /oidc/ /.well-known/ /health
    acl is_realm_login path_reg ^/realms/[^/]+/login$
    acl is_realm_protocol path_reg ^/realms/[^/]+/protocol/.*
    acl is_realm_well_known path_reg ^/realms/[^/]+/\.well-known/.*

    use_backend oidc_backend if is_api
    use_backend oidc_backend if is_realm_login
    use_backend oidc_backend if is_realm_protocol
    use_backend oidc_backend if is_realm_well_known

    default_backend oidc_frontend

backend oidc_backend
    mode http
    server backend1 127.0.0.1:8080

backend oidc_frontend
    mode http
    server frontend1 127.0.0.1:3001
```

## HAProxy TLS termination example (production-oriented baseline)

This is a stronger starting point for production-style deployments with:

- HTTP -> HTTPS redirect
- TLS termination at HAProxy
- forwarded headers for the backend
- host filtering
- health checks
- connection timeouts
- HSTS

Replace the certificate path and hostnames with your real values.

```haproxy
global
    log stdout format raw local0 info
    maxconn 50000
    tune.ssl.default-dh-param 2048

    # Reasonable modern TLS defaults; tune to your platform/compliance needs.
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256

defaults
    log global
    mode http
    option httplog
    option dontlognull
    option forwardfor
    retries 3

    timeout http-request 10s
    timeout connect 5s
    timeout client 60s
    timeout server 60s
    timeout http-keep-alive 15s

frontend oidc_http
    bind :80
    mode http
    http-request redirect scheme https code 301

frontend oidc_https
    bind :443 ssl crt /etc/haproxy/certs/auth.example.com.pem alpn h2,http/1.1
    mode http

    # Only serve the intended hostname.
    acl host_auth hdr(host) -i auth.example.com
    http-request deny deny_status 421 unless host_auth

    # Forward the original browser-facing origin to the WASI apps.
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Host %[req.hdr(host)]
    http-request set-header X-Forwarded-Port 443

    # Security headers at the edge. Avoid overriding CSP here unless you intend to.
    http-response set-header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
    http-response set-header X-Content-Type-Options nosniff
    http-response set-header Referrer-Policy strict-origin-when-cross-origin

    acl is_api path_beg /api/ /oidc/ /.well-known/ /health
    acl is_realm_login path_reg ^/realms/[^/]+/login$
    acl is_realm_protocol path_reg ^/realms/[^/]+/protocol/.*
    acl is_realm_well_known path_reg ^/realms/[^/]+/\.well-known/.*

    use_backend oidc_backend if is_api
    use_backend oidc_backend if is_realm_login
    use_backend oidc_backend if is_realm_protocol
    use_backend oidc_backend if is_realm_well_known

    default_backend oidc_frontend

backend oidc_backend
    mode http
    balance roundrobin

    option httpchk GET /health
    http-check expect status 200

    server backend1 127.0.0.1:8080 check inter 5s fall 3 rise 2
    # Add more backend WASI instances like:
    # server backend2 127.0.0.1:8081 check inter 5s fall 3 rise 2

backend oidc_frontend
    mode http
    balance roundrobin

    option httpchk GET /
    http-check expect status 200

    server frontend1 127.0.0.1:3001 check inter 5s fall 3 rise 2
    # Add more frontend WASI instances like:
    # server frontend2 127.0.0.1:3002 check inter 5s fall 3 rise 2
```

### HAProxy production notes

- Set the backend WASI issuer to the public origin, for example:
  - `OIDC_ISSUER=https://auth.example.com`
- If the backend is supposed to honor proxy headers, enable that only behind a trusted first hop:
  - `OIDC_TRUST_PROXY_HEADERS=true`
- If you scale out, keep the proxy routing logic identical for every instance group.
- Prefer doing rate limiting at the edge or load balancer layer; the app-local limiter is only a per-instance safety net unless you intentionally rely on it.
- The frontend WASI should be treated as an HTTP upstream, not as a static directory on disk; its assets are embedded into `oidc_admin_wasi.wasm`.

---

## Generic routing spec

If you have not chosen a proxy yet, this is the minimum rule set to preserve:

```text
backend:
  - /api/*
  - /oidc/*
  - /.well-known/*
  - /health*
  - /realms/{realm}/login
  - /realms/{realm}/protocol/*
  - /realms/{realm}/.well-known/*

frontend:
  - /
  - /admin*
  - /js/*
  - /style/*
  - /users*
  - /roles*
  - /groups*
  - /clients*
  - /realms
  - /realms/{id}
  - SPA fallback: everything else not matched above
```

## Post-quantum TLS 1.3 (`X25519MLKEM768`) termination

The backend WASI component negotiates hybrid post-quantum TLS 1.3 (`X25519MLKEM768`) on its outbound PostgreSQL and direct LDAP connections, while inbound HTTPS termination is handled by your reverse proxy. Enable `X25519MLKEM768` at the proxy edge so browser sign-ins, OIDC/SAML tokens, and admin API calls are also protected against harvest-now/decrypt-later attacks.

### Nginx (OpenSSL 3.5+)

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name auth.example.com;

    ssl_certificate     /etc/nginx/certs/auth.example.com.fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/auth.example.com.key;

    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
    ssl_prefer_server_ciphers off;

    # Include the proxy_set_header and location blocks from the Nginx example above.
}
```

### Caddy (built with Go 1.24+)

Go 1.24+ enables `X25519MLKEM768` by default for TLS 1.3. Pin TLS 1.3 on the site block when legacy TLS 1.2 clients are not required:

```caddy
auth.example.com {
    tls {
        protocols tls1.3
    }
    # Include the reverse_proxy blocks from the Caddy example above.
}
```

### Traefik (v3 built with Go 1.24+)

```yaml
tls:
  options:
    pqc:
      minVersion: VersionTLS13
      curvePreferences:
        - X25519MLKEM768
        - CurveP256
```

Attach `tls: { options: pqc }` to each HTTPS router.

### HAProxy (OpenSSL 3.5+)

In the `global` section of the HAProxy TLS termination example above, prefer `X25519MLKEM768` and optionally enforce TLS 1.3:

```haproxy
global
    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256
```

### Verify edge PQC negotiation

Confirm with OpenSSL 3.5+ that the public endpoint negotiates `X25519MLKEM768`:

```bash
openssl s_client -connect auth.example.com:443 -servername auth.example.com -tls1_3 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -E "Protocol|Cipher|Peer temp key|Server Temp Key|Negotiated TLS1.3 group"
```

---

## Mutual-TLS (RFC 8705) client authentication and certificate-bound tokens

Terminate Mutual-TLS at the reverse proxy and forward the client certificate to the backend over HTTP headers.

To avoid prompting end-user browsers for client certificates on `/authorize` and `/login`, expose a dedicated mTLS hostname (for example `mtls.auth.example.com`) for back-channel OIDC endpoints and advertise it via `mtls_endpoint_aliases`.

### Backend environment variables

```text
OIDC_MTLS_TRUST_PROXY_CERT_HEADER=true
OIDC_MTLS_CERT_HEADER=client-cert
OIDC_MTLS_VERIFY_HEADER=x-ssl-client-verify
OIDC_MTLS_BASE_URL=https://mtls.auth.example.com
```

> **Security requirement**: `OIDC_MTLS_TRUST_PROXY_CERT_HEADER` defaults to `false` (fail-closed). Only enable it when your first-hop reverse proxy **strips and overwrites** both the certificate header and the verify header on every incoming request.

Supported header formats:
- **RFC 9440 `Client-Cert`** (`:BASE64_DER:`) — recommended (Envoy, Caddy, HAProxy, Traefik)
- **URL-encoded PEM** (Nginx `$ssl_client_escaped_cert`)
- **Raw PEM or Base64 DER**

### Nginx mTLS listener example

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name mtls.auth.example.com;

    ssl_certificate        /etc/nginx/certs/mtls.auth.example.com.fullchain.pem;
    ssl_certificate_key    /etc/nginx/certs/mtls.auth.example.com.key;
    ssl_client_certificate /etc/nginx/certs/client-ca.pem;
    # Use `optional` for PKI (`tls_client_auth`) or `optional_no_ca` when also
    # supporting `self_signed_tls_client_auth` on the same listener.
    ssl_verify_client      optional;

    # Always strip/overwrite client cert headers to prevent spoofing.
    proxy_set_header Client-Cert $ssl_client_escaped_cert;
    proxy_set_header X-SSL-Client-Verify $ssl_client_verify;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;

    location ~ ^(/oidc/|/realms/[^/]+/protocol/openid-connect/)(token|userinfo|introspect|revoke|par|device/authorize|backchannel-authentication|ext/ciba/auth)$ {
        proxy_pass http://127.0.0.1:8080;
    }

    location / {
        return 404;
    }
}
```

### Caddy mTLS listener example

```caddy
mtls.auth.example.com {
    tls {
        client_auth {
            mode verify_if_given
            trust_pool file {
                pem_file /etc/caddy/certs/client-ca.pem
            }
        }
    }

    @mtls_endpoints path_regexp ^(/oidc/|/realms/[^/]+/protocol/openid-connect/)(token|userinfo|introspect|revoke|par|device/authorize|backchannel-authentication|ext/ciba/auth)$
    reverse_proxy @mtls_endpoints 127.0.0.1:8080 {
        header_up Client-Cert :{http.request.tls.client.certificate_der_base64}:
        header_up X-SSL-Client-Verify SUCCESS
    }

    respond 404
}
```

### HAProxy mTLS listener example

```haproxy
frontend oidc_mtls
    bind :443 ssl crt /etc/haproxy/certs/mtls.auth.example.com.pem ca-file /etc/haproxy/certs/client-ca.pem verify optional alpn h2,http/1.1
    mode http

    # Strip any caller-supplied headers first.
    http-request del-header Client-Cert
    http-request del-header X-SSL-Client-Verify

    http-request set-header Client-Cert :%[ssl_c_der,base64]: if { ssl_c_used }
    http-request set-header X-SSL-Client-Verify SUCCESS if { ssl_c_used } { ssl_c_verify 0 }

    acl is_mtls_path path_reg ^(/oidc/|/realms/[^/]+/protocol/openid-connect/)(token|userinfo|introspect|revoke|par|device/authorize|backchannel-authentication|ext/ciba/auth)$
    use_backend oidc_backend if is_mtls_path
    http-request deny deny_status 404
```

---

## Operational note

The frontend WASI does not serve files from disk at runtime. The admin HTML/CSS/JS are embedded into `oidc_admin_wasi.wasm` at build time. The reverse proxy should therefore treat the frontend WASI as a normal HTTP upstream, not as a filesystem/static-file root.
