# Use service accounts and agent identities

[Documentation home](README.md) · [Backend-service use case](use-cases/backend-service.md) · [Agent use case](use-cases/agent-identity.md)

The hub uses standard OAuth clients for workloads. There is no separate human-looking service-user account to maintain.

## Backend service without a user

Create a confidential client with the `client_credentials` grant:

![Configure a confidential client for Client Credentials](assets/application-integration/service-client.png)

1. Open **Clients** and choose **Add Client**.
2. Select the target realm and enter a stable client ID such as `invoice-worker`.
3. Choose **Confidential**.
4. Select **Client Credentials** as the allowed grant.
5. Select only the scopes needed by the downstream API.
6. Leave the secret blank to generate one, create the client, and immediately store the copied secret in the workload's secret manager.

Request a token from the realm token endpoint using HTTP Basic authentication:

```sh
curl --fail-with-body \
  --user "$CLIENT_ID:$CLIENT_SECRET" \
  --header "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "scope=orders.read" \
  "https://identity.example.com/realms/$REALM/protocol/openid-connect/token"
```

The response contains a bearer access token valid for 15 minutes and no refresh token. Request a new token when needed. The subject identifies the client, and UserInfo rejects this token because no person is involved.

### Client authentication security and WASI performance

- **Prefer auto-generated secrets or `private_key_jwt` (`ML-DSA-65` / `EdDSA`):** Server-generated client secrets carry 256 bits of CSPRNG randomness (providing 128-bit post-quantum resistance against Grover's algorithm). They are stored as salted constant-time HMAC-SHA256 digests (`hmac-sha256-v1:<salt_hex>:<digest_hex>`), avoiding Argon2id CPU/memory stalls on high-throughput WASI token requests.
- **Short manual secrets remain protected by Argon2id:** If an administrator supplies a manual `client_secret` shorter than 32 characters via `POST /api/clients` or `PUT /api/clients/{id}`, the Hub automatically hashes it with Argon2id (and logs a warning) so offline brute-force resistance is never weakened. Legacy `$argon2...` client hashes already stored in PostgreSQL continue to verify transparently; rotating the secret with a generated or >= 32-character value migrates the stored hash to `hmac-sha256-v1:`.
- **Human user passwords always use Argon2id:** Fast client-secret verification applies only to machine `client_secret` values, never to end-user passwords.
- **Zero-shared-secret option (`private_key_jwt`, including post-quantum `ML-DSA-65`):** For production workloads, configure `token_endpoint_auth_method: "private_key_jwt"` with a client JWKS containing an **ML-DSA-65** AKP key (`{"kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "...", "pub": "<base64url>"}`) for full FIPS 204 post-quantum client authentication, or an Ed25519 (OKP) / RSA key for classical interoperability. No shared secret is stored on the server.

## Agent acting independently

Use the same Client Credentials pattern for an unattended software agent. Give each deployed agent or trust boundary a separate client ID so audit and revocation remain precise. Add a protocol mapper when a downstream API needs a stable agent type, deployment, or audience claim.

Do not share one client secret between unrelated agents. Disabling one client should stop only that agent.

## Agent acting for a person

When an agent performs work on behalf of a person, obtain user authorization instead of silently using the agent's own token:

- Use Authorization Code with PKCE for an agent that can open a browser.
- Use Device Authorization for a command-line or input-constrained agent.
- Use CIBA when the person should approve from another signed-in device.
- Request `offline_access` only when the person understands and approves continued access after browser logout.

The resulting user token preserves user identity and consent. See [offline access](offline-access.md) and [CIBA](ciba.md) for their lifecycle rules.

## Delegated token exchange (RFC 8693)

When a broker or orchestrator exchanges a caller's token for a narrower downstream access token (for example, to scope an agent to a single execution run while preserving the actor audit trail), enable **Token Exchange (RFC 8693)** on the confidential broker client:

1. Open **Clients**, select the broker client (or create a new **Confidential** client), and check **Token Exchange (RFC 8693)** (`urn:ietf:params:oauth:grant-type:token-exchange`).
2. Configure strong client authentication (`tls_client_auth`, `self_signed_tls_client_auth`, or `private_key_jwt`) and enable **Certificate-Bound Access Tokens (`cnf.x5t#S256`)** if downstream services enforce mTLS token binding.
3. Click **Save Changes**.

Call the token endpoint (or the mTLS token endpoint alias) with `subject_token`, an optional `actor_token`, and an optional RFC 8707 `resource` URI:

```sh
curl --fail-with-body \
  --cert broker.crt --key broker.key \
  --header "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "client_id=$BROKER_CLIENT_ID" \
  --data-urlencode "subject_token=$SUBJECT_ACCESS_TOKEN" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "actor_token=$ACTOR_ACCESS_TOKEN" \
  --data-urlencode "actor_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "resource=https://api.example.com/v1/organizations/$ORG_UUID/run-grants/$RUN_UUID" \
  --data-urlencode "scope=secrets.read" \
  "https://mtls.auth.example.com/realms/$REALM/protocol/openid-connect/token"
```

Security invariants enforced by the Hub on every exchange:

- **Realm & session integrity**: `subject_token` must belong to the same realm as the broker client, and revoked or expired access-token sessions are rejected with `400 invalid_grant`.
- **Nested actor chain (`act`, RFC 8693 §4.1)**: when a valid `actor_token` is supplied, the Hub verifies its signature, `exp`/`nbf`, issuer, and active session, then embeds `"act": { "sub": "<actor_sub>" }` (preserving any prior `act` chain up to a depth of 8). Invalid or expired actor tokens are rejected fail-closed with `400 invalid_grant`.
- **Scoped run-grant projection (`run_id` / `org_id`)**: when `resource` matches `https://<host>[:port]/v1/organizations/<org_uuid>/run-grants/<run_uuid>` with canonical UUIDs, the Hub checks that `<org_uuid>` matches any existing `org_id` / `organization_id` claim on `subject_token` (otherwise failing closed with `400 invalid_grant`) and projects `run_id` and `org_id` into the exchanged access token. For any other `resource` URI, no `run_id` claim is injected.
- **No scope escalation & preserved mTLS binding**: resulting scopes are strictly constrained to the client's allowed scopes, `issued_token_type` is `urn:ietf:params:oauth:token-type:access_token`, and mTLS `cnf.x5t#S256` binding is preserved on the issued token.
- **RFC 9068 access token typing**: issued JWT access tokens carry `"typ": "at+jwt"` to prevent cross-token confusion with ID tokens or logout tokens.

## Agent administering the hub

Client Credentials tokens are intended for application APIs. For an agent that creates users, runs workflows, or calls another hub administration endpoint, create a realm-scoped [administration API key](api-keys.md) with the smallest required permissions.

Keep application client secrets and administration API keys in separate secret entries. They authorize different resources and need separate replacement schedules. API keys support rotation with a 24-hour grace period. For an OIDC client secret, create a replacement client, move the workload, verify it, and disable the old client.

## Protect the downstream API

The API must validate signature, issuer, audience, expiry, and required scopes on every request. Use an audience protocol mapper when the API needs its own `aud` value. For resource and context-based decisions, use [Authorization Services](authorization-services.md).
