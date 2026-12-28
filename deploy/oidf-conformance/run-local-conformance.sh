#!/usr/bin/env bash
# Runs the official OpenID Foundation Conformance Suite locally via Podman
# against the real WASI Hub component (`openid_connect_wasi.wasm` under `wasmtime serve`).
#
# Usage:
#   bash deploy/oidf-conformance/run-local-conformance.sh [basic|fapi2|all|config] [--keep]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OIDF_DIR="$REPO_ROOT/deploy/oidf-conformance"
MODE="${1:-all}"
KEEP="${2:-}"
if [ "$MODE" = "--keep" ]; then
  MODE="all"
  KEEP="--keep"
fi

cd "$REPO_ROOT"
source ~/.nvm/nvm.sh 2>/dev/null || true

if [ ! -f "$REPO_ROOT/target/wasm32-wasip3/release/openid_connect_wasi.wasm" ]; then
  echo "Building openid-connect-wasi (wasm32-wasip3 release)..."
  cargo build --locked -p openid-connect-wasi --target wasm32-wasip3 --release
fi

bash "$OIDF_DIR/generate-local-certs.sh"

# 1. Start a disposable PostgreSQL container for the WASI Hub
PG_NAME="oidc-hub-oidf-pg"
podman rm -f -v "$PG_NAME" >/dev/null 2>&1 || true
podman run -d --name "$PG_NAME" \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=oidc_hub \
  -p 127.0.0.1:15432:5432 \
  docker.io/library/postgres:16-alpine >/dev/null

WASMTIME_PID=""
cleanup() {
  if [ "$KEEP" = "--keep" ]; then
    echo "Leaving OIDF Conformance Suite running at https://localhost:8443 (PID $WASMTIME_PID)"
    return
  fi
  [ -n "$WASMTIME_PID" ] && kill "$WASMTIME_PID" 2>/dev/null || true
  pkill -f "openid_connect_wasi.wasm" 2>/dev/null || true
  (cd "$OIDF_DIR" && podman-compose -f compose.yml down -v >/dev/null 2>&1 || true)
  podman rm -f -v "$PG_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Waiting for PostgreSQL..."
for _ in $(seq 1 40); do
  if podman exec "$PG_NAME" pg_isready -U postgres -d oidc_hub >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

export OIDC_DATABASE_URL="postgresql://postgres:postgres@127.0.0.1:15432/oidc_hub?sslmode=disable"
cargo run --locked -p oidc-migrate

# 2. Generate ephemeral signing keys and start the real WASI component on 0.0.0.0:18480
TMP_KEYS="$(mktemp -d)"
openssl genrsa 2048 2>/dev/null | openssl rsa -traditional -out "$TMP_KEYS/rsa.pem" 2>/dev/null
openssl genpkey -algorithm ED25519 -out "$TMP_KEYS/ed.pem" 2>/dev/null
RSA_PEM="$(cat "$TMP_KEYS/rsa.pem")"
ED_PEM="$(cat "$TMP_KEYS/ed.pem")"
rm -rf "$TMP_KEYS"

pkill -f "openid_connect_wasi.wasm" 2>/dev/null || true
sleep 1

ID_ALG="RS256"
AT_ALG="RS256"
REQ_PAR="false"
if [ "$MODE" = "fapi2" ]; then
  ID_ALG="EdDSA"
  AT_ALG="EdDSA"
  REQ_PAR="true"
fi

OIDC_ISSUER="https://auth.localtest.me:8444" \
OIDC_DATABASE_URL="$OIDC_DATABASE_URL" \
OIDC_ENCRYPTION_KEY="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" \
OIDC_PAIRWISE_SALT="oidf-local-conformance-pairwise-salt" \
OIDC_SIGNING_KEY="$RSA_PEM" \
OIDC_ED25519_KEY="$ED_PEM" \
OIDC_ID_TOKEN_SIGNING_ALG="$ID_ALG" \
OIDC_ACCESS_TOKEN_SIGNING_ALG="$AT_ALG" \
OIDC_REQUIRE_PAR="$REQ_PAR" \
OIDC_MTLS_TRUST_PROXY_CERT_HEADER="true" \
OIDC_MTLS_CERT_HEADER="client-cert" \
OIDC_MTLS_VERIFY_HEADER="x-ssl-client-verify" \
OIDC_MTLS_BASE_URL="https://mtls.auth.localtest.me:8444" \
wasmtime serve \
  --addr 0.0.0.0:18480 \
  -W component-model-async=y \
  -S p3=y -S cli=y -S inherit-network=y -S inherit-env=y -S tcp=y -S allow-ip-name-lookup=y \
  "$REPO_ROOT/target/wasm32-wasip3/release/openid_connect_wasi.wasm" \
  >/tmp/oidf-wasmtime.log 2>&1 &
WASMTIME_PID=$!

echo "Waiting for WASI Hub on :18480..."
HUB_READY=0
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18480/health/ready >/dev/null 2>&1; then
    HUB_READY=1
    break
  fi
  sleep 1
done
if [ "$HUB_READY" != "1" ]; then
  echo "WASI Hub failed to become ready on :18480:"
  cat /tmp/oidf-wasmtime.log
  exit 1
fi

# 3. Start OIDF Conformance Suite + Nginx HTTPS/mTLS proxy
(cd "$OIDF_DIR" && podman-compose -f compose.yml down -v >/dev/null 2>&1 || true)
(cd "$OIDF_DIR" && podman-compose -f compose.yml up -d)

echo "Waiting for OIDF Conformance Suite on https://localhost:8443..."
for _ in $(seq 1 90); do
  if curl -skf https://localhost:8443/api/server >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

# 4. Seed realm + bootstrap admin API key, then seed OIDF test user & clients via Hub Admin API
REALM_ID="11111111-1111-7111-8111-111111111111"
API_KEY_SECRET="OidfBootstrapSecretKeyForLocalConformance0001"
API_KEY_RAW="oidc_prod.oidf1234.${API_KEY_SECRET}"
API_KEY_HASH="sha256\$$(printf '%s' "$API_KEY_RAW" | sha256sum | awk '{print $1}')"

podman exec -i "$PG_NAME" psql -U postgres -d oidc_hub >/dev/null <<SQL
INSERT INTO realms (id, name, display_name, enabled, config)
VALUES ('$REALM_ID', 'master', 'Master', true, '{}'::jsonb)
ON CONFLICT (name) DO NOTHING;

INSERT INTO api_keys (id, realm_id, name, prefix, hashed_secret, scopes, revoked)
VALUES (
  '33333333-3333-7333-8333-333333333333',
  '$REALM_ID',
  'OIDF Bootstrap Key',
  'oidf1234',
  '$API_KEY_HASH',
  '["*"]'::jsonb,
  false
) ON CONFLICT (id) DO NOTHING;
SQL

echo "Seeding OIDF test user and clients via WASI Hub Admin API..."
curl -sf -X POST "http://127.0.0.1:18480/api/users" \
  -H "x-api-key: $API_KEY_RAW" \
  -H "Content-Type: application/json" \
  -d "{
    \"realm_id\": \"$REALM_ID\",
    \"email\": \"oidf-user@example.com\",
    \"username\": \"oidf-user\",
    \"password\": \"OidfTestPass123!\",
    \"given_name\": \"Oidf\",
    \"family_name\": \"Tester\",
    \"enabled\": true,
    \"email_verified\": true
  }" >/dev/null

for pair in \
  "oidf-basic-client-1|OidfBasicSecretOne12345678901234567890!" \
  "oidf-basic-client-2|OidfBasicSecretTwo12345678901234567890!"; do
  CID="${pair%%|*}"
  CSEC="${pair##*|}"
  curl -sf -X POST "http://127.0.0.1:18480/api/clients" \
    -H "x-api-key: $API_KEY_RAW" \
    -H "Content-Type: application/json" \
    -d "{
      \"realm_id\": \"$REALM_ID\",
      \"client_id\": \"$CID\",
      \"client_type\": \"confidential\",
      \"client_secret\": \"$CSEC\",
      \"name\": \"$CID\",
      \"redirect_uris\": [\"https://localhost:8443/test/a/oidc-hub-basic/callback\"],
      \"allowed_scopes\": [\"openid\", \"profile\", \"email\", \"address\", \"phone\", \"offline_access\"],
      \"allowed_grant_types\": [\"authorization_code\", \"refresh_token\", \"client_credentials\"],
      \"pkce_required\": false,
      \"enabled\": true,
      \"token_endpoint_auth_method\": \"client_secret_basic\"
    }" >/dev/null
done

for pair in \
  "oidf-fapi2-client-1|client1.fapi2.local" \
  "oidf-fapi2-client-2|client2.fapi2.local"; do
  CID="${pair%%|*}"
  SAN="${pair##*|}"
  curl -sf -X POST "http://127.0.0.1:18480/api/clients" \
    -H "x-api-key: $API_KEY_RAW" \
    -H "Content-Type: application/json" \
    -d "{
      \"realm_id\": \"$REALM_ID\",
      \"client_id\": \"$CID\",
      \"client_type\": \"confidential\",
      \"name\": \"$CID\",
      \"redirect_uris\": [\"https://localhost:8443/test/a/oidc-hub-fapi2/callback\"],
      \"allowed_scopes\": [\"openid\", \"profile\", \"email\"],
      \"allowed_grant_types\": [\"authorization_code\", \"refresh_token\", \"client_credentials\"],
      \"pkce_required\": true,
      \"enabled\": true,
      \"token_endpoint_auth_method\": \"tls_client_auth\",
      \"tls_client_auth_san_dns\": \"$SAN\",
      \"tls_client_certificate_bound_access_tokens\": true
    }" >/dev/null
done

# 5. Run interactive Playwright OIDF Conformance Plans
node "$OIDF_DIR/run-interactive-plans.mjs" "$MODE"
