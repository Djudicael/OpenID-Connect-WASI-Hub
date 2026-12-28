#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.certs"
mkdir -p "$DIR"

if [ ! -f "$DIR/ca.crt" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$DIR/ca.key" -out "$DIR/ca.crt" \
    -days 30 -subj "/CN=OIDC Hub Local OIDF CA"
fi

cat > "$DIR/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:auth.localtest.me,DNS:mtls.auth.localtest.me,DNS:conformance.localtest.me,DNS:localhost,IP:127.0.0.1
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "$DIR/server.key" -out "$DIR/server.csr" \
  -subj "/CN=auth.localtest.me"
openssl x509 -req -in "$DIR/server.csr" \
  -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
  -out "$DIR/server.crt" -days 30 -extfile "$DIR/server.ext"

for name in client1 client2; do
  cat > "$DIR/${name}.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:${name}.fapi2.local
EOF
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$DIR/${name}.key" -out "$DIR/${name}.csr" \
    -subj "/CN=${name}.fapi2.local"
  openssl x509 -req -in "$DIR/${name}.csr" \
    -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
    -out "$DIR/${name}.crt" -days 30 -extfile "$DIR/${name}.ext"
done

chmod 644 "$DIR"/*.crt "$DIR"/*.key
echo "Generated local OIDF CA, server, and mTLS client certificates in $DIR"
