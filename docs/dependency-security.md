# Check dependency security and post-quantum posture before a release

[Documentation home](README.md) · [Operations](operations.md)

Use the repository's pinned Rust toolchain (`1.100.1` with `wasm32-wasip3`) and
run the commands from the repository root in WSL. Install `cargo-deny` if it is
not available; WASI `wasm32-wasip3` builds require WASI SDK 34 (for `aws-lc-sys`
C compilation), PostgreSQL integration tests need Podman, and the WASI runtime
checks need Wasmtime 48.0.1 and OpenSSL.

## Check the resolved dependencies and PQC posture

```bash
cargo deny --locked check advisories bans licenses sources
cargo tree --locked -i crypto-bigint
cargo tree --locked -p openid-connect-wasi --target wasm32-wasip3 -f '{p} ({f})' | grep -E 'rustls v[0-9]' | grep -v 'prefer-post-quantum'
cargo tree --locked -p openid-connect-wasi --target wasm32-wasip3 -i ring
cargo tree --locked -i chrono
```

Expected posture:

- **Post-quantum TLS (`X25519MLKEM768`)**: `rustls` (`0.23.49+`) compiles with
  `aws-lc-rs` and `prefer-post-quantum` for both PostgreSQL (`wasi-pg-client`
  `0.4.0`) and direct LDAPS/StartTLS (`oidc-oidc`). The `ring` crate is
  explicitly banned in [deny.toml](../deny.toml). Runtime negotiation of
  `X25519MLKEM768` is verified in direct LDAP unit tests and in the live WASI
  guest handshake test inside `oidc-wasm-dev runtime-test`. Enforce
  `sslmode=verify-full` on `OIDC_DATABASE_URL`, optional `"tls_1_3_only": true`
  on direct LDAP providers, and `X25519MLKEM768` TLS 1.3 at the reverse proxy
  ([proxy cookbook](../deploy/proxy-cookbook.md#post-quantum-tls-13-x25519mlkem768-termination)).
- **Post-quantum WebAuthn**: `passkey-auth` (`0.3.2+`) enables its `pqc`
  feature (`ml-dsa`) and registration ceremonies advertise ML-DSA-44/65/87
  alongside classical ES256/EdDSA/RS256 fallbacks (`.allow_ml_dsa(true)`).
- **Opt-in FIPS 204 `ML-DSA-65` JWT signing, `private_key_jwt` & AKP JWKS**:
  Pure-Rust `ml-dsa` (`0.1.3`) supports `OIDC_ACCESS_TOKEN_SIGNING_ALG=ML-DSA-65`,
  publishes AKP JWKs (`kty: "AKP"`, `alg: "ML-DSA-65"`), generates per-realm
  ML-DSA-65 keys automatically for newly created realms, and verifies
  `private_key_jwt` client assertions signed with `ML-DSA-65` against a
  client's AKP JWKS (advertised in
  `token_endpoint_auth_signing_alg_values_supported`). See
  [access-token signing](access-token-signing.md) and
  [service accounts and agents](service-accounts-and-agents.md).
- **Opt-in FIPS 203 `ML-KEM-768` JWE & classical JWE trade-offs**: Pure-Rust
  `ml-kem` (`0.3.8`) supports `ML-KEM-768` + `A256GCM` JWE encryption alongside
  symmetric `dir` (`A256GCM`) and legacy `RSA-OAEP-256`. Prefer `dir` or
  `ML-KEM-768` when long-term harvest-now/decrypt-later confidentiality of
  encrypted ID tokens or request objects matters; `RSA-OAEP-256` uses classical
  RSA key wrapping.
- **SAML 2.0 cryptographic posture**: SAML signing enforces SHA-256+ digests
  (`DigestAlgorithm::Sha256`) and assertion encryption uses `AES-256-GCM` with
  `RSA-OAEP`; because XML-DSig/XML-Enc standards do not yet define interoperable
  PQC profiles, SAML transport confidentiality relies on reverse-proxy PQC TLS
  1.3 (`X25519MLKEM768`).
- **Domain-separated encryption at rest & rotation**: `OIDC_ENCRYPTION_KEY`
  derives purpose-specific AES-256-GCM subkeys via HKDF-SHA256 with versioned
  `v1:<kid>:<b64>` ciphertexts and zero-downtime key rotation via
  `OIDC_ENCRYPTION_KEY_PREVIOUS`.
- **RustCrypto / `crypto-bigint` hardening**: Upstream `passkey-auth` (`0.3.2`),
  `saml` (`0.1.0-alpha.6`), and `rsa` (`0.10.0`) resolve a single
  `crypto-bigint 0.7.12` without local `[patch.crates-io]` overrides.
- **Zero tracked advisory exceptions**: `chrono` has been replaced workspace-wide
  by `jiff` (`1.x`), clearing `RUSTSEC-2026-0543` (`ignore = []` in
  [deny.toml](../deny.toml)), and `rsa 0.10.0` cleared `RUSTSEC-2023-0071`.
- **Frontend audit**: Run `npm audit` in `front/admin` and ensure zero open
  vulnerabilities before building `oidc-admin-wasi`.

If any security check fails, inspect its advisory and dependency chain before
releasing. Refresh dependencies with Cargo or npm and rerun the checks.

## Validate a dependency update

Run the [workspace and WASI checks](../README.md#testing), including strict
native and `wasm32-wasip3` Clippy, release component builds, and P3 runtime
verification:

```bash
cargo run --locked -p oidc-wasm-dev -- runtime-test
```

The CLI builds the frontend and `wasm32-wasip3` components, checks HTTP,
PostgreSQL, and live `X25519MLKEM768` PQC TLS negotiation under Wasmtime, and
stops the processes and database it creates. Use `--skip-build` only when both
components and the `http-client-smoke` probe are already built. See the
[runtime prerequisites and external database option](../README.md#testing).
