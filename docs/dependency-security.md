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
```

Expected posture:

- **Post-quantum TLS (X25519MLKEM768)**: `rustls` (`0.23.48+`) compiles with
  `aws-lc-rs` and `prefer-post-quantum` for both PostgreSQL (`wasi-pg-client`
  `0.3.0`) and direct LDAPS/StartTLS (`oidc-oidc`). The `ring` crate is
  explicitly banned in [deny.toml](../deny.toml).
- **Post-quantum WebAuthn**: `passkey-auth` (`0.3.2+`) enables its `pqc`
  feature (`ml-dsa`).
- **RustCrypto / `crypto-bigint` hardening**: Upstream `passkey-auth` (`0.3.2`),
  `saml` (`0.1.0-alpha.5`), and `rsa` (`0.10.0`) all resolve a single
  `crypto-bigint 0.7.12` without local `[patch.crates-io]` overrides.
- **RSA advisory cleared**: Upgrading `rsa` to `0.10.0` resolved
  `RUSTSEC-2023-0071`; no RSA exception remains in `deny.toml`.
- **Frontend audit**: Run `npm audit` in `front/admin` and ensure zero open
  vulnerabilities before building `oidc-admin-wasi`.

If any security check fails, inspect its advisory and dependency chain before
releasing. Refresh dependencies with Cargo or npm and rerun the checks.

## Account for tracked advisory exceptions

Passing `cargo deny` means the dependency graph satisfies [deny.toml](../deny.toml),
including its explicit exceptions:

- `RUSTSEC-2026-0543` (`chrono` is unmaintained): PostgreSQL timestamp binding
  and decoding already bridge to `jiff` at the `oidc-repository` boundary
  (`wasi-pg-client 0.3.0`). Migrating the remaining domain/API `chrono` usages
  across the workspace to `jiff` is tracked as a dedicated follow-up.

Review all exceptions whenever updating dependencies.

## Validate a dependency update

Run the [workspace and WASI checks](../README.md#testing), including strict
native and `wasm32-wasip3` Clippy, release component builds, and P3 runtime
verification:

```bash
cargo run --locked -p oidc-wasm-dev -- runtime-test
```

The CLI builds the frontend and `wasm32-wasip3` components, checks HTTP and
PostgreSQL under Wasmtime, and stops the processes and database it creates. Use
`--skip-build` only when both components and the `http-client-smoke` probe are
already built. See the [runtime prerequisites and external database option](../README.md#testing).
