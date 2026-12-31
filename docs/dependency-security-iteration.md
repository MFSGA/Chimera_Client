# Dependency security iteration

## 2026-10-25: RustCrypto advisory remediation

### Baseline and scope

- Local `master` baseline: `redacted-client-snapshot-0021`; `origin/master` matched.
- Reference submodule `ref/`: `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`.
- The stable `v0.27.3` release and the current `latest` preview lockfile still contain `crypto-bigint 0.5.5` and `ctutils 0.4.2`; neither provides this remediation.
- The affected RustCrypto releases are pulled into the current workspace through `ring-compat` and `ctutils`' other consumers.

### Changes

- Removed the unused `ring-compat` dependency from `clash-lib`. No Rust source imports `ring_compat`, and the dependency was the only path to `crypto-bigint 0.5.5`, `p256 0.13`, and `p384 0.13` in this workspace.
- Updated the lockfile to `ctutils 0.4.5`, which includes the constant-time fixes and remains reachable through `digest` and Shadowsocks crypto dependencies.
- Updated `chacha20 0.10.0` to `0.10.2`. The `0.10.0` and `0.10.1` releases were yanked because of undefined behavior in the SSE2 backend; `0.10.2` includes the upstream fix ([PR #583](https://github.com/RustCrypto/stream-ciphers/pull/583)). This is compatible with the existing `chacha20poly1305` requirement.

### Validation

- `cargo fmt --all -- --check`: passed.
- `cargo check -p clash-lib --all-features --locked`: passed.
- `cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`: passed.
- `cargo test -p clash-lib --test lan_proxy_tests --all-features --locked`: 3 passed.
- `cargo test -p clash-lib --test shadowsocks_integration_tests --features shadowsocks --locked -- --test-threads=1`: started but was stopped at the user's request to skip further tests; no result is claimed.
- `cargo tree` confirmed `crypto-bigint 0.5.5` is no longer in the resolved graph, `ctutils 0.4.5` remains reachable, and `chacha20 0.10.2` replaces the yanked `0.10.0`.

### Remaining integration work

The separate Android repository `MFSGA/AChimera` has its own `uniffi/Cargo.lock` and currently pins `clash-lib` to Git revision `redacted-client-snapshot-1250` (the manifest comment identifies it as v0.27.3). This source-repository fix does not update that lockfile. A new compatible `Chimera_Client` release and an Android dependency/lockfile update are needed before that repository's CI can consume the fix.

## Dependency refresh for #157 and #172

Base 4ae9d93e, Dashboard aa68630b, Cargo 832471fb. The local replacement
keeps the dependency updates separate from the v0.36 router work.
Reference pins remain 624b4265, 058db74f and 95492550 (Mihomo).

- Dashboard uses TypeScript 7.1.2 directly. Oxlint replaces typescript-eslint,
  with the original React Hooks plugin and explicit JS and TS rules. Legacy
  octal literals are parser errors. The two disabled React rules remain
  disabled. Removed baseUrl, retained relative paths and refreshed the Nix hash.
- Keep wind-base/core/naive at 0.2.2 alongside wind-tuic, ShadowQUIC at 0.4,
  windows at 0.62 and sock2proc's windows-sys at 0.61. The newer API families
  require separate migrations. Keep netlink-packet-core at 0.9 to match
  netlink-packet-sock-diag. Transitive dependencies can use different versions.
- Use standard library file timestamps, fallible Hickory TXT test constructors
  and the optional Bollard image inspection argument. Spell out packet number
  identifiers without changing the QUIC implementation or spelling policy.

Local checks on macOS arm64 with Rust 1.100.1, Node 22.23.3 and pnpm 11.27.0:

- Dashboard: `pnpm install --frozen-lockfile`, `pnpm run lint`, `pnpm run build`,
  `node --test tests/*.test.mjs` (93 passed). `nix build --no-link .#default.pnpmDeps`
  passed. Full Nix packaging was not tested.
- `cargo check --locked -p clash-rs`, `cargo check --locked -p clash-lib --no-default-features`,
  `cargo clippy --locked -p clash-lib --all-targets --all-features -- -D warnings`,
  `cargo fmt --all -- --check` and typos 1.53.0 passed.
- `cargo test --locked -p clash-lib --all-features --lib -- quic_offload providers::fetcher app::dns::resolver::enhanced::tests:: proxy::tuic::tests::`
  passed 305 tests, 7 network tests ignored.
- `RUSTFLAGS="--cfg tokio_unstable --cfg docker_test --cfg throughput_test" cargo check --locked -p clash-lib --tests --all-features`
  passed after the Bollard fix. Linux Docker execution and Windows regression
  remain for CI. Revert the replacement commits together to restore the old locks.

The final TS7 migration was verified in a clean Dashboard directory with
`pnpm install --frozen-lockfile`, `pnpm exec tsc -v` (7.1.2), `pnpm why typescript`
(one version), `pnpm run lint`, `pnpm run typecheck`, `pnpm run build` and
`pnpm test` (93 passed). Isolated negative fixtures triggered TS2322, TS1121,
no-explicit-any, no-unused-vars and rules-of-hooks. Oxlint and ESLint rule
implementations can differ. Revert the TS7-only commit to restore the dual
compiler setup, including its corresponding pnpm lock and Nix hash.
