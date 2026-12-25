# Iteration Plan

## 当前迭代（2026-12-24）

先把已有客户端分支的成果整合到本地，再逐项核对 clash-rs 和 meow-rs 的行为。基线、已复现的问题、回归命令和后续范围见 [DNS 与本地融合记录](docs/dns-compat-matrix.md#2026-12-24-本地融合与双上游对照)。

1. 对照两个项目时先以本地固定快照复测，再单独标注更新的上游提交。功能已有等价实现时优先补缺失的回归测试。
2. 下一项先对照 meow-rs 的 `fake-ip-filter` 规则集导入，限定内联 domain 规则集。先验证匹配与未匹配、缺失引用、白名单与黑名单、重载失败保留旧策略，再评估 GeoSite 数据依赖。暂不放开其他未支持语法。
3. 继续保留多网卡实测和协议端到端验证待办。各工作树的未提交草稿单独核对，不批量覆盖。

## 网络变化可用性与多网卡路径（2026-10-07）

- 执行入口：[网络变化可用性与路径调度迭代计划](docs/network-availability-iteration-plan.md)，以“当前执行计划”中的 B0–B11 为准。
- 目标保持：在用户允许的路径内自动恢复新连接；已有连接尽力保留，无法恢复时明确结束。显式接口/地址族约束不能因自动降级被悄悄违反。
- B0–B6 已完成代码级与受控回归；B8 DIRECT TCP 有界调度、B9 被动恢复防抖、B10 运行时偏好与 Explain API 已完成计划范围内的代码切片。
- B7 已将实际 PathId 接入 gRPC/XHTTP H2/H3 池选择性退休，覆盖代理端点 TCP/UDP、DNS 和 VLESS/Trojan/AnyTLS/SOCKS/Shadowsocks TCP 最终目标响应证据；Hysteria2 普通及 Salamander QUIC 已使用 connector 选路，并加入代次/路径池检查和旧拨号取消。
- B7 已为 Hysteria2 UDP 隧道补充基于最终目标响应的 `proxyUdp` 证据，并与外层 QUIC 代理端点证据区分；端口跳跃现在复用注册 connector，且在 PathId 可用时固定到初始连接路径，网络恢复可取消进行中的 hop socket 建立。仍欠代理链逐跳物理身份和代理服务端端到端测试。
- 真实双网卡、route-all、休眠、长期资源趋势和恢复时间预算需专用环境验收；平台实现与平台验收分别记录。
- Flow 为逐会话事实；Route 决定逻辑出口，Path 决定网卡/地址族；Preference 与 Constraint 分开。指南的 Ethernet/IPv4 优先顺序先作为可选策略示例，保留现有默认行为。
- 两篇设计指南用于确定范围与行为契约；实现仍按本计划小步验证。暂缓完整 [Core / Router 重构](docs/core-router-iteration-plan.md)，仅复用新 Flow/Path 切片所需边界，不实施规则索引、Compiled Engine 或 APP-ID。
- 现有 A0–A4 和状态机章节继续保存历史证据；专用硬件可用时可提前完成 A4，不从受控注入或 reset 测试推断真实自动切换通过。

以下历史执行规范与 backlog 仅作资料；本轮范围、顺序和验收以新计划及当前 `AGENTS.md` 为准，不构成本次实现、提交或发布授权。历史完成记录继续保留供查证。

## Execution Mode

- Iterate task by task.
- Do not mix multiple tasks in one implementation cycle.
- Do not ask for confirmation during normal iteration.
- If a task cannot be solved, skip it and record the reason.
- Each completed task must be committed as one separate git commit.
- Do not push, amend commits, rewrite history, or modify unrelated files.

## Per-Task Workflow

1. Read the current implementation.
2. Locate and study the corresponding implementation in `ref`.
3. Treat `ref` as the preferred behavior and implementation reference.
4. Only diverge from `ref` if it is confirmed to contain a bug or conflicts with this Rust architecture.
5. Implement the smallest correct change.
6. Add tests for the task.
7. Run relevant verification commands.
8. Fix failures until the task passes or is explicitly skipped.
9. Commit only the files related to the current task.
10. Move to the next task.

## Testing Requirements

Every task must include a test case.

Preferred test order:

1. Unit tests for parsing, conversion, pure logic, and boundary behavior.
2. Integration tests for cross-module behavior.
3. End-to-end tests for CLI, runtime, config loading, and network flow behavior.

If automated testing is not feasible, record the reason and provide a manual or semi-automated verification path.

## Verification Commands

Use the narrowest useful command first.

Common commands:

- `cargo fmt`
- `cargo test -p <crate> <test>`
- `cargo check --all`
- `cargo clippy --all-targets --all-features`
- `cargo test --all`

## Commit Rules

Before each commit:

1. Run `git status`.
2. Run `git diff`.
3. Run `git log --oneline -10`.
4. Stage only files related to the current task.
5. Commit with a concise English message.

Rules:

- One task equals one commit.
- Do not commit unrelated changes.
- Do not revert user changes.
- Do not push unless explicitly requested.
- Do not amend unless explicitly requested.

## Skip Record Format

If a task cannot be completed, record it as:

```text
Skipped task: <task name>
Reason: <why it cannot be completed now>
Attempts: <what was tried>
Follow-up: <recommended next step>
```

## Ref Alignment Phase

After the current task list is completed:

1. Compare the current project with the latest `ref` code.
2. Identify features or behavior not yet implemented.
3. Add missing items to a new iteration task list.
4. Continue iterating task by task.
5. Repeat until the current project matches `ref` functionality.

## Mihomo Alignment Phase

After matching `ref`:

1. Use `https://github.com/MetaCubeX/mihomo/tree/Meta` as the upstream feature reference.
2. Compare current project functionality with mihomo.
3. Convert missing features into new iteration tasks.
4. Implement, test, and commit one task at a time.
5. Continue until the current project fully aligns with mihomo features.
## Model Constraint

- Use only free models when model selection is required, **except** for Plan Builder/Prometheus planning roles which may use GPT.
- All exploration, librarian, implementation, QA, review, and automation roles must use free models when model choice is available.
- If a non-plan-builder role cannot be executed with a free model, it must stop and record a blocker/skip rather than using GPT or paid models.
## Non-Free-Model Blocker Rule

If a non-plan-builder role (explore, librarian, implementation, QA, review, automation) cannot be executed with a free model, it must stop and record a blocker/skip instead of silently using GPT or paid models.

This rule connects to the existing Skip Record Format: record the task as skipped with reason "non-free-model unavailability" and follow-up "resolve model availability or escalate".

## Status and Evidence Rule

Future executors should track task status (completed/in-progress/skipped) in the plan file and capture verification evidence (command output, diffs, test results) in .omo/evidence/ without requiring human confirmation.

This rule preserves the existing one-task-one-commit discipline and does not change backlog task meanings.

## Completion Definition

There are no new tasks only when:

1. All planned tasks are completed or explicitly recorded as skipped.
2. The project is functionally aligned with `ref`.
3. The project is functionally aligned with mihomo Meta.
4. All completed tasks have tests.
5. All completed tasks have individual commits.

## Initial Ref Alignment Backlog

This backlog is the first task batch found by comparing the current workspace against `ref`.
Each item must be implemented, tested, and committed separately.

### Task 1: Align TUN + Fake-IP Runtime Behavior With Mihomo

- Reference: `ref` TUN/DNS implementation first, then mihomo Meta behavior from `https://github.com/MetaCubeX/mihomo/tree/Meta`.
- Current gap: when `tun + fake-ip` is enabled, the default DNS server behavior must be tied to the TUN gateway, and domain traffic must follow mihomo-style fake-ip routing semantics.
- Expected behavior: enabling `tun + fake-ip` makes domain website access receive a fake IP first, then dispatch by the original domain rule context.
- Expected behavior: when the selected outbound is a proxy, the core must not resolve the real destination IP locally; real domain resolution is delegated to the proxy node.
- Expected behavior: direct or otherwise IP-required paths may resolve real IPs only when routing requires it.
- Privilege note: TUN feature verification may require root privileges. Full root permission can be granted for this task when needed.
- Test environment note: root permission is required for real TUN verification.
- Test environment note: when enumerating local network interfaces, the configured virtual TUN interface is expected to appear.
- Expected behavior: the virtual TUN interface must use a DNS server endpoint in the same address family/network as the TUN gateway, not the gateway IP itself and not a public IP address.
- Expected behavior: the designed DNS server endpoint should generally be the next host address after the gateway, for example gateway `192.168.10.1` maps to DNS server `192.168.10.2`; confirm the exact behavior against mihomo core before implementation.
- Expected test: unit or integration test proving DNS listener/gateway defaults are derived from TUN settings when fake-ip is active.
- Expected test: root-enabled E2E test proving the virtual TUN interface has the expected LAN-style gateway/DNS address after startup.
- Expected test: integration or end-to-end test proving a domain query returns a fake IP and dispatch keeps the original domain for proxy routing.
- Suggested verification: focused `cargo test -p clash-lib <tun_fake_ip_test>`, `cargo test -p clash-lib <dns_config_test>`, and root-enabled E2E verification for real TUN behavior.

### Task 2: Restore Proxy Group API Response Parity

- Reference: `ref/clash-lib/src/proxy/group/mod.rs`.
- Current gap: group API responses do not include `hidden` and `testUrl`, and `icon` is omitted instead of defaulting to an empty string.
- Expected test: unit or API serialization test proving selector/url-test/fallback group responses match the `ref` response shape.
- Suggested verification: `cargo test -p clash-lib <group_api_response_test>` and `cargo fmt`.

### Task 3: Add Relay Proxy Group Config Parsing

- Reference: `ref/clash-lib/src/config/internal/proxy.rs` and `ref/clash-lib/src/proxy/group/relay/`.
- Current gap: `relay` groups are absent from `OutboundGroupProtocol`, runtime group modules, and group conversion wiring.
- Expected test: config parsing test for a `proxy-groups` entry with `type: relay`, including proxy list validation.
- Suggested verification: `cargo test -p clash-lib <relay_group_test>` and `cargo check -p clash-lib`.

### Task 4: Add Load-Balance Proxy Group Config Parsing

- Reference: `ref/clash-lib/src/config/internal/proxy.rs` and `ref/clash-lib/src/proxy/group/loadbalance/`.
- Current gap: `load-balance` groups and `LoadBalanceStrategy` are absent.
- Expected test: config parsing test covering `consistent-hashing` and `round-robin` strategy values.
- Suggested verification: `cargo test -p clash-lib <load_balance_group_test>` and `cargo check -p clash-lib`.

### Task 5: Add Smart Proxy Group Config Parsing

- Reference: `ref/clash-lib/src/config/internal/proxy.rs` and `ref/clash-lib/src/proxy/group/smart/`.
- Current gap: `smart` groups are absent from config and runtime group modules.
- Expected test: config parsing test for `type: smart` with health-check fields and proxy references.
- Suggested verification: `cargo test -p clash-lib <smart_group_test>` and `cargo check -p clash-lib`.

### Task 6: Add VMess Outbound Config And Converter

- Reference: `ref/clash-lib/src/config/internal/proxy.rs`, `ref/clash-lib/src/proxy/vmess/`, and `ref/clash-lib/src/proxy/converters/vmess.rs`.
- Current gap: `vmess` is missing from outbound config, converter wiring, `OutboundType`, and runtime proxy modules.
- Expected test: config/converter test that builds a VMess outbound from YAML, including TLS and network options supported by `ref`.
- Suggested verification: `cargo test -p clash-lib <vmess_test>` and `cargo check -p clash-lib`.

### Task 7: Add Shadowsocks Outbound Config And Converter

- Reference: `ref/clash-lib/src/config/internal/proxy.rs`, `ref/clash-lib/src/proxy/shadowsocks/`, and `ref/clash-lib/src/proxy/converters/shadowsocks.rs`.
- Current gap: `ss`/Shadowsocks support and the `shadowsocks` feature are absent from the current implementation.
- Expected test: config/converter test for an AEAD Shadowsocks proxy and a supported 2022 cipher case if dependencies permit.
- Suggested verification: `cargo test -p clash-lib <shadowsocks_test>` and `cargo check -p clash-lib --features shadowsocks`.

### Task 8: Add AnyTLS Outbound Config And Converter

- Reference: `ref/clash-lib/src/config/internal/proxy.rs`, `ref/clash-lib/src/proxy/anytls/`, and `ref/clash-lib/src/proxy/converters/anytls.rs`.
- Current gap: `anytls` is missing even though `ref` treats it as a normal outbound protocol.
- Expected test: config/converter test for AnyTLS password, SNI, ALPN, and certificate verification options.
- Suggested verification: `cargo test -p clash-lib <anytls_test>` and `cargo check -p clash-lib`.

### Task 9: Add TProxy And Redir Module Gates

- Reference: `ref/clash-lib/src/proxy/tproxy/` and `ref/clash-lib/src/proxy/redir/`.
- Current gap: feature flags exist in `Cargo.toml`, but corresponding proxy modules are not wired in `proxy/mod.rs`.
- Expected test: compile-gated smoke test or focused `cargo check` proving `tproxy` and `redir` feature builds include the modules on supported platforms.
- Suggested verification: `cargo check -p clash-lib --features tproxy,redir` on Linux.

### Task 10: Add Socks5 Converter Module Parity

- Reference: `ref/clash-lib/src/proxy/converters/socks5.rs`.
- Current gap: outbound Socks5 config exists, but converter module parity with `ref` is missing.
- Expected test: converter test for username/password, UDP flag, and TLS-related fields when enabled.
- Suggested verification: `cargo test -p clash-lib <socks5_converter_test>` and `cargo check -p clash-lib`.

### Task 11: Add First Advanced Optional Protocol Feature Skeletons

- Reference: `ref/clash-lib/src/proxy/tuic/`, `shadowquic/`, `ssh/`, `wg/`, `tailscale/`, and `tor/`.
- Current gap: optional protocol feature flags and modules are missing or incomplete compared with `ref`.
- Expected test: one feature-gated config parsing test per protocol before runtime implementation is expanded.
- Suggested verification: run focused `cargo check` with each added feature.

## 2026-09-10 Feature Boundary Alignment

- Baseline: Chimera `redacted-client-snapshot-1181`, local `ref/` `6f50ec9e`.
- Completed: reject `tun.enable: true` when the binary lacks the `tun` feature;
  retain the existing enabled-TUN conversion path when the feature is present.
- Completed: stop `tokio-rustls` and `hickory-net` from implicitly selecting AWS-LC;
  propagate AWS-LC and Ring through their respective features, and make `trojan`
  depend explicitly on `tls`.
- Completed: zero-feature builds retain UDP/TCP DNS and reject DoT/DoH with a
  clear error when neither crypto backend is compiled.
- Local deviation: `ref/` does not reject an enabled TUN configuration in a
  no-TUN build. Chimera does so to keep configuration and compiled capability
  consistent.
- Verified: zero-feature, Ring + Trojan + WS, AWS-LC + Trojan + WS, default,
  all-feature, CLI Ring + Trojan + WS builds; focused TUN and encrypted-DNS
  tests; formatting and diff checks.
- Next slice: add these stable combinations to CI, then review whether the
  general `tls` capability and encrypted-DNS capability need separate features.

## 2026-09-24 Trojan gRPC Transport

- Baseline: `origin/master` `a5d4c970` (v0.26.0). Trojan's converter rejected
  `network: grpc` and its `grpc-opts` field was commented out, while the shared
  gRPC transport and VLESS gRPC option type already existed. The current `ref/`
  is not a browsable source checkout; this slice was adapted from local branch
  commit `949cbced` and reconciled with the current API.
- Completed: enabled Trojan `grpc-opts`, constructed the shared gRPC client
  with service path, user-agent, ping interval, and pool limits; rejected
  missing options and conflicting pool settings. Kept unrelated TLS-option
  additions from the source commit out of this slice.
- Verification: baseline and modified `cargo check -p clash-lib --features
  trojan` passed; `cargo fmt --all -- --check` passed; focused
  `cargo test -p clash-lib --lib --features trojan trojan_grpc` passed (3
  tests). A no-default-feature check without `tun` fails on pre-existing
  unused-variable warnings in `clash-lib/src/lib.rs`; the supported default
  feature combination with `trojan` was used for verification.
- Next slice: re-check current master for equivalent behavior before selecting
  another protocol compatibility fix.

## 2026-09-26 VLESS UDP Datagram Integrity

- Baseline: local `master` `70ebf8c4`. The VLESS UDP sink capped frames at 8 KiB
  and encoded only the prefix of a larger datagram, silently losing its tail.
- Completed: retain UDP datagram boundaries by encoding the full payload in one
  frame; reject payloads larger than the 16-bit frame length instead of
  truncating them. Added focused coverage for both behaviors.
- Verification: baseline `cargo check -p clash-lib --features trojan` passed;
  `cargo fmt --all -- --check` passed; focused
  `cargo test -p clash-lib --lib --features trojan udp_datagram` passed (2
  tests).
- Next slice: review the pending Vision fragmented-record/UUID fixes against
  this updated master before migrating them.

## 2026-09-26 VLESS Vision Fragmentation

- Baseline: local `master` `ddef6af3`. `VisionFilter` parsed a ServerHello only
  when the full handshake was in one TLS record; `VisionUnpadder` did not retain
  a UUID split across calls. The outer `VisionStream` already buffers partial
  UUID bytes and fragmented TLS records at its own framing layer.
- Source and deviation: migrated the two focused fixes from the existing local
  pending VLESS worktree patch. The current `ref/` is a gitlink, not a browsable
  source checkout, so this slice was checked against local implementation and
  tests rather than asserted as upstream parity.
- Completed: accumulate ServerHello handshake payload across TLS records and
  buffer a partial initial UUID; on UUID mismatch, pass through all buffered
  bytes without loss.
- Verification: baseline `vision_filter` tests (2) and `vision_unpad` test (1)
  passed; `cargo fmt --all -- --check` passed; focused
  `cargo test -p clash-lib --lib --features trojan proxy::vless::vision` passed
  (19 tests).
- Held candidate: the pending `stream.rs` read-first handshake change is not
  migrated. In the relay's bidirectional copy path, a partially pending first
  write can coexist with a read poll; if the read path completes that pending
  write, the write retry may resend the same application bytes. The candidate
  test covers read-first startup but not this interleaving.
- Next slice: separate request-header transmission from pending application
  write ownership, then validate the interleaved read/write lifecycle before
  considering this candidate again.

## 2026-09-26 VLESS Native Encryption 1-RTT

- Baseline: current local `master` `7697d162`; `cargo check -p clash-lib`
  passed before changes. The user-selected scope is outbound VLESS native
  `mlkem768x25519plus.native.1rtt`; 0-RTT, `xorpub`/`random`, encrypted UDP,
  and hybrid Reality are excluded from this first implementation.
- Reference: current local `ref/` has no VLESS native-encryption implementation.
  The wire behavior will be checked against the official Mihomo VLESS config
  documentation and Xray-core implementation; this is a Chimera extension, not
  a claim of parity with `ref/`.
- Completed: added the `encryption` config field and outbound runtime for
  `mlkem768x25519plus.native.1rtt`: X25519 + ML-KEM-768 key agreement, the
  1-RTT hello/PFS exchange, padded TLS-shaped encrypted records, and explicit
  rejection of unsupported modes, Vision/REALITY combinations, and encrypted
  UDP.
  Added the optional `vless-encryption` feature to `clash-lib` and forwarded it
  through the CLI's `standard` feature. Implementation was split into
  reviewable commits of at most 500 changed lines; a too-large first port was
  reverted before the smaller commits were made.
- Verification: baseline and final `cargo check -p clash-lib` passed;
  `cargo check -p clash-lib --no-default-features --features
  tun,tls,aws-lc-rs,port,reality,extended-health-check,vless-encryption` passed;
  `cargo check -p clash-rs --no-default-features --features standard,aws-lc-rs`
  and the corresponding `cargo build` passed. Focused `cargo test -p clash-lib
  --lib encryption` passed (36 tests), all VLESS converter tests passed (85
  tests), and the complete final
  `clash-lib` unit suite passed (572 passed, 11 ignored). The feature-off
  rejection test passed with the supported feature
  set `tun,tls,aws-lc-rs,port,reality,extended-health-check`. The initial
  no-default attempt with only `tun` was blocked by existing unrelated
  unused-code warnings in DNS/TLS/XHTTP modules. The localhost interop script
  `clash-lib/tests/vless_native_encryption_xray_interop.sh` passed against
  Xray `26.3.27` for direct TCP; other transport combinations were not covered
  by that interop run. The current slice explicitly rejects REALITY and
  Vision. `cargo fmt --all -- --check`, `git diff --check`, and the script's
  `bash -n` check passed.
- CI follow-up for commit `redacted-client-snapshot-0773`: fixed Clippy's
  `items_after_test_module` and `useless_vec` findings by moving the test module
  after runtime impls and passing a fixed-size slice. CI-equivalent
  `cargo clippy -p clash-lib --all-targets --all-features -- -D warnings`
  passed locally; the focused encryption filter passed (37 tests), and
  `cargo test -p clash-lib --test lan_proxy_tests --all-features --locked`
  passed (2 tests).
- Next slice: validate supported outer TLS/XHTTP combinations against Xray,
  then consider encrypted UDP and 0-RTT separately with explicit compatibility
  and replay-safety design; none is implied by the direct-TCP 1-RTT result.
