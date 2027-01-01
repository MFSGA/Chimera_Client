# 上游协议对齐记录

## 基线与范围

从 `origin/master` 的 `1a2c89f708d238b6771633d319d7849e1360ffc1` 切出 `codex/upstream-protocols`。
本地 `master` 为 `0df1da2c29c766811442d657827ab0475d956787`。起始工作区干净。
实现与用例取自本地 Rust 参考 `ref/` 的 `04a85af4e0dd3c972e1aa5895818a76d06713e07`。
另两个参考快照为 `ref-mihomo/` 的 `95492550edb230dbaf3dc4bfe1ca87b51ede4f7a`
和 `ref-meow/` 的 `a69472d78e6057005467258e74a36ac0e50cc63d`。

对齐范围涵盖配置解析、出入站构造、代理订阅、连接管理和 Controller 能力报告。
各档位的完整命令见[构建档位](supported-feature-profiles.md)。

| 功能 | 使用方式与本地适配 |
| --- | --- |
| VMess、TUIC、SSH、ShadowQUIC、Tailscale | CLI `standard` 包含 `vmess`、`tuic`、`ssh`、`shadowquic`、`tailscale`。VMess 支持 `alterId`，复用本地 VLESS 传输构建与 XHTTP 路径管理。TUIC 使用 Wind 客户端。 |
| Tor、WASM | CLI `plus` 增加 `onion` 和 `plugin`。Tor 的节点类型为 `tor`。主配置在 `plugins` 映射声明组件的 `path`，节点 `type` 使用映射键。保留所有内置协议名，启动时按工作目录加载组件。接口见 `clash-lib/src/proxy/plugin/wit/plugin.wit`。 |
| Naive | `naive` 使用动态 Cronet，运行需兼容的本机库。可在主配置指定 `cronet-lib-path`。上游静态链接和自动下载选项留待后续评估。 |
| Tunnel | 支持顶层 `tunnels` 字符串、对象以及 `listeners` 的 `type: tunnel`。TCP/UDP 通过本地 dispatcher 转发，指定 `proxy` 时优先使用该出站，省略时依正常模式和规则路由。 |
| Hysteria2 | `hysteria` 增加 `listeners` 的 `type: hysteria2`、HTTP/3 认证、TCP 和 UDP 转发。出站沿用本地 `chimera-hysteria2-core`。 |
| VLESS、VMess 传输 | 支持 `network: h2`、`h2-opts`、`network: splithttp` 和 `splithttp-opts`。后两项映射到 XHTTP。 |
| AnyTLS | `fingerprint` 校验 SHA-256 证书摘要。`client-fingerprint` 支持 Chrome 配置及其别名，空值或 `none` 走常规 TLS。只在指定 `idle-session-check-interval`、`idle-session-timeout` 或 `min-idle-session` 且连接器支持按本地网络代次复用时启用会话池。 |

订阅节点只能使用主配置声明的插件。Naive 的动态库路径、Tailscale 的 `state-dir`、
SSH 的私钥文件和 VMess/TUIC 的客户端证书与密钥文件由主配置指定。
VMess 的检查包含 XHTTP 分段设置。订阅可提供内联密钥或证书。

### 配置与运行时差异

- 顶层端口和 `tunnels` 继承全局 `allow-lan`。`listeners` 中的每项单独设置，省略时按本地默认值关闭。
  `GET /configs` 在任一监听器允许局域网时返回 `true`。显式 PATCH `allow-lan` 会更新所有监听器，
  重新加载配置按各项配置恢复。参考实现中省略的字段继承全局值，显式值独立于全局 PATCH。
- Tunnel 的 `proxy` 可选静态节点、代理组或 `GLOBAL`。使用订阅时指向引用该订阅的代理组。
  UDP 监听器在单个客户端的指定接口拨号失败或回包过大时丢弃当次报文，继续服务其他客户端。
  指定接口约束仍然生效，套接字永久失效时结束转发。
- 主配置中的 TUIC、ShadowQUIC、Naive、Tailscale 和 Tor 拒绝 `connect-via` 和 `dialer-proxy`。
  主配置、Controller 和订阅先展开 YAML 多层合并键，保留显式覆盖优先级。
  订阅拒绝直接指定或继承前置代理设置的节点，更新失败保留上次有效快照和缓存。
  TUIC 和 ShadowQUIC 按出口接口和路由标记隔离连接复用及并发拨号。
- WASM 实例初始化限时 10 秒，超时或取消时中止启动任务。H2 收到非成功响应时返回错误。
  AnyTLS 在流释放后给阻塞写入和 FIN 设置 30 秒超时，正常关闭时先发剩余数据。
- 主配置及 Controller 在 YAML 合并后检查协议开关，错误信息包含字段路径和缺少的 Cargo feature。

回环转发示例将本机 18080 的 TCP 和 UDP 发到本机 8080。双实例配置见
[集成测试](../clash-lib/tests/tunnels.rs)。

```yaml
tunnels:
  - "tcp/udp,127.0.0.1:18080,127.0.0.1:8080,DIRECT"
```

## 本地验证

环境为 `aarch64-apple-darwin`、Rust 1.100.1，Dashboard 静态资源已构建。
从仓库根目录执行，使用以下环境限制构建并发和磁盘占用。

```bash
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=6
cargo check --locked -p clash-lib --no-default-features
for features in vmess tuic ssh shadowquic tailscale onion plugin naive anytls,ring hysteria,aws-lc-rs hysteria
do
  cargo check --locked --message-format=short -p clash-lib --no-default-features --features "$features"
done
bash ci/check-feature-profiles.sh
python3 ci/check-feature-forwarding.py
cargo check --locked -p clash-rs --all-features --message-format=short
cargo fmt --all -- --check
cargo clippy --locked -p clash-lib --all-targets --all-features --message-format=short -- -D warnings
cargo test --locked -p clash-lib --no-default-features --lib disabled_tor_reports_the_cargo_feature_after_yaml_merge
cargo test --locked -p clash-lib --no-default-features --test tunnels
cargo test --locked -p clash-lib --no-default-features --lib tunnel_udp_ --message-format=short -- --nocapture
cargo test --locked -p clash-lib --no-default-features --lib --message-format=short -- proxy_set_provider::update_reliability_tests:: yaml_merge yaml_compat_merges_aliases_without_overwriting_explicit_values validation_reports_yaml_location_and_merge_failure_without_values
cargo test --locked -p clash-lib --lib --test tunnels --test anytls_integration_tests --test lan_proxy_tests --all-features --message-format=short -- --test-threads=4
cargo test --locked -p clash-lib --test api_tests --test api_reload_tests --all-features --message-format=short -- --test-threads=1
cargo rustc --locked -p clash-lib --lib --all-features --profile test --message-format=short -- --cfg docker_test
git diff --check
```

最小核心库在迁移前后均通过检查。单项组合、七档构建检查、CLI 全功能、feature 转发、
格式和 Clippy 均通过。Apple 链接器提示全功能测试的 `__eh_frame` 超出紧凑展开表限制。

全功能回归通过 1,826 个库测试和 34 个集成测试（Tunnel 7、AnyTLS 2、LAN 4、API 12、
API 重载 9），14 个库测试按标记跳过。最小组合的 4 个 Tunnel 测试及 1 个禁用协议诊断测试通过。
最小组合的订阅更新和 YAML 合并测试通过 40 项，覆盖内联、别名和多层继承。
两项双客户端 Tunnel UDP 回归测试在修复前均复现中断，在最小和全功能组合修复后通过。
测试使用内存数据报注入指定接口拨号错误和超长回包错误，验证第二个客户端的收发和监听器关闭。
以临时 YAML 调用 `Config::try_parse`，全功能 12 份配置通过，包含七个新增出站同组；
最小组合 11 份配置按预期报告缺少 feature，VLESS H2、VLESS splithttp 和 Tunnel 三份通过。

一次运行中 `proxy::shadowquic::connection_tests::concurrent_dials_share_one_connection`
发生握手超时。用该轮测试二进制加用例全名和 `--exact` 单独运行 20 次均通过，
随后整组复跑也通过。保留原握手超时，原因仍待定位。

回环测试覆盖 Tunnel 指定出站与规则、Hysteria2 和 AnyTLS 的 TCP/UDP 往返、
TUIC 的 IPv4/IPv6、UDP 模式与重连、ShadowQUIC 连接共享，以及 WASM 测试组件。
AnyTLS v2 测试服务仅接受一次 TCP 连接，客户端先后向两个端口打开流并完成两次收发。
LAN 测试覆盖 Tunnel 和 SOCKS 不同访问策略、端口冲突时回滚、显式 PATCH 与配置重载。
H2 测试覆盖 HTTP 403，WASM 测试覆盖启动取消、超时及重试。

## 待验证

`docker_test` 测试代码已编译。当前环境缺少 Docker，下一步在带 Docker 的 Linux
环境运行 VMess WS、gRPC、H2 以及 SSH 和 ShadowQUIC 的互操作测试。
动态 Cronet、真实 tailnet、Tor 网络、Linux 路由标记的实际选路、特权 TUN、跨平台构建与完整 workspace 回归仍待验证。

## 后续迭代 · AnyTLS 探测隔离

本轮从本地 `master` 与 `origin/master` 的共同基线 `a2346700` 开始。
仓库固定的参考提交为 `ref/ 624b4265`、`ref-mihomo/ 95492550`、`ref-meow/ 058db74f`。
Rust 参考在 `6855dccd` 通过 `Session.ephemeral` 标记临时探测。本地沿用
`ProxyManager::record_probe` 的任务标记。启用连接池时，每次探测都新建会话，
沿用原有握手、动态填充和流关闭流程，结束后释放。普通请求继续按网络路径复用连接。

`url_tests_leave_idle_sessions_untouched` 在旧实现上报 `probe reused the idle session`。
修复后，两次 URL 探测分别收到 HTTP 204，服务端观察到两条 TCP 连接依次关闭，
池中仍为原来的业务会话。关闭 `plugin` 时，Dispatcher 测试初始化 `OutboundContext`
触发 Clippy 的 `needless_update`，已按字段的 feature 条件初始化 `plugins`。

```bash
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=5
cargo test --locked -p clash-lib --no-default-features --features anytls,ring,onion --lib --message-format=short -- proxy::anytls:: proxy::converters::anytls::
cargo test --locked -p clash-lib --no-default-features --features anytls,ring --lib --test anytls_integration_tests --message-format=short -- proxy::anytls:: proxy::converters::anytls:: integration_test_anytls app::dispatcher::dispatcher_impl::tests:: --test-threads=1
cargo clippy --locked -p clash-lib --no-default-features --features anytls,ring --lib --tests --message-format=short -- -D warnings
cargo fmt --all -- --check
git diff --check
```

在上述 macOS 环境下，含 `onion` 的组合通过 64 个 AnyTLS 相关测试。
单项组合通过 104 个库测试（含 40 个 Dispatcher 测试）和 3 个回环集成测试，
覆盖 TCP、UDP 及同一客户端的多目标隔离。Clippy、格式和差异检查通过。
下一步可用第三方 AnyTLS 服务端验证探测与业务流量并发时的连接生命周期。
