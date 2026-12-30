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
for features in vmess tuic ssh shadowquic tailscale onion plugin naive anytls,ring hysteria,aws-lc-rs
do
  cargo check --locked --message-format=short -p clash-lib --no-default-features --features "$features"
done
bash ci/check-feature-profiles.sh
python3 ci/check-feature-forwarding.py
cargo check --locked -p clash-rs --all-features --message-format=short
cargo fmt --all -- --check
cargo clippy --locked -p clash-lib --all-targets --all-features --message-format=short -- -D warnings
cargo test --locked -p clash-lib --lib --test tunnels --test anytls_integration_tests --test lan_proxy_tests --all-features -- --test-threads=4
cargo rustc --locked -p clash-lib --lib --all-features --profile test --message-format=short -- --cfg docker_test
git diff --check
```

最小核心库在迁移前后均通过检查。单项组合、七档构建检查、CLI 全功能、feature 转发、
格式和 Clippy 均通过。Apple 链接器提示全功能测试的 `__eh_frame` 超出紧凑展开表限制。

全功能回归通过 1,815 个库测试和 9 个集成测试，14 个按标记跳过。
一次运行中 `proxy::shadowquic::connection_tests::concurrent_dials_share_one_connection`
发生握手超时。用该轮测试二进制加用例全名和 `--exact` 单独运行 20 次均通过，
随后整组复跑也通过。保留原握手超时，原因仍待定位。

回环测试覆盖 Tunnel 指定出站与规则、Hysteria2 和 AnyTLS 的 TCP/UDP 往返、
TUIC 的 IPv4/IPv6、UDP 模式与重连、ShadowQUIC 连接共享，以及 WASM 测试组件。
AnyTLS 双轮请求验证了启用池时的收发，底层连接复用次数尚待单独观测。

## 待验证

`docker_test` 测试代码已编译。当前环境缺少 Docker，下一步在带 Docker 的 Linux
环境运行 VMess WS、gRPC、H2 以及 SSH 和 ShadowQUIC 的互操作测试。
动态 Cronet、真实 tailnet、Tor 网络、特权 TUN、跨平台构建与完整 workspace 回归仍待验证。
