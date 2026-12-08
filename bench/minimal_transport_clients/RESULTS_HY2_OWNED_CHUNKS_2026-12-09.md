# HY2 owned-chunks 本机诊断结果（2026-12-09）

## 目的与范围

本轮只评估 Client 的 HY2 下载接收拷贝路径。基于采样 profile 中 `quinn::RecvStream::poll_read` 的拷贝热点，比较两种本机 relay：

- `raw-concrete`：production HY2 Handler 建立连接，再经 `Hy2TcpStream` 的 `AsyncRead`/`AsyncWrite` facade 和 Tokio `copy_bidirectional_with_sizes` 转发。
- `raw-concrete-chunks`：同一 HY2 Handler 建立连接；上传仍使用 64 KiB copy loop，下载改为最多批量读取 8 个 Quinn owned `Bytes` chunk，并对本地 TCP 执行 vectored write。

这是数据拷贝路径的隔离实验。两者都绕过产品的 `ChainedStreamWrapper`、`TrackedStream` 和 Dispatcher 转发层；候选不等于产品行为，也不能据此声称 App 实际吞吐已提升。

## 固定条件

| 项目 | 条件 |
|---|---|
| Client 源码 | `23d0f52116055d0f6736ef90653f0eba1ff052e6` 加本地 benchmark-only diff |
| Client release 二进制 SHA-256 | `f47e7978313bc40acccb25e71bbaf561ffa1554ec36d46445318b7d64009623b` |
| Server 源码 | `5bafd3b6a463c1cb35c61074bce35f7e368da683` |
| Server 二进制 SHA-256 | `b430f547746f072446308b4da73390d0a957c7e9395079d810b3ef3dc7560059` |
| 其他负载二进制 | target `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`；generator `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25` |
| 链路与协议 | Linux 本机 loopback，Hysteria 2 TLS/H3，固定本机 TLS 源站 |
| Client 会话和并发 | q4；512 条 SOCKS TCP 流并发 |
| 测量量 | 每格在选定方向合计传输 8 GiB；每个方向、每个模式 5 格 |
| 顺序 | `raw, chunks, chunks, raw, chunks, raw, raw, chunks, raw, chunks`（ABBA、BAAB、AB） |
| 混合负载 | 4 条 API keepalive worker，各 10 请求/秒 |
| socket 和 CPU | Client 请求 UDP 接收缓冲 1 MiB（`ss` 实际 2 MiB）；Server socket 实际 8 MiB；8 个逻辑 CPU 亲和；测量期间未运行 profiler |
| 交付校验 | 两模式均先通过 512 条 × 1 MiB 的 full-verify smoke。8 GiB 正式吞吐轮使用 throughput generator，非逐流完整内容哈希验证 |

A/B 在同一候选二进制中仅切换 relay mode。Server、源站、客户端配置、连接池、接收缓冲和负载不变。测试按下载和上传分别运行；本机数据不代表物理 NIC、Bsy 或 WAN 线路。

## 结果

吞吐是各模式 5 次运行速率中位数；CV 是 5 个运行速率的总体变异系数。CPU 秒/GiB 按 8 GiB 总交付量归一。API p95/p99 是每轮分位数的中位数，不是 5 轮合并后的分位数。

| 方向 | relay mode | 有效吞吐中位数 | CV | Client / Server CPU 秒/GiB | Client / Server HWM 中位数 | Client / Server UDP drops 中位数 | API p95 / p99 中位数 | 完成 / API 错误 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 下载 | `raw-concrete` | 9.485 Gbit/s | 1.85% | 2.053 / 2.215 | 267.3 / 138.7 MiB | 61,142 / 0 | 281.6 / 483.9 ms | 2,560 / 0 |
| 下载 | `raw-concrete-chunks` | 9.926 Gbit/s | 1.38% | 2.059 / 2.165 | 195.4 / 130.0 MiB | 58,461 / 0 | 291.8 / 560.1 ms | 2,560 / 0 |
| 上传 | `raw-concrete` | 10.597 Gbit/s | 4.29% | 2.264 / 1.661 | 130.4 / 201.2 MiB | 0 / 3,168 | 487.9 / 777.9 ms | 2,560 / 0 |
| 上传 | `raw-concrete-chunks` | 10.967 Gbit/s | 4.54% | 2.266 / 1.701 | 125.6 / 200.5 MiB | 0 / 3,864 | 464.4 / 862.0 ms | 2,560 / 0 |

下载各交错分段的中位数差值：首段 ABBA `+6.11%`，次段 BAAB `+6.47%`，末段 AB `+5.73%`。上传三个分段为 `+1.13%`、`+3.48%`、`−2.19%`，方向不一致。

## 解释与下一步

- 下载 owned-chunk 路径在当前本机负载下表现出约 `+4.66%` 的中位数吞吐，且三个交错分段都为正；Client CPU/GiB 基本持平，Client HWM 中位数较低。它是值得继续验证的下载路径候选。
- 下载 API p95/p99 点估计分别高约 `3.6%` / `15.7%`。API 分位数随轮次波动，因此不把这两个点估计定性为稳定回归；产品化前必须检查尾延迟。
- 上传中位数虽高 `3.48%`，但 CV 约 `4.3%`–`4.5%`，分段结果有正有负，无法确认收益。客户端上传算法本身在两种模式中相同。
- 尚未验证产品转发中的 traffic counters、`TrafficProof`、close notification、方向 idle timeout、HTTP CONNECT `FlushOnly`、真实 I/O 错误和取消。实现产品级优化前，必须把这些行为纳入实际 relay 的集成测试，并重新在产品路径做对照。
- 未运行 Bsy/WAN、macOS/Windows、不同会话数、丢包/延迟配置或用户真实应用。不要把本记录引用为真实网络性能结论。

## 验证与独立审查

- `cargo fmt --all -- --check`：通过。
- `git diff --check`：通过。
- `CARGO_TARGET_DIR=/tmp/chimera-client-hotspot-target-20261209 cargo check --locked -p chimera-transport-bench-bootstrap`：通过（默认，无 HY2 feature）。
- `CARGO_TARGET_DIR=/tmp/chimera-client-hotspot-target-20261209 cargo test --locked -p chimera-transport-bench-bootstrap --features 'hysteria,clash-lib/default'`：5 passed。
- `CARGO_TARGET_DIR=/tmp/chimera-client-hotspot-target-20261209 cargo clippy --locked -p chimera-transport-bench-bootstrap --all-targets --features 'hysteria,clash-lib/default' -- -D warnings`：通过。
- `CARGO_TARGET_DIR=/tmp/chimera-client-hotspot-target-20261209 CARGO_PROFILE_RELEASE_STRIP=none cargo build --locked --release -p chimera-hy2-core-perf-client --no-default-features --features hy2-core`：通过。
- 独立 L2 Reviewer 对 benchmark API、feature gate、vectored partial writes、EOF 和缓冲回收给出 `APPROVE_WITH_EVIDENCE`，未发现未解决阻断项。取消/错误注入没有单独覆盖。
