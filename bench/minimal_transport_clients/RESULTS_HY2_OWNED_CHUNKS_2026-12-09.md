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

## 阶段二：经过 TrackedStream 的产品转发对照（2026-12-09）

### 目标和边界

第一阶段的裸 relay 绕过了产品跟踪层，无法确认收益能否保留在 `TrackedStream` 上。本阶段新增只供 benchmark 使用的 `product-chunks` 路径，与 `product-copy` 共用 SOCKS 桥、HY2 Handler、客户端连接池、`TrackedStream` 和双向转发状态机；只在 HY2→本地 SOCKS 的接收方向把 Quinn `Bytes` chunk 批量 vectored-write。普通产品构建仍使用原 relay，不会选择 owned-chunk 分支。

这仍是直接 Handler/测试桥，不启动完整 App dispatcher，也没有注入 `TrafficProof`，没有后台 API 负载；因此它能验证 `TrackedStream` 计量和 relay 状态机的基线行为，但不能代表完整 App 热路径或混合负载尾延迟。

### 固定条件

| 项目 | 条件 |
|---|---|
| Client 源码 | 本地 `master` 基线 `96180c1b03fd343ce3327925a7cda25ab0af0f3f` 加本次未提交 benchmark-only 改动 |
| A/B 使用的 Client Release 二进制 SHA-256 | `aae144cfab903c54816e47e3f5f5c9763819d959b44886484f2ce9ceb5477f7d` |
| Server 源码 | `master` / `origin/master` `5bafd3b6a463c1cb35c61074bce35f7e368da683` |
| Server Release 二进制 SHA-256 | `700dd1e7a1ba3465f838a02d6ebb14f7be103fcfdf60c6590cd91a57de6bb004` |
| 发生器 / TLS 源站 SHA-256 | `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25` / `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` |
| 协议和网络 | Linux loopback，Hysteria 2 TLS/H3，固定本机 HTTPS 内容源站 |
| 并发和会话 | 512 条 SOCKS TCP 流，Client HY2 q4；所有进程固定在同一组 8 个逻辑 CPU 上 |
| 每格传输量 | 主测方向每流 16 MiB（合计 8 GiB）；反方向每流 1 MiB（合计 512 MiB） |
| 重复次数与顺序 | 两轮反向平衡顺序；每轮每方向各 5 次/模式，合计每方向每模式 10 次 |
| correctness | 两轮各自都先做 `product-copy`、`product-chunks` full-verify smoke：512 流、每流双向各 1 MiB；正式吞吐流量按发生器返回成功，不逐流做完整哈希校验 |

所有正式格使用相同 Client 和 Server 二进制、配置、源站、并发、缓冲和 CPU 亲和；只切换 `product-copy` / `product-chunks`。第一轮脚本误把 JSONL 的 `summary` 记录当作返回结果，所以进度和摘要文件中的吞吐字段为空；逐格 JSONL 内的 `record_type=run` 数据完整。第二轮修正了记录选择，并确认摘要数值与 run 记录相同。下表重新从两轮的 run 记录计算。原始遥测未提交：其中包含主机元数据，报告仅保留聚合值。

### 结果

| 方向 | relay mode | 样本数 | 有效吞吐中位数 | CV | 样本范围 |
|---|---|---:|---:|---:|---:|
| 下载 | `product-copy` | 10 | 9.628 Gbit/s | 0.96% | 9.486–9.780 Gbit/s |
| 下载 | `product-chunks` | 10 | 10.108 Gbit/s | 1.31% | 9.918–10.380 Gbit/s |
| 上传 | `product-copy` | 10 | 11.043 Gbit/s | 2.63% | 10.189–11.283 Gbit/s |
| 上传 | `product-chunks` | 10 | 10.904 Gbit/s | 4.55% | 9.859–11.056 Gbit/s |

CV 为总体变异系数。下载 `product-chunks` 的中位数高 `4.99%`；两轮六个交错分段全部为正，范围 `+4.13%` 到 `+6.10%`。上传中位数低 `1.27%`，CV 更高；六个分段中五个为负，单次波动拉低了候选组，现有数据不支持上传收益。

| 方向 | 指标 | `product-copy` | `product-chunks` | 解读 |
|---|---|---:|---:|---|
| 下载 | Client CPU 秒/GiB | 2.218 | 2.244 | 约 +1.2%，吞吐提升并非来自降低 Client CPU |
| 下载 | Server CPU 秒/GiB | 2.394 | 2.331 | 约 −2.6% |
| 下载 | TLS 源站 CPU 秒/GiB | 0.504 | 0.502 | 基本持平 |
| 下载 | Client 每进程 HWM 中位数 | 284.0 MiB | 205.5 MiB | 约 −27.6%；每格重启 Client，因此可按模式比较 |
| 下载 | 全局 UDP `RcvbufErrors` 中位数 | 58,621 | 55,969 | `/proc/net/snmp` 系统级增量，不能归属到某个 socket |
| 上传 | Client CPU 秒/GiB | 2.444 | 2.476 | 约 +1.3% |
| 上传 | Server CPU 秒/GiB | 1.887 | 1.891 | 基本持平 |
| 上传 | TLS 源站 CPU 秒/GiB | 0.554 | 0.556 | 基本持平 |
| 上传 | Client 每进程 HWM 中位数 | 161.2 MiB | 129.4 MiB | 候选较低；主方向以外仍有 512 MiB 下行流量 |
| 上传 | 全局 UDP `RcvbufErrors` 中位数 | 5,618 | 5,930 | 系统级计数，不是进程归因 |

CPU 秒/GiB 以 8 GiB 主方向数据作分母，同时包含反方向 512 MiB 业务流量。Server 和 TLS 源站进程贯穿整轮复用，故不报告其 HWM；Client 每个测量格单独启动。该负载没有 API 请求，所以没有 API p95/p99 数据。下载中每格出现约 5.2–6.6 万的系统级 UDP 接收缓冲错误增量；它们可能影响绝对吞吐，虽然两模式在相同设置下交错运行，且两轮的相对差异保持稳定。

### 结论和下一步

- 在当前 loopback、512 流负载下，owned-chunk 路径有可重复的下载吞吐提升，Client 峰值内存也较低；CPU/GiB 总体接近，不足以证明 CPU 热点已消除。
- 上传不提升；不能把下载路径收益外推到上行。
- **暂不把 owned-chunk 设为普通产品默认。** 下一步先在相同 512 流吞吐下加入固定节奏的 Controller/API 负载，测 API p95/p99、失败率、流量统计和长连接公平性；之后再用 Bsy/WAN 复测。当前结论只覆盖本机 Linux 回环和 benchmark 直连 Handler，不覆盖完整 App dispatcher、TrafficProof、UDP 应用、其他平台或真实链路。

### 验证与审查状态

- 两轮 40 个正式测量格均产出有效 `run` 记录；A/B 两轮共 4 个 512 流 full-verify smoke 均成功。修正 `bench-api` feature 边界后重建的最终 Client 二进制 SHA-256 为 `4258b157c04042f486256b517369d47040f61d7990bc44bc124ad19182c4c24d`，该二进制的 `product-copy` 和 `product-chunks` 又各通过 512 流 full-verify smoke。A/B 未在 gate 修正后的二进制重跑；修正仅限制普通构建中的 API 暴露，benchmark feature 构建仍编译同一实现。
- `cargo fmt --all -- --check`：通过；`git diff --check`：通过。
- `CARGO_TARGET_DIR=/tmp/chimera-client-product-chunks-target-20261209 cargo test --locked -p clash-lib --features 'hysteria,transport-bench-api' --lib common::io::tests`：10 passed。
- `CARGO_TARGET_DIR=/tmp/chimera-client-product-chunks-target-20261209 cargo test --locked -p clash-lib --features 'hysteria,transport-bench-api' --lib app::dispatcher::tracked::flow_context_tests`：5 passed。
- `CARGO_TARGET_DIR=/tmp/chimera-client-product-chunks-target-20261209 cargo test --locked -p chimera-transport-bench-bootstrap --features 'hysteria,clash-lib/default'`：5 passed。
- `CARGO_TARGET_DIR=/tmp/chimera-client-product-chunks-target-20261209 cargo clippy --locked -p clash-lib --all-targets --features 'hysteria,transport-bench-api' -- -D warnings`：通过；Cargo 仍报告仓库既有的未使用 `memory-stats` / `sysinfo` 和 vendor lint-inheritance manifest warnings。
- `CARGO_TARGET_DIR=/tmp/chimera-client-product-chunks-target-20261209 cargo check --locked -p clash-lib --features hysteria` 与 `CARGO_TARGET_DIR=/tmp/chimera-client-product-chunks-target-20261209 cargo check --locked -p chimera-transport-bench-bootstrap`：通过，覆盖正常 HY2 与默认无 HY2 benchmark bootstrap。
- Release 二进制由 `CARGO_TARGET_DIR=/tmp/chimera-client-product-chunks-target-20261209 CARGO_PROFILE_RELEASE_STRIP=none cargo build --locked --release --manifest-path bench/minimal_transport_clients/hy2_core_client/Cargo.toml --features hy2-core` 构建；最终 feature-gate 修正后的产物身份见上一项。
- `cargo check --locked -p clash-lib --no-default-features --features hysteria` 未通过：仓库现有 `dns_client.rs` / `common/tls.rs` dead-code warnings 被 lint policy 视为错误；本轮未改这些文件。普通 HY2 feature 检查通过。
- 独立 L2 Reviewer 对签名提交 `9f456608e75dc4ba95532b4bcb4b9ca07a331959` 给出 `APPROVE_WITH_EVIDENCE`；其父提交为 `96180c1b03fd343ce3327925a7cda25ab0af0f3f`，审查确认 commit tree `caaccf9f15d284a75929c28bb181888ec044a1f6` 与已审查工作树一致。Reviewer 未重跑测试或读取原始遥测。取消/底层 I/O 错误注入、API 混合负载、完整 App dispatcher 和其他平台仍未覆盖。
- `cargo check --locked -p clash-lib --no-default-features --features hysteria` 曾被仓库已有的 `dns_client.rs` / `common/tls.rs` dead-code warning（该仓库配置按 error 处理）阻断；默认 HY2 构建通过，受影响文件不在本次改动中。

## 阶段三：产品 relay 自动选择与 API 混合负载（2026-12-09）

### 实现范围

把 owned-chunk 能力从 benchmark-only API 提升为 HY2 产品路径：HY2 stream 在 `hysteria` feature 下暴露 owned `Bytes` 接收能力；普通 `copy_bidirectional_with_report` 只在 `TrackedStream` 声明支持时选择 vectored relay，其他流保持原 buffered-copy 路径。流量计量仍通过 `TrackedStream` 更新。Quinn read errors 沿用 `AsyncRead` 的 `io::ErrorKind` 映射。Benchmark 的 `product-copy` 强制旧路径作基线，`product-chunks` 调用普通产品 relay，验证自动选择行为。上行方向、UDP、Server、接收缓冲默认值均未改。

### 固定条件与身份

| 项目 | 条件 |
|---|---|
| Client 源码 | 基线 `304fba61ebc512a2663e8b3581917835d4692dc3`，最终代码 diff SHA-256 `8e3be09c8a6d2e4b4aa647de3586ff29df3f86eb40bb28b33acd47cd47e709be` |
| Client A/B 测量 release 二进制 SHA-256 | `aa9525fb7508b791ef1d3c87b1501a503d36f72481a761c2e5cd687093b179c4` |
| 修复错误映射后最终 release 二进制 SHA-256 | `bf4d4ef7447ce3a4c59168bfaed5acef982a4e4422cbce8ad5491443ccff1b17` |
| Server 源码 / release 二进制 | `5bafd3b6a463c1cb35c61074bce35f7e368da683` / `700dd1e7a1ba3465f838a02d6ebb14f7be103fcfdf60c6590cd91a57de6bb004` |
| 发生器 / TLS 源站 SHA-256 | `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25` / `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` |
| 网络和协议 | Linux 本机 loopback，Hysteria 2 TLS/H3，固定 Chimera Server 和本地 TLS 源站；所有进程固定在同一组 8 个逻辑 CPU |
| 连接和流量 | Client q4；每格 8 GiB 下载 + 512 MiB 上传；C64 每流 128 MiB/8 MiB，C512 每流 16 MiB/1 MiB |
| API 探针 | 4 条持久 SOCKS HTTP worker，各目标 10 请求/秒；每格约 210–288 请求，API 错误必须为 0 |
| 完整性验证 | 两 relay mode 各先跑 512 条并发、每条双向 1 MiB 的 `full_verify`；正式吞吐格还核对完成连接数和总字节数 |
| 重复与顺序 | C64 每模式 7 格，C512 每模式 15 格；交错平衡顺序；每次重启 Client，Server 和源站不变 |

吞吐按每格成功交付的下载业务字节计算。API p95/p99 是各格分位数的中位数；范围列展示各格分位数的最小值到最大值，不是逐请求合并分布。进程 UDP drops 按 `/proc` socket inode 归属到 Client/Server；没有用系统全局 `RcvbufErrors` 代替进程计数。

### 结果

| 并发 | Relay | 格数 | 下载中位吞吐 | CV / 范围 | API p95/p99 中位数 | Client UDP drops 中位数 | Client HWM 中位数 | Client CPU 秒/GiB |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 64 | `product-copy` | 7 | 10.672 Gbit/s | 1.38% / 10.510–11.003 | 48.9 / 69.3 ms | 49,509 | 218.1 MiB | 2.111 |
| 64 | `product-chunks` | 7 | 11.241 Gbit/s (**+5.33%**) | 1.11% / 10.960–11.382 | 47.2 / 76.3 ms | 43,423 (−12.3%) | 160.2 MiB (−26.5%) | 2.135 (+1.1%) |
| 512 | `product-copy` | 15 | 9.652 Gbit/s | 3.32% / 8.516–9.940 | 262.0 / 446.2 ms | 59,183 | 284.4 MiB | 2.229 |
| 512 | `product-chunks` | 15 | 10.159 Gbit/s (**+5.25%**) | 0.88% / 9.971–10.316 | 267.3 / 464.3 ms | 55,358 (−6.5%) | 201.0 MiB (−29.3%) | 2.251 (+1.0%) |

- 所有正式格均成功完成全部 64 或 512 个连接、精确交付 8 GiB 下载和 512 MiB 上传；C64 两组共 3,859 个 API 请求，C512 两组共 7,292 个请求，全部零错误。
- 两种模式各自的 full-verify smoke 均完成 512 条流，双向各交付 512 MiB 并通过内容校验。
- A/B 测量二进制早于最终错误映射修正；正式样本中没有发生 Quinn read error，成功数据路径不受该修正影响。最终二进制重新跑了两个 512 流 full-verify smoke，均通过。
- 两个并发档的中位下载吞吐均提升约 5.3%；owned-chunk 组的 Client UDP drops 和 HWM 都更低。Client CPU/GiB 略增约 1%，因此结果支持减少中间拷贝/内存压力，但不证明 Client CPU 成本下降。
- API p95/p99 在 C64 分别变化 −3.5% / +10.2%，在 C512 为 +2.0% / +4.1%。各模式逐格范围明显重叠，API 请求数有限且单格 p99 对少量慢请求敏感；没有观察到 API 错误。现有数据未显示稳定的尾延迟回归，也不能证明尾延迟完全相同。
- 这组测量仍是 Linux loopback 的直接 Handler/benchmark bridge；使用了生产 HY2 Handler、`TrackedStream`、计量和普通 relay 选择逻辑，但没有启动完整 App dispatcher 或注入 `TrafficProof`。没有验证 Bsy/WAN、真实物理 NIC、其他平台、UDP 应用和长时间调度公平性。

### 决策与验证

- **将 HY2 owned-chunk 接收路径接入普通产品 relay。** 当前数据支持在相同 Server、Client 二进制、连接池、负载和 API 探针下取得约 5% 本机下载提升；其他协议和上行保留原路径。若完整 App 或 Bsy/WAN 的 API 尾延迟/成功率出现稳定回退，应立即用同一场景撤回默认选择。
- 自动路径回归：`CARGO_TARGET_DIR=/tmp/chimera-client-owned-chunks-product-target-20261209 cargo test --locked -p clash-lib --features hysteria --lib owned_chunk`：7 passed；`CARGO_TARGET_DIR=/tmp/chimera-client-owned-chunks-product-target-20261209 cargo test --locked -p clash-lib --features hysteria --lib common::io::tests`：11 passed；`CARGO_TARGET_DIR=/tmp/chimera-client-owned-chunks-product-target-20261209 cargo test --locked -p clash-lib --features hysteria --lib app::dispatcher::tracked::flow_context_tests`：5 passed。第一次新增测试编译曾发现统计管理器被重复包入 `Arc`，修正后上述命令全部通过。
- Core 回归：`CARGO_TARGET_DIR=/tmp/chimera-client-owned-chunks-product-target-20261209 cargo test --locked -p chimera-hysteria2-core`：12 passed，其中包含 Quinn read-error kind 映射回归。
- `CARGO_TARGET_DIR=/tmp/chimera-client-owned-chunks-product-target-20261209 cargo check --locked -p clash-lib --features hysteria`：通过；`CARGO_TARGET_DIR=/tmp/chimera-client-owned-chunks-product-target-20261209 cargo clippy --locked -p clash-lib --all-targets --features hysteria -- -D warnings`：通过。Cargo 仍打印仓库已有的 vendor lint-inheritance 和未使用 `memory-stats`/`sysinfo` 提示。
- `CARGO_TARGET_DIR=/tmp/chimera-client-owned-chunks-product-target-20261209 CARGO_PROFILE_RELEASE_STRIP=none cargo build --locked --release -p chimera-hy2-core-perf-client --no-default-features --features hy2-core`：错误映射修复后重建通过；`python3 -u /tmp/chimera-hy2-product-chunks-api-final-smoke-20261209.py`：`product-copy`、`product-chunks` 均完成 512 流双向完整校验；`cargo fmt --all -- --check` 与 `git diff --check`：通过。
- 独立 L2 review：`APPROVE_WITH_EVIDENCE`。Reviewer 确认 Quinn error-kind 阻断已修复，其他传输仍走原路径，relay 状态、流量计量和错误边界有测试覆盖；最终复审未重跑测试。后续必测项：完整 App dispatcher/`TrafficProof`、更长时间的多流公平性、Bsy/WAN 复测和 Windows/macOS 编译/运行覆盖。

**阶段 4，风险 L2。2026-12-09 Linux loopback q1/q4/q8 复测**

### 目标与边界

- 目标：在产品 HY2 owned-chunk relay 已启用的当前客户端上，比较固定 QUIC 会话池 `q1`、`q4`、`q8` 对高并发有效吞吐、API 尾延迟、CPU、内存和 UDP 丢包的影响。
- 非目标：不改连接池代码或默认值；不把 loopback 的结论外推为 Bsy/WAN、物理网卡或一般用户负载的结论。
- 单变量：只改变客户端 `quic-connections`；三个配置都请求相同的 `udp-recv-buffer-size: 1048576`。本轮未读取回操作系统实际 `SO_RCVBUF`，故该值是配置请求值，不是 socket 实际值的证明。

### 固定条件与方法

| 项目 | 条件 |
|---|---|
| 日期、系统 | 2026-12-09；Linux 6.18.35；AMD Ryzen 7 5800；压测进程固定在同一组 8 个逻辑 CPU |
| 网络、服务端 | 本机 loopback；同一个 Hysteria 2 TLS/H3 Chimera Server 与本地测试源站；服务端使用 Linux 默认 GSO/GRO 路径 |
| Client release 二进制 SHA-256 | `bf4d4ef7447ce3a4c59168bfaed5acef982a4e4422cbce8ad5491443ccff1b17`（产品 `product-chunks` 路径） |
| Server 源码 / release 二进制 | `5bafd3b6a463c1cb35c61074bce35f7e368da683` / `700dd1e7a1ba3465f838a02d6ebb14f7be103fcfdf60c6590cd91a57de6bb004` |
| 负载 | 每格 512 条并发 TCP 流；每条上传 1 MiB、下载 16 MiB；总计成功交付 512 MiB 上传和 8 GiB 下载 |
| API 混合负载 | 4 条持久探针连接，各以目标 10 请求/秒运行；报告每格 p95/p99 的中位数和范围，不是把全部请求合并后计算的分位数 |
| 重复 | 每个池 6 格，q1/q4/q8 交错轮换，共 18 格；每个池另跑一次 512 流、双向各 1 MiB 的 full-verify smoke |
| 完整性 | 所有 smoke 通过；正式格确认 512 条连接与精确总字节数，正式吞吐内容没有逐字节哈希校验 |
| 发生器 / 测试源站 SHA-256 | `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25` / `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` |

吞吐按客户端成功交付的业务字节计算。CV 为 6 格间总体标准差除以均值。CPU 秒/GiB 按每格双向合计 8.5 GiB 归一化；Client HWM 是单格进程峰值内存的中位数。进程 UDP socket drops 按进程 socket 归属；系统 `Udp.RcvbufErrors` 是主机级增量，不能归属给某一进程或 socket。

### 当前产品 relay 的并发阶梯：q1/q2/q4

这组复测专门寻找连接池扩大的并发区间，和下方 512 流 q1/q4/q8 结果分开统计，**不跨两组直接比较绝对吞吐**。

| 项目 | 条件 |
|---|---|
| Client release 二进制 SHA-256 | `bf4d4ef7447ce3a4c59168bfaed5acef982a4e4422cbce8ad5491443ccff1b17`；`product-chunks` 产品 relay 路径 |
| Server 源码 / 专用 Hysteria 2 二进制 | `5bafd3b6a463c1cb35c61074bce35f7e368da683` / `456768fe4b0fedfd620cf233ed47edd5c697286fbdfc47d24cb4578b2fedebca` |
| 网络与业务 | 本机 loopback、HY2 TLS/H3；本地 TLS/TCP payload target；每个正式格上下行各交付 2 GiB |
| 主机资源 | Linux 6.18.35、AMD Ryzen 7 5800；Server、Client、发生器和源站进程固定在同一组 8 个逻辑 CPU |
| 并发与重复 | TCP 流数 1/2/4/8/16/32/64/128/256/512；每个并发 × q1/q2/q4 交错重复 3 次，共 90 格 |
| API 探针 | 4 条持久 HTTP keep-alive 会话，各以目标 10 请求/秒运行 |
| 正确性 | 正式格核对完成连接数和双向精确字节数；q1/q2/q4 在 32 或 512 流分别完成 full-verify smoke，共 9 组 |
| Client 缓冲设置 | 三个池大小均请求 `udp-recv-buffer-size: 1048576`；本组没有读回实际 socket `SO_RCVBUF` |
| 发生器 / TLS target SHA-256 | `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25` / `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` |

每个吞吐数是 3 次正式格的中位数；下表 API 列是每格 p95 的中位数。吞吐 CV 在每个连接数、池大小和方向的 3 次重复间重新计算，范围为 0.09%–5.27%；压测发生器每次只运行一个正式速率样本，因此不采用其单格 CV 字段。90/90 格完成所有 TCP 流、双向字节数准确、API 错误为 0；9/9 smoke 都通过完整内容校验。

| 同时 TCP 流 | q1 下载/上传 Gbit/s | q2 下载/上传 Gbit/s | q4 下载/上传 Gbit/s | API p95 q1/q2/q4 ms |
|---:|---:|---:|---:|---:|
| 1 | 5.51 / 3.76 | 5.61 / 3.82 | 5.74 / 3.73 | 12.0 / 8.7 / 4.7 |
| 2 | 5.49 / 3.82 | 9.78 / 7.26 | 10.39 / 7.17 | 8.9 / 7.6 / 4.6 |
| 4 | 5.42 / 3.96 | 11.02 / 7.50 | 13.38 / 12.69 | 10.1 / 9.5 / 15.6 |
| 8 | 6.62 / 4.43 | 10.67 / 8.06 | 13.56 / 12.71 | 13.8 / 12.5 / 20.1 |
| 16 | 5.87 / 4.30 | 10.21 / 8.01 | 13.06 / 11.96 | 19.8 / 18.4 / 27.6 |
| 32 | 5.71 / 4.27 | 9.56 / 8.00 | 11.95 / 11.45 | 27.4 / 29.7 / 55.0 |
| 64 | 5.83 / 4.13 | 9.02 / 7.43 | 10.65 / 12.06 | 54.0 / 54.0 / 61.5 |
| 128 | 5.20 / 3.97 | 8.80 / 7.40 | 10.67 / 11.86 | 106.6 / 85.0 / 140.8 |
| 256 | 4.47 / 3.72 | 8.63 / 7.12 | 10.37 / 10.81 | 186.6 / 165.0 / 194.6 |
| 512 | 1.69 / 3.41 | 7.78 / 6.57 | 9.27 / 8.35 | 384.5 / 276.0 / 232.2 |

- 2–256 流下，q2 相对 q1 的下载吞吐提升 54.7%–103.3%，上传提升 80.0%–91.4%；512 流时分别提升 360.7% 和 92.4%。除 32 流 p95 增加 8.5% 外，q2 的 API p95 与 q1 相近或更低；512 流 q1 的 Client+Server CPU 合计约 14.69 CPU 秒/GiB，q2 降至 4.59，Client HWM 从 71.1 增至 104.6 MiB。
- q4 相对 q2 在 4–32 流继续提高吞吐：下载约 +21%–28%、上传 +43%–69%，但 API p95 增加约 50%–85%，Client HWM 增到约 65–95 MiB。64–256 流 q4 再提高吞吐约 18%–21%（下载）、52%–62%（上传），Client HWM 为约 127–157 MiB；API 尾延迟的变化随并发档而变。512 流 q4 比 q2 快约 19%/27%，API p95/p99 反而低约 16%/26%，Client HWM 则由 104.6 增至 164.5 MiB。
- 单流 q1/q2/q4 吞吐基本在重复波动范围内，预热多条 QUIC 会话没有可测的单流吞吐收益。当前回环数据指向：q2 是 2–256 并发时较均衡的显式档位；q4 是偏吞吐的档位，4–32 流会牺牲 API 尾延迟。此处只描述本机负载，不改变产品默认值，也不构成 WAN 配置建议。

### 512 流 q1/q4/q8 对照

| 指标 | q1 | q4 | q8 |
|---|---:|---:|---:|
| 下载 Gbit/s（中位数；CV；范围） | 1.459；1.86%；1.404–1.490 | 10.051；1.27%；9.755–10.131 | 10.195；0.74%；10.031–10.269 |
| 上传 Gbit/s（中位数；CV；范围） | 3.123；2.93%；3.017–3.295 | 7.875；8.01%；6.479–8.230 | 7.853；5.84%；7.381–8.651 |
| API p95 / p99 中位数（ms） | 434.3 / 662.0 | 244.5 / 473.1 | 332.0 / 596.4 |
| Client / Server CPU 秒/GiB | 5.279 / 19.135 | 2.116 / 2.205 | 2.300 / 2.444 |
| Client HWM 中位数（MiB） | 67.8 | 199.2 | 413.0 |
| Client / Server UDP socket drops 中位数 | 501 / 0 | 56,172 / 399 | 127,551 / 3,559 |
| 主机 `Udp.RcvbufErrors` 中位数 | 501 | 56,716 | 129,916 |
| API 错误 / 每格 API 请求数中位数 | 0 / 911 | 0 / 251 | 0 / 221 |

- 这组下载为 8 GiB、上传为 512 MiB，与上方等量上下行阶梯负载不同。q4 相对 q1 的下载和上传吞吐分别提高 **588.8%** 与 **152.2%**；API p95/p99 中位数分别降低约 **43.7%** 与 **28.5%**。这表明在本轮下载偏重的 512 流 loopback 混合负载下，单会话池成为明显限制，q4 提供了大部分吞吐收益。
- q8 相对 q4 的下载只提高 **1.44%**，上传反而下降 **0.29%**；API p95/p99 分别升高 **35.8% / 26.1%**，Client HWM 增加约 **107%**，Client UDP drops 约为 **2.27 倍**。该负载下没有证据支持将池从 q4 扩至 q8。
- 每格 API 错误均为 0。q1 的运行时间较长，所以每格探针请求数更多；p95/p99 是逐格分位数的中位数，不能将请求数或分位数范围误读为相同样本量的合并分布。
- q4 可作为**本机高并发吞吐诊断配置**。不据此把产品默认值改成 q4：尚未覆盖低并发/短请求、电池与内存压力、拥塞链路、公平性、Bsy/WAN 和多个客户端实例争用。
- q1 的 drops 较少但吞吐远低，q8 的吞吐略高但延迟、内存和丢包计数更差。socket drop 绝对值本身不是端到端丢包率；需要结合成功交付字节、延迟和重传观察。

### 下一步

本机阶梯已覆盖 1–512 流。下一步用当前主分支构建的客户端和同一服务端，在 Bsy/WAN 复跑 q1/q2/q4 的 8/64/256/512 流组合，并优先复核 q2 在 API 尾延迟方面的平衡性、q4 的高并发收益与额外内存成本。若远端趋势与回环一致，再决定是否实现按负载扩池或更改默认值；不把两台主机同一出口的并行会话当作独立网络路径。
