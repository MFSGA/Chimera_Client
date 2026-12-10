# HY2 API、全双工与 relay 路径交叉结果

日期：2026-12-10。环境：Linux loopback，测试进程固定在 CPU 0–7，Hysteria 2 over QUIC。本文用于判断 Client 的连接池和 HY2 生产 relay 路径，不用于比较两种服务端的绝对性能。

## 方法与边界

- Client 侧包含生产 HY2 Handler、协议 core harness 和生产 `TrackedStream` relay。Server 分别为 Chimera Server 和官方 Hysteria 2.14.0。Chimera Server 固定使用 BBR；官方 Server 的拥塞参数没有与之对齐，因此只比较同一 Server 内的 Q1/Q2 与 relay 路径趋势。
- Q1 使用 1 条认证 QUIC 连接，Q2 使用 2 条；其它 Client 配置、发生器、目标源站、TLS 内容和处理器 CPU 亲和相同。正式负载前各格都通过完整内容校验。
- API 测试以 SOCKS5 发 HTTP/1.1 请求，固定到达率 40 req/s、64 个 worker、256 字节响应。API 结果使用 scheduled-to-result 延迟。
- 下载矩阵在后台运行 4 条并发下载流，每流 64 MiB，测量 10 秒，Q1/Q2、Client 路径和 Server 组合各 4 次。
- 聚合全双工矩阵同时运行两个发生器：一边 2 条上传流，另一边 2 条下载流，每流每方向 64 MiB，测量 10 秒；另有相同 API 负载。它是聚合上下行同时繁忙，**不是每条业务流内都同时双向传输**。每组 4 次。
- Relay A/B 固定生产 Handler 与同一 Server/Q1/Q2，比较 `product-copy` 缓冲复制和 `product-chunks` owned-chunk 接收路径。先用原二进制 ABBA 共 4 次/组，再用改为缓冲复制默认路径的新二进制重复 2 次/组。新 Client 二进制 SHA-256：`f83cec4cc056cb47015633da4f58b70bf445ebff7a227c7d26ac0f4130cd0029`。旧 A/B 二进制 SHA-256：`41f782d8f83733d5480a5082c84bd06389544a1eee03545e44dad4252006fc29`。
- Server 二进制 SHA-256：Chimera `ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466`；官方 2.14.0 `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`。发生器 SHA-256 `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25`，目标服务 SHA-256 `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`。Client 基线提交 `redacted-client-snapshot-0144`；Chimera Server 源码提交 `redacted-server-snapshot-1409`。

所有测试都在本机回环。没有覆盖 remote-host/WAN、RTT/丢包注入、完整桌面 App/TUN、长时间公平性或非 Linux。未把 loopback 吞吐解释成远端线路能力。

## API 与后台下载

表中吞吐为后台下载中位数；API 延迟为基线 → 后台下载负载下的 p95/p99。所有格 API 错误数均为 0，四轮吞吐 CV 为 0.69%–2.79%。

| Client | Server | 池 | 下载 Gbit/s | CV | API p95/p99 ms（空载 → 下载中） |
|---|---|---:|---:|---:|---:|
| 生产 Handler | Chimera | Q1 | 6.144 | 2.06% | 0.631/0.710 → 5.708/6.802 |
| 生产 Handler | Chimera | Q2 | 9.926 | 1.39% | 0.659/0.778 → 3.735/7.543 |
| 协议 core | Chimera | Q1 | 6.128 | 0.73% | 0.653/0.753 → 6.069/7.332 |
| 协议 core | Chimera | Q2 | 10.052 | 0.69% | 0.619/0.774 → 3.953/5.611 |
| 生产 Handler | 官方 | Q1 | 6.316 | 1.46% | 0.706/0.819 → 1.227/1.576 |
| 生产 Handler | 官方 | Q2 | 7.861 | 1.54% | 0.714/0.867 → 1.950/22.344 |
| 协议 core | 官方 | Q1 | 6.139 | 2.79% | 0.704/0.861 → 1.119/1.391 |
| 协议 core | 官方 | Q2 | 8.233 | 1.20% | 0.667/0.816 → 1.727/17.267 |

Q2 在这组四下载流负载中，各 Client/Server 配对提升 24.5%–64.0%。官方 Server 的 Q2 API p99 出现高尾延迟，但没有请求错误；这在相同下载负载中由 Handler 和 core 两条路径都复现。它是待解释的服务负载结果，不足以证明服务端代码是根因。

## API 与聚合全双工负载

此处同时运行 2 条上行和 2 条下行流，并以 40 req/s 继续发 API。各行 4 次；后台吞吐中位数、API 为负载期 p95/p99，错误全为 0。CPU 是每 10 秒测量窗的进程 CPU 秒中位数。

| Client | Server | 池 | 上传 / 下载 / 合计 Gbit/s | API p95/p99 ms | Client/Server CPU s/10s |
|---|---|---:|---:|---:|---:|
| 生产 Handler | Chimera | Q1 | 3.661 / 0.935 / 4.596 | 12.456 / 16.918 | 14.055 / 12.315 |
| 生产 Handler | Chimera | Q2 | 6.821 / 2.122 / 8.929 | 8.595 / 12.437 | 22.200 / 16.875 |
| 协议 core | Chimera | Q1 | 3.502 / 1.466 / 4.972 | 11.928 / 15.634 | 13.750 / 12.215 |
| 协议 core | Chimera | Q2 | 6.544 / 2.727 / 9.336 | 9.466 / 20.388 | 21.655 / 17.030 |
| 生产 Handler | 官方 | Q1 | 2.966 / 0.901 / 3.852 | 9.795 / 13.765 | 11.760 / 16.320 |
| 生产 Handler | 官方 | Q2 | 5.563 / 1.849 / 7.413 | 7.926 / 10.288 | 18.415 / 22.070 |
| 协议 core | 官方 | Q1 | 2.691 / 1.978 / 4.693 | 8.236 / 12.441 | 12.045 / 17.280 |
| 协议 core | 官方 | Q2 | 5.345 / 2.345 / 7.662 | 6.357 / 8.807 | 17.825 / 21.915 |

Q2 合计吞吐在四个 Client/Server 配对提升 63.3%–94.3%，上传与下载都提升。变更前生产 Handler 默认自动选 owned-chunk；在该全双工矩阵中，Handler 下载比协议 core 低 21.2%–54.4%（以 core 为基线）。而 API+下载矩阵里固定同一 Server/池数比较两条 Client 路径，Handler/core 吞吐只相差 −4.5% 至 +2.9%。使用新二进制显式走 buffered 的产品路径复核两次后，下载与 core 四格差异为 −3.2% 至 +9.7%，总吞吐差异为 −2.1% 至 −0.4%。该 post-change 样本数是 2，core 对照是 4，因此是支持性证据，不替代等样本数的复测；结合同一 Handler 内 buffered/owned A/B，它支持默认自动选路造成了此前的主要下行差距，但尚不能证明它是唯一因素。

## 缓冲复制与 owned-chunk relay A/B

`product-copy` 走标准缓冲复制；`product-chunks` 直接取得 Quinn owned `Bytes` 并 vectored-write 到本地 TCP。表格先列旧二进制 4 次/模式/配对，再列代码将产品默认改回 buffered 后的新二进制复核 2 次/模式/配对。**此处 owned-chunk 批次为 8**，是后来批次扫描前的历史结果；不能直接外推到当前 512 批次。吞吐格式均为上传/下载/合计 Gbit/s。

| Server / 池 | 旧二进制 buffered（n=4） | 旧二进制 owned-chunks（n=4） | 旧二进制 buffered 相对 owned 下载增幅 | 新二进制 buffered（n=2） | 新二进制 owned（n=2） | 新二进制 buffered 相对 owned 下载增幅 |
|---|---:|---:|---:|---:|---:|---:|
| Chimera / Q1 | 3.449 / 1.466 / 4.915 | 3.634 / 0.953 / 4.580 | +53.8% | 3.422 / 1.484 / 4.906 | 3.632 / 0.937 / 4.569 | +58.3% |
| Chimera / Q2 | 6.620 / 2.697 / 9.350 | 6.821 / 2.074 / 8.884 | +30.0% | 6.530 / 2.764 / 9.295 | 6.760 / 2.106 / 8.866 | +31.2% |
| 官方 / Q1 | 2.629 / 2.076 / 4.697 | 2.962 / 0.900 / 3.902 | +130.7% | 2.679 / 1.915 / 4.594 | 3.016 / 0.873 / 3.889 | +119.4% |
| 官方 / Q2 | 5.330 / 2.380 / 7.675 | 5.484 / 1.804 / 7.288 | +31.9% | 5.020 / 2.573 / 7.594 | 5.466 / 1.936 / 7.402 | +32.9% |

两轮方向一致：batch8 owned-chunk 在单向下载诊断中曾有约 5% 收益，但 API 与上下行同时繁忙时，它在四个配对都降低下载。旧二进制中 buffered 下载比 owned 高 30.0%–130.7%；新二进制复核高 31.2%–119.4%，换算为 owned 相对 buffered 低 23.8%–54.4%。缓冲复制的上传略低，但总吞吐四个配对均较高；新二进制总吞吐高 2.6%–18.1%。API 错误仍为零，API 尾延迟没有出现统一恶化。CPU/HWM 数据未显示简单的 CPU 饱和解释。之后的 4/8/16 流 batch512 对照见[批次大小结果](RESULTS_HY2_OWNED_CHUNK_BATCH_SIZE_2026-12-10.md)：在同一台本机 Chimera Server 上，下行与总吞吐方向反转，但 API p95/p99 略升；这并不推翻本表的官方 Server 结果，因为两轮批次大小不同。

测量确认的是**batch8 relay 选路会导致该负载下的性能变化**，尚未确认 batch8 owned-chunk 为何损失下行吞吐。可能的调度、公平性或 socket 写批次原因仍须通过 profile/小步参数 A/B 证实，不能从这张表直接推断根因。

## 决定与下一步

- 本表对应的 batch8 曾导致混合负载下行下降。当前工作树候选使用 batch512，并仅对 HY2-capable `TrackedStream` 自动选择 owned-chunk；同一 Chimera Server 本机的结果显示总吞吐提升，但 API p99 有约 2–8 ms 点估计回退。该结果仍需更长本机公平性复核及 remote-host/WAN 验证，不能用来声称远端提升。
- Q1 继续是未配置时的默认会话池。Q2 的 loopback 吞吐优势可用于已确认支持多会话的高并发场景；它不是 WAN 普遍收益证明。
- 下一项仍是本机：保持 512 批次，用较长的 API+全双工负载检查公平性，并 profile `read_chunks` 批处理、每次 poll 写入预算、QUIC 窗口、TCP socket 队列及任务唤醒。确认延迟代价可接受后，再用同一 Client/Server/协议配置复核 remote-host/WAN；不把 loopback 结果表述为远端胜出。

代码验证：`cargo fmt --all -- --check`、`git diff --check`；`cargo test --locked -p clash-lib --lib convert_hysteria2_quic_connection_counts --features hysteria`（1/1 passed）；`cargo test --locked -p clash-lib --lib common::io::tests --features 'hysteria,transport-bench-api'`（11/11 passed）；`cargo test --locked -p clash-lib --lib tracked_stream_counts_owned_chunks_and_authenticated_user_bytes --features 'hysteria,transport-bench-api'`（1/1 passed）；`cargo clippy --locked -p clash-lib --all-targets --features 'hysteria,transport-bench-api' -- -D warnings`、`cargo check --locked -p clash-lib --features hysteria` 与 `cargo build --locked --release -p chimera-hy2-core-perf-client --no-default-features --features hy2-core` 均成功。探索性 `cargo check --no-default-features --features hysteria` 仍被仓库现有 DNS/TLS 未使用字段的 `dead_code` lint 阻断；本次 owned-chunk relay helper 和测试 fixture 已限制到 `transport-bench-api`，不再触发该精简组合中的新告警。性能矩阵使用本地临时 runner 与凭据文件；凭据、具体配置和本机绝对路径未写入仓库。
