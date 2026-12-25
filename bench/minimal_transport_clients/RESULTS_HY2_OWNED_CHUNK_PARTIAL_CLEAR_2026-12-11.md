# HY2 owned-chunk 前批次槽位清理 Q1/Q2/Q4 A/B

日期：2026-12-11。目的：验证 `OwnedChunkCopyBuffer` 在每次读取前只清理上一批实际返回的槽位，是否能减少 Client relay 开销。结果仅代表同机 loopback，不代表物理网卡、remote-host 或公网性能。

## 目标与边界

- A 基线对整个 512 槽数组调用 `fill(Bytes::new())`；B 候选只清理 `chunks[..chunk_count]`。数组初始为空，Quinn 的 `read_chunks` 返回实际填充的槽数，未返回部分保持为空。
- 改动只在 Client `OwnedChunkCopyBuffer` 的 HY2 relay 读取路径；不改变协议、QUIC 连接数、拥塞控制、服务端、API 请求或系统网络设置。
- 风险 L2。现有定向单测覆盖部分批次、vectored partial write 与批次释放；loopback ABBA 另行验证双向完整交付和 API 失败数。

## 测试条件与身份

- Linux x86_64 loopback，x86-64 processor，kernel version omitted，固定 CPU affinity 0–7；Client 与 Server 使用同一台主机。
- Client 使用生产 HY2 Handler、Q4（4 个已认证 QUIC 会话）、owned-chunk 512 路径；Server 固定为同一 Chimera Server/BBR release binary。协议为 Hysteria 2 over QUIC。
- 每个样本先以 16 个并发连接完成双向 1 MiB 全内容校验。随后进行 90 秒全双工：8 条上传流和 8 条下载流同时运行，每条流每轮传输 64 MiB，发生器在窗口内重复整批连接。另以固定到达率 40 HTTP requests/s、64 workers、256-byte response 经 SOCKS5 访问 API。
- Client UDP receive buffer 请求 1 MiB，客户端日志读回有效值 2 MiB；8 个样本的校验均通过。每格吞吐是上传与下载发生器各自运行中位速率之和；配对按四轮 A/B 计算。API 分位数是 `scheduled_to_result`，不是 API 服务端处理时间。
- 顺序为 A-B-B-A、重复两轮（4 个配对）。A/B 之间唯一的代码差异是上一段所述槽位清理范围；二进制和源代码哈希列于下方。
- Client A 的代码基线为 `redacted-client-snapshot-1712`；Q4 测试时 `master` 为 `redacted-client-snapshot-0840`，从 `redacted-client-snapshot-1712` 到该 HEAD 的提交只有文档差异。B binary 是同一代码树叠加唯一的部分槽位清理改动；该代码现已提交为 `redacted-client-snapshot-0403`。Q2 复核使用相同 A/B binaries，没有再改 Client 源码。A、B release binary SHA-256 分别为 `c0542e5a342784788523b92d9fa4462321ead1ba44138f8ce7219f60269a0000` 和 `80741b6292377f77f22849d6f5ac18de471d8b6dcbbf225b9b58884915940739`。候选源码差异 SHA-256：`b450fd9a997994fdb712c4bfce630d5e8e7cf3dd1543c63139ffba58b87c437e`。
- 固定 Server release binary SHA-256：`39de18f093be85fbd0df3f21131095594308b178052062340064f3a363d766c0`，数据面源码基线 `redacted-server-snapshot-1329`。发生器 SHA-256：`85aa66b893b4fcebe9bf802772728632bc1211d01a520cfb3eeb2dced141aa97`；内容目标 SHA-256：`60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`。
- 临时 runner 和配置留在本机私有临时目录，没有把本机路径或凭据写进报告/仓库。runner 对每格执行同一配置和负载，只切换 A/B Client binary。

## 逐格结果

吞吐为 Gbit/s，CPU 是对应 90 秒测量窗口中累计的 CPU 秒；API 是负载期间的 p95/p99 毫秒。A 为原实现，B 为部分槽位清理候选。

| ABBA 轮次 | 样本顺序 | 版本 | 上传 | 下载 | 合计 | Client CPU s | Server CPU s | API p95/p99 ms | API 错误 |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | A | 基线 | 7.847 | 5.498 | 13.344 | 261.50 | 231.90 | 44.033 / 77.941 | 0 |
| 1 | B | 候选 | 6.494 | 7.349 | 13.843 | 247.24 | 231.58 | 32.261 / 56.904 | 0 |
| 2 | B | 候选 | 7.280 | 6.734 | 14.014 | 253.39 | 231.95 | 36.696 / 59.096 | 0 |
| 2 | A | 基线 | 6.902 | 6.523 | 13.425 | 255.09 | 231.41 | 39.381 / 64.934 | 0 |
| 3 | A | 基线 | 6.514 | 7.279 | 13.793 | 251.60 | 231.28 | 35.299 / 59.516 | 0 |
| 3 | B | 候选 | 6.591 | 7.450 | 14.041 | 246.31 | 229.40 | 30.055 / 55.096 | 0 |
| 4 | B | 候选 | 6.889 | 6.870 | 13.759 | 248.62 | 229.96 | 34.406 / 57.630 | 0 |
| 4 | A | 基线 | 7.272 | 6.524 | 13.796 | 253.22 | 230.68 | 37.349 / 61.235 | 0 |

## 汇总与判读

| 指标 | A 基线 | B 候选 | 变化 |
|---|---:|---:|---:|
| 合计有效吞吐中位数 | 13.609 Gbit/s | 13.928 Gbit/s | +2.34% |
| 配对合计吞吐中位变化 | — | — | +2.76%（4 对中 3 对提高） |
| 上传有效吞吐中位数 | 7.087 Gbit/s | 6.740 Gbit/s | −4.90% |
| 下载有效吞吐中位数 | 6.523 Gbit/s | 7.109 Gbit/s | +8.98% |
| 总吞吐样本 CV | 1.52% | 0.84% | 候选样本更集中；n=4，不视为稳定性证明 |
| Client CPU 秒 / 交付 GiB | 1.940 | 1.861 | −4.07% |
| Server CPU 秒 / 交付 GiB | 1.764 | 1.732 | −1.81% |
| Client CPU 秒 / 90 秒窗口中位数 | 254.155 | 247.930 | −2.45% |
| Server CPU 秒 / 90 秒窗口中位数 | 231.345 | 230.770 | −0.25% |
| 负载 API p95 / p99 | 38.365 / 63.084 ms | 33.334 / 57.267 ms | −13.1% / −9.2% |
| Client VmHWM 中位数 | 112.3 MiB | 114.2 MiB | +1.9 MiB |
| Server VmHWM 中位数 | 308.6 MiB | 289.1 MiB | −19.5 MiB |

吞吐提升主要来自下载方向；上传中位数下降约 4.9%，四个配对的合计吞吐变化为 +3.73%、+4.39%、+1.79%、−0.26%。因此数据支持保留这项小范围拷贝路径优化，但不能据此宣称上传更快或整体性能已达到极限。四组样本不足以把约 2% 的合计差异当成所有网络条件下的保证。

每连接速率的慢速端也有方向差异：上传 P10 中位数从 904.1 降到 861.1 Mbit/s（−4.8%），下载从 827.2 升到 905.1 Mbit/s（+9.4%）。P10/P50 比率上传为 0.837→0.826、下载为 0.918→0.899，略低于基线；继续扩大场景前应保留这一公平性观察。API 提供率中位数约 40 req/s，8 格均为零错误，所有全内容校验均通过。

## Q2 交叉复核

Client/Server binary、协议、目标、请求负载与硬件均与 Q4 相同；只把 Client 会话池改为 Q2（2 个已认证 QUIC 会话）。仍按两轮 A-B-B-A、每格 90 秒运行 8+8 全双工流与 40 req/s API。每格内容校验和 1 MiB → 2 MiB UDP 接收缓冲读回都通过，API 错误为 0。

| ABBA 轮次 | 样本顺序 | 版本 | 上传 | 下载 | 合计 | Client CPU s | Server CPU s | API p95/p99 ms |
|---:|---|---|---:|---:|---:|---:|---:|---:|
| 1 | A | 基线 | 4.089 | 6.704 | 10.793 | 194.26 | 184.83 | 22.088 / 37.911 |
| 1 | B | 候选 | 4.691 | 6.453 | 11.144 | 194.44 | 188.83 | 22.241 / 34.060 |
| 2 | B | 候选 | 4.869 | 6.351 | 11.219 | 194.45 | 190.24 | 22.389 / 34.685 |
| 2 | A | 基线 | 4.797 | 6.324 | 11.122 | 197.92 | 189.17 | 22.371 / 33.545 |
| 3 | A | 基线 | 4.745 | 6.429 | 11.173 | 195.78 | 187.12 | 22.173 / 33.389 |
| 3 | B | 候选 | 3.926 | 6.811 | 10.737 | 186.86 | 182.71 | 21.521 / 37.609 |
| 4 | B | 候选 | 4.005 | 6.871 | 10.876 | 189.19 | 183.83 | 22.165 / 38.035 |
| 4 | A | 基线 | 4.678 | 6.350 | 11.027 | 196.39 | 188.62 | 22.977 / 35.596 |

| 指标 | A 基线 | B 候选 | 变化 |
|---|---:|---:|---:|
| 合计有效吞吐中位数 | 11.074 Gbit/s | 11.010 Gbit/s | −0.58% |
| 配对合计吞吐变化 | — | — | +3.26%、+0.88%、−3.90%、−1.37%；配对中位 −0.25% |
| 上传 / 下载中位数 | 4.711 / 6.389 Gbit/s | 4.348 / 6.632 Gbit/s | −7.7% / +3.8% |
| 合计吞吐样本 CV | 1.32% | 1.78% | 候选略高；n=4 |
| Client CPU 秒 / 交付 GiB | 1.800 | 1.757 | −2.4% |
| Server CPU 秒 / 交付 GiB | 1.722 | 1.719 | −0.2% |
| 负载 API p95 / p99 | 22.272 / 34.570 ms | 22.203 / 36.147 ms | −0.3% / +4.6% |
| 上传慢速端 P10（P10/P50） | 610.2 Mbit/s（0.948） | 556.8 Mbit/s（0.908） | P10 −8.8%，比率 −4.2% |
| 下载慢速端 P10（P10/P50） | 806.3 Mbit/s（0.972） | 834.1 Mbit/s（0.968） | P10 +3.4%，比率 −0.4% |

Q2 下，候选总吞吐与 API p95 基本持平，配对总吞吐有两升两降，不能确认合计性能收益；上传 P10/P50 也比基线低。Client CPU/GiB 点估计下降约 2.4%，但不足以抵消吞吐与公平性的不确定性。与 Q4 结果合看，该代码变化在高会话数、高双向吞吐负载下更可能体现收益；Q2 没有测出可确认的合计提速，不能把 Q4 的结果泛化到所有池大小。

## Q1 默认池交叉复核

Client/Server binary、协议、目标、请求负载、硬件与 Q2/Q4 相同；只把 Client 会话池改为 Q1（1 个已认证 QUIC 会话）。Q1 配置没有显式 receive-buffer 值，Client 的自动缓冲建议只用于 Q2+，因此 A/B 都使用系统默认 socket 缓冲。测试仍是两轮 A-B-B-A，每格 90 秒。

| ABBA 轮次 | 样本顺序 | 版本 | 上传 | 下载 | 合计 | Client CPU s | Server CPU s | API p95/p99 ms |
|---:|---|---|---:|---:|---:|---:|---:|---:|
| 1 | A | 基线 | 3.732 | 1.689 | 5.421 | 112.65 | 134.65 | 22.420 / 30.994 |
| 1 | B | 候选 | 3.782 | 1.727 | 5.509 | 108.83 | 134.85 | 22.009 / 29.704 |
| 2 | B | 候选 | 3.775 | 1.745 | 5.520 | 107.95 | 133.49 | 21.532 / 28.932 |
| 2 | A | 基线 | 3.741 | 1.800 | 5.541 | 113.48 | 133.89 | 22.324 / 30.076 |
| 3 | A | 基线 | 3.724 | 1.722 | 5.446 | 111.75 | 132.03 | 21.919 / 34.850 |
| 3 | B | 候选 | 3.739 | 1.796 | 5.535 | 109.05 | 134.39 | 21.907 / 32.237 |
| 4 | B | 候选 | 3.715 | 1.755 | 5.470 | 109.86 | 134.93 | 21.831 / 32.508 |
| 4 | A | 基线 | 3.735 | 1.668 | 5.403 | 111.52 | 134.07 | 23.199 / 33.560 |

| 指标 | A 基线 | B 候选 | 变化 |
|---|---:|---:|---:|
| 合计有效吞吐中位数 | 5.433 Gbit/s | 5.514 Gbit/s | +1.49% |
| 配对合计吞吐变化 | — | — | +1.63%、−0.38%、+1.63%、+1.23%；配对中位 +1.43% |
| 上传 / 下载中位数 | 3.733 / 1.706 Gbit/s | 3.757 / 1.750 Gbit/s | +0.6% / +2.6% |
| 合计吞吐样本 CV | 0.97% | 0.44% | 候选更集中；n=4 |
| Client CPU 秒 / 交付 GiB | 2.021 | 1.937 | −4.2% |
| Server CPU 秒 / 交付 GiB | 2.403 | 2.396 | −0.3% |
| 负载 API p95 / p99 | 22.372 / 32.277 ms | 21.869 / 30.971 ms | −2.2% / −4.0% |
| 上传慢速端 P10（P10/P50） | 478.5 Mbit/s（0.982） | 489.1 Mbit/s（0.978） | P10 +2.2% |
| 下载慢速端 P10（P10/P50） | 213.5 Mbit/s（0.998） | 218.6 Mbit/s（0.999） | P10 +2.4% |

Q1 默认池的差距较小，但 4 对中有 3 对候选更快，上传和下载中位数均增加；Client CPU/GiB 与 API 尾延迟也改善。由于每池只有 4 对且收益约 1.5%，保守地视为本机小幅收益，不视为显著提速或远端保证。

## 会话池汇总

| 池大小 | 合计吞吐中位 A→B | 配对中位 | Client CPU/GiB A→B | API p95/p99 A→B | 方向结果 |
|---|---:|---:|---:|---:|---|
| Q1 | 5.433→5.514 Gbit/s（+1.49%） | +1.43% | 2.021→1.937（−4.2%） | 22.372/32.277→21.869/30.971 ms | 上传 +0.6%，下载 +2.6% |
| Q2 | 11.074→11.010 Gbit/s（−0.58%） | −0.25% | 1.800→1.757（−2.4%） | 22.272/34.570→22.203/36.147 ms | 上传 −7.7%，下载 +3.8%；上传慢速端变弱 |
| Q4 | 13.609→13.928 Gbit/s（+2.34%） | +2.76% | 1.940→1.861（−4.1%） | 38.365/63.084→33.334/57.267 ms | 上传 −4.9%，下载 +9.0%；上传慢速端变弱 |

综合三个池，候选 Client 的 CPU/GiB 点估计均下降；吞吐小幅提升在 Q1 与 Q4 复现，Q2 合计近中性且方向公平性有代价。现有证据足以保留这个无协议变化的局部优化，但只支持“本机少量减少 Client 成本”，不能宣称每种池、方向或真实链路都提速。

## 验证、限制与后续

- 定向测试：`cargo test --locked -p clash-lib --features hysteria owned_chunk_copy_handles_partial_vectored_writes_and_releases_batches`，1 passed。
- 静态检查：`cargo fmt --all -- --check`、`git diff --check` 与 `cargo clippy --locked -p clash-lib --all-targets --features hysteria -- -D warnings` 通过。Cargo 仍报告既有 vendored manifest lint 继承和 `memory-stats`/`sysinfo` unused dependency 警告；没有 Rust/Clippy warning 被放行。候选 release binary 使用与基线相同的 release/debug 符号配置构建；不使用 profiler 采样结果来比较这组吞吐。
- 覆盖 Client 生产 HY2 Handler + Chimera Server、Q1/Q2/Q4、BBR、Linux loopback；没有覆盖其他 Server/Client、真实 NIC、remote-host/WAN、RTT/丢包、Windows/macOS、低内存设备或长期压力。
- 本机 runner 调用固定 P10 generator，采用 8 个上传与 8 个下载并发、每个方向单独运行 90 秒、`--runs 1 --warmup 0 --buffer-size 65536 --inner-tls --tcp-nodelay --timeout-secs 240 --worker-threads 1`；两方向发生器同时运行。runner 与测试配置不入库，以免保存本机私有路径和认证配置。
- Q1/Q2/Q4 交叉复核后保留这项局部清理优化：Q1/Q4 合计吞吐小幅上升、Q2 合计近中性；三个池 Client CPU/GiB 点估计都下降，但 Q2/Q4 上传方向有回落。下一步用同一候选在 remote-host/WAN 确认是否复现，完成远端验证前不把 loopback 结果外推到真实网络。

## 2026-12-11 后续：Q4/Q8 本机纯下载与分端 CPU profile

### Q4/Q8 吞吐对照

- **目标与变量：** 判断把 Client 会话池从 Q4 提到当前支持上限 Q8，能否继续提高本机最大 HY2 下行吞吐。两档使用同一 Client 候选、同一 Chimera Server、BBR、QUIC/TLS、负载发生器、目标源站和主机；唯一配置变量是已认证 QUIC 会话池大小。此项是纯下行压力测试，不代表 API 混合负载或 WAN。
- **环境与版本：** Linux x86_64、x86-64 processor、kernel version omitted；测试进程固定在 CPU 0–7。Client 源码 `redacted-client-snapshot-0403`，binary SHA-256 `b702c22265aa7721ee6b327fa404516156ad9a2854e445dd17a8c49100926f67`；Server 数据路径 `redacted-server-snapshot-1329`，binary SHA-256 `39de18f093be85fbd0df3f21131095594308b178052062340064f3a363d766c0`。发生器 SHA-256 `85aa66b893b4fcebe9bf802772728632bc1211d01a520cfb3eeb2dced141aa97`，目标 SHA-256 `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`。
- **方法：** Q4 与 Q8 各 4 个有效单元，按 ABBA 与 BAAB 顺序交错；每格 256 条并发连接，每条交付 256 MiB，总计 64 GiB。每格前至少一轮 256 并发 `full_verify=true` 内容校验 smoke 通过；正式格使用 `full_verify=false` 避免校验开销，检查 256 条连接完成及预期 64 GiB 交付量，并记录耗时、连接 P10/P50、两端进程 CPU ticks 和 VmHWM。正式负载无 API/上传流量；不把 profile 期间吞吐计入对照。测量格校验连接数和字节数，没有逐字节哈希验证。

| 指标 | Q4 | Q8 | Q8 相对 Q4 |
|---|---:|---:|---:|
| 有效下行吞吐中位数 | 11.023 Gbit/s | 11.310 Gbit/s | +2.60%；4 对配对中位 +2.91% |
| 单连接下行 P10 中位数 | 43.303 Mbit/s | 44.374 Mbit/s | +2.47% |
| 单连接下行 P50 中位数 | 44.138 Mbit/s | 45.080 Mbit/s | +2.13% |
| Client CPU 秒 / 交付 GiB | 2.161 | 2.301 | +6.5% |
| Server CPU 秒 / 交付 GiB | 2.185 | 2.519 | +15.3% |
| Client VmHWM 最大值 | 191.2 MiB | 538.9 MiB | +347.7 MiB |
| Server VmHWM 最大值 | 262.0 MiB | 262.0 MiB | 持平 |

Q8 的四个配对吞吐变化全部为正（+1.56% 至 +4.23%），因此它在当前机器、当前 256 路纯下载负载下比 Q4 更快；收益只有约 3%，同时两端每 GiB CPU 都增加，Client 峰值内存接近多 348 MiB。在 Q4/Q8 两档内，Q4 是资源更省的设置，Q8 仅视作高并发吞吐档；既有 Q1 默认保持不变。这组数据不足以说明本机物理网卡峰值，也未覆盖 API 尾延迟、双向公平性和其他服务端。

### 两端 CPU 采样与源码定位边界

- **Client-only profile：** Q4、256 路纯下载；`perf 7.2.8`、`cycles:u`、99 Hz、约 54.7 秒、约 16K samples、0 lost。Release Client profile binary SHA-256 `80741b6292377f77f22849d6f5ac18de471d8b6dcbbf225b9b58884915940739`。主要 self samples：AWS-LC `_aesni_ctr32_ghash_6x` 19.47%、libc `__memmove_avx_unaligned_erms` 15.95%、Quinn `Connection::handle_decode` 4.15%、AWS-LC AES encrypt 3.55%、Quinn assembler `BinaryHeap::sift_up` 3.42%、Quinn `Connection::process_payload` 2.85%。
- **Server-only profile：** 同为 Q4、256 路纯下载；`perf 7.2.8`、`cycles:u`、99 Hz、52.876 秒、约 16K samples、0 lost。Server profile binary SHA-256 `1fe9889edb237c3d0d58789cd097c8fc89fe065f979ca87c7f9b6ffd78a87e4d`。主要 self samples：libc `__memmove_avx_unaligned_erms` 29.43%、Ring AES-GCM encrypt update 10.10%、Quinn `Connection::populate_packet` 6.38%、`PacketBuilder::finish_and_track` 4.60%、Ring AES-GCM `seal` 3.55%、Quinn `poll_transmit` 3.11%、H3 `RecvStream::poll_data` 闭包 2.08%。服务端逐项采样与分析另记于 Chimera_Server 的 `bench/chimera_perf/results/HY2_SERVER_DOWNLINK_PROFILE_2026-12-11.md`。
- 这些是各自独立采样的符号 self-share，不是吞吐排名。采样启用 DWARF call graph，但 perf header 标记 `exclude_callchain_user=1`；`memmove` 样本没有可用的 Rust/H3/QUIC 调用者，因此当前只能确认复制成本显著，不能归因到 `copy_owned_chunks`、H3 或 Quinn 中某一处。源码里 Server 仍采用 32 KiB TCP→H3 缓冲；此前 32→64 KiB A/B 使 goodput 中位数 −0.96%、API p95/p99 +15.08%/+21.86%、Server HWM +22.75%，不支持单纯增大该缓冲。
- **决策：** 目前没有足够证据改 Server 的复制或 QUIC 代码，也不把 Q8 设为默认。下一项仍留在本机：先完成能归属 `memmove` 调用点的采样，再测 Q4/Q8 在 API + 双向流量下的尾延迟、成功率和公平性；本地结果闭环后才安排 remote-host/WAN。
