# HY2 owned-chunk 前批次槽位清理 A/B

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
- Client 代码基线 `redacted-client-snapshot-1712`；测试时 `master` 为 `redacted-client-snapshot-0840`，其后续改动仅为文档。A、B release binary SHA-256 分别为 `c0542e5a342784788523b92d9fa4462321ead1ba44138f8ce7219f60269a0000` 和 `80741b6292377f77f22849d6f5ac18de471d8b6dcbbf225b9b58884915940739`。候选源码差异 SHA-256：`b450fd9a997994fdb712c4bfce630d5e8e7cf3dd1543c63139ffba58b87c437e`。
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

## 验证、限制与后续

- 定向测试：`cargo test --locked -p clash-lib --features hysteria owned_chunk_copy_handles_partial_vectored_writes_and_releases_batches`，1 passed。
- 静态检查：`cargo fmt --all -- --check`、`git diff --check` 与 `cargo clippy --locked -p clash-lib --all-targets --features hysteria -- -D warnings` 通过。Cargo 仍报告既有 vendored manifest lint 继承和 `memory-stats`/`sysinfo` unused dependency 警告；没有 Rust/Clippy warning 被放行。候选 release binary 使用与基线相同的 release/debug 符号配置构建；不使用 profiler 采样结果来比较这组吞吐。
- 仅覆盖 Client 生产 HY2 Handler + Chimera Server、Q4、BBR、Linux loopback；没有覆盖 Q1/Q2、其他 Server/Client、真实 NIC、remote-host/WAN、RTT/丢包、Windows/macOS、低内存设备或长期压力。
- 本机 runner 调用固定 P10 generator，采用 8 个上传与 8 个下载并发、每个方向单独运行 90 秒、`--runs 1 --warmup 0 --buffer-size 65536 --inner-tls --tcp-nodelay --timeout-secs 240 --worker-threads 1`；两方向发生器同时运行。runner 与测试配置不入库，以免保存本机私有路径和认证配置。
- 下一步先在同一 Client/Server/协议/硬件条件下对 Q2 做 A/B 复核；之后再用相同候选在 remote-host/WAN 确认是否复现。完成远端验证前，不把 loopback 结果外推到真实网络。
