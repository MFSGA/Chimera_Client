# HY2 owned-chunk 批次大小与本机混合负载结果

日期：2026-12-10。环境：Linux loopback，固定 CPU affinity 0–7，Hysteria 2 over QUIC。此次只改变 Client relay 的 owned `Bytes` 每轮读取批次；服务端始终使用同一 Chimera Server/BBR 构建。结果用于本机优化决策，不代表公网或 remote-host 线路表现。

## 测试方法

- 固定生产 HY2 Handler、Chimera Server、Q2（两条已认证 QUIC 会话）、发生器、目标源站和网络条件。HY2 UDP receive buffer 与此前本机矩阵保持一致。没有启用 DNS、TUN 或系统代理；只测本机 SOCKS5 TCP relay。
- 主负载是聚合全双工：按 4/8/16 条总业务流分别运行 2+2、4+4、8+8 条并行上传/下载流；每条方向 64 MiB，负载窗口 10 秒。另以固定到达率 40 HTTP 请求/秒持续访问 256-byte API 响应。
- 每个变体先做双向 1 MiB 全内容校验；主测吞吐按接收端交付字节计量。每个变体每个并发档 4 个 ABBA 样本，API 错误均为 0。
- API p95/p99 是四个 ABBA 格的 `scheduled_to_result` 分位数中位数，不是将所有请求合并后重新计算的分位数。吞吐以每格上、下行中位速率再对四格取中位数；API 错误数逐格核对。
- 批次扫描主要在 4 总流场景进行：比较 buffered、8、32、64、128、256、512、1024 个 owned chunks。随后用最终 512 二进制复测生产默认选路 4 流，并以显式 owned 路径复测 8/16 流；8/16 流测试使用相同 copy kernel，但没有单独再次验证自动 dispatch 分支。

## 批次大小扫描：4 条总业务流

吞吐单位为 Gbit/s，方向顺序为上传 / 下载 / 合计。API 为后台负载中的 p95 / p99，单位 ms。每行均为 n=4。

| Relay | 上传 / 下载 / 合计 | API p95 / p99 | 备注 |
|---|---:|---:|---|
| Buffered | 6.510 / 2.663 / 9.181 | 8.527 / 13.085 | 基线 |
| Owned 8 | 6.779 / 2.066 / 8.789 | 9.296 / 14.531 | 下行低于 buffered |
| Owned 32 | 6.729 / 2.717 / 9.446 | 9.245 / 14.870 | 对 64 的独立 ABBA 中为 6.724 / 2.649 / 9.394 |
| Owned 64 | 6.537 / 3.103 / 9.640 | 8.826 / 14.728 | 与 32 比下行提升，总吞吐小幅提升 |
| Owned 128 | 6.388 / 3.556 / 9.976 | 10.108 / 16.086 | 总吞吐继续增加 |
| Owned 256 | 6.093 / 4.076 / 10.181 | 10.646 / 18.453 | 总吞吐增加，API 尾延迟变高 |
| Owned 512 | 6.021 / 4.392 / 10.404 | 10.519 / 16.953 | 对 256 的 ABBA；另一组对 1024 为 6.115 / 4.051 / 10.229、API 11.217 / 23.953 |
| Owned 1024 | 6.168 / 3.952 / 10.092 | 12.418 / 24.993 | 相对 512 下行与总吞吐都低，API 尾延迟高 |

不同 ABBA 批次对中的同一候选数值存在轮间变化；不要把不同批次的行当作一个同时期的全排列竞赛。结果支持的趋势是：更大的 owned 批次显著改善下行；512 在 1024 对照中更快且 API 尾延迟更低。单看吞吐均值不能决定生产取舍，因此继续比较完整产品 relay 与 buffered。

## 产品 relay：512 对照 buffered

| 总业务流数 | Buffered 上传 / 下载 / 合计 | Owned 512 上传 / 下载 / 合计 | Owned 相对变化（上传 / 下载 / 合计） | API p95 / p99：buffered → owned | Client/Server VmHWM MiB：buffered → owned |
|---:|---:|---:|---:|---:|---:|
| 4 | 6.511 / 2.690 / 9.201 | 6.012 / 4.426 / 10.384 | −7.7% / +64.5% / +12.9% | 8.697 / 14.398 → 11.140 / 22.041 | 53.2 / 49.5 → 51.0 / 50.0 |
| 8 | 6.591 / 2.682 / 9.375 | 6.389 / 3.269 / 9.708 | −3.1% / +21.9% / +3.6% | 26.059 / 36.968 → 28.729 / 39.130 | 63.9 / 57.0 → 60.1 / 60.8 |
| 16 | 6.366 / 2.423 / 8.789 | 6.337 / 2.697 / 8.938 | −0.5% / +11.3% / +1.7% | 37.913 / 56.321 → 39.025 / 62.556 | 78.5 / 77.1 → 67.7 / 73.2 |

4 流产品路径 ABBA 有一个明显偏低的 owned 上传格；该组合计吞吐 CV 为 9.39%，高于其它档，所以 4 流增幅不能单独当成稳态结论。8/16 流的趋势较稳定，但下行提升伴随上传略降、API p95/p99 小幅增加。API 没有失败，HTTP offered rate 约 40 req/s。客户端/服务端 CPU 的 10 秒中位用量分别是：4 流 21.94/17.05 → 22.10/18.34 CPU 秒；8 流 20.45/19.33 → 21.04/20.18；16 流 19.55/21.34 → 19.40/20.63。未观察到稳定的 CPU 节省；HWM 点估计也未呈现批次路径统一增内存。

## 公平性预算复测：256 KiB 长测与 64 KiB 筛选

为验证批量写入是否拖慢同一 runtime 上的短 API 请求，在 `Owned 512` 写路径每轮额外加入写入字节预算、flush 和主动让出。固定 Linux loopback、CPU affinity 0–7、同一 Chimera Server/BBR、Q2、生产 HY2 Handler、4 条业务流（2 上传 + 2 下载）和 40 req/s API。每格都做完整内容校验，API 错误数为 0。

| 变体 | 每格负载时长与样本数 | 上传 / 下载 / 合计中位数 Gbit/s | API p95 / p99 中位数 ms | Client/Server CPU 秒中位数 | Client/Server VmHWM MiB 中位数 |
|---|---:|---:|---:|---:|---:|
| Buffered 对照 | 90 秒，n=4 | 6.221 / 3.233 / 8.980 | 10.646 / 20.875 | 186.13 / 150.03 | 58.30 / 116.07 |
| Owned 512 + 256 KiB 写入预算 | 90 秒，n=4 | 5.013 / 4.372 / 9.316 | 16.565 / 27.701 | 181.00 / 153.52 | 60.13 / 127.03 |
| Buffered 对照 | 10 秒，n=4 | 6.442 / 2.736 / 9.207 | 8.814 / 15.254 | 21.92 / 17.26 | 49.90 / 47.63 |
| Owned 512 + 64 KiB 写入预算 | 10 秒，n=4 | 6.071 / 4.190 / 10.249 | 12.578 / 26.538 | 22.51 / 18.46 | 49.45 / 54.14 |

按每轮 ABBA 配对后再取中位数，256 KiB 长测相对 buffered 的上传 / 下载 / 合计变化为 −19.4% / +36.4% / +0.2%，API p95 / p99 增加 50.9% / 40.3%，Server VmHWM 中位数多约 9.4%。64 KiB 的 10 秒筛选变化为 −6.1% / +53.2% / +10.4%，API p95 / p99 增加 43.2% / 41.7%；它没有长测复核。不同负载时长的中位数不能横向比较，只比较同一时长的配对格。

256 KiB 预算没有带来可确认的交互公平性改善，64 KiB 短测也显示下载吞吐与 API 尾延迟继续互相牵制。因此本次试验的预算、flush 与主动让出代码不保留；生产 `Owned 512` 路径恢复为无该预算的已提交版本。结论只适用于这组本机 loopback 工作负载，不说明公网链路或不同业务流数量下的表现。

紧接着采集的混合路径 CPU profile 及后续分模式 profile 记录在[本机 profile 结果](RESULTS_HY2_CPU_PROFILE_2026-12-10.md)。分模式结果提示 owned512 与 Client Quinn connection-state 锁竞争样本增加相关；随后又用 90 秒 ABBA 比较 batch128 与512，但吞吐/尾延迟收益不足以替换512，见[128/512 长测报告](RESULTS_HY2_OWNED_CHUNK_BATCH_128_VS_512_2026-12-10.md)。

试验 Client 工作树基线为 `redacted-client-snapshot-0648`，其上仅叠加本次未提交预算实验；两个临时 runner 沿用了旧的 `source_commits.client=redacted-client-snapshot-0144...` 字段，因此该字段不代表这次实际构建，本文按 Git HEAD 与实验差异更正。256 KiB / 64 KiB 候选 Client 二进制 SHA-256 分别为 `ac8ea3580ee83f2b1a504ede5a0257ac60345f82ba3da140a5ad584f76d72ec7` / `44ce22911bf52caffdda5cf22484808925a7877fa51bbc7f92f5a40644630e07`；Server 二进制为 `ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466`；发生器 SHA-256 为 `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25`；内容目标 SHA-256 为 `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`。临时 runner 和连接配置留在本机，未加入仓库。

256 KiB 版本验证：`cargo fmt --all`、`cargo test --locked -p clash-lib --lib common::io::tests --features 'hysteria,transport-bench-api'`（12/12）、`cargo check --locked -p clash-lib --features hysteria`、`cargo clippy --locked -p clash-lib --all-targets --features 'hysteria,transport-bench-api' -- -D warnings` 和 HY2 core release 构建通过。64 KiB 只改预算常量后，`cargo fmt --all -- --check`、同一 12 项定向测试及 HY2 core release 构建通过；没有为这个常量筛选重复跑 Clippy。最终代码已恢复到 `redacted-client-snapshot-0648`，文档差异通过 `git diff --check`。

## 实现决策与限制

- 在当前本机 Chimera Server 条件下，512 chunks 是已测大小中更好的下行与合计吞吐候选；1024 没有继续带来收益。当前工作树的 HY2-capable `TrackedStream` 会自动走 512 owned-chunk 路径，其他流继续 buffered。4 流已直接验证生产选路；8/16 流验证的是同一 owned-chunk copy kernel 的显式基准路径。
- 这是吞吐与交互尾延迟的取舍：4/8/16 流的 API p99 点估计分别增加约 7.6/2.2/6.2 ms。新增的 90 秒公平性结果只覆盖 4 流；更长时、多流公平性、真实网卡、RTT/丢包、remote-host/WAN、Windows/macOS 和浏览器应用仍未验证。
- 批次512的长时对照、分模式 CPU profile 和128/512长测均已完成。profile 指向 Quinn connection-state 锁竞争，但128批次仅将 API p99 配对中位降低约0.8 ms，合计吞吐反而低约2.4%，所以不保留该变体。下一步固定 batch512，比较 Q2/Q4 的流量分片效果；本机结论完成后再用同一 Client×Server×协议组合复测 remote-host/WAN。未完成 WAN 复核前，本文结论只限于本机。

本轮产品路径 Client 二进制 SHA-256：`6da5f36dec4bf0dc8dd3de011da8efe939bee86ba198dc571c42f34408ebb6aa`。Server SHA-256：`ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466`。发生器 SHA-256：`a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25`。内容目标 SHA-256：`60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`。Client 基线提交为 `redacted-client-snapshot-0152`；Server 源码提交为 `redacted-server-snapshot-1409`。
