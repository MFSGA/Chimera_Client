# HY2 owned-chunk batch128 vs batch512 长测

日期：2026-12-10。目标：验证较小 owned-chunk 批次能否降低 API 尾延迟，同时保留 batch512 的双向吞吐。测试只覆盖 Linux 本机 loopback。

## 条件与验证

- 同一生产 HY2 Handler、Chimera Server/BBR、Q2（两条已认证 QUIC 会话）、4 条业务流（2 上传 + 2 下载）、每流每方向 64 MiB，40 req/s 固定到达率 API。
- 每个 ABBA 单元持续 90 秒，batch128 与 batch512 各 4 格；轮换顺序为 128→512、512→128、128→512、512→128。每格先做全内容校验；8 格均通过，API 错误为0。
- Client 基线是 `redacted-client-snapshot-0636`；候选只把 `clash-lib/src/common/io/mod.rs` 的 `OWNED_CHUNK_BATCH_SIZE` 从512改为128。batch128 release binary SHA-256：`4c6c9a10d184415e4e5ef0d650f4d8ebb9905fcb8eda5643f797ab4f6de05586`。batch512 对照 binary SHA-256：`6da5f36dec4bf0dc8dd3de011da8efe939bee86ba198dc571c42f34408ebb6aa`。候选源改动已恢复，仓库仍为 batch512。
- Server 源码提交 `redacted-server-snapshot-1409`，binary SHA-256：`ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466`。发生器 SHA-256：`a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25`；目标源 SHA-256：`60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`。
- 验证命令：`cargo fmt --all -- --check` 通过；`cargo test --locked -p clash-lib --lib common::io::tests --features 'hysteria,transport-bench-api'` 通过（11/11）；`CARGO_TARGET_DIR=/tmp/chimera-client-hy2-batch128-target-20261210 cargo build --locked --release -p chimera-hy2-core-perf-client --no-default-features --features hy2-core` 通过。长测由 `/tmp/chimera-hy2-owned-batch128-vs512-soak90-abba-20261210.py` 驱动；临时脚本、连接配置与日志未加入仓库。

## 汇总结果

吞吐为接收端有效交付 Gbit/s；API p95/p99 是各 ABBA 格 `scheduled_to_result` 分位数的中位数。CPU 秒是每格 90 秒业务测量期间的进程累计 CPU 用量。HWM 是四格中的最大值。

| 批次 | 上传 / 下载 / 合计 Gbit/s | API p95 / p99 ms | 吞吐 CV | Client / Server CPU 秒 | Client / Server HWM MiB |
|---|---:|---:|---:|---:|---:|
| 128 | 6.041 / 3.677 / 9.605 | 11.718 / 25.054 | 2.70% | 185.33 / 154.75 | 56.3 / 137.3 |
| 512 | 5.459 / 4.342 / 9.800 | 13.570 / 26.919 | 3.58% | 188.49 / 160.40 | 60.1 / 178.8 |

128 的上传中位高10.7%，下载低15.3%，合计吞吐低2.0%。按轮配对后，128相对512的总吞吐差值为 +4.60%、−3.70%、−8.28%、−1.17%，配对中位 −2.43%。API p99 配对差（128−512）为 −4.308、+0.216、+0.777、−1.748 ms，配对中位仅 −0.766 ms；p95 配对中位低1.579 ms。吞吐方向在四轮中三轮偏向512，尾延迟优势不到1 ms且并非每轮一致。

## 决策

不保留 batch128。它将部分吞吐从下载侧移到上传侧，合计吞吐配对中位略降；API p99 改善很小，尚不能证明它解决了分模式 profile 发现的 connection-state 锁等待。生产路径继续使用 batch512，作为本机下载偏向候选，而不称为双向或交互负载的全场景最优。

下一项本机验证保持 batch512 和 Server 不变，比较 Q2/Q4 在4与16条业务流下的有效吞吐、每流公平性、CPU、API 尾延迟、内存和 connection-state 锁样本。测试完成后再决定是否需要 Client/Server 代码优化，并复测 remote-host/WAN。
