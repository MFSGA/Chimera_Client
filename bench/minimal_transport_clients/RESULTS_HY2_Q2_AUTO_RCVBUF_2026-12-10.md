# HY2 Q2 自动 UDP 接收缓冲复核

日期：2026-12-10。此报告评估 Linux `DirectConnector` 在 HY2 `quic-connections >= 2` 时自动请求 1 MiB UDP 接收缓冲的本机效果。测试使用生产 HY2 Handler、固定 Chimera Server 和 Linux loopback；数据不代表 remote-host/WAN 或其他操作系统。

## 改动与边界

- Client 原行为：Linux 直连 HY2 仅在池数至少 4、且用户没有显式设置 `udp-recv-buffer-size`、没有启用端口跳跃时，建议请求 1 MiB。
- 候选改动：将自动建议阈值从 Q4 降到 Q2。显式缓冲值仍优先；Q1、端口跳跃、非 Linux 与其他 connector 不变。配置字段注释和 Linux/非 Linux 单元测试同步更新。
- 该配置作用于共享 UDP socket。候选 Client 日志读回请求 1,048,576 bytes、Linux 实际 `SO_RCVBUF` 2,097,152 bytes；基线 Q2 使用系统默认值。

## 固定条件与产物身份

- Client 基线和候选使用相同的生产 Handler、`product-chunks` relay（batch512）、Q2 池、发生器、目标、证书校验与 CPU 亲和性。两 Client 二进制唯一的生产逻辑差异是上述接收缓冲自动阈值。
- Client 候选以仓库 `master` 源码 `redacted-client-snapshot-1217` 为基线，加上本报告所述阈值、单测和注释改动构建。基线 Client 以二进制 SHA-256 标识；不从哈希推测其源码提交。
- Server 固定为 Chimera Server BBR，源码 `redacted-server-snapshot-1409`，即测试时记录的 `origin/master`；所有 Client 格使用同一 Server 二进制。
- 平台为 Linux x86_64，测试进程固定使用 8 个逻辑 CPU。测试只走 loopback，不涉及公网地址、用户配置、订阅、证书私钥或真实凭据。

| 产物 | SHA-256 |
|---|---|
| Client 基线二进制（变更前） | `6da5f36dec4bf0dc8dd3de011da8efe939bee86ba198dc571c42f34408ebb6aa` |
| Client 候选二进制 | `c0542e5a342784788523b92d9fa4462321ead1ba44138f8ce7219f60269a0000` |
| Chimera Server | `ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466` |
| 发生器 | `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25` |
| 内容目标 | `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` |

## 16 条流全双工与 API

每个正式格有 8 条上传与 8 条下载流，单流每方向 64 MiB，测量 90 秒；另以 SOCKS5 上的 HTTP/1.1 固定到达 API 探针持续发送 40 req/s，64 workers、256-byte 响应。每个 Client 4 格，两个 ABBA 顺序；每格先做双向完整内容校验。吞吐按成功交付字节计算，四轮 API 请求均无错误，发生率中位数约 40 req/s。

| 指标 | Q2 基线：系统默认缓冲 | Q2 候选：自动请求 1 MiB | 变化 |
|---|---:|---:|---:|
| 上传吞吐中位数 | 6.221 Gbit/s | 4.135 Gbit/s | −33.5% |
| 下载吞吐中位数 | 2.530 Gbit/s | 6.744 Gbit/s | +166.6% |
| 合计吞吐中位数 | 8.751 Gbit/s | 10.915 Gbit/s | **+24.8%** |
| 合计吞吐 CV | 0.33% | 0.73% | 两组波动都低 |
| API p95 / p99 | 39.002 / 63.153 ms | 22.261 / 37.576 ms | −42.9% / −40.5% |
| API 错误 | 0 | 0 | 无错误 |
| Client CPU 秒 / 90 秒 | 170.70 s | 192.28 s | +12.6% |
| Server CPU 秒 / 90 秒 | 182.34 s | 184.85 s | +1.4% |
| Client VmHWM 最大值 | 77.8 MiB | 85.8 MiB | +8.0 MiB |

四轮配对合计吞吐变化为 +24.0% 至 +26.5%，方向一致。此双向同时饱和负载中，候选将可用容量更多分给下载；不能只报合计吞吐而忽略上传份额。

## 单方向复核

为区分方向容量重分配和上行路径回归，又固定相同 Client/Server/Q2 配置，分别跑 8 条纯上传流和 8 条纯下载流；每流 64 MiB、45 秒窗口，每个版本/方向两次，按基线→候选→候选→基线顺序。每个样本的速率从实际交付字节和测量时间计算。

| 方向 | Q2 基线 | Q2 候选 | 变化 | 样本范围（基线 / 候选） |
|---|---:|---:|---:|---:|
| 纯上传 | 8.295 Gbit/s | 8.173 Gbit/s | −1.5% | 8.290–8.300 / 8.090–8.257 Gbit/s |
| 纯下载 | 8.930 Gbit/s | 10.623 Gbit/s | **+19.0%** | 8.848–9.012 / 10.595–10.651 Gbit/s |

单向发生器检查了完成连接数和预期总字节；它没有为每个单向格执行单独的全内容哈希校验，正确性由同一 Client/Server 的正式全双工格逐格 full-verify smoke 覆盖。纯上传只有两次/版本，未观察到明显回退；纯下载两组样本区间不重叠，显示该缓冲调整在本机单向下载负载中有稳定收益。样本数较少，适合作为本机诊断，不构成公网性能保证。

## 判定与后续

本机结果支持保留 Linux `DirectConnector` 的 Q2+ 自动 1 MiB 建议：合计全双工吞吐提高 24.8%，API p99 降低 40.5%，纯下载提高 19.0%，单向上传基本持平。峰值 Client VmHWM 在全双工矩阵增加约 8 MiB；更低内存设备和多实例总内存尚未测量。全双工吞吐重新分配到下载这一点应保留为限制。

此处测的是客户端本机 loopback，低 RTT 环境不能证明 remote-host/WAN 的收益。下一步用相同版本、服务端、Q2、流数与 API 负载在真实链路复测；另外保留 Q1 为未配置时默认，并让用户显式配置的缓冲值继续覆盖自动建议。

## 代码验证

- `cargo fmt --all -- --check`：通过。
- `cargo test --locked -p clash-lib --features hysteria --lib receive_buffer`：6 passed。
- `cargo check --locked -p clash-lib --features hysteria`：通过。
- `cargo clippy --locked -p clash-lib --all-targets --features hysteria -- -D warnings`：通过。Cargo 仍打印既有 vendor lint-inheritance 与未使用依赖的 manifest warnings；无 Rust lint 失败。
- Release Client 使用 `cargo build --locked --release --manifest-path bench/minimal_transport_clients/hy2_core_client/Cargo.toml --features hy2-core` 构建，并使用独立 Cargo target directory。性能矩阵由本机临时 runner 执行，原始日志和私有配置不入库；候选 8 格全双向校验通过，API 错误为 0。初版 runner 的摘要筛选器在所有格完成后因 variant 名称变化而报错，数值改由已落盘的逐格数据重算；负载没有重跑或剔除。

Q3 同样命中 Q2+ 自动建议，单元测试覆盖该阈值；本轮吞吐矩阵只测 Q2，没有单独测 Q3。非 Linux 未交叉编译，WAN、低内存设备和多实例资源影响也未覆盖。
