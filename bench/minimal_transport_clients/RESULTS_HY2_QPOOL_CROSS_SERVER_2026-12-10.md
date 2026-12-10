# HY2 Q1/Q2 Client × Server 本机交叉矩阵（2026-12-10）

> 注意：本报告的生产 Handler 二进制仍默认自动选择 owned-chunk relay。它可用于该旧版本下的 Q1/Q2 池趋势，不代表当前恢复为 buffered 默认后的 relay 性能；当前路径 A/B 见 [API/全双工结果](RESULTS_HY2_QPOOL_API_FULL_DUPLEX_CROSS_SERVER_2026-12-10.md)。

## 结论

Q1/Q2 已在相同发生器、目标源站和负载下完成 c2/c4 的 Client × Server 2×2 矩阵：生产 HY2 Handler 与 core harness，分别连接 Chimera Server 与官方 Hysteria Server 2.14.0。每格 4 个样本；core + 官方 Server 因波动较大另加 4 个样本。Q2 的中位吞吐在八个组合中均更高，范围 +26.2% 至 +65.9%；所有正式格之前的双向全内容校验均通过，UDP drop 增量为 0。

这支持高并发下载使用 Q2，但默认仍保留 Q1：单流/低并发收益不足以抵消第二次认证可能带来的兼容风险。结果均来自本机 loopback，不能推断 WAN、公平性、丢包恢复或低内存设备表现。

## 统一负载下的 2×2 结果

| Client 路径 | Server | 流数 | Q1 样本 → 中位数 / CV | Q2 样本 → 中位数 / CV | Q2 增幅 |
|---|---|---:|---|---|---:|
| 生产 Handler | Chimera | 2 | 6.169, 5.914, 5.873, 5.936 → 5.925 / 1.93% | 9.333, 9.973, 9.169, 9.034 → 9.251 / 3.84% | +56.1% |
| 生产 Handler | Chimera | 4 | 5.665, 5.775, 5.945, 5.524 → 5.720 / 2.69% | 9.351, 9.479, 8.549, 8.817 → 9.084 / 4.21% | +58.8% |
| 生产 Handler | 官方 2.14.0 | 2 | 6.789, 6.596, 6.465, 6.455 → 6.531 / 2.05% | 8.786, 8.963, 8.524, 8.522 → 8.655 / 2.14% | +32.5% |
| 生产 Handler | 官方 2.14.0 | 4 | 6.615, 6.464, 6.376, 6.403 → 6.434 / 1.43% | 7.937, 8.026, 8.487, 8.690 → 8.257 / 3.78% | +28.3% |
| core harness | Chimera | 2 | 5.547, 5.376, 5.471, 6.282 → 5.509 / 6.33% | 8.933, 8.528, 9.348, 9.352 → 9.141 / 3.77% | +65.9% |
| core harness | Chimera | 4 | 5.744, 5.674, 6.059, 5.971 → 5.858 / 2.69% | 9.622, 10.123, 9.179, 9.511 → 9.566 / 3.53% | +63.3% |
| core harness | 官方 2.14.0 | 2 | 6.687, 6.565, 5.660, 5.386, 6.874, 6.472, 6.587, 6.461 → 6.518 / 7.74% | 8.554, 9.051, 8.816, 6.723, 8.758, 8.748, 9.256, 8.540 → 8.753 / 8.51% | +34.3% |
| core harness | 官方 2.14.0 | 4 | 5.605, 6.462, 6.234, 6.567, 6.642, 6.883, 5.884, 6.612 → 6.515 / 6.29% | 6.761, 7.960, 8.543, 8.427, 8.173, 8.267, 8.093, 8.901 → 8.220 / 7.24% | +26.2% |

速率单位为 Gbit/s；每项 CV 为总体标准差/均值。Chimera 与官方 Server 使用各自固定配置，拥塞控制配置没有强行统一；所以同一 Server 下的 Q1/Q2 是主要结论，绝对服务端名次不单独归因于实现本身。

各格均为 Linux loopback、进程 CPU 亲和 0–7、同一 Rust 发生器和 TLS 源站。正式吞吐格是 1 GiB 单向下载；64 KiB 发生器缓冲、内层 TLS、TCP_NODELAY。每格先完成每流上下行各 1 MiB 的全内容校验。主矩阵 64 格及官方 core 追加 16 格共 80 次校验均通过。

| Client / Server | 流数 | Q1→Q2 的 Client+Server CPU 秒/GiB 中位数 |
|---|---:|---:|
| 生产 Handler / Chimera | 2 | 3.630 → 3.325 |
| 生产 Handler / Chimera | 4 | 3.930 → 3.620 |
| 生产 Handler / 官方 | 2 | 3.850 → 3.665 |
| 生产 Handler / 官方 | 4 | 4.050 → 3.890 |
| core / Chimera | 2 | 3.705 → 3.265 |
| core / Chimera | 4 | 3.765 → 3.410 |
| core / 官方 | 2 | 3.755 → 3.540 |
| core / 官方 | 4 | 3.975 → 3.765 |

固定同一个 Server 与池数时，生产 Handler 和 core 的吞吐中位数差异范围为 −5.0% 至 +7.5%；当前没有证据表明生产 Handler 适配层造成大幅、稳定的吞吐损失。Client socket 接收缓冲以省略值运行：生产 Handler 所有正式格读回 212,992 bytes；core 矩阵中 3/64 个样本读回 2 或 8 MiB，其余为 212,992 bytes，所有格仍无 drop。该偶发缓冲差异是 core 结果的限制，后续应使用可控 socket 复测高 CV 的组合。

测试二进制：Client HEAD redacted-client-snapshot-0144；生产 Handler helper SHA-256 41f782d8f83733d5480a5082c84bd06389544a1eee03545e44dad4252006fc29；core harness SHA-256 a9dfcc34f355d6e9a605e140ae52cba9cb00495c3da85693aa35bcb12c25a468。Chimera Server 源码 redacted-server-snapshot-1409、二进制 SHA-256 ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466。官方 Server v2.14.0 SHA-256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2；发生器 SHA-256 a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25；TLS target SHA-256 60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b。

## 生产 Handler + Chimera Server

与 [Q1/Q2 主矩阵](RESULTS_HY2_QPOOL_DEFAULT_2026-12-10.md) 相同，使用生产 HY2 Handler、生产 product-chunks relay、Server BBR、本机 Linux loopback、CPU 0–7 亲和性、默认 UDP 缓冲、每格 1 GiB 下载。此补测只增加 2/4 流点；每个池和流数 4 个正式样本，采用 ABBA/BAAB 交错顺序。每格正式测量前均通过双向全内容 smoke；正式吞吐格记录交付字节，不进行每格完整哈希校验。16 个正式样本的 UDP drop 增量均为 0。

Client 源码为 redacted-client-snapshot-0144，测试 Handler 辅助二进制 SHA-256 为 41f782d8f83733d5480a5082c84bd06389544a1eee03545e44dad4252006fc29。Server 源码为 redacted-server-snapshot-1409，二进制 SHA-256 为 ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466。发生器 SHA-256 为 a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25，TLS target SHA-256 为 60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b。

| 流数 | 池 | 4 个样本 Mbps | 中位数 Gbit/s | CV | Client / Server CPU 秒/GiB | Client / Server HWM MiB |
|---:|---:|---|---:|---:|---:|---:|
| 2 | Q1 | 6169, 5914, 5873, 5936 | 5.925 | 1.93% | 1.875 / 1.738 | 11.5 / 20.9 |
| 2 | Q2 | 9333, 9973, 9169, 9034 | 9.251 | 3.84% | 1.615 / 1.715 | 12.2 / 22.2 |
| 4 | Q1 | 5665, 5775, 5945, 5524 | 5.720 | 2.69% | 2.062 / 1.865 | 14.0 / 23.8 |
| 4 | Q2 | 9351, 9479, 8549, 8817 | 9.084 | 4.21% | 1.802 / 1.833 | 14.7 / 25.9 |

Q2 相对 Q1：2 流吞吐 +56.1%，按每格 Client+Server CPU 秒相加后的中位数约从 3.630 降至 3.325 秒/GiB（−8.4%）；4 流吞吐 +58.8%，CPU/GiB 从 3.930 降至 3.620（−7.9%）。Q2 的进程峰值内存略高。HWM 是进程级峰值，不能把差值全归因于 QUIC 会话对象。

## 早期 core-only 筛查（不同发生器，不并入 2×2 矩阵）

官方服务端使用 Hysteria v2.14.0 Linux amd64 发布二进制，SHA-256 为 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2；该发布版在测试时为官方最新稳定版，[版本页](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.0)。Chimera 协议客户端为 release 构建，SHA-256 为 a9dfcc34f355d6e9a605e140ae52cba9cb00495c3da85693aa35bcb12c25a468。发生器在本机以 Rust 构建，SHA-256 为 75e8711ea6b9ed846627d79122d19d5ffe6d2ed741b92e6a03f8f910cbd893eb。

下表来自较早的独立 core harness 筛查，使用 curl 与 15 秒限时流量探针；它不是上面的 Rust 发生器统一负载，因此不用于客户端或服务端主效应比较。官方服务端为测试时最新发布的 Hysteria v2.14.0 Linux amd64 二进制，SHA-256 为 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2；[官方发布页](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.0)。协议客户端 SHA-256 为 a9dfcc34f355d6e9a605e140ae52cba9cb00495c3da85693aa35bcb12c25a468。旧筛查的单/2/4 流每格各 2 个样本，8 流每池 6 个样本；只作为趋势背景。

| 同时打开的 SOCKS TCP 流 | Q1 样本 Gbit/s | Q1 中位数 | Q2 样本 Gbit/s | Q2 中位数 | Q2 对 Q1 |
|---:|---|---:|---|---:|---:|
| 1 | 5.505, 5.071 | 5.288 | 5.158, 5.067 | 5.113 | −3.3% |
| 2 | 5.963, 5.969 | 5.966 | 8.408, 8.656 | 8.532 | +43.0% |
| 4 | 6.749, 7.050 | 6.900 | 8.883, 8.946 | 8.914 | +29.2% |
| 8 | 7.137, 6.956, 7.023, 6.983, 7.036, 6.916 | 7.003 | 8.985, 8.418, 9.071, 8.550, 8.506, 8.424 | 8.528 | +21.8% |

8 流组 CPU 监控子样本中，Client/Server CPU 秒/GiB 分别为 Q1 1.937/2.097、Q2 1.769/2.218；两端合计约从 4.034 降到 3.987 秒/GiB。官方服务端上的数据也显示，吞吐增益主要出现在多流负载，单流没有收益。

## 认证与连接池安全

重复执行核心连接池部分失败清理测试：
    cargo test --locked -p chimera-hysteria2-core --features aws-lc-rs auth_closes_the_partial_quic_pool -- --nocapture

结果 2 项通过：第二条认证被拒和第二条认证等待时取消，都会关闭已认证的部分池。

Q2 会在初始连接池建立时执行第二次认证；只允许单次会话的服务端可能拒绝它，并使整个 Q2 建池失败。当前默认仍为 Q1，不对既有 YAML 静默增加认证会话。

## 范围与后续

- c2/c4 的 2×2 交叉矩阵中，Q2 在四种 Client × Server 配对、两个并发数上全部胜出，提升范围 +26.2% 至 +65.9%。同一 Server/池数下，生产 Handler 与 core harness 的中位吞吐差异为 −5.0% 至 +7.5%，没有观察到大幅稳定的生产适配层损失。
- 这是本机 Linux loopback；Chimera Server 与官方 Server 使用各自配置，拥塞控制没有强行对齐。绝对 Server 排名会随 Q1/Q2 改变，不据此断言哪个实现普遍更快。
- Client 接收缓冲默认读回偶发变化：core 组合 64 个主矩阵样本中 3 格读回 2 或 8 MiB，其余为 212,992 bytes；生产 Handler 的 32 格都读回 212,992 bytes。无 drop，但 core 高 CV 组合仍应固定 socket buffer 后复核。
- 后续已补 API p95/p99 与聚合全双工矩阵，数据及 relay 选路对照见 [API/全双工结果](RESULTS_HY2_QPOOL_API_FULL_DUPLEX_CROSS_SERVER_2026-12-10.md)。该结果把默认 relay 路径优化列为当前 L2 项目；自适应扩池仍需单独的所有权与失败恢复设计。
- 自动扩池不能只看一个 AtomicUsize：当前 Handler 的池大小是配置固定值，Endpoint 在初始建池期间创建，且每个 TCP 流的包装生命周期需要纳入并发计数。实现还要覆盖扩容认证失败回退、取消、切网、端口跳跃/混淆/代理链和池成员掉线。当前证据只支持显式固定 Q2，自动扩容属于新的 L2 运行时变更。
- 当前测试均未使用真实凭据或写入远端地址；服务端密码、证书和测试配置留在本机临时目录，没有写入本仓库。

实际构建与清理测试命令（runner 绝对路径已省略，脚本引用本机临时凭据和配置）：
    cargo build --locked --release -p chimera-hy2-protocol-perf-client --features aws-lc-rs
    cargo test --locked -p chimera-hysteria2-core --features aws-lc-rs auth_closes_the_partial_quic_pool -- --nocapture

测量 runner 在本机临时目录执行，分别覆盖跨服务端、反向顺序复测、API 下载、聚合全双工和 relay A/B。报告保留二进制哈希、工作负载和逐格结果，但不公开本机目录结构或临时认证配置；因此它不是可从仓库直接启动的一键复现脚本。

官方 Server Handler 组合第一次 smoke 因沿用 Chimera SNI 失败；改用官方 core 基线中的 localhost SNI 后，生产 Handler smoke 和正式 16 格矩阵全部通过。失败的初始格未计入结果。临时配置含测试认证信息但权限设为仅本机用户可读；没有写入仓库。测量脚本保存在本机临时目录，报告列出版本、哈希和负载，尚不是可供另一台机器直接运行的一键复现包。
