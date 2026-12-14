# Chimera 传输性能迭代计划

本计划依据同一任务内形成的《Chimera 高性能传输设计：从 meow-rs 学什么，先改哪里》，并将其拆分为可独立验证的代码迭代。目标是在保留协议互通与切网行为的前提下，逐步缩小 HY2 上传、下载和繁忙时延与 meow、官方客户端的差距。

## 迭代原则

- 每一迭代只改变一个数据面因素，先回环验证，再测真实线路。
- 使用相同客户端/服务端对端、拥塞控制、会话数、负载、CPU 亲和性和构建类型。报告上传、下载、CPU 秒/GiB、完成率、内存和前台请求 p95/p99。
- 以内容完整校验和为准。测试超时、失败轮及实际活动 QUIC 会话数均进入结果，不只比较成功轮峰值。
- 协议与路径修改至少为 L2。外部 Xray 行为按仓库固定基线复核，保留回退路径。

## 阶段计划

| 阶段 | 工作项 | 主要代码所有者 | 验收条件 | 状态 |
|---|---|---|---|---|
| 0 | 稳定基准，分别核对默认配置与固定会话/拥塞控制配置 | 测试工具与客户端/服务端 | 回环和 remote-host 分组；逐轮完整校验；记录 CPU、完成率、会话数及混合负载 p95/p99 | 已有回环结果，remote-host 有效吞吐待补 |
| 1a | 解除 Brutal 丢包回调重入锁；以 ACK 字节和丢失字节计算补偿比例 | Client HY2 congestion controller | 定向单测；受控丢包下连接继续交付；Brutal 前后吞吐、延迟和恢复行为无回退 | 代码与单测已完成，受控丢包运行验证待做 |
| 1b | 修正 HY2 上下行速率独立解析及认证协商 | Client converter、HY2 auth/controller | 仅上行、仅下行、双向和 auto 四组行为对齐固定官方实现 | 代码及定向验证完成 |
| 2 | 普通直连将已按路由/网卡/mark 选出的 UDP socket 原生交给 Quinn | Client connector、HY2 建连 | 对照通用适配器提升吞吐并降低 CPU；覆盖切网、保护、代理链、混淆和平台回退 | Linux 回环 A/B 显著改善上传和 CPU；组合兼容与 remote-host 远端待补 |
| 2a | Linux 直连 HY2 在未显式设值时，q2+ 自动请求 1 MiB UDP 接收缓冲 | Client connector、HY2 建连 | ABBA 核对 socket 实际值和内容；评估 API/全双工及真实线路边界 | Q2 loopback ABBA 合计 +24.8%、API p99 −40.5%；单向下载 +19.0%、上传 −1.5%。全双工中上传份额下降，Q1 默认不变；remote-host/WAN 复核待做。见[Q2 缓冲报告](bench/minimal_transport_clients/RESULTS_HY2_Q2_AUTO_RCVBUF_2026-12-10.md) |
| 2c | 以 Quinn `read_chunks` + vectored write 降低 HY2 下载接收拷贝成本 | Client HY2 stream、TrackedStream relay | 固定连接池和并发，比较有效吞吐、CPU/GiB、内存、丢包与 API 尾延迟；保持计量、半关闭和超时行为 | batch512 产品路径在本机 Chimera Server 4/8/16 流下行提高 11%–65%、总吞吐提高 2%–13%，API p99 增 2–8 ms。2026-12-11 Q1/16 流部分清理 A/B 总吞吐 +1.49%、Client CPU/GiB −4.2%；Q4 总吞吐 +2.34%、Client CPU/GiB −4.1%；Q2 总吞吐 −0.58%、Client CPU/GiB −2.4%、API p99 +4.6%。三个池 CPU/GiB 均下降，但 Q2/Q4 上传回落。保留为局部优化，不外推 WAN；详见[批次结果](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_BATCH_SIZE_2026-12-10.md)、[槽位清理 A/B](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_PARTIAL_CLEAR_2026-12-11.md)与[跨服务端结果](bench/minimal_transport_clients/RESULTS_HY2_QPOOL_API_FULL_DUPLEX_CROSS_SERVER_2026-12-10.md) |
| 3 | HY2 连接、认证、驱动、取消及路径代际收敛为单个会话所有者 | Client HY2 lifecycle | 并发冷启动只产生必要握手；切网后旧槽不能复用；取消、重连及 UDP 亲和性通过 | 待执行 |
| 4 | 在现有可配置 K=1–8 固定 QUIC 会话池上验证并发扩池策略 | Client HY2 pool | 保留低并发资源开销；多流接近 q4/q8 吞吐；API p95/p99、RSS、切网和失败恢复达标 | q1/q2/q4 本机阶梯覆盖 1–512 流、90 格全通过；历史池矩阵采用旧 batch8 owned 路径。q2 相对 q1 在 2–256 流下载 +54.7%–103.3%、上传 +80.0%–91.4%，API p95 多数持平或更低；q4 进一步提高吞吐但 4–32 流 API p95 增 50%–85%。512 流下载偏重组中 q8 比 q4 仅多 1.44% 下载，API p95/p99 增 35.8%/26.1%，Client HWM 约 2.07 倍。当前候选 relay 使用 batch512；默认池仍为 q1。先以 remote-host/WAN 复核 q2/q4，详见[并发阶梯与池对照](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNKS_2026-12-09.md)、[当前路径 A/B](bench/minimal_transport_clients/RESULTS_HY2_QPOOL_API_FULL_DUPLEX_CROSS_SERVER_2026-12-10.md)与[批次结果](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_BATCH_SIZE_2026-12-10.md) |
| 5a | 服务端 HY2 relay copy buffer 按方向设置：QUIC→TCP 128 KiB、TCP→QUIC 32 KiB | Server H3RawStream ↔ TCP relay | 反向顺序 ABBA 比较上传/下载、CPU、API p95/p99、正确性与并发内存 | 64 路 API 混合负载改善尾延迟；256 路上传 +22.4%，内存增量符合估算；512 路吞吐不确定；remote-host/WAN、1000 路与长时内存待测 |
| 5b | 定位服务端单会话发送驱动的等待来源并优化主要等待阶段 | Quinn 驱动/发送路径 | 等应用、流控、拥塞窗口、加密和 socket 的分项时间；队列/批处理 A/B 达到吞吐目标且尾延迟、丢包和内存不过线 | 待归因 |
| 5c | 验证 Linux QUIC UDP GSO/GRO 默认路径的吞吐贡献 | Server Quinn/`quinn-udp` socket 路径 | 分别开关 GSO/GRO，核对完整交付、上传/下载、CPU 与内存；本机后在 remote-host/WAN 复核 | 本机 ABBA 显示两者对各自主要方向有显著贡献；源码默认已启用，无需重复加开关；WAN 待测 |
| 6 | REALITY/Vision、WS 与 XHTTP/H2/H3 的跨客户端对照及混合负载验收 | 各传输 owner | 固定协商与请求参数；先完成 Xray 互通，再提交性能比较；记录 API p95/p99 和完成率 | 部分回环数据，互通矩阵待补 |
| 7 | 真实 remote-host 线路复核最终候选并交付结果表 | Client + Server | 直连与 CDN 分组；源站在出口侧；通过内容校验；公开逐轮摘要、版本、环境和不确定性 | 待执行 |

## 本轮执行记录

**阶段 1a，风险 L2。**

- 目标：Brutal 的同步丢包回调不再从 Quinn 连接驱动持锁区间内反向读取同一连接统计；拥塞补偿仍依据实际 ACK 与丢失数据字节。
- 非目标：本轮不修改带宽配置解析、UDP socket 适配器、QUIC 会话池或服务端转发。
- 边界与所有者：`clash-lib/src/proxy/hysteria2/congestion.rs` 的 `Brutal` 状态和回调。
- 实际验证：`cargo fmt --all`、`cargo fmt --all -- --check` 通过；`cargo test -p clash-lib --all-features --lib proxy::hysteria2::congestion::tests` 通过，6 个测试。普通 feature 组合下测试模块未编译入目标，因此使用 all-features 明确覆盖 HY2。受控丢包实际连接验证尚未运行，不能宣称运行期死锁已实测排除。此任务不启动系统路由/TUN 测试。
- 回退：恢复 `Brutal` 回调和字段，默认 BBR 路径不受本项影响。
- 外部基线：Chimera Client `redacted-client-snapshot-1312`；参考 Hysteria 源码提交 `c2b181e0`。本项仅改变内部 Brutal 采样方式，不改变线协议。


**阶段 1b，风险 L2。**

- 独立保存上行和下行配置，单方向限速不再因 zip() 被丢弃；认证请求按下行限速生成 Hysteria-CC-RX。
- 依据固定的 Hysteria 客户端参考规则，服务端选择 auto 时保留客户端配置的拥塞控制；固定速率时采用服务端接收速率与客户端发送上限中的较小值，缺省/零值按官方行为处理。
- 实际验证：cargo fmt --all -- --check、cargo clippy -p clash-lib --all-targets --all-features -- -D warnings 通过；cargo test -p clash-lib --all-features --lib hysteria_ 9 个通过，配置转换用例 cargo test -p clash-lib --all-features --lib convert_hysteria2_config 1 个通过。未运行真实网络 Brutal/auto 组合。
- 本轮未改变协议字段格式或带宽输入单位，仍使用现有配置解析后得到的数值。


**阶段 2，风险 L2。状态：Linux 回环性能验收通过；完整兼容验收未完成。**

- 目标：普通直连 HY2 复用现有网络路径选择和 UDP socket 创建，再把同一 socket 交给 Quinn，跳过通用 Stream/Sink 数据报适配器。
- 非目标：不改 QUIC 拥塞控制、流控窗口、会话池、HY2 wire/auth、服务端转发和其他客户端协议。
- 边界：proxy_connector 定义 Quinn socket opt-in 与路径健康观测；direct connector 共用原 UDP socket 选择逻辑；HY2 只在 connector opt-in 时走原生 socket。其他 connector 保留旧适配器，端口跳跃继续走 UdpHop。
- 兼容性：保留 source/interface/SO_MARK、路径代际检查和路径健康证明；Tokio UDP socket 转成 std socket 后交给 Quinn TokioRuntime。Salamander 仍包装最终 socket。撤销本阶段提交可恢复旧路径。

**实测条件与版本**

- 客户端基线为 Chimera Client redacted-client-snapshot-1180，版本 clash-rs 0.29.1；候选从同一提交构建。基线和候选 release 二进制 SHA-256 分别为 0f9d21fe6f60a4d37870be55f1335703e844f3bc33cffd97d9cf88ddad4b9c63 和 e22629c21248c49ccc774d8571048d3217f483229a5afa036a44a4f9837d9496。
- 服务端来自本机 Chimera Server 提交 redacted-server-snapshot-0424，版本 chimera-server 26.10.26。该 Server 本机 master 比当时的 origin/master redacted-server-snapshot-0384 超前 13 个提交，不代表远端 master 的服务端版本。
- 对照测试使用同一主机、相同固定 CPU 亲和性和一致的性能调节状态；具体硬件型号、系统版本与 CPU 编号省略。客户端和服务端均为 release 构建，10 对测试交替先后顺序。
- 服务端 Hysteria2 配置声明 10000 mbps 上下行；每个客户端进程先预热 16 MiB，再以一个 SOCKS TCP 流上传 512 MiB、下载 512 MiB。源站和代理服务端均在同机 loopback，不使用 Docker。
- 客户端 mode 使用 rule，规则为 MATCH,hy2。错误认证预热会断流；debug 记录确认正式连接选中 hy2、ALPN=h3、服务端认证成功。服务端 Xray 兼容策略默认拒绝 Hysteria2 访问私网目标，测试 Freedom 仅显式允许 127.0.0.0/8。20/20 轮均通过上传内容检查和下载 SHA-256 校验，成功率 100%。
- 逐轮 JSONL 结果：bench/results/hy2-native-udp-loopback-2026-11-21.jsonl。早期 mode=global 的初测允许错误认证仍完成传输，说明请求绕过了代理；该批数据全部排除。改为 mode=rule 并通过错误认证负向检查后才开始正式测量。

**正式结果**（吞吐为十进制 Mbps；CPU 秒/GiB 按上下行合计 1 GiB 数据计算）

| 指标 | 旧适配器中位数（范围） | 原生 socket 中位数（范围） | 配对中位变化 |
|---|---:|---:|---:|
| 客户端上传 | 1004.5（701.9–1027.3） | 3228.2（2651.4–3413.7） | +227.9%（+159.6%–+358.2%） |
| 客户端下载 | 2924.4（962.7–3086.3） | 3137.6（2691.4–3224.3） | +6.4%（−7.4%–+214.0%） |
| 客户端 CPU | 7.49 秒/GiB（7.35–8.83） | 2.51 秒/GiB（2.37–2.78） | −67.8%（−71.4%–−62.3%） |
| 服务端 CPU | 3.97 秒/轮（3.87–5.27） | 2.09 秒/轮（2.01–2.44） | −46.9%（−60.4%–−39.2%） |

下载配对差值范围较宽，有一轮基线低值（旧适配器 962.7 Mbps、原生 socket 3022.5 Mbps）；不据此单独宣称下载大幅提升。回环单流的可靠结论是上传中位数约提升至 3.21 倍，客户端 CPU/GiB 约下降 68%；下载中位数约提升 7%，但收益较小且轮间离散。

| 配对轮次 | 旧适配器上传 | 原生 socket 上传 | 旧适配器下载 | 原生 socket 下载 | 客户端 CPU 秒/GiB：旧→新 |
|---:|---:|---:|---:|---:|---:|
| 1 | 1027 | 3414 | 3086 | 3217 | 7.36 → 2.37 |
| 2 | 1000 | 3363 | 2967 | 3205 | 7.46 → 2.39 |
| 3 | 1021 | 2651 | 2803 | 2929 | 7.37 → 2.78 |
| 4 | 1016 | 3048 | 2443 | 3033 | 7.67 → 2.67 |
| 5 | 702 | 3216 | 1084 | 3124 | 8.83 → 2.52 |
| 6 | 1008 | 3359 | 3010 | 3181 | 7.52 → 2.40 |
| 7 | 965 | 3301 | 3076 | 3224 | 7.45 → 2.41 |
| 8 | 1002 | 3240 | 963 | 3023 | 8.60 → 2.51 |
| 9 | 1007 | 3144 | 2942 | 3151 | 7.35 → 2.53 |
| 10 | 970 | 2971 | 2907 | 2691 | 7.53 → 2.76 |

**验证与剩余范围**

- 通过：cargo fmt --all -- --check；cargo test -p clash-lib --features hysteria --lib proxy::utils::proxy_connector::direct_connector::tests:: -- --test-threads=1（34 passed）；cargo clippy -p clash-lib --all-targets --features hysteria -- -D warnings；cargo check -p clash-lib --features hysteria --lib；基线/候选客户端 release 构建；Server release 构建；10 对双向校验。
- 未通过或未执行：all-features native_quinn 测试构建受缺失 clash-dashboard/dist 阻断；no-default-features hysteria 检查触发仓库已有 dead-code warnings。未运行 Windows/macOS、remote-host/WAN、延迟/丢包、TUN 切换、显式网卡/mark、代理链、Salamander、端口跳跃或 HY2 UDP 应用负载。
- 实际构建与测量命令：

      cargo build --release -p clash-rs --no-default-features --features standard,aws-lc-rs
      cargo build --release --bin chimera_server_app
      CHIMERA_SERVER_ROOT=/path/to/Chimera_Server
      本机 runner 及其 base/native/output 临时目录已省略；runner 使用本机临时配置，未随计划入库。
- 已尝试但未通过的命令：

      cargo test -p clash-lib --all-features --lib native_quinn
      cargo check -p clash-lib --no-default-features --features hysteria --lib

  第一条缺少内嵌 Dashboard 构建产物；第二条被现有 DNS/TLS dead-code warnings 阻断。本次标准 hysteria feature 下的定向编译、测试和 Clippy 均通过。
- 独立 L2 Reviewer 检查实际 diff 和测量设置，未发现阻塞性 correctness 问题，建议推送至 codex/hy2-native-udp 供维护者审查。Reviewer 结论不等于维护者批准，也不授权并入 master。
- 下一步继续验证新 socket 下的多网卡/mark、切网、混淆与端口跳跃，再用 remote-host 线路复测。阶段 2 的组合兼容和远端结果补齐前，不标记为完全完成；随后进入阶段 3 的会话所有者、取消与重连问题。

**阶段 2a，风险 L2。2026-11-30 本机结果**

- 目标：只针对 Linux、`DirectConnector`、未使用端口跳跃且 `quic-connections >= 4` 的 HY2 socket，在用户未设置 `udp-recv-buffer-size` 时请求 1 MiB；显式值仍优先，q1–q3、端口跳跃和其他 connector 不自动应用。
- 结果：单向下行 ABBA 中，Client q4、8 条 TCP/TLS 流、每流每轮上传 1 MiB/下载 64 MiB，旧版为 10.377 Gbit/s、候选 13.783 Gbit/s（+32.8%）；Client UDP socket drops 从 561,743 降至 163,657（−70.9%）。随后在固定 32 KiB Server 上完成 Client 修改前→候选→候选→修改前全双工/API ABBA：每流上下行各 64 MiB、单格 15 秒、API 40 请求/秒。旧版/候选下行 10.732/14.045 Gbit/s（+30.9%），上行 13.816/13.885 Gbit/s（+0.50%）；socket drops 314,922/91,990（−70.8%）。API p95/p99 22.694/30.036 ms → 19.509/29.104 ms。逐格数据、配置实际读回值和二进制身份见[HY2 接收缓冲结果](bench/minimal_transport_clients/RESULTS_HY2_RCVBUF_2026-11-28.md)。
- 正确性：修改前后 direct-core Client 均完成 1 MiB 上下行 TLS `--full-verify` smoke。候选实际请求 1 MiB，Linux `ss -m` 读回 `rb=2,097,152` bytes；旧版使用系统默认 `rb=212,992` bytes。Server 与本机 TLS target 的源码/二进制固定，测试凭据与证书仅保存在临时目录。
- 边界：单向与全双工结果都是 loopback，不代表本机物理 NIC 或 WAN。全双工 API 组中所有请求成功；Client/Server CPU 秒随交付量增加，但按实际交付 GiB 归一后分别下降约 5.4%/10.1%。尚未跑 q1–q3、Windows/macOS、端口跳跃、代理链、低内存压力或 remote-host；下一步用相同二进制和业务负载做远端复核。
- 更新后的复核：同样的 q4 全双工/API ABBA 分别连接新 Chimera Server cap16 与官方 Hysteria Server。两边自动缓冲都把 Client socket drops 大幅降到 0/97，但下载均值变化为 −0.60%/−1.11%，CPU/GiB 点估计约增加 1.2%–1.3%，API p95 没有一致改善。故该设置当前定位为丢包缓解候选，不能称为更新后 Server 上的吞吐优化；详细数据见[HY2 接收缓冲结果](bench/minimal_transport_clients/RESULTS_HY2_RCVBUF_2026-11-28.md)。本候选分支会对符合条件的连接自动请求该值；remote-host/WAN goodput、低内存压力和多实例总内存影响均未验证。合入前应据这些结果决定保留自动默认还是退回显式配置，不把本地回环的 socket drop 下降等同于端到端吞吐收益。
- 回退：删除 `DirectConnector` 的 HY2 缓冲建议并保留已有 opt-in 配置，即可恢复原 socket 默认；不改系统 `sysctl`。

**阶段 2b，风险 L2。2026-11-30 Ring/AWS-LC 本机混合负载复核**

- 目标：确认 HY2 当前 TLS crypto provider 是否形成可测吞吐或 CPU 瓶颈，再决定是否增加 HY2 专用 provider 选择。
- 方法：相同 Client 源码和 q4 配置，构建 Ring 与 AWS-LC direct-core release；固定 Chimera Server cap16、全双工 8 路、每流上下行各 64 MiB、HTTPS API 探针，完成 ABBA 与反向 BAAB，各 backend 四格，内容全校验。
- 结果：Ring 下载均值 +1.71%，上传 −2.36%；Client CPU/GiB −5.3%，Client+Server CPU/GiB −3.3%；API p95 点估计 3.48→2.46 ms，p99 中位数都为 40.88 ms。吞吐差小于格内 CV，上传方向反向，p99 样本有离散值；不据此改全局 crypto 默认值。逐格结果和二进制哈希见[HY2 接收缓冲结果](bench/minimal_transport_clients/RESULTS_HY2_RCVBUF_2026-11-28.md)。
- 决策：暂不改 provider 默认；如果继续追这 3% CPU/GiB 点估计，先验证能否只为 HY2/Quinn TLS 显式指定 Ring，再覆盖 REALITY、XHTTP、Dashboard 和默认 TLS feature 组合。该改动属于 L2，需独立审查与协议回归。

**阶段 5a，风险 L2。2026-11-30 服务端本机回环结果**

- 目标：比较 HY2 H3↔TCP relay copy buffer。最终候选只把 QUIC→TCP（客户端上传）从 32 KiB 增到 128 KiB；TCP→QUIC（客户端下载）保持 32 KiB。不改 wire、拥塞控制、路由、计量或连接生命周期。
- 主复核为 64 条并发 SOCKS TCP/TLS 流，每流上下行各 64 MiB，每格 15 秒；同时有 4 条持久 API 会话、每条 10 请求/秒。完成两组反向顺序 ABBA；首组 A=32/32、B=128/32 KiB，反向复测 B=32/32、A=128/32 KiB。每个变体 4 格，每格 3 个速率样本。每格先完成双向 1 MiB full-verify smoke。
- 测试为本机 loopback，各进程使用相同 CPU 亲和性。32/32 KiB Server binary SHA-256 为 7f2ccae65966cca7c2daf64d5183ad555dbc3a166b1467782364aec0904db6f3；128/32 KiB 候选为 99088f02a75272e3d92d459e95de8cca247ce24844cc5a6abec27ef0af59ce82。Client、generator、payload target SHA-256 分别为 d5b0b9f9a9d97c268efcef7a56b2184fe067e526f32065dc0727b6cf4e6d3c35、7989d7f5302cfef4ab954474025839b4bfabfcb1d1c53fd323ffc7b50d1b6e5f 和 dfeab347492d4c7db84bb97397e6cb251a9072892c83dec56a100fce21a265d8。
- 吞吐为 12 个速率样本的算术平均；API p95/p99 是每格分位数的平均。逐格 CV 上传 1.70%–4.64%，下载 0.77%–3.56%。

| 指标 | 32/32 KiB | 候选 128/32 KiB | 变化 |
|---|---:|---:|---:|
| 客户端上传有效吞吐 | 12.886 Gbit/s | 13.105 Gbit/s | +1.70% |
| 客户端下载有效吞吐 | 10.768 Gbit/s | 10.747 Gbit/s | −0.19% |
| Server CPU / 15 秒 | 42.380 s | 41.498 s | −2.08% |
| API p95 / p99 | 82.885 / 154.789 ms | 67.928 / 136.770 ms | −18.05% / −11.64% |
| Server VmHWM | 140,293 KiB | 142,126 KiB | +1.31%（约 +1.8 MiB） |
| API 请求 / 错误 | 2,736 / 0 | 2,749 / 0 | 无错误 |

- 128/128 KiB 在 64 路单组筛查中，上传约 −0.10%、下载 −2.98%，API p95/p99 增加约 9.4%/18.4%，VmHWM 多约 18.4 MiB；不保留为默认候选。最终 128/32 KiB 理论上每条活跃 relay 多约 96 KiB 缓冲，1000 路约多 93.75 MiB；更多并发和长测 RSS 未覆盖。
- owned-buffer 原型均撤回：逐 chunk 直接写目标 socket 使上传吞吐下降约 47%；poll-gather + vectored-write 约变化 +0.18%。目前没有 profile 证据证明 Bytes→ReadBuf 拷贝是主要热点。
- 验证：最终 128/32 KiB 源码已通过 cargo test --locked -p chimera_server_lib --features hysteria --lib hysteria2::connection -- --test-threads=1（69 passed）、cargo clippy --locked -p chimera_server_lib --all-targets --features hysteria -- -D warnings、cargo fmt --all -- --check 和 git diff --check；独立 L2 review 为 PASS，无代码阻断项，并复核了本节 64 路逐轮数据。Client HY2 定向测试 24 passed，Client fmt 与 diff 检查通过。长时内存和 remote-host 仍待完成；本轮 review 未重新计算 128/128、32→64 与撤回原型的历史记录。
- 回退：把 QUIC→TCP 与 TCP→QUIC 的 copy buffer 都恢复为 32 KiB。

**阶段 5c，风险 L2。2026-11-30 Linux loopback 开关对照**

- GSO ABBA 固定 Server 128/32 KiB relay buffer、Client、源站和发生器；64 路全双工、每流上下行各 64 MiB、每格至少 15 秒，顺序开→关→关→开，四格都通过双向 1 MiB 内容校验。GSO 开启上传/下载中位数为 13.092/10.728 Gbit/s，关闭为 12.765/4.777 Gbit/s；关闭 GSO 后下载低 55.5%，上传低 2.5%。独立 Quinn 计数诊断中，开启的 `tx_packets/tx_ios` 中位数 6.326，关闭为 1.000。
- GRO ABBA 使用隔离的 `quinn-udp 0.5.14` 副本，只跳过 Server 活动 UDP socket 的 `UDP_GRO` 设置；其它条件、全双工负载、轮换顺序和内容校验相同。GRO 开启上传/下载中位数为 12.996/10.804 Gbit/s，关闭为 6.237/10.585 Gbit/s；关闭 GRO 后上传低 52.0%，下载低 2.0%。`udp_rx.ios` 是连接层解码包计数，不能证明内核 GRO；结论只取自该单变量开关 ABBA。
- 这些 loopback 结果说明 Linux Server 的 GSO/GRO 默认路径已经在关键方向带来明显吞吐收益，因此没有给生产代码增加冗余开关或改默认值。所有开关版均为临时隔离构建，不进入产品源码；GSO/GRO 收益是否能在 remote-host/WAN 重现仍待验证。

**阶段 2c，风险 L2。2026-12-09 Linux loopback owned-chunks 诊断**

- 目标：根据 Client 下载方向 profile 中 Quinn 接收拷贝的采样热点，判断把 `RecvStream::read_chunks` 返回的 owned `Bytes` 直接 vectored-write 到本地 TCP，是否值得尝试进入产品 relay。
- 实现只增加 benchmark feature API 和 `raw-concrete-chunks` 诊断模式；默认产品 relay、HY2 拥塞控制、服务端和其他传输均未改变。独立 Reviewer 对最终代码 diff 给出 `APPROVE_WITH_EVIDENCE`；审查发现的 HY2 专用导入 feature gate 与 Bytes 尾槽保留问题已修复。错误注入/取消路径未专门测试。
- 两种模式均通过 512 路 × 1 MiB 的完整内容 smoke。正式测量每格 512 条并发流、所选方向合计 8 GiB，5 次/模式，交错顺序 ABBA、BAAB、AB；4 条 API keepalive worker 各 10 请求/秒。正式吞吐轮的内容校验不是完整哈希校验，因此结果只与单独的 full-verify smoke 配套解读。
- Client 二进制 SHA-256 `f47e7978313bc40acccb25e71bbaf561ffa1554ec36d46445318b7d64009623b`，基于 Client `redacted-client-snapshot-0251` 加本地 benchmark-only diff；Server 是 `redacted-server-snapshot-0670`，二进制 SHA-256 `b430f547746f072446308b4da73390d0a957c7e9395079d810b3ef3dc7560059`。Linux loopback、8 个逻辑 CPU 亲和、HY2 TLS/H3、q4、512 流、64 KiB 上传缓冲、请求 1 MiB UDP 接收缓冲；`ss` 读到 Client/Server socket 接收缓冲分别为 2 MiB / 8 MiB。未开 profiler。

| 测量方向 | `raw-concrete` 中位数 | `raw-concrete-chunks` 中位数 | 差异 | CV（基线 / 候选） | CPU 秒/GiB（Client / Server，基线→候选） | API p95/p99 中位数（基线→候选） |
|---|---:|---:|---:|---:|---:|---:|
| 下载 | 9.485 Gbit/s | 9.926 Gbit/s | +4.66% | 1.85% / 1.38% | 2.053/2.215 → 2.059/2.165 | 281.6/483.9 → 291.8/560.1 ms |
| 上传 | 10.597 Gbit/s | 10.967 Gbit/s | +3.48% | 4.29% / 4.54% | 2.264/1.661 → 2.266/1.701 | 487.9/777.9 → 464.4/862.0 ms |

- 每种模式每个方向均完成 2,560 条连接、API 错误为 0。下载客户端 HWM 中位数 267.3→195.4 MiB，Client UDP drops 61,142→58,461；上传 Server HWM 201.2→200.5 MiB，Server UDP drops 3,168→3,864。所有这些都是 5 轮中位数。
- 下载各交错分段的中位数提升约 +5.7% 至 +6.5%，支持“隔离下载数据路径存在可复现收益”；但 API p95/p99 点估计分别升高约 3.6%/15.7%，且 CPU/GiB 基本不变。上传差异小于轮间波动，三个分段的差值方向不一致，不能认定为收益。
- **决策：不把该路径直接并入产品 relay。** 两个诊断模式都在 `ChainedStreamWrapper` / `TrackedStream` 之前分流；它们没有验证产品流量统计、`TrafficProof`、close notification、方向 idle timeout、HTTP CONNECT `FlushOnly` 或完整 relay 取消语义。下一步先为产品 relay 设计能保留这些契约的 HY2 owned-chunk 能力，再用同一混合负载做产品路径 A/B；如成本或 API 尾延迟退化明显则放弃该方案。此结果不代表 remote-host/WAN、其他 Client 或真实应用提升。

### 2026-12-10 后续：产品路径批次大小复核

上述“不并入产品 relay”的决定对应 batch8 及 raw concrete 诊断，不代表所有 owned-chunk 批次。后续实现保留 `TrackedStream` 的计量、close notification、半关闭和 idle timeout，通过生产 selector 比较 batch512 与强制 buffered 路径；本机 Chimera Server 的 4 流产品选路、以及 8/16 流同一 copy kernel 对照中，总吞吐分别提高 12.9%/3.6%/1.7%，API p99 增约 7.6/2.2/6.2 ms。4 流有一格上传离群，8/16 流结果更稳定。当前判断是 batch512 的本机候选值得继续验证，公平性/长时和 remote-host/WAN 尚未完成；详细条件与 CPU/HWM 见[批次报告](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_BATCH_SIZE_2026-12-10.md)。

**阶段 2d，风险 L2。2026-12-10 HY2 Q2 高并发 profile**

- 目标：用生产 HY2 Handler 比较 Q1/Q2 在低、中、高并发下载及 API 混合负载中的本机吞吐与尾延迟，给出是否改变全局默认的证据。
- 结果：Linux loopback、Server BBR、相同缓冲配置下，1/8/64/512 流 Q1/Q2 下载中位数分别为 5.787/5.417、6.486/9.613、5.581/8.318、1.696/6.317 Gbit/s。单流 Q2 低 6.4%，8/64/512 流分别高 48.2%/49.0%/272.4%。64/512 流下 API 40 req/s 混合负载的 Q1/Q2 p99 为 61.6/47.4 和 639/256 ms，均无 API 错误。详细逐样本、CPU、VmHWM、socket 与命令见 [Q1/Q2 默认池结果](bench/minimal_transport_clients/RESULTS_HY2_QPOOL_DEFAULT_2026-12-10.md)。
- 决策：未配置时仍默认 Q1；高并发且服务端允许多会话时显式设置 Q2。连接池要求所有成员认证成功，第二条被拒会使整个池失败；没有服务端兼容证据前不对旧 YAML 全局启用 Q2。该性能差异只由 Linux loopback 证据支持；remote-host/WAN、长 RTT/丢包、公平性、非 Linux 与低内存设备仍待测。
- 完成交叉验证：生产 Handler/core × Chimera/官方 Server 的 Q1/Q2 下载负载、API 40 req/s、聚合全双工矩阵均完成；Q2 在所有配对的吞吐都提升。官方 Server 的拥塞参数未对齐 Chimera BBR，结果只用于同 Server 内趋势比较；不据绝对吞吐给两端实现排位。详见[Q1/Q2 跨服务端结果](bench/minimal_transport_clients/RESULTS_HY2_QPOOL_CROSS_SERVER_2026-12-10.md)与[API/全双工结果](bench/minimal_transport_clients/RESULTS_HY2_QPOOL_API_FULL_DUPLEX_CROSS_SERVER_2026-12-10.md)。
- batch512 产品 relay 以签名提交 `redacted-client-snapshot-0648` 合入并推送；之前的本机 4/8/16 总流结果分别显示总吞吐 +12.9%/+3.6%/+1.7%，API p99 增约 2–8 ms。随后完成 4 流 × 90 秒、4 轮 ABBA 的 API+全双工复核：owned 512 相对 buffered 的配对中位变化为上传 −19.4%、下载 +36.4%、总吞吐 +0.2%，API p95/p99 增 50.9%/40.3%，Server VmHWM 中位数高约 9.4%。结果显示该路径偏向下载，未提升双向总吞吐，也有交互尾延迟代价。
- 试过 256 KiB 写入预算的长测和 64 KiB 写入预算的 10 秒筛选。256 KiB 没有改善 API 尾延迟；64 KiB 筛选总吞吐 +10.4%、API p95/p99 仍增 43.2%/41.7%，未进入长测。两个预算版本均未保留，生产路径回到无预算的 512 实现。所有请求无 API 错误且内容校验通过；具体数据、二进制哈希及 runner 元数据修正见[批次报告](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_BATCH_SIZE_2026-12-10.md)。
- 已补做按 relay 分开的 profile：Client `Mutex<quinn::connection::State>` 锁竞争样本约从 buffered 的 1.8% 升到 owned512 的 4.6%；AEAD 和 `memmove` 份额基本稳定。源码显示 `RecvStream::poll_read_generic` 在该连接锁内执行 `read_chunks` 读取闭包，而 owned512 每次提供 512 个 chunk 槽。随后 4 流 × 90 秒的 batch128/512 ABBA 发现 batch128 总吞吐配对中位低 2.4%，API p99 仅低约 0.8 ms，方向上上传更高、下载更低，未达到保留门槛。完整 profile、调用链和批次结果见[CPU profile 报告](bench/minimal_transport_clients/RESULTS_HY2_CPU_PROFILE_2026-12-10.md)与[128/512 长测](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_BATCH_128_VS_512_2026-12-10.md)。
- 已完成最新 Client `redacted-client-snapshot-1712` + Server `redacted-server-snapshot-1329` 的 Q2/Q4 本机矩阵：4/16 条业务流均做 4 组配对、每格 90 秒；Q4 合计吞吐分别提高 +24.7%/+25.9%，但 API p99 高约 48%/51%，16 流 Server VmHWM 最大增加至 322.3 MiB。60 秒 P10 补测提示 Q4 在 16 流时的上传慢速端可能更不均（P10/P50 0.873 对 Q2 的 0.957），每池只有两格，尚不构成饥饿证据。保持 Q1 默认、Q2 为常规并发选项、Q4 为高吞吐但资源更贵的选项；未改变转发代码。完整条件、逐格汇总、低速尾部和限制见[最新 Q2/Q4 矩阵](bench/minimal_transport_clients/RESULTS_HY2_QPOOL_Q2_Q4_LATEST_2026-12-10.md)。
- 该项已于 2026-12-11 完成：最新 Client 候选在 Q4/Q8、256 流纯下载下做 ABBA+BAAB 对照，并分别采样 Client 与 Server。Q8 吞吐中位数比 Q4 高 2.60%（配对中位 +2.91%），但 Client/Server CPU 每交付 GiB 分别增加 6.5%/15.3%，Client VmHWM 最大增加约 348 MiB；因此保留 Q4 资源档，Q8 只作为高并发吞吐档，不改变默认。两端热点可见 AEAD 与 `memmove`，但 Server profile 没有可用的 `memmove` 调用者，当前证据不足以修改 Server 复制/QUIC 实现。逐格数据、二进制哈希和 profile 限制见[Q4/Q8 与分端 profile 结果](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_PARTIAL_CLEAR_2026-12-11.md)；Server 侧详细采样记录在 Chimera_Server 仓库的 `bench/chimera_perf/results/HY2_SERVER_DOWNLINK_PROFILE_2026-12-11.md`。

**阶段 2e，风险 L0。2026-12-10 HY2 本机 CPU profile**

- 目标与边界：用相同产品 Handler、Client、Chimera Server/BBR、Q2、4 条业务流和 40 req/s API，在 Linux loopback 下观察两端 CPU 符号分布；仅做诊断和记录，不改运行代码。
- 条件：Client `redacted-client-snapshot-0648`；profile Client 使用 release 优化并保留调试符号；Server 源码 `redacted-server-snapshot-1409`，二进制 SHA-256 `ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466`；Client profile binary SHA-256 `33dc6bb104b76455e7d8cecc34725efeb4a0fbff7b0bee8e6779e145865fd263`。Linux kernel version omitted、perf 7.3.8、CPU affinity 0–7。采样使用 `cycles:u`、49 Hz、DWARF call graph、继承子进程并记录 build ID；8 个 ABBA 单元（两种 relay 各 4 个），约 12,486 个样本，丢样为 0。8 格均完成全内容校验，API 错误为 0。
- 可解析符号约占每进程样本的 70.4%；其余约 29.6% 未解析或低于报告阈值。Client 可见热点为 AES-GCM 汇编路径约 18.0%、`memmove` 约 12.2%、AWS-LC AES encrypt 约 3.2%、GCM multiply 约 2.1%、Quinn `populate_packet` / `poll_transmit` 各约 2.0%。Server 可见热点为 `memmove` 约 12.3%、Ring AES-GCM decrypt/encrypt 约 9.3%/6.3%、Quinn `populate_packet` 约 3.2%、QUIC payload/assembler/transmit/lock 各约 1.4%–1.7%。以上是符号化采样占比的近似值，不是完整 CPU 时间剖面。
- 判读与限制：可见数据面成本主要落在硬件加速 AEAD 和内存复制；QUIC 构包与发送路径可见但占比低。该采样把 buffered 与 owned512 两种 relay 混在同一 ABBA 采样集合中，没有按模式或方向分层，因此不能判断 owned512 对某一函数的增减，也不能仅凭 `memmove` 热点认定应用层拷贝值得改。profile binary 的采样用于定位，不用于对外吞吐排名。
- 下一步：保留线上代码不变，按 relay 模式和传输方向拆分 profile，并对每个模式关联吞吐、CPU 秒/GiB、API p95/p99 与调度等待；再决定是否值得测试更小 owned 批次或 QUIC/relay 数据路径改动。remote-host/WAN 仍待本机候选定型后复核。

### 2026-12-10 后续：Q2 自动接收缓冲优化

此前的 Q2/Q4 吞吐与资源矩阵已整理于[Q2/Q4 池数对照](bench/minimal_transport_clients/RESULTS_HY2_QPOOL_Q2_Q4_2026-12-10.md)，但每流公平性和 connection-state 锁样本仍待完成；本轮只隔离并验证 Q2 的接收缓冲阈值，不把它算作池数对照的闭环。Linux `DirectConnector` 的自动 1 MiB 建议由 Q4 降至 Q2，Q1 默认与显式设置优先级保持不变。生产 Handler 的 16 流全双工/API 90 秒 ABBA 中，Q2 合计有效吞吐提高 24.8%，API p99 降低 40.5%；单向 8 流复核显示纯下载提高 19.0%、纯上传变化 −1.5%。全双工中上传份额下降 33.5%，应作为方向公平性限制一并保留；Client 峰值 VmHWM 增约 8 MiB。

**当前结论与下一步：** 本机结果支持 Linux Q2+ 使用自动缓冲，但尚未证明公网收益或低内存设备安全。Q1 仍是缺省值，用户显式 `udp-recv-buffer-size` 优先。已用 Q2/Q4 相同缓冲配置完成 4/16 流对照，接下来先分池采 CPU 并补足 16 流慢速端样本，再决定是否优化转发源码；之后用相同 Client/Server/协议配置在 remote-host/WAN 测吞吐、API p95/p99、双向公平性和资源。完整逐格数据与边界见[Q2 自动接收缓冲结果](bench/minimal_transport_clients/RESULTS_HY2_Q2_AUTO_RCVBUF_2026-12-10.md)和[最新 Q2/Q4 矩阵](bench/minimal_transport_clients/RESULTS_HY2_QPOOL_Q2_Q4_LATEST_2026-12-10.md)。

### 2026-12-11 后续：减少 owned-chunk 读取前的槽位清理

- **目标与非目标：** 只将 Client `OwnedChunkCopyBuffer` 每次读取前的全数组清理改为清理上一批实际使用的槽位；不改协议、QUIC 会话池、服务端、默认连接数或网络配置。风险 L2。
- **验证：** `cargo test --locked -p clash-lib --features hysteria owned_chunk_copy_handles_partial_vectored_writes_and_releases_batches`（1 passed）；`cargo fmt --all -- --check`、`git diff --check` 与 `cargo clippy --locked -p clash-lib --all-targets --features hysteria -- -D warnings` 通过。Linux loopback 固定 Client/Server/协议，Q1/Q2/Q4 各做 16 流、40 req/s API、两轮 A-B-B-A、每格 90 秒；24 格均通过全内容校验且 API 错误为 0。Q2/Q4 接收缓冲读回为请求 1 MiB / 有效 2 MiB；Q1 无显式设置并使用系统默认。
- **结果：** 新候选相较基线合计吞吐中位数 +2.34%，四个配对中位变化 +2.76%；Client CPU/GiB −4.1%，API p95/p99 −13.1%/−9.2%。上传中位 −4.9%，下载 +9.0%，上传 P10/P50 比率略低；故保留为局部优化候选，不宣称各方向都提升。
- **后续：** 独立审查通过，源码来源和 Q2 结果复核无异议。Q1/Q4 合计吞吐分别 +1.49%/+2.34%，Q2 −0.58%；三个池 Client CPU/GiB 都下降约 2.4%–4.2%，Q2 p99 升约 4.6%，Q2/Q4 上传方向和慢速端公平性仍需关注。下一步在保持 Client/Server/协议与流量参数不变的情况下测 remote-host/WAN。未覆盖范围和逐格数据见[槽位清理 A/B 报告](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_PARTIAL_CLEAR_2026-12-11.md)。

### 2026-12-11 后续：Q4/Q8 本机吞吐与 profile

- **目标与边界：** 在已完成 Q1/Q2/Q4 owned-chunk A/B 后，判断把 Client 池从 Q4 提到上限 Q8 能否提高本机 HY2 最大下行吞吐；该轮不改变默认配置，也不涉及 WAN。风险 L0（测量和文档，无运行代码变更）。
- **结果：** Linux loopback、256 路纯下载、每连接 256 MiB、每格 64 GiB，Q4/Q8 各四格，ABBA+BAAB。Q8 中位 11.310 Gbit/s，Q4 11.023 Gbit/s（+2.60%，配对中位 +2.91%）；Q8 的连接 P10/P50 分别高 2.47%/2.13%。代价是 Client/Server CPU/GiB +6.5%/+15.3%，Client VmHWM 最大值 191.2→538.9 MiB。Q8 是高并发的吞吐档，不支持改默认值；API、全双工和慢速端公平性仍未覆盖。
- **分端 profile：** Client 高样本集中于 AWS-LC AES-GCM 路径（19.47%）及 libc `memmove`（15.95%）；Server 集中于 libc `memmove`（29.43%）、Ring AES-GCM update（10.10%）及 Quinn `populate_packet`（6.38%）。两端是独立 99 Hz `cycles:u` profile，不用于吞吐对比。Server 的 perf 数据无可用 `memmove` 应用调用者，不能据此把热点归因到本地 relay 或 Quinn；Server 32→64 KiB TCP→H3 缓冲对照曾使吞吐和 API 尾延迟退化，所以暂不调整缓冲或数据路径。具体条件、SHA 和限制见[结果报告](bench/minimal_transport_clients/RESULTS_HY2_OWNED_CHUNK_PARTIAL_CLEAR_2026-12-11.md)及 Server 仓库的 `bench/chimera_perf/results/HY2_SERVER_DOWNLINK_PROFILE_2026-12-11.md`。
- **下一步：** 继续本机验证：先补齐可以归属 `memmove` 的调用路径，再固定 Q4/Q8 比较 API + 双向业务负载的尾延迟、成功率和 P10/P50。只有本机候选闭环后才进入 remote-host/WAN。

### 2026-12-11 后续：Q1/Q2/Q4/Q8 全双工及服务端交叉验证

- **目标与边界：** 固定 Client/Server/协议与业务负载，完成连接池全双工混合负载矩阵；再固定 Client Q4 对照 Chimera Server 和 Hysteria 官方 v2.14.0。Linux loopback 测试，无代码改动，风险 L0。
- **负载：** Q1/Q2/Q4/Q8 各五个 90 秒样本；8 上传 + 8 下载流同时运行，每流 64 MiB/轮；API 固定 40 req/s，经 SOCKS5 发出。每格先通过 16 流双向完整内容校验；报告中 API 错误均为零。硬件、二进制哈希和全部表格见[本机混合负载报告](bench/minimal_transport_clients/RESULTS_HY2_LOCAL_MIXED_FULL_DUPLEX_2026-12-11.md)。
- **连接池结果：** Q1/Q2/Q4/Q8 合计 goodput 中位数分别 6.844/11.126/13.636/13.602 Gbit/s。Q4 比 Q2 高 25.2%；Q8 比 Q4 低 1.8%，因此 Q8 在全双工业务负载下没有继续增益。Q4 得到最高合计吞吐，但 API p99 54.5 ms；Q2 的 p99 35.7 ms，资源占用更低，属于更均衡档位。没有证据改变产品默认池大小。
- **owned-chunk A/B：** 固定 Q4 的五对样本中候选合计吞吐中位数 13.740、基线 13.558 Gbit/s，组间 +1.34%，配对中位 +1.61%，变化范围 −2.90% 至 +3.08%。API p95/p99 小幅上升，方向吞吐一升一降；保留此前局部优化，但不把该 Q4 结果描述为稳定加速。
- **Server 交叉：** 固定 Client B/Q4，Chimera Server 合计 13.728、官方 v2.14.0 为 10.736 Gbit/s（+27.9%，五对全正），优势主要来自下载。Chimera Server CPU/GiB 低 28.2%，但 API p99 约 3 倍、Server HWM 高约 238 MiB，且上传 P10/P50 更低。双方默认拥塞控制没有证实完全对齐，这一结果仅代表当前配置的端到端 loopback 表现，不能归因为实现本身。
- **下一步：** 继续留在本机：记录并尽可能对齐官方与 Chimera Server 的拥塞控制/pacing；检查 API 尾延迟、Server HWM 与上传慢速流差异。随后完成 `memmove` 用户态调用路径归属。仅当这些本机差异得到解释或候选优化经过同负载复测后，再进入 remote-host/WAN。临时 runner 未入库；再次运行前应把安全、可复现的编排固化到 bench 目录。

### 2026-12-14 后续：VLESS XHTTP H2/H3 Docker 吞吐基线

- **基线与范围：** 基于远端 `master` `f861986a`；`ref`、`ref-meow`、`ref-mihomo` gitlink 分别为 `2f624526`、`78eda596`、`100ff73a`。本轮只增加 VLESS XHTTP H2/H3 release 吞吐 E2E、结果元数据与 Docker 测试辅助；没有改代理数据面。测试目标使用 `clash-lib` 的 `aws-lc-rs,ws,tun,xhttp-h3` 组合，子进程使用 `clash-rs` `standard,aws-lc-rs` release 构建和 Xray `teddysun/xray:26.3.27`。
- **条件与验证：** Linux 6.18.35、AMD Ryzen 7 5800、Rust 1.100.1、Docker 29.5.3。每个用例传输 32 MiB、每方向 3 轮，逐轮校验上传和下载内容。`cargo fmt --all -- --check`、`git diff --check`、严格 Clippy、镜像缺失错误分类单测通过；`e2e_throughput_` release 库测试 6/6 通过，包含 SOCKS5、VLESS TCP/WS 和新增 XHTTP H2/H3。初次运行的 H3 容器启动因 Docker Hub EOF 失败；发现 runner 每次建容器都会请求拉取镜像后，改为先检查本地镜像、仅在 404 时拉取。后续 H3 单测及完整 6 项复跑通过；之后将 CLI 路径检查前移到容器启动前，H2/H3 针对性 release E2E 再次通过（2/2）。全功能 `--all-features --no-run` 因本机缺少 `clash-dashboard/dist` 未完成；实际通过的是上述无 Dashboard feature 组合。
- **本机 Docker gateway 结果：** 速率单位为十进制 Mbps，表中为 3 轮中位数 ± 样本标准差。每轮都通过内容完整性检查。

| 传输 | 上传 Mbps | 下载 Mbps |
|---|---:|---:|
| SOCKS5 auth | 83.2 ± 0.4 | 9741.9 ± 209.1 |
| SOCKS5 no-auth | 83.3 ± 0.5 | 9583.5 ± 1365.9 |
| VLESS TCP | 83.2 ± 0.4 | 9070.3 ± 160.1 |
| VLESS WS | 83.0 ± 0.1 | 10719.9 ± 1399.0 |
| VLESS XHTTP H2 | 83.1 ± 0.5 | 9844.0 ± 984.4 |
| VLESS XHTTP H3 | 83.1 ± 0.5 | 9353.4 ± 63.9 |

- **判读与限制：** 结果仅代表单机 Docker gateway 路径，不是 WAN 或协议性能排名；没有测 CPU、RSS、API 尾延迟、慢速流公平性或长时间稳定性。所有协议上传都集中在 83.0–83.3 Mbps，提示这组 fixture 或本机路径存在共同瓶颈；在排查前不应据此比较协议上传能力。`host.docker.internal` 在本机被解析到不可达的 `198.19.0.32`，测试记录的成功路径是 `docker_gateway` 回退路径。随后尝试从同一 Docker bridge 向宿主机 echo listener 发送原始数据，但 listener 在 90 秒内没有收到连接，未能取得可比较的直连基线；共同上传平台的原因仍未定位。
- **下一步：** 先找出本地 Docker bridge 到宿主机 echo listener 不通的原因，再用不经过代理的同一 gateway echo 测量作基线；之后在双向网络已验证的受控 Linux 测试机上复测 XHTTP H2/H3 与 TCP/WS，并增加 CPU、RSS、API 尾延迟和长流完整性数据。远端互测和 GitHub release workflow 尚未运行。
