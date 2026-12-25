# HY2 本机全双工混合负载与服务端交叉对照（2026-12-11）

## 目标和边界

在 Linux loopback 上固定 Client、服务端、协议和业务负载，测量不同 HY2 会话池在双向持续传输时的有效吞吐、API 尾延迟、资源和慢速连接表现；再固定 Client 比较 Chimera Server 与官方 Hysteria Server。另复核 owned-chunk 部分槽位清理改动在 Q4 下的全双工结果。

这是同机 loopback 的本地性能结果，不是物理网卡、remote-host 或公网吞吐。风险 L0，只有测试和文档更新，本轮没有修改 Client 或 Server 源码、默认值或系统网络设置。

## 固定测试条件

- Linux x86_64，x86-64 processor，kernel version omitted；客户端、服务端、API 源站均在同机，测试进程固定在 CPU 0–7。
- 协议为 Hysteria 2 over QUIC/TLS。会话池矩阵固定 Client 候选和 Chimera Server；对比 Q1、Q2、Q4、Q8。Server 交叉对照固定 Client Q4，只切换 Server 实现。
- 每格以 16 个并发连接完成双向 1 MiB 全内容校验；之后进行 90 秒全双工负载：8 条上传流同时发送，8 条下载流同时接收，每流每轮 64 MiB，连接完成后继续下一轮。
- 同时以固定到达率 40 HTTP/1.1 requests/s、64 workers、256-byte response，经 Client SOCKS5 发 API 请求。每格先测 10 秒空载基线；API p95/p99 采用 `scheduled_to_result`，包括排队和请求往返，不是服务端处理时间。
- 汇总吞吐按接收端成功交付的业务字节计算，上传和下载分别统计，合计为两个方向之和。慢速端指标是每连接速率分布的 P10/P50 比率。CPU 为 90 秒负载窗口中的进程累计 CPU 秒；HWM 是观测到的最大值。
- Client UDP receive buffer 请求 1 MiB，运行时读回有效值 2 MiB。API 流量被临时测试配置明确允许；修正后通过 Server `--check` 和 HTTP-over-SOCKS smoke。早期未放行 API 目标的失败单元不计入结果。
- 临时 runner 以 ABBA/BAAB 方式交错执行。发生器参数包括 `--runs 1 --warmup 0 --buffer-size 65536 --inner-tls --tcp-nodelay --timeout-secs 240 --worker-threads 1`；逐格编排脚本和含本机配置的文件没有入库，因此本报告保留哈希、负载参数与汇总，不声称具备一条命令完整重放的可复现性。

## 二进制和源码身份

| 组件 | 版本/源码 | 二进制 SHA-256 |
|---|---|---|
| Client A 基线 | 源码 `redacted-client-snapshot-1712` | `c0542e5a342784788523b92d9fa4462321ead1ba44138f8ce7219f60269a0000` |
| Client B 候选 | `redacted-client-snapshot-0403`，仅将 owned-chunk 缓冲清理范围缩到上一批实际占用的槽位 | `b702c22265aa7721ee6b327fa404516156ad9a2854e445dd17a8c49100926f67` |
| Chimera Server | 数据路径源码 `redacted-server-snapshot-1329` | `39de18f093be85fbd0df3f21131095594308b178052062340064f3a363d766c0` |
| 官方 Hysteria Server | v2.14.0 | `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2` |
| 流量发生器 | 固定 P10 generator 构建 | `85aa66b893b4fcebe9bf802772728632bc1211d01a520cfb3eeb2dced141aa97` |
| 内容目标 | 固定测试内容 | `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` |

## 会话池 Q1/Q2/Q4/Q8

每档五个有效样本，均通过内容校验且 API 错误为零。吞吐单位为 Gbit/s；CPU 是 Client/Server 各自累计秒；HWM 是 Client/Server 最大 MiB。

| Client 池 | 上传 | 下载 | 合计 | API p95/p99 ms | Client/Server CPU s | Client/Server HWM MiB | 上传/下载 P10÷P50 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| Q1 | 2.506 | 4.360 | 6.844 | 23.8 / 32.8 | 126.1 / 126.2 | 56.1 / 130.9 | 0.963 / 0.995 |
| Q2 | 4.829 | 6.436 | 11.126 | 22.7 / 35.7 | 192.1 / 187.5 | 90.7 / 202.2 | 0.950 / 0.969 |
| Q4 | 6.592 | 7.118 | **13.636** | 32.2 / 54.5 | 246.1 / 229.8 | 122.0 / 333.3 | 0.765 / 0.905 |
| Q8 | 6.666 | 6.961 | 13.602 | 35.9 / 59.1 | 257.9 / 239.6 | 147.2 / 296.2 | 0.818 / 0.952 |

- Q2 对 Q1 合计吞吐 +62.6%；Q4 对 Q2 +25.2%；Q8 对 Q4 **−1.8%**，五组配对中四组下降、一组上升。Q8 在本场景没有增加全双工总 goodput。
- Q4 得到最高合计吞吐，但 API p99 比 Q2 高约 18.8 ms，且上传 P10/P50 比率较低。Q2 在吞吐、API 尾延迟和内存之间更均衡；Q1 是低负载低资源参考档。这里不足以推导一个适合所有用户的池大小默认值。
- Q1→Q4 的合计吞吐提高约 99%，但 CPU 与 HWM 同时增长；因此 13.636 Gbit/s 是此机器、此 16 流混合负载下观察到的最高总业务 goodput，不是这台机器任意工作负载的物理极限。

## owned-chunk 部分槽位清理 Q4 A/B

固定 Client Q4、Chimera Server、协议、流量和源站；A 为全数组清理，B 为只清理已填充槽位。五轮有效配对，均完整校验，API 错误为零。

| 指标 | A 基线 | B 候选 | B 相对 A |
|---|---:|---:|---:|
| 合计吞吐中位数 | 13.558 Gbit/s | 13.740 Gbit/s | +1.34%（配对中位 +1.61%，范围 −2.90% 至 +3.08%） |
| 上传 / 下载 | 6.588 / 7.012 Gbit/s | 6.643 / 6.973 Gbit/s | 上传 +0.84%，下载 −0.55% |
| API p95 / p99 | 34.107 / 56.052 ms | 34.362 / 57.936 ms | +0.75% / +3.36% |
| Client / Server CPU | 247.44 / 230.14 s | 246.52 / 231.11 s | 近乎持平 |

点估计只有小幅合计收益，五对中有两对退化，且 API 尾延迟略高。此前 Q1/Q2/Q4 结果支持保留该局部改动，但这轮 Q4 单独复核不构成稳定的全双工加速证明；不进一步扩大其性能声明。

## 固定 Client 的服务端交叉对照

固定 Client B、Q4、16 业务流、API 负载、目标内容和 loopback 条件，每种 Server 五个配对样本。两端均完成全内容验证，API 均零错误。据当时的配置核对记录，两组均未设置客户端 HY2 Brutal 的 `up/down` 或服务端带宽覆盖项。Chimera 使用 Quinn BBR，官方 Hysteria v2.14.0 按默认配置使用 BBR。Quinn 与 quic-go 的 BBR 实现和 QUIC 参数仍有差异，因此这里只能比较两套配置的端到端表现，无法单独归因于服务端代码。

| 指标 | Chimera Server | 官方 Hysteria v2.14.0 | Chimera 相对变化 |
|---|---:|---:|---:|
| 合计上传+下载 | **13.728 Gbit/s** | 10.736 Gbit/s | +27.9%；逐对中位 +28.5%，五对全为正 |
| 上传 | 6.517 Gbit/s | 6.223 Gbit/s | +4.7% |
| 下载 | 7.088 Gbit/s | 4.693 Gbit/s | +51.1% |
| API p95 / p99 | 33.603 / 58.106 ms | 12.302 / 19.143 ms | Chimera 更慢，p99 约 3.0 倍 |
| Server CPU s / 交付 GiB | 1.728 | 2.406 | −28.2% |
| Client CPU s / 交付 GiB | 1.834 | 1.800 | +1.9% |
| Server / Client 最大 HWM | 298.9 / 122.8 MiB | 60.9 / 104.6 MiB | Chimera Server HWM 高约 238 MiB |
| 上传 P10/P50；下载 P10/P50 | 0.764；0.901 | 0.956；0.885 | 上传连接速率分布更偏斜，下载相近 |

Chimera 的总吞吐优势主要来自下载，上传只高约 4.7%。与此同时 API p99 更高、Server 峰值常驻内存更大；上传慢速连接相对中位速率的比例较低。这些结果应作为后续服务器实现 A/B 的定位线索，不应简化成“Chimera 在所有业务上更快”。

## 结论和下一步

1. 本机混合负载下，Q4 达到本轮最高合计 goodput；Q8 没有继续提高，且 API p99 更高。默认值暂不改变。
2. owned-chunk 清理改动在 Q4 的总吞吐仅有小幅点估计收益，方向分化且 API 尾延迟略升；继续保持为局部优化，等待更多配对数据，不宣称稳定提升。
3. 固定 Client 的 Server 对照中，Chimera 下载和合计吞吐较高、Server CPU/GiB 较低，但 API p99、HWM 和上传公平性有成本。下一轮本机先对齐/记录拥塞控制行为，再针对 API 尾延迟与上传 P10/P50 做同配置交叉复核；本机证据闭环后才转 remote-host/WAN。
4. 以上没有测试物理网卡 GSO/GRO 开关、外部 NIC、remote-host/WAN、RTT/丢包、Windows/macOS、低内存设备或长时间稳定性。
