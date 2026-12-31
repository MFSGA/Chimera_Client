# 传输性能迭代记录

本轮从 GitHub master 的 `7b43e35f` 开始，按依赖顺序移植本地积累的改动。保留该基线的
clash-rs `39d06a49`、meow-rs `3bf59376` 和 Mihomo `63bd52ec` 子模块指针。
本机验证使用 macOS、Rust 1.99.1。下列通过项不包含公网测速或 Docker 对端互操作。

## 1. Hysteria2 拥塞控制

源提交为 `31a581e3`、`09e0acff` 和 `085fe118`。配置转换分别保留 up/down，
继续按现有字节每秒数值处理。客户端通告 down，服务端要求 auto 时保持 BBR，
有正上行速率且服务端返回固定值时才切换 Brutal。cwnd 按包数设置 BBR 初始窗口，
缺省或零取 32，至少 2 包。未配置带宽的连接也会从 Quinn 默认算法转为 BBR。

移植后新增的三个回归测试先失败。去掉回调内再次查询连接统计和重复限速，
交给 Quinn 调度发送。参考 clash-rs 的独立快照 `04a85af4`（区别于固定指针），使用 1.25 倍带宽时延积，
保留能发送合并报文的下限和 Quinn 可调度的上限。仅有 ACK 时也更新五秒丢包统计。
保留 Chimera 数值语义，不迁移上游的带宽字符串解析。

以下检查通过，基线拥塞控制测试 1 项，移植后定向测试 28 项。

```sh
cargo test --offline --locked -p clash-lib --lib --features hysteria proxy::hysteria2::congestion::tests -- --test-threads=1
cargo test --offline --locked -p clash-lib --lib --features hysteria -- proxy::hysteria2:: proxy::converters::hysteria2:: --test-threads=1
cargo clippy --offline --locked -p clash-lib --features hysteria --all-targets -- -D warnings
cargo fmt --all -- --check
```

独立审查补测了 BBR 启动后窗口超过上限的情形。在转发窗口时也应用上限，
模拟超限的断言从失败转为通过，以上定向测试和 Clippy 复查通过。
下一步在具备对端的环境比较低带宽、丢包和双向负载下的吞吐及尾延迟。

## 2. 测速路径和 XHTTP 基线

移植 `e60a2219` 和 `69f38f13`。新增 XHTTP H2、H3 就绪探测与吞吐用例，
复用本地已有的镜像，只有镜像缺失时才拉取。每轮校验双向负载，在通知对端发送前
开始下载计时。记录三次原始样本、中位数、样本标准差、构建档位和目的地址类别。
速率按每秒 1,000,000 位计算，负载用 MiB。相同字节数和时长下，单是单位修正
就会让读数提高约 4.86%。旧 JSON 行仍可读取，历史读数与新数据不宜直接比较。

本机用默认 CLI、空缓存和两个回环监听器复现了配置问题。SOCKS5 请求发往回环
目标时，global 模式先连接目标，rule 模式配合 MATCH,proxy 先连接上游 SOCKS5。
因此所有吞吐配置统一使用后者，启动前校验规则和代理名，每个子进程独享临时工作目录。
不改变生产配置的默认路由。未据此推断每份旧报告都经过直连。

以下命令通过。报告测试 2 项，辅助逻辑测试 7 项，列出含 H2/H3 的 19 个吞吐用例。
独立审查发现旧用例找不到同档 CLI 时可能遗留容器。将 17 处检查前移后，
在不含 CLI 的临时构建目录运行测试程序，19 项均在创建容器前按预期报缺少 CLI。
本机无 Docker，尚需在 Linux 对端实际运行这些用例并建立新基线。

```sh
cargo build --offline --locked -p clash-rs
python3 -B -m unittest discover -s bench -p test_format_throughput.py -v
cargo fmt --all -- --check
export RUSTFLAGS="--cfg tokio_unstable --cfg docker_test --cfg throughput_test"
cargo test --offline --locked -p clash-lib --lib --all-features -- throughput_metrics_tests docker_runner::tests xhttp_tls_readiness_retry --test-threads=1
cargo test --offline --locked -p clash-lib --lib --all-features -- e2e_throughput --list
cargo clippy --offline --locked -p clash-lib --lib --tests --all-features -- -D warnings
unset RUSTFLAGS
```

## 3. Hysteria2 直连使用 Quinn 原生 UDP

移植 `255a0770` 和 `7d6fa794`。普通直连可直接把 UDP socket 交给 Quinn，
并沿用原来选择网络路径、绑定接口、传递 Linux so_mark、检查网络变化和报告
响应的逻辑。仅当前和建连时的连接器均明确支持、无指定接口的本机回环连接，
才允许在同一网络代次内免除物理路径标识检查。代理链不继承这项能力。

连接器不支持原生 UDP 时，由同一个连接器建立普通数据报。原生建连报错时向上
返回错误。端口跳跃保留 UdpHop。Salamander 按单个数据报处理盐值，在验证
批量接收分段前保留其原有适配器。模拟连接器测试覆盖这三个分支，限制混淆
路径前曾命中原生连接器，修正后通过。未变更工作流、依赖、子模块和配置格式。

独立审查中复现了其他 UDP 发送端触发健康事件、端口跳跃错误使用已注册连接器、
直连与代理共用物理网卡时可能误借连接三个问题。原生 UDP 只对目标地址和端口
匹配的回包记录健康事件，其他数据仍正常交给 Quinn。未承诺内核每次发送失败
都能即时上报。跳端口沿用调用方提供的整条连接链，无法保留该链的自定义连接器
在取用连接池前返回 Unsupported。

每个 HY2 节点按代理对象和顺序分别保留连接，网络变化仍会使旧连接失效。
为限制常驻会话，最多缓存 16 条路径。满额后新路径认证成功会关闭最久未使用
的连接，这可能中断该路径上仍在传输的流量。重置时清空所有路径，UDP 接收端
队列满时也会释放会话表的锁，连接关闭可唤醒等待中的发送。

已验证下列组合，包括网络路径及 HY2 定向测试 69 项，覆盖本机原生 UDP 往返、
响应归属、连接池复用、网络切换和拨号取消。最小、默认核心以及有无面板的
标准 CLI 编译检查均通过。

```sh
cargo check --offline --locked -p clash-lib --no-default-features --features hysteria,aws-lc-rs
CARGO_NET_OFFLINE=true bash ci/check-feature-profiles.sh
cargo test --offline --locked -p clash-lib --lib --features hysteria -- proxy::hysteria2:: proxy::converters::hysteria2:: proxy::utils::proxy_connector::direct_connector::tests:: --test-threads=1
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

全功能定向测试 131 项通过（含上述 69 项，以及 gRPC 和 XHTTP），第二批吞吐辅助
测试和自定义 cfg 的 Clippy 也已复查通过。

```sh
cargo test --offline --locked -p clash-lib --lib --all-features -- proxy::hysteria2:: proxy::converters::hysteria2:: proxy::utils::proxy_connector::direct_connector::tests:: proxy::transport::grpc::tests:: proxy::transport::xhttp::tests:: --test-threads=1
```

下一步在 Linux 上用相同的修正后测速工具对比新旧内核，记录实际传输路径、
丢包和各轮吞吐。特别核对容器网桥的出接口、并行代理链和限速丢包场景的耗时。
仍待验证 Windows、Linux、动态代理组内部切换、真实对端及特权网络场景。
若需回退原生路径，可先反向提交本批改动，同时保留新的测速工具。

## 4. 修复真实代理通路上的首包与握手

[Linux 运行 51714635324](https://github.com/MFSGA/Chimera_Client/actions/runs/51714635324/job/159866624927)
基于 `c5eac21e`，19 个吞吐用例中 6 个通过、13 个失败，后续重连步骤跳过。
保留上述三个固定子模块指针，另参考 clash-rs `04a85af4` 和 meow-rs `e1c89828` 独立快照。

| 现场 | 更改与复核 |
| --- | --- |
| Shadowsocks 建隧道后停滞 | 复现了 64 KiB 首写触发 shadowsocks 1.25 的长度断言。参照 clash-rs 给地址和长度字段留出空间，仅在首写成功后解除限制。覆盖最长域名、小缓冲背压、AEAD 和 AEAD-2022。 |
| obfs-tls 对端重置 | 本地旧首包达 16,612 字节。参照 clash-rs 将首个 ticket 限为 2 KiB，后续记录继续使用 16 KiB，检查重组后的字节。 |
| ShadowTLS V3 报 ClientHello 校验失败 | 在握手摘要生成前签名。仅 Shadowsocks 依赖固定到 `oxi-proxy/rustls@194ced94` 的第二份 rustls，其他 TLS 调用仍用原依赖。保留根证书验证和严格模式，覆盖签名、双向数据、短帧、未授权对端和不受信证书。新环境需能获取这个 Git 源，注意构建时间和体积。 |
| Trojan TCP、netem、WS 服务端报告空 SNI | 让实际 TLS ClientHello 与服务端配置的名称相符。用内存流读取客户端握手，在有无 WS 的组合验证。 |
| HY2 建连期间发生网络变化，XHTTP/3 探测成功但 CLI 握手超时 | 改成串行启动容器，仅向回环地址发布 QUIC UDP 端口。H3 探测和 CLI 使用同一端点，netem 保留在容器内。另复现了网络监测开启时 H3 拒绝回环握手的问题，限定为同一网络代次、无指定接口、双方均确认的直接回环路径，保留连接池检查。容器网卡变化和实际 UDP 选路对原 CI 失败的影响还需 Linux 复跑确认。 |

Linux CI 的回显地址使用显式 CLIENT_IP 或桥接网关，避免日志中已出现的 Docker Desktop 名称解析失败。
上传写完后最多等待 30 秒收据，外层 120 秒限制不变，取消时中止回显任务。所有样本仍要求
MATCH,proxy 和完整双向校验。吞吐失败也执行独立的 HY2 重连检查。工作流校验至少 19 个不同标签、
每个标签 3 轮正数双向数据。原先仅有 6 行的文件会被拒绝。

本机 macOS、Rust 1.99.1，以下命令通过。首次获取锁内新增依赖后使用离线模式。
全功能定向测试 179 项，Docker 辅助测试 10 项，三组 Shadowsocks 组合分别 12、18、18 项。
另用两份默认 CLI、临时目录和回环 TCP 转发器，分别验证 AES-256-GCM 和 2022-BLAKE3-AES-256-GCM
各 3 轮，每轮上、下行各 32 MiB。逐字节检查收发内容，并确认转发端双向流量均大于明文长度。

```sh
cargo fmt --all -- --check
CARGO_NET_OFFLINE=true bash ci/check-feature-profiles.sh
cargo build --offline --locked -p clash-rs
cargo check --offline --locked -p clash-lib --no-default-features --features shadowsocks
cargo check --offline --locked -p clash-lib --no-default-features --features hysteria,aws-lc-rs
cargo check --offline --locked -p clash-lib --no-default-features --features xhttp-h3,aws-lc-rs
for features in shadowsocks shadowsocks,aws-lc-rs shadowsocks,ring; do
  cargo test --offline --locked -p clash-lib --lib --no-default-features --features "$features" -- proxy::transport::shadow_tls:: proxy::shadowsocks::outbound::stream:: proxy::converters::shadowsocks:: --test-threads=1
done
cargo test --locked -p clash-lib --lib --no-default-features --features trojan,aws-lc-rs -- client_hello_matches_trojan_go_sni
cargo test --offline --locked -p clash-lib --lib --all-features -- proxy::hysteria2:: proxy::converters::hysteria2:: proxy::utils::proxy_connector::direct_connector::tests:: proxy::transport::xhttp::tests:: proxy::transport::grpc::tests:: proxy::converters::trojan:: proxy::trojan:: proxy::transport::shadow_tls:: proxy::shadowsocks:: proxy::transport::simple_obfs:: proxy::converters::shadowsocks:: --test-threads=1
cargo clippy --offline --locked -p clash-lib --lib --tests --no-default-features --features shadowsocks,aws-lc-rs -- -D warnings
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
env RUSTFLAGS="--cfg tokio_unstable --cfg docker_test --cfg throughput_test" cargo test --offline --locked -p clash-lib --lib --all-features -- throughput_metrics_tests docker_runner::tests xhttp_tls_readiness_retry --test-threads=1
env RUSTFLAGS="--cfg tokio_unstable --cfg docker_test --cfg throughput_test" cargo test --offline --locked -p clash-lib --lib --all-features -- e2e_throughput --list
env RUSTFLAGS="--cfg tokio_unstable --cfg docker_test --cfg throughput_test" cargo test --offline --locked -p clash-lib --lib --all-features -- e2e_network_reset_reauthenticates_hysteria2 --list
env RUSTFLAGS="--cfg tokio_unstable --cfg docker_test --cfg throughput_test" cargo clippy --offline --locked -p clash-lib --lib --tests --all-features -- -D warnings
python3 -B ci/test_release.py -v
python3 -B -m unittest discover -s bench -p test_format_throughput.py -v
actionlint .github/workflows/{ci,release,windows-network-regression,candidate-validation,proxy-throughput}.yml
```

本机没有 Docker。上面的列表检查只确认发现 19 个吞吐用例和 1 个重连用例。
下一步在 Linux 同一 SHA 实测，尤其关注带丢包的三项、ShadowTLS 外部 TLS 站点可用性及重连。
按功能独立回滚，优先撤销工作流与配套测试；撤销 ShadowTLS 时同时还原依赖与锁文件。

### 复核后的补充验证

`21c349c6` 中 crates.io 与 ShadowTLS 的 rustls 都是 0.23.46。Nix 按包名加版本
生成 vendor 路径，513 个外部依赖只得到 512 个目录名。将 crates.io 的最低版本和
锁文件调整到 0.23.47，保留插件的固定 Git 提交。试用 0.23.48 和 0.23.49 时分别遇到
ring provider 和默认 builder 的弃用检查，暂不扩大 TLS API 迁移范围。以下检查在旧锁
文件上失败，调整后有 513 个不同目录名。未完整构建 Nix 包。

```sh
nix-instantiate --eval --strict --expr '
  let
    packages = (builtins.fromTOML (builtins.readFile ./Cargo.lock)).package;
    sources = builtins.filter (pkg: pkg ? source) packages;
    names = builtins.map (pkg: { name = pkg.name + "-" + pkg.version; value = pkg.source; }) sources;
    count = builtins.length (builtins.attrNames (builtins.listToAttrs names));
  in assert count == builtins.length sources; count'
```

仅启用 trojan 时，先复现了加密 DNS 专用字段和验证器未使用导致编译失败；
将字段与调用方按后端统一编译后，又复现了没有 CryptoProvider 时组装 TLS 验证器导致的
panic。现在这种情况下返回 Unsupported。保留外部已安装的 provider、证书错误及无 WS
时的明确拒绝。无后端回归 12 项通过，扩展的全功能测试 187 项通过，含加密 DNS 信任、
主机名和拒绝路径。以下命令用于复查。

```sh
cargo test --offline --locked -p clash-lib --lib --no-default-features --features trojan -- proxy::transport::tls::tests:: proxy::trojan:: proxy::converters::trojan:: --test-threads=1
cargo test --offline --locked -p clash-lib --lib --all-features -- proxy::hysteria2:: proxy::converters::hysteria2:: proxy::utils::proxy_connector::direct_connector::tests:: proxy::transport::xhttp::tests:: proxy::transport::grpc::tests:: proxy::converters::trojan:: proxy::trojan:: proxy::transport::shadow_tls:: proxy::shadowsocks:: proxy::transport::simple_obfs:: proxy::converters::shadowsocks:: proxy::transport::tls::tests:: s03c_pinned_dot s03c_encrypted_dns_rejects s03c_doh_ip_host --test-threads=1
```

### v0.31.0 弱网载荷与 Salamander 连续收包

基线 `8a90ecb5` 的 [Linux 复测](https://github.com/MFSGA/Chimera_Client/actions/runs/51722113410)
通过 15/19 组，原 6 组保留，新增 9 组有效双向样本，HY2 断网重连通过。仍有三组
netem 超时和一组 Salamander 断开。HY2 普通弱网首轮已用约 81 秒，Trojan 等待回执
30 秒超时，SS 首轮未完成。三个用例原本需要在 120 秒内三轮双向各传 32 MiB，
忽略握手等开销仍需平均至少 13.42 Mbps。参考本机另一个 clash-rs 检出
`2f624526`，仅将这三组改为每轮每方向 2 MiB。保留 50 ms、1% 丢包、超时、三轮
数据完整性与真实路由检查。普通用例仍用 32 MiB。载荷不同时不直接比较测速结果。

Salamander 参照固定的 clash-rs `39d06a49` 改为原地去盐，更新长度与单包 stride，
保留 Chimera 的单包连接器和原始缓冲区容量。旧实现重写 Quinn 重复使用的接收切片。
新回环用例在旧代码上首包 stride 为 72，预期 64，修复后连续五个不同大小的包通过。
以下为本机验证，Linux 容器实际结果以同一候选的 Release 作业为准。

```sh
cargo test -p clash-lib --lib --offline --locked --all-features proxy::hysteria2::salamander::tests::consecutive_datagrams_reuse_quinn_receive_buffer -- --exact
cargo test -p clash-lib --lib --locked --offline --no-default-features --features hysteria,aws-lc-rs -- proxy::hysteria2:: --test-threads=1
cargo test -p clash-lib --lib --locked --offline --all-features -- proxy::hysteria2:: proxy::converters::hysteria2:: proxy::transport::xhttp::tests:: proxy::converters::trojan:: proxy::trojan:: proxy::transport::shadow_tls:: proxy::shadowsocks:: proxy::transport::simple_obfs:: proxy::converters::shadowsocks:: --test-threads=1
RUSTFLAGS="--cfg tokio_unstable --cfg docker_test --cfg throughput_test" cargo test --locked --offline -p clash-lib --lib --all-features -- throughput_metrics_tests docker_runner::tests xhttp_tls_readiness_retry consecutive_datagrams_reuse_quinn_receive_buffer --test-threads=1
```

分别通过 1、34、130 和 11 项，存在重复覆盖。可独立撤回弱网载荷或 Salamander
改动。若仍有超时，需核对实际收发字节和回执所在阶段。未在本机运行 Docker。

## 5. v0.33.0 转发与规则对齐

2026-12-27 从干净的 `codex/ai-v033-diagnostics`（`8317bfc1`）开始。
本地 master 与 origin/master 均为 `91bd4909`，独立 AI 分支领先 40 笔。
只读基线为 clash-rs `624b4265`、meow-rs `058db74f` 和 mihomo `95492550`。
范围为 L2，沿用本地配置、诊断与 Smart 契约。没有调整 CI、版本、用户配置或系统网络。

按以下顺序验证，再逐项做本地签名提交。

1. `shadowsocks` 出站通过 `ProxySocket` 向现有 UDP Sink 发送。等待刷新时同一包只入队一次，回包保留地址和端口。
2. 默认转发器的 `common::io` 缓冲在空闲时回收，保留大流量吞吐、半关闭、部分写和自定义容量。
3. UDP 复用已有套接字与有效路由，规则、选择、网络、策略或映射变化后不得沿用旧决定。
4. DIRECT 域名解析到回环时保持系统路由，保留强制接口约束、静态 hosts 和真实解析语义。
5. 路由器在装载阶段准备规则与域名索引，匹配和解释使用一致快照。验证顺序、早停、重载和失败恢复。

以 macOS arm64、Rust 1.100.1 为主，隔离 Cargo 构建目录，dev/test/release 构建时均设置
`CARGO_PROFILE_<PROFILE>_DEBUG=0`。同机基准为本地 SOCKS5 回环和临时配置，基准结果不外推到公网或其他平台。

### 5.1 Shadowsocks UDP 发送与回包来源

沿用 `shadowsocks 1.25.0`。从 clash-rs 同路径 `proxy/shadowsocks/outbound/datagram.rs`
移入单锁底层 datagram、等待刷新状态、按报文截断、地址转换、发送序号耗尽保护与慢写测试。
本地保留 `AnyOutboundDatagram` 与 `Sink/Stream` 接口。只在传输返回完成后清除外层待发包，
包括发送失败。取消发送后下一次就绪检查先完成待刷新包。测试涵盖地址为域名、IPv4、IPv6 的实际编解码，
失败恢复、取消、截断、关闭及待刷新时重试。

- `cargo test --locked --offline -p clash-lib --lib -- proxy::shadowsocks:: common::io:: app::router:: app::dispatcher:: proxy::utils::proxy_connector::direct:: app::dns::resolver::enhanced:: --test-threads=3` 基线 387 通过、7 忽略。默认库不启用 shadowsocks。
- `cargo test --offline --locked -p clash-lib --lib --features shadowsocks -- proxy::shadowsocks:: --test-threads=3` 原有 14 通过，新增的前四项在修复前均失败，修复并增加取消用例后 19 通过。
- `cargo test --locked --offline -p clash-lib --no-default-features --features shadowsocks --lib -- proxy::shadowsocks::outbound::datagram::tests::` 5 通过。
- `cargo test --offline --locked -p clash-lib --features shadowsocks --test shadowsocks_integration_tests --test shadowsocks_multiuser_tests -- --test-threads=1` 6 通过，含 SS2022。
- `cargo build --offline --locked --release -p clash-rs --no-default-features --features standard,aws-lc-rs` 前后均通过。外部回环探针使用独立 meow-rs 本地 AES-128-GCM 服务端，通过 SOCKS5 每个关联发 3 个独立编号报文，每个仅提交一次。每版 48 个关联，目标端首包重复由 43 降至 0，直连对照均为 0。样本不表示生产环境发生率。

补测 clash-rs 同协议服务端。48 个关联里，原版 38 个重复首包，48 个出现来源未指定。修复后两项均为 0，各序号在目标和客户端各收到一次。

### 5.2 TCP 分层缓冲与空闲回收

采用 clash-rs 的 `app/dispatcher/relay/copy.rs` 内分配、回收、慢写尾部压缩与对应测试。
每个工作线程最多保留一个已清零的备用缓冲。支持 16、32、64 KiB 这三种容量，非标准尺寸仍按指定值独立分配。
参考 meow-rs 的 `meow-tunnel/src/relay.rs` 和双向扩容测试，仅在未指定容量时对 DIRECT 每个方向独立扩容。
初始 16 KiB 与池中最小规格一致。累计写出 32 KiB 且旧数据清空后升到 64 KiB。
其他出站默认 64 KiB，保留 SS2022 完整帧。显式指定的容量固定。沿用本地半关闭、流量统计、Hysteria
分块读取和 Linux splice 切换逻辑。零容量会明确返回无效输入。

- `cargo test --locked --offline -p clash-lib --lib -- common::io:: --test-threads=3` 21 通过。新增空闲回收测试在原实现上先失败。
- `cargo test --locked --offline -p clash-lib --no-default-features --lib -- common::io:: --test-threads=2` 21 通过。
- `cargo test --locked --offline -p clash-lib --lib --features hysteria -- common::io:: app::dispatcher::tracked:: app::dispatcher::dispatcher_impl::tests:: --test-threads=2` 62 通过。
- `cargo fmt --all -- --check` 与 5.1 相同的 release 构建通过。

将 5.1 加本批的构建与起点 `8317bfc1` 交替运行。用 macOS `proc_pid_rusage` 的物理内存占用增量，
在 256/512 个独立 SOCKS5 连接均建立 250 ms 后测量，再逐个验证连接仍可用。
256 条的 8 轮中位数 34.58 → 2.43 MiB，512 条的 4 轮中位数 68.84 → 4.57 MiB。
每方向预热 8 MiB 后传 512 MiB，逐块核对序号与内容。8 轮下载/上传中位数为
DIRECT 8473/8861 → 8727/8472 MiB/s，SS 3174/2946 → 3148/2905 MiB/s。
短连接每轮预热 24 次再测 128 次，DIRECT 首次回包 P95 的跨轮中位数为 235 → 215 µs，
SS 为 301 → 356 µs。吞吐和延迟存在波动，尤其留意 SS 短连接和 DIRECT 上传。

为区分冷启动和持续负载，再做 12 轮交替复测。每进程先传 96 MiB，每方向再传 1024 MiB，
短连接每轮测 192 次。取逐轮同负载相对变化的中位数，DIRECT 下载/上传 +0.57%/+0.38%，
SS 下载/上传 −0.83%/−1.11%。DIRECT 首次回包 P95 128 → 130 µs，SS 202 → 207 µs。
本机内存收益明确，短连接仍有小幅开销。未对 Linux splice、真机 TUN、跨设备吞吐作实测。

### 5.3 UDP 重复报文的路由复用

从 clash-rs `dispatcher_impl.rs` 复用按入站隔离的 `RouteKey`、1024 项上限、10 秒绝对期限、
满载回收和测试。只记住当前不可变 Router 内静态规则的首个命中序号。
构建时按规则类型找出连续的静态前缀，分别处理已有地址与待解析域名。到进程、地理位置、
规则提供者、组合规则或需查 DNS 的条件就停止。后续规则即使是 MATCH 也不跨越这些条件缓存。
只有一条简单规则时跳过查表。命中仍保留原始规则解释、地理信息和接口约束。

每包先处理反向映射。源地址、原始目标、用户、逻辑目标及已解析 IP 都要一致。
运行模式、网络套接字、配置、策略、网络观测与运行代数的变化使旧结果失效。没有缓存
Smart、Selector 成员或接口。现有的组选择、路径规划、套接字寿命和重试校验仍在每包执行。
一条真实的 SOCKS5 UDP 会话连续发送编号 1 至 6，动态切换 DIRECT、REJECT 和模式，
验证 1、2、4、6 抵达，3、5 被拦截，最后恢复。

- `cargo test --locked --offline -p clash-lib --lib -- app::router:: app::dispatcher:: --test-threads=3` 115 通过。
- `cargo test --locked --offline -p clash-lib --no-default-features --lib -- app::router:: app::dispatcher::dispatcher_impl::udp_concurrency_tests:: --test-threads=2` 67 通过。
- `cargo test --locked --offline -p clash-lib --test direct_udp_integration_tests --test composite_rule_integration_tests -- --test-threads=1` 5 + 3 通过。
- `cargo fmt --all -- --check` 和 5.1 的 release 构建通过。

SOCKS5 单目标 UDP，每轮每组新进程，预热 1536 个包后另建关联，发 3072 个带序号的 256 B 报文。
8 轮交替，中位数如下。规则为 10,000 条不命中的 IP-CIDR,no-resolve 后接 MATCH,DIRECT。

| 构建 | 仅 MATCH 的 P50（µs） | 1 万条 P50（µs） | 1 万条 P95（µs） |
| --- | ---: | ---: | ---: |
| 起点 8317bfc1 | 25.90 | 88.54 | 99.06 |
| 本批 | 25.75 | 25.88 | 33.35 |
| clash-rs 624b4265 | 25.79 | 25.69 | 32.67 |
| meow-rs 058db74f | 22.71 | 22.65 | 29.37 |

仅代表相同本机回环工作负载。持续换目标和含动态规则的场景仍可能逐包匹配。

### 5.4 DIRECT 域名回环、接口查询和 hosts

参考 clash-rs 的 `resolve_hosts_target`、`new_tcp_stream` 和 meow-rs 的
`resolve_hosts_override`，沿用 Chimera 的解析器、单 IP hosts 数据结构、IDNA 规范化、连接竞速与网络策略。
未指定接口、没有强制路径的回环地址首轮使用受保护的系统套接字，普通地址仍按路径计划拨号。
每次 TCP 拨号在创建套接字前查一次有效接口，接口消失仍会失败，没有跨连接保存网卡状态。
解析器的单地址和多地址调用都在真实查询前检查静态 hosts，主解析器与 DIRECT 子解析器共享
已验证的只读表。独立引导和节点解析器保持隔离。沿用发布状态、重置、地址族、fake-IP 和生命周期限制。

- `cargo test --locked --offline -p clash-lib --lib -- static_hosts_ local_domain_dials_ --test-threads=2` 三项先在原实现失败，修复后通过。
- `cargo test --locked --offline -p clash-lib --lib -- app::dns::resolver::enhanced:: proxy::direct:: proxy::utils::proxy_connector::direct_connector:: proxy::utils::socket_helpers:: --test-threads=2` 325 通过，7 项现有真实 DNS/DHCP 测试忽略。
- `cargo test --locked --offline -p clash-lib --no-default-features --lib -- static_hosts_ local_domain_ proxy::utils::proxy_connector::direct_connector:: proxy::utils::socket_helpers:: --test-threads=2` 42 通过。
- `cargo test --locked --offline -p clash-lib --test dns_config_tests --test dns_legacy_golden_tests --test dns_policy_s01_tests --test dns_policy_s02_tests --test socket_protection_guard_tests --test direct_udp_integration_tests -- --test-threads=1` 112 通过。
- `cargo fmt --all -- --check` 与 5.1 的 release 构建通过。对带和不带指定源地址的回环拨号分别计数，均仅查询一次接口。未切换真实网卡。

8 轮交替，每进程 24 次预热和 160 次首包测量。不配置静态 hosts 时，隔离的本地 DNS 每进程
解析一次。域名回环 P50 1589.10 → 215.69 µs，字面 IP 210.52 → 207.25 µs。
1 万条后缀规则下 P50 1820.92 → 561.96 µs，剩余扫描开销留到 5.5。
启用 hosts 后每进程查询数从 [1, 1, 1] 降至 [0, 0, 0]，两个参考构建也都是 0。
关闭 use-hosts 并提供冲突静态地址后，三个新进程均按配置查询一次本地 DNS 且回包正常。
`redir-host` 仍按原配置契约拒绝，本批未引入新 DNS 模式。

### 5.5 编译规则与轻量诊断

参考 meow-rs 的 `meow-tunnel/src/{rule_ir,match_engine}.rs` 及 `meow-trie/src/trie.rs`，
移入按最小规则下标匹配的压缩域名树、分段计数和有序执行槽，保留 MIT 声明。
装载超过 64 条规则时索引可表达的 DOMAIN 和 DOMAIN-SUFFIX。匹配不分配字符串，
按原字节比较，保留大小写、末尾点及重复项的先后次序。不能索引的模式、规则集、
正则、进程、地理和组合条件仍走原匹配器。内联端口、网络、CIDR 与 MATCH。
首次索引命中前的其他条件仍可胜出。首个无条件 MATCH 后的规则仍然校验并原序返回。

采用 clash-rs `app/router/mod.rs` 的 `match_entries` 查询时机。会话已有 IP 或首次延迟
解析得到 IP 时填充地理元数据。新增测试在修复前因同一地址被查第二次而失败。
这只约束会话元数据查询。显式 GEOIP 匹配器仍自行评估。缓存命中的 UDP 继续补充本包元数据。

Dispatcher 在一个只读快照内持有路由器和出站管理器。TCP、UDP、控制器和重载恢复从同一快照
取得这两个对象。组的成员和健康状态仍能动态更新。原匹配器继续提供命中类型、内容、接口及目标。
通过真实 SOCKS5 回环、HTTP 重载和端口冲突测试，验证切换前、切换后与失败恢复后的
`/connections`、路径解释、`/rules`、`/proxies` 和 `/diagnostics` 一致。

控制器按[接口约定](dashboard-api-contract.md#passive-diagnostics)返回 4 个预计算计数。
Dashboard 诊断页和脱敏报告复用同一响应，主机名、接口名和具体规则内容不进入摘要。
完整 `/rules` 直接序列化有序的结构化快照，省去中间 JSON 树。

同机复测用 8 轮交替顺序，附加规则均在最后的 MATCH 前。TCP 从本地 SOCKS5 建联计至首次
校验回包，预热 24 次后每轮测 160 次。域名通过隔离的本地 DNS 应答，未启用 hosts。
单目标 UDP 按 5.3 的 1536 包预热与 3072 包采样方式重新测量。表中为每轮 P50 的中位数，单位 µs。

| 本地回环负载 | 起点 8317bfc1 | 五批合计 | clash-rs 624b4265 | meow-rs 058db74f |
| --- | ---: | ---: | ---: | ---: |
| 域名，仅 MATCH | 1587.94 | 216.79 | 221.35 | 210.27 |
| 域名，1 万条 DOMAIN-SUFFIX | 1823.33 | 218.60 | 271.75 | 229.46 |
| IP，仅 MATCH | 214.40 | 208.31 | 217.04 | 202.15 |
| IP，1 万条 IP-CIDR | 356.58 | 295.71 | 465.79 | 394.38 |
| 重复 UDP，1 万条 IP-CIDR | 87.77 | 25.69 | 25.73 | 22.58 |

以上收益叠加了 5.4 的回环选路优化。新构建仅 MATCH 和加入 1 万条后缀的域名首包耗时接近。
同一场景 1 万条后缀的空闲物理内存中位数从 9.37 增至 10.17 MiB，需考虑建索引的常驻成本。
1 万条 CIDR 的 TCP P50 跨轮波动明显。当前逐条检查未聚合的 CIDR，不能据此推断任意 IP 规则都提速。

另用 16 条在用连接与 1 万条后缀加 MATCH，复测鉴权读取。8 轮中 `/rules` 的解析结果、
顺序与字节数一致，响应为 680,058 B，P50 2638 → 1752 µs。`/diagnostics` 由 255 增至
349 B，P50 73.5 → 77.6 µs。不同接口的数据量不同，诊断摘要不能代替完整规则明细。
两个本地 SS 服务端合计 96 个关联，原版 89 个重复首包，clash-rs 服务端的 48 个存在空来源。
新构建两项都是 0，目标与客户端对 288 个编号均各收到一次，另有 48 个 DIRECT 对照关联通过。

按 5.2 重测，8 轮 256/512 条空闲连接的物理内存增量中位数分别为 34.55 → 2.45 MiB 和
68.83 → 4.58 MiB。首次 512 组在原版第 4 轮只建立了 482 条，未查明原因，整组剔除。
探针增加 12 秒建连等待上限，轮间隔从 0.75 秒调至 3.25 秒，两版全部从头重测，逐条收发验证。
12 轮预热后每方向传输 1 GiB。逐轮配对取中位数，DIRECT 下载/上传 −0.82%/+1.54%，
SS −1.35%/−0.98%。DIRECT 短连接 P95 跨轮中位数 123.35 → 124.85 µs，SS 193.42 → 198.56 µs。
这些变化很小，不能视作普遍的吞吐提升。SS 两次复测方向一致，仍需观察回收和清零成本。

#### 本批回归与回退

7 项新规则单测覆盖 1,500 组与独立顺序扫描的对照、1 万个共享后缀键、重复与深层模式、
延迟解析、进程短路、地理库未命中、接口装饰、不可执行规则和无效引用。回环控制器回归
另覆盖 70 条与 85 条前置规则间的成功重载和 99 条前置规则的失败恢复。

以下命令使用仓库固定工具链及 5.1 的隔离构建设置，重复覆盖的测试按各命令单独计数。
库测试和主动诊断用例在 macOS 通过 Cargo runner 的 `sandbox-exec` 限制为回环出站。
未运行 11 项已标记忽略的测试，包括真实 DNS、DHCP、fake-IP 池和 TUN 路由。

```bash
cargo fmt --all -- --check
git diff --check
cargo build --locked --offline -p clash-rs
cargo check --locked --offline --workspace
cargo check --locked --offline -p clash-lib --no-default-features
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
CARGO_NET_OFFLINE=true bash ci/check-feature-profiles.sh
cargo test --locked --offline -p clash-lib --all-features --lib -- --test-threads=3
cargo test --locked --offline -p clash-lib --lib -- --test-threads=3
cargo test --offline --locked -p clash-lib --test api_smoke_tests --test api_resource_tests --test connection_chain_tests --test api_reload_tests -- --test-threads=1
cargo test --offline --locked -p clash-lib --test api_probe_tests --test ref_api_compat_tests -- --test-threads=1
cargo test --locked --offline -p clash-lib --no-default-features --lib -- app::router:: app::dispatcher::dispatcher_impl::udp_concurrency_tests:: common::io:: static_hosts_ local_domain_ proxy::utils::proxy_connector::direct_connector:: proxy::utils::socket_helpers:: app::api::handlers::diagnostics:: --test-threads=2
cargo test --locked --offline -p clash-lib --no-default-features --features shadowsocks --lib -- proxy::shadowsocks::outbound::datagram::tests::
cargo test --locked --offline -p clash-lib --features shadowsocks --test shadowsocks_integration_tests --test shadowsocks_multiuser_tests -- --test-threads=1
cargo test --locked --offline -p clash-lib --test dns_config_tests --test dns_legacy_golden_tests --test dns_policy_s01_tests --test dns_policy_s02_tests --test socket_protection_guard_tests --test direct_udp_integration_tests --test composite_rule_integration_tests -- --test-threads=1
```

编译、格式、Clippy 和 6 个构建档位通过。库全功能 1,726 通过、默认 1,498 通过，每组 11 忽略。
其余按上列顺序分别通过 38、16、138、5、6、115 项。使用 Node 22.23.3、pnpm 11.27.0，
在 `clash-dashboard` 运行 `node --experimental-strip-types --test tests/*.test.mjs` 通过 69 项，
`pnpm run lint` 和 `pnpm run build` 通过。Chromium 以实际内嵌页面检查 10,002 条规则，
1360 px 和 320 px 的预览和下载只发起一次概览读取，没有请求全量表或产生横向溢出。
另以旧响应和错误计数验证向后兼容和拒绝路径。

五批均无持久化格式迁移。可逆序撤回，优先撤回第五批并重建 Dashboard，避免留下依赖新字段的测试。
未做 Linux splice、Windows Service、特权 TUN、物理网卡切换、真实公网或跨机吞吐验证。
后续优先用相同工作负载在 Linux、Windows 复测，覆盖弱网和频繁换目标，继续观察 SS 尾延迟。

### 5.6 独立复核补充验证

复核基线为 `88f053f5`。以下检查仍在独立 AI 分支使用上面相同的本地回环环境与参考版本。

#### UDP 路径与关联的身份

复现了 Direct 切到 Rule 后规则索引正确更新、路径缓存仍能命中旧计划的情况。
沿用已求得的规则下标、版本及实际目标，路径命中还需匹配接口名称与编号。
即使域名和地址族不变，实际目标切到另一个 IP 或回环也会重新规划。可复用 UDP 关联仍按路径和
出站能力共享，显式网卡须名称及编号同时匹配。未给所有关联增加按目标拆分的限制。

```sh
cargo test --locked --offline -p clash-lib --lib -- app::router:: app::dispatcher:: --test-threads=3
cargo test --locked --offline -p clash-lib --test direct_udp_integration_tests --test composite_rule_integration_tests -- --test-threads=1
cargo test --locked --offline -p clash-lib --no-default-features --lib -- app::router:: app::dispatcher::dispatcher_impl::udp_concurrency_tests:: udp_path_cache_tracks_mode_rule_interface_and_real_endpoint --test-threads=3
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
```

按顺序通过 123、8、75 项及 Clippy。对动态规则和网卡变化使用确定性用例，未切换真实网卡。
SS 来源验证范围为正常回显、地址编解码和首包计数。保留了既有的未匹配域名回复回退逻辑，
尚未保证多目标并发时能还原任意无对应关系的来源。

#### 重载时 Controller 与配置版本一起生效

在单独的候选 Controller 端口上发出真实 HTTP 请求，同时占用新 SOCKS 入站端口，
旧实现在拒绝重载前已返回候选诊断。沿用本项目 DNS 的发布机制，TCP、Unix 套接字与 Windows
命名管道均先完成绑定和就绪检查，等数据面及配置版本提交后才开始服务。失败时原有的取消
分支会释放监听器与等待中的请求。首次启动及恢复旧 Controller 仍直接服务，无逐请求检查。

```sh
cargo test --locked --offline -p clash-lib --test connection_chain_tests -- compiled_routing_and_explanations_follow_the_committed_reload_only --exact
cargo test --locked --offline -p clash-lib --lib -- app::api::runner:: app::api::ipc:: runtime::tests:: --test-threads=2
cargo test --offline --locked -p clash-lib --test api_smoke_tests --test api_resource_tests --test connection_chain_tests --test api_reload_tests -- --test-threads=1
cargo test --locked --offline -p clash-lib --lib -- app::api::ipc::tests::staged_ipc_queues_requests_until_publication --exact
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
```

原先失败的并发读回归通过，另有 55 项单测、38 项集成及 Clippy 通过。Unix IPC 实测在仅允许
IP 回环的隔离环境首次被拒，补充仅允许本次临时目录下的 Unix 套接字后通过。验证了排队请求
在发布前无响应、发布后有响应。Windows 命名管道仅核对了调用路径。

#### 回环目的地与硬性接口约束

参考 clash-rs `binding_for` 对自动探测与指定接口的区分。Chimera 的显式接口约束更严格。
原先指定物理接口仍可为回环目的地创建未绑定套接字，已用合成接口复现。
普通连接、健康检查与 HTTP 下载只将指定的接口视为硬约束。自动出口由套接字层按实际目的地选择，
不将回环送往物理默认出口。通过已有的同一次网卡枚举验证回环地址族与索引，普通出口选择
继续排除回环地址。为本地地址指定不兼容网卡时，TCP 与有明确目的地提示的 UDP 拒绝创建该路径。
IPv4 映射地址按实际地址识别。保留宿主的保护回调，Windows 内置的自动网卡选择单独处理。

原测试用编号为零的虚拟接口，改用真实回环接口并补足双栈解析器的 IPv6 预期。
三项源地址及备选路径测试从无 TUN 组合扩展到默认构建。增加了同名接口换号、物理绑定与
通配 hosts 覆盖节点域名的回归。主解析器真实拨号命中静态 hosts 时优先使用它，
移除映射后才查询专用节点 DNS。独立引导解析器不继承该表。

```sh
cargo test --locked --offline -p clash-lib --lib -- proxy::utils::socket_helpers:: proxy::utils::proxy_connector::direct_connector:: proxy::direct:: app::net:: static_hosts_ proxy::utils::platform:: app::remote_content_manager:: common::http:: --test-threads=2
cargo test --locked --offline -p clash-lib --no-default-features --lib -- proxy::utils::socket_helpers:: proxy::utils::proxy_connector::direct_connector:: proxy::direct:: app::net:: static_hosts_ proxy::utils::platform:: app::remote_content_manager:: common::http:: --test-threads=2
cargo test --offline --locked -p clash-lib --test dns_config_tests --test socket_protection_guard_tests --test direct_udp_integration_tests --test api_probe_tests --test connection_chain_tests -- --test-threads=1
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
```

按顺序通过 186、170、92 项及 Clippy。实际绑定与本地回包在 macOS 验证。Windows 内置保护器的
选择条件由离线测试覆盖，未运行 Windows 或 Android 原生网络调用。

#### TCP 原生转发的容量校验

`copy_bidirectional_with_report_standard` 在选择 Linux splice 前复用缓冲区的参数校验。
两个静默的真实回环 TCP 对端保持连接，零容量须立即得到 `InvalidInput`，不得等待首包。

```sh
cargo test --offline --locked -p clash-lib --lib -- common::io:: --test-threads=2
cargo test --offline --locked -p clash-lib --no-default-features --lib -- common::io:: --test-threads=2
cargo test --offline --locked -p clash-lib --all-features --lib -- common::io:: app::dispatcher:: --test-threads=2
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
```

默认和最小组合各 22 项通过，全功能含 Dispatcher 92 项通过，Clippy 通过。
本机核对了共享入口和原生 TCP 流形态，未执行 Linux 内核 splice。

本节各项补充修复可按提交逐项撤回。整批回退先按逆序撤回本节，再按 5.5 至 5.1 撤回并重建前端。
5.1 至 5.5 的对照采样对应各阶段的代码，最终提交复测单列，不能将不同批次的最佳值拼成一轮。

#### Windows 已连接管道的退出

在 `ad89fc3e` 基础上，将 NamedPipe 每条连接的 Hyper 服务抽成同一段可在内存双工流上验证的实现。
旧逻辑在监听器退出后仍能沿 HTTP/1.1 长连接返回旧规则，且完成重载应答后连接不退出。
监听器现在负责通知所有接受的连接退出，禁止再次调度已缓冲的请求。允许进行中的
`PUT /configs` 完成并返回 204，避免重载等待自己退出。保留 HTTP 升级与 WebSocket 路径重写。

```sh
cargo test --offline --locked -p clash-lib --lib -- app::api::ipc::pipe_connection_tests:: --test-threads=1
cargo test --offline --locked -p clash-lib --no-default-features --lib -- app::api::ipc::pipe_connection_tests:: --test-threads=1
cargo test --offline --locked -p clash-lib --all-features --lib -- app::api::ipc:: app::api::runner:: --test-threads=2
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo test --locked --offline -p clash-lib --test connection_chain_tests -- compiled_routing_and_explanations_follow_the_committed_reload_only --exact
```

前两项回归已先复现失败，额外覆盖同一次写入中连续提交重载与读取请求。
默认与最小组合各通过 3 项，全部功能下 16 项通过，Clippy 及真实 HTTP 重载集成回归通过。
双工流测试覆盖共用的 HTTP 服务，未执行 Windows 系统命名管道的建管、重绑与服务进程测试。
回退时先撤回这项改动，再按前述顺序操作。

#### macOS 双栈 UDP 的临时端口

在 `b3883ae7` 上以 clash-rs 作为本地 Shadowsocks 服务端时，48 组关联中有 1 组目标端
对 3 个编号各收到一次，客户端却没收到回包。该轮没有记录端口，随后 576 次重测没有复现。
以下压力实验能复现相同现象，不足以认定最初那一轮也是同一原因。

在 macOS 27 arm64 上先保持 192 个由测试程序自己申请的 IPv4 通配 UDP 套接字。
另起 SOCKS5 关联，每个发送三个带独立标记的报文到 IPv4 回环地址，逐个校验接收者。
当一个新的双栈套接字直接绑定 `[::]:0` 时，系统可能选中已有 `0.0.0.0` 套接字的端口。
此时三个回包都会交给在先的 IPv4 套接字。三轮各 160 个关联中，开启 IPv6 的 Chimera DIRECT
有 3 组、clash-rs DIRECT 有 5 组发生该现象。通过 clash-rs 服务端中转出现 5 组。
关闭 IPv6 的 Chimera DIRECT、meow-rs DIRECT、经 meow-rs 服务端中转均未观察到冲突。
这组附加负载用于验证机制，不代表日常丢包率。

核对 clash-rs `proxy/utils/socket_helpers.rs` 的未指定目标双栈绑定和 meow-rs
`meow-proxy/src/direct.rs` 的分地址族选择。此处沿用 Chimera 与 clash-rs 的单套接字、
多目标语义，不按首包固定地址族。仅对 macOS 的共享双栈 DIRECT 套接字，用现有 socket2
临时保留 IPv4 空闲端口，在保留期间把双栈套接字绑定到同一端口。若 IPv6 端口已被占用，
最多重新申请 3 次。临时套接字不发包，绑定完成或失败即释放。原有接口约束、
套接字保护回调、指定端口和 IPv4 路径不变。其他系统和两份上游源码均未改。

```sh
cargo fmt -p clash-lib -- --check
cargo test --offline --locked -p clash-lib --lib -- proxy::utils::socket_helpers::tests::dual_stack_udp_keeps_live_ipv4_ports_exclusive --exact --test-threads=1
cargo test --offline --locked -p clash-lib --lib -- proxy::utils::socket_helpers:: proxy::direct:: --test-threads=2
cargo test --offline --locked -p clash-lib --no-default-features --lib -- proxy::utils::socket_helpers:: proxy::direct:: --test-threads=2
cargo test --offline --locked -p clash-lib --all-features --lib -- proxy::utils::socket_helpers:: proxy::direct:: app::dispatcher::dispatcher_impl::udp_concurrency_tests:: --test-threads=2
cargo test --offline --locked -p clash-lib --test direct_udp_integration_tests --test socket_protection_guard_tests -- --test-threads=1
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
```

真实分配器的回归在修复前因端口重复失败。首次实现使用标准库直接绑定，被套接字保护测试拒绝。
改为网络模块统一的 socket2 绑定路径，保留原有检查。修复后 32 个在用端口下，连续 4096 次
新建均未碰撞。默认、最小、全功能定向回归分别通过 27、24、46 项，另有 5 项 DIRECT UDP、
6 项套接字保护、格式检查和 Clippy 通过。
再次为每个构建预先占用 192 个端口，用 SOCKS5 关联做 release 对照。修复前 1024 组中有 9 组
错误投递，修复后 1024 组全部正确。另有 256 组在单一关联内交替发送四个 IPv4 与 IPv6
回环报文，均由同一端口收发，内容、来源与编号正确。未验证其他 macOS 版本、iOS 或特权 TUN。
此修复仅纠正本项目创建的双栈套接字，不能控制其他服务端的端口分配。回退时先撤销本提交。

### AnyTLS 非池化上传帧刷新（4ae9d93e 基线）

发行任务 53012489631 在 AnyTLS 第三轮 32 MiB 上传后等待回执超时。
本地用 BufWriter 复现了同类停顿，未证实远端失败的唯一根因。
参考 clash-rs 624b4265 的 session 写后刷新和 meow-rs 058db74f 的 writer 刷新屏障。
非池化路径在 PSH 完成后刷新，失败则取消双向中继。未调整超时、握手和池化协议。

- 修复前运行 `cargo test --offline --locked -p clash-lib --features anytls --lib -- proxy::anytls::tests::test_open_anytls_stream_relays_data`，等待请求帧 2 秒超时。
- 修复后 `cargo test --offline --locked -p clash-lib --features anytls --lib -- proxy::anytls::` 64 项通过，`cargo fmt --all -- --check` 通过。
- 尚需 Linux Docker 吞吐复测，观察逐帧刷新对吞吐的影响。
