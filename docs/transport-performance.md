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
