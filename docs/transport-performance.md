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
