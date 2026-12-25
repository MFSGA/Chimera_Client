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
