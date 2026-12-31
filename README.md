# Chimera Client (`clash-rs`)

[中文](README.md) | [English](README_en.md) | [Русский](README_ru.md) | [فارسی](README_fa.md)

> **Chimera Client** 是 Chimera 代理生态的 Rust 客户端核心。

## Chimera Ecosystem

图中，应用指向 `Chimera_Client` 的箭头表示集成方式。客户端核心通过网络协议与 `Chimera_Server` 通信。`Proxy_Wiki` 只提供文档，不参与运行。

```mermaid
flowchart LR
  subgraph apps["应用与设备"]
    direction TB
    desktop["Chimera<br/>Tauri + React"]
    android["AChimera<br/>Android + Kotlin"]
    openwrt["OpenChimera<br/>OpenWrt"]
  end

  client["⭐ 当前项目<br/>Chimera_Client<br/>Rust 客户端核心"]
  server["Chimera_Server<br/>Rust 服务端核心"]
  service["Chimera_Service<br/>本地特权服务"]
  wiki["Proxy_Wiki<br/>生态文档"]

  desktop -->|下载和管理可选核心| client
  desktop -->|本地 IPC / 系统服务管理| service
  android -->|clash-lib + UniFFI| client
  openwrt -->|打包与管理| client
  client -->|VLESS / REALITY 等| server

  classDef app fill:#eaf2ff,stroke:#5b8def,color:#17365d,stroke-width:1.5px
  classDef core fill:#e9f8ef,stroke:#36a269,color:#17452b,stroke-width:1.5px
  classDef serverNode fill:#fff1e6,stroke:#e58a3a,color:#5c3214,stroke-width:1.5px
  classDef docs fill:#f3eaff,stroke:#9b70d6,color:#38245c,stroke-width:1.5px
  classDef current fill:#dceaff,stroke:#1769ff,color:#082f6b,stroke-width:3px
  class desktop,android,openwrt app
  class client current
  class service core
  class server serverNode
  class wiki docs
```

**核心构建平台**

![Windows](https://img.shields.io/badge/Windows-0078D6?logo=windows&logoColor=white) ![macOS](https://img.shields.io/badge/macOS-000000?logo=apple&logoColor=white) ![Linux](https://img.shields.io/badge/Linux-FCC624?logo=linux&logoColor=black)

- [Chimera](https://github.com/MFSGA/Chimera) — 使用 Tauri、React 和 Rust 开发的桌面代理管理应用，可下载并管理 Chimera Client。
- [Chimera_Client](https://github.com/MFSGA/Chimera_Client) — 本仓库提供的 Rust 客户端核心，架构参考 `clash-rs`，供桌面端、Android 和 OpenWrt 集成。
- [Chimera_Server](https://github.com/MFSGA/Chimera_Server) — Rust 服务端核心，目标是与 Xray 部分兼容，目前重点完善入站能力。
- [Chimera_Service](https://github.com/MFSGA/Chimera_Service) — 本地特权服务，负责系统级网络操作和代理核心进程管理。
- [AChimera](https://github.com/MFSGA/AChimera) — 使用 Kotlin 开发的 Android 客户端，依赖本仓库的 `clash-lib`，通过 UniFFI 调用 Rust 接口。
- [OpenChimera](https://github.com/MFSGA/OpenChimera) — 为 OpenWrt 打包 Chimera Client，通过 UCI 配置核心，通过 procd 管理服务。
- [Proxy_Wiki](https://github.com/MFSGA/Proxy_WIKI) — 项目、协议和部署文档。[在线阅读](https://mfsga.github.io/Proxy_WIKI/)

## 项目简介

Chimera Client 是一个使用 Rust 重新实现 Clash 网络代理栈的客户端项目。项目目标是在尽量兼容 Clash / Mihomo 配置与使用习惯的基础上，利用 Rust 生态提供更强的类型安全、异步运行时能力、可观测性和跨平台维护能力。

当前代码主要参考上游 [`clash-rs`](https://github.com/Watfaq/clash-rs) 的架构，并围绕 Chimera 的需求继续补齐协议、运行时和控制接口。项目已经包含 CLI、配置解析、运行时装配、DNS、路由、出入站管理、代理协议、TUN、REST API 和热重载等核心模块。

## 协议兼容矩阵

| 能力 | 状态 |
| --- | --- |
| VLESS + REALITY + TCP | Stable |
| XHTTP | Stable |
| TUN | Stable |
| DNS resolver / listener / Fake IP | Stable |
| REST API | Stable |
| Clash / Mihomo 配置兼容 | Partial |
| VMess | Experimental |

状态是当前仓库的实现快照；不同平台、Cargo feature 和配置组合可能影响实际可用范围。

## 项目目标

- **兼容 Clash 配置体验**：继续支持用户熟悉的 YAML 配置方式，并逐步覆盖代理、代理组、规则、DNS、TUN、Profile 和外部控制接口。
- **Rust 原生运行时**：基于 `tokio` 构建异步网络运行时，使用强类型、结构化错误和 `tracing` 日志提升可靠性与可维护性。
- **模块化代理核心**：将 DNS、路由、Dispatcher、Inbound、Outbound、Profile、API 等能力拆分为独立模块，便于分阶段开发和测试。
- **跨平台与可嵌入方向**：`clash-netstack` 提供基于 smoltcp 的网络栈，但其 README 明确注明不面向生产使用。`clash-ffi` 目前仍是脚手架，不提供可用的 FFI 接口。Android 端使用的 `clash-lib` UniFFI 绑定由 AChimera 单独维护。工作区各包的成熟度与支持边界见[工作区包成熟度表](docs/workspace-package-maturity.md)。

## 当前支持与开发中的能力

- XHTTP
- VLESS + Reality + TCP
- Trojan + TLS + WebSocket
- Hysteria2
- **[Tsubasa Streams](docs/tsubasa.md)** · 默认构建包含 `tsubasa`，支持 TCP 和 UDP 复用。传输依赖采用非商业许可证。
- SOCKS5 入站 / 出站
- HTTP / Mixed 监听端口
- TUN 模式
- DNS resolver、DNS listener、Fake IP 与 DNS 过滤
- 代理组，包括 Selector、URLTest、Fallback
- REST API 控制接口
- 配置文件热重载
- MMDB、ASN MMDB、Geosite 下载和查询
- 基于 `aws-lc-rs` 或 `ring` 的 TLS crypto provider 配置

部分模块仍在持续补齐中，协议兼容性、跨平台行为和测试覆盖会随着开发继续完善。

## 运行流程

用户通过 `clash-rs` 启动客户端：

```bash
cargo run -p clash-rs -- -c config.yaml
```

启动流程概览：

1. `clash-bin` 使用 `clap` 解析命令行参数。
2. 如果配置文件不存在，会自动生成一个最小配置文件，默认内容为 `port: 7890`。
3. 如果传入 `-t` 或 `--test-config`，程序只解析配置并返回校验结果。
4. 正常启动时，`clash-bin` 调用 `clash-lib::start_scaffold`。
5. `clash-lib` 创建 Tokio runtime，解析 YAML 配置并转换为内部配置结构。
6. 核心库初始化日志、缓存、DNS resolver、出站管理器、路由器、Dispatcher、认证器、入站管理器、DNS listener、TUN runner 和 REST API runner。
7. 运行时监听 Ctrl+C 或内部 shutdown token，并支持通过 API 触发配置热重载。

常用参数：

```bash
cargo run -p clash-rs -- -c config.yaml
cargo run -p clash-rs -- --config config.yaml --directory .
cargo run -p clash-rs -- -t -c config.yaml
cargo run -p clash-rs -- --version
```

默认不启用兼容模式，也不会为未配置的 `mmdb` 下载 `Country.mmdb`。使用 `GEOIP` 规则或 DNS GeoIP fallback 时，请配置可用的 `mmdb` 文件。传入 `--compatibility` 会按兼容模式补齐 `Country.mmdb` 和 `geosite.dat`，缺少文件时可能触发下载。

## 局域网代理

局域网代理需要同时显式开启访问权限并监听非回环地址：

```yaml
allow-lan: true
bind-address: 0.0.0.0

port: 7890
socks-port: 7891
mixed-port: 7892

# 对局域网开放时建议配置认证。
authentication:
  - "proxy-user:replace-with-a-strong-password"
```

其他设备应使用运行 Chimera 的电脑在局域网中的 IPv4 地址，而不是 `127.0.0.1`。控制 API 的 `GET /configs` 会在 `lan-ips` 中返回候选地址。

`bind-address: 0.0.0.0` 本身不会自动允许其他设备访问；`allow-lan: true` 仍然是必需条件。Windows 用户还需要允许 Chimera 通过专用网络防火墙，并确认路由器没有启用客户端隔离。

目前已对 SOCKS5 TCP、HTTP CONNECT 和 Mixed 中的 SOCKS5 TCP 进行真实非回环地址端到端测试。传统 SOCKS、HTTP 和 Mixed 入口尚无独立 UDP 监听，因此暂不宣称支持 SOCKS5 UDP ASSOCIATE。

对应测试：

```bash
cargo test -p clash-lib --test lan_proxy_tests --all-features -- --nocapture
```

## Feature 设计

项目通过 Cargo features 控制可选功能。常见 feature 包括：

- `tls`：启用 Rustls / Tokio Rustls TLS 支持。
- `ws`：启用 WebSocket 传输。
- `trojan`：启用 Trojan 协议。
- `hysteria`：启用 Hysteria / Hysteria2 相关 QUIC / H3 能力。
- `reality`：启用 Reality 传输能力。
- `tun`：启用 TUN、netstack 和系统路由相关能力。
- `port`、`http_port`、`mixed_port`：启用 HTTP / Mixed 监听端口能力。
- `aws-lc-rs`、`ring`：选择底层加密 provider。
- `tproxy`、`redir`：透明代理相关能力。

`clash-bin` 默认启用 `standard`、`aws-lc-rs`、`tsubasa`、`dashboard` 和 `mcp`。[本机 MCP 服务](docs/agent-diagnostics.md#local-mcp)默认关闭，需在配置中显式开启。其中 `standard` 会打开 `trojan`、`ws`、`tls`、`hysteria`、`reality`、`port`、`tun` 等核心能力。

## 开发命令

```bash
cargo check --all
cargo build
cargo run -p clash-rs -- -c config.yaml
cargo fmt
cargo clippy --all-targets --all-features
cargo test --all
```

运行单个 crate 或特定测试：

```bash
cargo test -p clash-lib
cargo test -p clash-lib put_configs_reloads_runtime_from_file
```

CI 风格测试：

```bash
CLASH_RS_CI=true cargo test --all --all-features
```

## 当前注意事项

- 项目仍在快速演进中，部分协议、平台能力和 API 行为还需要继续补齐。
- Rust edition 为 `2024`。
- 开发时建议先运行 `cargo check --all`，再根据改动范围运行 `cargo fmt`、`cargo clippy --all-targets --all-features` 和 `cargo test --all`。
- 修改配置、DNS、路由、代理或运行时生命周期时，优先补充聚焦测试，避免破坏热重载和控制接口行为。
- TUN、Reality、Hysteria2、WebSocket、TLS 等功能依赖 feature 和平台环境，排查问题时需要同时确认构建 feature、系统权限和网络环境。

## 后续方向

1. 整理 wiki
2. 继续补齐 Clash / Mihomo 配置兼容性，确保常见配置可以稳定解析和转换。
3. 强化代理协议实现，特别是 VLESS Reality、Trojan、Hysteria2、WebSocket、TLS 和 UDP 行为。
4. 完善 TUN、DNS hijack、Fake IP 和系统路由在 Windows、Linux、macOS 上的差异处理。
5. 增强 REST API 与 Clash / Mihomo 控制接口兼容性。
6. 扩展集成测试，覆盖配置加载、热重载、规则匹配、DNS、入站监听和出站拨号链路。

## 贡献

#### 有任何使用上的问题，或者代码实现上的问题，欢迎 Issue 以及 PR
#### 即使你是完全的计算机新手小白，在查阅完 [wiki](https://mfsga.github.io/Proxy_WIKI/) 后，再针对性的提问，我会抽出时间一一回复 
#### 本项目另一大目的也也是为了吸引更多的开发者参与其中。

## 如果觉得有帮助，欢迎点个 star 🧡
