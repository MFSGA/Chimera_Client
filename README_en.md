# Chimera Client (`clash-rs`)

[中文](README.md) | [English](README_en.md) | [Русский](README_ru.md) | [فارسی](README_fa.md)

> **Chimera Client** is the Rust client core of the Chimera proxy ecosystem.

## Chimera Ecosystem

Arrows from apps to `Chimera_Client` show how each app integrates the core. The client core communicates with `Chimera_Server` over the network. `Proxy_Wiki` provides documentation only.

```mermaid
flowchart LR
  subgraph apps["Apps and devices"]
    direction TB
    desktop["Chimera<br/>Tauri + React"]
    android["AChimera<br/>Android + Kotlin"]
    openwrt["OpenChimera<br/>OpenWrt"]
  end

  client["⭐ This project<br/>Chimera_Client<br/>Rust client core"]
  server["Chimera_Server<br/>Rust server core"]
  service["Chimera_Service<br/>Local privileged service"]
  wiki["Proxy_Wiki<br/>Documentation"]

  desktop -->|Download and manage an optional core| client
  desktop -->|Local IPC / system service management| service
  android -->|clash-lib + UniFFI| client
  openwrt -->|Package and manage| client
  client -->|VLESS / REALITY and other protocols| server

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

**Core build targets**

![Windows](https://img.shields.io/badge/Windows-0078D6?logo=windows&logoColor=white) ![macOS](https://img.shields.io/badge/macOS-000000?logo=apple&logoColor=white) ![Linux](https://img.shields.io/badge/Linux-FCC624?logo=linux&logoColor=black)

- [Chimera](https://github.com/MFSGA/Chimera) — A desktop proxy manager built with Tauri, React and Rust. It can download and manage Chimera Client.
- [Chimera_Client](https://github.com/MFSGA/Chimera_Client) — The Rust client core in this repository. Its architecture draws on `clash-rs` and supports desktop, Android and OpenWrt integrations.
- [Chimera_Server](https://github.com/MFSGA/Chimera_Server) — A Rust server core aiming for partial Xray compatibility, with development focused on inbound connections.
- [Chimera_Service](https://github.com/MFSGA/Chimera_Service) — A local privileged service that handles system networking and manages proxy core processes.
- [AChimera](https://github.com/MFSGA/AChimera) — A Kotlin Android client that depends on this repository’s `clash-lib` and calls Rust through UniFFI.
- [OpenChimera](https://github.com/MFSGA/OpenChimera) — Packages Chimera Client for OpenWrt with UCI configuration and procd service management.
- [Proxy_Wiki](https://github.com/MFSGA/Proxy_WIKI) — Project, protocol and deployment documentation. [Read online](https://mfsga.github.io/Proxy_WIKI/)

## Project Overview

Chimera Client is a Rust reimplementation of the Clash proxy client stack. The goal is to stay as compatible as practical with Clash / Mihomo configuration style and operational workflow, while taking advantage of Rust's stronger type safety, async runtime, observability, and cross-platform maintainability.

The current codebase mainly follows the architecture of upstream [`clash-rs`](https://github.com/Watfaq/clash-rs) and continues extending protocols, runtime behavior, and control interfaces for Chimera-specific needs. The project already includes core modules such as the CLI, configuration parsing, runtime assembly, DNS, routing, inbound and outbound management, proxy protocols, TUN, REST API, and hot reload.

## Protocol Compatibility Matrix

| Capability | Status |
| --- | --- |
| VLESS + REALITY + TCP | Stable |
| XHTTP | Stable |
| TUN | Stable |
| DNS resolver / listener / Fake IP | Stable |
| REST API | Stable |
| Clash / Mihomo configuration compatibility | Partial |
| VMess | Experimental |

This is a snapshot of the current repository implementation. Platform, Cargo feature, and configuration combinations may affect actual availability.

## Project Goals

- **Clash-compatible configuration experience**: keep the familiar YAML workflow and continue expanding support for proxies, proxy groups, rules, DNS, TUN, profiles, and external controller APIs.
- **Rust-native runtime**: build on `tokio`, strong typing, structured error handling, and `tracing` to improve reliability and maintainability.
- **Modular proxy core**: keep DNS, router, dispatcher, inbound, outbound, profile, and API responsibilities separated so they can be developed and tested independently.
- **Cross-platform and embeddable direction**: `clash-netstack` provides a smoltcp-based network stack, but its README says it is not intended for production use. `clash-ffi` is still a scaffold and does not expose a usable FFI. AChimera maintains its own UniFFI bindings for `clash-lib`. See the [workspace package maturity table](docs/workspace-package-maturity.md) for current product, scaffold, experimental, and vendored-support boundaries.

## Current and In-Progress Capabilities

- XHTTP
- VLESS + Reality + TCP
- Trojan + TLS + WebSocket
- Hysteria2
- **[Tsubasa Streams](docs/tsubasa.md)** · Default builds include `tsubasa` for TCP and UDP. The transport has a noncommercial license.
- SOCKS5 inbound / outbound
- HTTP / Mixed listening ports
- TUN mode
- DNS resolver, DNS listener, Fake IP, and DNS filtering
- Proxy groups, including Selector, URLTest, and Fallback
- REST API controller
- Configuration hot reload
- MMDB, ASN MMDB, and Geosite download / lookup
- TLS crypto provider selection through `aws-lc-rs` or `ring`

Some modules are still being completed. Protocol compatibility, cross-platform behavior, and test coverage will continue improving as development progresses.

## Runtime Flow

Start the client with:

```bash
cargo run -p clash-rs -- -c config.yaml
```

Startup flow:

1. `clash-bin` parses CLI arguments with `clap`.
2. If the config file does not exist, the CLI creates a minimal file whose default content is `port: 7890`.
3. If `-t` or `--test-config` is passed, the process only parses the config and returns the validation result.
4. During normal startup, `clash-bin` calls `clash-lib::start_scaffold`.
5. `clash-lib` creates a Tokio runtime, parses the YAML configuration, and converts it into the internal runtime config.
6. The core initializes logging, cache, DNS resolver, outbound manager, router, dispatcher, authenticator, inbound manager, DNS listener, TUN runner, and REST API runner.
7. The runtime listens for Ctrl+C or an internal shutdown token and supports config hot reload through the API.

Common commands:

```bash
cargo run -p clash-rs -- -c config.yaml
cargo run -p clash-rs -- --config config.yaml --directory .
cargo run -p clash-rs -- -t -c config.yaml
cargo run -p clash-rs -- --version
```

Compatibility mode is off by default, and an omitted `mmdb` does not trigger a `Country.mmdb` download. Configure an available `mmdb` file when using `GEOIP` rules or DNS GeoIP fallback. Passing `--compatibility` supplies `Country.mmdb` and `geosite.dat` in compatibility mode and may download missing files.

## Feature Design

The project uses Cargo features to control optional functionality. Common features include:

- `tls`: enable Rustls / Tokio Rustls TLS support.
- `ws`: enable WebSocket transport.
- `trojan`: enable Trojan protocol support.
- `hysteria`: enable Hysteria / Hysteria2 QUIC / H3 support.
- `reality`: enable Reality transport support.
- `tun`: enable TUN, netstack, and system routing support.
- `port`, `http_port`, `mixed_port`: enable HTTP / Mixed listening ports.
- `aws-lc-rs`, `ring`: choose the underlying crypto provider.
- `tproxy`, `redir`: transparent proxy related features.

`clash-bin` enables `standard`, `aws-lc-rs`, `tsubasa`, `dashboard` and `mcp` by default. The local MCP endpoint stays off until configured. Active checks require separate consent. The `standard` feature pulls in `trojan`, `ws`, `tls`, `hysteria`, `reality`, `port`, `tun`, and other core capabilities.

## Development Commands

```bash
cargo check --all
cargo build
cargo run -p clash-rs -- -c config.yaml
cargo fmt
cargo clippy --all-targets --all-features
cargo test --all
```

Run a single crate or a focused test:

```bash
cargo test -p clash-lib
cargo test -p clash-lib put_configs_reloads_runtime_from_file
```

Run CI-like tests:

```bash
CLASH_RS_CI=true cargo test --all --all-features
```

## Current Notes

- The project is still evolving quickly. Some protocols, platform behavior, and API behavior still need follow-up work.
- The Rust edition is `2024`.
- During development, it is recommended to run `cargo check --all` first, then `cargo fmt`, `cargo clippy --all-targets --all-features`, and `cargo test --all` according to the scope of the change.
- When changing config, DNS, routing, proxy behavior, or runtime lifecycle code, prefer adding focused tests to protect reload and controller behavior.
- TUN, Reality, Hysteria2, WebSocket, TLS, and similar features depend on Cargo features and platform environment. Debugging them usually requires checking build features, system permissions, and network conditions together.

## Roadmap

1. Organize the project wiki.
2. Continue improving Clash / Mihomo configuration compatibility so common real-world configs can be parsed and converted reliably.
3. Strengthen protocol implementations, especially VLESS Reality, Trojan, Hysteria2, WebSocket, TLS, and UDP behavior.
4. Improve handling of TUN, DNS hijack, Fake IP, and system routing differences across Windows, Linux, and macOS.
5. Improve REST API compatibility with Clash / Mihomo controllers.
6. Expand integration tests to cover config loading, hot reload, rule matching, DNS, inbound listeners, and outbound dialing flows.

## Contributing

#### If you run into usage problems or implementation issues, issues and PRs are welcome.
#### Even if you are completely new to computing, please read the [wiki](https://mfsga.github.io/Proxy_WIKI/) first and then ask targeted questions. I will reply when time allows.
#### One of the major goals of this project is also to attract more developers to participate.

## If this project helps you, a star is welcome 🧡
