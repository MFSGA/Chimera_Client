#![allow(dead_code)]

pub const LOCAL_ADDR: &str = "127.0.0.1";

pub const IMAGE_TROJAN_GO: &str = "p4gefau1t/trojan-go:latest";
pub const IMAGE_VLESS: &str = "v2fly/v2fly-core:v4.45.2";
pub const IMAGE_VMESS: &str = "v2fly/v2fly-core:v4.45.2";
pub const IMAGE_XRAY: &str = "teddysun/xray:26.3.27";
pub const IMAGE_SOCKS5: &str = "v2fly/v2fly-core:v4.45.2";
pub const IMAGE_HYSTERIA: &str = "tobyxdd/hysteria:latest";
pub const IMAGE_SINGBOX: &str = "ghcr.io/sagernet/sing-box:v1.13.8";
pub const IMAGE_SS_RUST: &str = "teddysun/shadowsocks-rust:alpine-1.22.0";
pub const IMAGE_SHADOW_TLS: &str = "ghcr.io/ihciah/shadow-tls:latest";
#[cfg(all(feature = "ssh", docker_test))]
pub const IMAGE_OPENSSH: &str = "docker.io/linuxserver/openssh-server@sha256:\
     b07414bb329b86a00525c9256711a7855fc3a369e9f62c36f1de8d1923197580";
#[cfg(feature = "shadowquic")]
pub const IMAGE_SHADOWQUIC: &str = "ghcr.io/spongebob888/shadowquic@sha256:\
     753e3993fc9b8d7b33ccf82be1ac889e9f63b77fb0b15af668ab4f5a5b6252ff";
pub const IMAGE_OBFS: &str = "gists/simple-obfs:latest";
#[cfg(feature = "wireguard")]
pub const IMAGE_WG: &str = "lscr.io/linuxserver/wireguard:1.0.20210914-legacy";

#[cfg(all(docker_test, throughput_test))]
pub const IMAGE_NETEM: &str = "nicolaka/netshoot:latest";

/// Only for netem (50 ms delay, 1% loss). Three bidirectional 32 MiB runs
/// would need over 13 Mbps to fit the 120 s Docker deadline. A smaller payload
/// changes the share of startup costs, so 32 MiB results are not comparable.
#[cfg(all(docker_test, throughput_test))]
pub const E2E_NETEM_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
