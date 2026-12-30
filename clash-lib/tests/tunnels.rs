mod common;

use clash_lib::{Config, Options};
use common::{ClashInstance, wait_port_ready};
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

#[test]
fn reject_invalid_tunnels() {
    for entry in [
        "tcp,127.0.0.1:8080",
        "tcp,127.0.0.1:8080,example.org:80,DIRECT,extra",
        "icmp,127.0.0.1:8080,example.org:80",
        "tcp,127.0.0.1:99999,example.org:80",
        "udp,127.0.0.1:8080,:53",
        "tcp,127.0.0.1:8080,example.org/path:80",
        "udp,127.0.0.1:8080,[::1]:65536",
        "udp,127.0.0.1:8080,example.org:53,missing",
    ] {
        assert!(
            Config::Str(format!("tunnels: [{entry:?}]"))
                .try_parse()
                .is_err(),
            "{entry}"
        );
    }
    for entries in [
        r#"["tcp/udp,127.0.0.1:8080,a:80", "udp,127.0.0.1:8080,b:53"]"#,
        r#"[{network: [], address: "127.0.0.1:8080", target: "a:80"}]"#,
        r#"[{network: [tcp], address: "127.0.0.1:8080", target: "a:80", typo: DIRECT}]"#,
    ] {
        assert!(
            Config::Str(format!("tunnels: {entries}"))
                .try_parse()
                .is_err(),
            "{entries}"
        );
    }
}

#[test]
fn tunnel_proxy_must_resolve_to_a_static_outbound_or_group() {
    let config = |name| {
        Config::Str(format!(
            r#"
proxy-providers:
  upstream: {{ type: file, path: nodes.yaml, health-check: {{ enable: false }} }}
proxy-groups:
  - {{ name: selected, type: select, use: [upstream] }}
tunnels: ["tcp,127.0.0.1:8080,example.org:80,{name}"]
"#
        ))
        .try_parse()
    };
    config("selected").expect("tunnel can select a provider-backed group");
    assert!(config("missing").is_err());
}

#[cfg(any(
    feature = "tuic",
    feature = "shadowquic",
    feature = "naive",
    feature = "tailscale",
    feature = "onion"
))]
#[test]
fn outbounds_reject_unsupported_proxy_chains() {
    for fields in [
        #[cfg(feature = "tuic")]
        "type: tuic, uuid: 00000000-0000-0000-0000-000000000000",
        #[cfg(feature = "shadowquic")]
        "type: shadowquic, username: test, server-name: localhost",
        #[cfg(feature = "naive")]
        "type: naive, username: test",
        #[cfg(feature = "tailscale")]
        "type: tailscale",
        #[cfg(feature = "onion")]
        "type: tor",
    ] {
        for key in ["dialer-proxy", "connect-via"] {
            let config = format!(
                "proxies: [{{name: endpoint, server: localhost, port: 443, password: test, {fields}, {key}: REJECT}}]"
            );
            let error = Config::Str(config)
                .try_parse()
                .err()
                .unwrap_or_else(|| panic!("accepted {key} for {fields}"));
            assert!(error.to_string().contains("dialer-proxy"), "{error}");
        }
    }
}

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

// Reserve the same port on both transports before passing it to the core.
async fn reserve() -> (TcpListener, UdpSocket, u16) {
    loop {
        let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = UdpSocket::bind((LOCAL, port)).await {
            return (tcp, udp, port);
        }
    }
}

async fn tcp_echo(port: u16, message: &[u8]) -> std::io::Result<()> {
    let mut client = TcpStream::connect((LOCAL, port)).await?;
    client.write_all(message).await?;
    let mut reply = vec![0; message.len()];
    client.read_exact(&mut reply).await?;
    assert_eq!(reply, message);
    Ok(())
}

async fn udp_echo(port: u16, message: &[u8]) -> std::io::Result<()> {
    let client = UdpSocket::bind((LOCAL, 0)).await?;
    client.connect((LOCAL, port)).await?;
    client.send(message).await?;
    let mut reply = [0; 128];
    let len = client.recv(&mut reply).await?;
    assert_eq!(&reply[..len], message);
    Ok(())
}

async fn forwards(port: u16) {
    timeout(Duration::from_secs(5), async {
        tcp_echo(port, b"TCP forwarded").await.unwrap();
        udp_echo(port, b"UDP forwarded").await.unwrap();
    })
    .await
    .unwrap();
}

async fn rejects(port: u16) {
    // The inbound must still accept connections, even when its outbound rejects
    // them.
    wait_port_ready(port).unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(3), tcp_echo(port, b"rejected")).await,
        Ok(Err(_))
    ));
    let response =
        timeout(Duration::from_millis(400), udp_echo(port, b"rejected")).await;
    assert!(!matches!(response, Ok(Ok(()))));
}

async fn echo_server() -> u16 {
    let (tcp, udp, target) = reserve().await;
    let (_tcp_echo, _udp_echo) = (
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        }),
        tokio::spawn(async move {
            let mut buf = [0; 256];
            while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                udp.send_to(&buf[..len], peer).await.unwrap();
            }
        }),
    );

    target
}

async fn start(config: String) -> (tempfile::TempDir, ClashInstance) {
    let dir = tempfile::tempdir().unwrap();
    let (_, _, api) = reserve().await;
    let config = format!(
        "mmdb: null\nmode: rule\nexternal-controller: {LOCAL}:{api}\n{config}"
    );
    let instance = ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![api],
    )
    .unwrap();
    (dir, instance)
}

#[tokio::test]
async fn tunnel_honors_proxy_override_and_normal_routing() {
    let target = echo_server().await;
    let (tcp, udp, pinned) = reserve().await;
    let (_, _, routed) = reserve().await;
    drop((tcp, udp));
    let (_dir, _instance) = start(format!(
        r#"
rules: ["MATCH,REJECT"]
tunnels:
  - {{ network: [tcp, udp], address: "{LOCAL}:{pinned}", target: "{LOCAL}:{target}", proxy: DIRECT }}
  - "tcp/udp,{LOCAL}:{routed},{LOCAL}:{target}"
"#
    )).await;
    wait_port_ready(pinned).unwrap();
    forwards(pinned).await;
    rejects(routed).await;
}

#[tokio::test]
async fn tunnel_udp_survives_an_unavailable_interface_for_one_client() {
    let target = echo_server().await;
    let client = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let source_port = client.local_addr().unwrap().port();
    let (_, _, tunnel) = reserve().await;
    let (_dir, _instance) = start(format!(
        r#"
rules:
  - SRC-PORT,{source_port},DIRECT,interface=chimera-missing-egress-test-iface
  - MATCH,DIRECT
tunnels: ["tcp/udp,{LOCAL}:{tunnel},{LOCAL}:{target}"]
"#
    ))
    .await;
    wait_port_ready(tunnel).unwrap();
    client.send_to(b"denied", (LOCAL, tunnel)).await.unwrap();
    let mut reply = [0; 64];
    assert!(
        timeout(Duration::from_millis(400), client.recv_from(&mut reply))
            .await
            .is_err()
    );
    forwards(tunnel).await;
}

#[cfg(any(feature = "anytls", feature = "hysteria"))]
async fn round_trip(protocol: &str, options: &str) {
    let target = echo_server().await;
    let (_, _, edge) = reserve().await;
    let (_server_dir, _server) = start(format!(
        r#"
listeners:
  - name: edge
    type: {protocol}
    listen: {LOCAL}
    port: {edge}
    password: local-test
rules: ["MATCH,DIRECT"]
"#
    ))
    .await;
    let (_, _, port) = reserve().await;
    let (_client_dir, _client) = start(format!(
        r#"
proxies:
  - name: hop
    type: {protocol}
    server: {LOCAL}
    port: {edge}
    password: local-test
    sni: localhost
    skip-cert-verify: true
    {options}
tunnels:
  - "tcp/udp,{LOCAL}:{port},{LOCAL}:{target},hop"
rules: ["MATCH,REJECT"]
"#
    ))
    .await;
    wait_port_ready(port).unwrap();
    forwards(port).await;
    forwards(port).await;
}

#[cfg(feature = "hysteria")]
#[tokio::test]
async fn hysteria2_tcp_and_udp() {
    round_trip("hysteria2", "").await;
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn anytls_profile_with_pool_enabled() {
    round_trip(
        "anytls",
        "udp: true\n    client-fingerprint: chrome\n    min-idle-session: 1",
    )
    .await;
}
