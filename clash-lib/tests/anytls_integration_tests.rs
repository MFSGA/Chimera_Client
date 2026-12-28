#![cfg(feature = "anytls")]

use clash_lib::{Config, Options};
use http_body_util::BodyExt;
use std::{
    net::{SocketAddr, TcpListener as StdTcpListener},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

mod common;

use common::{ClashInstance, wait_port_ready};

fn available_listener_ports() -> [u16; 4] {
    let reservations: [StdTcpListener; 4] = std::array::from_fn(|_| {
        StdTcpListener::bind("127.0.0.1:0")
            .expect("failed to reserve AnyTLS listener port")
    });
    reservations.map(|listener| listener.local_addr().unwrap().port())
}

fn start_anytls_pair() -> (ClashInstance, ClashInstance, u16, u16) {
    let [server_api, anytls_port, client_api, socks_port] =
        available_listener_ports();
    // Keep the strict protocol assertions, but reveal the actual failing stage
    // on musl cross runners rather than dismissing missing UDP as a timeout.
    let log_level = if cfg!(all(target_os = "linux", target_env = "musl")) {
        "debug"
    } else {
        "error"
    };
    let cwd =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/config/client");

    let server_config = format!(
        r#"
allow-lan: false
mode: rule
log-level: {log_level}
mmdb: null
external-controller: 127.0.0.1:{server_api}
tun:
  enable: false
listeners:
  - name: anytls-in
    type: anytls
    listen: 127.0.0.1
    port: {anytls_port}
    password: anytls-smoke-test-password
rules:
  - MATCH,DIRECT
"#
    );
    let server = ClashInstance::start(
        Options {
            config: Config::Str(server_config),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![server_api, anytls_port],
    )
    .expect("failed to start AnyTLS server");
    wait_port_ready(anytls_port).expect("AnyTLS server listener not ready");

    let client_config = format!(
        r#"
allow-lan: false
bind-address: 127.0.0.1
socks-port: {socks_port}
mode: rule
log-level: {log_level}
mmdb: null
external-controller: 127.0.0.1:{client_api}
tun:
  enable: false
proxies:
  - name: anytls-simple
    type: anytls
    server: 127.0.0.1
    port: {anytls_port}
    password: anytls-smoke-test-password
    skip-cert-verify: true
    udp: true
rules:
  - MATCH,anytls-simple
"#
    );
    let client = ClashInstance::start(
        Options {
            config: Config::Str(client_config),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![client_api, socks_port],
    )
    .expect("failed to start AnyTLS client");
    wait_port_ready(socks_port).expect("AnyTLS client SOCKS listener not ready");

    (server, client, socks_port, client_api)
}

async fn get_api_json(api_port: u16, path: &str) -> serde_json::Value {
    let url = format!("http://127.0.0.1:{api_port}{path}");
    let request = hyper::Request::builder()
        .uri(&url)
        .header(http::header::AUTHORIZATION, "Bearer clash-rs")
        .method(http::Method::GET)
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .expect("failed to build API GET request");
    let response = common::send_http_request(url.parse().unwrap(), request)
        .await
        .expect("failed to send API GET request");
    assert_eq!(response.status(), http::StatusCode::OK, "GET {path}");
    let body = response
        .collect()
        .await
        .expect("failed to collect API GET response")
        .to_bytes();
    serde_json::from_slice(&body).expect("failed to parse API GET JSON")
}

async fn assert_connected_flow_explain(
    api_port: u16,
    protocol: &str,
    target_port: u16,
    outbound: &str,
) {
    let (flow, decision) = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let flows = get_api_json(api_port, "/flows?include_closed=true").await;
            if let Some(flow) = flows.as_array().and_then(|records| {
                records.iter().find(|flow| {
                    flow["protocol"] == protocol
                        && flow["dstPort"].as_u64() == Some(u64::from(target_port))
                        && flow["flowIds"]
                            .as_array()
                            .is_some_and(|ids| !ids.is_empty())
                })
            }) {
                let flow = flow.clone();
                let flow_ids = flow["flowIds"]
                    .as_array()
                    .expect("tracked AnyTLS flow should expose IDs");
                let decisions =
                    get_api_json(api_port, "/runtime/network/path-decisions").await;
                if let Some(decision) = decisions.as_array().and_then(|records| {
                    records.iter().find(|decision| {
                        flow_ids.iter().any(|id| id == &decision["flowId"])
                            && decision["outcome"] == "connected"
                            && decision["route"]["outbound"] == outbound
                    })
                }) {
                    break (flow, decision.clone());
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("AnyTLS Flow did not produce a connected Explain record");

    let flow_ids = flow["flowIds"]
        .as_array()
        .expect("tracked AnyTLS flow should expose IDs");
    assert!(
        flow_ids
            .iter()
            .any(|flow_id| flow_id == &decision["flowId"])
    );
    let flow_id = decision["flowId"]
        .as_str()
        .expect("AnyTLS Explain record should expose a flow ID");
    let detail = get_api_json(
        api_port,
        &format!("/runtime/network/path-decision/{flow_id}"),
    )
    .await;
    assert_eq!(detail, decision);
}

async fn socks5_connect(proxy_port: u16, target_port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("failed to connect to SOCKS5 listener");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("failed to send SOCKS5 greeting");
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .expect("failed to read SOCKS5 greeting response");
    assert_eq!(greeting, [0x05, 0x00]);

    let [port_hi, port_lo] = target_port.to_be_bytes();
    stream
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_hi, port_lo])
        .await
        .expect("failed to send SOCKS5 CONNECT request");

    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .expect("failed to read SOCKS5 CONNECT response");
    assert_eq!(header[0], 0x05);
    assert_eq!(header[1], 0x00, "SOCKS5 CONNECT was rejected");
    match header[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x03 => {
            let len = stream.read_u8().await.unwrap() as usize;
            let mut rest = vec![0u8; len + 2];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.unwrap();
        }
        atyp => panic!("unexpected SOCKS5 response address type {atyp}"),
    }
    stream
}

async fn socks5_udp_associate(proxy_port: u16) -> (TcpStream, SocketAddr) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("failed to connect to SOCKS5 listener");
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);

    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        .await
        .expect("failed to send SOCKS5 UDP ASSOCIATE request");
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[1], 0x00, "SOCKS5 UDP ASSOCIATE was rejected");
    let relay: SocketAddr = match header[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            let mut port = [0u8; 2];
            stream.read_exact(&mut ip).await.unwrap();
            stream.read_exact(&mut port).await.unwrap();
            (std::net::Ipv4Addr::from(ip), u16::from_be_bytes(port)).into()
        }
        atyp => panic!("unexpected UDP relay address type {atyp}"),
    };
    let relay = if relay.ip().is_unspecified() {
        SocketAddr::from(([127, 0, 0, 1], relay.port()))
    } else {
        relay
    };
    (stream, relay)
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn integration_test_anytls_tcp() {
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to start local HTTP target");
    let target_port = target.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut request = vec![0u8; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nanytls-roundtrip",
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    let (_server, _client, socks_port, api_port) = start_anytls_pair();
    let mut stream = socks5_connect(socks_port, target_port).await;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("failed to send HTTP request through AnyTLS");

    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("timed out reading AnyTLS response")
        .expect("failed to read AnyTLS response");
    target_task.await.expect("HTTP target task failed");

    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.ends_with("anytls-roundtrip"));
    assert_connected_flow_explain(api_port, "tcp", target_port, "anytls-simple")
        .await;
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn integration_test_anytls_udp() {
    let echo = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("failed to start UDP echo target");
    let echo_addr = echo.local_addr().unwrap();
    let echo_received = Arc::new(AtomicBool::new(false));
    let echo_received_for_task = Arc::clone(&echo_received);
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
        echo_received_for_task.store(true, Ordering::Release);
        echo.send_to(&buf[..len], peer).await.unwrap();
    });

    let (_server, _client, socks_port, api_port) = start_anytls_pair();
    let (_control, relay_addr) = socks5_udp_associate(socks_port).await;
    let payload = b"anytls-udp-roundtrip";
    let echo_ip = match echo_addr.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        _ => panic!("expected IPv4 UDP echo address"),
    };
    let mut packet = vec![0x00, 0x00, 0x00, 0x01];
    packet.extend_from_slice(&echo_ip);
    packet.extend_from_slice(&echo_addr.port().to_be_bytes());
    packet.extend_from_slice(payload);

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&packet, relay_addr).await.unwrap();
    if cfg!(all(target_os = "linux", target_env = "musl")) {
        eprintln!(
            "AnyTLS UoT diagnostic: sent SOCKS5 UDP datagram to relay {relay_addr}, target {echo_addr}"
        );
    }
    let mut response = [0u8; 2048];
    let (len, _) = tokio::time::timeout(
        Duration::from_secs(10),
        socket.recv_from(&mut response),
    )
    .await
    .unwrap_or_else(|error| {
        panic!(
            "timed out waiting for AnyTLS UDP response: {error}; echo_server_received_packet={}; echo_task_finished={}",
            echo_received.load(Ordering::Acquire),
            echo_task.is_finished()
        )
    })
    .expect("failed to receive AnyTLS UDP response");
    echo_task.await.expect("UDP echo task failed");

    assert!(len >= 10, "SOCKS5 UDP response header is truncated");
    assert_eq!(&response[10..len], payload);
    assert_connected_flow_explain(
        api_port,
        "udp",
        echo_addr.port(),
        "anytls-simple",
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn integration_test_anytls_udp_isolates_destinations_for_one_client() {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_server, _client, socks_port, api_port) = start_anytls_pair();
    common::wait_for_initial_network_recovery(api_port).await;
    let session = common::Socks5UdpSession::connect(socks_port).await;

    // UoT fixes the target at dial time. The second request must reach B,
    // then the same client must still be able to use A.
    for (seq, target) in [(1, &a), (2, &b), (3, &a)] {
        let addr = target.local_addr().unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            session.send_ipv4(&[seq], [127, 0, 0, 1], addr.port()).await;
            let mut buf = [0; 8];
            let (len, peer) = target.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], &[seq]);
            target.send_to(&buf[..len], peer).await.unwrap();
            let (body, src) = session.recv().await;
            assert_eq!(body, [seq]);
            assert_eq!(src, addr.to_string());
        })
        .await
        .unwrap_or_else(|_| {
            panic!("AnyTLS datagram {seq} did not round-trip via {addr}")
        });
    }
}
