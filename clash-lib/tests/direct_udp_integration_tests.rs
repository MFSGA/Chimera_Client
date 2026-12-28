use clash_lib::{Config, Options};
use std::{net::TcpListener as StdTcpListener, path::PathBuf, time::Duration};
use tokio::net::UdpSocket;

mod common;

use common::{ClashInstance, Socks5UdpSession, wait_for_initial_network_recovery};

fn available_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve test port")
        .local_addr()
        .expect("failed to inspect test port")
        .port()
}

fn start_direct_udp_client_with_controller() -> (ClashInstance, u16, u16) {
    let api_port = available_port();
    let socks_port = available_port();
    let config = format!(
        r#"allow-lan: false
bind-address: 127.0.0.1
socks-port: {socks_port}
mode: direct
log-level: error
mmdb: null
external-controller: 127.0.0.1:{api_port}
secret: clash-rs
tun:
  enable: false
proxies:
  - {{name: DIRECT_alias, type: direct}}
rules:
  - MATCH,DIRECT
"#
    );
    let cwd =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/config/client");
    let clash = ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![api_port, socks_port],
    )
    .expect("failed to start DIRECT UDP client");
    (clash, socks_port, api_port)
}

fn start_direct_udp_client() -> (ClashInstance, u16) {
    let (clash, socks, _) = start_direct_udp_client_with_controller();
    (clash, socks)
}

async fn spawn_echo_server() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("failed to bind UDP echo server");
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            if socket.send_to(&buf[..len], peer).await.is_err() {
                break;
            }
        }
    });
    port
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn ref_compat_udp_one_client_preserves_multiple_destinations() {
    let (_clash, socks_port) = start_direct_udp_client();
    let port_a = spawn_echo_server().await;
    let port_b = spawn_echo_server().await;
    let client = Socks5UdpSession::connect(socks_port).await;

    client.send_ipv4(b"to-a", [127, 0, 0, 1], port_a).await;
    client.send_ipv4(b"to-b", [127, 0, 0, 1], port_b).await;

    let timeout = Duration::from_secs(5);
    let first = tokio::time::timeout(timeout, client.recv())
        .await
        .expect("timed out waiting for first UDP response");
    let second = tokio::time::timeout(timeout, client.recv())
        .await
        .expect("timed out waiting for second UDP response");

    let expected_a = format!("127.0.0.1:{port_a}");
    let expected_b = format!("127.0.0.1:{port_b}");
    let replies = [first, second];

    assert!(replies.iter().any(|(data, source)| {
        data.as_slice() == b"to-a" && source == &expected_a
    }));
    assert!(replies.iter().any(|(data, source)| {
        data.as_slice() == b"to-b" && source == &expected_b
    }));
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn ref_compat_udp_sessions_are_isolated_by_client() {
    let (_clash, socks_port) = start_direct_udp_client();
    let echo_port = spawn_echo_server().await;
    let client_a = Socks5UdpSession::connect(socks_port).await;
    let client_b = Socks5UdpSession::connect(socks_port).await;

    client_a
        .send_ipv4(b"from-a", [127, 0, 0, 1], echo_port)
        .await;
    client_b
        .send_ipv4(b"from-b", [127, 0, 0, 1], echo_port)
        .await;

    let timeout = Duration::from_secs(5);
    let (data_a, source_a) = tokio::time::timeout(timeout, client_a.recv())
        .await
        .expect("client A timed out");
    let (data_b, source_b) = tokio::time::timeout(timeout, client_b.recv())
        .await
        .expect("client B timed out");

    let expected_source = format!("127.0.0.1:{echo_port}");
    assert_eq!(data_a, b"from-a");
    assert_eq!(data_b, b"from-b");
    assert_eq!(source_a, expected_source);
    assert_eq!(source_b, expected_source);
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn global_selector_change_retires_the_previous_udp_association() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty, Full};

    let api_port = available_port();
    let socks_port = available_port();
    let config = format!(
        r#"allow-lan: false
bind-address: 127.0.0.1
socks-port: {socks_port}
mode: global
log-level: error
mmdb: null
external-controller: 127.0.0.1:{api_port}
secret: clash-rs
tun:
  enable: false
proxies:
  - {{name: DIRECT_alias, type: direct}}
  - {{name: REJECT_alias, type: reject}}
"#
    );
    let cwd =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/config/client");
    let _clash = ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![api_port, socks_port],
    )
    .expect("failed to start GLOBAL selector UDP client");
    wait_for_initial_network_recovery(api_port).await;

    let select_uri: hyper::Uri =
        format!("http://127.0.0.1:{api_port}/proxies/GLOBAL")
            .parse()
            .unwrap();
    let select_request = hyper::Request::builder()
        .method("PUT")
        .uri(select_uri.clone())
        .header("Authorization", "Bearer clash-rs")
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(r#"{"name":"DIRECT"}"#)))
        .unwrap();
    let select_response = common::send_http_request(select_uri, select_request)
        .await
        .expect("failed to select the initial GLOBAL outbound");
    let select_status = select_response.status();
    let select_body = select_response
        .into_body()
        .collect()
        .await
        .expect("failed to collect GLOBAL selector response")
        .to_bytes();
    assert_eq!(
        select_status,
        http::StatusCode::ACCEPTED,
        "GLOBAL selector response: {}",
        String::from_utf8_lossy(&select_body)
    );

    let echo_port = spawn_echo_server().await;
    let client = Socks5UdpSession::connect(socks_port).await;
    client
        .send_ipv4(b"before-switch", [127, 0, 0, 1], echo_port)
        .await;
    let (reply, _) = tokio::time::timeout(Duration::from_secs(5), client.recv())
        .await
        .expect("DIRECT UDP response timed out");
    assert_eq!(reply, b"before-switch");

    let select_uri: hyper::Uri =
        format!("http://127.0.0.1:{api_port}/proxies/GLOBAL")
            .parse()
            .unwrap();
    let select_request = hyper::Request::builder()
        .method("PUT")
        .uri(select_uri.clone())
        .header("Authorization", "Bearer clash-rs")
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(r#"{"name":"REJECT"}"#)))
        .unwrap();
    let select_response = common::send_http_request(select_uri, select_request)
        .await
        .expect("failed to change the GLOBAL outbound");
    let select_status = select_response.status();
    let select_body = select_response
        .into_body()
        .collect()
        .await
        .expect("failed to collect GLOBAL selector response")
        .to_bytes();
    assert_eq!(
        select_status,
        http::StatusCode::ACCEPTED,
        "GLOBAL selector response: {}",
        String::from_utf8_lossy(&select_body)
    );

    client
        .send_ipv4(b"after-switch", [127, 0, 0, 1], echo_port)
        .await;
    let flows = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let uri: hyper::Uri =
                format!("http://127.0.0.1:{api_port}/flows?include_closed=true")
                    .parse()
                    .unwrap();
            let request = hyper::Request::builder()
                .uri(uri.clone())
                .header("Authorization", "Bearer clash-rs")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let response = common::send_http_request(uri, request)
                .await
                .expect("failed to query UDP flow history");
            assert_eq!(response.status(), http::StatusCode::OK);
            let body = response
                .into_body()
                .collect()
                .await
                .expect("failed to collect UDP flow history")
                .to_bytes();
            let flows: serde_json::Value =
                serde_json::from_slice(&body).expect("invalid UDP flow JSON");
            if flows.as_array().is_some_and(|records| {
                records.iter().any(|flow| {
                    flow["protocol"] == "udp"
                        && flow["dstPort"].as_u64() == Some(u64::from(echo_port))
                        && flow["endReasons"]["outboundChanged"]
                            .as_u64()
                            .unwrap_or_default()
                            > 0
                })
            }) {
                break flows;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("old UDP association was not retired after GLOBAL selection changed");
    assert!(flows.as_array().unwrap().iter().any(|flow| {
        flow["protocol"] == "udp"
            && flow["dstPort"].as_u64() == Some(u64::from(echo_port))
            && flow["endReasons"]["outboundChanged"].as_u64() == Some(1)
    }));
}

// Exercise the same serialized recovery coordinator used by automatic events,
// without altering the host NIC, routes, or DNS settings.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn network_recovery_replaces_udp_socket_without_restarting_inbound() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty};
    let (_clash, socks_port, api_port) = start_direct_udp_client_with_controller();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let (peers_tx, mut peers_rx) = tokio::sync::mpsc::channel(32);
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0; 64];
        while let Ok((length, peer)) = echo.recv_from(&mut buffer).await {
            peers_tx.send(peer).await.unwrap();
            echo.send_to(&buffer[..length], peer).await.unwrap();
        }
    });
    let client = Socks5UdpSession::connect(socks_port).await;
    let mut previous_peer = None;
    for round in 0..20_u8 {
        if round > 0 {
            let uri: hyper::Uri =
                format!("http://127.0.0.1:{api_port}/network/reset")
                    .parse()
                    .unwrap();
            let request = hyper::Request::builder()
                .method("POST")
                .uri(uri.clone())
                .header("Authorization", "Bearer clash-rs")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let response = tokio::time::timeout(
                Duration::from_secs(20),
                common::send_http_request(uri, request),
            )
            .await
            .unwrap()
            .unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                status,
                200,
                "POST /network/reset round {round} returned: {}",
                String::from_utf8_lossy(&body)
            );
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(json["dnsTransportsReset"].is_number());
            assert!(json["connectionPoolsReset"].is_number());
        }
        client.send_ipv4(&[round], [127, 0, 0, 1], echo_port).await;
        let (reply, _) = tokio::time::timeout(Duration::from_secs(5), client.recv())
            .await
            .unwrap();
        assert_eq!(reply, [round]);
        let peer = peers_rx.recv().await.unwrap();
        if let Some(previous) = previous_peer {
            assert_ne!(peer, previous, "old outbound socket reused after recovery");
        }
        previous_peer = Some(peer);
    }
    let status = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let uri: hyper::Uri = format!("http://127.0.0.1:{api_port}/runtime")
                .parse()
                .unwrap();
            let request = hyper::Request::builder()
                .uri(uri.clone())
                .header("Authorization", "Bearer clash-rs")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let response = common::send_http_request(uri, request).await.unwrap();
            assert_eq!(response.status(), 200);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if status["phase"] == "trafficVerified" {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("current UDP response was not observed");
    assert_eq!(status["application"]["phase"], "running");
    assert_eq!(status["application"]["health"], "healthy");
    assert!(status["pathCandidates"].is_array());
    assert!(status["pathCandidatesTruncated"].is_number());
    let component_statuses = status["components"].as_array().unwrap();
    for (name, phase) in
        [("control", "ready"), ("api", "ready"), ("inbound", "ready")]
    {
        let component = component_statuses
            .iter()
            .find(|component| component["name"] == name)
            .unwrap();
        assert_eq!(
            component["phase"], phase,
            "{name} component status should be observable"
        );
        assert_eq!(component["required"].as_bool(), Some(true));
    }
    assert_eq!(
        status["lastOperation"]["report"]["dns"]["phase"],
        "refreshed"
    );
    assert!(
        status["trafficEvidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|proof| {
                proof["kind"] == "directUdp"
                    && proof["token"] == status["lastOperation"]["token"]
            })
    );
    // UDP `/flows` is aggregated across association rebuilds. Its flowIds
    // must still join the per-association Explain records after network reset.
    let flows = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let flows_uri: hyper::Uri =
                format!("http://127.0.0.1:{api_port}/flows?include_closed=true")
                    .parse()
                    .unwrap();
            let flows_request = hyper::Request::builder()
                .uri(flows_uri.clone())
                .header("Authorization", "Bearer clash-rs")
                .body(Empty::<Bytes>::new())
                .unwrap();
            let flows_response = common::send_http_request(flows_uri, flows_request)
                .await
                .unwrap();
            assert_eq!(flows_response.status(), 200);
            let flows: serde_json::Value = serde_json::from_slice(
                &flows_response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes(),
            )
            .unwrap();
            if flows.as_array().is_some_and(|records| {
                records.iter().any(|flow| {
                    flow["protocol"] == "udp"
                        && flow["dstPort"].as_u64() == Some(echo_port as u64)
                        && flow["flowIds"]
                            .as_array()
                            .is_some_and(|flow_ids| !flow_ids.is_empty())
                        && flow["endReasons"]["networkChanged"]
                            .as_u64()
                            .unwrap_or_default()
                            > 0
                })
            }) {
                break flows;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("retired UDP associations were not recorded in /flows");
    let udp_flow = flows
        .as_array()
        .unwrap()
        .iter()
        .find(|flow| {
            flow["protocol"] == "udp"
                && flow["dstPort"].as_u64() == Some(echo_port as u64)
                && flow["flowIds"]
                    .as_array()
                    .is_some_and(|flow_ids| !flow_ids.is_empty())
        })
        .expect("UDP aggregate should retain tracker IDs");
    let flow_ids = udp_flow["flowIds"].as_array().unwrap();

    let decisions_uri: hyper::Uri =
        format!("http://127.0.0.1:{api_port}/runtime/network/path-decisions")
            .parse()
            .unwrap();
    let decisions_request = hyper::Request::builder()
        .uri(decisions_uri.clone())
        .header("Authorization", "Bearer clash-rs")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let decisions_response =
        common::send_http_request(decisions_uri, decisions_request)
            .await
            .unwrap();
    assert_eq!(decisions_response.status(), 200);
    let decisions: serde_json::Value = serde_json::from_slice(
        &decisions_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let connected_decision = decisions
        .as_array()
        .unwrap()
        .iter()
        .find(|decision| {
            flow_ids
                .iter()
                .any(|flow_id| flow_id == &decision["flowId"])
                && decision["outcome"] == "connected"
        })
        .expect("UDP flow should have a connected Explain record");
    assert_eq!(
        connected_decision["destination"].as_str(),
        Some(format!("127.0.0.1:{echo_port}").as_str())
    );
    let decision_uri: hyper::Uri = format!(
        "http://127.0.0.1:{api_port}/runtime/network/path-decision/{}",
        connected_decision["flowId"].as_str().unwrap()
    )
    .parse()
    .unwrap();
    let decision_request = hyper::Request::builder()
        .uri(decision_uri.clone())
        .header("Authorization", "Bearer clash-rs")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let decision_response =
        common::send_http_request(decision_uri, decision_request)
            .await
            .unwrap();
    assert_eq!(decision_response.status(), 200);
    let decision_detail: serde_json::Value = serde_json::from_slice(
        &decision_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        &decision_detail, connected_decision,
        "single-flow Explain endpoint should return the matching list record"
    );
    assert!(status["generation"].as_u64().unwrap() >= 19);
    assert_eq!(status["failures"], 0);
    echo_task.abort();
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn cached_udp_rule_uses_the_live_selector_and_run_mode() {
    use bytes::Bytes;
    use http_body_util::Full;

    let api_port = available_port();
    let socks_port = available_port();
    let config = format!(
        r#"allow-lan: false
bind-address: 127.0.0.1
socks-port: {socks_port}
mode: rule
log-level: error
mmdb: null
external-controller: 127.0.0.1:{api_port}
secret: clash-rs
proxy-groups:
  - name: live
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - NETWORK,TCP,REJECT
  - IP-CIDR,127.0.0.0/8,live,no-resolve
  - MATCH,REJECT
"#
    );
    let dir = tempfile::tempdir().unwrap();
    let _clash = ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![api_port, socks_port],
    )
    .unwrap();
    wait_for_initial_network_recovery(api_port).await;

    let update = async |path: &str, payload: &'static str| {
        let uri: hyper::Uri = format!("http://127.0.0.1:{api_port}{path}")
            .parse()
            .unwrap();
        let request = hyper::Request::put(uri.clone())
            .header("Authorization", "Bearer clash-rs")
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from_static(payload.as_bytes())))
            .unwrap();
        let response = common::send_http_request(uri, request).await.unwrap();
        assert!(
            response.status().is_success(),
            "{path}: {}",
            response.status()
        );
    };
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let client = Socks5UdpSession::connect(socks_port).await;
    let probe = async |seq: u8, delivered: bool| {
        client.send_ipv4(&[seq], [127, 0, 0, 1], port).await;
        let mut buf = [0; 8];
        let limit = if delivered {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(250)
        };
        let received = tokio::time::timeout(limit, target.recv_from(&mut buf)).await;
        if delivered {
            let (n, _) = received.unwrap().unwrap();
            assert_eq!(&buf[..n], &[seq]);
        } else {
            assert!(received.is_err(), "packet {seq} reused the old route");
        }
    };
    update("/proxies/live", r#"{"name":"DIRECT"}"#).await;
    probe(1, true).await;
    probe(2, true).await;
    update("/proxies/live", r#"{"name":"REJECT"}"#).await;
    probe(3, false).await;
    update("/configs/mode", r#"{"mode":"direct"}"#).await;
    probe(4, true).await;
    update("/configs/mode", r#"{"mode":"rule"}"#).await;
    probe(5, false).await;
    update("/proxies/live", r#"{"name":"DIRECT"}"#).await;
    probe(6, true).await;
}
