use std::{
    net::{Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    time::Duration,
};

use bytes::Bytes;
use clash_lib::{Config, Options};
use futures::TryFutureExt;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;

fn wait_port_ready(port: u16) {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..30 {
        if let Ok(stream) = TcpStream::connect(&addr) {
            stream.shutdown(Shutdown::Both).ok();
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    panic!("port {port} did not become ready");
}

async fn send_http_request<T>(
    url: hyper::Uri,
    req: hyper::Request<T>,
) -> std::io::Result<http::Response<Incoming>>
where
    T: hyper::body::Body + Send + 'static,
    <T as hyper::body::Body>::Data: Send,
    <T as hyper::body::Body>::Error: Sync + Send + std::error::Error,
{
    let host = url.host().expect("uri has no host");
    let port = url.port_u16().unwrap_or(80);
    let stream = tokio::net::TcpStream::connect(format!("{host}:{port}")).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .map_err(|err| std::io::Error::other(format!("handshake failed: {err}")))
        .await?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    sender
        .send_request(req)
        .map_err(|err| std::io::Error::other(format!("request failed: {err}")))
        .await
}

async fn reload_config_file(api_port: u16, path: &str) -> http::StatusCode {
    let url = format!("http://127.0.0.1:{api_port}/configs");
    let request = hyper::Request::builder()
        .uri(&url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            serde_json::json!({ "path": path }).to_string(),
        )))
        .expect("failed to build reload request");
    send_http_request(url.parse().unwrap(), request)
        .await
        .expect("failed to send reload request")
        .status()
}

fn write_config(path: &PathBuf, api_port: u16, socks_port: u16, mode: &str) {
    write_config_with_extra(path, api_port, socks_port, mode, "");
}

fn write_config_with_extra(
    path: &PathBuf,
    api_port: u16,
    socks_port: u16,
    mode: &str,
    extra: &str,
) {
    std::fs::write(
        path,
        format!(
            "ipv6: false\n\
log_level: info\n\
mode: {mode}\n\
mmdb: null\n\
external-controller: 127.0.0.1:{api_port}\n\
socks-port: {socks_port}\n\
{extra}\
dns:\n\
  enable: false\n\
profile:\n\
  store_selected: false\n\
proxies: []\n\
rules:\n\
- MATCH,DIRECT\n"
        ),
    )
    .expect("failed to write config");
}

// The reload integration tests keep all DNS traffic on loopback. A Fake-IP
// query must be answered locally, without contacting a public resolver.
fn write_loopback_fake_ip_config(
    path: &PathBuf,
    api_port: u16,
    socks_port: u16,
    dns_port: u16,
    mode: &str,
) {
    write_loopback_fake_ip_config_with_range(
        path,
        api_port,
        socks_port,
        dns_port,
        mode,
        "198.18.0.0/24",
    );
}

fn write_loopback_fake_ip_config_with_range(
    path: &PathBuf,
    api_port: u16,
    socks_port: u16,
    dns_port: u16,
    mode: &str,
    fake_ip_range: &str,
) {
    write_loopback_dns_config(
        path,
        LoopbackPorts {
            api: api_port,
            socks: socks_port,
            dns: dns_port,
        },
        LoopbackDnsConfig {
            enabled: true,
            mode,
            enhanced_mode: "fake-ip",
            fake_ip_range,
            store_fake_ip: false,
        },
    );
}

struct LoopbackPorts {
    api: u16,
    socks: u16,
    dns: u16,
}

struct LoopbackDnsConfig<'a> {
    enabled: bool,
    mode: &'a str,
    enhanced_mode: &'a str,
    fake_ip_range: &'a str,
    store_fake_ip: bool,
}

fn write_loopback_dns_config(
    path: &PathBuf,
    ports: LoopbackPorts,
    config: LoopbackDnsConfig<'_>,
) {
    std::fs::write(
        path,
        format!(
            r#"ipv6: false
log_level: error
mode: {mode}
mmdb: null
external-controller: 127.0.0.1:{api}
socks-port: {socks}
bind-address: 127.0.0.1
tun:
  enable: false
dns:
  enable: {enabled}
  ipv6: false
  listen:
    udp: 127.0.0.1:{dns}
  enhanced-mode: {enhanced_mode}
  fake-ip-range: {fake_ip_range}
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: [127.0.0.1]
profile:
  store-selected: false
  store-fake-ip: {store_fake_ip}
proxies: []
rules:
  - MATCH,DIRECT
"#,
            enabled = config.enabled,
            mode = config.mode,
            api = ports.api,
            socks = ports.socks,
            dns = ports.dns,
            enhanced_mode = config.enhanced_mode,
            fake_ip_range = config.fake_ip_range,
            store_fake_ip = config.store_fake_ip,
        ),
    )
    .expect("failed to write loopback Fake-IP config");
}

async fn query_loopback_fake_ip_answer(
    port: u16,
    host: &str,
) -> anyhow::Result<(std::net::Ipv4Addr, u32)> {
    use hickory_proto::{
        op::{Message, Query, ResponseCode},
        rr::{Name, RData, RecordType},
    };

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let mut message = Message::query();
    message.metadata.id = 0x649a;
    message.metadata.recursion_desired = true;
    let mut question = Query::new();
    question.set_name(Name::from_ascii(format!("{host}."))?);
    question.set_query_type(RecordType::A);
    message.add_query(question);
    socket
        .send_to(&message.to_vec()?, format!("127.0.0.1:{port}"))
        .await?;

    let mut buffer = [0_u8; 1500];
    let received =
        tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buffer))
            .await??;
    let reply = Message::from_vec(&buffer[..received])?;
    anyhow::ensure!(
        reply.metadata.id == message.metadata.id,
        "DNS reply ID mismatch"
    );
    anyhow::ensure!(
        reply.queries.len() == 1,
        "DNS reply question count mismatch"
    );
    anyhow::ensure!(
        reply.queries[0].name() == message.queries[0].name(),
        "DNS reply question mismatch"
    );
    anyhow::ensure!(
        reply.metadata.response_code == ResponseCode::NoError,
        "DNS returned {:?} instead of NoError",
        reply.metadata.response_code
    );
    reply
        .answers
        .iter()
        .find_map(|answer| match &answer.data {
            RData::A(addr) => Some((**addr, answer.ttl)),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("Fake-IP DNS reply contained no A record"))
}

async fn query_loopback_fake_ip_result(
    port: u16,
    host: &str,
) -> anyhow::Result<std::net::Ipv4Addr> {
    query_loopback_fake_ip_answer(port, host)
        .await
        .map(|(address, _)| address)
}

async fn query_loopback_fake_ip(port: u16, host: &str) -> std::net::Ipv4Addr {
    query_loopback_fake_ip_result(port, host)
        .await
        .expect("loopback Fake-IP resolver did not return an A record")
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn put_configs_reloads_runtime_from_file() {
    let api_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve port")
        .local_addr()
        .expect("failed to read local addr")
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve socks port")
        .local_addr()
        .expect("failed to read socks local addr")
        .port();
    let temp_dir =
        std::env::temp_dir().join(format!("chimera-api-reload-{api_port}"));
    std::fs::create_dir_all(&temp_dir).expect("failed to create temp dir");

    let initial_config = temp_dir.join("initial.yaml");
    let reload_config = temp_dir.join("reload.yaml");
    write_config(&initial_config, api_port, socks_port, "global");
    write_config(&reload_config, api_port, socks_port, "rule");

    let cwd = temp_dir.clone();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial_config.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial_config.to_string_lossy().to_string()),
        })
        .expect("failed to start clash");
    });

    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let instance = || async {
        let url = format!("http://127.0.0.1:{api_port}/capabilities");
        let req = hyper::Request::get(&url)
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let body = send_http_request(url.parse().unwrap(), req)
            .await
            .unwrap()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let caps: serde_json::Value = serde_json::from_slice(&body).unwrap();
        uuid::Uuid::parse_str(caps["diagnostics"]["instanceId"].as_str().unwrap())
            .unwrap()
    };
    let original_instance = instance().await;
    let configs_url = format!("http://127.0.0.1:{api_port}/configs");
    let get_request = || {
        hyper::Request::builder()
            .uri(&configs_url)
            .method(http::Method::GET)
            .body(http_body_util::Empty::<Bytes>::new())
            .expect("failed to build GET request")
    };

    let initial_response =
        send_http_request(configs_url.parse().unwrap(), get_request())
            .await
            .expect("failed to get configs");
    let initial_body = initial_response
        .collect()
        .await
        .expect("failed to read initial response")
        .to_bytes();
    let initial_json: serde_json::Value = serde_json::from_slice(&initial_body)
        .expect("failed to parse initial response");
    assert_eq!(initial_json["mode"], "global");
    assert_eq!(initial_json["tun"]["enable"], false);

    let mode_url = format!("http://127.0.0.1:{api_port}/configs/mode");
    let mode_override_request = hyper::Request::builder()
        .uri(&mode_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(r#"{"mode":"direct"}"#)))
        .expect("failed to build mode override request");
    let mode_override_response =
        send_http_request(mode_url.parse().unwrap(), mode_override_request)
            .await
            .expect("failed to set mode override");
    assert_eq!(mode_override_response.status(), http::StatusCode::OK);
    let mode_override_body = mode_override_response
        .collect()
        .await
        .expect("failed to read mode override response")
        .to_bytes();
    let mode_override_json: serde_json::Value =
        serde_json::from_slice(&mode_override_body)
            .expect("failed to parse mode override response");
    assert_eq!(mode_override_json["configuredMode"], "global");
    assert_eq!(mode_override_json["effectiveMode"], "direct");
    assert_eq!(mode_override_json["overrideMode"], "direct");

    let put_request = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from("{\"path\":\"reload.yaml\"}")))
        .expect("failed to build PUT request");
    let put_response = send_http_request(configs_url.parse().unwrap(), put_request)
        .await
        .expect("failed to reload configs");
    assert_eq!(put_response.status(), http::StatusCode::NO_CONTENT);

    tokio::time::sleep(Duration::from_secs(1)).await;

    let reloaded_response =
        send_http_request(configs_url.parse().unwrap(), get_request())
            .await
            .expect("failed to get configs after reload");
    let reloaded_body = reloaded_response
        .collect()
        .await
        .expect("failed to read reloaded response")
        .to_bytes();
    let reloaded_json: serde_json::Value = serde_json::from_slice(&reloaded_body)
        .expect("failed to parse reloaded response");
    assert_ne!(instance().await, original_instance);
    assert_eq!(reloaded_json["mode"], "rule");
    assert_eq!(reloaded_json["tun"], initial_json["tun"]);

    let reloaded_mode_request = hyper::Request::builder()
        .uri(&mode_url)
        .method(http::Method::GET)
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("failed to build GET mode request after reload");
    let reloaded_mode_response =
        send_http_request(mode_url.parse().unwrap(), reloaded_mode_request)
            .await
            .expect("failed to get mode after reload");
    let reloaded_mode_body = reloaded_mode_response
        .collect()
        .await
        .expect("failed to read mode after reload")
        .to_bytes();
    let reloaded_mode_json: serde_json::Value =
        serde_json::from_slice(&reloaded_mode_body)
            .expect("failed to parse mode after reload");
    assert_eq!(reloaded_mode_json["configuredMode"], "rule");
    assert_eq!(reloaded_mode_json["effectiveMode"], "rule");
    assert_eq!(reloaded_mode_json["overrideMode"], serde_json::Value::Null);

    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn controller_bind_failure_restores_existing_runtime() {
    let api_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve API port")
        .local_addr()
        .expect("failed to read API address")
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve SOCKS port")
        .local_addr()
        .expect("failed to read SOCKS address")
        .port();
    let blocked_api = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve blocked API port");
    let blocked_api_port = blocked_api
        .local_addr()
        .expect("failed to read blocked API address")
        .port();
    let temp_dir = std::env::temp_dir()
        .join(format!("chimera-api-reload-controller-rollback-{api_port}"));
    std::fs::create_dir_all(&temp_dir).expect("failed to create temp dir");

    let initial_config = temp_dir.join("initial.yaml");
    let blocked_config = temp_dir.join("blocked-controller.yaml");
    write_config(&initial_config, api_port, socks_port, "global");
    write_config(&blocked_config, blocked_api_port, socks_port, "rule");

    let cwd = temp_dir.clone();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial_config.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial_config.to_string_lossy().to_string()),
        })
        .expect("failed to start clash");
    });

    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let configs_url = format!("http://127.0.0.1:{api_port}/configs");
    let put_request = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            "{\"path\":\"blocked-controller.yaml\"}",
        )))
        .expect("failed to build PUT request");
    let put_response = send_http_request(configs_url.parse().unwrap(), put_request)
        .await
        .expect("failed to request reload with blocked controller");
    assert_eq!(
        put_response.status(),
        http::StatusCode::INTERNAL_SERVER_ERROR
    );

    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let get_request = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::GET)
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("failed to build GET request");
    let response = send_http_request(configs_url.parse().unwrap(), get_request)
        .await
        .expect("active API was not restored after controller bind failure");
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = response
        .collect()
        .await
        .expect("failed to read restored config response")
        .to_bytes();
    let config: serde_json::Value =
        serde_json::from_slice(&body).expect("failed to parse restored config");
    assert_eq!(config["mode"], "global");

    drop(blocked_api);
    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn data_plane_bind_failure_restores_existing_runtime() {
    // verifies rollback restores the live, patched inbound state rather than stale YAML
    let api_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve API port")
        .local_addr()
        .expect("failed to read API address")
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve SOCKS port")
        .local_addr()
        .expect("failed to read SOCKS address")
        .port();
    let blocked_socks = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve blocked SOCKS port");
    let blocked_socks_port = blocked_socks
        .local_addr()
        .expect("failed to read blocked SOCKS address")
        .port();
    let temp_dir = std::env::temp_dir()
        .join(format!("chimera-api-reload-data-plane-rollback-{api_port}"));
    std::fs::create_dir_all(&temp_dir).expect("failed to create temp dir");

    let initial_config = temp_dir.join("initial.yaml");
    let blocked_config = temp_dir.join("blocked-socks.yaml");
    write_config_with_extra(
        &initial_config,
        api_port,
        socks_port,
        "global",
        "bind-address: 127.0.0.1\n",
    );
    write_config_with_extra(
        &blocked_config,
        api_port,
        blocked_socks_port,
        "rule",
        "bind-address: 127.0.0.1\n",
    );

    let cwd = temp_dir.clone();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial_config.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial_config.to_string_lossy().to_string()),
        })
        .expect("failed to start clash");
    });

    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let patched_socks_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve patched SOCKS port")
        .local_addr()
        .expect("failed to read patched SOCKS address")
        .port();
    let configs_url = format!("http://127.0.0.1:{api_port}/configs");
    let patch_request = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PATCH)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(format!(
            "{{\"socks-port\":{patched_socks_port}}}"
        ))))
        .expect("failed to build PATCH request");
    let patch_response =
        send_http_request(configs_url.parse().unwrap(), patch_request)
            .await
            .expect("failed to patch active SOCKS port");
    assert_eq!(patch_response.status(), http::StatusCode::ACCEPTED);
    wait_port_ready(patched_socks_port);
    assert!(TcpStream::connect(("127.0.0.1", socks_port)).is_err());

    let put_request = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from("{\"path\":\"blocked-socks.yaml\"}")))
        .expect("failed to build PUT request");
    let put_response = send_http_request(configs_url.parse().unwrap(), put_request)
        .await
        .expect("failed to request reload with blocked data plane");
    assert_eq!(
        put_response.status(),
        http::StatusCode::INTERNAL_SERVER_ERROR
    );

    wait_port_ready(api_port);
    wait_port_ready(patched_socks_port);
    assert!(TcpStream::connect(("127.0.0.1", socks_port)).is_err());

    let get_request = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::GET)
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("failed to build GET request");
    let response = send_http_request(configs_url.parse().unwrap(), get_request)
        .await
        .expect("active API was not restored after data-plane bind failure");
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = response
        .collect()
        .await
        .expect("failed to read restored config response")
        .to_bytes();
    let config: serde_json::Value =
        serde_json::from_slice(&body).expect("failed to parse restored config");
    assert_eq!(config["mode"], "global");
    assert_eq!(config["socks-port"], patched_socks_port);
    assert_eq!(config["tun"]["enable"], false);

    drop(blocked_socks);
    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn successful_same_range_reload_preserves_fake_ip_dns_owner() {
    // A same-range replacement keeps existing client answers reversible while
    // publishing the rest of the new runtime configuration.
    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let temp = tempfile::tempdir().expect("failed to create reload test directory");
    let initial = temp.path().join("initial.yaml");
    let candidate = temp.path().join("same-dns-range.yaml");
    write_loopback_fake_ip_config(
        &initial, api_port, socks_port, dns_port, "global",
    );
    write_loopback_fake_ip_config_with_range(
        &candidate,
        api_port,
        socks_port,
        dns_port,
        "rule",
        "198.18.0.0/24",
    );

    let cwd = temp.path().to_path_buf();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial.to_string_lossy().to_string()),
        })
        .expect("failed starting loopback Fake-IP runtime");
    });
    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let before = query_loopback_fake_ip(dns_port, "switch.reload.invalid").await;
    assert_eq!(&before.octets()[..2], &[198, 18]);

    let configs_url = format!("http://127.0.0.1:{api_port}/configs");
    let put = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(r#"{"path":"same-dns-range.yaml"}"#)))
        .unwrap();
    let response = send_http_request(configs_url.parse().unwrap(), put)
        .await
        .expect("failed requesting successful same-range reload");
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);

    let after = query_loopback_fake_ip(dns_port, "switch.reload.invalid").await;
    assert_eq!(after, before, "reload must preserve the active DNS mapping");
    let next = query_loopback_fake_ip(dns_port, "next.reload.invalid").await;
    assert_eq!(&next.octets()[..2], &[198, 18]);
    assert_ne!(
        next, before,
        "new DNS owner should keep the shared allocation state"
    );

    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn enabling_fake_ip_after_persistent_normal_reload_rejects_unloaded_legacy_cache()
 {
    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let temp = tempfile::tempdir().expect("failed to create reload test directory");
    let initial = temp.path().join("initial.yaml");
    let persistent_normal = temp.path().join("persistent-normal.yaml");
    let persistent_fake_ip = temp.path().join("persistent-fake-ip.yaml");
    std::fs::write(
        temp.path().join("cache.db"),
        "ip_to_host:\n  198.19.0.2: legacy.example\nhost_to_ip:\n  legacy.example: 198.19.0.2\n",
    )
    .expect("failed to seed legacy Fake-IP cache");
    write_loopback_dns_config(
        &initial,
        LoopbackPorts {
            api: api_port,
            socks: socks_port,
            dns: dns_port,
        },
        LoopbackDnsConfig {
            enabled: true,
            mode: "global",
            enhanced_mode: "normal",
            fake_ip_range: "198.18.0.0/16",
            store_fake_ip: false,
        },
    );
    write_loopback_dns_config(
        &persistent_normal,
        LoopbackPorts {
            api: api_port,
            socks: socks_port,
            dns: dns_port,
        },
        LoopbackDnsConfig {
            enabled: true,
            mode: "rule",
            enhanced_mode: "normal",
            fake_ip_range: "198.18.0.0/16",
            store_fake_ip: true,
        },
    );
    write_loopback_dns_config(
        &persistent_fake_ip,
        LoopbackPorts {
            api: api_port,
            socks: socks_port,
            dns: dns_port,
        },
        LoopbackDnsConfig {
            enabled: true,
            mode: "direct",
            enhanced_mode: "fake-ip",
            fake_ip_range: "198.18.0.0/16",
            store_fake_ip: true,
        },
    );

    let cwd = temp.path().to_path_buf();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial.to_string_lossy().to_string()),
        })
        .expect("failed starting normal DNS runtime with ephemeral Fake-IP cache");
    });
    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    assert_eq!(
        reload_config_file(api_port, "persistent-normal.yaml").await,
        http::StatusCode::NO_CONTENT,
        "normal DNS should allow persistence to be enabled without activating Fake-IP"
    );
    assert_eq!(
        reload_config_file(api_port, "persistent-fake-ip.yaml").await,
        http::StatusCode::INTERNAL_SERVER_ERROR,
        "Fake-IP candidate must reject the still-unloaded out-of-pool legacy mapping"
    );

    let mode_url = format!("http://127.0.0.1:{api_port}/configs/mode");
    let mode_request = hyper::Request::builder()
        .uri(&mode_url)
        .method(http::Method::GET)
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("failed to build mode request");
    let mode_response = send_http_request(mode_url.parse().unwrap(), mode_request)
        .await
        .expect("failed to read active mode after rejected candidate");
    let mode_body = mode_response
        .collect()
        .await
        .expect("failed to read active mode response")
        .to_bytes();
    let mode_json: serde_json::Value = serde_json::from_slice(&mode_body)
        .expect("failed to parse active mode response");
    assert_eq!(
        mode_json["configuredMode"], "rule",
        "rejected Fake-IP candidate must leave the committed normal DNS runtime active"
    );

    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn fake_ip_range_change_reload_is_rejected_without_retiring_active_owner() {
    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let temp = tempfile::tempdir().expect("failed to create reload test directory");
    let initial = temp.path().join("initial.yaml");
    let candidate = temp.path().join("changed-dns-range.yaml");
    write_loopback_fake_ip_config(
        &initial, api_port, socks_port, dns_port, "global",
    );
    write_loopback_fake_ip_config_with_range(
        &candidate,
        api_port,
        socks_port,
        dns_port,
        "rule",
        "198.19.0.0/24",
    );

    write_loopback_dns_config(
        &temp.path().join("disabled.yaml"),
        LoopbackPorts {
            api: api_port,
            socks: socks_port,
            dns: dns_port,
        },
        LoopbackDnsConfig {
            enabled: false,
            mode: "rule",
            enhanced_mode: "fake-ip",
            fake_ip_range: "198.18.0.0/24",
            store_fake_ip: false,
        },
    );

    let cwd = temp.path().to_path_buf();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial.to_string_lossy().to_string()),
        })
        .expect("failed starting loopback Fake-IP runtime");
    });
    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let original_ip =
        query_loopback_fake_ip(dns_port, "range-change.reload.invalid").await;
    assert_eq!(&original_ip.octets()[..2], &[198, 18]);
    let configs_url = format!("http://127.0.0.1:{api_port}/configs");
    for path in ["changed-dns-range.yaml", "disabled.yaml"] {
        let put = hyper::Request::builder()
            .uri(&configs_url)
            .method(http::Method::PUT)
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::json!({ "path": path }).to_string(),
            )))
            .unwrap();
        let response = send_http_request(configs_url.parse().unwrap(), put)
            .await
            .expect("failed requesting incompatible Fake-IP reload");
        assert_eq!(
            response.status(),
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "{path}"
        );
        assert_eq!(
            query_loopback_fake_ip(dns_port, "range-change.reload.invalid").await,
            original_ip,
            "rejected reload of {path} must leave the existing DNS owner available"
        );
    }
    let next_ip =
        query_loopback_fake_ip(dns_port, "range-change-next.reload.invalid").await;
    assert_eq!(&next_ip.octets()[..2], &[198, 18]);
    assert_ne!(next_ip, original_ip);

    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn failed_controller_reload_preserves_active_fake_ip_dns_owner() {
    // A controller bind failure occurs before the old data plane is stopped.
    // It must not permanently retire the old DNS owner either.
    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let blocked_api = TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked_port = blocked_api.local_addr().unwrap().port();
    let temp = tempfile::tempdir().expect("failed to create reload test directory");
    let initial = temp.path().join("initial.yaml");
    let candidate = temp.path().join("blocked-controller.yaml");
    write_loopback_fake_ip_config(
        &initial, api_port, socks_port, dns_port, "global",
    );
    // The controller bind failure must reach the regular reload rollback path.
    write_loopback_fake_ip_config_with_range(
        &candidate,
        blocked_port,
        socks_port,
        dns_port,
        "rule",
        "198.18.0.0/24",
    );

    let cwd = temp.path().to_path_buf();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial.to_string_lossy().to_string()),
        })
        .expect("failed starting loopback Fake-IP runtime");
    });
    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let original_ip =
        query_loopback_fake_ip(dns_port, "controller.reload.invalid").await;
    assert_eq!(&original_ip.octets()[..2], &[198, 18]);
    let configs_url = format!("http://127.0.0.1:{api_port}/configs");
    let put = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            r#"{"path":"blocked-controller.yaml"}"#,
        )))
        .unwrap();
    let response = send_http_request(configs_url.parse().unwrap(), put)
        .await
        .expect("failed requesting controller rollback");
    assert_eq!(response.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    assert_eq!(
        query_loopback_fake_ip(dns_port, "controller.reload.invalid").await,
        original_ip
    );
    let new_ip =
        query_loopback_fake_ip(dns_port, "controller-next.reload.invalid").await;
    assert_ne!(
        new_ip, original_ip,
        "controller rollback must keep the original DNS owner and Fake-IP pool"
    );
    assert_eq!(&new_ip.octets()[..2], &[198, 18]);

    drop(blocked_api);
    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn failed_data_plane_reload_preserves_active_fake_ip_dns_owner() {
    // The existing data-plane rollback test has DNS disabled; this test uses
    // the real reload coordinator and a loopback-only DNS listener to prove
    // that the active Fake-IP owner survives a failed replacement.
    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dns_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let blocked_socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked_port = blocked_socks.local_addr().unwrap().port();
    let temp = tempfile::tempdir().expect("failed to create reload test directory");
    let initial = temp.path().join("initial.yaml");
    let candidate = temp.path().join("blocked-socks.yaml");
    let recovery = temp.path().join("recovery.yaml");
    write_loopback_fake_ip_config(
        &initial, api_port, socks_port, dns_port, "global",
    );
    write_loopback_fake_ip_config_with_range(
        &candidate,
        api_port,
        blocked_port,
        dns_port,
        "rule",
        "198.18.0.0/24",
    );
    let candidate_config = std::fs::read_to_string(&candidate).unwrap();
    let candidate_config = candidate_config.replace(
        "  fake-ip-range: 198.18.0.0/24\n",
        "  fake-ip-range: 198.18.0.0/24\n  fake-ip-ttl: 60\n",
    );
    std::fs::write(&candidate, candidate_config).unwrap();
    write_loopback_fake_ip_config_with_range(
        &recovery,
        api_port,
        socks_port,
        dns_port,
        "rule",
        "198.18.0.0/24",
    );

    let cwd = temp.path().to_path_buf();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial.to_string_lossy().to_string()),
        })
        .expect("failed starting loopback Fake-IP runtime");
    });
    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let original_ip =
        query_loopback_fake_ip(dns_port, "original.reload.invalid").await;
    assert_eq!(&original_ip.octets()[..2], &[198, 18]);
    assert_eq!(
        original_ip,
        query_loopback_fake_ip(dns_port, "original.reload.invalid").await
    );

    let configs_url = format!("http://127.0.0.1:{api_port}/configs");
    let put = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(r#"{"path":"blocked-socks.yaml"}"#)))
        .unwrap();
    let reload_url: hyper::Uri = configs_url.parse().unwrap();
    let reloading = tokio::spawn(async move {
        send_http_request(reload_url, put)
            .await
            .expect("failed to request data-plane reload")
    });
    // The candidate uses the same address range, but a different answer TTL.
    // Seeing TTL 60 before readiness would prove that its DNS owner was exposed.
    let start = tokio::time::Instant::now();
    let mut probes = 0_usize;
    let mut api_probes = 0_usize;
    let mut leaked_candidate_answer = false;
    let mut leaked_control_answer = false;
    while !reloading.is_finished() && start.elapsed() < Duration::from_secs(3) {
        probes += 1;
        if let Ok(Ok((_, ttl))) = tokio::time::timeout(
            Duration::from_millis(40),
            query_loopback_fake_ip_answer(dns_port, "transient.reload.invalid"),
        )
        .await
        {
            leaked_candidate_answer |= ttl == 60;
        }
        if probes == 1 || probes.is_multiple_of(3) {
            api_probes += 1;
            let control_url: hyper::Uri = format!(
                "http://127.0.0.1:{api_port}/dns/query?name=transient.reload.invalid&type=A"
            )
            .parse()
            .unwrap();
            let request = hyper::Request::builder()
                .uri(&control_url)
                .method(http::Method::GET)
                .body(Full::new(Bytes::new()))
                .unwrap();
            if let Ok(Ok(response)) = tokio::time::timeout(
                Duration::from_millis(40),
                send_http_request(control_url, request),
            )
            .await
                && response.status() == http::StatusCode::OK
                && let Ok(Ok(body)) = tokio::time::timeout(
                    Duration::from_millis(40),
                    response.into_body().collect(),
                )
                .await
            {
                let body: serde_json::Value =
                    serde_json::from_slice(&body.to_bytes()).unwrap_or_default();
                leaked_control_answer |=
                    body["Answer"][0]["TTL"].as_u64() == Some(60);
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let response = reloading.await.expect("reload HTTP task panicked");
    assert_eq!(
        response.status(),
        http::StatusCode::INTERNAL_SERVER_ERROR,
        "occupied SOCKS port must fail replacement after preparation"
    );
    if probes > 0 {
        assert!(
            api_probes > 0,
            "controller DNS was not probed during reload"
        );
    }
    assert!(
        !leaked_candidate_answer,
        "candidate Fake-IP TTL appeared on the DNS listener before commit"
    );
    assert!(
        !leaked_control_answer,
        "candidate Fake-IP TTL appeared in Controller DNS before commit"
    );

    // Even when the platform reports the bind failure before an in-flight
    // probe can run, the restored controller must use the old Fake-IP owner.
    let control_url: hyper::Uri = format!(
        "http://127.0.0.1:{api_port}/dns/query?name=transient.reload.invalid&type=A"
    )
    .parse()
    .unwrap();
    let control_request = hyper::Request::builder()
        .uri(&control_url)
        .method(http::Method::GET)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let control_response = send_http_request(control_url, control_request)
        .await
        .expect("failed to query DNS through the restored controller");
    assert_eq!(control_response.status(), http::StatusCode::OK);
    let control_body = control_response
        .into_body()
        .collect()
        .await
        .expect("failed to read restored controller DNS response")
        .to_bytes();
    let control_body = String::from_utf8_lossy(&control_body);
    assert!(
        control_body.contains("198.18."),
        "restored controller did not use the active Fake-IP owner: {control_body}"
    );
    let control_response: serde_json::Value =
        serde_json::from_slice(control_body.as_bytes()).unwrap();
    assert_ne!(
        control_response["Answer"][0]["TTL"].as_u64(),
        Some(60),
        "failed reload left candidate TTL in the Controller DNS response"
    );
    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    // A retired resolver would reject this query; a fresh replacement might
    // recycle the first Fake-IP allocation, so also check a *new* hostname.
    assert_eq!(
        query_loopback_fake_ip(dns_port, "original.reload.invalid").await,
        original_ip,
        "old mapping must survive failed reload"
    );
    let next_ip = query_loopback_fake_ip(dns_port, "next.reload.invalid").await;
    assert_ne!(
        next_ip, original_ip,
        "rollback must keep the old Fake-IP owner and allocation history"
    );
    assert_eq!(&next_ip.octets()[..2], &[198, 18]);

    // Recovering from a failed reload must not permanently retire the owner
    // before the next, genuinely successful replacement is ready.
    drop(blocked_socks);
    let recovery_put = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(r#"{"path":"recovery.yaml"}"#)))
        .unwrap();
    let recovery_response =
        send_http_request(configs_url.parse().unwrap(), recovery_put)
            .await
            .expect("failed to request recovery reload");
    assert_eq!(recovery_response.status(), http::StatusCode::NO_CONTENT);
    let recovered_ip =
        query_loopback_fake_ip(dns_port, "original.reload.invalid").await;
    assert_eq!(
        recovered_ip, original_ip,
        "successful same-range reload after rollback must preserve active mappings"
    );

    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn failed_reload_keeps_existing_runtime_available() {
    let api_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve API port")
        .local_addr()
        .expect("failed to read API address")
        .port();
    let socks_port = TcpListener::bind("127.0.0.1:0")
        .expect("failed to reserve SOCKS port")
        .local_addr()
        .expect("failed to read SOCKS address")
        .port();
    let temp_dir =
        std::env::temp_dir().join(format!("chimera-api-reload-rollback-{api_port}"));
    std::fs::create_dir_all(&temp_dir).expect("failed to create temp dir");

    let initial_config = temp_dir.join("initial.yaml");
    let invalid_config = temp_dir.join("invalid-network.yaml");
    write_config(&initial_config, api_port, socks_port, "global");
    write_config_with_extra(
        &invalid_config,
        api_port,
        socks_port,
        "rule",
        // The runtime interface check is compiled with the TUN backend.
        // Without it, request a TUN that cannot be started by this build.
        if cfg!(feature = "tun") {
            "interface-name: __chimera_missing_interface__\n"
        } else {
            "tun: {enable: true}\n"
        },
    );

    let cwd = temp_dir.clone();
    let runtime = std::thread::spawn(move || {
        clash_lib::start_scaffold(Options {
            config: Config::File(initial_config.to_string_lossy().to_string()),
            cwd: Some(cwd.to_string_lossy().to_string()),
            rt: None,
            log_file: None,
            config_path: Some(initial_config.to_string_lossy().to_string()),
        })
        .expect("failed to start clash");
    });

    wait_port_ready(api_port);
    wait_port_ready(socks_port);

    let configs_url = format!("http://127.0.0.1:{api_port}/configs");
    let put_request = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::PUT)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            "{\"path\":\"invalid-network.yaml\"}",
        )))
        .expect("failed to build PUT request");
    let put_response = send_http_request(configs_url.parse().unwrap(), put_request)
        .await
        .expect("failed to request invalid reload");
    assert_eq!(
        put_response.status(),
        http::StatusCode::INTERNAL_SERVER_ERROR
    );

    let get_request = hyper::Request::builder()
        .uri(&configs_url)
        .method(http::Method::GET)
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("failed to build GET request");
    let response = send_http_request(configs_url.parse().unwrap(), get_request)
        .await
        .expect("active API stopped after failed reload");
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = response.collect().await.unwrap().to_bytes();
    let config: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(config["mode"], "global");
    assert_eq!(config["tun"]["enable"], false);
    wait_port_ready(socks_port);

    assert!(clash_lib::shutdown());
    runtime.join().expect("runtime thread panicked");
}
