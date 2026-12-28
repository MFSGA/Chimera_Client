use bytes::{Buf, Bytes};
use clash_lib::{Config, Options};
use http_body_util::BodyExt;
use std::{net::TcpListener, path::PathBuf};

mod common;

use common::{ClashInstance, send_http_request};

fn available_ports() -> (u16, u16) {
    let api_listener =
        TcpListener::bind("127.0.0.1:0").expect("failed to reserve API test port");
    let socks_listener =
        TcpListener::bind("127.0.0.1:0").expect("failed to reserve SOCKS test port");
    let api_port = api_listener
        .local_addr()
        .expect("failed to inspect API test port")
        .port();
    let socks_port = socks_listener
        .local_addr()
        .expect("failed to inspect SOCKS test port")
        .port();
    (api_port, socks_port)
}

fn start_client() -> (ClashInstance, u16) {
    start_client_with_options(false, false)
}

fn start_client_with_proxy_provider(
    include_proxy_provider: bool,
) -> (ClashInstance, u16) {
    start_client_with_options(include_proxy_provider, false)
}

fn start_client_with_options(
    include_proxy_provider: bool,
    include_proxy_group: bool,
) -> (ClashInstance, u16) {
    let (api_port, socks_port) = available_ports();
    let proxy_provider = if include_proxy_provider {
        r#"proxy-providers:
  api-contract:
    type: file
    path: api-contract-proxies.yaml
    health-check:
      enable: false
"#
    } else {
        ""
    };
    let proxy_group = if include_proxy_group {
        r#"proxy-groups:
  - name: api-contract-group
    type: select
    proxies:
      - DIRECT
"#
    } else {
        ""
    };
    let config = format!(
        r#"allow-lan: false
bind-address: 127.0.0.1
socks-port: {socks_port}
mode: direct
log-level: info
mmdb: null
external-controller: 127.0.0.1:{api_port}
secret: clash-rs
tun:
  enable: false
  device: "dev://utun1989?guid=unused"
  routes: ["192.0.2.0/24"]
proxies:
  - {{name: DIRECT_alias, type: direct}}
  - {{name: REJECT_alias, type: reject}}
rule-providers:
  api-contract:
    type: inline
    behavior: domain
    payload:
      - example.com
{proxy_provider}
{proxy_group}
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
    .expect("failed to start isolated API client");
    (clash, api_port)
}

async fn get(
    api_port: u16,
    path: &str,
    authenticated: bool,
) -> http::Response<hyper::body::Incoming> {
    let url = format!("http://127.0.0.1:{api_port}{path}");
    let mut builder = hyper::Request::builder()
        .uri(&url)
        .method(http::Method::GET);
    if authenticated {
        builder = builder.header(http::header::AUTHORIZATION, "Bearer clash-rs");
    }
    let request = builder
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("failed to build API request");
    send_http_request(url.parse().unwrap(), request)
        .await
        .expect("failed to send API request")
}

async fn response_json(
    response: http::Response<hyper::body::Incoming>,
) -> serde_json::Value {
    serde_json::from_reader(
        response
            .collect()
            .await
            .expect("failed to collect API response")
            .aggregate()
            .reader(),
    )
    .expect("failed to parse API response JSON")
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn test_hello_endpoint() {
    let (_clash, api_port) = start_client();
    let response = get(api_port, "/", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response_json(response).await["hello"], "clash-rs");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn test_version_endpoint() {
    let (_clash, api_port) = start_client();
    let response = get(api_port, "/version", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let json = response_json(response).await;
    assert!(json["version"].is_string());
    assert!(json["meta"].is_boolean());
    assert!(json.get("premium").is_none());
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn test_group_endpoints_list_and_fetch_only_groups() {
    let (_clash, api_port) = start_client_with_options(false, true);

    let response = get(api_port, "/group", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let json = response_json(response).await;
    let groups = json["proxies"]
        .as_array()
        .expect("group list should be an array");
    let group = groups
        .iter()
        .find(|proxy| proxy["name"] == "api-contract-group")
        .expect("group list should include the configured group");
    assert!(group["type"].is_string());
    assert!(
        groups.iter().all(|proxy| proxy["name"] != "DIRECT"),
        "group list must omit plain proxies"
    );

    let response = get(api_port, "/group/api-contract-group", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let group = response_json(response).await;
    assert_eq!(group["name"], "api-contract-group");
    assert!(group["type"].is_string());

    let response = get(api_port, "/group/DIRECT", true).await;
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn test_capabilities_endpoint_matches_dashboard_contract() {
    let (_clash, api_port) = start_client();
    let response = get(api_port, "/capabilities", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(
        get(api_port, "/capabilities", false).await.status(),
        http::StatusCode::UNAUTHORIZED
    );
    let next = response_json(get(api_port, "/capabilities", true).await).await;
    let diagnostics = &json["diagnostics"];
    assert_eq!(diagnostics, &next["diagnostics"]);
    assert_eq!(diagnostics["schemaVersion"], 1);
    uuid::Uuid::parse_str(diagnostics["instanceId"].as_str().unwrap()).unwrap();
    assert!(
        diagnostics["features"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("pathDecision"))
    );
    assert!(json["platform"]["os"].is_string());
    assert!(json["platform"]["architecture"].is_string());
    let outbound_protocols = json["outboundProtocols"]
        .as_array()
        .expect("outboundProtocols should be an array");
    assert!(
        outbound_protocols.iter().all(serde_json::Value::is_string),
        "outboundProtocols should contain only strings"
    );
    for protocol in ["direct", "reject", "socks5", "vless"] {
        assert!(
            outbound_protocols.iter().any(|item| item == protocol),
            "outboundProtocols should include {protocol}"
        );
    }
    assert!(
        json["features"]
            .as_array()
            .is_some_and(|items| items.iter().all(serde_json::Value::is_string))
    );
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn flow_detail_is_authenticated_and_scoped_to_its_controller() {
    let (_clash, api_port) = start_client();
    let path = format!("/flows/{}", uuid::Uuid::new_v4());
    assert_eq!(
        get(api_port, &path, false).await.status(),
        http::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(api_port, "/flows/bad-id", true).await.status(),
        http::StatusCode::BAD_REQUEST
    );
    let missing = get(api_port, &path, true).await;
    assert_eq!(missing.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(missing.headers()[http::header::CACHE_CONTROL], "no-store");
    assert_eq!(
        get(
            api_port,
            &format!("{path}?instanceId={}", uuid::Uuid::new_v4()),
            true
        )
        .await
        .status(),
        http::StatusCode::CONFLICT
    );
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn test_memory_endpoint() {
    let (_clash, api_port) = start_client();
    let response = get(api_port, "/memory", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let json = response_json(response).await;
    assert!(json["inuse"].is_u64());
    assert_eq!(json["oslimit"], 0);
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn test_dashboard_controller_response_shapes() {
    let (_clash, api_port) = start_client_with_proxy_provider(true);

    let response = get(api_port, "/configs", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let config = response_json(response).await;
    assert!(config["socks-port"].is_u64());
    assert!(config["bind-address"].is_string());
    assert!(config["mode"].is_string());
    assert!(config["log-level"].is_string());
    assert!(config["ipv6"].is_boolean());
    assert!(config["allow-lan"].is_boolean());
    assert!(config["listeners"].is_array());
    assert_eq!(
        config["tun"],
        serde_json::json!({
            "enable": false,
            "device": "",
            "auto-route": false,
            "route-address": []
        }),
        "disabled TUN must not expose dormant device or route settings"
    );

    let response = get(api_port, "/proxies", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let proxies = response_json(response).await;
    let direct = &proxies["proxies"]["DIRECT"];
    assert!(direct["name"].is_string());
    assert!(direct["type"].is_string());
    assert!(direct["udp"].is_boolean());
    assert!(direct["alive"].is_boolean());
    assert!(direct["history"].is_array());

    let response = get(api_port, "/providers/proxies", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let proxy_providers = response_json(response).await;
    let providers = proxy_providers["providers"]
        .as_object()
        .expect("proxy providers should be an object");
    let provider = &providers["api-contract"];
    assert_eq!(provider["name"], "api-contract");
    assert_eq!(provider["type"], "Proxy");
    assert_eq!(provider["vehicleType"], "File");
    assert_eq!(provider["proxies"].as_array().unwrap().len(), 1);
    assert_eq!(provider["proxies"][0]["name"], "DIRECT");
    assert!(provider["proxies"][0]["type"].is_string());

    let response = get(api_port, "/providers/rules", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let rule_providers = response_json(response).await;
    assert!(rule_providers["providers"].is_object());
    let provider = &rule_providers["providers"]["api-contract"];
    assert!(
        provider["name"].is_string(),
        "rule provider response: {rule_providers}"
    );
    assert!(provider["type"].is_string());
    assert!(provider["vehicleType"].is_string());
    assert!(provider["behavior"].is_string());
    assert!(provider["format"].is_string());

    let response = get(api_port, "/rules", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let rules_response = response_json(response).await;
    let rules = rules_response["rules"]
        .as_array()
        .expect("rules should be an array");
    assert!(!rules.is_empty());
    assert!(rules[0]["type"].is_string());
    assert!(rules[0]["payload"].is_string());
    assert!(rules[0]["proxy"].is_string());

    let response = get(api_port, "/connections", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let connections = response_json(response).await;
    assert!(connections["connections"].is_array());
    assert!(connections["downloadTotal"].is_u64());
    assert!(connections["uploadTotal"].is_u64());
    assert!(connections["memory"].is_u64());

    let response = get(api_port, "/proxies/missing", true).await;
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("failed to collect error response")
        .to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("not found"));

    let response = get(api_port, "/configs", false).await;
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn test_auth_required() {
    let (_clash, api_port) = start_client();
    let response = get(api_port, "/", false).await;
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
}

#[cfg(all(feature = "tun", target_os = "macos"))]
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn tun_readback_tracks_reload_and_failed_controller_replacement() {
    use std::os::{fd::IntoRawFd, unix::net::UnixDatagram};

    async fn reload(port: u16, payload: String) -> http::StatusCode {
        let url = format!("http://127.0.0.1:{port}/configs");
        let request = hyper::Request::put(&url)
            .header(http::header::AUTHORIZATION, "Bearer clash-rs")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(http_body_util::Full::new(Bytes::from(
                serde_json::json!({"payload": payload}).to_string(),
            )))
            .unwrap();
        send_http_request(url.parse().unwrap(), request)
            .await
            .unwrap()
            .status()
    }

    let (api_port, socks_port) = available_ports();
    let config = |port: u16| {
        format!(
            "external-controller: 127.0.0.1:{port}\nsecret: clash-rs\n\
         allow-lan: false\nbind-address: 127.0.0.1\n\
         socks-port: {socks_port}\nmmdb: null\ndns: {{enable: false}}\n\
         rules: [\"MATCH,DIRECT\"]\n"
        )
    };
    let cwd = tempfile::tempdir().unwrap();
    let _clash = ClashInstance::start(
        Options {
            config: Config::Str(config(api_port)),
            cwd: Some(cwd.path().to_string_lossy().into_owned()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![api_port, socks_port],
    )
    .unwrap();

    // Transfer ownership once. No system adapter or route is created.
    let (device, _peer) = UnixDatagram::pair().unwrap();
    let enabled = format!(
        "{}tun: {{enable: true, device: \"fd://{}\", auto-route: false}}\n",
        config(api_port),
        device.into_raw_fd()
    );
    assert_eq!(
        reload(api_port, enabled).await,
        http::StatusCode::NO_CONTENT
    );
    let active = serde_json::json!({
        "enable": true, "device": "", "auto-route": false, "route-address": []
    });
    assert_eq!(
        response_json(get(api_port, "/configs", true).await).await["tun"],
        active
    );

    assert_eq!(
        response_json(get(api_port, "/diagnostics", true).await).await["tunStatus"],
        "ready"
    );

    // A failed controller bind leaves the active data plane running.
    let blocked = TcpListener::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        reload(api_port, config(blocked.local_addr().unwrap().port())).await,
        http::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        response_json(get(api_port, "/configs", true).await).await["tun"],
        active
    );
    assert_eq!(
        reload(api_port, config(api_port)).await,
        http::StatusCode::NO_CONTENT
    );
    assert_eq!(
        response_json(get(api_port, "/configs", true).await).await["tun"]["enable"],
        false
    );
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn diagnostic_reads_require_auth_and_distinguish_missing_evidence() {
    let (_clash, api_port) = start_client();
    let missing =
        "/runtime/network/path-decision/00000000-0000-0000-0000-000000000000";
    for path in [missing, "/dns/health", "/diagnostics"] {
        assert_eq!(
            get(api_port, path, false).await.status(),
            http::StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        get(api_port, missing, true).await.status(),
        http::StatusCode::NOT_FOUND
    );
    let caps = response_json(get(api_port, "/capabilities", true).await).await;
    let overview = get(api_port, "/diagnostics", true).await;
    assert_eq!(overview.headers()[http::header::CACHE_CONTROL], "no-store");
    let snapshot = response_json(overview).await;
    assert_eq!(snapshot["schemaVersion"], 1);
    assert_eq!(snapshot["instanceId"], caps["diagnostics"]["instanceId"]);
    assert_eq!(snapshot["dnsStatus"], "disabled");
    assert_eq!(
        snapshot["tunStatus"],
        if cfg!(feature = "tun") {
            "inactive"
        } else {
            "unsupported"
        }
    );
    assert_eq!(snapshot["attempts"], serde_json::json!([]));
    assert_eq!(snapshot["closures"], serde_json::json!([]));
    assert!(!snapshot.to_string().contains("utun1989"));
    let response = get(api_port, "/dns/health", true).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        serde_json::json!({
            "enabled": false, "status": "disabled", "passive": true, "groups": []
        })
    );
}
