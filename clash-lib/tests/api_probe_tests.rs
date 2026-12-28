//! Isolated controller tests. The local DNS server returns loopback except
//! for a chain-only test where both tunnels terminate at our SOCKS fixture.
use std::time::Duration;

use bytes::Bytes;
use clash_lib::{Config, Options};

use http::StatusCode;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::timeout,
};
use uuid::Uuid;

mod common;

struct Fixture {
    _core: common::ClashInstance,
    _cwd: tempfile::TempDir,
    port: u16,
    dns: UdpSocket,
    socks: TcpListener,
    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
    config: String,
}

impl Fixture {
    async fn new(secret: bool, routed: bool) -> Self {
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
        let pooled = r#"  - name: pooled
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    alpn: [h2]
    grpc-opts:
      grpc-service-name: local
"#;
        #[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
        let pooled = "";
        let config = format!(
            r#"
external-controller: 127.0.0.1:{port}
diagnostic-targets:
  - id: check
    host: www.gstatic.com
    path: /generate_204
    expected-status: "204"
secret: "{}"
ipv6: false
mmdb: null
geosite: null
asn-mmdb: null
dns:
  enable: true
  ipv6: false
  default-nameserver: [127.0.0.1]
  nameserver: ["udp://127.0.0.1:{}"]
  respect-rules: {}
  proxy-server-nameserver: ["udp://127.0.0.1:{}"]
proxies:
  - {{name: test-node, type: socks5, server: 127.0.0.1, port: {}, udp: false}}
  - {{name: backup-node, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: indirect, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: test-node}}
  - {{name: via-manual, type: socks5, server: 127.0.0.1, port: 13008, dialer-proxy: manual}}
  - {{name: too-deep, type: socks5, server: 127.0.0.1, port: 13009, dialer-proxy: indirect}}
{pooled}proxy-groups:
  - name: pick
    type: select
    proxies: [DIRECT, test-node]
  - name: smart
    type: smart
    proxies: [test-node, DIRECT]
    lazy: true
    interval: 0
    tolerance: 37
  - name: manual
    type: select
    proxies: [test-node, backup-node, smart, indirect]
  - name: both
    type: relay
    proxies: [test-node, backup-node]
rules:
  - MATCH,DIRECT
"#,
            if secret { "clash-rs" } else { "" },
            dns.local_addr().unwrap().port(),
            routed,
            dns.local_addr().unwrap().port(),
            socks.local_addr().unwrap().port(),
            socks.local_addr().unwrap().port(),
            socks.local_addr().unwrap().port()
        );
        let cwd = tempfile::tempdir().unwrap();
        let core = common::ClashInstance::start(
            Options {
                config: Config::Str(config.clone()),
                cwd: Some(cwd.path().to_string_lossy().into_owned()),
                rt: None,
                log_file: None,
                config_path: None,
            },
            vec![port],
        )
        .unwrap();
        Self {
            _core: core,
            _cwd: cwd,
            port,
            dns,
            socks,
            #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
            config,
        }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        data: &Value,
        auth: bool,
    ) -> (StatusCode, Value) {
        let url = format!("http://127.0.0.1:{}{path}", self.port);
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(&url)
            .header("Content-Type", "application/json");
        if auth {
            request = request.header("Authorization", "Bearer clash-rs");
        }
        let body = if matches!(method, "POST" | "PUT") {
            data.to_string()
        } else {
            String::new()
        };
        let response = common::send_http_request(
            url.parse().unwrap(),
            request.body(Full::new(Bytes::from(body))).unwrap(),
        )
        .await
        .unwrap();
        let status = response.status();
        if (path.starts_with("/diagnostics/probes")
            || path.starts_with("/group/smart/"))
            && status.is_success()
        {
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        let bytes = response.collect().await.unwrap().to_bytes();
        if status.is_success() && !bytes.is_empty() && method != "PUT" {
            (status, serde_json::from_slice(&bytes).unwrap())
        } else {
            assert!(!String::from_utf8_lossy(&bytes).contains("secret-probe"));
            (status, Value::Null)
        }
    }

    async fn get(&self, path: &str) -> Value {
        let (code, json) = self.request("GET", path, &Value::Null, true).await;
        assert_eq!(code, StatusCode::OK, "{path}");
        json
    }

    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
    async fn selection(&self) -> Value {
        common::wait_for_initial_network_recovery(self.port).await;
        let overview = self.get("/diagnostics").await;
        let options = self
            .get(&format!(
                "/diagnostics/probes?instanceId={}",
                overview["instanceId"].as_str().unwrap()
            ))
            .await;
        assert_eq!(options["proxies"], json!(["backup-node", "test-node"]));
        assert_eq!(options["truncated"], false);
        assert_eq!(options["networkVersion"], overview["networkVersion"]);
        json!({"instanceId":options["instanceId"], "requestId":Uuid::new_v4(),
            "configVersion":options["configVersion"], "policyVersion":options["policyVersion"],
            "networkVersion":options["networkVersion"], "target":options["targets"][0], "proxies":["test-node"]})
    }

    async fn post(&self, data: &Value) -> (StatusCode, Value) {
        self.request("POST", "/diagnostics/probes", data, true)
            .await
    }

    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
    async fn dns_query(&self) -> (hickory_proto::op::Message, std::net::SocketAddr) {
        let mut data = [0; 4096];
        let (len, addr) = self.dns.recv_from(&mut data).await.unwrap();
        let msg = hickory_proto::op::Message::from_vec(&data[..len]).unwrap();
        assert_eq!(
            msg.queries[0].name().to_ascii().to_ascii_lowercase(),
            "www.gstatic.com."
        );
        (msg, addr)
    }
}

#[tokio::test]
#[serial_test::serial]
async fn smart_decision_is_a_read_only_per_transport_preview() {
    let f = Fixture::new(true, false).await;
    let endpoint = "/group/smart/decision";
    let (status, _) = f.request("GET", endpoint, &Value::Null, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let caps = f.get("/capabilities").await;
    for feature in [
        "pathProbes",
        "smartDecision",
        "smartMemory",
        "selectorProbes",
        "serviceChecks",
        "chainProbes",
    ] {
        assert!(
            caps["diagnostics"]["features"]
                .as_array()
                .unwrap()
                .contains(&json!(feature))
        );
    }
    let catalog = format!(
        "/group/smart/list?instanceId={}",
        caps["diagnostics"]["instanceId"].as_str().unwrap()
    );
    assert_eq!(
        f.request("GET", &catalog, &Value::Null, false).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(f.get(&catalog).await["groups"], json!(["smart"]));
    assert_eq!(
        f.request(
            "GET",
            &format!("/group/smart/list?instanceId={}", Uuid::new_v4()),
            &Value::Null,
            true
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let old = f.get("/proxies/test-node/history").await;
    let tcp = f.get(endpoint).await;
    assert_eq!(tcp["instanceId"], caps["diagnostics"]["instanceId"]);
    assert_eq!(tcp["network"], "tcp");
    assert_eq!(tcp["toleranceMs"], 37);
    let context = &tcp["learning"];
    assert_eq!(context.as_object().unwrap().len(), 3);
    assert!(matches!(
        context["environment"].as_str(),
        Some("identified" | "temporary")
    ));
    assert!(matches!(
        context["persistence"].as_str(),
        Some("enabled" | "memoryOnly")
    ));
    assert!(context["primaryInterfaceKind"].is_string());
    assert_eq!(tcp["scope"], "group");
    assert_eq!(tcp["selected"], "test-node");
    assert_eq!(tcp["reason"], "lowest_score");
    assert_eq!(tcp["candidates"][0]["name"], "test-node");
    assert!(tcp["previous"].is_null());
    let udp = f
        .get("/group/smart/decision?network=udp&host=private.test&port=53")
        .await;
    assert_eq!(udp["network"], "udp");
    assert_eq!(udp["scope"], "domain");
    assert_eq!(udp["selected"], "DIRECT");
    assert_eq!(udp["explanation"]["basis"], "udpEligibility");
    assert_eq!(udp["candidates"][0]["name"], "DIRECT");
    assert_eq!(udp["candidates"][1]["reason"], "udp_unsupported");
    assert!(!udp.to_string().contains("private.test"));
    for path in [
        "/group/smart/decision?network=quic",
        "/group/smart/decision?host=x&port=0",
        "/group/smart/decision?host=http%3A%2F%2Fprivate.test",
        "/group/smart/decision?host=",
        "/group/pick/decision",
    ] {
        assert_eq!(
            f.request("GET", path, &Value::Null, true).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(f.get(endpoint).await, tcp);
    assert_eq!(f.get("/proxies/test-node/history").await, old);
    assert!(
        timeout(Duration::from_millis(60), f.socks.accept())
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(60), f.dns.recv_from(&mut [0; 512]))
            .await
            .is_err()
    );
}

#[tokio::test]
#[serial_test::serial]
async fn active_checks_need_authorization_and_independent_dns() {
    let url = format!("/diagnostics/probes?instanceId={}", Uuid::new_v4());
    let f = Fixture::new(false, false).await;
    assert_eq!(
        f.request("GET", &url, &Value::Null, false).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(f.post(&Value::Null).await.0, StatusCode::FORBIDDEN);
    drop(f);
    let f = Fixture::new(true, true).await;
    let id = f.get("/diagnostics").await["instanceId"].clone();
    let url = format!("/diagnostics/probes?instanceId={}", id.as_str().unwrap());
    assert_eq!(
        f.request("GET", &url, &Value::Null, false).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        f.request("GET", &url, &Value::Null, true).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
#[tokio::test]
#[serial_test::serial]
async fn missing_tls_provider_rejects_before_any_egress() {
    let f = Fixture::new(true, false).await;
    let mut request = f.get("/diagnostics").await;
    let url = format!(
        "/diagnostics/probes?instanceId={}",
        request["instanceId"].as_str().unwrap()
    );
    assert_eq!(
        f.request("GET", &url, &Value::Null, true).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let instance = request["instanceId"].clone();
    request = json!({"instanceId":instance, "requestId":Uuid::new_v4(), "configVersion":request["configVersion"],
      "networkVersion":request["networkVersion"],"policyVersion":request["policyVersion"],"proxies":["test-node"],"target":"www.gstatic.com"});
    assert_eq!(f.post(&request).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(f.dns.try_recv_from(&mut [0; 16]).is_err());
    assert!(
        timeout(Duration::from_millis(20), f.socks.accept())
            .await
            .is_err()
    );
}

#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
mod with_tls {
    use super::*;
    use hickory_proto::{op, rr};
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn answer_dns(f: &Fixture, msg: op::Message, addr: std::net::SocketAddr) {
        answer_dns_with(f, msg, addr, Ipv4Addr::LOCALHOST).await;
    }

    async fn answer_dns_with(
        f: &Fixture,
        msg: op::Message,
        addr: std::net::SocketAddr,
        address: Ipv4Addr,
    ) {
        let query = &msg.queries[0];
        let mut reply = op::Message::response(msg.metadata.id, op::OpCode::Query);
        reply.add_query(query.clone());
        reply.add_answer(rr::Record::from_rdata(
            query.name().clone(),
            5,
            rr::RData::A(rr::rdata::A(address)),
        ));
        f.dns.send_to(&reply.to_vec().unwrap(), addr).await.unwrap();
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn legacy_direct_only_request_never_inherits_a_matching_http_profile() {
        let f = Fixture::new(true, false).await;
        let mut request = f.selection().await;
        request["proxies"] = json!([]);
        let dns = async {
            let (msg, addr) = f.dns_query().await;
            answer_dns(&f, msg, addr).await;
        };
        let ((status, report), _) = timeout(Duration::from_secs(4), async {
            tokio::join!(f.post(&request), dns)
        })
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(report["schemaVersion"], 1);
        assert_eq!(report["target"], request["target"]);
        assert_eq!(report["requestId"], request["requestId"]);
        assert_eq!(report["proxies"], json!([]));
        assert_eq!(report["dns"]["status"], "blocked");
        assert_eq!(report["direct"]["status"], "skipped");
        assert_eq!(report["direct"]["reason"], "noPublicAddress");
        assert!(report["direct"].get("http").is_none());
        for key in ["selector", "chain", "chainResults", "serviceId"] {
            assert!(report.get(key).is_none(), "unexpected {key}");
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn changing_the_reference_during_dns_aborts_before_any_proxy_dial() {
        let f = Fixture::new(true, false).await;
        let mut request = f.selection().await;
        let url = format!(
            "/diagnostics/probes?instanceId={}&group=pick",
            request["instanceId"].as_str().unwrap()
        );
        request["selector"] = f.get(&url).await["selector"].clone();
        let change = async {
            let (msg, addr) = f.dns_query().await;
            assert_eq!(
                f.request(
                    "PUT",
                    "/proxies/pick",
                    &json!({"name":"test-node"}),
                    true
                )
                .await
                .0,
                StatusCode::ACCEPTED
            );
            answer_dns(&f, msg, addr).await;
        };
        let ((code, _), _) = timeout(Duration::from_secs(4), async {
            tokio::join!(f.post(&request), change)
        })
        .await
        .unwrap();
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(
            timeout(Duration::from_millis(60), f.socks.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn service_checks_require_an_exact_profile_and_a_public_dns_answer() {
        let f = Fixture::new(true, false).await;
        let mut request = f.selection().await;
        let options = f
            .get(&format!(
                "/diagnostics/probes?instanceId={}",
                request["instanceId"].as_str().unwrap()
            ))
            .await;
        let services = &options["services"];
        assert_eq!(
            services,
            &json!([{"id":"check","host":"www.gstatic.com","path":"/generate_204","expectedStatus":"204","allowDirect":false}])
        );
        request["serviceId"] = json!("check");
        for (key, value) in [
            ("serviceId", json!("secret-probe")),
            ("target", json!("www.cloudflare.com")),
            ("path", json!("/other")),
            ("allowDirect", json!(true)),
            ("proxies", json!([])),
        ] {
            let mut invalid = request.clone();
            invalid[key] = value;
            assert_eq!(f.post(&invalid).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        }
        assert!(f.dns.try_recv_from(&mut [0; 16]).is_err());
        let dns = async {
            let (msg, addr) = f.dns_query().await;
            answer_dns(&f, msg, addr).await;
        };
        let ((status, report), _) = timeout(Duration::from_secs(4), async {
            tokio::join!(f.post(&request), dns)
        })
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(report["serviceId"], "check");
        assert_eq!(report["dns"]["status"], "blocked");
        assert_eq!(report["direct"]["status"], "skipped");
        assert_eq!(report["direct"]["reason"], "directDisabled");
        assert_eq!(report["proxies"][0]["status"], "skipped");
        assert_eq!(report["proxies"][0]["reason"], "noPublicAddress");
        assert!(report["proxies"][0].get("http").is_none());
        assert!(
            timeout(Duration::from_millis(60), f.socks.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn chain_requests_are_bound_to_an_existing_topology_and_manual_revision() {
        let f = Fixture::new(true, false).await;
        let mut request = f.selection().await;
        let url = format!(
            "/diagnostics/probes?instanceId={}",
            request["instanceId"].as_str().unwrap()
        );
        let list = f.get(&url).await;
        let chains = list["chains"].as_array().unwrap();
        for name in ["indirect", "via-manual", "both"] {
            assert!(chains.contains(&json!(name)));
        }
        let static_chain = f.get(&format!("{url}&chain=indirect")).await;
        assert_eq!(
            static_chain["chain"]["hops"],
            json!(["test-node", "indirect"])
        );
        assert_eq!(static_chain["proxies"], json!(["test-node"]));
        let relay = f.get(&format!("{url}&chain=both")).await;
        assert_eq!(relay["chain"]["hops"], json!(["test-node", "backup-node"]));
        assert_eq!(relay["chain"]["kind"], "relay");
        for query in ["chain=smart", "chain=too-deep", "group=manual&chain=both"] {
            assert_eq!(
                f.request("GET", &format!("{url}&{query}"), &Value::Null, true)
                    .await
                    .0,
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
        let comparison = f.get(&format!("{url}&chain=via-manual")).await;
        assert_eq!(comparison["proxies"], json!(["test-node", "backup-node"]));
        assert_eq!(comparison["chain"]["selector"]["current"], "test-node");
        request["chain"] = comparison["chain"].clone();
        request["proxies"] = json!(["backup-node"]);
        assert_eq!(f.post(&request).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        request["proxies"] = json!(["test-node", "backup-node"]);
        let mut tampered = request.clone();
        tampered["chain"]["hops"][1] = json!("indirect");
        assert_eq!(f.post(&tampered).await.0, StatusCode::CONFLICT);
        assert_eq!(
            f.request(
                "PUT",
                "/proxies/manual",
                &json!({"name":"backup-node"}),
                true
            )
            .await
            .0,
            StatusCode::ACCEPTED
        );
        assert_eq!(f.post(&request).await.0, StatusCode::CONFLICT);
        assert!(f.dns.try_recv_from(&mut [0; 16]).is_err());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rejected_reload_preserves_the_policy_and_successful_reload_invalidates_old_checks()
     {
        let f = Fixture::new(true, false).await;
        let mut before = f.selection().await;
        let url = format!(
            "/diagnostics/probes?instanceId={}",
            before["instanceId"].as_str().unwrap()
        );
        let options = f.get(&url).await;
        let bad = f
            .config
            .replace("/generate_204", "/ready?token=secret-probe");
        let (code, validation) = f
            .request("POST", "/configs/validate", &json!({"payload":bad}), true)
            .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(validation["valid"], false);
        assert!(!validation.to_string().contains("secret-probe"));
        assert_eq!(
            f.request("PUT", "/configs", &json!({"payload":bad}), true)
                .await
                .0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(f.get(&url).await["services"], options["services"]);
        let start = f.config.find("diagnostic-targets:").unwrap();
        let end = f.config.find("secret:").unwrap();
        let mut replacement = f.config.clone();
        replacement.replace_range(start..end, "diagnostic-targets: []\n");
        assert_eq!(
            f.request("PUT", "/configs", &json!({"payload":replacement}), true)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
        common::wait_for_initial_network_recovery(f.port).await;
        let active = f.selection().await;
        assert_ne!(active["instanceId"], before["instanceId"]);
        before["serviceId"] = json!("check");
        assert_eq!(f.post(&before).await.0, StatusCode::CONFLICT);
        assert_eq!(
            f.request("GET", &url, &Value::Null, true).await.0,
            StatusCode::CONFLICT
        );
        let next = f
            .get(&format!(
                "/diagnostics/probes?instanceId={}",
                active["instanceId"].as_str().unwrap()
            ))
            .await;
        assert_eq!(next["services"], json!([]));
        assert_eq!(next["targets"], options["targets"]);
        let mut unavailable = active;
        unavailable["serviceId"] = json!("check");
        assert_eq!(
            f.post(&unavailable).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(f.dns.try_recv_from(&mut [0; 16]).is_err());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn manual_scope_binds_current_member_and_rejects_stale_selections() {
        let f = Fixture::new(true, false).await;
        let mut request = f.selection().await;
        let url = format!(
            "/diagnostics/probes?instanceId={}",
            request["instanceId"].as_str().unwrap()
        );
        let list = f.get(&url).await;
        let groups = list["groups"].as_array().unwrap();
        assert!(groups.contains(&json!("manual")));
        assert!(!groups.contains(&json!("smart")));
        let pick = f.get(&format!("{url}&group=pick")).await;
        assert_eq!(pick["selector"]["current"], "DIRECT");
        assert_eq!(pick["proxies"], json!(["test-node"]));
        request["selector"] = pick["selector"].clone();
        request["proxies"] = json!(["backup-node"]);
        assert_eq!(f.post(&request).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        let path = format!("{url}&group=manual");
        let group = f.get(&path).await;
        assert_eq!(group["selector"]["current"], "test-node");
        assert_eq!(group["proxies"], json!(["test-node", "backup-node"]));
        request["selector"] = group["selector"].clone();
        for proxies in [
            json!([]),
            json!(["test-node"]),
            json!(["backup-node"]),
            json!(["test-node", "smart"]),
        ] {
            request["proxies"] = proxies;
            assert_eq!(f.post(&request).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        }
        request["proxies"] = json!(["test-node", "backup-node"]);
        for member in ["backup-node", "test-node"] {
            assert_eq!(
                f.request("PUT", "/proxies/manual", &json!({"name": member}), true)
                    .await
                    .0,
                StatusCode::ACCEPTED
            );
            assert_eq!(f.post(&request).await.0, StatusCode::CONFLICT);
        }
        let refreshed = f.get(&path).await;
        assert_ne!(
            refreshed["selector"]["revision"],
            group["selector"]["revision"]
        );
        assert_eq!(
            refreshed["selector"]["current"],
            group["selector"]["current"]
        );
        assert!(f.dns.try_recv_from(&mut [0; 16]).is_err());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn invalid_and_stale_selections_never_start_work() {
        let f = Fixture::new(true, false).await;
        let selection = f.selection().await;
        for (key, value, status) in [
            ("target", json!("http://127.0.0.1/secret-probe"), 422),
            ("target", json!("www.gstatic.com:443"), 422),
            ("instanceId", json!(Uuid::new_v4()), 409),
            ("policyVersion", json!(u64::MAX), 409),
            ("networkVersion", json!(u64::MAX), 409),
            ("configVersion", json!(u64::MAX), 409),
            ("proxies", json!(["test-node", "test-node"]), 422),
            ("proxies", json!(["a", "b", "c", "d"]), 422),
            ("proxies", json!(["indirect"]), 422),
            ("proxies", json!(["pooled"]), 422),
            ("proxies", json!(["pick"]), 422),
            ("proxies", json!(["DIRECT"]), 422),
            ("proxies", json!(["test-node", "secret-probe"]), 422),
            ("url", json!("secret-probe"), 422),
            ("target", json!("secret-probe".repeat(1000)), 413),
        ] {
            let mut bad = selection.clone();
            bad[key] = value;
            assert_eq!(f.post(&bad).await.0.as_u16(), status, "{key}");
        }
        let cancel = format!(
            "/diagnostics/probes/{}?instanceId={}",
            selection["requestId"].as_str().unwrap(),
            selection["instanceId"].as_str().unwrap()
        );
        assert_eq!(
            f.request("DELETE", &cancel, &Value::Null, true).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(f.post(&selection).await.0, StatusCode::REQUEST_TIMEOUT);
        assert!(f.dns.try_recv_from(&mut [0; 16]).is_err());
        assert!(
            timeout(Duration::from_millis(20), f.socks.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn running_round_can_be_cancelled_before_any_dial() {
        let f = Fixture::new(true, false).await;
        let request = f.selection().await;
        let pending = f.post(&request);
        tokio::pin!(pending);
        tokio::select! {
            result = &mut pending => panic!("request ended early: {result:?}"),
            result = timeout(Duration::from_secs(3), f.dns_query()) => { result.unwrap(); },
        }
        let cancel = |id: &str| {
            format!(
                "/diagnostics/probes/{id}?instanceId={}",
                request["instanceId"].as_str().unwrap()
            )
        };
        let url = cancel(request["requestId"].as_str().unwrap());
        assert_eq!(
            f.request("DELETE", &url, &Value::Null, false).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            f.request(
                "DELETE",
                &cancel(&Uuid::new_v4().to_string()),
                &Value::Null,
                true
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(f.post(&request).await.0, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            f.request("DELETE", &url, &Value::Null, true).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            timeout(Duration::from_secs(2), pending).await.unwrap().0,
            StatusCode::REQUEST_TIMEOUT
        );
        assert_eq!(f.post(&request).await.0, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            timeout(Duration::from_millis(20), f.socks.accept())
                .await
                .is_err()
        );
    }

    async fn socks_request(stream: &mut tokio::net::TcpStream) -> (String, u16) {
        assert_eq!(stream.read_u8().await.unwrap(), 5);
        let n = stream.read_u8().await.unwrap() as usize;
        stream.read_exact(&mut vec![0; n]).await.unwrap();
        stream.write_all(&[5, 0]).await.unwrap();
        let mut header = [0; 4];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..3], &[5, 1, 0]);
        let host = match header[3] {
            1 => Ipv4Addr::from(stream.read_u32().await.unwrap()).to_string(),
            3 => {
                let mut host = vec![0; stream.read_u8().await.unwrap() as usize];
                stream.read_exact(&mut host).await.unwrap();
                String::from_utf8(host).unwrap()
            }
            other => panic!("unexpected address family {other}"),
        };
        let port = stream.read_u16().await.unwrap();
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 1, 1])
            .await
            .unwrap();
        (host, port)
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn service_pins_one_answer_and_preserves_sni_on_front_and_full_chain() {
        let f = Fixture::new(true, false).await;
        let mut request = f.selection().await;
        let url = format!(
            "/diagnostics/probes?instanceId={}&chain=both",
            request["instanceId"].as_str().unwrap()
        );
        request["chain"] = f.get(&url).await["chain"].clone();
        request["serviceId"] = json!("check");
        // The proxy only decodes the requested address. No connection is
        // made to it, and both the service and the chain exclude DIRECT.
        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let dns = async {
            let (msg, addr) = f.dns_query().await;
            answer_dns_with(&f, msg, addr, answer).await;
        };
        let serve = async || {
            let (mut stream, _) = f.socks.accept().await.unwrap();
            let mut target = socks_request(&mut stream).await;
            let chained =
                target == ("127.0.0.1".into(), f.socks.local_addr().unwrap().port());
            if chained {
                target = socks_request(&mut stream).await;
            }
            assert_eq!(target, (answer.to_string(), 443));
            let hello = tokio_rustls::LazyConfigAcceptor::new(
                rustls::server::Acceptor::default(),
                stream,
            )
            .await
            .unwrap();
            assert_eq!(hello.client_hello().server_name(), Some("www.gstatic.com"));
            chained
        };
        let ((status, report), _, a, b) = timeout(Duration::from_secs(5), async {
            tokio::join!(f.post(&request), dns, serve(), serve())
        })
        .await
        .unwrap();
        assert_ne!(a, b);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(report["direct"]["reason"], "chainOnly");
        assert_eq!(report["dns"]["status"], "resolved");
        for step in [&report["proxies"][0], &report["chainResults"][0]["path"]] {
            assert_eq!(step["status"], "tlsFailed");
            assert!(step.get("http").is_none());
        }
        assert!(!report.to_string().contains(&answer.to_string()));
        assert!(f.dns.try_recv_from(&mut [0; 16]).is_err());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn chained_probes_run_both_socks_handshakes_without_touching_live_choices()
    {
        for name in ["via-manual", "both"] {
            let f = Fixture::new(true, false).await;
            let mut request = f.selection().await;
            let url = format!(
                "/diagnostics/probes?instanceId={}&chain={name}",
                request["instanceId"].as_str().unwrap()
            );
            let options = f.get(&url).await;
            request["chain"] = options["chain"].clone();
            request["proxies"] = options["proxies"].clone();
            let count = request["proxies"].as_array().unwrap().len();
            let exit = if name == "both" {
                f.socks.local_addr().unwrap().port()
            } else {
                13008
            };
            let before = f.get("/proxies/manual").await;
            let history = f.get("/proxies/test-node/history").await;
            let dns = async {
                let (msg, addr) = f.dns_query().await;
                answer_dns(&f, msg, addr).await;
            };
            let serve = async || {
                let (mut stream, _) = f.socks.accept().await.unwrap();
                let mut target = socks_request(&mut stream).await;
                let chained = target.1 == exit && target.0 == "127.0.0.1";
                if chained {
                    // Emulate the configured second hop in the first tunnel.
                    target = socks_request(&mut stream).await;
                }
                assert_eq!(target, ("www.gstatic.com".into(), 443));
                assert_eq!(stream.read_u8().await.unwrap(), 22);
                stream.write_all(b"not TLS").await.unwrap();
                chained
            };
            let peers = async {
                for _ in 0..count {
                    let (a, b) = tokio::join!(serve(), serve());
                    assert_ne!(
                        a, b,
                        "one standalone check and one full chain required"
                    );
                }
            };
            let ((status, report), _, _) = timeout(Duration::from_secs(7), async {
                tokio::join!(f.post(&request), dns, peers)
            })
            .await
            .unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(report["chain"], request["chain"]);
            assert_eq!(report["direct"]["reason"], "chainOnly");
            assert_eq!(report["chainResults"].as_array().unwrap().len(), count);
            for i in 0..count {
                assert_eq!(report["chainResults"][i]["diagnosis"], "down");
                assert_eq!(report["chainResults"][i]["path"]["phase"], "tls");
                assert_eq!(report["chainResults"][i]["path"]["status"], "tlsFailed");
                assert_eq!(report["proxies"][i]["status"], "tlsFailed");
            }
            assert_eq!(history, f.get("/proxies/test-node/history").await);
            assert_eq!(before["now"], f.get("/proxies/manual").await["now"]);
            assert!(!report.to_string().contains("127.0.0.1"));
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn blocked_direct_does_not_mask_a_proxy_handshake_failure() {
        let f = Fixture::new(true, false).await;
        let mut request = f.selection().await;
        let url = format!(
            "/diagnostics/probes?instanceId={}&group=pick",
            request["instanceId"].as_str().unwrap()
        );
        request["selector"] = f.get(&url).await["selector"].clone();
        let history = f.get("/proxies/test-node/history").await;
        let selected = f.get("/proxies/pick").await["now"].clone();
        let dns = async {
            let (msg, addr) = f.dns_query().await;
            answer_dns(&f, msg, addr).await;
        };
        let proxy = async {
            let (mut stream, _) = f.socks.accept().await.unwrap();
            assert_eq!(
                socks_request(&mut stream).await,
                ("www.gstatic.com".into(), 443)
            );
            assert_eq!(stream.read_u8().await.unwrap(), 22); // TLS handshake, no HTTP
            stream.write_all(b"not TLS").await.unwrap();
        };
        let ((status, report), _, _) = timeout(Duration::from_secs(8), async {
            tokio::join!(f.post(&request), dns, proxy)
        })
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(report["requestId"], request["requestId"]);
        assert_eq!(report["selector"], request["selector"]);
        assert_eq!(report["dns"]["status"], "blocked");
        assert_eq!(report["direct"]["status"], "skipped");
        assert_eq!(report["proxies"][0]["status"], "tlsFailed");
        assert!(!report.to_string().contains("test-node"));
        assert!(!report.to_string().contains("127.0.0.1"));
        assert_eq!(history, f.get("/proxies/test-node/history").await);
        assert_eq!(selected, f.get("/proxies/pick").await["now"]);
    }
}
