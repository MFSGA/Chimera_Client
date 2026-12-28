//! Isolated controller tests. A loopback DNS server returns a non-routable
//! answer, so even the positive API path never contacts a public target.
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
  - {{name: test-node, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: indirect, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: test-node}}
{pooled}proxy-groups:
  - name: pick
    type: select
    proxies: [DIRECT, test-node]
rules:
  - MATCH,DIRECT
"#,
            if secret { "clash-rs" } else { "" },
            dns.local_addr().unwrap().port(),
            routed,
            dns.local_addr().unwrap().port(),
            socks.local_addr().unwrap().port(),
            socks.local_addr().unwrap().port()
        );
        let cwd = tempfile::tempdir().unwrap();
        let core = common::ClashInstance::start(
            Options {
                config: Config::Str(config),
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
        let body = if method == "POST" {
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
        if path.starts_with("/diagnostics/probes") && status.is_success() {
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        let bytes = response.collect().await.unwrap().to_bytes();
        if status.is_success() && !bytes.is_empty() {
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
        assert_eq!(options["proxies"], json!(["test-node"]));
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

    #[tokio::test]
    #[serial_test::serial]
    async fn blocked_direct_does_not_mask_a_proxy_handshake_failure() {
        let f = Fixture::new(true, false).await;
        let request = f.selection().await;
        let history = f.get("/proxies/test-node/history").await;
        let selected = f.get("/proxies/pick").await["now"].clone();
        let dns = async {
            let (msg, addr) = f.dns_query().await;
            let query = &msg.queries[0];
            let mut reply =
                op::Message::response(msg.metadata.id, op::OpCode::Query);
            reply.add_query(query.clone());
            reply.add_answer(rr::Record::from_rdata(
                query.name().clone(),
                5,
                rr::RData::A(rr::rdata::A(Ipv4Addr::LOCALHOST)),
            ));
            f.dns.send_to(&reply.to_vec().unwrap(), addr).await.unwrap();
        };
        let proxy = async {
            let (mut stream, _) = f.socks.accept().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 5);
            let n = stream.read_u8().await.unwrap() as usize;
            stream.read_exact(&mut vec![0; n]).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut header = [0; 5];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], &[5, 1, 0, 3]);
            let mut host = vec![0; header[4] as usize];
            stream.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"www.gstatic.com");
            assert_eq!(stream.read_u16().await.unwrap(), 443);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 1, 1])
                .await
                .unwrap();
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
        assert_eq!(report["dns"]["status"], "blocked");
        assert_eq!(report["direct"]["status"], "skipped");
        assert_eq!(report["proxies"][0]["status"], "tlsFailed");
        assert!(!report.to_string().contains("test-node"));
        assert!(!report.to_string().contains("127.0.0.1"));
        assert_eq!(history, f.get("/proxies/test-node/history").await);
        assert_eq!(selected, f.get("/proxies/pick").await["now"]);
    }
}
