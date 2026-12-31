#![cfg(feature = "ws")]

use clash_lib::{Config, Options};
use futures::StreamExt;
use std::{net::TcpListener, path::PathBuf, time::Duration};
use tokio_tungstenite::{connect_async, tungstenite::Message};

mod common;

use common::ClashInstance;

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
    let (api_port, socks_port) = available_ports();
    let config = format!(
        r#"
allow-lan: false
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
  - {{name: REJECT_alias, type: reject}}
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
    .expect("failed to start isolated WebSocket API client");
    (clash, api_port)
}

async fn first_json_message(api_port: u16, path: &str) -> serde_json::Value {
    let url = format!("ws://127.0.0.1:{api_port}{path}");
    let (mut socket, response) = connect_async(url)
        .await
        .expect("failed to connect to authenticated Dashboard WebSocket");
    assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);

    let message = tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await
        .expect("timed out waiting for Dashboard WebSocket payload")
        .expect("Dashboard WebSocket closed before sending a payload")
        .expect("failed to receive Dashboard WebSocket payload");
    let Message::Text(body) = message else {
        panic!("Dashboard WebSocket should send a text JSON payload");
    };
    serde_json::from_str(body.as_ref()).expect("Dashboard payload should be JSON")
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn dashboard_websocket_payloads_match_typescript_models() {
    let (_clash, api_port) = start_client();

    let traffic = first_json_message(api_port, "/traffic?token=clash-rs").await;
    assert!(traffic["up"].is_u64());
    assert!(traffic["down"].is_u64());

    let ws_traffic =
        first_json_message(api_port, "/ws/traffic?token=clash-rs").await;
    assert!(ws_traffic["up"].is_u64());
    assert!(ws_traffic["down"].is_u64());
    assert!(ws_traffic["upTotal"].is_u64());
    assert!(ws_traffic["downTotal"].is_u64());

    let connections =
        first_json_message(api_port, "/connections?token=clash-rs").await;
    assert!(connections["connections"].is_array());
    assert!(connections["downloadTotal"].is_u64());
    assert!(connections["uploadTotal"].is_u64());
    assert!(connections["memory"].is_u64());

    let flows =
        first_json_message(api_port, "/flows?token=clash-rs&interval=1&top=10")
            .await;
    assert!(flows.is_array());
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn connections_websocket_interval_is_milliseconds() {
    let (_clash, api_port) = start_client();
    let url = format!(
        "ws://127.0.0.1:{api_port}/ws/connections?token=clash-rs&interval=100"
    );
    let (mut socket, response) = connect_async(url)
        .await
        .expect("failed to connect to connections WebSocket");
    assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);

    let first_message = tokio::time::timeout(Duration::from_secs(2), socket.next())
        .await
        .expect("connections WebSocket did not send its first snapshot")
        .expect("connections WebSocket closed before sending a snapshot")
        .expect("failed to receive connections WebSocket snapshot");
    let Message::Text(first_body) = first_message else {
        panic!("connections WebSocket should send text JSON snapshots");
    };
    let first_payload: serde_json::Value = serde_json::from_str(first_body.as_ref())
        .expect("first snapshot should be JSON");
    assert!(first_payload["connections"].is_array());

    let second_frame_started = tokio::time::Instant::now();
    let second_message =
        tokio::time::timeout(Duration::from_millis(750), socket.next())
            .await
            .expect("connections WebSocket ignored the 100ms interval")
            .expect("connections WebSocket closed before sending its next snapshot")
            .expect("failed to receive connections WebSocket snapshot");
    assert!(second_frame_started.elapsed() < Duration::from_millis(750));
    let Message::Text(second_body) = second_message else {
        panic!("connections WebSocket should send text JSON snapshots");
    };
    let second_payload: serde_json::Value =
        serde_json::from_str(second_body.as_ref())
            .expect("second snapshot should be JSON");
    assert!(second_payload["connections"].is_array());
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn dashboard_websocket_rejects_invalid_query_token() {
    let (_clash, api_port) = start_client();
    let url = format!("ws://127.0.0.1:{api_port}/traffic?token=invalid");

    match connect_async(url).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        }
        Err(error) => panic!("unexpected WebSocket handshake error: {error}"),
        Ok(_) => panic!("WebSocket upgrade should reject an invalid token"),
    }
}

async fn replace_controller_secret(api_port: u16) {
    let url = format!("http://127.0.0.1:{api_port}/configs");
    let payload = format!(
        "external-controller: 127.0.0.1:{api_port}\nsecret: replacement\nmmdb: null\nrules: [\"MATCH,DIRECT\"]\n"
    );
    let request = hyper::Request::put(&url)
        .header(http::header::AUTHORIZATION, "Bearer clash-rs")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            serde_json::json!({"payload": payload}).to_string(),
        )))
        .unwrap();
    let response = common::send_http_request(url.parse().unwrap(), request)
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn logs_still_require_a_websocket_upgrade() {
    let (_clash, api_port) = start_client();
    let url = format!("http://127.0.0.1:{api_port}/logs");
    let request = hyper::Request::get(&url)
        .header(http::header::AUTHORIZATION, "Bearer clash-rs")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let response = common::send_http_request(url.parse().unwrap(), request)
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn log_and_stats_streams_close_when_controller_secret_changes() {
    let (_clash, api_port) = start_client();
    let mut sockets = Vec::new();
    for path in ["/logs", "/ws/logs", "/traffic", "/ws/memory"] {
        let url = format!("ws://127.0.0.1:{api_port}{path}?token=clash-rs");
        let (socket, _) = connect_async(url).await.unwrap();
        sockets.push((path, socket));
    }

    replace_controller_secret(api_port).await;
    for (path, mut socket) in sockets {
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(Ok(frame)) = socket.next().await {
                if matches!(frame, Message::Close(_)) {
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("old controller kept {path} open"));
    }

    let url = format!("ws://127.0.0.1:{api_port}/logs?token=replacement");
    connect_async(url)
        .await
        .expect("replacement logs should work");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn active_dashboard_websocket_closes_when_runtime_stops() {
    let (api_port, socks_port) = available_ports();
    let config = format!(
        r#"
allow-lan: false
bind-address: 127.0.0.1
socks-port: {socks_port}
mode: direct
log-level: error
mmdb: null
external-controller: 127.0.0.1:{api_port}
secret: clash-rs
tun:
  enable: false
rules:
  - MATCH,DIRECT
"#
    );
    let cwd =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/config/client");
    let options = Options {
        config: Config::Str(config),
        cwd: Some(cwd.to_string_lossy().to_string()),
        rt: None,
        log_file: None,
        config_path: None,
    };
    let (handle, token) = tokio::task::spawn_blocking(move || {
        clash_lib::start_scaffold_instance(options)
    })
    .await
    .expect("runtime startup worker should not panic")
    .expect("runtime should start before opening the WebSocket");

    let url = format!("ws://127.0.0.1:{api_port}/traffic?token=clash-rs");
    let websocket_result: Result<(), String> = async {
        let (mut socket, response) =
            tokio::time::timeout(Duration::from_secs(5), connect_async(url))
                .await
                .map_err(|_| "WebSocket connect timed out".to_owned())?
                .map_err(|error| format!("WebSocket connect failed: {error}"))?;
        if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
            return Err(format!(
                "unexpected WebSocket status {}",
                response.status()
            ));
        }

        let first_message =
            tokio::time::timeout(Duration::from_secs(3), socket.next())
                .await
                .map_err(|_| "WebSocket payload timed out".to_owned())?
                .ok_or_else(|| {
                    "WebSocket closed before its first payload".to_owned()
                })?
                .map_err(|error| format!("WebSocket receive failed: {error}"))?;
        if !matches!(first_message, Message::Text(_)) {
            return Err(format!(
                "expected a traffic JSON message, received {first_message:?}"
            ));
        }

        token.cancel();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match socket.next().await {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                    Some(_) => continue,
                }
            }
        })
        .await
        .map_err(|_| {
            "active WebSocket stayed open after runtime shutdown".to_owned()
        })?;
        drop(socket);
        Ok(())
    }
    .await;

    token.cancel();
    let join_result = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || handle.join()),
    )
    .await
    .expect("runtime thread did not stop after cancellation")
    .expect("runtime join worker should not panic");
    assert!(join_result.is_ok(), "runtime thread should exit cleanly");
    assert!(
        websocket_result.is_ok(),
        "WebSocket shutdown assertion failed: {websocket_result:?}"
    );
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", api_port)).is_err(),
        "API listener should be closed after runtime shutdown"
    );
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn connections_stream_is_retired_when_controller_reloads_at_same_address() {
    let current = reload_with_stream("connections", 100).await;
    assert!(current["connections"].is_array());
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn flows_stream_is_retired_when_controller_reloads_at_same_address() {
    let current = reload_with_stream("flows", 1).await;
    assert!(current.is_array());
}

async fn reload_with_stream(stream: &str, interval: u64) -> serde_json::Value {
    let (_clash, api_port) = start_client();
    let (mut socket, _) = connect_async(format!(
        "ws://127.0.0.1:{api_port}/ws/{stream}?token=clash-rs&interval={interval}"
    ))
    .await
    .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await
        .unwrap();
    assert!(matches!(first, Some(Ok(Message::Text(_)))));

    replace_controller_secret(api_port).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(frame)) = socket.next().await {
            if matches!(frame, Message::Close(_)) {
                break;
            }
        }
    })
    .await
    .expect("old controller kept streaming obsolete snapshots");
    first_json_message(api_port, &format!("/ws/{stream}?token=replacement")).await
}

/// Chimera subscribes on the Unix controller without a /ws prefix.
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn unix_metrics_upgrade_on_standard_and_prefixed_paths() {
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let config = format!(
        "external-controller-ipc: {}\nmmdb: null\nmode: direct\nrules: ['MATCH,DIRECT']\n",
        serde_json::to_string(&path).unwrap()
    );
    let _instance = ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![],
    )
    .unwrap();

    let stream = UnixStream::connect(&path).await.unwrap();
    let (mut client, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = http::Request::get("/memory")
        .header(http::header::HOST, "localhost")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let response = client.send_request(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let snapshot: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(snapshot["inuse"].is_u64());

    let check = async |route: &str, fields: &[&str]| {
        let stream = UnixStream::connect(&path).await.unwrap();
        let (mut socket, response) = tokio_tungstenite::client_async(
            format!("ws://localhost{route}"),
            stream,
        )
        .await
        .unwrap_or_else(|err| panic!("{route} upgrade failed: {err}"));
        assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
        for _ in 0..2 {
            let message = socket.next().await.unwrap().unwrap();
            let frame: serde_json::Value =
                serde_json::from_str(message.to_text().unwrap()).unwrap();
            for field in fields {
                assert!(frame[*field].is_u64(), "{route} missing {field}");
            }
        }
    };
    let memory = &["inuse", "oslimit"];
    let traffic = &["up", "down", "upTotal", "downTotal"];
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            check("/memory", memory),
            check("/ws/memory", memory),
            check("/traffic", traffic),
            check("/ws/traffic", traffic),
        );
    })
    .await
    .expect("timed out waiting for two Unix metric frames");
}
