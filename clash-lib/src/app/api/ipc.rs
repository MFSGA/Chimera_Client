use tracing::error;

#[cfg(windows)]
pub async fn serve_ipc(
    router: axum::Router,
    path: &str,
    ready_signal: super::runner::ApiReadySignal,
) -> crate::Result<()> {
    use tokio::net::windows::named_pipe;
    use tracing::info;

    info!("Starting API server on NamedPipe {path}");

    let server = match named_pipe::ServerOptions::new()
        .first_pipe_instance(true)
        .create(path)
    {
        Ok(server) => server,
        Err(err) => {
            let err = crate::Error::Operation(format!("Cannot create pipe {err}"));
            ready_signal.fail(err.to_string());
            return Err(err);
        }
    };

    ready_signal.ready_to_serve().await?;
    // Retire every accepted pipe when the listener is dropped, including
    // cancellation by the outer select or failure to create the next pipe.
    let listener = tokio_util::sync::CancellationToken::new().drop_guard();
    let mut server = server;
    loop {
        server
            .connect()
            .await
            .map_err(|e| crate::Error::Operation(format!("NamedPipe error: {e}")))?;
        let connected_client = server;
        server = named_pipe::ServerOptions::new().create(path).map_err(|e| {
            crate::Error::Operation(format!("Cannot create NamedPipe: {e}"))
        })?;
        tokio::spawn(serve_pipe_connection(
            connected_client,
            router.clone(),
            listener.token().clone(),
        ));
    }
}

#[cfg(any(windows, test))]
async fn serve_pipe_connection<S>(
    pipe: S,
    router: axum::Router,
    retired: tokio_util::sync::CancellationToken,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use axum::{body::Body, response::IntoResponse};
    use futures::future::Either;
    use hyper_util::rt::TokioIo;
    use tower::Service as _;

    use super::middlewares::websocket_uri_rewrite::rewrite_websocket_uri;

    let stopping = retired.clone();
    let service = hyper::service::service_fn(
        move |request: http::Request<hyper::body::Incoming>| {
            // Hyper can process more than one buffered request in a poll.
            if stopping.is_cancelled() {
                return Either::Left(std::future::ready(Ok(
                    http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
                )));
            }
            let request = rewrite_websocket_uri(request.map(Body::new));
            Either::Right(router.clone().call(request))
        },
    );
    let connection = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(pipe), service)
        .with_upgrades();
    tokio::pin!(connection);
    let result = tokio::select! {
        biased;
        _ = retired.cancelled() => {
            // A running PUT /configs can itself be waiting for this listener
            // to retire. Drain its response without blocking listener shutdown.
            connection.as_mut().graceful_shutdown();
            connection.await
        }
        result = &mut connection => result,
    };
    if let Err(err) = result {
        error!("NamedPipe error: {}", err);
    }
}

#[cfg(unix)]
pub async fn serve_ipc(
    router: axum::Router,
    path: &str,
    ready_signal: super::runner::ApiReadySignal,
) -> crate::Result<()> {
    use std::{path::PathBuf, sync::Arc};

    use axum::{
        ServiceExt, extract::connect_info::Connected, serve::IncomingStream,
    };
    use tokio::net::UnixListener;
    use tower::{Layer, util::MapRequestLayer};
    use tracing::info;

    use super::middlewares::websocket_uri_rewrite::rewrite_websocket_uri;

    let path = PathBuf::from(path);

    info!("Start API server on IPC address {:?}", path);

    use std::os::unix::fs::FileTypeExt as _;

    match tokio::fs::symlink_metadata(&path).await {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                let err = crate::Error::Operation(format!(
                    "Existing IPC path is not a Unix socket: {}",
                    path.display()
                ));
                ready_signal.fail(err.to_string());
                return Err(err);
            }
            if let Err(e) = tokio::fs::remove_file(&path).await {
                let err = crate::Error::Operation(format!(
                    "Cannot remove existing IPC socket: {e}",
                ));
                ready_signal.fail(err.to_string());
                return Err(err);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            let err = crate::Error::Operation(format!(
                "Cannot inspect existing IPC path: {e}",
            ));
            ready_signal.fail(err.to_string());
            return Err(err);
        }
    }

    if let Some(parent) = path.parent()
        && let Err(e) = tokio::fs::create_dir_all(parent).await
    {
        let err = crate::Error::Operation(format!("Cannot create IPC dir: {e}"));
        ready_signal.fail(err.to_string());
        return Err(err);
    }

    let uds = match UnixListener::bind(&path) {
        Ok(uds) => uds,
        Err(e) => {
            let err =
                crate::Error::Operation(format!("Cannot bind on IPC address: {e}"));
            ready_signal.fail(err.to_string());
            return Err(err);
        }
    };
    ready_signal.ready_to_serve().await?;

    #[derive(Clone, Debug)]
    #[allow(dead_code)]
    struct UdsConnectInfo {
        peer_addr: Option<Arc<tokio::net::unix::SocketAddr>>,
        peer_cred: Option<tokio::net::unix::UCred>,
    }

    impl Connected<IncomingStream<'_, UnixListener>> for UdsConnectInfo {
        fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
            Self {
                peer_addr: stream.io().peer_addr().ok().map(Arc::new),
                peer_cred: stream.io().peer_cred().ok(),
            }
        }
    }

    let app = MapRequestLayer::new(rewrite_websocket_uri).layer(router);
    axum::serve(
        uds,
        app.into_make_service_with_connect_info::<UdsConnectInfo>(),
    )
    .await
    .map_err(|e| {
        error!("IPC API server error: {}", e);
        crate::Error::Operation(format!("IPC API server error: {e}"))
    })
}

#[cfg(all(not(unix), not(windows)))]
pub async fn serve_ipc(
    _router: axum::Router,
    _path: &str,
    ready_signal: super::runner::ApiReadySignal,
) -> crate::Result<()> {
    error!("IPC only get supported on Unix and Windows");
    let err = crate::Error::Operation(
        "IPC only get supported on Unix and Windows".to_string(),
    );
    ready_signal.fail(err.to_string());
    Err(err)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[cfg(feature = "ws")]
    use axum::{
        Router,
        extract::{
            Query,
            ws::{Message, WebSocketUpgrade},
        },
        response::IntoResponse,
        routing::get,
    };
    #[cfg(feature = "ws")]
    use futures::StreamExt;
    #[cfg(feature = "ws")]
    use std::collections::HashMap;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn staged_ipc_queues_requests_until_publication() {
        use std::time::Duration;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixStream,
            sync::watch,
            time::timeout,
        };

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("api.sock");
        let endpoint = path.clone();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (publish, publication) = watch::channel(false);
        let ready = super::super::runner::ApiReadySignal::new(
            Some(ready_tx),
            1,
            publication,
        );
        let serving = tokio::spawn(async move {
            let routes = axum::Router::new()
                .route("/rules", axum::routing::get(|| async { "committed" }));
            serve_ipc(routes, endpoint.to_str().unwrap(), ready).await
        });
        let deadline = Duration::from_secs(5);
        timeout(deadline, ready_rx).await.unwrap().unwrap().unwrap();
        let mut peer = UnixStream::connect(&path).await.unwrap();
        peer.write_all(
            b"GET /rules HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        assert!(
            timeout(Duration::from_millis(50), peer.read_u8())
                .await
                .is_err()
        );
        publish.send(true).unwrap();
        let mut response = String::new();
        timeout(deadline, peer.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.ends_with("committed"));
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn regular_file_at_ipc_path_is_preserved_and_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let socket_path = temp.path().join("api.sock");
        std::fs::write(&socket_path, b"keep-me").unwrap();
        let (ready_tx, ready_rx) = oneshot::channel();
        let ready = super::super::runner::ApiReadySignal::new(
            Some(ready_tx),
            1,
            tokio::sync::watch::channel(true).1,
        );

        let result =
            serve_ipc(axum::Router::new(), socket_path.to_str().unwrap(), ready)
                .await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("not a Unix socket"));
        assert_eq!(std::fs::read(&socket_path).unwrap(), b"keep-me");
        assert_eq!(ready_rx.await.unwrap(), Err(err.to_string()));
    }

    #[tokio::test]
    async fn ipc_bind_failure_reports_readiness_error() {
        let temp = tempfile::tempdir().unwrap();
        let blocking_file = temp.path().join("not-a-directory");
        std::fs::write(&blocking_file, b"x").unwrap();
        let socket_path = blocking_file.join("api.sock");
        let (ready_tx, ready_rx) = oneshot::channel();
        let ready = super::super::runner::ApiReadySignal::new(
            Some(ready_tx),
            1,
            tokio::sync::watch::channel(true).1,
        );

        let result =
            serve_ipc(axum::Router::new(), socket_path.to_str().unwrap(), ready)
                .await;

        let err = result.expect_err("invalid IPC path should fail setup");
        assert_eq!(ready_rx.await.unwrap(), Err(err.to_string()));
    }

    #[cfg(feature = "ws")]
    #[tokio::test]
    async fn ipc_websocket_rewrites_legacy_path_and_preserves_query() {
        async fn websocket_endpoint(
            ws: WebSocketUpgrade,
            Query(query): Query<HashMap<String, String>>,
        ) -> impl IntoResponse {
            let token = query.get("token").cloned().unwrap_or_default();
            ws.on_upgrade(move |mut socket| async move {
                let _ = socket.send(Message::Text(token.into())).await;
            })
        }

        let temp = tempfile::tempdir().unwrap();
        let socket_path = temp.path().join("api.sock");
        let (ready_tx, ready_rx) = oneshot::channel();
        let ready = super::super::runner::ApiReadySignal::new(
            Some(ready_tx),
            1,
            tokio::sync::watch::channel(true).1,
        );
        let router = Router::new().route("/ws/events", get(websocket_endpoint));
        let server = tokio::spawn(async move {
            let _ = serve_ipc(router, socket_path.to_str().unwrap(), ready).await;
        });

        assert!(ready_rx.await.unwrap().is_ok());
        let stream = tokio::net::UnixStream::connect(temp.path().join("api.sock"))
            .await
            .expect("failed to connect to Unix API socket");
        let (mut socket, response) = tokio_tungstenite::client_async(
            "ws://localhost/events?token=ipc-contract",
            stream,
        )
        .await
        .expect("IPC WebSocket path should be rewritten before routing");
        assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
        let message =
            tokio::time::timeout(std::time::Duration::from_secs(2), socket.next())
                .await
                .expect("timed out waiting for IPC WebSocket payload")
                .expect("IPC WebSocket closed before sending payload")
                .expect("failed to receive IPC WebSocket payload");
        assert!(
            matches!(message, tokio_tungstenite::tungstenite::Message::Text(text) if text == "ipc-contract")
        );

        server.abort();
    }
}

#[cfg(test)]
mod pipe_connection_tests {
    use std::{sync::Arc, time::Duration};

    use axum::{
        Router,
        routing::{get, put},
    };
    use bytes::Bytes;
    use http::{Request, StatusCode};
    use http_body_util::{BodyExt, Empty};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;
    use tokio::{sync::Notify, task::JoinHandle, time::timeout};
    use tokio_util::sync::CancellationToken;

    const LIMIT: Duration = Duration::from_secs(3);

    async fn connect(
        routes: Router,
        retired: &CancellationToken,
    ) -> (http1::SendRequest<Empty<Bytes>>, JoinHandle<()>) {
        let (client, pipe) = tokio::io::duplex(8192);
        let server = tokio::spawn(super::serve_pipe_connection(
            pipe,
            routes,
            retired.clone(),
        ));
        let (sender, driver) = http1::handshake(TokioIo::new(client)).await.unwrap();
        tokio::spawn(async move {
            let _ = driver.await;
        });
        (sender, server)
    }

    #[tokio::test]
    async fn retiring_pipe_closes_idle_keep_alive_before_another_request() {
        let listener = CancellationToken::new().drop_guard();
        let (mut client, server) = connect(
            Router::new().route("/rules", get(|| async { "old rules" })),
            listener.token(),
        )
        .await;
        let request = || Request::get("/rules").body(Empty::new()).unwrap();
        let response = client.send_request(request()).await.unwrap();
        assert_eq!(response.collect().await.unwrap().to_bytes(), "old rules");
        client.ready().await.unwrap();
        drop(listener);
        // Race a new request with retirement on a live HTTP/1 connection.
        let next = timeout(LIMIT, client.send_request(request()))
            .await
            .unwrap();
        if let Ok(response) = next {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        timeout(LIMIT, server)
            .await
            .expect("idle pipe leaked")
            .unwrap();
    }

    #[tokio::test]
    async fn retiring_pipe_never_dispatches_buffered_requests_to_old_rules() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let retired = CancellationToken::new();
        let retire = retired.clone();
        let routes = Router::new()
            .route(
                "/configs",
                put(move || {
                    retire.cancel();
                    async { StatusCode::NO_CONTENT }
                }),
            )
            .route("/rules", get(|| async { "old rules" }));
        let (mut client, pipe) = tokio::io::duplex(8192);
        // Deliver both requests in one read so Hyper can process the second
        // request before the outer select has observed cancellation.
        client.write_all(concat!(
            "PUT /configs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
            "GET /rules HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ).as_bytes()).await.unwrap();
        let server =
            tokio::spawn(super::serve_pipe_connection(pipe, routes, retired));
        let mut response = String::new();
        timeout(LIMIT, client.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with("HTTP/1.1 204"));
        assert!(!response.contains("old rules"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn retiring_pipe_drains_the_request_that_started_reload() {
        let listener = CancellationToken::new().drop_guard();
        let entered = Arc::new(Notify::new());
        let committed = Arc::new(Notify::new());
        let routes = Router::new().route(
            "/configs",
            put({
                let entered = entered.clone();
                let committed = committed.clone();
                move || async move {
                    entered.notify_one();
                    committed.notified().await;
                    StatusCode::NO_CONTENT
                }
            }),
        );
        let (mut client, server) = connect(routes, listener.token()).await;
        let reply = client
            .send_request(Request::put("/configs").body(Empty::new()).unwrap());
        timeout(LIMIT, entered.notified()).await.unwrap();
        drop(listener);
        tokio::task::yield_now().await;
        committed.notify_one();
        let response = timeout(LIMIT, reply).await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        timeout(LIMIT, server)
            .await
            .expect("retired pipe remained open")
            .unwrap();
    }
}
