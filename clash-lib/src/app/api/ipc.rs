use tracing::error;

#[cfg(windows)]
pub async fn serve_ipc(
    router: axum::Router,
    path: &str,
    ready_signal: super::runner::ApiReadySignal,
) -> crate::Result<()> {
    use axum::body::Body;
    use hyper_util::rt::TokioIo;
    use tokio::net::windows::named_pipe;
    use tower::Service as _;
    use tracing::info;

    use super::middlewares::websocket_uri_rewrite::rewrite_websocket_uri;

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

    ready_signal.ready();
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
        let router = router.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(connected_client);
            let hyper_service = hyper::service::service_fn(
                move |request: http::Request<hyper::body::Incoming>| {
                    let request = rewrite_websocket_uri(request.map(Body::new));
                    router.clone().call(request)
                },
            );

            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, hyper_service)
                .with_upgrades()
                .await
            {
                error!("NamedPipe error: {}", e);
            }
        });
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
    ready_signal.ready();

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
    async fn regular_file_at_ipc_path_is_preserved_and_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let socket_path = temp.path().join("api.sock");
        std::fs::write(&socket_path, b"keep-me").unwrap();
        let (ready_tx, ready_rx) = oneshot::channel();
        let ready = super::super::runner::ApiReadySignal::new(Some(ready_tx), 1);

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
        let ready = super::super::runner::ApiReadySignal::new(Some(ready_tx), 1);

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
        let ready = super::super::runner::ApiReadySignal::new(Some(ready_tx), 1);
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
