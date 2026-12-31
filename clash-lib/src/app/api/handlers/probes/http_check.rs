//! A single, authenticated TLS stream, fixed origin form and no redirects.
//! Drive hyper in the caller so cancellation drops both halves of the exchange.
use http::{Method, Request, header};
use http_body_util::Empty;
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use super::Service;

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum ResultKind {
    Matched,
    Unexpected,
    Failed,
    TimedOut,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(super) struct Response {
    status: ResultKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    status_code: Option<u16>,
    elapsed_ms: u64,
}

impl Response {
    pub(super) fn timeout(elapsed_ms: u64) -> Self {
        Self {
            status: ResultKind::TimedOut,
            status_code: None,
            elapsed_ms,
        }
    }

    pub(super) async fn check<S>(stream: S, service: &Service) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let start = Instant::now();
        let code = status(stream, service).await;
        let status = match code {
            Some(value) if service.accepts(value) => ResultKind::Matched,
            Some(_) => ResultKind::Unexpected,
            None => ResultKind::Failed,
        };
        Self {
            status,
            status_code: code,
            elapsed_ms: start.elapsed().as_millis() as u64,
        }
    }
}

async fn status<S>(stream: S, service: &Service) -> Option<u16>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = Request::builder()
        .method(Method::HEAD)
        .uri(&service.path)
        .header(header::HOST, &service.host)
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .ok()?;
    let (mut sender, connection) = http1::Builder::new()
        .max_headers(64)
        .max_buf_size(16 * 1024)
        .handshake(TokioIo::new(stream))
        .await
        .ok()?;
    let response = sender.send_request(request);
    tokio::pin!(response);
    let reply = tokio::select! {
        result = &mut response => result,
        _ = connection => response.await,
    }
    .ok()?;
    let code = reply.status().as_u16();
    (200..=599).contains(&code).then_some(code)
}

#[cfg(feature = "mcp")]
pub(super) async fn exit_ip<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
) -> Option<std::net::IpAddr> {
    use http_body_util::{BodyExt, Limited};
    let request = Request::builder()
        .method(Method::GET)
        .uri("/cdn-cgi/trace")
        .header(header::HOST, "www.cloudflare.com")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .ok()?;
    let (mut sender, connection) = http1::Builder::new()
        .max_headers(64)
        .max_buf_size(16 * 1024)
        .handshake(TokioIo::new(stream))
        .await
        .ok()?;
    let exchange = async move {
        let reply = sender.send_request(request).await.ok()?;
        if reply.status() != 200 {
            return None;
        }
        let bytes = Limited::new(reply.into_body(), 4096)
            .collect()
            .await
            .ok()?
            .to_bytes();
        let mut ips = std::str::from_utf8(&bytes)
            .ok()?
            .lines()
            .filter_map(|line| line.strip_prefix("ip="));
        let ip = ips.next()?.parse().ok()?;
        ips.next().is_none().then_some(ip)
    };
    tokio::pin!(exchange);
    tokio::select! {result=&mut exchange=>result,_=connection=>exchange.await}
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "mcp")]
    #[tokio::test]
    async fn exit_requires_one_bounded_address() {
        for (body, ok) in [
            ("ip=1.1.1.1".to_owned(), true),
            ("ip=::1\nip=::2".to_owned(), false),
            ("ip=1.1.1.1\n".to_owned() + &"x".repeat(4096), false),
        ] {
            let (client, mut server) = tokio::io::duplex(8192);
            let task = tokio::spawn(async move {
                let mut buf = [0; 1024];
                let n = server.read(&mut buf).await.unwrap();
                assert!(buf[..n].starts_with(b"GET /cdn-cgi/trace "));
                server
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            });
            assert_eq!(exit_ip(client).await.is_some(), ok);
            task.await.unwrap();
        }
    }
    use super::*;
    use crate::config::internal::diagnostics::DiagnosticTargets;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut server: S, reply: &[u8]) {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(server.read_u8().await.unwrap());
            assert!(request.len() <= 512);
        }
        let raw = String::from_utf8(request).unwrap().to_ascii_lowercase();
        let mut lines = raw.lines();
        assert_eq!(lines.next(), Some("head /generate_204 http/1.1"));
        let mut headers = lines.filter(|s| !s.is_empty()).collect::<Vec<_>>();
        headers.sort_unstable();
        assert_eq!(headers, ["connection: close", "host: www.gstatic.com"]);
        let _ = server.write_all(reply).await;
        let _ = server.shutdown().await;
    }

    async fn simulate(reply: &[u8]) -> Response {
        let targets = DiagnosticTargets::default();
        let (client, server) = tokio::io::duplex(32768);
        let (_, response) = tokio::join!(
            serve(server, reply),
            Response::check(client, &targets.0[0])
        );
        response
    }

    #[tokio::test]
    async fn reports_status_separately_from_transport_without_headers_or_redirects()
    {
        for code in [200, 204, 302, 401, 403, 404, 429, 500, 503] {
            let reply = format!(
                "HTTP/1.1 {code} status\r\nSet-Cookie: secret\r\nLocation: https://secret.example.com\r\n\r\n"
            );
            let response = simulate(reply.as_bytes()).await;
            assert_eq!(response.status_code, Some(code));
            assert_eq!(
                response.status,
                if code == 204 {
                    ResultKind::Matched
                } else {
                    ResultKind::Unexpected
                }
            );
            assert!(!serde_json::to_string(&response).unwrap().contains("secret"));
        }
        assert_eq!(
            simulate(
                b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"
            )
            .await
            .status_code,
            Some(204)
        );
    }

    #[tokio::test]
    async fn malformed_truncated_and_oversized_heads_never_match() {
        let long = format!(
            "HTTP/1.1 204 status\r\nX-Long: {}\r\n\r\n",
            "x".repeat(20000)
        );
        for reply in [
            "not HTTP\r\n\r\n",
            "HTTP/1.1 204 status\r\n",
            "HTTP/1.1 101 Switch\r\n\r\n",
            "HTTP/1.1 600 Bad\r\n\r\n",
            &long,
        ] {
            assert_eq!(simulate(reply.as_bytes()).await.status, ResultKind::Failed);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_releases_both_halves_without_a_detached_worker() {
        let targets = DiagnosticTargets::default();
        let (client, mut server) = tokio::io::duplex(1024);
        let (result, elapsed) =
            super::super::budget::step(Response::check(client, &targets.0[0])).await;
        assert!(result.is_none());
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        assert!(sent.starts_with(b"HEAD "));
        assert_eq!(Response::timeout(elapsed).status, ResultKind::TimedOut);
    }

    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
    #[tokio::test]
    async fn actual_https_head_over_a_trusted_in_memory_stream() {
        use rustls::{
            ClientConfig, RootCertStore, ServerConfig, pki_types::PrivateKeyDer,
        };
        use std::sync::Arc;
        use tokio_rustls::{TlsAcceptor, TlsConnector};
        crate::setup_default_crypto_provider();
        let targets = DiagnosticTargets::default();
        let service = &targets.0[0];
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![service.host.clone()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
        let server = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        let accept = TlsAcceptor::from(Arc::new(server));
        let client = TlsConnector::from(Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let (a, b) = tokio::io::duplex(16384);
        let responder = async {
            let stream = accept.accept(a).await.unwrap();
            assert_eq!(
                stream.get_ref().1.server_name(),
                Some(service.host.as_str())
            );
            serve(stream, b"HTTP/1.1 204 No Content\r\n\r\n").await;
        };
        let check = async {
            let stream = client
                .connect(service.host.clone().try_into().unwrap(), b)
                .await
                .unwrap();
            Response::check(stream, service).await
        };
        let (_, response) = tokio::join!(responder, check);
        assert_eq!(response.status, ResultKind::Matched);
    }
}
