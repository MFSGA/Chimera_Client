use std::{io, sync::Arc};

use futures::FutureExt;
use hyper_util::rt::TokioIo;
use tracing::{trace, warn};

#[cfg(feature = "tun")]
use crate::app::net::DEFAULT_OUTBOUND_INTERFACE;
use crate::{
    app::dns::ThreadSafeDNSResolver,
    config::internal::proxy::PROXY_DIRECT,
    proxy::{AnyOutboundHandler, direct, utils::OutboundHandlerRegistry},
    session::Session,
};

use crate::common::tls::GLOBAL_ROOT_STORE;

#[derive(Clone, Debug)]
pub struct ClashHTTPClientExt {
    pub outbound: Option<String>,
}

/// A simple HTTP client that can be used to make HTTP requests.
/// Not performant for lack of connection pooling, but useful for simple tasks.
#[derive(Clone)]
pub struct HttpClient {
    dns_resolver: ThreadSafeDNSResolver,
    outbounds: Option<OutboundHandlerRegistry>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    timeout: tokio::time::Duration,
}

fn make_direct_outbound() -> AnyOutboundHandler {
    Arc::new(direct::Handler::new(PROXY_DIRECT))
}

fn tls_server_name(
    host: String,
) -> io::Result<rustls::pki_types::ServerName<'static>> {
    host.clone().try_into().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS server name {host:?}: {err}"),
        )
    })
}

async fn resolve_http_outbound(
    registry: Option<&OutboundHandlerRegistry>,
    outbound_name: Option<&str>,
) -> io::Result<AnyOutboundHandler> {
    let Some(name) = outbound_name else {
        return Ok(make_direct_outbound());
    };
    if name == PROXY_DIRECT {
        return Ok(make_direct_outbound());
    }

    let registry = registry.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("HTTP outbound \"{name}\" was requested, but no outbound registry is available"),
        )
    })?;
    registry.read().await.get(name).cloned().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("configured HTTP outbound \"{name}\" was not found"),
        )
    })
}

impl HttpClient {
    pub fn new(
        dns_resolver: ThreadSafeDNSResolver,
        bootstrap_outbounds: Option<OutboundHandlerRegistry>,
        timeout: Option<tokio::time::Duration>,
    ) -> io::Result<HttpClient> {
        // The runtime also builds this client for local-only configurations.
        // Keep HTTP usable without a TLS backend and honor an embedding
        // application's installed provider.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            crate::setup_default_crypto_provider();
        }
        let tls_config =
            if let Some(provider) = rustls::crypto::CryptoProvider::get_default() {
                let mut config =
                    rustls::ClientConfig::builder_with_provider(provider.clone())
                        .with_safe_default_protocol_versions()
                        .map_err(io::Error::other)?
                        .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                        .with_no_client_auth();
                if std::env::var("SSLKEYLOGFILE").is_ok() {
                    config.key_log = Arc::new(rustls::KeyLogFile::new());
                }
                Some(Arc::new(config))
            } else {
                None
            };

        Ok(HttpClient {
            dns_resolver,
            outbounds: bootstrap_outbounds,
            tls_config,
            timeout: timeout.unwrap_or(tokio::time::Duration::from_secs(10)),
        })
    }

    pub async fn request<T>(
        &self,
        mut req: http::Request<T>,
    ) -> Result<http::Response<hyper::body::Incoming>, std::io::Error>
    where
        T: hyper::body::Body + Send + 'static,
        <T as hyper::body::Body>::Data: Send,
        <T as hyper::body::Body>::Error: std::error::Error + Send + Sync,
    {
        let uri = req.uri().clone();

        let host = uri
            .host()
            .ok_or(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("uri must have a host: {uri}"),
            ))?
            .to_owned();
        // Check HTTPS before selecting an outbound, resolving a host or dialing.
        let (default_port, tls_config) = match uri.scheme_str() {
            Some("http") => (80, None),
            Some("https") => {
                let config = self.tls_config.clone().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        "HTTPS requires aws-lc-rs, ring or an installed rustls CryptoProvider",
                    )
                })?;
                (443, Some(config))
            }
            Some(s) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported scheme: {s}"),
                ));
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid url: {uri}: unsupported scheme"),
                ));
            }
        };
        let port = uri.port_u16().unwrap_or(default_port);

        if req.headers_mut().get(http::header::HOST).is_none() {
            let host_header = uri
                .host()
                .ok_or(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "uri must have a host",
                ))?
                .parse()
                .map_err(|err| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid HTTP host header for {uri}: {err}"),
                    )
                })?;
            req.headers_mut().insert(http::header::HOST, host_header);
        }

        let outbound_name = req
            .extensions()
            .get::<ClashHTTPClientExt>()
            .and_then(|ext| ext.outbound.clone());
        let outbound =
            resolve_http_outbound(self.outbounds.as_ref(), outbound_name.as_deref())
                .await?;

        trace!(outbound = %outbound.name(), "using outbound");
        #[cfg(feature = "tun")]
        let default_outbound_interface =
            DEFAULT_OUTBOUND_INTERFACE.read().await.clone();
        #[cfg(not(feature = "tun"))]
        let default_outbound_interface = None;
        let sess = Session {
            network: crate::session::Network::Tcp,
            typ: crate::session::Type::Ignore,
            destination: crate::session::SocksAddr::Domain(host.clone(), port),
            iface: default_outbound_interface,
            ..Default::default()
        };
        let stream = tokio::time::timeout(
            self.timeout,
            outbound.connect_stream(&sess, self.dns_resolver.clone()),
        )
        .await?
        .inspect_err(|e| {
            warn!(outbound = outbound.name(), err = ?e, "download via proxy");
        })?;

        let resp = match tls_config {
            None => {
                let io = TokioIo::new(stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(std::io::Error::other)?;

                tokio::task::spawn(async move {
                    if let Err(err) = conn.await {
                        warn!("HTTP connection error: {}", err);
                    }
                });

                sender.send_request(req).boxed()
            }
            Some(config) => {
                let connector = tokio_rustls::TlsConnector::from(config);

                let server_name = tls_server_name(host.clone())?;
                let stream = tokio::time::timeout(
                    self.timeout,
                    connector.connect(server_name, stream),
                )
                .await??;

                let io = TokioIo::new(stream);

                let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(std::io::Error::other)?;

                tokio::task::spawn(async move {
                    if let Err(err) = conn.await {
                        warn!("HTTP connection error: {}", err);
                    }
                });

                sender.send_request(req).boxed()
            }
        };

        resp.await
            .map_err(|e| std::io::Error::other(format!("HTTP request failed: {e}")))
    }
}

/// Creates a new HTTP client with the given DNS resolver and optional bootstrap
/// outbounds, that is used by clash to send outgoing HTTP requests.
pub fn new_http_client(
    dns_resolver: ThreadSafeDNSResolver,
    bootstrap_outbounds: Option<OutboundHandlerRegistry>,
) -> io::Result<HttpClient> {
    HttpClient::new(dns_resolver, bootstrap_outbounds, None)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn http_client_uses_the_installed_provider_when_available() {
        let resolver = Arc::new(crate::app::dns::MockClashResolver::new());
        let client = new_http_client(resolver, None).unwrap();
        let provider = rustls::crypto::CryptoProvider::get_default();
        #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
        assert!(provider.is_some());
        if let Some(provider) = provider {
            let config = client.tls_config.unwrap();
            assert!(Arc::ptr_eq(config.crypto_provider(), provider));
        } else {
            assert!(client.tls_config.is_none());
        }
    }

    #[tokio::test]
    async fn missing_tls_rejects_https_before_outbound_lookup_but_allows_http() {
        let resolver = Arc::new(crate::app::dns::MockClashResolver::new());
        let mut client = new_http_client(resolver, None).unwrap();
        // Exercise the no-provider path even when the test binary has TLS.
        client.tls_config = None;
        let request = http::Request::get("https://example.test:8080/")
            .extension(ClashHTTPClientExt {
                outbound: Some("MISSING".to_owned()),
            })
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let error = client.request(request).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);

        let server = httpmock::MockServer::start_async().await;
        let endpoint = server
            .mock_async(|when, then| {
                when.path("/plain");
                then.status(204);
            })
            .await;
        let request = http::Request::get(server.url("/plain"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
        endpoint.assert_async().await;
    }

    #[test]
    fn invalid_tls_server_name_returns_error() {
        let uri: http::Uri = "https://-prefixhypheninvalid.com/"
            .parse()
            .expect("URI parser should accept the authority syntax");
        let host = uri.host().expect("URI should expose a host").to_owned();

        let error = tls_server_name(host)
            .expect_err("invalid DNS name must be reported, not panic");

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("-prefixhypheninvalid.com"));
    }

    #[tokio::test]
    async fn named_http_outbound_resolves_from_shared_registry() {
        let named =
            Arc::new(direct::Handler::new("PROXY-GROUP")) as AnyOutboundHandler;
        let registry = Arc::new(tokio::sync::RwLock::new(HashMap::from([(
            "PROXY-GROUP".to_owned(),
            named.clone(),
        )])));

        let selected = resolve_http_outbound(Some(&registry), Some("PROXY-GROUP"))
            .await
            .expect("registered outbound should resolve");

        assert!(Arc::ptr_eq(&selected, &named));
    }

    #[tokio::test]
    async fn missing_named_http_outbound_returns_not_found() {
        let registry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));

        let error = resolve_http_outbound(Some(&registry), Some("MISSING"))
            .await
            .expect_err("missing outbound must not silently use DIRECT");

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("MISSING"));
    }

    #[tokio::test]
    async fn direct_http_outbound_does_not_require_registry() {
        let selected = resolve_http_outbound(None, Some(PROXY_DIRECT))
            .await
            .expect("DIRECT should always be available");

        assert_eq!(selected.name(), PROXY_DIRECT);
    }
}
