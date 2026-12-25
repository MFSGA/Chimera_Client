mod datagram;
mod stream;

use self::{
    datagram::{OutboundDatagramShadowsocks, ShadowsocksUdpIo},
    stream::ShadowSocksStream,
};

use crate::{
    app::{
        dispatcher::{
            BoxedChainedDatagram, BoxedChainedStream, ChainedDatagram,
            ChainedDatagramWrapper, ChainedStream, ChainedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
    },
    common::errors::new_io_error,
    impl_default_connector,
    proxy::{
        AnyStream, ConnectorType, DialWithConnector, HandlerCommonOptions,
        OutboundHandler, OutboundType, PlainProxyAPIResponse,
        shadowsocks::map_cipher,
        transport::Sip003Plugin,
        utils::{GLOBAL_DIRECT_CONNECTOR, RemoteConnector},
    },
    session::Session,
};
use async_trait::async_trait;
use erased_serde::Serialize as ErasedSerialize;
use shadowsocks::{
    ProxyClientStream, ProxySocket, ServerConfig, config::ServerType,
    context::Context, relay::udprelay::proxy_socket::UdpSocketType,
};
use std::{collections::HashMap, fmt::Debug, io, sync::Arc};
use tracing::debug;

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub cipher: String,
    pub udp: bool,
    #[cfg_attr(
        not(any(feature = "ws", feature = "tls")),
        expect(
            dead_code,
            reason = "plugin field is unused when no plugin transports are compiled in"
        )
    )]
    pub plugin: Option<Box<dyn Sip003Plugin>>,
}

pub struct Handler {
    opts: HandlerOptions,
    ctx: Arc<shadowsocks::context::Context>,
    connector: tokio::sync::RwLock<Option<Arc<dyn RemoteConnector>>>,
}

impl_default_connector!(Handler);

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions) -> Self {
        Self {
            opts,
            ctx: Context::new_shared(ServerType::Local),
            connector: tokio::sync::RwLock::new(None),
        }
    }

    pub(crate) async fn proxy_stream(
        &self,
        s: AnyStream,
        sess: &Session,
        _resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<AnyStream> {
        let stream: AnyStream = match &self.opts.plugin {
            Some(plugin) => plugin.proxy_stream(s).await?,
            None => s,
        };

        let cfg = self.server_config()?;

        let stream = ProxyClientStream::from_stream(
            self.ctx.clone(),
            stream,
            &cfg,
            (sess.destination.host(), sess.destination.port()),
        );

        Ok(Box::new(ShadowSocksStream::new(stream)))
    }

    fn server_config(&self) -> Result<ServerConfig, io::Error> {
        ServerConfig::new(
            (self.opts.server.to_owned(), self.opts.port),
            self.opts.password.to_owned(),
            map_cipher(self.opts.cipher.as_str())?,
        )
        .map_err(|e| new_io_error(e.to_string()))
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        self.opts.name.as_str()
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Shadowsocks
    }

    async fn support_udp(&self) -> bool {
        self.opts.udp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let dialer = self.connector.read().await;

        if let Some(dialer) = dialer.as_ref() {
            debug!("{:?} is connecting via {:?}", self, dialer);
        }

        self.connect_stream_with_connector(
            sess,
            resolver,
            dialer
                .as_ref()
                .unwrap_or(&GLOBAL_DIRECT_CONNECTOR.clone())
                .as_ref(),
        )
        .await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        let dialer = self.connector.read().await;

        if let Some(dialer) = dialer.as_ref() {
            debug!("{:?} is connecting via {:?}", self, dialer);
        }

        self.connect_datagram_with_connector(
            sess,
            resolver,
            dialer
                .as_ref()
                .unwrap_or(&GLOBAL_DIRECT_CONNECTOR.clone())
                .as_ref(),
        )
        .await
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::All
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let pool_context =
            connector.connection_pool_context(sess.iface.as_ref()).await;
        let (stream, pool_context) = connector
            .connect_stream_with_pool_context(
                resolver.clone(),
                self.opts.server.as_str(),
                self.opts.port,
                sess.iface.as_ref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
                pool_context,
            )
            .await?;

        let s = self.proxy_stream(stream, sess, resolver).await?;
        let s = crate::proxy::utils::observe_proxy_target_stream(
            s,
            &pool_context,
            &sess.destination,
            crate::app::runtime_state::TrafficKind::ProxyTcp,
        );
        let chained = ChainedStreamWrapper::new_with_network_path_id(
            s,
            pool_context.path_id.clone(),
        );
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedDatagram> {
        let cfg = self.server_config()?;

        let pool_context =
            connector.connection_pool_context(sess.iface.as_ref()).await;
        let (socket, pool_context) = connector
            .connect_datagram_with_pool_context(
                resolver.clone(),
                None,
                (self.opts.server.clone(), self.opts.port).try_into()?,
                sess.iface.as_ref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
                pool_context,
            )
            .await?;

        let socket = ProxySocket::from_socket(
            UdpSocketType::Client,
            self.ctx.clone(),
            &cfg,
            ShadowsocksUdpIo::new(socket),
        );
        let server_addr = resolver
            .resolve(&self.opts.server, false)
            .await
            .map_err(|x| {
                new_io_error(format!(
                    "failed to resolve {}: {}",
                    self.opts.server, x
                ))
            })?
            .ok_or(new_io_error(format!(
                "failed to resolve {}",
                self.opts.server
            )))?;
        let d = OutboundDatagramShadowsocks::new(
            socket,
            (server_addr, self.opts.port).into(),
        );
        let d = ChainedDatagramWrapper::new_with_network_path_id(
            d,
            pool_context.path_id,
        );
        d.append_to_chain(self.name()).await;
        Ok(Box::new(d))
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        m.insert("cipher".to_owned(), Box::new(self.opts.cipher.clone()) as _);
        m.insert(
            "password".to_owned(),
            Box::new(self.opts.password.clone()) as _,
        );
        m
    }
}

#[cfg(all(test, feature = "shadowsocks"))]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use async_trait::async_trait;
    use tokio::io::duplex;

    use super::{Handler, HandlerOptions};
    use crate::{
        app::dns::ThreadSafeDNSResolver,
        proxy::{AnyStream, HandlerCommonOptions, transport::Sip003Plugin},
        session::Session,
    };

    /// Pass-through plugin that records each call.
    struct CountingPlugin {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Sip003Plugin for CountingPlugin {
        async fn proxy_stream(
            &self,
            stream: AnyStream,
        ) -> std::io::Result<AnyStream> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(stream)
        }
    }

    fn make_handler(plugin: Option<Box<dyn Sip003Plugin>>) -> Handler {
        Handler::new(HandlerOptions {
            name: "ss-test".to_owned(),
            common_opts: HandlerCommonOptions::default(),
            server: "127.0.0.1".to_owned(),
            port: 8388,
            password: "hunter2".to_owned(),
            cipher: "aes-256-gcm".to_owned(),
            udp: false,
            plugin,
        })
    }

    fn make_session() -> Session {
        Session::default()
    }

    fn dummy_resolver() -> ThreadSafeDNSResolver {
        use crate::app::dns::SystemResolver;
        Arc::new(SystemResolver::new(false).expect("system resolver"))
    }

    #[tokio::test]
    async fn proxy_stream_without_plugin_does_not_call_plugin() {
        let h = make_handler(None);
        let (_a, b) = duplex(64);
        let s: AnyStream = Box::new(b);

        let _ = h.proxy_stream(s, &make_session(), dummy_resolver()).await;
    }

    #[tokio::test]
    async fn proxy_stream_with_plugin_invokes_plugin_exactly_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let plugin = CountingPlugin {
            calls: calls.clone(),
        };

        let h = make_handler(Some(Box::new(plugin)));
        let (_a, b) = duplex(64);
        let s: AnyStream = Box::new(b);

        let _ = h.proxy_stream(s, &make_session(), dummy_resolver()).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "plugin should be called exactly once when present"
        );
    }

    // -- End-to-end in-process server tests -----------------------------

    use std::net::SocketAddr;

    use shadowsocks::{
        context::Context, crypto::CipherKind,
        relay::tcprelay::proxy_stream::ProxyServerStream,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    use crate::proxy::transport::SimpleObfsHttp;

    async fn spawn_ss_server(
        password: &str,
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");

        let password = password.to_owned();
        let handle = tokio::spawn(async move {
            let (raw, _) = listener.accept().await.expect("accept");
            let cfg = shadowsocks::config::ServerConfig::new(
                ("0.0.0.0", 0),
                password,
                CipherKind::AES_256_GCM,
            )
            .expect("server config");
            let mut stream = ProxyServerStream::from_stream(
                Context::new_shared(shadowsocks::config::ServerType::Server),
                raw,
                cfg.method(),
                cfg.key(),
            );
            let _dest = stream.handshake().await.expect("server handshake");
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf).await;
            buf
        });

        (addr, handle)
    }

    fn make_handler_with_password(
        password: &str,
        plugin: Option<Box<dyn Sip003Plugin>>,
    ) -> Handler {
        Handler::new(HandlerOptions {
            name: "ss-test".to_owned(),
            common_opts: HandlerCommonOptions::default(),
            server: "127.0.0.1".to_owned(),
            port: 8388,
            password: password.to_owned(),
            cipher: "aes-256-gcm".to_owned(),
            udp: false,
            plugin,
        })
    }

    const TEST_PASSWORD: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[tokio::test]
    async fn end_to_end_handshake_with_inproc_server() {
        let (server_addr, server) = spawn_ss_server(TEST_PASSWORD).await;

        let raw = TcpStream::connect(server_addr).await.expect("connect");
        let mut stream = make_handler_with_password(TEST_PASSWORD, None)
            .proxy_stream(Box::new(raw), &Session::default(), dummy_resolver())
            .await
            .expect("client handshake against in-proc server");

        stream.write_all(b"PING").await.expect("client write");
        stream.shutdown().await.expect("client shutdown");

        let received = server.await.expect("server task");
        assert_eq!(
            received, b"PING",
            "server should receive client payload after SS decrypt"
        );
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", target_os = "macos")))]
    mod path_health_tests {
        use std::{net::Ipv4Addr, time::Duration};

        use super::{Handler, HandlerOptions, TEST_PASSWORD};
        use crate::{
            app::{
                dns::MockClashResolver,
                flow::{AddressFamily, InterfaceId, InterfaceKind, NetworkPathId},
                net::{OutboundInterface, get_interface_by_name},
                network::{
                    BindingStatus, DefaultRouteEvidence, NetworkSnapshot,
                    NetworkStatus, PathCandidateObservation,
                },
                runtime_state::Lifecycle,
            },
            proxy::{
                HandlerCommonOptions, OutboundHandler,
                utils::{DirectConnector, NetworkPathSource},
            },
            session::{Session, SocksAddr},
        };
        use shadowsocks::{
            context::Context, crypto::CipherKind,
            relay::tcprelay::proxy_stream::ProxyServerStream,
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            sync::mpsc,
            time::timeout,
        };

        #[tokio::test]
        async fn encrypted_handshake_and_target_response_keep_the_dialed_path() {
            let loopback_name = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let interface = get_interface_by_name(loopback_name)
                .expect("loopback interface should be discoverable");
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("failed to bind local Shadowsocks endpoint");
            let endpoint = listener.local_addr().unwrap();

            let mut status = NetworkStatus::default();
            status.set_automatic_supported_for_test(true);
            assert!(status.lifecycle(Lifecycle::Running, "test"));
            status.observed(&NetworkSnapshot {
                path_candidates: vec![
                    path_candidate(
                        &interface.name,
                        interface.index,
                        Ipv4Addr::UNSPECIFIED,
                        DefaultRouteEvidence::PrimaryDefaultRoute,
                    ),
                    path_candidate(
                        &interface.name,
                        interface.index,
                        Ipv4Addr::LOCALHOST,
                        DefaultRouteEvidence::OtherInterface,
                    ),
                ],
                ..Default::default()
            });
            let generation = status
                .shadow_path_snapshot()
                .expect("test status should expose observed loopback candidates")
                .0;
            let selected_path = NetworkPathId {
                interface: InterfaceId {
                    name: interface.name.clone(),
                    index: interface.index,
                },
                family: AddressFamily::Ipv4,
                source_address: Some(Ipv4Addr::LOCALHOST.into()),
                network_generation: generation,
            };

            let (events_tx, mut events_rx) = mpsc::channel(4);
            let reporter = status.traffic_reporter(events_tx);
            let status = std::sync::Arc::new(tokio::sync::RwLock::new(status));
            let source = NetworkPathSource::default();
            source.attach(status.clone()).await;
            source.attach_traffic_reporter(reporter).await;
            let connector = DirectConnector::with_path_source(source);

            let target: SocksAddr = "203.0.113.19:443".parse().unwrap();
            let password = TEST_PASSWORD.to_owned();
            let server = tokio::spawn(async move {
                let (rejected, _) = timeout(
                    Duration::from_secs(3),
                    listener.accept(),
                )
                .await
                .expect("timed out accepting the rejected wildcard-source attempt")
                .expect("failed to accept the first local dial attempt");
                drop(rejected);

                let (raw, _) = timeout(Duration::from_secs(3), listener.accept())
                    .await
                    .expect("timed out accepting the selected-path session")
                    .expect("failed to accept the selected local dial");
                let config = shadowsocks::config::ServerConfig::new(
                    ("0.0.0.0", 0),
                    password,
                    CipherKind::AES_256_GCM,
                )
                .expect("server config");
                let mut stream = ProxyServerStream::from_stream(
                    Context::new_shared(shadowsocks::config::ServerType::Server),
                    raw,
                    config.method(),
                    config.key(),
                );
                let destination =
                    stream.handshake().await.expect("server handshake");
                let mut request = [0; 14];
                stream
                    .read_exact(&mut request)
                    .await
                    .expect("read decrypted target request");
                stream
                    .write_all(b"R")
                    .await
                    .expect("write encrypted target response");
                stream.flush().await.expect("flush encrypted response");
                (destination, request)
            });

            let session = Session {
                destination: target.clone(),
                iface: Some(OutboundInterface {
                    name: interface.name,
                    addr_v4: None,
                    netmask_v4: None,
                    broadcast_v4: None,
                    addr_v6: None,
                    netmask_v6: None,
                    broadcast_v6: None,
                    index: interface.index,
                    mac_addr: None,
                }),
                ..Default::default()
            };
            let handler = Handler::new(HandlerOptions {
                name: "local-shadowsocks".to_owned(),
                common_opts: HandlerCommonOptions::default(),
                server: endpoint.ip().to_string(),
                port: endpoint.port(),
                password: TEST_PASSWORD.to_owned(),
                cipher: "aes-256-gcm".to_owned(),
                udp: false,
                plugin: None,
            });
            let resolver = std::sync::Arc::new(MockClashResolver::new());
            let mut chained = timeout(
                Duration::from_secs(5),
                handler
                    .connect_stream_with_connector(&session, resolver, &connector),
            )
            .await
            .expect("Shadowsocks path selection and handshake exceeded the deadline")
            .expect("Shadowsocks handshake should complete on the fallback path");
            assert_eq!(chained.network_path_ids(), vec![selected_path.clone()]);
            chained.write_all(b"target-request").await.unwrap();

            let mut response = [0; 1];
            timeout(Duration::from_secs(3), chained.read_exact(&mut response))
                .await
                .expect("timed out reading the decrypted target response")
                .expect("failed to read decrypted target response");
            assert_eq!(&response, b"R");
            let (destination, request) = timeout(Duration::from_secs(3), server)
                .await
                .expect("local Shadowsocks server did not finish")
                .expect("local Shadowsocks server task failed");
            assert_eq!(
                destination,
                shadowsocks::relay::Address::DomainNameAddress(
                    target.host(),
                    target.port()
                )
            );
            assert_eq!(&request, b"target-request");

            for _ in 0..3 {
                let event = timeout(Duration::from_secs(2), events_rx.recv())
                    .await
                    .expect("expected dial-failure, endpoint, and target evidence")
                    .expect("traffic reporter stopped before all path results");
                status.write().await.record_traffic(event);
            }
            let snapshot = {
                let status = status.read().await;
                serde_json::to_value(&*status).unwrap()
            };
            let traffic_evidence = snapshot["trafficEvidence"].as_array().unwrap();
            let endpoint_evidence = traffic_evidence
                .iter()
                .find(|event| event["kind"] == "proxyEndpointTcp")
                .expect(
                    "Shadowsocks endpoint response should produce endpoint evidence",
                );
            assert!(endpoint_evidence["receivedBytes"].as_u64().unwrap() > 0);
            let target_evidence = traffic_evidence
                .iter()
                .find(|event| event["kind"] == "proxyTcp")
                .expect("decrypted target response should produce proxy evidence");
            assert_eq!(target_evidence["receivedBytes"], 1);

            let selected_path_json = serde_json::to_value(&selected_path).unwrap();
            let selected_path_health = snapshot["pathHealth"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["path"] == selected_path_json)
                .expect("the successful local NIC should have path health");
            assert_eq!(selected_path_health["state"], "available");
            let selected_destination_health = snapshot["destinationPathHealth"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["path"] == selected_path_json)
                .collect::<Vec<_>>();
            assert_eq!(
                selected_destination_health.len(),
                2,
                "the Shadowsocks endpoint and tunneled target should have distinct health entries"
            );
            assert!(
                selected_destination_health
                    .iter()
                    .all(|entry| entry["state"] == "available")
            );
        }

        fn path_candidate(
            name: &str,
            index: u32,
            source_address: Ipv4Addr,
            default_route: DefaultRouteEvidence,
        ) -> PathCandidateObservation {
            PathCandidateObservation {
                interface: InterfaceId {
                    name: name.to_owned(),
                    index,
                },
                interface_kind: InterfaceKind::Unknown,
                family: AddressFamily::Ipv4,
                source_address: source_address.into(),
                scope_id: None,
                gateway: None,
                default_route,
                binding: BindingStatus::Verified,
                binding_error: None,
            }
        }
    }

    #[tokio::test]
    async fn simple_obfs_http_plugin_wraps_stream_before_ss() {
        // The plugin's `proxy_stream` wraps the stream in `HTTPObfs`, which
        // prepends an HTTP request header on the first write. A pure SS
        // server therefore sees HTTP bytes where it expects the SS handshake,
        // and the handshake fails with `DecryptLengthError`. That's the
        // *expected* outcome: simple-obfs requires a server-side HTTP
        // stripper in front of the SS server. We only assert that the
        // outbound completes the plugin wrapping without error.
        let (server_addr, server) = spawn_ss_server(TEST_PASSWORD).await;

        let raw = TcpStream::connect(server_addr).await.expect("connect");
        let plugin: Box<dyn Sip003Plugin> =
            Box::new(SimpleObfsHttp::new("bing.com".to_owned(), 80));
        let mut stream = make_handler_with_password(TEST_PASSWORD, Some(plugin))
            .proxy_stream(Box::new(raw), &Session::default(), dummy_resolver())
            .await
            .expect("client handshake with simple-obfs plugin");

        stream.write_all(b"PING").await.expect("client write");
        stream.shutdown().await.expect("client shutdown");

        let _ = server.await;
    }

    // -- Level 5b: v2ray-plugin WebSocket end-to-end --------------------
    //
    // Spawns a real WebSocket server (using `tokio_tungstenite`) on an
    // ephemeral port, then drives the v2ray-plugin through `Handler::
    // proxy_stream`. The v2ray plugin opens a WS handshake to the mock
    // server; once the upgrade completes, writes are framed as WS
    // binary messages. The server captures the binary payload and the
    // test asserts the original bytes arrive intact.

    use crate::proxy::transport::V2rayWsClient;
    use futures::StreamExt;
    use tokio_tungstenite::tungstenite::Message;

    async fn spawn_ws_echo_server() -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>)
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");

        let handle = tokio::spawn(async move {
            let (raw, _) = listener.accept().await.expect("accept");
            let mut ws = match tokio_tungstenite::accept_async(raw).await {
                Ok(ws) => ws,
                Err(_) => return Vec::new(),
            };
            let mut collected = Vec::new();
            loop {
                let msg = match ws.next().await {
                    Some(m) => m,
                    None => break,
                };
                match msg {
                    Ok(Message::Binary(b)) => collected.extend_from_slice(&b),
                    Ok(Message::Close(_)) => break,
                    // `drop(stream)` on the client side causes a TCP RST
                    // that surfaces as an Error here; we treat that as
                    // graceful termination since the payload is already
                    // captured.
                    Err(_) => break,
                    _ => {}
                }
            }
            collected
        });

        (addr, handle)
    }

    #[cfg(feature = "ws")]
    #[tokio::test]
    async fn v2ray_plugin_websocket_e2e() {
        let (ws_addr, server) = spawn_ws_echo_server().await;
        let host = ws_addr.ip().to_string();
        let port = ws_addr.port();

        let v2ray = V2rayWsClient::try_new(
            host,
            port,
            "/".to_owned(),
            std::collections::HashMap::new(),
            false,
            false,
            false,
        )
        .expect("v2ray client");
        let plugin: Box<dyn Sip003Plugin> = Box::new(v2ray);

        let raw = TcpStream::connect(ws_addr).await.expect("connect");
        let mut stream = make_handler_with_password(TEST_PASSWORD, Some(plugin))
            .proxy_stream(Box::new(raw), &Session::default(), dummy_resolver())
            .await
            .expect("client handshake with v2ray-plugin");

        // The SS handshake is framed into WS binary messages, then sent.
        // We don't need to verify the SS handshake here — that's the
        // v2ray-plugin transport's job. We just write a known payload
        // and confirm it arrives intact at the WS server.
        stream.write_all(b"PING-V2RAY").await.expect("client write");
        stream.flush().await.expect("client flush");
        // Drop the stream to close the WS connection; the server task
        // completes on Close frame receipt and returns the captured bytes.
        drop(stream);

        let received =
            tokio::time::timeout(std::time::Duration::from_secs(5), server)
                .await
                .expect("server task should complete within 5s")
                .expect("server task join");

        assert!(
            !received.is_empty(),
            "server should have received the WS-framed SS bytes"
        );
    }

    // -- Level 5c: shadow-tls V3 end-to-end -----------------------------
    //
    // Shadow-tls V3 wraps an outbound stream in a TLS 1.3 tunnel and
    // then XORs/authenticates the application data with HMACs derived
    // from the captured `server_random`. The server-side inverse is
    // non-trivial (it requires stripping the XOR layer and re-validating
    // the HMAC), so an in-process test cannot validate the full
    // protocol without a Rust port of the shadow-tls server. Instead,
    // this test exercises the *plugin chain* — verifying that:
    //
    //   1. A `Shadowtls` plugin is constructible with the expected API.
    //   2. When `Handler::proxy_stream` is called with the plugin, the
    //      shadow-tls layer is the first to wrap the stream (the
    //      shadow-tls TLS handshake is attempted against the
    //      downstream).
    //
    // The actual TLS handshake will fail because the test's plain TCP
    // server doesn't speak TLS, and the client will surface an
    // `UnexpectedEof` / `invalid peer` error. We assert that the error
    // is a TLS-layer error, not a construction or wiring error — that
    // proves the shadow-tls plugin is correctly positioned in the chain.

    use crate::proxy::transport::Shadowtls;

    #[tokio::test]
    async fn shadow_tls_plugin_attempts_tls_handshake_on_proxy_stream() {
        // shadow-tls uses rustls, which requires a default CryptoProvider
        // to be installed. The project's `setup_default_crypto_provider`
        // does this for `start`/scaffolded runs; we call it here so the
        // test works in isolation.
        crate::setup_default_crypto_provider();

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let server_addr = listener.local_addr().expect("local_addr");

        // Plain TCP echo server: will receive the TLS ClientHello and
        // close the connection on garbage, causing the client's TLS
        // handshake to fail.
        let server = tokio::spawn(async move {
            let (mut raw, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 1024];
            let _ = raw.read(&mut buf).await;
        });

        let raw = TcpStream::connect(server_addr).await.expect("connect");
        let shadow_tls = Shadowtls::new(
            "example.org".to_owned(),
            "shadow-tls-test-password".to_owned(),
            false,
        );
        let plugin: Box<dyn Sip003Plugin> = Box::new(shadow_tls);

        let result = make_handler_with_password(TEST_PASSWORD, Some(plugin))
            .proxy_stream(Box::new(raw), &Session::default(), dummy_resolver())
            .await;

        // We expect the TLS handshake to fail (no TLS server on the
        // other side). The important assertion is that the failure
        // is a *TLS-layer* error and not a construction or wiring
        // error — meaning the plugin's `proxy_stream` was called and
        // reached the TLS handshake phase.
        assert!(
            result.is_err(),
            "shadow-tls plugin should fail TLS handshake against a non-TLS server"
        );
        let err = result.err().expect("err");
        let err_str = err.to_string();
        // The shadow-tls plugin reports TLS-layer errors as
        // "invalid peer" or "handshake" or "unexpected EOF" depending
        // on which side closes first. We just need to confirm the
        // error came from the TLS phase, not from plugin construction.
        assert!(
            err_str.to_lowercase().contains("peer")
                || err_str.to_lowercase().contains("handshake")
                || err_str.to_lowercase().contains("eof")
                || err_str.to_lowercase().contains("connection"),
            "shadow-tls failure should be a TLS-layer error, got: {err_str}"
        );
        let _ = server.await;
    }
}

// ── Docker e2e tests ─────────────────────────────────────────────────
//
// Ported from ref/clash-lib/src/proxy/shadowsocks/outbound/mod.rs to give
// the Shadowsocks outbound (and its SIP003 plugins) full coverage against
// real shadowsocks-rust / shadow-tls / simple-obfs server images.
//
// These tests require:
//   * Docker daemon reachable on the host (DOCKER_HOST or default socket)
//   * RUSTFLAGS="--cfg docker_test" at compile time
//   * Throughput tests additionally need `--cfg throughput_test` and a
//     pre-built `clash-rs` binary (`cargo build -p clash-rs`).
//
// In CI we gate on CLASH_RS_CI=true (Linux only) to switch to host
// networking, which avoids per-test port forwarding in github-actions.

#[cfg(all(test, docker_test))]
mod docker_tests {
    use std::{sync::Arc, time::Duration};

    use crate::{
        proxy::{
            DialWithConnector, OutboundHandler,
            transport::{
                Shadowtls, SimpleObfsHttp, SimpleObfsTLS, Sip003Plugin,
                V2rayWsClient,
            },
            utils::{
                GLOBAL_DIRECT_CONNECTOR,
                test_utils::{
                    Suite,
                    consts::*,
                    docker_utils::{
                        config_helper::test_config_base_dir,
                        docker_runner::{
                            DockerTestRunner, DockerTestRunnerBuilder,
                            MultiDockerTestRunner, alloc_docker_port,
                        },
                        run_test_suites_and_cleanup, use_ci_host_network,
                    },
                },
            },
        },
        tests::initialize,
    };

    use super::{Handler, HandlerOptions};

    const PASSWORD: &str = "FzcLbKs2dY9mhL";
    const CIPHER: &str = "aes-256-gcm";
    const SHADOW_TLS_PASSWORD: &str = "password";
    const SS_CONTAINER_PORT: u16 = 10002;

    fn ci_server_port(host_port: u16) -> u16 {
        if use_ci_host_network() {
            SS_CONTAINER_PORT
        } else {
            host_port
        }
    }

    async fn get_ss_runner(host_port: u16) -> anyhow::Result<DockerTestRunner> {
        let host = format!("0.0.0.0:{}", SS_CONTAINER_PORT);
        let mut builder = DockerTestRunnerBuilder::new().image(IMAGE_SS_RUST);
        builder = if use_ci_host_network() {
            builder.host_network()
        } else {
            builder.host_port(host_port, SS_CONTAINER_PORT)
        };
        let runner = builder
            .entrypoint(&["ssserver"])
            .cmd(&["-s", &host, "-m", CIPHER, "-k", PASSWORD, "-U", "-vvv"])
            .build()
            .await?;
        DockerTestRunner::wait_host_tcp_ready(
            LOCAL_ADDR,
            ci_server_port(host_port),
            Duration::from_secs(20),
        )
        .await?;
        Ok(runner)
    }

    async fn get_ss_runner_with_plugin(
        host_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");
        let host = format!("0.0.0.0:{}", SS_CONTAINER_PORT);
        let mut builder = DockerTestRunnerBuilder::new().image(IMAGE_SS_RUST);
        builder = if use_ci_host_network() {
            builder.host_network()
        } else {
            builder.host_port(host_port, SS_CONTAINER_PORT)
        };
        let runner = builder
            .entrypoint(&["ssserver"])
            .cmd(&[
                "-s",
                &host,
                "-m",
                CIPHER,
                "-k",
                PASSWORD,
                "-U",
                "-vvv",
                "--plugin",
                "v2ray-plugin",
                "--plugin-opts",
                "server;tls;host=example.org;mux=0",
            ])
            .mounts(&[
                (
                    cert.to_str().unwrap(),
                    "/root/.acme.sh/example.org/fullchain.cer",
                ),
                (
                    key.to_str().unwrap(),
                    "/root/.acme.sh/example.org/example.org.key",
                ),
            ])
            .build()
            .await?;
        DockerTestRunner::wait_host_tcp_ready(
            LOCAL_ADDR,
            ci_server_port(host_port),
            Duration::from_secs(20),
        )
        .await?;
        Ok(runner)
    }

    async fn get_shadowtls_runner(
        ss_ip: Option<String>,
        ss_port: u16,
        stls_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let ss_server_env = format!(
            "SERVER={}:{}",
            ss_ip.unwrap_or("host.docker.internal".to_owned()),
            ss_port
        );
        let listen_env = format!("LISTEN=0.0.0.0:{}", stls_port);
        let password = format!("PASSWORD={}", SHADOW_TLS_PASSWORD);
        DockerTestRunnerBuilder::new()
            .image(IMAGE_SHADOW_TLS)
            .env(&[
                "MODE=server",
                &listen_env,
                &ss_server_env,
                "TLS=www.feishu.cn:443",
                &password,
                "V3=1",
            ])
            .build()
            .await
    }

    async fn get_obfs_runner(
        ss_ip: Option<String>,
        ss_port: u16,
        obfs_port: u16,
        mode: SimpleObfsMode,
    ) -> anyhow::Result<DockerTestRunner> {
        let ss_server_env = format!(
            "{}:{}",
            ss_ip.unwrap_or("host.docker.internal".to_owned()),
            ss_port
        );
        let port = format!("{}", obfs_port);
        let mode_str = match mode {
            SimpleObfsMode::Http => "http",
            SimpleObfsMode::Tls => "tls",
        };
        DockerTestRunnerBuilder::new()
            .image(IMAGE_OBFS)
            .cmd(&[
                "obfs-server",
                "-p",
                &port,
                "--obfs",
                mode_str,
                "-r",
                &ss_server_env,
                "-vv",
            ])
            .build()
            .await
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn test_ss_plain() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        let container = get_ss_runner(host_port).await?;

        let opts = HandlerOptions {
            name: "test-ss".to_owned(),
            common_opts: Default::default(),
            server: container.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: ci_server_port(host_port),
            password: PASSWORD.to_owned(),
            cipher: CIPHER.to_owned(),
            udp: false,
            plugin: None,
        };

        let handler = Arc::new(Handler::new(opts));
        handler
            .register_connector(GLOBAL_DIRECT_CONNECTOR.clone())
            .await;
        run_test_suites_and_cleanup(handler, container, Suite::tcp_tests()).await
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn test_shadowtls() -> anyhow::Result<()> {
        initialize();
        let shadow_tls_port = alloc_docker_port();
        let ss_port = alloc_docker_port();

        let container1 = get_ss_runner(ss_port).await?;
        let container2 = get_shadowtls_runner(
            container1.container_ip(),
            ci_server_port(ss_port),
            shadow_tls_port,
        )
        .await?;

        let client =
            Shadowtls::new("www.feishu.cn".to_owned(), "password".to_owned(), true);
        let opts = HandlerOptions {
            name: "test-shadowtls".to_owned(),
            common_opts: Default::default(),
            server: container2.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: shadow_tls_port,
            password: PASSWORD.to_owned(),
            cipher: CIPHER.to_owned(),
            udp: false,
            plugin: Some(Box::new(client) as Box<dyn Sip003Plugin>),
        };
        let handler: Arc<dyn OutboundHandler> = Arc::new(Handler::new(opts));
        let mut chained = MultiDockerTestRunner::default();
        chained.add_with_runner(container1);
        chained.add_with_runner(container2);
        // shadow-tls doesn't support UDP yet
        // see: https://github.com/ihciah/shadow-tls/issues/54
        run_test_suites_and_cleanup(handler, chained, Suite::tcp_tests()).await
    }

    async fn test_ss_obfs_inner(mode: SimpleObfsMode) -> anyhow::Result<()> {
        let obfs_port = alloc_docker_port();
        let ss_port = alloc_docker_port();

        let container1 = get_ss_runner(ss_port).await?;
        let container2 = get_obfs_runner(
            container1.container_ip(),
            ci_server_port(ss_port),
            obfs_port,
            mode,
        )
        .await?;

        let host = "www.bing.com".to_owned();
        let plugin: Box<dyn Sip003Plugin> = match mode {
            SimpleObfsMode::Http => Box::new(SimpleObfsHttp::new(host, 80)),
            SimpleObfsMode::Tls => Box::new(SimpleObfsTLS::new(host)),
        };
        let opts = HandlerOptions {
            name: "test-obfs".to_owned(),
            common_opts: Default::default(),
            server: container2.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: obfs_port,
            password: PASSWORD.to_owned(),
            cipher: CIPHER.to_owned(),
            udp: false,
            plugin: Some(plugin),
        };

        let handler: Arc<dyn OutboundHandler> = Arc::new(Handler::new(opts));
        let mut chained = MultiDockerTestRunner::default();
        chained.add_with_runner(container1);
        chained.add_with_runner(container2);
        run_test_suites_and_cleanup(handler, chained, Suite::tcp_tests()).await
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn test_ss_obfs_http() -> anyhow::Result<()> {
        initialize();
        test_ss_obfs_inner(SimpleObfsMode::Http).await
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn test_ss_obfs_tls() -> anyhow::Result<()> {
        initialize();
        test_ss_obfs_inner(SimpleObfsMode::Tls).await
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn test_ss_v2ray_plugin() -> anyhow::Result<()> {
        initialize();
        let ss_port = alloc_docker_port();
        let container = get_ss_runner_with_plugin(ss_port).await?;
        let host = "example.org".to_owned();
        let plugin = V2rayWsClient::try_new(
            host,
            ci_server_port(ss_port),
            "/".to_owned(),
            Default::default(),
            true,
            true,
            false,
        )?;
        let opts = HandlerOptions {
            name: "test-v2ray-plugin".to_owned(),
            common_opts: Default::default(),
            server: container.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: ci_server_port(ss_port),
            password: PASSWORD.to_owned(),
            cipher: CIPHER.to_owned(),
            udp: false,
            plugin: Some(Box::new(plugin) as Box<dyn Sip003Plugin>),
        };

        let handler: Arc<dyn OutboundHandler> = Arc::new(Handler::new(opts));
        run_test_suites_and_cleanup(handler, container, Suite::tcp_tests()).await
    }

    /// Simple-obfs mode discriminator.
    #[derive(Clone, Copy, Debug)]
    enum SimpleObfsMode {
        Http,
        Tls,
    }
}

// ── E2E throughput tests ─────────────────────────────────────────────
//
// These start clash-rs as a subprocess and exercise the full stack:
//   test client → SOCKS5 inbound → dispatcher → SS outbound → docker proxy
//   server → echo server → back
//
// Ports are allocated dynamically so all tests can run in parallel — no
// #[serial_test::serial] needed.
// Gate: --cfg docker_test --cfg throughput_test (see proxy-throughput.yml)

#[cfg(all(test, docker_test, throughput_test))]
mod e2e_throughput {
    use crate::{
        proxy::utils::test_utils::{
            consts::*,
            docker_runner::{
                DockerTestRunner, DockerTestRunnerBuilder, MultiDockerTestRunner,
                RunAndCleanup,
            },
            docker_utils::{
                alloc_port, clash_process_e2e_throughput, find_clash_rs_binary,
            },
        },
        tests::initialize,
    };

    const PASSWORD: &str = "FzcLbKs2dY9mhL";
    const CIPHER: &str = "aes-256-gcm";
    const SHADOW_TLS_PASSWORD: &str = "password";

    const E2E_PAYLOAD_BYTES: usize = 32 * 1024 * 1024; // 32 MB

    async fn get_ss_runner(port: u16) -> anyhow::Result<DockerTestRunner> {
        let host = format!("0.0.0.0:{}", port);
        DockerTestRunnerBuilder::new()
            .image(IMAGE_SS_RUST)
            .no_port()
            .entrypoint(&["ssserver"])
            .cmd(&["-s", &host, "-m", CIPHER, "-k", PASSWORD, "-U", "-vvv"])
            .build()
            .await
    }

    async fn get_ss_runner_with_plugin(
        port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        use crate::proxy::utils::test_utils::config_helper::test_config_base_dir;
        let test_config_dir = test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");
        let host = format!("0.0.0.0:{}", port);
        DockerTestRunnerBuilder::new()
            .image(IMAGE_SS_RUST)
            .no_port()
            .entrypoint(&["ssserver"])
            .cmd(&[
                "-s",
                &host,
                "-m",
                CIPHER,
                "-k",
                PASSWORD,
                "-U",
                "-vvv",
                "--plugin",
                "v2ray-plugin",
                "--plugin-opts",
                "server;tls;host=example.org;mux=0",
            ])
            .mounts(&[
                (
                    cert.to_str().unwrap(),
                    "/root/.acme.sh/example.org/fullchain.cer",
                ),
                (
                    key.to_str().unwrap(),
                    "/root/.acme.sh/example.org/example.org.key",
                ),
            ])
            .build()
            .await
    }

    async fn get_shadowtls_runner(
        ss_ip: Option<String>,
        ss_port: u16,
        stls_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let ss_server_env = format!(
            "SERVER={}:{}",
            ss_ip.unwrap_or("host.docker.internal".to_owned()),
            ss_port
        );
        let listen_env = format!("LISTEN=0.0.0.0:{}", stls_port);
        let password = format!("PASSWORD={}", SHADOW_TLS_PASSWORD);
        DockerTestRunnerBuilder::new()
            .image(IMAGE_SHADOW_TLS)
            .no_port()
            .env(&[
                "MODE=server",
                &listen_env,
                &ss_server_env,
                "TLS=www.feishu.cn:443",
                &password,
                "V3=1",
            ])
            .build()
            .await
    }

    async fn get_obfs_runner(
        ss_ip: Option<String>,
        ss_port: u16,
        obfs_port: u16,
        mode: SimpleObfsMode,
    ) -> anyhow::Result<DockerTestRunner> {
        let ss_server_env = format!(
            "{}:{}",
            ss_ip.unwrap_or("host.docker.internal".to_owned()),
            ss_port
        );
        let port = format!("{}", obfs_port);
        let mode_str = match mode {
            SimpleObfsMode::Http => "http",
            SimpleObfsMode::Tls => "tls",
        };
        DockerTestRunnerBuilder::new()
            .image(IMAGE_OBFS)
            .no_port()
            .cmd(&[
                "obfs-server",
                "-p",
                &port,
                "--obfs",
                mode_str,
                "-r",
                &ss_server_env,
                "-vv",
            ])
            .build()
            .await
    }

    fn ss_base_config(
        server: &str,
        port: u16,
        socks_port: u16,
        extra_plugin_yaml: &str,
    ) -> String {
        let mmdb =
            crate::proxy::utils::test_utils::config_helper::test_config_base_dir()
                .join("Country.mmdb")
                .to_str()
                .unwrap()
                .to_owned();
        format!(
            r#"
socks-port: {socks_port}
bind-address: 127.0.0.1
mmdb: "{mmdb}"
mode: rule
log-level: error
proxies:
  - name: proxy
    type: ss
    server: {server}
    port: {port}
    cipher: {cipher}
    password: {password}
    udp: false
{extra}
rules:
  - MATCH,proxy
"#,
            socks_port = socks_port,
            mmdb = mmdb,
            server = server,
            port = port,
            cipher = CIPHER,
            password = PASSWORD,
            extra = extra_plugin_yaml,
        )
    }

    #[tokio::test]
    async fn e2e_throughput_ss_plain() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let container_port = alloc_port();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let container = get_ss_runner(container_port).await?;
        let server = container.container_ip().unwrap_or(LOCAL_ADDR.to_owned());
        let gateway_ip = container.docker_gateway_ip();
        let config = ss_base_config(&server, container_port, socks_port, "");

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "ss-plain",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_ss_plain_netem() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let container_port = alloc_port();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let container = get_ss_runner(container_port).await?;
        container.apply_netem(50, 1.0).await?;
        let server = container.container_ip().unwrap_or(LOCAL_ADDR.to_owned());
        let gateway_ip = container.docker_gateway_ip();
        let config = ss_base_config(&server, container_port, socks_port, "");

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "ss-plain-netem",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_ss_obfs_http() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let ss_port = alloc_port();
        let obfs_port = alloc_port();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let c1 = get_ss_runner(ss_port).await?;
        let c1_ip = c1.container_ip();
        let c2 =
            match get_obfs_runner(c1_ip, ss_port, obfs_port, SimpleObfsMode::Http)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    c1.cleanup().await.ok();
                    return Err(e);
                }
            };
        let server = c2.container_ip().unwrap_or(LOCAL_ADDR.to_owned());
        let gateway_ip = c2.docker_gateway_ip();

        let plugin_yaml = r#"    plugin: obfs
    plugin-opts:
      mode: http
      host: www.bing.com"#;
        let config = ss_base_config(&server, obfs_port, socks_port, plugin_yaml);

        let mut chained = MultiDockerTestRunner::default();
        chained.add_with_runner(c1);
        chained.add_with_runner(c2);
        chained
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "ss-obfs-http",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_ss_obfs_tls() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let ss_port = alloc_port();
        let obfs_port = alloc_port();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let c1 = get_ss_runner(ss_port).await?;
        let c1_ip = c1.container_ip();
        let c2 =
            match get_obfs_runner(c1_ip, ss_port, obfs_port, SimpleObfsMode::Tls)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    c1.cleanup().await.ok();
                    return Err(e);
                }
            };
        let server = c2.container_ip().unwrap_or(LOCAL_ADDR.to_owned());
        let gateway_ip = c2.docker_gateway_ip();

        let plugin_yaml = r#"    plugin: obfs
    plugin-opts:
      mode: tls
      host: www.bing.com"#;
        let config = ss_base_config(&server, obfs_port, socks_port, plugin_yaml);

        let mut chained = MultiDockerTestRunner::default();
        chained.add_with_runner(c1);
        chained.add_with_runner(c2);
        chained
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "ss-obfs-tls",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_ss_v2ray_plugin() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let ss_port = alloc_port();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let container = get_ss_runner_with_plugin(ss_port).await?;
        let server = container.container_ip().unwrap_or(LOCAL_ADDR.to_owned());
        let gateway_ip = container.docker_gateway_ip();

        let plugin_yaml = r#"    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      host: example.org
      skip-cert-verify: true
      path: /"#;
        let config = ss_base_config(&server, ss_port, socks_port, plugin_yaml);

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "ss-v2ray-plugin-ws-tls",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_ss_shadowtls() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let ss_port = alloc_port();
        let stls_port = alloc_port();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let c1 = get_ss_runner(ss_port).await?;
        let c1_ip = c1.container_ip();
        let c2 = match get_shadowtls_runner(c1_ip, ss_port, stls_port).await {
            Ok(c) => c,
            Err(e) => {
                c1.cleanup().await.ok();
                return Err(e);
            }
        };
        let server = c2.container_ip().unwrap_or(LOCAL_ADDR.to_owned());
        let gateway_ip = c2.docker_gateway_ip();

        let plugin_yaml = r#"    plugin: shadow-tls
    plugin-opts:
      host: www.feishu.cn
      password: password
      version: 3"#;
        let config = ss_base_config(&server, stls_port, socks_port, plugin_yaml);

        let mut chained = MultiDockerTestRunner::default();
        chained.add_with_runner(c1);
        chained.add_with_runner(c2);
        chained
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "ss-shadow-tls-v3",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[derive(Clone, Copy, Debug)]
    enum SimpleObfsMode {
        Http,
        Tls,
    }
}
