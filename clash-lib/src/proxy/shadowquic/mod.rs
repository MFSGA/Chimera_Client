use std::{
    fmt::Debug, io, net::SocketAddr, str::FromStr, sync::Arc, time::Duration,
};

use async_trait::async_trait;

use crate::common::errors::ProxyError;
use crate::{
    app::{dns::ThreadSafeDNSResolver, net::OutboundInterface},
    common::io::Guarded,
    proxy::{
        BoxedChainedDatagram, BoxedChainedStream,
        datagram::{ChannelDatagram, UdpPacket},
        transport::handshake_deadline,
        utils::{DialCache, must_bind_socket_on_interface},
    },
    session::{Session, SocksAddr},
};
use bytes::Bytes;
use futures::TryFutureExt;
use shadowquic::{
    config,
    dns::ResolverManager,
    msgs::socks5::SocksAddr as SQAddr,
    quic::QuicClient,
    shadowquic::{EndClient, outbound::ShadowQuicClient},
    utils::socket_opt::SocketFactory,
};

use super::{
    ConnectorType, DialWithConnector, OutboundHandler, OutboundType,
    PlainProxyAPIResponse, ProxyInfo,
};
// This is ugly, it may be exposed better by shadowquic in the future
type SQClientConn =
    shadowquic::squic::outbound::SQClientConn<<EndClient as QuicClient>::C>;
pub type HandlerOptions = config::ShadowQuicClientCfg;

#[cfg(target_os = "linux")]
struct MarkedSocketFactory {
    inner: Arc<dyn SocketFactory>,
    mark: u32,
}

#[cfg(target_os = "linux")]
#[async_trait]
impl SocketFactory for MarkedSocketFactory {
    async fn create_socket(&self) -> io::Result<socket2::Socket> {
        let socket = self.inner.create_socket().await?;
        socket.set_mark(self.mark)?;
        Ok(socket)
    }
}

/// Binds ShadowQUIC's sockets as Clash binds its own: per platform, e.g. not
/// at all on Android.
struct BoundSocketFactory {
    inner: Arc<dyn SocketFactory>,
    iface: OutboundInterface,
}

#[async_trait]
impl SocketFactory for BoundSocketFactory {
    async fn create_socket(&self) -> io::Result<socket2::Socket> {
        let socket = self.inner.create_socket().await?;
        // Bound already; `Socket::domain` is Linux-only.
        let domain = socket.local_addr()?.domain();
        must_bind_socket_on_interface(&socket, &self.iface, domain)?;
        Ok(socket)
    }
}

struct CachedConnection {
    _endpoint: ShadowQuicClient,
    peer: SocketAddr,
    connection: SQClientConn,
}

/// How long a replaced connection gets to deliver the end of its last streams.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

impl Drop for CachedConnection {
    /// Its background task would hold it open, for good with keep-alive.
    fn drop(&mut self) {
        let connection = self.connection.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                tokio::time::sleep(DRAIN_TIMEOUT).await;
                connection.close(0u32.into(), b"unused");
            });
        } else {
            connection.close(0u32.into(), b"unused");
        }
    }
}

pub struct Handler {
    name: String,
    opts: HandlerOptions,
    conn: DialCache<Arc<CachedConnection>, Arc<io::Error>>,
}
impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handler").field("opts", &self.opts).finish()
    }
}
impl Handler {
    pub fn new(name: String, opts: HandlerOptions) -> Self {
        Self {
            name,
            opts,
            conn: Default::default(),
        }
    }

    async fn resolve_peer(
        &self,
        resolver: ThreadSafeDNSResolver,
        last_peer: Option<SocketAddr>,
    ) -> io::Result<SocketAddr> {
        let addr = &self.opts.addr;
        let sock_addr = SocksAddr::from_str(&format!("{addr}:443"))
            .or_else(|_| SocksAddr::from_str(addr))
            .map_err(|_| {
                ProxyError::InvalidConfig(format!(
                    "invalid shadowquic server address: {addr}"
                ))
            })?;
        tracing::info!("resolving host:{:?}", sock_addr);
        match sock_addr {
            SocksAddr::Domain(host, port) => {
                match resolver.resolve(&host, false).await {
                    Ok(Some(ip)) => Ok(SocketAddr::new(ip, port)),
                    result => last_peer.ok_or_else(|| {
                        result.err().map_or_else(
                            || ProxyError::Resolve(host.clone()).into(),
                            io::Error::other,
                        )
                    }),
                }
            }
            SocksAddr::Ip(addr) => Ok(addr),
        }
    }

    fn prepare_endpoint(
        &self,
        sess: &Session,
        addr: SocketAddr,
    ) -> ShadowQuicClient {
        let mut cfg = self.opts.clone();
        // ShadowQUIC writes fw_mark verbatim. Keep marking under
        // Clash's platform policy, after the socket has
        // been bound and protected.
        cfg.socket_opt.fw_mark = None;
        cfg.socket_opt.bind_interface = None;
        cfg.addr = addr.to_string();
        let mut ep = ShadowQuicClient::new(cfg, Arc::new(ResolverManager::new()));
        if let Some(iface) = &sess.iface {
            ep.socket_factory = Arc::new(BoundSocketFactory {
                inner: ep.socket_factory,
                iface: iface.clone(),
            });
        }
        #[cfg(target_os = "linux")]
        if let Some(mark) = sess.so_mark {
            ep.socket_factory = Arc::new(MarkedSocketFactory {
                inner: ep.socket_factory,
                mark,
            });
        }
        ep
    }

    async fn prepare_conn(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<Arc<CachedConnection>> {
        let iface = sess.iface.as_ref();
        self.conn
            .get_or_dial(
                iface,
                sess.so_mark,
                |c| c.connection.close_reason().is_none(),
                |retired| {
                    retired
                        .connection
                        .close(0u32.into(), b"outbound interface gone")
                },
                || async {
                    let last_peer =
                        self.conn.get(iface, sess.so_mark).map(|c| c.peer);
                    let peer = self
                        .resolve_peer(resolver, last_peer)
                        .await
                        .map_err(Arc::new)?;
                    let endpoint = self.prepare_endpoint(sess, peer);
                    let dial = endpoint.get_conn().map_err(sq_error);
                    let connection =
                        handshake_deadline(dial).await.map_err(Arc::new)?;
                    Ok(Arc::new(CachedConnection {
                        _endpoint: endpoint,
                        peer,
                        connection,
                    }))
                },
            )
            .await
            .map_err(|e| io::Error::new(e.kind(), e))
    }
}

/// Keeps ShadowQUIC's error, or turns the kinds callers tell apart into
/// their `ProxyError`.
fn sq_error(err: shadowquic::error::SError) -> io::Error {
    use shadowquic::error::SError;
    match err {
        SError::Io(err) => err,
        SError::RustlsError(msg) => ProxyError::Tls(msg).into(),
        SError::SunnyAuthError(msg) => ProxyError::AuthenticationFailed(msg).into(),
        SError::DomainResolveFailed(host) => ProxyError::Resolve(host).into(),
        SError::InvalidConfig(msg) => ProxyError::InvalidConfig(msg).into(),
        err @ (SError::ProtocolViolation | SError::ProtocolUnimpl) => {
            ProxyError::Protocol(err.to_string()).into()
        }
        err => io::Error::other(err),
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    /// The name of the outbound handler
    fn name(&self) -> &str {
        &self.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.addr)
    }

    /// The protocol of the outbound handler
    /// only contains Type information, do not rely on the underlying value
    fn proto(&self) -> OutboundType {
        OutboundType::ShadowQuic
    }

    /// whether the outbound handler support UDP
    async fn support_udp(&self) -> bool {
        true
    }

    /// connect to remote target via TCP
    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let conn = self.prepare_conn(sess, resolver).await?;
        let stream = shadowquic::squic::outbound::connect_tcp(
            &conn.connection,
            to_sq_socks_addr(sess.destination.clone()),
        )
        .await
        .map_err(sq_error)?;
        Ok(super::chained_stream(
            Box::new(Guarded::new(stream, conn)),
            self.name(),
            None,
        )
        .await)
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        let conn = self.prepare_conn(sess, resolver).await?;
        // The connector does not expose the UDP association address.
        // address
        let addr = if sess.source.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = shadowquic::squic::outbound::associate_udp(
            &conn.connection,
            addr.parse::<SocketAddr>().unwrap().into(),
            self.opts.over_stream,
        )
        .await
        .map_err(sq_error)?;
        let local_addr: SocksAddr = sess.source.into();
        let datagram = ChannelDatagram::with_codec(
            socket.0,
            socket.1,
            |packet| Ok((packet.data.into(), to_sq_socks_addr(packet.dst_addr))),
            move |(data, addr): (Bytes, SQAddr)| {
                let Some(src_addr) = to_clash_socks_addr(addr) else {
                    tracing::warn!(
                        "shadowquic: dropping udp packet with invalid source domain"
                    );
                    return None;
                };
                Some(UdpPacket::new(data.into(), src_addr, local_addr.clone()))
            },
        )
        .with_guard(conn);
        Ok(super::chained_datagram(Box::new(datagram), self.name(), None).await)
    }

    /// relay related
    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::None
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

impl PlainProxyAPIResponse for Handler {
    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            server: Some(self.opts.addr.clone()),
            server_name: Some(self.opts.server_name.clone()),
            username: Some(self.opts.username.clone()),
            alpn: self.opts.alpn.clone(),
            ..Default::default()
        }
    }
}

fn to_sq_socks_addr(x: SocksAddr) -> SQAddr {
    match x {
        SocksAddr::Ip(socket_addr) => SQAddr::from(socket_addr),
        SocksAddr::Domain(host, port) => SQAddr::from_domain(host, port),
    }
}
/// Returns `None` for a domain that isn't valid UTF-8; rewriting it lossily
/// would hand the client a different name than the peer sent.
fn to_clash_socks_addr(x: SQAddr) -> Option<SocksAddr> {
    Some(match x.addr {
        shadowquic::msgs::socks5::AddrOrDomain::V4(ip) => {
            SocksAddr::Ip(SocketAddr::new(ip.into(), x.port))
        }
        shadowquic::msgs::socks5::AddrOrDomain::V6(ip) => {
            SocksAddr::Ip(SocketAddr::new(ip.into(), x.port))
        }
        shadowquic::msgs::socks5::AddrOrDomain::Domain(domain) => {
            SocksAddr::try_from((String::from_utf8(domain.contents).ok()?, x.port))
                .ok()?
        }
    })
}

#[cfg(all(test, target_os = "android"))]
#[tokio::test]
async fn android_socket_factory_respects_mark_policy() -> anyhow::Result<()> {
    let handler = Handler::new(
        "test".into(),
        HandlerOptions {
            addr: "127.0.0.1:443".into(),
            ..Default::default()
        },
    );
    // Android reserves the mark for VpnService's network selection.
    let sess = Session {
        so_mark: Some(1),
        ..Default::default()
    };
    let ep = handler.prepare_endpoint(&sess, "127.0.0.1:443".parse()?);
    assert_eq!(ep.config.socket_opt.fw_mark, None);
    drop(ep.socket_factory.create_socket().await?);
    Ok(())
}

#[cfg(all(test, docker_test))]
mod tests {

    use std::{io::Write, sync::Arc};

    use super::super::utils::test_utils::{
        consts::*, docker_runner::DockerTestRunner,
    };
    use crate::{
        proxy::utils::{
            GLOBAL_DIRECT_CONNECTOR,
            test_utils::{
                Suite,
                docker_runner::{DockerTestRunnerBuilder, alloc_docker_port},
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };

    use super::*;

    const SHADOWQUIC_SERVER_CONFIG: &str = r#"inbound:
    type: shadowquic
    bind-addr: 0.0.0.0:10002
    users:
      - password: "12345678"
        username: "87654321"
    jls-upstream:
        addr: "echo.free.beeceptor.com:443"
    alpn: ["h3"]
    congestion-control: bbr
    zero-rtt: true
outbound:
    type: direct
log-level: "trace"
"#;

    async fn get_shadowquic_runner(
        host_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let mut tmp = tempfile::NamedTempFile::new()?;
        tmp.write_all(SHADOWQUIC_SERVER_CONFIG.as_bytes())?;

        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_SHADOWQUIC)
            .mounts(&[(tmp.path().to_str().unwrap(), "/etc/shadowquic/config.yaml")])
            .host_port(host_port, 10002)
            .build()
            .await;
        drop(tmp);
        result
    }

    fn gen_options(
        opt_ip: Option<String>,
        host_port: u16,
        over_stream: bool,
    ) -> anyhow::Result<HandlerOptions> {
        let port = if opt_ip.is_some() { 10002 } else { host_port };
        Ok(HandlerOptions {
            addr: SocketAddr::new(
                opt_ip.unwrap_or(LOCAL_ADDR.to_owned()).parse().unwrap(),
                port,
            )
            .to_string(),
            password: "12345678".into(),
            username: "87654321".into(),
            server_name: "echo.free.beeceptor.com".into(),
            alpn: vec!["h3".into()],
            initial_mtu: 1400,
            zero_rtt: true,
            over_stream,
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn test_shadowquic_over_datagram() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();

        let container = get_shadowquic_runner(host_port).await?;

        let container_ip = container.container_ip();

        let opts = gen_options(container_ip, host_port, false)?;

        let handler = Arc::new(Handler::new("test-shadowquic".into(), opts));
        handler
            .register_connector(GLOBAL_DIRECT_CONNECTOR.clone())
            .await;
        run_test_suites_and_cleanup(handler, container, Suite::all()).await
    }
    #[tokio::test]
    async fn test_shadowquic_over_stream() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        let container = get_shadowquic_runner(host_port).await?;

        let container_ip = container.container_ip();

        let mut opts = gen_options(container_ip, host_port, true)?;
        opts.over_stream = true;

        let handler = Arc::new(Handler::new("test-shadowquic".into(), opts));
        handler
            .register_connector(GLOBAL_DIRECT_CONNECTOR.clone())
            .await;
        run_test_suites_and_cleanup(handler, container, Suite::all()).await
    }
}

#[cfg(test)]
mod connection_tests {
    use super::*;
    use crate::{app::dns::MockClashResolver, common::errors::FailureReason};
    use shadowquic::{
        Inbound, error::SError, shadowquic::inbound::ShadowQuicServer,
    };

    #[test]
    fn shadowquic_failures_keep_their_reason() {
        let cases = [
            (
                SError::SunnyAuthError("bad password".into()),
                FailureReason::AuthenticationFailed,
            ),
            (
                SError::RustlsError("bad cert".into()),
                FailureReason::TlsFailed,
            ),
            (SError::ProtocolViolation, FailureReason::ProtocolError),
            (
                SError::Io(io::ErrorKind::TimedOut.into()),
                FailureReason::Timeout,
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(FailureReason::of(&sq_error(err)), expected);
        }
    }

    async fn loopback_server() -> (ShadowQuicServer, HandlerOptions) {
        crate::setup_default_crypto_provider();
        let user = config::AuthUser {
            username: "test".into(),
            password: uuid::Uuid::new_v4().to_string(),
        };
        let server = ShadowQuicServer::new(config::ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![user.clone()],
            jls_upstream: config::JlsUpstream {
                addr: "localhost:443".into(),
                ..Default::default()
            },
            alpn: vec!["h3".into()],
            initial_mtu: 1200,
            ..Default::default()
        })
        .await
        .unwrap();
        server.init().await.unwrap();
        let opts = HandlerOptions {
            addr: server.endpoint.local_addr().unwrap().to_string(),
            username: user.username,
            password: user.password,
            server_name: "localhost".into(),
            alpn: vec!["h3".into()],
            initial_mtu: 1200,
            ..Default::default()
        };
        (server, opts)
    }

    #[tokio::test]
    async fn concurrent_dials_share_one_connection() {
        let (_server, opts) = loopback_server().await;
        let handler = Handler::new("test".into(), opts);
        let sess = Session::default();
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let mut first =
            std::pin::pin!(handler.prepare_conn(&sess, resolver.clone()));
        let mut second = std::pin::pin!(handler.prepare_conn(&sess, resolver));

        // Both see the cold cache before either connects.
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        let (a, b) =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::try_join!(first, second)
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.connection.stable_id(), b.connection.stable_id());
    }

    #[tokio::test]
    async fn connection_closes_after_its_last_user() -> anyhow::Result<()> {
        let (_server, mut opts) = loopback_server().await;
        opts.keep_alive_interval = 1000.into();
        let handler = Handler::new("test".into(), opts);
        let resolver = Arc::new(MockClashResolver::new());
        let user = handler.prepare_conn(&Session::default(), resolver).await?;
        let connection = user.connection.clone();
        drop(handler);
        let closed = connection.closed();
        tokio::pin!(closed);
        let wait = DRAIN_TIMEOUT + Duration::from_secs(1);
        assert!(tokio::time::timeout(wait, &mut closed).await.is_err());
        drop(user);
        tokio::time::timeout(wait, closed).await?;
        Ok(())
    }

    #[tokio::test]
    async fn reconnect_resolves_again_and_keeps_the_last_working_peer() {
        use std::net::{IpAddr, Ipv6Addr};
        fn answer(ip: Option<IpAddr>) -> ThreadSafeDNSResolver {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve()
                .once()
                .return_once(move |_, _| Ok(ip));
            Arc::new(resolver)
        }

        let (server, mut opts) = loopback_server().await;
        let addr = server.endpoint.local_addr().unwrap();
        opts.addr = format!("endpoint.test:{}", addr.port());
        let handler = Handler::new("test".into(), opts);
        let sess = Session::default();
        let missing = handler.prepare_conn(&sess, answer(None)).await;
        assert!(matches!(
            missing.as_ref().map_err(|e| FailureReason::of(e)),
            Err(FailureReason::DnsNoAnswer)
        ));
        let conn = handler
            .prepare_conn(&sess, answer(Some(addr.ip())))
            .await
            .unwrap();
        conn.connection.close(0u32.into(), b"reconnect");
        // An unspecified remote address fails immediately, without sending
        // traffic.
        assert!(
            handler
                .prepare_conn(&sess, answer(Some(Ipv6Addr::UNSPECIFIED.into())))
                .await
                .is_err()
        );
        let conn = handler.prepare_conn(&sess, answer(None)).await.unwrap();
        assert_eq!(
            conn.connection.remote_address().ip().to_canonical(),
            addr.ip()
        );
    }
}
