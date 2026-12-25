#![allow(dead_code)]

mod codec;
mod congestion;
mod salamander;
mod udp_hop;

mod datagram;

use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    fs,
    io::{self, BufReader},
    net::SocketAddr,
    num::ParseIntError,
    path::Path,
    pin::Pin,
    sync::{Arc, RwLock, atomic::AtomicU32},
    task::{Context, Poll},
};

use anyhow::anyhow;
use bytes::{Bytes, BytesMut};
use codec::{Fragments, Hy2TcpCodec};
use congestion::{Brutal, DynCongestion, DynController};
use futures::{SinkExt, StreamExt};
use h3::client::SendRequest;
use h3_quinn::OpenStreams;
use quinn::{
    ClientConfig, Connection, EndpointConfig, TokioRuntime,
    crypto::rustls::QuicClientConfig,
};
use quinn_proto::TransportConfig;
use rustls::{ClientConfig as RustlsClientConfig, RootCertStore};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex,
};
use tracing::{debug, warn};

use crate::{
    app::{
        dispatcher::{
            BoxedChainedDatagram, BoxedChainedStream, ChainedDatagram,
            ChainedDatagramWrapper, ChainedStream, ChainedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
    },
    common::tls::{DefaultTlsVerifier, GLOBAL_ROOT_STORE},
    proxy::{
        ConnectorType, DialWithConnector, OutboundHandler, OutboundType,
        converters::hysteria2::PortGenerator,
        datagram::UdpPacket,
        hysteria2::datagram::{HysteriaDatagramOutbound, UdpSession},
        transport::ConnectorUdpSocket,
        utils::{
            NetworkPoolContext, RemoteConnector, observe_proxy_target_datagram,
        },
    },
    session::{Session, SocksAddr},
};

#[derive(Clone)]
pub struct SalamanderObfs {
    pub key: Vec<u8>,
}

#[derive(Clone)]
pub enum Obfs {
    Salamander(SalamanderObfs),
}

#[derive(Clone)]
pub struct HystOption {
    pub name: String,
    pub addr: SocksAddr,
    pub ports: Option<PortGenerator>,
    pub sni: Option<String>,
    pub password: String,
    pub obfs: Option<Obfs>,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub disable_mtu_discovery: bool,
    pub ca: Option<String>,
    pub ca_str: Option<String>,
    pub up: Option<u64>,
    pub down: Option<u64>,
    pub cwnd: Option<u64>,
    pub udp_mtu: Option<u32>,
}

#[derive(Debug, Copy, Clone)]
enum CcRx {
    Auto,
    Fixed(u64),
}

impl std::str::FromStr for CcRx {
    type Err = ParseIntError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("auto") {
            Ok(Self::Auto)
        } else {
            Ok(Self::Fixed(value.parse::<u64>()?))
        }
    }
}

fn client_cc_rx_header(down_bps: Option<u64>) -> String {
    down_bps.unwrap_or_default().to_string()
}

fn select_brutal_bps(max_tx_bps: Option<u64>, cc_rx: CcRx) -> Option<u64> {
    let max_tx_bps = max_tx_bps.unwrap_or_default();
    let actual_tx_bps = match cc_rx {
        CcRx::Auto => return None,
        CcRx::Fixed(server_rx_bps)
            if server_rx_bps == 0 || server_rx_bps > max_tx_bps =>
        {
            max_tx_bps
        }
        CcRx::Fixed(server_rx_bps) => server_rx_bps,
    };

    (actual_tx_bps > 0).then_some(actual_tx_bps)
}

pub struct Handler {
    opts: HystOption,
    ep_config: EndpointConfig,
    client_config: ClientConfig,
    pool: Mutex<RoutePool<PoolEntry>>,
    next_session_id: AtomicU32,
    connector: tokio::sync::RwLock<Option<Arc<dyn RemoteConnector>>>,
    recovery_cancellation: tokio::sync::RwLock<tokio_util::sync::CancellationToken>,
    /// support udp is decided by server
    support_udp: RwLock<bool>,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Handler")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    const DEFAULT_MAX_IDLE_TIMEOUT: std::time::Duration =
        std::time::Duration::from_secs(300);
    const MIN_INITIAL_CWND_PACKETS: u64 = 2;

    fn append_custom_ca(
        root_store: &mut RootCertStore,
        source: &str,
        bytes: &[u8],
    ) -> io::Result<usize> {
        let mut reader = BufReader::new(bytes);
        let pem_certs: io::Result<Vec<_>> =
            rustls_pemfile::certs(&mut reader).collect();
        let certs = match pem_certs {
            Ok(certs) if !certs.is_empty() => certs,
            Ok(_) => vec![rustls::pki_types::CertificateDer::from(bytes.to_vec())],
            Err(err) => {
                return Err(io::Error::other(format!(
                    "failed to parse certificate from {source}: {err}"
                )));
            }
        };

        let (added, ignored) = root_store.add_parsable_certificates(certs);
        if added == 0 {
            return Err(io::Error::other(format!(
                "no valid certificate found in {source}"
            )));
        }
        if ignored > 0 {
            warn!(
                source,
                ignored, "hysteria2 ignored invalid certificate entries"
            );
        }
        Ok(added)
    }

    fn load_custom_root_store(opts: &HystOption) -> Option<Arc<RootCertStore>> {
        if opts.ca.is_none() && opts.ca_str.is_none() {
            return None;
        }

        let mut root_store = (*GLOBAL_ROOT_STORE).as_ref().clone();
        let mut loaded = 0usize;

        if let Some(ca_path) = opts.ca.as_deref() {
            let source = format!("ca file `{}`", Path::new(ca_path).display());
            match fs::read(ca_path).and_then(|content| {
                Self::append_custom_ca(&mut root_store, &source, &content)
            }) {
                Ok(added) => {
                    debug!(source, added, "hysteria2 loaded custom CA certificates");
                    loaded += added;
                }
                Err(err) => warn!("hysteria2 failed to load {source}: {err}"),
            }
        }

        if let Some(ca_str) = opts.ca_str.as_deref() {
            let source = "inline ca_str".to_owned();
            match Self::append_custom_ca(&mut root_store, &source, ca_str.as_bytes())
            {
                Ok(added) => {
                    debug!(source, added, "hysteria2 loaded custom CA certificates");
                    loaded += added;
                }
                Err(err) => warn!("hysteria2 failed to load {source}: {err}"),
            }
        }

        if loaded == 0 {
            warn!(
                "hysteria2 custom CA configured but no valid certificates loaded, using default root store"
            );
            return None;
        }

        Some(Arc::new(root_store))
    }

    pub fn new(opts: HystOption) -> Self {
        if opts.ca.is_some() {
            warn!("hysteria2 does not support ca yet");
        }
        let verify =
            DefaultTlsVerifier::new(opts.fingerprint.clone(), opts.skip_cert_verify);
        let mut tls_config = RustlsClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verify))
            .with_no_client_auth();

        // should set alpn_protocol `h3` default
        tls_config.alpn_protocols = if opts.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            opts.alpn.iter().map(|x| x.as_bytes().to_vec()).collect()
        };

        let mut transport = TransportConfig::default();
        #[cfg(target_os = "android")]
        transport.enable_segmentation_offload(false);
        if opts.disable_mtu_discovery {
            tracing::debug!("disable mtu discovery");
            transport.mtu_discovery_config(None);
        }
        transport
            .congestion_controller_factory(Arc::new(DynCongestion::new(opts.cwnd)));
        transport.max_idle_timeout(Some(
            Self::DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap(),
        ));
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));

        let quic_config: QuicClientConfig = tls_config.try_into().unwrap();
        let mut client_config = ClientConfig::new(Arc::new(quic_config));
        client_config.transport_config(Arc::new(transport));
        let ep_config = quinn::EndpointConfig::default();

        Self {
            opts,
            ep_config,
            client_config,
            next_session_id: AtomicU32::new(0),
            pool: Mutex::new(RoutePool(Vec::new())),
            connector: tokio::sync::RwLock::new(None),
            recovery_cancellation: tokio::sync::RwLock::new(
                tokio_util::sync::CancellationToken::new(),
            ),
            support_udp: RwLock::new(true),
        }
    }

    fn tls_server_name(&self, server_addr: SocketAddr) -> String {
        self.opts
            .sni
            .clone()
            .unwrap_or_else(|| match &self.opts.addr {
                SocksAddr::Domain(domain, _) => domain.clone(),
                SocksAddr::Ip(_) => server_addr.ip().to_string(),
            })
    }

    fn server_label(&self) -> String {
        match &self.opts.addr {
            SocksAddr::Ip(ip) => ip.to_string(),
            SocksAddr::Domain(domain, port) => format!("{domain}:{port}"),
        }
    }

    fn select_brutal_bps(&self, cc_rx: CcRx) -> Option<u64> {
        select_brutal_bps(self.opts.up, cc_rx)
    }

    fn configure_brutal_cc(conn: &Connection, brutal_bps: Option<u64>) {
        let Some(brutal_bps) = brutal_bps else {
            return;
        };

        match conn
            .congestion_state()
            .into_any()
            .downcast::<DynController>()
        {
            Ok(controller) => {
                // Snapshot the negotiated MTU before entering a controller callback.
                let mtu = conn.stats().path.current_mtu;
                controller.set_controller(Box::new(Brutal::new(brutal_bps, mtu)));
                debug!(brutal_bps, "hysteria2 enabled brutal congestion control");
            }
            Err(_) => {
                warn!("hysteria2 failed to switch congestion controller to brutal");
            }
        }
    }

    // connect and auth
    async fn new_authed_connection_inner(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
        hop_connector: Option<Arc<dyn RemoteConnector>>,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<(
        Connection,
        SendRequest<OpenStreams, Bytes>,
        tokio::task::JoinHandle<()>,
        NetworkPoolContext,
    )> {
        tracing::trace!(
            "hysteria2 new_authed_connection_inner: starting connection to {:?}",
            self.opts.addr
        );
        // Everytime we enstablish a new session, we should lookup the server
        // address. maybe it changed since it use ddns
        let server_socket_addrs = match self.opts.addr.clone() {
            SocksAddr::Ip(ip) => vec![ip],
            SocksAddr::Domain(d, port) => {
                // Proxy server domains must resolve to real endpoint IPs. Using
                // enhanced DNS here may return a fake-ip address and make QUIC
                // connect to the virtual pool instead of the Hysteria2 server.
                resolver
                    .resolve_all(d.as_str(), false)
                    .await?
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            }
        };
        if server_socket_addrs.is_empty() {
            return Err(anyhow!("resolve domain {} failed", self.opts.addr));
        }

        let mut last_error = None;
        for server_socket_addr in server_socket_addrs {
            match self
                .new_authed_connection_to(
                    sess,
                    resolver.clone(),
                    connector,
                    hop_connector.clone(),
                    cancellation.clone(),
                    server_socket_addr,
                )
                .await
            {
                Ok(connection) => return Ok(connection),
                Err(error) => {
                    warn!(
                        server = %server_socket_addr,
                        error = %error,
                        "hysteria2 connection attempt failed"
                    );
                    last_error = Some(error);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            anyhow!("no address available for {}", self.opts.addr)
        }))
    }

    async fn new_authed_connection_to(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
        hop_connector: Option<Arc<dyn RemoteConnector>>,
        cancellation: tokio_util::sync::CancellationToken,
        server_socket_addr: SocketAddr,
    ) -> anyhow::Result<(
        Connection,
        SendRequest<OpenStreams, Bytes>,
        tokio::task::JoinHandle<()>,
        NetworkPoolContext,
    )> {
        let local_route_pooling_connector =
            if self.opts.obfs.is_none() && self.opts.ports.is_some() {
                hop_connector.as_deref()
            } else {
                Some(connector)
            };
        let supports_generation_only_local_route_pooling =
            local_route_pooling_connector.is_some_and(|connector| {
                connector.supports_generation_only_local_route_pooling()
            });
        let (udp_socket, mut pool_context): (
            Arc<dyn quinn::AsyncUdpSocket>,
            NetworkPoolContext,
        ) = if self.opts.obfs.is_none()
            && let Some(port_gen) = self.opts.ports.as_ref()
        {
            let hop_connector = hop_connector.ok_or_else(|| {
                anyhow!("Hysteria2 port hopping requires a registered connector")
            })?;
            let requested_context = hop_connector
                .connection_pool_context(sess.iface.as_ref())
                .await;
            let (udp_hop, pool_context) =
                udp_hop::UdpHop::new(udp_hop::UdpHopOptions {
                    server_addr: server_socket_addr,
                    port_range: port_gen.clone(),
                    resolver,
                    connector: hop_connector,
                    iface: sess.iface.clone(),
                    #[cfg(target_os = "linux")]
                    so_mark: sess.so_mark,
                    requested_context,
                    connection_cancellation: cancellation,
                    interval: None,
                })
                .await?;
            (Arc::new(udp_hop), pool_context)
        } else {
            let requested_context =
                connector.connection_pool_context(sess.iface.as_ref()).await;
            let destination = SocksAddr::Ip(server_socket_addr);
            // Salamander decodes one salt per datagram. Keep its existing
            // adapter until it can also split native GRO receive batches.
            let native_socket = if self.opts.obfs.is_none() {
                connector
                    .connect_quinn_udp_socket_with_pool_context(
                        resolver.clone(),
                        None,
                        destination.clone(),
                        sess.iface.as_ref(),
                        #[cfg(target_os = "linux")]
                        sess.so_mark,
                        requested_context.clone(),
                    )
                    .await?
            } else {
                None
            };
            let (socket, pool_context): (
                Arc<dyn quinn::AsyncUdpSocket>,
                NetworkPoolContext,
            ) = if let Some(native_socket) = native_socket {
                native_socket
            } else {
                let (datagram, pool_context) = connector
                    .connect_datagram_with_pool_context(
                        resolver,
                        None,
                        destination,
                        sess.iface.as_ref(),
                        #[cfg(target_os = "linux")]
                        sess.so_mark,
                        requested_context,
                    )
                    .await?;
                (
                    ConnectorUdpSocket::new(datagram, server_socket_addr),
                    pool_context,
                )
            };
            let socket = if let Some(Obfs::Salamander(salamander_obfs)) =
                self.opts.obfs.as_ref()
            {
                Arc::new(salamander::Salamander::with_inner(
                    socket,
                    salamander_obfs.key.to_vec(),
                ))
            } else {
                socket
            };
            (socket, pool_context)
        };
        pool_context.network_generation = pool_context
            .path_id
            .as_ref()
            .map(|path| path.network_generation)
            .or(pool_context.network_generation);
        pool_context.direct_local_route_pooling_supported =
            supports_generation_only_local_route_pooling;
        let mut ep = quinn::Endpoint::new_with_abstract_socket(
            self.ep_config.clone(),
            None,
            udp_socket,
            Arc::new(TokioRuntime),
        )?;

        ep.set_default_client_config(self.client_config.clone());

        tracing::trace!("hysteria2 connecting to server: {:?}", server_socket_addr);
        let connecting =
            ep.connect(server_socket_addr, self.opts.sni.as_deref().unwrap_or(""))?;
        let session = connecting.await?;
        tracing::trace!("hysteria2 QUIC connection established");
        let (guard, driver_task, cc_rx, udp) =
            Self::auth(&session, &self.opts.password, self.opts.down).await?;
        let current_context =
            connector.connection_pool_context(sess.iface.as_ref()).await;
        let stale = match pool_context.path_id.as_ref() {
            Some(path_id) => !current_context
                .permits(pool_context.network_generation, Some(path_id)),
            None => {
                current_context.network_generation != pool_context.network_generation
            }
        };
        if stale {
            session.close(
                quinn::VarInt::from_u32(0),
                b"network path changed during Hysteria2 setup",
            );
            return Err(anyhow!(
                "network path changed while connecting to Hysteria2 endpoint"
            ));
        }
        tracing::trace!("hysteria2 authentication successful, udp={}", udp);
        *self.support_udp.write().unwrap() = udp;
        Self::configure_brutal_cc(&session, self.select_brutal_bps(cc_rx));

        Ok((session, guard, driver_task, pool_context))
    }

    async fn auth(
        conn: &quinn::Connection,
        passwd: &str,
        down_bps: Option<u64>,
    ) -> anyhow::Result<(
        SendRequest<OpenStreams, Bytes>,
        tokio::task::JoinHandle<()>,
        CcRx,
        bool,
    )> {
        let h3_conn = h3_quinn::Connection::new(conn.clone());

        let (mut driver, mut sender) =
            h3::client::builder().build::<_, _, Bytes>(h3_conn).await?;
        let driver_task = tokio::spawn(async move {
            let err = driver.wait_idle().await;
            tracing::debug!("hysteria2 h3 driver ended: {err}");
        });

        let req = http::Request::post("https://hysteria/auth")
            .header("Hysteria-Auth", passwd)
            .header("Hysteria-CC-RX", client_cc_rx_header(down_bps))
            .header("Hysteria-Padding", codec::padding(64..=512))
            .body(())
            .unwrap();
        let mut r = sender.send_request(req).await?;
        r.finish().await?;

        let r = r.recv_response().await?;

        const HYSTERIA_STATUS_OK: u16 = 233;
        if r.status() != HYSTERIA_STATUS_OK {
            return Err(anyhow!("auth failed: response status code {}", r.status()));
        }

        // MUST have Hysteria-CC-RX and Hysteria-UDP headers according to hysteria2
        // document
        let cc_rx = r
            .headers()
            .get("Hysteria-CC-RX")
            .ok_or_else(|| anyhow!("auth failed: missing Hysteria-CC-RX header"))?
            .to_str()?
            .parse()?;

        let support_udp = r
            .headers()
            .get("Hysteria-UDP")
            .ok_or_else(|| anyhow!("auth failed: missing Hysteria-UDP header"))?
            .to_str()?
            .parse()?;

        Ok((sender, driver_task, cc_rx, support_udp))
    }

    async fn connect_tcp(
        conn: &Connection,
        sess: &Session,
    ) -> io::Result<HystStream> {
        let (mut send, mut recv) = conn.open_bi().await?;

        tokio_util::codec::FramedWrite::new(&mut send, Hy2TcpCodec)
            .send(&sess.destination)
            .await?;

        match tokio_util::codec::FramedRead::new(&mut recv, Hy2TcpCodec)
            .next()
            .await
        {
            Some(Ok(response)) if response.status == 0x00 => {}
            Some(Ok(response)) => {
                return Err(io::Error::other(format!(
                    "hysteria2 server rejected stream: status={}, message={}",
                    response.status, response.msg
                )));
            }
            Some(Err(err)) => return Err(err),
            None => {
                return Err(io::Error::other(
                    "hysteria2 server closed stream before response",
                ));
            }
        }

        Ok(HystStream { send, recv })
    }

    pub async fn new_authed_connection(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<Arc<HysteriaConnection>> {
        let connector =
            self.connector.read().await.clone().unwrap_or_else(|| {
                crate::proxy::utils::GLOBAL_DIRECT_CONNECTOR.clone()
            });
        self.new_authed_connection_using_connector(
            sess,
            resolver,
            connector.as_ref(),
            Some(connector.clone()),
            self.recovery_cancellation.read().await.clone(),
        )
        .await
    }

    async fn new_authed_connection_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> std::io::Result<Arc<HysteriaConnection>> {
        // A Relay can supply a chain unrelated to the handler's registered
        // connector. Every future hop must follow the caller's route.
        let hop_connector = if self.opts.obfs.is_none() && self.opts.ports.is_some()
        {
            Some(connector.clone_for_port_hopping().ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported,
                    "Hysteria2 port hopping requires an owned copy of the caller's connector")
            })?)
        } else {
            None
        };
        let cancellation = self.recovery_cancellation.read().await.clone();
        self.new_authed_connection_using_connector(
            sess,
            resolver,
            connector,
            hop_connector,
            cancellation,
        )
        .await
    }

    async fn new_authed_connection_using_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
        hop_connector: Option<Arc<dyn RemoteConnector>>,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> std::io::Result<Arc<HysteriaConnection>> {
        // Acquire the per-handler pool lock *before* observing the network.
        // A waiting borrower must not authorize reuse using a snapshot taken
        // before another task finished (or retired) its QUIC connection.
        let mut pool = self.pool.lock().await;
        let pool_connector = if self.opts.obfs.is_none() && self.opts.ports.is_some()
        {
            hop_connector.as_deref().unwrap_or(connector)
        } else {
            connector
        };
        let current_context = pool_connector
            .connection_pool_context(sess.iface.as_ref())
            .await;
        if cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network changed before Hysteria2 pool checkout",
            ));
        }

        if let Some((route, entry)) = pool.take(pool_connector) {
            if entry.connection.conn.close_reason().is_none()
                && ensure_hysteria_connection_current(
                    &current_context,
                    &entry.connection.pool_context,
                    &cancellation,
                    sess.iface.is_some(),
                    pool_connector.supports_generation_only_local_route_pooling(),
                )
                .is_ok()
            {
                let connection = entry.connection.clone();
                pool.0.push((route, entry));
                return Ok(connection);
            }
            entry.retire(b"network path retired").await;
        }
        let connecting = async {
            self.new_authed_connection_inner(
                sess,
                resolver,
                connector,
                hop_connector.clone(),
                cancellation.clone(),
            )
            .await
            .map_err(|error| {
                io::Error::other(format!(
                    "connect to {} failed: {error}",
                    self.opts.addr
                ))
            })
        };
        let (session, guard, driver_task, pool_context) =
            cancel_on_network_change(cancellation.clone(), connecting).await?;

        // The QUIC dial (including authentication) can span a path
        // change that is observed before the cancellation signal.
        // Do not publish a stale connection into the reusable pool.
        let latest_context = pool_connector
            .connection_pool_context(sess.iface.as_ref())
            .await;
        if ensure_hysteria_connection_current(
            &latest_context,
            &pool_context,
            &cancellation,
            sess.iface.is_some(),
            pool_connector.supports_generation_only_local_route_pooling(),
        )
        .is_err()
        {
            session.close(
                quinn::VarInt::from_u32(0),
                b"network path changed during QUIC dial",
            );
            driver_task.abort();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network path changed before Hysteria2 pool publication",
            ));
        }

        let connection = HysteriaConnection::new_with_task_loop(
            Arc::new(session),
            self.opts.udp_mtu,
            driver_task,
            pool_context,
        );
        let entry = PoolEntry {
            connection: connection.clone(),
            _guard: guard,
        };
        // Only a successful dial can displace an unrelated route.
        if let Some(evicted) = pool.insert(pool_connector, entry) {
            evicted.retire(b"route pool capacity").await;
            // Cleanup yielded after the last eligibility check. A concurrent
            // network reset must not hand a retired session to the caller.
            let current = pool_connector
                .connection_pool_context(sess.iface.as_ref())
                .await;
            if let Err(error) = ensure_hysteria_connection_current(
                &current,
                &connection.pool_context,
                &cancellation,
                sess.iface.is_some(),
                pool_connector.supports_generation_only_local_route_pooling(),
            ) {
                if let Some((_, stale)) = pool.take(pool_connector) {
                    stale.retire(b"network changed during route eviction").await;
                }
                return Err(error);
            }
        }
        Ok(connection)
    }
}

struct PoolEntry {
    connection: Arc<HysteriaConnection>,
    // Keep the H3 request sender alive for as long as its own QUIC session.
    _guard: SendRequest<OpenStreams, Bytes>,
}

impl PoolEntry {
    async fn retire(self, reason: &[u8]) {
        self.connection
            .conn
            .close(quinn::VarInt::from_u32(0), reason);
        self.connection.udp_sessions.lock().await.clear();
    }
}

// A single HY2 handler can be used directly and through multiple relays.
// Bound the number of authenticated sessions retained by one handler.
const MAX_CACHED_ROUTES: usize = 16;
struct RoutePool<T>(Vec<(RelayPath, T)>);

impl<T> RoutePool<T> {
    fn take(&mut self, connector: &dyn RemoteConnector) -> Option<(RelayPath, T)> {
        let index = self
            .0
            .iter()
            .position(|(path, _)| path.matches(connector))?;
        Some(self.0.remove(index))
    }

    fn insert(&mut self, connector: &dyn RemoteConnector, entry: T) -> Option<T> {
        let evicted =
            (self.0.len() == MAX_CACHED_ROUTES).then(|| self.0.remove(0).1);
        self.0.push((RelayPath::capture(connector), entry));
        evicted
    }
}

// Weak references preserve hop identity across temporary Relay wrappers
// without keeping old handlers alive or creating a cycle through the pool.
struct RelayPath {
    direct: bool,
    hops: Vec<std::sync::Weak<dyn OutboundHandler>>,
}

impl RelayPath {
    fn capture(mut connector: &dyn RemoteConnector) -> Self {
        let direct = connector.supports_generation_only_local_route_pooling();
        let mut hops = Vec::new();
        while let Some((proxy, next)) = connector.relay_hop() {
            hops.push(Arc::downgrade(proxy));
            connector = next;
        }
        Self { direct, hops }
    }

    fn matches(&self, mut connector: &dyn RemoteConnector) -> bool {
        if self.direct != connector.supports_generation_only_local_route_pooling() {
            return false;
        }
        for expected in &self.hops {
            let Some((proxy, next)) = connector.relay_hop() else {
                return false;
            };
            if !std::ptr::addr_eq(expected.as_ptr(), Arc::as_ptr(proxy)) {
                return false;
            }
            connector = next;
        }
        connector.relay_hop().is_none()
    }
}

pub struct HysteriaConnection {
    pub conn: Arc<quinn::Connection>,
    pub udp_sessions: Arc<tokio::sync::Mutex<HashMap<u32, UdpSession>>>,
    h3_driver_task: Option<tokio::task::JoinHandle<()>>,
    pool_context: NetworkPoolContext,

    // config
    pub udp_mtu: Option<usize>,
}

impl HysteriaConnection {
    pub fn new_with_task_loop(
        conn: Arc<quinn::Connection>,
        udp_mtu: Option<u32>,
        h3_driver_task: tokio::task::JoinHandle<()>,
        pool_context: NetworkPoolContext,
    ) -> Arc<Self> {
        let s = Arc::new(Self {
            conn,
            udp_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            udp_mtu: udp_mtu.map(|x| x as usize),
            h3_driver_task: Some(h3_driver_task),
            pool_context,
        });
        tokio::spawn(Self::spawn_tasks(s.clone()));

        s
    }

    async fn spawn_tasks(self: Arc<Self>) {
        tracing::trace!("hysteria2 spawn_tasks: starting datagram receive loop");
        let err = loop {
            tokio::select! {
                res = self.conn.read_datagram() => {
                    match res {
                        Ok(pkt) => {
                            tracing::trace!("hysteria2 received datagram: {} bytes", pkt.len());
                            self.clone().recv_packet(pkt).await
                        },
                        Err(e) => {
                            tracing::error!("hysteria2 read datagram error: {}", e);
                            break e;
                        }
                    }
                }
            }
        };
        tracing::warn!("hysteria2 connection error: {:?}", err);
    }

    pub async fn connect_udp(
        self: Arc<Self>,
        sess: &Session,
        session_id: u32,
    ) -> HysteriaDatagramOutbound {
        HysteriaDatagramOutbound::new(
            session_id,
            self.clone(),
            sess.destination.clone(),
        )
        .await
    }

    pub fn send_packet(
        &self,
        pkt: Bytes,
        addr: SocksAddr,
        session_id: u32,
        pkt_id: u16,
    ) -> io::Result<()> {
        let max_frag_size = match self.udp_mtu.or(self.conn.max_datagram_size()) {
            Some(value) => value,
            None => {
                return Err(io::Error::other(
                    "hysteria2 udp mtu not set, please check disable_mtu_discovery and udp_mtu",
                ));
            }
        };

        for frag in Fragments::new(session_id, pkt_id, addr, max_frag_size, pkt) {
            self.conn.send_datagram(frag).map_err(io::Error::other)?;
        }

        Ok(())
    }

    pub async fn recv_packet(self: Arc<Self>, pkt: Bytes) {
        tracing::trace!("hysteria2 recv_packet: {} bytes", pkt.len());
        let mut buf: BytesMut = pkt.into();
        let pkt = codec::HysUdpPacket::decode(&mut buf).unwrap();
        deliver_datagram(&self.udp_sessions, pkt, self.conn.closed()).await;
    }
}

async fn deliver_datagram(
    sessions: &Mutex<HashMap<u32, UdpSession>>,
    packet: codec::HysUdpPacket,
    closed: impl std::future::Future,
) {
    let session_id = packet.session_id;
    let (incoming, packet) = {
        let mut sessions = sessions.lock().await;
        let Some(session) = sessions.get_mut(&session_id) else {
            tracing::warn!(session_id, "hysteria2 udp session not found");
            return;
        };
        let Some(packet) = session.feed(packet) else {
            tracing::trace!(session_id, "hysteria2 packet fragment buffered");
            return;
        };
        let packet = UdpPacket {
            data: packet.data,
            src_addr: packet.addr,
            dst_addr: session.local_addr.clone(),
            inbound_user: None,
        };
        (session.incoming.clone(), packet)
    };
    // A full receiver must not hold the session map across retirement.
    tokio::select! {
        biased;
        _ = closed => {}
        _ = incoming.send(packet) => {}
    }
}

fn ensure_hysteria_connection_current(
    current: &NetworkPoolContext,
    connected: &NetworkPoolContext,
    cancellation: &tokio_util::sync::CancellationToken,
    session_has_explicit_interface: bool,
    current_supports_generation_only_local_route_pooling: bool,
) -> io::Result<()> {
    if cancellation.is_cancelled()
        || !pool_context_is_current(
            current,
            connected,
            session_has_explicit_interface,
            current_supports_generation_only_local_route_pooling,
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "network path changed before Hysteria2 pool publication",
        ));
    }
    Ok(())
}

fn pool_context_is_current(
    current: &NetworkPoolContext,
    cached: &NetworkPoolContext,
    session_has_explicit_interface: bool,
    current_supports_generation_only_local_route_pooling: bool,
) -> bool {
    // A matching physical NIC does not make a direct connection eligible
    // for a relay request, or vice versa.
    if current_supports_generation_only_local_route_pooling
        != cached.direct_local_route_pooling_supported
    {
        return false;
    }
    if cached.generation_only_local_route {
        // Unknown connectors stay fail-closed. The current and cached contexts
        // must both explicitly identify a direct loopback-capable connector.
        return !session_has_explicit_interface
            && current_supports_generation_only_local_route_pooling
            && current.direct_local_route_pooling_supported
            && cached.direct_local_route_pooling_supported
            && cached.path_id.is_none()
            && current.network_generation == cached.network_generation;
    }
    // A missing physical path is not permission to bypass an explicit set of
    // eligible interfaces, except for a direct loopback route with no
    // physical interface identity.
    current.permits(cached.network_generation, cached.path_id.as_ref())
}

async fn cancel_on_network_change<T>(
    cancellation: tokio_util::sync::CancellationToken,
    future: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "network changed during Hysteria2 connection setup",
        )),
        result = future => result,
    }
}

impl Drop for HysteriaConnection {
    fn drop(&mut self) {
        if let Some(driver_task) = self.h3_driver_task.take() {
            driver_task.abort();
        }
    }
}

#[async_trait::async_trait]
impl DialWithConnector for Handler {
    async fn register_connector(&self, connector: Arc<dyn RemoteConnector>) {
        *self.connector.write().await = Some(connector);
    }
}

#[async_trait::async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        self.opts.addr.domain()
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Hysteria2
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::All
    }

    async fn reset_connection_pool(&self) -> io::Result<u32> {
        let cancellation = self.recovery_cancellation.read().await.clone();
        cancellation.cancel();
        let cached = std::mem::take(&mut self.pool.lock().await.0);
        let count = cached.len() as u32;
        for (_, entry) in cached {
            entry.retire(b"network changed").await;
        }
        *self.recovery_cancellation.write().await =
            tokio_util::sync::CancellationToken::new();
        Ok(count)
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let conn = self.new_authed_connection(sess, resolver).await?;
        let stream = Self::connect_tcp(&conn.conn, sess).await?;
        let chained = ChainedStreamWrapper::new_with_network_path_id(
            Box::new(stream),
            conn.pool_context.path_id.clone(),
        );
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedChainedDatagram> {
        let authed_conn = self.new_authed_connection(sess, resolver.clone()).await?;
        let next_session_id = self
            .next_session_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pool_context = authed_conn.pool_context.clone();
        let hy_datagram = authed_conn.connect_udp(sess, next_session_id).await;
        let hy_datagram =
            observe_proxy_target_datagram(Box::new(hy_datagram), &pool_context);
        let s = ChainedDatagramWrapper::new_with_network_path_id(
            hy_datagram,
            pool_context.path_id.clone(),
        );
        s.append_to_chain(self.name()).await;
        Ok(Box::new(s))
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let conn = self
            .new_authed_connection_with_connector(sess, resolver, connector)
            .await?;
        let stream = Self::connect_tcp(&conn.conn, sess).await?;
        let chained = ChainedStreamWrapper::new_with_network_path_id(
            Box::new(stream),
            conn.pool_context.path_id.clone(),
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
        let conn = self
            .new_authed_connection_with_connector(sess, resolver, connector)
            .await?;
        let next_session_id = self
            .next_session_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pool_context = conn.pool_context.clone();
        let datagram = conn.connect_udp(sess, next_session_id).await;
        let datagram =
            observe_proxy_target_datagram(Box::new(datagram), &pool_context);
        let chained = ChainedDatagramWrapper::new_with_network_path_id(
            datagram,
            pool_context.path_id.clone(),
        );
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }
}

pub struct HystStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl Debug for HystStream {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HystStream").finish()
    }
}

impl AsyncRead for HystStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for HystStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map(|result| result.map_err(io::Error::other))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

#[cfg(all(test, docker_test, throughput_test))]
mod e2e {
    use std::{io::Write as _, sync::Arc, time::Duration};

    use futures::{SinkExt as _, StreamExt as _};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UdpSocket,
    };

    use super::{Handler, HystOption, HysteriaConnection};
    use crate::{
        app::{dispatcher::BoxedChainedDatagram, dns::ThreadSafeDNSResolver},
        proxy::{
            OutboundHandler,
            datagram::UdpPacket,
            utils::test_utils::{
                config_helper,
                consts::*,
                docker_runner::{
                    DockerTestRunner, DockerTestRunnerBuilder,
                    MultiDockerTestRunner, RunAndCleanup,
                },
                docker_utils::{
                    alloc_port, clash_process_e2e_throughput, find_clash_rs_binary,
                },
            },
        },
        session::{Network, Session, SocksAddr},
        tests::initialize,
    };

    const CONTAINER_PORT: u16 = 10002;
    const TCP_ECHO_PORT: u16 = 10003;
    const UDP_ECHO_PORT: u16 = 10004;
    const E2E_PAYLOAD_BYTES: usize = 32 * 1024 * 1024; // 32 MB

    const HYSTERIA2_SERVER_CONFIG: &str = r#"{
    "listen": ":10002",
    "tls": {
        "cert": "/home/ubuntu/my.crt",
        "key": "/home/ubuntu/my.key"
    },
    "up_mbps": 100,
    "down_mbps": 100,
    "auth": {
        "type": "password",
        "password": "passwd"
    }
}"#;

    const HYSTERIA_SALAMANDER_SERVER_CONFIG: &str = r#"{
    "listen": ":10002",
    "tls": {
        "cert": "/home/ubuntu/my.crt",
        "key": "/home/ubuntu/my.key"
    },
    "obfs": {
        "type": "salamander",
        "salamander": {
            "password": "salamander-password"
        }
    },
    "up_mbps": 100,
    "down_mbps": 100,
    "auth": {
        "type": "password",
        "password": "passwd"
    }
}"#;

    async fn build_hysteria2_runner(
        server_config: &str,
        host_port: Option<u16>,
    ) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = config_helper::test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");

        let mut tmp = tempfile::NamedTempFile::new_in(&test_config_dir)?;
        tmp.write_all(server_config.as_bytes())?;

        let builder = DockerTestRunnerBuilder::new().image(IMAGE_HYSTERIA);
        let builder = match host_port {
            Some(port) => builder.loopback_udp_port(port, CONTAINER_PORT),
            None => builder.no_port(),
        };
        let runner = builder
            .cmd(&["server"])
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/config.json"),
                (cert.to_str().unwrap(), "/home/ubuntu/my.crt"),
                (key.to_str().unwrap(), "/home/ubuntu/my.key"),
            ])
            .build()
            .await?;
        drop(tmp);
        Ok(runner)
    }

    async fn build_echo_runner() -> anyhow::Result<DockerTestRunner> {
        DockerTestRunnerBuilder::new()
            .image(IMAGE_NETEM)
            .entrypoint(&["sh", "-c"])
            .cmd(&[
                "socat TCP-LISTEN:10003,reuseaddr,fork EXEC:/bin/cat & exec socat UDP-RECVFROM:10004,reuseaddr,fork EXEC:/bin/cat",
            ])
            .no_port()
            .build()
            .await
    }

    fn base_config(host_port: u16, socks_port: u16, extra: &str) -> String {
        let mmdb = config_helper::test_config_base_dir()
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
    type: hysteria2
    server: {server}
    port: {port}
    password: passwd
{extra}
    sni: example.org
    skip-cert-verify: true
rules:
  - MATCH,proxy
"#,
            socks_port = socks_port,
            mmdb = mmdb,
            server = LOCAL_ADDR,
            port = host_port,
            extra = extra,
        )
    }

    async fn connect_until_ready(
        handler: &Handler,
        session: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> anyhow::Result<Arc<HysteriaConnection>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            match handler
                .new_authed_connection(session, resolver.clone())
                .await
            {
                Ok(connection) => return Ok(connection),
                Err(error) if tokio::time::Instant::now() < deadline => {
                    tracing::debug!(%error, "waiting for hysteria2 test server");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    async fn tcp_echo_roundtrip(
        handler: Arc<Handler>,
        resolver: ThreadSafeDNSResolver,
        target: &str,
    ) -> anyhow::Result<()> {
        let session = Session {
            destination: format!("{target}:{TCP_ECHO_PORT}").parse::<SocksAddr>()?,
            ..Default::default()
        };
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            handler.connect_stream(&session, resolver),
        )
        .await??;
        let payload = b"hysteria2-network-reset";
        stream.write_all(payload).await?;
        stream.flush().await?;
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await?;
        anyhow::ensure!(echoed == payload, "unexpected hysteria2 TCP echo payload");
        Ok(())
    }

    async fn wait_udp_echo_ready(target: &str) -> anyhow::Result<()> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let target = format!("{target}:{UDP_ECHO_PORT}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let payload = b"udp-echo-ready";
        let mut buffer = [0u8; 64];

        loop {
            socket.send_to(payload, &target).await?;
            match tokio::time::timeout(
                Duration::from_millis(250),
                socket.recv_from(&mut buffer),
            )
            .await
            {
                Ok(Ok((length, _))) if &buffer[..length] == payload => return Ok(()),
                Ok(Ok(_)) | Err(_) if tokio::time::Instant::now() < deadline => {
                    continue;
                }
                Ok(Ok((length, _))) => {
                    anyhow::bail!(
                        "UDP echo service returned unexpected readiness payload: {:?}",
                        &buffer[..length]
                    );
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => {
                    anyhow::bail!("UDP echo service was not ready in 5 seconds")
                }
            }
        }
    }

    async fn connect_udp_datagram(
        handler: Arc<Handler>,
        resolver: ThreadSafeDNSResolver,
        target: &str,
    ) -> anyhow::Result<BoxedChainedDatagram> {
        let session = Session {
            network: Network::Udp,
            destination: format!("{target}:{UDP_ECHO_PORT}").parse::<SocksAddr>()?,
            ..Default::default()
        };
        Ok(tokio::time::timeout(
            Duration::from_secs(5),
            handler.connect_datagram(&session, resolver),
        )
        .await??)
    }

    async fn udp_echo_roundtrip(
        datagram: &mut BoxedChainedDatagram,
        target: &str,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        let destination =
            format!("{target}:{UDP_ECHO_PORT}").parse::<SocksAddr>()?;
        datagram
            .send(UdpPacket {
                data: payload.to_vec(),
                dst_addr: destination,
                ..Default::default()
            })
            .await?;
        let echoed = tokio::time::timeout(Duration::from_secs(5), datagram.next())
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("hysteria2 UDP datagram ended before echo")
            })?;
        anyhow::ensure!(
            echoed.data == payload,
            "unexpected hysteria2 UDP echo payload"
        );
        Ok(())
    }

    #[tokio::test]
    async fn e2e_network_reset_reauthenticates_hysteria2() -> anyhow::Result<()> {
        initialize();
        let hysteria = build_hysteria2_runner(HYSTERIA2_SERVER_CONFIG, None).await?;
        let server = hysteria.container_ip().unwrap_or(LOCAL_ADDR.to_owned());
        let echo = match build_echo_runner().await {
            Ok(echo) => echo,
            Err(error) => {
                let _ = hysteria.cleanup().await;
                return Err(error);
            }
        };
        let Some(echo_ip) = echo.container_ip() else {
            let _ = hysteria.cleanup().await;
            let _ = echo.cleanup().await;
            anyhow::bail!("TCP/UDP echo container has no IP address");
        };
        let mut containers = MultiDockerTestRunner::default();
        containers.add_with_runner(hysteria);
        containers.add_with_runner(echo);

        containers
            .run_and_cleanup(async move {
                DockerTestRunner::wait_host_tcp_ready(
                    &echo_ip,
                    TCP_ECHO_PORT,
                    Duration::from_secs(5),
                )
                .await?;
                wait_udp_echo_ready(&echo_ip).await?;
                let handler = Arc::new(Handler::new(HystOption {
                    name: "hysteria2-reset-e2e".to_owned(),
                    addr: format!("{server}:{CONTAINER_PORT}").parse::<SocksAddr>()?,
                    ports: None,
                    sni: Some("example.org".to_owned()),
                    password: "passwd".to_owned(),
                    obfs: None,
                    skip_cert_verify: true,
                    alpn: Vec::new(),
                    fingerprint: None,
                    disable_mtu_discovery: false,
                    ca: None,
                    ca_str: None,
                    up: None,
                    down: None,
                    cwnd: None,
                    udp_mtu: None,
                }));
                let resolver = config_helper::build_dns_resolver().await?;
                let session = Session::default();

                let first = connect_until_ready(&handler, &session, resolver.clone()).await?;
                tcp_echo_roundtrip(handler.clone(), resolver.clone(), &echo_ip)
                    .await
                    .map_err(|error| anyhow::anyhow!("pre-reset TCP roundtrip failed: {error:#}"))?;
                let mut first_udp =
                    connect_udp_datagram(handler.clone(), resolver.clone(), &echo_ip).await?;
                udp_echo_roundtrip(
                    &mut first_udp,
                    &echo_ip,
                    b"hysteria2-udp-before-reset",
                )
                .await
                .map_err(|error| anyhow::anyhow!("pre-reset UDP roundtrip failed: {error:#}"))?;
                anyhow::ensure!(
                    first.udp_sessions.lock().await.len() == 1,
                    "hysteria2 did not register the pre-reset UDP session"
                );
                let cached = handler
                    .new_authed_connection(&session, resolver.clone())
                    .await?;
                anyhow::ensure!(
                    Arc::ptr_eq(&first, &cached),
                    "hysteria2 did not reuse the authenticated connection"
                );

                anyhow::ensure!(
                    handler.reset_connection_pool().await? == 1,
                    "network reset did not invalidate the cached hysteria2 connection"
                );
                tokio::time::timeout(Duration::from_secs(2), async {
                    while first.conn.close_reason().is_none() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await?;
                anyhow::ensure!(
                    first.udp_sessions.lock().await.is_empty(),
                    "network reset retained the old hysteria2 UDP session"
                );
                anyhow::ensure!(
                    tokio::time::timeout(Duration::from_secs(2), first_udp.next())
                        .await?
                        .is_none(),
                    "old hysteria2 UDP datagram remained readable after network reset"
                );

                let mut second_udp =
                    connect_udp_datagram(handler.clone(), resolver.clone(), &echo_ip).await?;
                udp_echo_roundtrip(
                    &mut second_udp,
                    &echo_ip,
                    b"hysteria2-udp-after-reset",
                )
                .await
                .map_err(|error| anyhow::anyhow!("post-reset UDP roundtrip failed: {error:#}"))?;
                let second = handler
                    .pool
                    .lock()
                    .await
                    .0.last()
                    .map(|(_, entry)| entry.connection.clone())
                    .ok_or_else(|| anyhow::anyhow!("hysteria2 did not cache replacement connection"))?;
                anyhow::ensure!(
                    !Arc::ptr_eq(&first, &second),
                    "hysteria2 reused the connection closed by network reset"
                );
                anyhow::ensure!(
                    second.conn.close_reason().is_none(),
                    "replacement hysteria2 connection was already closed"
                );
                anyhow::ensure!(
                    second.udp_sessions.lock().await.len() == 1,
                    "replacement hysteria2 connection did not register a new UDP session"
                );
                tcp_echo_roundtrip(handler.clone(), resolver.clone(), &echo_ip)
                    .await
                    .map_err(|error| anyhow::anyhow!("post-reset TCP roundtrip failed: {error:#}"))?;

                let second_cached = handler.new_authed_connection(&session, resolver).await?;
                anyhow::ensure!(
                    Arc::ptr_eq(&second, &second_cached),
                    "replacement hysteria2 connection was not cached"
                );
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_hysteria2_plain() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let host_port = alloc_port();
        let container =
            build_hysteria2_runner(HYSTERIA2_SERVER_CONFIG, Some(host_port)).await?;
        let gateway_ip = container.docker_gateway_ip();

        let config = base_config(host_port, socks_port, "");

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "hysteria2-plain",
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
    async fn e2e_throughput_hysteria2_plain_netem() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let host_port = alloc_port();
        let container =
            build_hysteria2_runner(HYSTERIA2_SERVER_CONFIG, Some(host_port)).await?;
        container.apply_netem(50, 1.0).await?;
        let gateway_ip = container.docker_gateway_ip();

        let config = base_config(host_port, socks_port, "");

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "hysteria2-plain-netem",
                    socks_port,
                    echo_port,
                    gateway_ip,
                    E2E_NETEM_PAYLOAD_BYTES,
                )
                .await
                .map(|_| ())
            })
            .await
    }

    #[tokio::test]
    async fn e2e_throughput_hysteria2_salamander() -> anyhow::Result<()> {
        initialize();
        let binary = find_clash_rs_binary();
        let socks_port = alloc_port();
        let echo_port = alloc_port();

        let host_port = alloc_port();
        let container = build_hysteria2_runner(
            HYSTERIA_SALAMANDER_SERVER_CONFIG,
            Some(host_port),
        )
        .await?;
        let gateway_ip = container.docker_gateway_ip();

        let extra = r#"    obfs: salamander
    obfs-password: salamander-password
"#;
        let config = base_config(host_port, socks_port, extra);

        container
            .run_and_cleanup(async move {
                clash_process_e2e_throughput(
                    &binary,
                    &config,
                    "hysteria2-salamander",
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
}

#[cfg(test)]
mod network_path_tests {
    use std::{
        net::Ipv4Addr,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    use super::*;
    use crate::app::flow::{AddressFamily, InterfaceId, NetworkPathId};
    use crate::config::internal::proxy::OutboundHysteria2;

    #[test]
    fn hysteria_config_preserves_independent_bandwidth_limits() {
        crate::setup_default_crypto_provider();

        for (up, down) in [
            (Some(8_000_000), None),
            (None, Some(12_000_000)),
            (Some(8_000_000), Some(12_000_000)),
            (None, None),
        ] {
            let handler: Handler = OutboundHysteria2 {
                name: "hy2-bandwidth-test".to_owned(),
                server: "127.0.0.1".to_owned(),
                port: 443,
                password: "test".to_owned(),
                up,
                down,
                ..Default::default()
            }
            .try_into()
            .expect("Hysteria2 config should convert");

            assert_eq!(handler.opts.up, up);
            assert_eq!(handler.opts.down, down);
        }
    }

    #[test]
    fn hysteria_yaml_preserves_byte_rates_without_requiring_both_directions() {
        let config: OutboundHysteria2 = serde_yaml::from_str(
            "name: test\nserver: 127.0.0.1\nport: 443\npassword: test\ndown: 1250000\n",
        ).expect("down-only Hysteria2 configuration");
        assert_eq!(config.up, None);
        assert_eq!(client_cc_rx_header(config.down), "1250000");
    }

    #[test]
    fn hysteria_auth_advertises_client_receive_limit() {
        assert_eq!(client_cc_rx_header(None), "0");
        assert_eq!(client_cc_rx_header(Some(12_000_000)), "12000000");
    }

    #[test]
    fn hysteria_brutal_rate_matches_peer_limits() {
        assert_eq!(select_brutal_bps(Some(10), CcRx::Auto), None);
        assert_eq!(select_brutal_bps(Some(10), CcRx::Fixed(8)), Some(8));
        assert_eq!(select_brutal_bps(Some(10), CcRx::Fixed(12)), Some(10));
        assert_eq!(select_brutal_bps(Some(10), CcRx::Fixed(0)), Some(10));
        assert_eq!(select_brutal_bps(None, CcRx::Fixed(8)), None);
        assert_eq!(select_brutal_bps(None, CcRx::Fixed(0)), None);
    }

    fn path(name: &str, index: u32, address: Ipv4Addr) -> NetworkPathId {
        NetworkPathId {
            interface: InterfaceId {
                name: name.to_owned(),
                index,
            },
            family: AddressFamily::Ipv4,
            source_address: Some(address.into()),
            network_generation: 7,
        }
    }

    #[test]
    fn hysteria_connection_reuse_requires_a_current_eligible_path() {
        let wifi = path("wifi0", 4, Ipv4Addr::new(192, 0, 2, 10));
        let ethernet = path("eth0", 5, Ipv4Addr::new(198, 51, 100, 10));
        let current = NetworkPoolContext {
            network_generation: Some(7),
            path_id: None,
            eligible_path_ids: Some([ethernet.clone()].into_iter().collect()),
            generation_only_local_route: false,
            direct_local_route_pooling_supported: false,
            reporter: None,
        };

        assert!(!pool_context_is_current(
            &current,
            &NetworkPoolContext {
                network_generation: Some(7),
                path_id: Some(wifi),
                ..Default::default()
            },
            false,
            false,
        ));
        assert!(pool_context_is_current(
            &current,
            &NetworkPoolContext {
                network_generation: Some(7),
                path_id: Some(ethernet.clone()),
                ..Default::default()
            },
            false,
            false,
        ));
        assert!(!pool_context_is_current(
            &current,
            &NetworkPoolContext {
                network_generation: Some(6),
                path_id: Some(ethernet),
                ..Default::default()
            },
            false,
            false,
        ));
    }

    #[test]
    fn s04bq_hysteria_unreported_path_must_not_bypass_observed_candidates() {
        let reported = path("actual0", 3, Ipv4Addr::new(192, 0, 2, 10));
        let current = NetworkPoolContext {
            network_generation: Some(7),
            path_id: None,
            eligible_path_ids: Some([reported.clone()].into_iter().collect()),
            generation_only_local_route: false,
            direct_local_route_pooling_supported: false,
            reporter: None,
        };
        let unreported = NetworkPoolContext {
            network_generation: Some(7),
            path_id: None,
            ..Default::default()
        };
        assert!(!pool_context_is_current(
            &current,
            &unreported,
            false,
            false
        ));
        // Older, non-path-aware connectors remain generation-only.
        let generation_only = NetworkPoolContext::for_generation(Some(7));
        assert!(pool_context_is_current(
            &generation_only,
            &unreported,
            false,
            false,
        ));
        assert!(pool_context_is_current(
            &current,
            &NetworkPoolContext {
                network_generation: Some(7),
                path_id: Some(reported),
                ..Default::default()
            },
            false,
            false,
        ));
    }

    #[derive(Debug)]
    struct ProbeConnector {
        reject_native: bool,
        native_called: AtomicBool,
    }

    #[async_trait::async_trait]
    impl RemoteConnector for ProbeConnector {
        async fn connect_stream(
            &self,
            _: ThreadSafeDNSResolver,
            _: &str,
            _: u16,
            _: Option<&crate::app::net::OutboundInterface>,
            #[cfg(target_os = "linux")] _: Option<u32>,
        ) -> io::Result<crate::proxy::AnyStream> {
            unreachable!("HY2 must use UDP")
        }

        async fn connect_datagram(
            &self,
            _: ThreadSafeDNSResolver,
            _: Option<SocketAddr>,
            _: SocksAddr,
            _: Option<&crate::app::net::OutboundInterface>,
            #[cfg(target_os = "linux")] _: Option<u32>,
        ) -> io::Result<crate::proxy::AnyOutboundDatagram> {
            Err(io::Error::other("same connector datagram"))
        }

        async fn connect_quinn_udp_socket_with_pool_context(
            &self,
            _: ThreadSafeDNSResolver,
            _: Option<SocketAddr>,
            _: SocksAddr,
            _: Option<&crate::app::net::OutboundInterface>,
            #[cfg(target_os = "linux")] _: Option<u32>,
            _: NetworkPoolContext,
        ) -> io::Result<Option<(Arc<dyn quinn::AsyncUdpSocket>, NetworkPoolContext)>>
        {
            self.native_called.store(true, Ordering::SeqCst);
            if self.reject_native {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "native denied",
                ))
            } else {
                Ok(None)
            }
        }
    }

    #[tokio::test]
    async fn native_udp_respects_connector_errors_and_salamander_framing() {
        crate::setup_default_crypto_provider();
        for (obfs, reject_native, expected) in [
            (false, false, "same connector datagram"),
            (false, true, "native denied"),
            (true, true, "same connector datagram"),
        ] {
            let mut handler: Handler = OutboundHysteria2 {
                name: "test".to_owned(),
                server: "127.0.0.1".to_owned(),
                port: 443,
                password: "test".to_owned(),
                ..Default::default()
            }
            .try_into()
            .unwrap();
            if obfs {
                handler.opts.obfs = Some(Obfs::Salamander(SalamanderObfs {
                    key: b"test".to_vec(),
                }));
            }
            let connector = ProbeConnector {
                reject_native,
                native_called: AtomicBool::new(false),
            };
            let error = handler
                .new_authed_connection_to(
                    &Session::default(),
                    Arc::new(crate::proxy::utils::test_utils::noop::NoopResolver),
                    &connector,
                    None,
                    tokio_util::sync::CancellationToken::new(),
                    "127.0.0.1:443".parse().unwrap(),
                )
                .await
                .err()
                .expect("probe stops before network I/O");
            assert_eq!(error.to_string(), expected);
            assert_eq!(connector.native_called.load(Ordering::SeqCst), !obfs);
        }
    }

    #[tokio::test]
    async fn port_hopping_rejects_an_unshareable_connector_before_pool_checkout() {
        use futures::FutureExt;
        crate::setup_default_crypto_provider();
        let mut handler: Handler = OutboundHysteria2 {
            name: "hopping".to_owned(),
            server: "127.0.0.1".to_owned(),
            port: 443,
            password: "test".to_owned(),
            ..Default::default()
        }
        .try_into()
        .unwrap();
        handler.opts.ports = Some(PortGenerator::new(443));
        handler
            .register_connector(
                Arc::new(crate::proxy::utils::DirectConnector::new()),
            )
            .await;
        let borrowed = ProbeConnector {
            reject_native: true,
            native_called: AtomicBool::new(false),
        };
        // Hold the pool lock so a regression cannot dial or borrow a connection.
        let _guard = handler.pool.lock().await;
        let result = handler
            .new_authed_connection_with_connector(
                &Session::default(),
                Arc::new(crate::proxy::utils::test_utils::noop::NoopResolver),
                &borrowed,
            )
            .now_or_never()
            .expect("connector mismatch must fail before pool checkout");
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn relay_reuse_requires_the_same_ordered_handlers_even_with_identical_names() {
        use crate::proxy::{
            AnyOutboundHandler,
            utils::{
                DirectConnector, ProxyConnector,
                test_utils::noop::NoopOutboundHandler,
            },
        };
        let new_hop = || -> AnyOutboundHandler {
            Arc::new(NoopOutboundHandler {
                name: "same".into(),
            })
        };
        let chain = |a, b| {
            ProxyConnector::new(
                b,
                Box::new(ProxyConnector::new(a, Box::new(DirectConnector::new()))),
            )
        };
        let (a, b) = (new_hop(), new_hop());
        let first = chain(a.clone(), b.clone());
        let path = RelayPath::capture(&first);
        assert!(path.matches(first.clone_for_port_hopping().unwrap().as_ref()));
        drop(first);
        assert!(path.matches(&chain(a.clone(), b.clone())));
        assert!(!path.matches(&chain(new_hop(), b.clone())));
        assert!(!path.matches(&chain(b.clone(), a.clone())));
        assert!(
            !path.matches(&ProxyConnector::new(b, Box::new(DirectConnector::new())))
        );
        assert!(!path.matches(&DirectConnector::new()));
        assert_eq!(Arc::strong_count(&a), 1);
    }

    #[tokio::test]
    async fn full_udp_queue_releases_session_map_and_stops_on_retirement() {
        let (incoming, mut receiver) = tokio::sync::mpsc::channel(1);
        incoming.try_send(UdpPacket::default()).unwrap();
        let sessions = Mutex::new(HashMap::from([(
            7,
            UdpSession {
                incoming,
                local_addr: SocksAddr::any_ipv4(),
                defragger: Default::default(),
            },
        )]));
        let packet = codec::HysUdpPacket {
            session_id: 7,
            pkt_id: 1,
            frag_id: 0,
            frag_count: 1,
            addr: SocksAddr::any_ipv4(),
            data: vec![42],
        };
        let closed = tokio_util::sync::CancellationToken::new();
        let delivery = deliver_datagram(&sessions, packet, closed.cancelled());
        tokio::pin!(delivery);
        assert!(futures::poll!(&mut delivery).is_pending());
        sessions
            .try_lock()
            .expect("session map must be free")
            .clear();
        closed.cancel();
        assert!(futures::poll!(&mut delivery).is_ready());
        assert!(receiver.try_recv().unwrap().data.is_empty());
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn relay_pool_misses_preserve_other_sessions_and_evict_in_usage_order() {
        use crate::proxy::utils::{
            DirectConnector, ProxyConnector, test_utils::noop::NoopOutboundHandler,
        };
        let direct = DirectConnector::new();
        let relay = || {
            ProxyConnector::new(
                Arc::new(NoopOutboundHandler {
                    name: "relay".into(),
                }),
                Box::new(DirectConnector::new()),
            )
        };
        let first = relay();
        let mut pool = RoutePool(Vec::new());
        assert_eq!(pool.insert(&direct, 0), None);
        assert_eq!(pool.insert(&first, 1), None);
        assert!(pool.take(&relay()).is_none());
        let direct_slot = pool.take(&direct).unwrap();
        assert_eq!(direct_slot.1, 0);
        pool.0.push(direct_slot);
        for i in 2..MAX_CACHED_ROUTES {
            assert_eq!(pool.insert(&relay(), i), None);
        }
        assert_eq!(pool.insert(&relay(), MAX_CACHED_ROUTES), Some(1));
        assert_eq!(pool.0.len(), MAX_CACHED_ROUTES);
        assert!(pool.take(&first).is_none());
        assert_eq!(pool.take(&direct).unwrap().1, 0);
    }

    #[test]
    fn direct_and_relay_cannot_share_hysteria_on_the_same_physical_path() {
        let physical = path("eth0", 5, Ipv4Addr::new(198, 51, 100, 10));
        let direct = NetworkPoolContext {
            network_generation: Some(physical.network_generation),
            path_id: Some(physical),
            direct_local_route_pooling_supported: true,
            ..Default::default()
        };
        let relay = NetworkPoolContext {
            direct_local_route_pooling_supported: false,
            ..direct.clone()
        };
        assert!(pool_context_is_current(&direct, &direct, false, true));
        assert!(pool_context_is_current(&relay, &relay, false, false));
        assert!(!pool_context_is_current(&direct, &relay, false, true));
        assert!(!pool_context_is_current(&relay, &direct, false, false));
    }

    #[test]
    fn hysteria_loopback_route_uses_generation_scoped_pooling() {
        let physical = path("eth0", 5, Ipv4Addr::new(198, 51, 100, 10));
        let current = NetworkPoolContext {
            network_generation: Some(7),
            path_id: None,
            eligible_path_ids: Some([physical].into_iter().collect()),
            generation_only_local_route: false,
            direct_local_route_pooling_supported: true,
            reporter: None,
        };
        let loopback = NetworkPoolContext {
            network_generation: Some(7),
            generation_only_local_route: true,
            direct_local_route_pooling_supported: true,
            ..Default::default()
        };

        assert!(pool_context_is_current(&current, &loopback, false, true));
        assert!(!pool_context_is_current(&current, &loopback, true, true));
        // A third-party connector may delegate to DirectConnector and return
        // its context, but its default trait capability remains fail-closed.
        assert!(!pool_context_is_current(&current, &loopback, false, false));
        assert!(!pool_context_is_current(
            &NetworkPoolContext {
                direct_local_route_pooling_supported: false,
                ..current.clone()
            },
            &loopback,
            false,
            true,
        ));
        assert!(!pool_context_is_current(
            &NetworkPoolContext {
                network_generation: Some(8),
                ..current.clone()
            },
            &loopback,
            false,
            true,
        ));
        assert!(!pool_context_is_current(
            &current,
            &NetworkPoolContext {
                generation_only_local_route: false,
                ..loopback
            },
            false,
            true,
        ));
    }

    #[tokio::test]
    async fn s04bq_hysteria_dial_epoch_and_cancellation_checked_before_publication()
    {
        use std::sync::atomic::AtomicU64;
        let epoch = Arc::new(AtomicU64::new(7));
        let epoch_on_wire = epoch.clone();
        let token = tokio_util::sync::CancellationToken::new();
        let (started, arrived) = tokio::sync::oneshot::channel();
        let (release, go) = tokio::sync::oneshot::channel::<()>();
        let dial = tokio::spawn(async move {
            started.send(()).unwrap();
            go.await.unwrap();
            NetworkPoolContext::for_generation(Some(
                epoch_on_wire.load(Ordering::SeqCst),
            ))
        });
        arrived.await.unwrap();
        // A dial was already in flight when the network generation changed.
        epoch.store(8, Ordering::SeqCst);
        release.send(()).unwrap();
        let connected = NetworkPoolContext::for_generation(Some(7));
        let latest = dial.await.unwrap();
        let err = ensure_hysteria_connection_current(
            &latest, &connected, &token, false, false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(
            ensure_hysteria_connection_current(
                &connected, &connected, &token, false, false,
            )
            .is_ok()
        );
        token.cancel();
        let err = ensure_hysteria_connection_current(
            &connected, &connected, &token, false, false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[tokio::test]
    async fn s04bq_repeated_inflight_cancellation_releases_pending_dials() {
        for _ in 0..32 {
            let cancellation = tokio_util::sync::CancellationToken::new();
            let dropped = Arc::new(AtomicBool::new(false));
            let witness = dropped.clone();
            let (entered, started) = tokio::sync::oneshot::channel::<()>();
            let dial = async move {
                struct Witness(Arc<AtomicBool>);
                impl Drop for Witness {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _witness = Witness(witness);
                let _ = entered.send(());
                std::future::pending::<io::Result<()>>().await
            };
            let cancel = cancellation.clone();
            let task =
                tokio::spawn(
                    async move { cancel_on_network_change(cancel, dial).await },
                );
            started.await.unwrap();
            cancellation.cancel();
            let err = tokio::time::timeout(std::time::Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
            assert!(dropped.load(Ordering::SeqCst));
        }
    }

    #[tokio::test]
    async fn network_reset_cancels_an_inflight_hysteria_dial() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let cancellation = tokio_util::sync::CancellationToken::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let dial_dropped = dropped.clone();
        let dial = async move {
            let _drop_flag = DropFlag(dial_dropped);
            std::future::pending::<io::Result<()>>().await
        };
        let task =
            tokio::spawn(cancel_on_network_change(cancellation.clone(), dial));
        tokio::task::yield_now().await;
        cancellation.cancel();

        let error = task.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(dropped.load(Ordering::SeqCst));
    }
}
