//! Hysteria2 inbound listener — QUIC/HTTP3-based proxy server.
//!
//! ## Protocol overview
//!
//! 1. Clients connect via QUIC with TLS ALPN "h3".
//! 2. Client authenticates via an HTTP/3 POST to `https://hysteria/auth` with
//!    the `Hysteria-Auth` header.  Server replies 233 on success, 401 on
//!    failure.
//! 3. After auth the client opens raw QUIC bidirectional streams for TCP
//!    proxying (Hysteria2 frame format) and sends QUIC datagrams for UDP
//!    proxying.

use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use futures::{SinkExt, StreamExt, TryFutureExt, stream::FuturesUnordered};
use h3_quinn::Connection as H3QuinnConnection;
use quinn::{Connection, Endpoint, ServerConfig};
use quinn_proto::crypto::rustls::QuicServerConfig;
use tokio::{
    sync::mpsc,
    time::{Instant, Sleep},
};
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, trace, warn};

use crate::{
    app::dispatcher::Dispatcher,
    common::{errors::ProxyError, tls::resolve_server_cert_and_key},
    config::internal::listener::{CommonInboundOpts, InboundUser},
    proxy::{
        datagram::{PacketDatagram, PacketIo, UdpPacket, sink_closed},
        hysteria2::codec::{Hy2TcpReqCodec, Hy2TcpResp, Hy2TcpRespEncoder},
        inbound::{
            AllowLanState, InboundHandlerTrait, InboundReady, report_listener_ready,
        },
        transport::handshake_deadline,
    },
    session::{Network, Session, SocksAddr, Type},
};

use super::codec::{Defragger, Fragments, HysUdpPacket, padding};

/// The `h3` server connection type over a Quinn transport. Held for the
/// lifetime of a QUIC connection so its `Drop` (which closes the connection)
/// does not fire until we are done proxying.
type H3ServerConnection = h3::server::Connection<H3QuinnConnection, Bytes>;

/// Build a QUIC `ServerConfig` (TLS + h3 ALPN) from optional PEM cert/key.
///
/// When both are `None`, an ephemeral self-signed certificate is used.
pub(super) fn build_quic_server_config(
    certificate: Option<&str>,
    private_key: Option<&str>,
) -> std::io::Result<ServerConfig> {
    let (certs, key) =
        resolve_server_cert_and_key(certificate, private_key, "hysteria2")?;

    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server_config: QuicServerConfig = tls_config
        .try_into()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_server_config));
    // Allow datagrams for UDP proxying
    if let Some(t) = Arc::get_mut(&mut server_config.transport) {
        t.max_idle_timeout(Some(
            std::time::Duration::from_secs(300).try_into().unwrap(),
        ));
        t.datagram_receive_buffer_size(Some(16 * 1024 * 1024));
        t.datagram_send_buffer_size(16 * 1024 * 1024);
    }
    Ok(server_config)
}

/// Build a map from plaintext password → user name.
/// When `users` is empty, a single-user entry with `password` is inserted
/// under the key `password` itself (matching via direct equality).
pub fn build_user_map(
    users: &[InboundUser],
    fallback_password: &str,
) -> Arc<HashMap<String, String>> {
    let mut map = HashMap::new();
    if users.is_empty() {
        map.insert(
            fallback_password.to_owned(),
            String::new(), // no named user
        );
    } else {
        for u in users {
            map.insert(u.password.clone(), u.name.clone());
        }
    }
    Arc::new(map)
}

pub(crate) struct Hysteria2Inbound {
    addr: SocketAddr,
    allow_lan: AllowLanState,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<u32>,
    server_config: ServerConfig,
    user_map: Arc<HashMap<String, String>>,
}

impl Hysteria2Inbound {
    pub(crate) fn new(
        opts: &CommonInboundOpts,
        password: &str,
        users: &[InboundUser],
        certificate: Option<&str>,
        private_key: Option<&str>,
        allow_lan: AllowLanState,
        dispatcher: Arc<Dispatcher>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            addr: (opts.listen.0, opts.port).into(),
            allow_lan,
            dispatcher,
            fw_mark: opts.fw_mark,
            server_config: build_quic_server_config(certificate, private_key)?,
            user_map: build_user_map(users, password),
        })
    }
}

#[async_trait::async_trait]
impl InboundHandlerTrait for Hysteria2Inbound {
    fn handle_tcp(&self) -> bool {
        false
    }
    fn handle_udp(&self) -> bool {
        true
    }

    async fn listen_tcp(&self, ready: InboundReady) -> std::io::Result<()> {
        report_listener_ready(ready, Err(std::io::ErrorKind::Unsupported.into()))
    }

    async fn listen_udp(&self, ready: InboundReady) -> std::io::Result<()> {
        let endpoint = CloseOnDrop(report_listener_ready(
            ready,
            Endpoint::server(self.server_config.clone(), self.addr),
        )?);
        let local = endpoint.0.local_addr()?;
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                incoming = endpoint.0.accept() => {
                    let Some(incoming) = incoming else { return Ok(()) };
                    let peer = incoming.remote_address();
                    let src_addr = SocketAddr::new(peer.ip().to_canonical(), peer.port());
                    let local_addr = SocketAddr::new(incoming.local_ip().unwrap_or(local.ip()), local.port());
                    if !self.allow_lan.permits_datagram(src_addr, local_addr) {
                        incoming.refuse();
                        continue;
                    }
                    let dispatcher = self.dispatcher.clone();
                    let user_map = self.user_map.clone();
                    let fw_mark = self.fw_mark;
                    clients.spawn(async move {
                        match handshake_deadline(async { incoming.await.map_err(std::io::Error::other) }).await {
                            Ok(conn) => handle_connection(conn, src_addr, dispatcher, fw_mark, user_map).await,
                            Err(error) => debug!(%src_addr, %error, "hysteria2 inbound handshake failed"),
                        }
                    });
                }
                Some(result) = clients.join_next() => {
                    if let Err(error) = result {
                        warn!(%error, "hysteria2 inbound client task failed");
                    }
                }
            }
        }
    }
}
struct CloseOnDrop(Endpoint);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"listener closed");
    }
}

/// Handle a single QUIC connection: authenticate, then relay TCP streams and
/// UDP datagrams until the connection closes.
async fn handle_connection(
    conn: Connection,
    src_addr: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<u32>,
    user_map: Arc<HashMap<String, String>>,
) {
    let auth = authenticate(&conn, &user_map).map_err(std::io::Error::other);
    let (inbound_user, _h3_conn) = match handshake_deadline(auth).await {
        Ok(u) => u,
        Err(e) => {
            debug!("hysteria2 inbound auth failed from {src_addr}: {e}");
            conn.close(0u32.into(), b"auth failed");
            return;
        }
    };
    // `_h3_conn` is intentionally kept in scope: dropping it closes the QUIC
    // connection (h3's `Drop` impl), which would kill the proxy streams below.

    debug!(
        "hysteria2 inbound {src_addr}: authenticated, user={:?}",
        inbound_user
    );

    let mut tasks = tokio::task::JoinSet::new();
    {
        let conn_clone = conn.clone();
        let dispatcher_clone = dispatcher.clone();
        let src_addr_clone = src_addr;
        let inbound_user_clone = inbound_user.clone();
        tasks.spawn(async move {
            handle_udp_datagrams(
                conn_clone,
                src_addr_clone,
                dispatcher_clone,
                fw_mark,
                inbound_user_clone,
            )
            .await;
        });
    }

    // Accept bidirectional QUIC streams for TCP proxying
    loop {
        let bi = tokio::select! {
            bi = conn.accept_bi() => bi,
            Some(result) = tasks.join_next() => {
                if let Err(error) = result { warn!(%error, "hysteria2 inbound stream task failed"); }
                continue;
            }
        };
        match bi {
            Ok((send, recv)) => {
                let dispatcher = dispatcher.clone();
                let inbound_user = inbound_user.clone();
                let conn = conn.clone();
                tasks.spawn(async move {
                    let stream = handle_tcp_stream(
                        send,
                        recv,
                        src_addr,
                        dispatcher,
                        fw_mark,
                        inbound_user,
                    );
                    // The stream keeps the socket open, also while it dials.
                    tokio::select! {
                        () = stream => {}
                        _ = conn.closed() => {}
                    }
                });
            }
            Err(e) => {
                debug!("hysteria2 inbound {src_addr}: connection closed: {e}");
                break;
            }
        }
    }
}

/// Perform HTTP/3 authentication on the first request of the connection.
///
/// Returns the authenticated user name (may be `None` for unnamed users) plus
/// the live `h3` server connection. The caller MUST keep that connection alive
/// for the duration of the QUIC connection: `h3::server::Connection`'s `Drop`
/// closes the underlying QUIC connection, which would otherwise tear down every
/// subsequent proxy stream/datagram immediately after auth.
pub(super) async fn authenticate(
    conn: &Connection,
    user_map: &HashMap<String, String>,
) -> std::io::Result<(Option<String>, H3ServerConnection)> {
    use h3::server::RequestResolver;
    use std::io::Error;

    let h3_conn = H3QuinnConnection::new(conn.clone());
    let mut h3_server = h3::server::builder()
        .build::<_, Bytes>(h3_conn)
        .await
        .map_err(Error::other)?;

    let resolver: RequestResolver<_, _> = h3_server
        .accept()
        .await
        .map_err(Error::other)?
        .ok_or_else(|| {
            ProxyError::Protocol("no hysteria2 auth request received".into())
        })?;

    let (req, mut stream) =
        resolver.resolve_request().await.map_err(Error::other)?;
    let response = |builder: http::response::Builder| {
        builder
            .body(())
            .map_err(|e| Error::new(std::io::ErrorKind::InvalidInput, e))
    };

    // The Hysteria2 auth handshake is `POST https://hysteria/auth`. Reject
    // anything else with a 404 so unrelated requests aren't treated as auth.
    if req.method() != http::Method::POST || req.uri().path() != "/auth" {
        let resp = response(http::Response::builder().status(404))?;
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
        return Err(ProxyError::Protocol(format!(
            "unexpected hysteria2 auth request: {} {}",
            req.method(),
            req.uri().path()
        ))
        .into());
    }

    // `http::HeaderMap::get` is case-insensitive, so a single lookup covers any
    // header casing the client uses.
    let provided_password = req
        .headers()
        .get("hysteria-auth")
        .and_then(|v| v.to_str().ok());

    // An empty/missing auth header must never authenticate, even if the server
    // was configured with an empty password — otherwise the listener is an
    // open relay.
    let matched = provided_password
        .filter(|p| !p.is_empty())
        .and_then(|p| user_map.get(p));

    if let Some(user_name) = matched {
        // Send 233 success response
        let resp = response(
            http::Response::builder()
                .status(233)
                .header("Hysteria-CC-RX", "auto")
                .header("Hysteria-UDP", "true")
                .header(
                    "Hysteria-Padding",
                    String::from_utf8_lossy(&padding(64..=512)).into_owned(),
                ),
        )?;
        stream.send_response(resp).await.map_err(Error::other)?;
        let _ = stream.finish().await;
        let name = if user_name.is_empty() {
            None
        } else {
            Some(user_name.clone())
        };
        Ok((name, h3_server))
    } else {
        // Send 401 failure response
        let resp = response(http::Response::builder().status(401).header(
            "Hysteria-Padding",
            String::from_utf8_lossy(&padding(64..=512)).into_owned(),
        ))?;
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
        Err(ProxyError::AuthenticationFailed("invalid password".into()).into())
    }
}

/// Handle a single bidirectional QUIC stream as a TCP proxy session.
async fn handle_tcp_stream(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    src_addr: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<u32>,
    inbound_user: Option<String>,
) {
    // Parse the Hysteria2 TCP request from the client
    let mut framed_recv = FramedRead::new(recv, Hy2TcpReqCodec);
    let req = match framed_recv.next().await {
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            debug!("hysteria2 inbound {src_addr}: failed to read TCP request: {e}");
            return;
        }
        None => {
            debug!("hysteria2 inbound {src_addr}: stream closed before request");
            return;
        }
    };

    let dest = req.addr;

    // Send success response to client
    let mut framed_send = FramedWrite::new(send, Hy2TcpRespEncoder);
    if let Err(e) = framed_send.send(Hy2TcpResp::ok()).await {
        debug!("hysteria2 inbound {src_addr}: failed to send TCP response: {e}");
        return;
    }

    debug!(
        "hysteria2 inbound TCP: src={src_addr} dest={dest} user={inbound_user:?}"
    );

    // Recombine send + recv into a stream for the dispatcher. `into_parts`
    // (not `into_inner`) preserves any payload bytes the client pipelined into
    // the same read as the request frame; `into_inner` would discard them and
    // corrupt the first bytes of the proxied connection.
    let parts = framed_recv.into_parts();
    let stream = Box::new(tokio::io::join(
        tokio::io::AsyncReadExt::chain(
            std::io::Cursor::new(parts.read_buf),
            parts.io,
        ),
        framed_send.into_inner(),
    ));

    let sess = Session {
        network: Network::Tcp,
        typ: Type::Hysteria2,
        source: src_addr,
        so_mark: fw_mark,
        destination: dest,
        inbound_user,
        ..Default::default()
    };

    dispatcher.dispatch_stream(sess, stream).await;
}

/// A UDP session without a packet in either direction for this long ends. The
/// protocol has no message for it.
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The packets from the client for one UDP session, until it is idle.
struct UdpSessionInput {
    rx: mpsc::Receiver<HysUdpPacket>,
    last_active: Instant,
    idle: Pin<Box<Sleep>>,
}

impl UdpSessionInput {
    fn new(rx: mpsc::Receiver<HysUdpPacket>) -> Self {
        Self {
            rx,
            last_active: Instant::now(),
            idle: Box::pin(tokio::time::sleep(UDP_IDLE_TIMEOUT)),
        }
    }

    /// A reply keeps the session open. Fails once it has ended, because a new
    /// session may already use the id.
    fn on_reply(&mut self) -> std::io::Result<()> {
        if self.rx.is_closed() {
            return Err(sink_closed(
                std::io::ErrorKind::BrokenPipe,
                "the udp session has ended",
            ));
        }
        self.last_active = Instant::now();
        Ok(())
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<HysUdpPacket>> {
        if let Poll::Ready(pkt) = self.rx.poll_recv(cx) {
            self.last_active = Instant::now();
            return Poll::Ready(pkt);
        }
        // The timer moves only when it fires, not with every packet.
        while self.idle.as_mut().poll(cx).is_ready() {
            let end = self.last_active + UDP_IDLE_TIMEOUT;
            if end <= Instant::now() {
                // The id can start anew at once.
                self.rx.close();
                return Poll::Ready(None);
            }
            self.idle.as_mut().reset(end);
        }
        Poll::Pending
    }
}

/// One UDP session of a connection.
#[derive(Default)]
struct UdpSession {
    defragger: Defragger,
    /// Feeds the dispatched session; `None` until its first whole packet.
    tx: Option<mpsc::Sender<HysUdpPacket>>,
}

impl UdpSession {
    fn is_closed(&self) -> bool {
        self.tx.as_ref().is_some_and(mpsc::Sender::is_closed)
    }
}

/// The UDP sessions of a connection. Dropping it ends them all.
struct UdpSessions {
    by_id: HashMap<u32, UdpSession>,
    next_sweep: Instant,
}

impl UdpSessions {
    fn new() -> Self {
        Self {
            by_id: HashMap::new(),
            next_sweep: Instant::now() + UDP_IDLE_TIMEOUT,
        }
    }

    /// Removes the sessions that ended, and those still without a whole packet.
    fn sweep_if_due(&mut self) {
        let now = Instant::now();
        if now >= self.next_sweep {
            self.next_sweep = now + UDP_IDLE_TIMEOUT;
            self.by_id
                .retain(|_, session| session.tx.is_some() && !session.is_closed());
        }
    }

    /// Passes `pkt` to its session. When the packet starts one, returns its
    /// destination and input for the caller to dispatch.
    fn feed(&mut self, pkt: HysUdpPacket) -> Option<(SocksAddr, UdpSessionInput)> {
        self.sweep_if_due();
        let id = pkt.session_id;
        let session = self.by_id.entry(id).or_default();
        if session.is_closed() {
            *session = UdpSession::default();
        }
        let pkt = session.defragger.feed(pkt)?;
        if let Some(tx) = &session.tx {
            // Never waits: one stalled destination must not hold up the other
            // sessions of this connection.
            if let Err(e) = tx.try_send(pkt) {
                trace!(
                    "hysteria2 inbound: dropping packet of udp session {id}: {e}"
                );
            }
            return None;
        }
        let dest = pkt.addr.clone();
        let (tx, rx) = mpsc::channel(64);
        let _ = tx.try_send(pkt);
        session.tx = Some(tx);
        Some((dest, UdpSessionInput::new(rx)))
    }
}

/// Handle incoming QUIC datagrams as UDP proxy sessions.
async fn handle_udp_datagrams(
    conn: Connection,
    src_addr: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<u32>,
    inbound_user: Option<String>,
) {
    let mut sessions = UdpSessions::new();
    let mut relays = FuturesUnordered::new();
    loop {
        let data = match tokio::select! {
            res = conn.read_datagram() => res,
            Some(()) = relays.next() => continue,
        } {
            Ok(d) => d,
            Err(e) => {
                debug!("hysteria2 inbound {src_addr}: datagram read error: {e}");
                break;
            }
        };

        let mut buf = BytesMut::from(data.as_ref());
        let pkt = match HysUdpPacket::decode(&mut buf) {
            Ok(p) => p,
            Err(e) => {
                debug!(
                    "hysteria2 inbound {src_addr}: failed to decode UDP datagram: \
                     {e}"
                );
                continue;
            }
        };

        let session_id = pkt.session_id;

        let Some((dest, input)) = sessions.feed(pkt) else {
            continue;
        };

        let io = Hysteria2InboundIo {
            input,
            conn: conn.clone(),
            session_id,
            src_addr,
            inbound_user: inbound_user.clone(),
        };

        let sess = Session {
            network: Network::Udp,
            typ: Type::Hysteria2,
            source: src_addr,
            so_mark: fw_mark,
            destination: dest,
            inbound_user: inbound_user.clone(),
            ..Default::default()
        };

        let mut close = dispatcher
            .dispatch_datagram(sess, Box::new(PacketDatagram::new(io)))
            .await;
        relays.push(async move {
            close.closed().await;
        });
    }
}

/// UDP session with a Hysteria2 client.
struct Hysteria2InboundIo {
    input: UdpSessionInput,
    conn: Connection,
    session_id: u32,
    /// Remote address of the QUIC client (source of all packets in this
    /// session).
    src_addr: SocketAddr,
    /// Authenticated user name for this session (if any).
    inbound_user: Option<String>,
}

impl std::fmt::Debug for Hysteria2InboundIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2InboundIo")
            .field("session_id", &self.session_id)
            .field("src_addr", &self.src_addr)
            .finish_non_exhaustive()
    }
}

impl PacketIo for Hysteria2InboundIo {
    type Outgoing = UdpPacket;

    fn prepare(&mut self, pkt: UdpPacket) -> std::io::Result<UdpPacket> {
        Ok(pkt)
    }

    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        pkt: &mut UdpPacket,
    ) -> Poll<std::io::Result<()>> {
        self.input.on_reply()?;
        let max_size = self.conn.max_datagram_size().unwrap_or(1200);
        // The client matches replies by the address they come from.
        let frags = Fragments::new(
            self.session_id,
            rand::random(),
            pkt.src_addr.clone(),
            max_size,
            std::mem::take(&mut pkt.data),
        );
        for frag in frags {
            self.conn
                .send_datagram(frag)
                .map_err(std::io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<UdpPacket>> {
        let pkt = ready!(self.input.poll_recv(cx))
            .ok_or(std::io::ErrorKind::UnexpectedEof)?;
        Poll::Ready(Ok(UdpPacket {
            data: pkt.data,
            src_addr: SocksAddr::Ip(self.src_addr),
            dst_addr: pkt.addr,
            inbound_user: self.inbound_user.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::datagram::is_sink_closed;

    fn packet(session_id: u32, data: &'static [u8]) -> HysUdpPacket {
        HysUdpPacket {
            session_id,
            pkt_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr: SocksAddr::any_ipv4(),
            data: data.into(),
        }
    }

    fn start(
        sessions: &mut UdpSessions,
        pkt: HysUdpPacket,
    ) -> anyhow::Result<UdpSessionInput> {
        let (_, input) = sessions
            .feed(pkt)
            .ok_or_else(|| anyhow::anyhow!("not a new session"))?;
        Ok(input)
    }

    async fn recv(input: &mut UdpSessionInput) -> Option<Vec<u8>> {
        let pkt = std::future::poll_fn(|cx| input.poll_recv(cx)).await;
        pkt.map(|pkt| pkt.data)
    }

    #[tokio::test]
    async fn udp_sessions_end_with_the_connection() -> anyhow::Result<()> {
        let mut sessions = UdpSessions::new();
        let mut input = start(&mut sessions, packet(1, b"a"))?;
        assert!(sessions.feed(packet(1, b"b")).is_none());
        drop(sessions);
        assert_eq!(recv(&mut input).await.as_deref(), Some(&b"a"[..]));
        assert_eq!(recv(&mut input).await.as_deref(), Some(&b"b"[..]));
        assert_eq!(recv(&mut input).await, None);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn idle_udp_session_ends_and_its_id_can_be_reused() -> anyhow::Result<()> {
        let mut sessions = UdpSessions::new();
        let mut old = start(&mut sessions, packet(1, b"old"))?;
        assert!(recv(&mut old).await.is_some());

        // Replies keep it open too.
        let half = UDP_IDLE_TIMEOUT / 2;
        for _ in 0..4 {
            assert!(tokio::time::timeout(half, recv(&mut old)).await.is_err());
            old.on_reply()?;
        }
        let idle = Instant::now();
        assert_eq!(recv(&mut old).await, None);
        assert!(idle.elapsed() >= UDP_IDLE_TIMEOUT);

        let mut new = start(&mut sessions, packet(1, b"new"))?;
        assert_eq!(recv(&mut new).await.as_deref(), Some(&b"new"[..]));
        assert!(old.on_reply().is_err_and(|e| is_sink_closed(&e)));
        new.on_reply()?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn ended_and_incomplete_udp_sessions_are_swept() -> anyhow::Result<()> {
        let mut sessions = UdpSessions::new();
        let _open = start(&mut sessions, packet(1, b"a"))?;
        drop(start(&mut sessions, packet(2, b"a"))?);
        let fragment = HysUdpPacket {
            frag_count: 2,
            ..packet(3, b"a")
        };
        assert!(sessions.feed(fragment).is_none());

        tokio::time::advance(UDP_IDLE_TIMEOUT).await;
        assert!(sessions.feed(packet(1, b"b")).is_none());
        assert_eq!(sessions.by_id.keys().collect::<Vec<_>>(), [&1]);
        Ok(())
    }
}
