//! Native Tsubasa Streams. DNS, socket policy and dispatch stay in Chimera.
use std::{
    borrow::Cow,
    fmt, io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use tokio::{sync::OnceCell, time::timeout};
use tsubasa_wire::{
    profiles::Proxy,
    transport::{Client, ClientConfig, Datagram},
};
use zeroize::Zeroizing;

use super::{
    BoxedChainedDatagram, BoxedChainedStream, DialWithConnector, OutboundHandler,
    OutboundType, PlainProxyAPIResponse, ProxyInfo,
    datagram::{PacketDatagram, PacketIo, UdpPacket},
    utils::{DialCache, new_protected_udp_socket},
};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    session::{Session, SocksAddr},
};

type Pool = DialCache<Client, Arc<io::Error>>;

pub(crate) struct Handler {
    profile: Proxy,
    config: ClientConfig,
    key: OnceCell<Zeroizing<[u8; 32]>>,
    pool: ArcSwap<Pool>,
}

impl fmt::Debug for Handler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tsubasa")
            .field("name", &self.name())
            .finish()
    }
}

impl Handler {
    pub(crate) fn new(profile: Proxy) -> Result<Self, crate::Error> {
        let config = profile
            .validate()
            .map_err(|e| crate::Error::InvalidConfig(e.to_string()))?;
        Ok(Self {
            profile,
            config,
            key: OnceCell::new(),
            pool: ArcSwap::from_pointee(Pool::default()),
        })
    }

    async fn dial(
        &self,
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
    ) -> io::Result<Client> {
        let host = &self.profile.server;
        let ip = match host.parse() {
            Ok(ip) => ip,
            Err(_) => resolver
                .resolve(host, false)
                .await
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("Tsubasa server did not resolve"))?,
        };
        let server = SocketAddr::new(ip, self.profile.port);
        let key = self.key.get_or_try_init(|| self.profile.key()).await?;
        let mut sockets = Vec::with_capacity(self.config.paths);
        for _ in 0..self.config.paths {
            let socket = new_protected_udp_socket(
                None,
                sess.iface.as_ref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
                Some(server),
                resolver.ipv6(),
            )
            .await?;
            sockets.push(socket.into_std()?);
        }
        Client::connect_on(server, key.clone(), self.config, sockets).await
    }

    async fn client(
        &self,
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
    ) -> io::Result<Client> {
        let pool = self.pool.load_full();
        let client = pool
            .get_or_dial(
                sess.iface.as_ref(),
                sess.so_mark,
                |client| !client.is_closed(),
                |client| client.close(),
                || async {
                    timeout(Duration::from_secs(10), self.dial(sess, resolver))
                        .await
                        .map_err(io::Error::from)?
                        .map_err(Arc::new)
                },
            )
            .await
            .map_err(|err| io::Error::new(err.kind(), err))?;
        // A dial may complete after the interface or routing mark changed.
        if !Arc::ptr_eq(&pool, &self.pool.load()) {
            client.close();
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "network changed",
            ));
        }
        Ok(client)
    }
}

impl DialWithConnector for Handler {
    fn fixed_endpoint(&self) -> Option<(Cow<'_, str>, u16)> {
        Some((Cow::Borrowed(&self.profile.server), self.profile.port))
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.profile.name
    }
    fn server_name(&self) -> Option<&str> {
        Some(&self.profile.server)
    }
    fn proto(&self) -> OutboundType {
        OutboundType::Tsubasa
    }
    fn single_udp_destination(&self) -> bool {
        true
    }
    async fn support_udp(&self) -> bool {
        self.profile.udp
    }
    async fn reset_connection_pool(&self) -> io::Result<u32> {
        let old = self.pool.swap(Arc::new(Pool::default()));
        let mut count = 0;
        for client in old.drain() {
            if !client.is_closed() {
                client.close();
                count += 1;
            }
        }
        Ok(count)
    }
    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let client = self.client(sess, &resolver).await?;
        let stream = client.open_tcp(&sess.destination.to_string())?;
        Ok(super::chained_stream(Box::new(stream), self.name(), None).await)
    }
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        if !self.profile.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Tsubasa UDP disabled",
            ));
        }
        let client = self.client(sess, &resolver).await?;
        let io = PacketDatagram::new(Flow {
            flow: client.open_udp(&sess.destination.to_string())?,
            target: sess.destination.clone(),
            local: SocksAddr::Ip(sess.source),
        });
        Ok(super::chained_datagram(Box::new(io), self.name(), None).await)
    }
    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self)
    }
}

impl PlainProxyAPIResponse for Handler {
    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            server: Some(self.profile.server.clone()),
            port: Some(self.profile.port),
            password: Some(true),
            ..Default::default()
        }
    }
}

struct Flow {
    flow: Datagram,
    target: SocksAddr,
    local: SocksAddr,
}

impl PacketIo for Flow {
    type Outgoing = Vec<u8>;

    fn prepare(&mut self, pkt: UdpPacket) -> io::Result<Vec<u8>> {
        if pkt.dst_addr != self.target {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Tsubasa UDP target changed",
            ));
        }
        Ok(pkt.data)
    }

    fn poll_send(
        &mut self,
        _: &mut Context<'_>,
        buf: &mut Vec<u8>,
    ) -> Poll<io::Result<()>> {
        // UDP may lose an oversized packet. Keep the association usable.
        Poll::Ready(self.flow.send_if_fits(buf).map(|_| ()))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
        self.flow.poll_recv(cx).map(|r| {
            r.map(|data| UdpPacket::new(data, self.target.clone(), self.local.clone()))
             // A Streams reset ends this flow, unlike an isolated UDP ICMP error.
             .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
        })
    }
}

#[cfg(test)]
mod tests;
