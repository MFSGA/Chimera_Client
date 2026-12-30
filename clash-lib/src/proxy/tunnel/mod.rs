use crate::{
    app::dispatcher::Dispatcher,
    common::errors::ProxyError,
    session::{Network, Session, SocksAddr, Type},
};
use async_trait::async_trait;
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::ReadBuf,
    net::{TcpListener, UdpSocket},
    task::JoinSet,
};

use super::{
    datagram::{PacketDatagram, PacketIo, UdpPacket, check_sent},
    inbound::{
        AllowLanState, InboundHandlerTrait, InboundReady, report_listener_ready,
    },
};

pub(crate) struct TunnelInbound {
    pub listen: SocketAddr,
    pub dispatcher: Arc<Dispatcher>,
    pub allow_lan: AllowLanState,
    pub network: Vec<String>,
    pub target: SocksAddr,
    pub fw_mark: Option<u32>,
    pub proxy: Option<String>,
}

#[async_trait]
impl InboundHandlerTrait for TunnelInbound {
    fn handle_tcp(&self) -> bool {
        self.network.iter().any(|n| n.eq_ignore_ascii_case("tcp"))
    }

    fn handle_udp(&self) -> bool {
        self.network.iter().any(|n| n.eq_ignore_ascii_case("udp"))
    }

    async fn listen_tcp(&self, ready: InboundReady) -> io::Result<()> {
        let listener =
            report_listener_ready(ready, TcpListener::bind(self.listen).await)?;
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let (socket, src_addr) = result?;
                    if !self.allow_lan.permits(src_addr, socket.local_addr()?) {
                        continue;
                    }
                    let dispatcher = self.dispatcher.clone();
                    let sess = Session {
                        network: Network::Tcp,
                        typ: Type::Tunnel,
                        source: src_addr,
                        destination: self.target.clone(),
                        so_mark: self.fw_mark,
                        ..Default::default()
                    };
                    let proxy = self.proxy.clone();
                    clients.spawn(async move {
                        dispatcher.dispatch_stream_to(sess, Box::new(socket), proxy.as_deref()).await;
                    });
                }
                Some(result) = clients.join_next() => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "tunnel client task failed");
                    }
                }
            }
        }
    }

    async fn listen_udp(&self, ready: InboundReady) -> io::Result<()> {
        let socket =
            report_listener_ready(ready, UdpSocket::bind(self.listen).await)?;
        let sess = Session {
            network: Network::Udp,
            typ: Type::Tunnel,
            destination: self.target.clone(),
            so_mark: self.fw_mark,
            ..Default::default()
        };
        let inbound = PacketDatagram::new(TunnelUdpIo::new(
            socket,
            self.target.clone(),
            self.allow_lan.clone(),
        ));
        let mut close = self
            .dispatcher
            .dispatch_datagram_to(sess, Box::new(inbound), self.proxy.clone())
            .await;
        close.closed().await;
        Ok(())
    }
}

#[derive(Debug)]
struct TunnelUdpIo {
    socket: UdpSocket,
    allow_lan: AllowLanState,
    dst_addr: SocksAddr,
    read_buf: Vec<u8>,
}

impl TunnelUdpIo {
    fn new(
        socket: UdpSocket,
        dst_addr: SocksAddr,
        allow_lan: AllowLanState,
    ) -> Self {
        Self {
            socket,
            allow_lan,
            dst_addr,
            read_buf: vec![0u8; 65535],
        }
    }
}

impl PacketIo for TunnelUdpIo {
    type Outgoing = (Vec<u8>, SocketAddr);

    fn prepare(&mut self, pkt: UdpPacket) -> io::Result<Self::Outgoing> {
        match pkt.dst_addr {
            SocksAddr::Ip(dst) => Ok((pkt.data, dst)),
            SocksAddr::Domain(..) => Err(ProxyError::Protocol(
                "tunnel reply destination must be an IP address".into(),
            )
            .into()),
        }
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        (data, dst): &mut Self::Outgoing,
    ) -> Poll<io::Result<()>> {
        let n = ready!(self.socket.poll_send_to(cx, data, *dst))?;
        Poll::Ready(check_sent(n, data.len()))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
        let local = self.socket.local_addr()?;
        loop {
            let mut buf = ReadBuf::new(&mut self.read_buf);
            let src = ready!(self.socket.poll_recv_from(cx, &mut buf))?;
            if self.allow_lan.permits_datagram(src, local) {
                return Poll::Ready(Ok(UdpPacket {
                    data: buf.filled().to_vec(),
                    src_addr: src.into(),
                    dst_addr: self.dst_addr.clone(),
                    inbound_user: None,
                }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use std::time::Duration;

    #[tokio::test]
    async fn rejected_reply_does_not_block_later_replies() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let target: SocksAddr = "1.2.3.4:53".parse::<SocketAddr>().unwrap().into();
        let mut session = PacketDatagram::new(TunnelUdpIo::new(
            listener,
            target.clone(),
            AllowLanState::new(false),
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        client.send_to(b"req", listen_addr).await.unwrap();
        let req = tokio::time::timeout(Duration::from_secs(2), session.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req.data, b"req");
        assert_eq!(req.src_addr, SocksAddr::Ip(client_addr));
        assert_eq!(req.dst_addr, target);

        let bad = UdpPacket::new(
            b"bad".to_vec(),
            target.clone(),
            SocksAddr::Domain("example.com".into(), 53),
        );
        assert!(session.send(bad).await.is_err());
        let good = UdpPacket::new(b"resp".to_vec(), target, client_addr.into());
        session.send(good).await.unwrap();

        let mut buf = [0u8; 16];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buf[..n], b"resp");
    }
}
