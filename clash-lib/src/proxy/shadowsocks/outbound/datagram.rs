// UDP transport and send-state handling adapted from clash-rs 624b4265,
// clash-lib/src/proxy/shadowsocks/outbound/datagram.rs (Apache-2.0).
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
};

use futures::{Sink, SinkExt, Stream, StreamExt, ready};
use shadowsocks::{
    ProxySocket,
    relay::udprelay::{
        DatagramReceive, DatagramSend, options::UdpSocketControlData,
    },
};
use tokio::io::ReadBuf;
use tracing::{debug, instrument};

use crate::{
    proxy::{AnyOutboundDatagram, datagram::UdpPacket},
    session::SocksAddr,
};

/// OutboundDatagram wrapper for shadowsocks socket, that takes ShadowsocksUdpIo
/// as underlying I/O
pub struct OutboundDatagramShadowsocks<S> {
    inner: ProxySocket<S>,
    /// The SS server addr
    remote_addr: SocketAddr,

    // for Sink
    exhausted: bool,
    pkt: Option<UdpPacket>,

    // for Stream
    buf: Vec<u8>,

    ss_control: UdpSocketControlData,
}

impl<S> OutboundDatagramShadowsocks<S> {
    pub fn new(inner: ProxySocket<S>, remote_addr: SocketAddr) -> Self {
        let mut ss_control = UdpSocketControlData::default();
        ss_control.client_session_id = rand::random::<u64>();

        Self {
            inner,
            exhausted: false,
            pkt: None,
            remote_addr,
            buf: vec![0u8; 65535],

            ss_control,
        }
    }
}

impl<S> Sink<UdpPacket> for OutboundDatagramShadowsocks<S>
where
    S: DatagramSend + Unpin,
{
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        if this.exhausted {
            return Err(packet_id_closed());
        }
        this.pkt = Some(item);
        Ok(())
    }

    #[instrument(skip(self, cx))]
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        if this.exhausted {
            return Poll::Ready(Err(packet_id_closed()));
        }
        let Some(pkt) = &this.pkt else {
            return Poll::Ready(Ok(()));
        };
        let addr = (pkt.dst_addr.host(), pkt.dst_addr.port()).into();
        let result = ready!(this.inner.poll_send_to_with_ctrl(
            this.remote_addr,
            &addr,
            &this.ss_control,
            &pkt.data,
            cx
        ));
        // Like clash-rs, retire both the staged packet and its id even if
        // the transport reported a failure after taking the datagram.
        let expected = pkt.data.len();
        this.pkt = None;
        if !advance_packet_id(&mut this.ss_control) {
            this.exhausted = true;
            return Poll::Ready(Err(packet_id_closed()));
        }
        let written = result?;
        if written != expected {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("incomplete datagram: {written} of {expected} bytes"),
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

impl<S> Stream for OutboundDatagramShadowsocks<S>
where
    S: DatagramReceive + Unpin,
{
    type Item = UdpPacket;

    #[instrument(skip(self, cx))]
    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let &mut Self {
            ref mut buf,
            ref inner,
            ..
        } = self.get_mut();

        let mut buf = ReadBuf::new(buf);

        let rv = ready!(inner.poll_recv(cx, &mut buf));
        debug!("recv udp packet from remote ss server: {:?}", rv);

        match rv {
            Ok((n, src, ..)) => Poll::Ready(Some(UdpPacket {
                data: buf.filled()[..n].to_vec(),
                src_addr: match src {
                    shadowsocks::relay::Address::SocketAddress(a) => a.into(),
                    shadowsocks::relay::Address::DomainNameAddress(host, port) => {
                        SocksAddr::try_from((host, port))
                            .unwrap_or_else(|_| SocksAddr::any_ipv4())
                    }
                },
                dst_addr: SocksAddr::any_ipv4(),
                inbound_user: None,
            })),
            Err(_) => Poll::Ready(None),
        }
    }
}

/// Move to the next packet id; `false` once the ids are used up. Reusing one
/// would repeat a (session_id, packet_id) nonce, so the session must end.
fn advance_packet_id(ctrl: &mut UdpSocketControlData) -> bool {
    match ctrl.packet_id.checked_add(1) {
        Some(id) => {
            ctrl.packet_id = id;
            true
        }
        None => false,
    }
}

fn packet_id_closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "shadowsocks UDP packet id exhausted",
    )
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "connected send/recv on shadowsocks udp io",
    )
}

/// Shadowsocks UDP I/O that ProxySocket required
///
/// `ProxySocket` drives this through `&self`, so the datagram sits behind a
/// mutex. The dispatcher already serialises access to the outer datagram, so
/// the lock is uncontended and only held within one poll call. The datagram
/// is not `split()`: `SplitSink` buffers a packet in its own slot and only
/// polls the inner sink's readiness on flush, which hides errors and can
/// resend a packet we already gave up on.
pub(crate) struct ShadowsocksUdpIo {
    inner: Mutex<UdpIoInner>,
}

struct UdpIoInner {
    datagram: AnyOutboundDatagram,
    /// A packet was handed to the datagram but its flush returned `Pending`.
    ///
    /// `ProxySocket::poll_send_to_with_ctrl` re-encrypts the payload and
    /// calls `poll_send_to` again after `Pending`. Without this flag the
    /// retry would queue a second copy of the same datagram.
    flush_pending: bool,
}

impl ShadowsocksUdpIo {
    pub fn new(datagram: AnyOutboundDatagram) -> Self {
        Self {
            inner: Mutex::new(UdpIoInner {
                datagram,
                flush_pending: false,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, UdpIoInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl DatagramSend for ShadowsocksUdpIo {
    fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(unsupported()))
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: std::net::SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let mut g = self.lock();
        let w = &mut *g;

        if !w.flush_pending {
            ready!(w.datagram.poll_ready_unpin(cx))?;
            w.datagram.start_send_unpin(UdpPacket {
                data: buf.to_vec(),
                src_addr: SocksAddr::any_ipv4(),
                dst_addr: target.into(),
                inbound_user: None,
            })?;
            w.flush_pending = true;
        }

        let res = ready!(w.datagram.poll_flush_unpin(cx));
        w.flush_pending = false;
        Poll::Ready(res.map(|_| buf.len()))
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.lock();
        let w = &mut *g;
        // Not ready while a previous datagram is still being flushed.
        if w.flush_pending {
            let res = ready!(w.datagram.poll_flush_unpin(cx));
            w.flush_pending = false;
            res?;
        }
        w.datagram.poll_ready_unpin(cx)
    }
}

impl DatagramReceive for ShadowsocksUdpIo {
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match ready!(self.lock().datagram.poll_next_unpin(cx)) {
            Some(pkt) => {
                // One datagram per call. If it doesn't fit, the tail is
                // dropped, like a UDP socket truncates; handing it back later
                // as a separate datagram would only fail to decrypt.
                let n = buf.remaining().min(pkt.data.len());
                buf.put_slice(&pkt.data[..n]);
                Poll::Ready(Ok(()))
            }
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "shadowsocks udp transport closed",
            ))),
        }
    }

    fn poll_recv_from(
        &self,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<std::net::SocketAddr>> {
        Poll::Ready(Err(unsupported()))
    }

    fn poll_recv_ready(&self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests;
