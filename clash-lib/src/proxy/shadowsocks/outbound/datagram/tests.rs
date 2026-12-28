// SlowFlushDatagram and retry test adapted from clash-rs 624b4265 (Apache-2.0).
use super::*;
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context as SsContext,
    crypto::CipherKind,
    relay::{Address, udprelay::proxy_socket::UdpSocketType},
};
use std::{collections::VecDeque, sync::Arc};

/// A datagram whose first flush returns Pending, recording what it sends.
#[derive(Default)]
struct SlowFlushDatagram {
    replies: VecDeque<UdpPacket>,
    fail_once: bool,
    sent: Arc<Mutex<Vec<UdpPacket>>>,
    staged: Option<UdpPacket>,
    pending_once: bool,
}

impl SlowFlushDatagram {
    fn push_staged(&mut self) {
        if let Some(p) = self.staged.take() {
            self.sent.lock().unwrap().push(p);
        }
    }
}

impl Sink<UdpPacket> for SlowFlushDatagram {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.push_staged();
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: UdpPacket) -> io::Result<()> {
        self.staged = Some(item);
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending_once {
            self.pending_once = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if std::mem::take(&mut self.fail_once) {
            self.staged.take();
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        self.push_staged();
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl Stream for SlowFlushDatagram {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<UdpPacket>> {
        Poll::Ready(self.replies.pop_front())
    }
}

/// ProxySocket retries `poll_send_to` after `Pending`. The retry must
/// finish the pending flush, not queue the datagram a second time.
#[test]
fn send_retry_after_pending_flush_sends_once() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let io = ShadowsocksUdpIo::new(Box::new(SlowFlushDatagram {
        sent: sent.clone(),
        pending_once: true,
        ..Default::default()
    }));
    let waker = futures::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let target: SocketAddr = "127.0.0.1:8388".parse().unwrap();

    assert!(io.poll_send_to(&mut cx, b"payload", target).is_pending());
    // The retry carries a freshly encrypted copy of the same datagram.
    match io.poll_send_to(&mut cx, b"payload-reencrypted", target) {
        Poll::Ready(Ok(_)) => {}
        other => panic!("unexpected {other:?}"),
    }

    let sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].data, b"payload");
}

fn server() -> SocketAddr {
    "127.0.0.1:8388".parse().unwrap()
}

fn proxy(
    transport: SlowFlushDatagram,
    kind: UdpSocketType,
) -> ProxySocket<ShadowsocksUdpIo> {
    let config =
        ServerConfig::new(server(), "roundtrip", CipherKind::AES_128_GCM).unwrap();
    let role = match kind {
        UdpSocketType::Client => ServerType::Local,
        UdpSocketType::Server => ServerType::Server,
    };
    ProxySocket::from_socket(
        kind,
        SsContext::new_shared(role),
        &config,
        ShadowsocksUdpIo::new(Box::new(transport)),
    )
}

#[tokio::test]
async fn encrypted_replies_keep_numeric_and_domain_sources() {
    let sender = SlowFlushDatagram::default();
    let sent = sender.sent.clone();
    let remote = proxy(sender, UdpSocketType::Server);
    let addresses = [
        Address::DomainNameAddress("127.0.0.1".into(), 53),
        Address::DomainNameAddress("resolver.test".into(), 5353),
        Address::DomainNameAddress("::1".into(), 54),
        Address::SocketAddress("[::1]:55".parse().unwrap()),
    ];
    for address in &addresses {
        remote.send_to(server(), address, b"reply").await.unwrap();
    }

    let transport = SlowFlushDatagram {
        replies: std::mem::take(&mut *sent.lock().unwrap()).into(),
        ..Default::default()
    };
    let mut client = OutboundDatagramShadowsocks::new(
        proxy(transport, UdpSocketType::Client),
        server(),
    );
    for expected in ["127.0.0.1:53", "resolver.test:5353", "[::1]:54", "[::1]:55"] {
        let packet = client.next().await.unwrap();
        assert_eq!(packet.src_addr, expected.parse::<SocksAddr>().unwrap());
        assert_eq!(packet.data, b"reply");
    }
}

#[tokio::test]
async fn failed_flush_discards_the_packet_before_the_next_send() {
    let transport = SlowFlushDatagram {
        fail_once: true,
        pending_once: true,
        ..Default::default()
    };
    let sent = transport.sent.clone();
    let mut client = OutboundDatagramShadowsocks::new(
        proxy(transport, UdpSocketType::Client),
        server(),
    );
    let pkt = || UdpPacket {
        dst_addr: server().into(),
        data: vec![1],
        ..Default::default()
    };
    client.send(pkt()).await.unwrap_err();
    client.send(pkt()).await.unwrap();
    assert_eq!(sent.lock().unwrap().len(), 1);
    assert_eq!(client.ss_control.packet_id, 2);
    client.ss_control.packet_id = u64::MAX;
    client.send(pkt()).await.unwrap_err();
    client.send(pkt()).await.unwrap_err();
    assert_eq!(sent.lock().unwrap().len(), 2);
}

#[test]
fn truncated_packet_never_spills_into_the_next_datagram() {
    let io = ShadowsocksUdpIo::new(Box::new(SlowFlushDatagram {
        replies: [vec![1, 2, 3], vec![4]]
            .map(|data| UdpPacket {
                data,
                ..Default::default()
            })
            .into(),
        ..Default::default()
    }));
    let waker = futures::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut raw = [0; 2];
    for expected in [&[1, 2][..], &[4]] {
        let mut buf = ReadBuf::new(&mut raw);
        assert!(matches!(
            io.poll_recv(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), expected);
    }
    let mut buf = ReadBuf::new(&mut raw);
    assert!(
        matches!(io.poll_recv(&mut cx, &mut buf), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
    );
}

#[tokio::test]
async fn cancelled_send_finishes_its_pending_packet_once_before_the_next() {
    use futures::FutureExt;
    let transport = SlowFlushDatagram {
        pending_once: true,
        ..Default::default()
    };
    let sent = transport.sent.clone();
    let mut client = OutboundDatagramShadowsocks::new(
        proxy(transport, UdpSocketType::Client),
        server(),
    );
    let packet = |data: &[u8]| UdpPacket {
        data: data.to_vec(),
        dst_addr: server().into(),
        ..Default::default()
    };
    assert!(client.send(packet(b"first")).now_or_never().is_none());
    client.send(packet(b"next")).await.unwrap();
    let remote = proxy(
        SlowFlushDatagram {
            replies: std::mem::take(&mut *sent.lock().unwrap()).into(),
            ..Default::default()
        },
        UdpSocketType::Server,
    );
    let mut buf = [0u8; 256];
    for expected in [b"first".as_slice(), b"next"] {
        let (n, _, _) = remote.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], expected);
    }
    assert!(remote.recv(&mut buf).await.is_err());
}
