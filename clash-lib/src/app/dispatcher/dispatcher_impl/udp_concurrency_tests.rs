// Exercise pending connects, slow DNS and reply mapping through the real
// dispatcher. Both sides of the relay are in memory.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use futures::{Sink, Stream};
use tokio::{
    sync::{Mutex, Notify, mpsc, oneshot},
    time::timeout,
};

use super::Dispatcher;
use crate::{
    app::{
        dispatcher::{
            BoxedChainedDatagram, BoxedChainedStream, ChainedDatagramWrapper,
            StatisticsManager,
        },
        dns::{ClashResolver, ResolverKind, ThreadSafeDNSResolver},
        outbound::manager::OutboundManager,
        profile::ThreadSafeCacheFile,
        router::Router,
    },
    config::{
        def::{FindProcessMode, RunMode},
        internal::rule::RuleType,
    },
    proxy::{DialWithConnector, OutboundHandler, OutboundType, datagram::UdpPacket},
    session::{Network, Session, SocksAddr, Type},
};

const WAIT: Duration = Duration::from_secs(3);
const SLOW: u16 = 31001;
const FAST: u16 = 31002;
const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const FAKE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const RESOLVED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);

#[derive(Debug)]
struct Wire {
    rx: mpsc::UnboundedReceiver<UdpPacket>,
    tx: mpsc::UnboundedSender<UdpPacket>,
}

impl Stream for Wire {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.get_mut().rx.poll_recv(cx)
    }
}

impl Sink<UdpPacket> for Wire {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, packet: UdpPacket) -> io::Result<()> {
        self.tx
            .send(packet)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
struct Gate {
    started: Notify,
    release: Notify,
    in_flight: Mutex<()>,
    fixed: AtomicBool,
    fail_first: AtomicBool,
    slow_dials: AtomicUsize,
    sent: mpsc::UnboundedSender<UdpPacket>,
    replies: Mutex<Vec<mpsc::UnboundedSender<UdpPacket>>>,
    fake_ip: bool,
}

impl Gate {
    async fn block(&self) {
        let _held = self.in_flight.lock().await;
        self.started.notify_one();
        self.release.notified().await;
    }

    async fn wait_until_blocked(&self) {
        timeout(WAIT, self.started.notified())
            .await
            .expect("the slow operation never started");
    }
}

impl DialWithConnector for Gate {}

#[async_trait]
impl OutboundHandler for Gate {
    fn name(&self) -> &str {
        "gated"
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Socks5
    }

    fn single_udp_destination(&self) -> bool {
        self.fixed.load(Ordering::Relaxed)
    }

    async fn support_udp(&self) -> bool {
        true
    }

    async fn connect_stream(
        &self,
        _: &Session,
        _: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        unreachable!("UDP only")
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        _: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        if sess.source.port() == SLOW
            && self.slow_dials.fetch_add(1, Ordering::Relaxed) == 0
        {
            self.block().await;
            if self.fail_first.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
        }
        let (reply, rx) = mpsc::unbounded_channel();
        self.replies.lock().await.push(reply);
        Ok(Box::new(ChainedDatagramWrapper::new(Wire {
            rx,
            tx: self.sent.clone(),
        })))
    }
}

#[async_trait]
impl ClashResolver for Gate {
    async fn resolve(&self, host: &str, _: bool) -> anyhow::Result<Option<IpAddr>> {
        if host == "mapped.test" {
            return Ok(Some(RESOLVED.into()));
        }
        assert_eq!(host, "slow.test");
        self.block().await;
        Ok(Some(TARGET.into()))
    }

    async fn resolve_v4(
        &self,
        _: &str,
        _: bool,
    ) -> anyhow::Result<Option<Ipv4Addr>> {
        unreachable!()
    }

    async fn resolve_v6(
        &self,
        _: &str,
        _: bool,
    ) -> anyhow::Result<Option<Ipv6Addr>> {
        unreachable!()
    }

    async fn cached_for(&self, _: IpAddr) -> Option<String> {
        None
    }

    async fn exchange(
        &self,
        _: &hickory_proto::op::Message,
    ) -> anyhow::Result<hickory_proto::op::Message> {
        unreachable!()
    }

    async fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        (ip == FAKE).then(|| "mapped.test".to_owned())
    }

    async fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.fake_ip && ip == FAKE
    }

    async fn fake_ip_for_host(&self, host: &str) -> Option<IpAddr> {
        (self.fake_ip && host == "mapped.test").then_some(FAKE.into())
    }

    fn fake_ip_enabled(&self) -> bool {
        self.fake_ip
    }

    fn ipv6(&self) -> bool {
        false
    }

    fn set_ipv6(&self, _: bool) {}

    fn kind(&self) -> ResolverKind {
        ResolverKind::Clash
    }
}

struct Fixture {
    gate: Arc<Gate>,
    dispatcher: Dispatcher,
    client: mpsc::UnboundedSender<UdpPacket>,
    sent: mpsc::UnboundedReceiver<UdpPacket>,
    received: mpsc::UnboundedReceiver<UdpPacket>,
    close: oneshot::Sender<u8>,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_dns(false, false).await
    }

    async fn with_dns(fake_ip: bool, proxy_resolve_local: bool) -> Self {
        let (client, packets) = mpsc::unbounded_channel();
        let (inbound, received) = mpsc::unbounded_channel();
        let (output, sent) = mpsc::unbounded_channel();
        let gate = Arc::new(Gate {
            started: Notify::new(),
            release: Notify::new(),
            in_flight: Mutex::new(()),
            fixed: AtomicBool::new(false),
            fail_first: AtomicBool::new(false),
            slow_dials: AtomicUsize::new(0),
            sent: output,
            replies: Mutex::new(Vec::new()),
            fake_ip,
        });
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().to_string_lossy().into_owned();
        let manager = OutboundManager::new(
            vec![gate.clone()],
            vec![],
            Default::default(),
            vec![gate.name().to_owned()],
            gate.clone(),
            ThreadSafeCacheFile::new(
                dir.path().join("cache.db").to_str().unwrap(),
                false,
            ),
            cwd.clone(),
            None,
            Default::default(),
        )
        .await
        .unwrap();
        let router = Router::new(
            vec![
                RuleType::try_from("IP-CIDR,192.0.2.0/24,gated".to_owned()).unwrap(),
            ],
            Default::default(),
            gate.clone(),
            None,
            None,
            None,
            cwd,
        )
        .await
        .unwrap();
        let dispatcher = Dispatcher::new_with_process_mode(
            Arc::new(manager),
            Arc::new(router),
            gate.clone(),
            RunMode::Rule,
            FindProcessMode::Off,
            StatisticsManager::new(),
            None,
            proxy_resolve_local,
        );
        let close = dispatcher
            .dispatch_datagram(
                Session {
                    network: Network::Udp,
                    typ: Type::Socks5,
                    ..Session::default()
                },
                Box::new(Wire {
                    rx: packets,
                    tx: inbound,
                }),
            )
            .await;
        Self {
            gate,
            dispatcher,
            client,
            sent,
            received,
            close,
            _dir: dir,
        }
    }

    fn send(&self, source: u16, sequence: u8) {
        self.client
            .send(UdpPacket::new(
                vec![sequence],
                (Ipv4Addr::LOCALHOST, source).into(),
                (TARGET, 443).into(),
            ))
            .unwrap();
    }

    async fn expect(&mut self, sequence: u8) -> UdpPacket {
        let packet = timeout(WAIT, self.sent.recv())
            .await
            .expect("packet stalled behind another flow")
            .expect("outbound closed");
        assert_eq!(packet.data, [sequence]);
        packet
    }

    async fn expect_reply(&mut self, source: SocksAddr, expected: SocksAddr) {
        {
            let replies = self.gate.replies.lock().await;
            assert_eq!(replies.len(), 1, "expected one full-cone association");
            replies[0]
                .send(UdpPacket::new(vec![42], source, SocksAddr::any_ipv4()))
                .unwrap();
        }
        let packet = timeout(WAIT, self.received.recv())
            .await
            .expect("reply stalled")
            .expect("inbound closed");
        assert_eq!(packet.data, [42]);
        assert_eq!(packet.src_addr, expected);
        assert_eq!(
            packet.dst_addr,
            SocksAddr::from((Ipv4Addr::LOCALHOST, FAST))
        );
    }
}

#[tokio::test]
async fn unmatched_reply_falls_back_only_for_single_target() {
    for resolve_local in [false, true] {
        let mut f = Fixture::with_dns(true, resolve_local).await;
        let fake = SocksAddr::from((FAKE, 443));
        let real = SocksAddr::from((Ipv4Addr::new(203, 0, 113, 9), 443));
        let mapped = if resolve_local {
            SocksAddr::from((RESOLVED, 443))
        } else {
            SocksAddr::Domain("mapped.test".into(), 443)
        };
        f.client
            .send(UdpPacket::new(
                vec![1],
                (Ipv4Addr::LOCALHOST, FAST).into(),
                fake.clone(),
            ))
            .unwrap();
        assert_eq!(f.expect(1).await.dst_addr, mapped);
        f.expect_reply(real.clone(), fake.clone()).await;

        // A plain IP counts as a second target even without a rewrite.
        f.send(FAST, 2);
        assert_eq!(f.expect(2).await.dst_addr, SocksAddr::from((TARGET, 443)));
        f.expect_reply(real.clone(), real).await;
        f.expect_reply(mapped, fake).await;
    }
}

#[tokio::test]
async fn pending_udp_connect_does_not_block_other_flows() {
    let mut f = Fixture::new().await;
    f.send(SLOW, 1);
    f.gate.wait_until_blocked().await;
    f.send(SLOW, 2);
    f.send(FAST, 3);
    f.expect(3).await;
    f.gate.release.notify_one();
    f.expect(1).await;
    f.expect(2).await;
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_slow_dns_lookup_does_not_block_other_flows() {
    let mut f = Fixture::new().await;
    f.client
        .send(UdpPacket::new(
            vec![1],
            (Ipv4Addr::LOCALHOST, FAST).into(),
            SocksAddr::Domain("slow.test".into(), 443),
        ))
        .unwrap();
    f.gate.wait_until_blocked().await;
    f.send(FAST, 2);
    f.expect(2).await;
    f.gate.release.notify_one();
    f.expect(1).await;
}

#[tokio::test]
async fn network_change_during_dial_replans_unsent_packets_in_order() {
    let mut f = Fixture::new().await;
    f.send(SLOW, 1);
    f.gate.wait_until_blocked().await;
    f.send(SLOW, 2);
    f.dispatcher.invalidate_network_sessions();
    f.gate.release.notify_one();
    f.expect(1).await;
    f.expect(2).await;
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn closing_inbound_cancels_pending_udp_connect() {
    for explicit in [true, false] {
        let f = Fixture::new().await;
        f.send(SLOW, 1);
        f.gate.wait_until_blocked().await;
        if explicit {
            f.close.send(0).unwrap();
        } else {
            drop(f.close);
        }
        // No release signal. The lock is freed only if the dial future is dropped.
        let _guard = timeout(WAIT, f.gate.in_flight.lock())
            .await
            .expect("pending dial survived closing its inbound");
    }
}

#[tokio::test]
async fn different_destinations_wait_for_one_full_cone_dial() {
    let mut f = Fixture::new().await;
    f.send(SLOW, 1);
    f.gate.wait_until_blocked().await;
    let other = SocksAddr::from((TARGET, 8443));
    f.client
        .send(UdpPacket::new(
            vec![2],
            (Ipv4Addr::LOCALHOST, SLOW).into(),
            other.clone(),
        ))
        .unwrap();
    // Both slow flows must already have been processed when FAST returns.
    f.send(FAST, 3);
    f.expect(3).await;
    f.gate.release.notify_one();
    f.expect(1).await;
    let packet = timeout(WAIT, f.sent.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, [2]);
    assert_eq!(packet.dst_addr, other);
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn saturated_pending_flow_does_not_block_a_live_session() {
    let mut f = Fixture::new().await;
    f.send(FAST, 0);
    f.expect(0).await;
    f.send(SLOW, 0);
    f.gate.wait_until_blocked().await;
    for seq in 1..=64 {
        f.send(SLOW, seq);
    }
    f.send(FAST, 99);
    f.expect(99).await;
    f.gate.release.notify_one();
    // One in flight plus 32 queued. Later arrivals must pass after drain.
    for seq in 0..=32 {
        f.expect(seq).await;
    }
    f.send(SLOW, 100);
    f.expect(100).await;
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn setup_timeout_releases_pending_dial_and_drops_queued_burst() {
    let mut f = Fixture::new().await;
    f.send(SLOW, 1);
    f.gate.wait_until_blocked().await;
    f.send(SLOW, 2);
    f.send(FAST, 3);
    f.expect(3).await;
    tokio::time::advance(Duration::from_secs(31)).await;
    drop(
        timeout(WAIT, f.gate.in_flight.lock())
            .await
            .expect("dial leaked"),
    );
    f.send(SLOW, 4);
    f.expect(4).await;
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn global_switch_back_rejects_an_obsolete_dial() {
    let sessions = super::TimeoutUdpSessionManager::new(Arc::default());
    let identity = |name: &str| vec![("GLOBAL".to_owned(), name.to_owned())];
    let original = sessions.selector_epoch();
    for name in ["A", "B", "A"] {
        sessions
            .observe_global_selector_selection(
                identity(name),
                sessions.selector_epoch(),
            )
            .await
            .unwrap();
    }
    assert!(
        sessions
            .observe_global_selector_selection(identity("B"), original)
            .await
            .is_none()
    );
    let tracker = Arc::new(super::TrackerInfo::default());
    let (sender, mut rx) = mpsc::channel(1);
    assert!(
        !sessions
            .insert(
                super::OutboundHandleKey::test(
                    "A",
                    (Ipv4Addr::LOCALHOST, SLOW).into(),
                    None
                ),
                tokio::spawn(std::future::pending()),
                sender,
                super::OutboundUdpSessionState {
                    selector_epoch: original,
                    generation: 0,
                    smart: None,
                    tracker: tracker.clone(),
                }
            )
            .await
    );
    assert_eq!(tracker.end_reason(), super::FlowEndReason::OutboundChanged);
    assert!(rx.recv().await.is_none());
}

#[tokio::test]
async fn closed_sender_cannot_keep_a_dead_relay_alive() {
    let mut sessions = super::OutboundHandleMap::new();
    let (tx, rx) = mpsc::channel(1);
    let source = (Ipv4Addr::LOCALHOST, FAST).into();
    sessions.insert(
        super::OutboundHandleKey::test("A", source, None),
        tokio::spawn(std::future::pending()),
        tx,
        Arc::default(),
        None,
    );
    drop(rx);
    assert!(
        sessions
            .lookup(&super::OutboundHandleKey::test("A", source, None))
            .is_none()
    );
    assert!(sessions.0.is_empty());
}

#[tokio::test]
async fn destination_bound_associations_can_dial_side_by_side() {
    let mut f = Fixture::new().await;
    f.gate.fixed.store(true, Ordering::Relaxed);
    f.send(SLOW, 1);
    f.gate.wait_until_blocked().await;
    let other = SocksAddr::from((TARGET, 8443));
    f.client
        .send(UdpPacket::new(
            vec![2],
            (Ipv4Addr::LOCALHOST, SLOW).into(),
            other.clone(),
        ))
        .unwrap();
    let packet = timeout(WAIT, f.sent.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, [2]);
    assert_eq!(packet.dst_addr, other);
    f.gate.release.notify_one();
    f.expect(1).await;
    f.send(SLOW, 3);
    f.expect(3).await;
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn failed_dial_from_an_old_generation_does_not_discard_queued_packets() {
    let mut f = Fixture::new().await;
    f.gate.fail_first.store(true, Ordering::Relaxed);
    f.send(SLOW, 1);
    f.gate.wait_until_blocked().await;
    f.send(SLOW, 2);
    f.send(FAST, 3);
    f.expect(3).await;
    f.dispatcher.invalidate_network_sessions();
    f.gate.release.notify_one();
    f.expect(1).await;
    f.expect(2).await;
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn failed_setup_wakes_full_cone_waiters_without_redialing_the_burst() {
    let mut f = Fixture::new().await;
    f.gate.fail_first.store(true, Ordering::Relaxed);
    f.send(SLOW, 1);
    f.gate.wait_until_blocked().await;
    f.send(SLOW, 2);
    f.client
        .send(UdpPacket::new(
            vec![3],
            (Ipv4Addr::LOCALHOST, SLOW).into(),
            (TARGET, 8443).into(),
        ))
        .unwrap();
    f.send(FAST, 4);
    f.expect(4).await;
    f.gate.release.notify_one();
    drop(timeout(WAIT, f.gate.in_flight.lock()).await.unwrap());
    f.send(FAST, 5);
    f.expect(5).await;
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 1);
    f.send(SLOW, 6);
    f.expect(6).await;
    assert_eq!(f.gate.slow_dials.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn association_does_not_cross_interfaces_or_same_name_replacements() {
    let mut sessions = super::OutboundHandleMap::new();
    let (tx, _rx) = mpsc::channel(1);
    let f = Fixture::new().await;
    let handler: crate::proxy::AnyOutboundHandler = f.gate;
    let mut key = super::OutboundHandleKey::test(
        "gated",
        (Ipv4Addr::LOCALHOST, FAST).into(),
        None,
    );
    key.handler = Some(super::udp_dispatch::HandlerId::new(&handler));
    let nic = |name: &str, index| {
        Some(crate::app::flow::InterfaceId {
            name: name.into(),
            index,
        })
    };
    key.iface = nic("uplink", 7);
    sessions.insert(
        key.clone(),
        tokio::spawn(std::future::pending()),
        tx,
        Arc::default(),
        None,
    );
    assert!(sessions.lookup(&key).is_some());
    key.iface = nic("uplink", 8);
    assert!(sessions.lookup(&key).is_none());
    key.iface = nic("replacement", 7);
    assert!(sessions.lookup(&key).is_none());
    key.iface = nic("uplink", 7);
    assert!(sessions.lookup(&key).is_some());
    let replacement: crate::proxy::AnyOutboundHandler = Fixture::new().await.gate;
    key.handler = Some(super::udp_dispatch::HandlerId::new(&replacement));
    assert!(sessions.lookup(&key).is_none());
}

#[tokio::test(start_paused = true)]
async fn fixed_destination_limit_evicts_the_idlest_not_another_client() {
    let mut sessions = super::OutboundHandleMap::new();
    let key = |src, port| {
        let mut k = super::OutboundHandleKey::test(
            "gated",
            (Ipv4Addr::LOCALHOST, src).into(),
            None,
        );
        k.destination = Some((TARGET, port).into());
        k
    };
    let (tx, _rx) = mpsc::channel(1);
    let smart = |port| {
        Some(super::SmartAssociation {
            root: 1,
            choices: Arc::default(),
            bound: Some(Arc::new((TARGET, port).into())),
        })
    };
    let mut insert = |src, port| {
        sessions.insert(
            key(src, port),
            tokio::spawn(std::future::pending()),
            tx.clone(),
            Arc::default(),
            smart(port),
        )
    };
    insert(FAST, 1);
    for port in 1..=256 {
        insert(SLOW, port);
    }
    sessions.0.get_mut(&key(SLOW, 17)).unwrap().last_active -=
        Duration::from_secs(1);
    sessions.insert(
        key(SLOW, 257),
        tokio::spawn(std::future::pending()),
        tx,
        Arc::default(),
        smart(257),
    );
    assert_eq!(sessions.0.len(), 257);
    let hints = &sessions.4[&((Ipv4Addr::LOCALHOST, SLOW).into(), 1)];
    assert_eq!(hints.bound.len(), 256);
    assert!(hints.lookup(&SocksAddr::from((TARGET, 17))).is_none());
    assert!(hints.lookup(&SocksAddr::from((TARGET, 257))).is_some());
    assert_eq!(
        sessions.4[&((Ipv4Addr::LOCALHOST, FAST).into(), 1)]
            .bound
            .len(),
        1
    );
    assert!(sessions.lookup(&key(SLOW, 17)).is_none());
    assert!(sessions.lookup(&key(SLOW, 257)).is_some());
    assert!(sessions.lookup(&key(FAST, 1)).is_some());
}

#[tokio::test]
async fn reply_traffic_keeps_udp_association_alive_until_it_really_goes_idle() {
    let mut map = super::OutboundHandleMap::new();
    let tracker = Arc::new(super::TrackerInfo::default());
    let (sender, _receiver) = mpsc::channel(1);
    map.insert(
        super::OutboundHandleKey::test(
            "DIRECT",
            (Ipv4Addr::LOCALHOST, FAST).into(),
            None,
        ),
        tokio::spawn(std::future::pending()),
        sender,
        tracker.clone(),
        None,
    );
    let mut now = std::time::Instant::now();
    for _ in 0..5 {
        now += super::UDP_SESSION_IDLE / 2;
        tracker.download_total.fetch_add(1, Ordering::Relaxed);
        assert_eq!(map.expire_sessions(now, super::UDP_SESSION_IDLE), (1, 0));
    }
    assert_eq!(
        map.expire_sessions(now + super::UDP_SESSION_IDLE, super::UDP_SESSION_IDLE),
        (0, 1)
    );
}

// Both client spellings can have the same on-wire peer. A later direct
// request must supersede the preceding fake-IP mapping, and vice versa.
async fn check_direct_after_fake(resolve_local: bool) {
    let mut f = Fixture::with_dns(true, resolve_local).await;
    let fake = SocksAddr::from((FAKE, 443));
    let peer = if resolve_local {
        SocksAddr::from((RESOLVED, 443))
    } else {
        SocksAddr::Domain("mapped.test".into(), 443)
    };
    for (number, addr) in [(1, &fake), (2, &peer), (3, &fake)] {
        f.client
            .send(UdpPacket::new(
                vec![number],
                (Ipv4Addr::LOCALHOST, FAST).into(),
                addr.clone(),
            ))
            .unwrap();
        assert_eq!(f.expect(number).await.dst_addr, peer);
        f.expect_reply(peer.clone(), addr.clone()).await;
    }
}

#[tokio::test]
async fn direct_ip_supersedes_old_fake_ip_for_same_peer() {
    check_direct_after_fake(true).await;
}

#[tokio::test]
async fn direct_domain_supersedes_old_fake_ip_for_same_peer() {
    check_direct_after_fake(false).await;
}

#[tokio::test]
async fn invalid_source_does_not_end_the_inbound() {
    let mut f = Fixture::new().await;
    f.client
        .send(UdpPacket::new(
            vec![1],
            SocksAddr::Domain("invalid-source.test".to_owned(), FAST),
            SocksAddr::from((TARGET, 443)),
        ))
        .unwrap();
    f.send(FAST, 2);
    f.expect(2).await;
}
