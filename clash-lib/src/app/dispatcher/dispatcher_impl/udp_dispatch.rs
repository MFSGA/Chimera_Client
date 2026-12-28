// Adapted from clash-rs 624b4265, dispatcher_impl.rs (Apache-2.0).
// Keep its per-flow routing queue, but scope both routing and dialing to the
// inbound's lifetime. A ready packet never enters a task or the waiting map.
use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    net::SocketAddr,
    sync::Mutex,
    time::Duration,
};

use futures::{Stream, StreamExt, stream::FuturesUnordered};
use tokio::sync::watch;
use tokio_util::sync::ReusableBoxFuture;
use tracing::debug;

use super::{OutboundHandleKey, SocksAddr, UdpPacket};
use crate::proxy::utils::ToCanonical;

const ROUTING_MAX: usize = 256;
const ROUTING_QUEUE: usize = 32;
const MAX_WAITING_BYTES: usize = 4 * 1024 * 1024;
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, PartialEq, Eq, Hash)]
struct RouteKey {
    src_addr: SocketAddr,
    dst_addr: SocksAddr,
    inbound_user: Option<String>,
}

pub(super) enum Outcome {
    Retry(UdpPacket),
    Sent,
    Failed,
    Stop,
}

// One FIFO per original flow, not per inbound. The next packet still runs
// through the current rules, fake-IP mapping and selection after its turn.
pub(super) async fn forward<F>(
    inbound: &mut (impl Stream<Item = UdpPacket> + Unpin),
    dispatch: impl Fn(UdpPacket, SocketAddr, bool) -> F + Sync,
) where
    F: Future<Output = Outcome> + Send,
{
    let mut routing = FuturesUnordered::new();
    let mut waiting: HashMap<RouteKey, VecDeque<UdpPacket>> = HashMap::new();
    let mut bytes = 0usize;
    let mut spare: Option<ReusableBoxFuture<'_, Outcome>> = None;

    loop {
        let (key, mut packet, mut queue) = tokio::select! {
            biased;
            Some(completed) = routing.next(), if !routing.is_empty() => {
                let (key, size, outcome): (RouteKey, usize, Outcome) = completed;
                bytes -= size;
                let mut queue = waiting.remove(&key).unwrap_or_default();
                match outcome {
                    Outcome::Stop => break,
                    Outcome::Failed | Outcome::Retry(_) => {
                        // Do not turn a burst queued behind one failed dial into
                        // a series of automatic redials.
                        bytes -= queue.iter().map(|p| p.data.capacity()).sum::<usize>();
                        continue;
                    }
                    Outcome::Sent => {}
                }
                let Some(packet) = queue.pop_front() else { continue };
                bytes -= packet.data.capacity();
                (key, packet, queue)
            }
            packet = inbound.next() => {
                let Some(mut packet) = packet else { break };
                if let SocksAddr::Ip(addr) = &mut packet.dst_addr {
                    *addr = addr.to_canonical();
                }
                let SocksAddr::Ip(src_addr) = packet.src_addr else {
                    debug!("dropping UDP packet without a client socket address");
                    continue;
                };
                let key = RouteKey {
                    src_addr,
                    dst_addr: packet.dst_addr.clone(),
                    inbound_user: packet.inbound_user.clone(),
                };
                if let Some(queue) = waiting.get_mut(&key) {
                    let size = packet.data.capacity();
                    if queue.len() < ROUTING_QUEUE && size <= MAX_WAITING_BYTES - bytes {
                        bytes += size;
                        queue.push_back(packet);
                    } else {
                        debug!("dropping UDP packet because its setup queue is full");
                    }
                    continue;
                }
                (key, packet, VecDeque::new())
            }
        };

        loop {
            let size = packet.data.capacity();
            let has_capacity =
                waiting.len() < ROUTING_MAX && size <= MAX_WAITING_BYTES - bytes;
            let send = &dispatch;
            let source = key.src_addr;
            let future = async move {
                let mut pending = Some(packet);
                let mut retries = 0;
                while let Some(item) = pending.take() {
                    match send(item, source, has_capacity).await {
                        Outcome::Retry(packet) => super::queue_udp_packet_retry(
                            packet,
                            &mut pending,
                            &mut retries,
                        ),
                        result => return result,
                    }
                }
                Outcome::Failed
            };
            let mut work = if let Some(mut slot) = spare.take() {
                slot.set(future);
                slot
            } else {
                ReusableBoxFuture::new(future)
            };
            match futures::poll!(&mut work) {
                std::task::Poll::Ready(Outcome::Stop) => return,
                std::task::Poll::Ready(Outcome::Failed | Outcome::Retry(_)) => {
                    bytes -= queue.iter().map(|p| p.data.capacity()).sum::<usize>();
                    spare = Some(work);
                    break;
                }
                std::task::Poll::Ready(Outcome::Sent) => {
                    spare = Some(work);
                    let Some(next) = queue.pop_front() else { break };
                    bytes -= next.data.capacity();
                    packet = next;
                }
                std::task::Poll::Pending => {
                    if !has_capacity {
                        bytes -=
                            queue.iter().map(|p| p.data.capacity()).sum::<usize>();
                        debug!(
                            "dropping UDP packet because inbound setup capacity is full"
                        );
                        break;
                    }
                    bytes += size;
                    waiting.insert(key.clone(), queue);
                    routing.push(async move {
                        let outcome = tokio::time::timeout(SETUP_TIMEOUT, work)
                            .await
                            .unwrap_or(Outcome::Failed);
                        (key, size, outcome)
                    });
                    break;
                }
            }
        }
    }
}

// Different destinations may share a full-cone socket. Only its owner
// dials. Waiters look up the published sender after the owner exits.
#[derive(Clone, PartialEq, Eq, Hash)]
struct DialKey {
    session: OutboundHandleKey,
    generation: u64,
    selector: u64,
}

#[derive(Default)]
pub(super) struct Dials(Mutex<HashMap<DialKey, watch::Sender<()>>>);

pub(super) struct Reservation<'a> {
    dials: &'a Dials,
    key: DialKey,
}

pub(super) enum Association<'a> {
    Live(super::LiveSession, bool),
    Dial(Reservation<'a>),
    Failed,
}

impl super::TimeoutUdpSessionManager {
    pub(super) async fn association(
        &self,
        session: &OutboundHandleKey,
        generation: u64,
        selector: u64,
        has_capacity: bool,
    ) -> Association<'_> {
        let mut map = self.map.write().await;
        map.refresh_generation(
            self.generation.load(std::sync::atomic::Ordering::Acquire),
        );
        if let Some(live) = map.lookup(session) {
            return Association::Live(live, false);
        }
        if !has_capacity {
            return Association::Failed;
        }
        let mut pending = match self.dials.reserve(DialKey {
            session: session.clone(),
            generation,
            selector,
        }) {
            Ok(owner) => return Association::Dial(owner),
            Err(receiver) => receiver,
        };
        drop(map);
        // The reservation closes on success, failure or cancellation.
        // Only reuse a published association. Never redial a failed burst.
        let _ = pending.changed().await;
        let mut map = self.map.write().await;
        map.refresh_generation(
            self.generation.load(std::sync::atomic::Ordering::Acquire),
        );
        match map.lookup(session) {
            Some(live) => Association::Live(live, true),
            None => Association::Failed,
        }
    }
}

impl Dials {
    fn reserve(&self, key: DialKey) -> Result<Reservation<'_>, watch::Receiver<()>> {
        let mut dials = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match dials.entry(key.clone()) {
            Entry::Occupied(entry) => Err(entry.get().subscribe()),
            Entry::Vacant(entry) => {
                entry.insert(watch::channel(()).0);
                Ok(Reservation { dials: self, key })
            }
        }
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut dials = self.dials.0.lock().unwrap_or_else(|e| e.into_inner());
        dials.remove(&self.key);
    }
}

// Like clash-rs UdpSessionHandlers, identify the actual selected instance.
// A weak reference prevents pointer reuse without keeping a removed proxy alive.
#[derive(Clone, Debug)]
pub(super) struct HandlerId(std::sync::Weak<dyn crate::proxy::OutboundHandler>);

impl HandlerId {
    pub(super) fn new(handler: &crate::proxy::AnyOutboundHandler) -> Self {
        Self(std::sync::Arc::downgrade(handler))
    }
}

impl PartialEq for HandlerId {
    fn eq(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}
impl Eq for HandlerId {}
impl std::hash::Hash for HandlerId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_usize(self.0.as_ptr().addr());
    }
}

#[cfg(test)]
#[tokio::test]
async fn setup_limits_count_distinct_flows_and_allocated_payload_capacity() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for (capacity, expected) in [(1, 256), (65536, 64)] {
        let started = &AtomicUsize::new(0);
        let packets = (1..=257).map(|port| {
            let mut data = Vec::with_capacity(capacity);
            data.push(1);
            UdpPacket::new(
                data,
                SocksAddr::Ip(([127, 0, 0, 1], 2000).into()),
                SocksAddr::Ip(([192, 0, 2, 1], port).into()),
            )
        });
        forward(
            &mut futures::stream::iter(packets),
            |_, _, room| async move {
                if room {
                    started.fetch_add(1, Ordering::Relaxed);
                    std::future::pending().await
                } else {
                    Outcome::Stop
                }
            },
        )
        .await;
        assert_eq!(started.load(Ordering::Relaxed), expected);
    }
}
