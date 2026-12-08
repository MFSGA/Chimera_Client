use std::{io, pin::Pin, sync::Arc, task::Poll};

use async_trait::async_trait;
#[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
use bytes::Bytes;
use downcast_rs::{Downcast, impl_downcast};
use futures::{Sink, Stream};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::oneshot::{Receiver, error::TryRecvError},
};
use tracing::debug;

use crate::{
    app::flow::NetworkPathId,
    app::{
        dispatcher::{
            StatisticsManager,
            statistics_manager::{ProxyChain, TrackerInfo},
        },
        flow::{FlowContext, FlowId},
        router::RuleMatcher,
    },
    proxy::{ProxyStream, datagram::UdpPacket},
    session::{Session, SocksAddr},
};

pub struct Tracked(uuid::Uuid, Arc<TrackerInfo>);

impl Tracked {
    pub fn id(&self) -> uuid::Uuid {
        self.0
    }

    #[allow(dead_code)]
    pub fn tracker_info(&self) -> Arc<TrackerInfo> {
        self.1.clone()
    }
}

#[async_trait]
pub trait ChainedStream: ProxyStream + Downcast {
    fn chain(&self) -> &ProxyChain;
    /// Local NIC paths used by the physical sockets backing this stream.
    /// Empty means the connector could not prove the path (for example, a
    /// platform-owned or already-established transport).
    fn network_path_ids(&self) -> Vec<NetworkPathId> {
        Vec::new()
    }
    /// Whether this stream can yield owned receive chunks without copying
    /// them into an `AsyncRead` buffer.
    #[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
    fn supports_owned_chunk_read(&self) -> bool {
        false
    }
    /// Poll an optional owned-chunk receive path. Streams without this
    /// capability keep using the ordinary `AsyncRead` relay.
    #[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
    fn poll_read_owned_chunks(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        _chunks: &mut [Bytes],
    ) -> Poll<io::Result<Option<usize>>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }
    async fn append_to_chain(&self, name: &str);
}
impl_downcast!(ChainedStream);

pub type BoxedChainedStream = Box<dyn ChainedStream>;

pub struct ChainedStreamWrapper<T> {
    inner: T,
    chain: ProxyChain,
    network_path_ids: Vec<NetworkPathId>,
}

impl<T> ChainedStreamWrapper<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            chain: ProxyChain::default(),
            network_path_ids: Vec::new(),
        }
    }

    /// Preserve locally observed path identities across proxy-chain wrappers.
    ///
    /// Callers should pass only IDs returned by the connector that opened the
    /// physical socket; a proxy's remote forwarding path is not observable
    /// from this process and must not be added here.
    pub fn new_with_network_path_ids(
        inner: T,
        network_path_ids: Vec<NetworkPathId>,
    ) -> Self {
        let mut unique_paths = Vec::with_capacity(network_path_ids.len());
        for path_id in network_path_ids {
            if !unique_paths.contains(&path_id) {
                unique_paths.push(path_id);
            }
        }
        Self {
            inner,
            chain: ProxyChain::default(),
            network_path_ids: unique_paths,
        }
    }

    pub fn new_with_network_path_id(
        inner: T,
        network_path_id: Option<NetworkPathId>,
    ) -> Self {
        Self::new_with_network_path_ids(inner, network_path_id.into_iter().collect())
    }

    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

#[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
pub(crate) type PollOwnedChunks<T> = for<'cx> fn(
    &mut T,
    &mut std::task::Context<'cx>,
    &mut [Bytes],
) -> Poll<io::Result<Option<usize>>>;

/// Chained stream wrapper for transports that can expose owned receive chunks.
/// The ordinary wrapper remains zero-overhead for all other stream types.
#[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
pub(crate) struct OwnedChunkChainedStreamWrapper<T> {
    inner: ChainedStreamWrapper<T>,
    poll_owned_chunks: PollOwnedChunks<T>,
}

#[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
impl<T> OwnedChunkChainedStreamWrapper<T> {
    pub(crate) fn new_with_network_path_id(
        inner: T,
        network_path_id: Option<NetworkPathId>,
        poll_owned_chunks: PollOwnedChunks<T>,
    ) -> Self {
        Self {
            inner: ChainedStreamWrapper::new_with_network_path_id(
                inner,
                network_path_id,
            ),
            poll_owned_chunks,
        }
    }
}

#[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
#[async_trait]
impl<T> ChainedStream for OwnedChunkChainedStreamWrapper<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    fn chain(&self) -> &ProxyChain {
        self.inner.chain()
    }

    fn network_path_ids(&self) -> Vec<NetworkPathId> {
        self.inner.network_path_ids()
    }

    fn supports_owned_chunk_read(&self) -> bool {
        true
    }

    fn poll_read_owned_chunks(
        &mut self,
        cx: &mut std::task::Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<io::Result<Option<usize>>> {
        (self.poll_owned_chunks)(self.inner.inner_mut(), cx, chunks)
    }

    async fn append_to_chain(&self, name: &str) {
        self.inner.append_to_chain(name).await;
    }
}

#[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
impl<T> AsyncRead for OwnedChunkChainedStreamWrapper<T>
where
    T: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

#[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
impl<T> AsyncWrite for OwnedChunkChainedStreamWrapper<T>
where
    T: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[async_trait]
impl<T> ChainedStream for ChainedStreamWrapper<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    fn chain(&self) -> &ProxyChain {
        &self.chain
    }

    fn network_path_ids(&self) -> Vec<NetworkPathId> {
        self.network_path_ids.clone()
    }

    async fn append_to_chain(&self, name: &str) {
        self.chain.push(name.to_owned()).await;
    }
}

impl<T> AsyncRead for ChainedStreamWrapper<T>
where
    T: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T> AsyncWrite for ChainedStreamWrapper<T>
where
    T: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct TrackedStream {
    inner: BoxedChainedStream,
    manager: Arc<StatisticsManager>,
    tracker: Arc<TrackerInfo>,
    close_notify: Receiver<()>,
    traffic_proof: Option<crate::app::runtime_state::TrafficProof>,
    network_generation: Option<u64>,
}

#[allow(unused)]
impl TrackedStream {
    pub async fn new(
        inner: BoxedChainedStream,
        manager: Arc<StatisticsManager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
    ) -> Self {
        let inbound_destination = sess.destination.clone();
        Self::new_with_inbound_destination(
            inner,
            manager,
            sess,
            inbound_destination,
            rule,
        )
        .await
    }

    pub(crate) async fn new_with_inbound_destination(
        inner: BoxedChainedStream,
        manager: Arc<StatisticsManager>,
        sess: Session,
        inbound_destination: SocksAddr,
        rule: Option<&dyn RuleMatcher>,
    ) -> Self {
        Self::new_with_inbound_destination_and_id(
            inner,
            manager,
            sess,
            inbound_destination,
            rule,
            uuid::Uuid::new_v4(),
        )
        .await
    }

    pub(crate) async fn new_with_inbound_destination_and_id(
        inner: BoxedChainedStream,
        manager: Arc<StatisticsManager>,
        sess: Session,
        inbound_destination: SocksAddr,
        rule: Option<&dyn RuleMatcher>,
        uuid: uuid::Uuid,
    ) -> Self {
        let network_paths = inner.network_path_ids();
        let flow_context =
            FlowContext::from_session(FlowId::new(uuid), &sess, inbound_destination);
        let chain = inner.chain().clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let s = Self {
            inner,
            manager: manager.clone(),
            tracker: Arc::new(TrackerInfo {
                uuid,
                session_holder: sess,
                flow_context: Some(flow_context),
                start_time: chrono::Utc::now(),
                rule: rule
                    .map(|matcher| matcher.type_name().to_owned())
                    .unwrap_or_default(),
                rule_payload: rule
                    .map(|matcher| matcher.payload())
                    .unwrap_or_default(),
                proxy_chain_holder: chain.clone(),
                network_paths,
                ..Default::default()
            }),
            close_notify: rx,
            traffic_proof: None,
            network_generation: None,
        };

        manager.track(Tracked(uuid, s.tracker_info()), tx).await;

        s
    }

    pub(crate) fn with_traffic_proof(
        mut self,
        proof: Option<crate::app::runtime_state::TrafficProof>,
    ) -> Self {
        self.traffic_proof = proof;
        self
    }

    /// Keep the network generation observed when the upstream stream opened.
    /// The dispatcher compares it only after a transport failure so a
    /// successful long-lived connection is not mislabeled by a later switch.
    pub(crate) fn with_network_generation(
        mut self,
        generation: Option<u64>,
    ) -> Self {
        self.network_generation = generation;
        self
    }

    pub(crate) fn network_generation(&self) -> Option<u64> {
        self.network_generation
    }

    pub fn tracker_info(&self) -> Arc<TrackerInfo> {
        self.tracker.clone()
    }

    pub fn inner_mut(&mut self) -> &mut BoxedChainedStream {
        &mut self.inner
    }

    #[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
    pub(crate) fn supports_owned_chunk_read(&self) -> bool {
        self.inner.supports_owned_chunk_read()
    }

    #[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
    pub(crate) fn poll_read_owned_chunks(
        &mut self,
        cx: &mut std::task::Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<io::Result<Option<usize>>> {
        match self.close_notify.try_recv() {
            Ok(_) | Err(TryRecvError::Closed) => {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Err(TryRecvError::Empty) => {}
        }

        let result = self.inner.poll_read_owned_chunks(cx, chunks);
        if let Poll::Ready(Ok(Some(count))) = &result {
            if *count == 0 || *count > chunks.len() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "owned-chunk reader returned an invalid chunk count",
                )));
            }
            let received: usize = chunks[..*count].iter().map(Bytes::len).sum();
            if received > 0 {
                if let Some(proof) = &self.traffic_proof {
                    proof.received(received);
                }
                self.manager.push_downloaded(received);
                self.tracker.download_total.fetch_add(
                    received as u64,
                    std::sync::atomic::Ordering::Release,
                );
                if self.tracker.session_holder.inbound_user.is_some() {
                    self.tracker.user_download.fetch_add(
                        received as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
            }
        }

        result
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    pub fn trackers(
        &self,
    ) -> (
        Arc<dyn TrackCopy + Send + Sync>,
        Arc<dyn TrackCopy + Send + Sync>,
    ) {
        let r = Arc::new(ReadTracker::new(
            self.tracker.clone(),
            self.manager.clone(),
            self.traffic_proof.clone(),
        ));
        let w = Arc::new(WriteTracker::new(
            self.tracker.clone(),
            self.manager.clone(),
        ));
        (r, w)
    }

    pub(crate) fn id(&self) -> uuid::Uuid {
        self.tracker.uuid
    }
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub trait TrackCopy {
    fn track(&self, total: usize);
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
impl TrackCopy for ReadTracker {
    fn track(&self, total: usize) {
        self.push_downloaded(total);
    }
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
impl TrackCopy for WriteTracker {
    fn track(&self, total: usize) {
        self.push_uploaded(total);
    }
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub struct ReadTracker {
    tracker: Arc<TrackerInfo>,
    manager: Arc<StatisticsManager>,
    traffic_proof: Option<crate::app::runtime_state::TrafficProof>,
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
impl ReadTracker {
    fn new(
        tracker: Arc<TrackerInfo>,
        manager: Arc<StatisticsManager>,
        traffic_proof: Option<crate::app::runtime_state::TrafficProof>,
    ) -> Self {
        Self {
            tracker,
            manager,
            traffic_proof,
        }
    }

    fn push_downloaded(&self, download: usize) {
        if let Some(proof) = &self.traffic_proof {
            proof.received(download);
        }
        self.manager.push_downloaded(download);
        self.tracker
            .download_total
            .fetch_add(download as u64, std::sync::atomic::Ordering::Release);
        if self.tracker.session_holder.inbound_user.is_some() {
            self.tracker
                .user_download
                .fetch_add(download as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub struct WriteTracker {
    tracker: Arc<TrackerInfo>,
    manager: Arc<StatisticsManager>,
}

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
impl WriteTracker {
    fn new(tracker: Arc<TrackerInfo>, manager: Arc<StatisticsManager>) -> Self {
        Self { tracker, manager }
    }

    fn push_uploaded(&self, upload: usize) {
        self.manager.push_uploaded(upload);
        self.tracker
            .upload_total
            .fetch_add(upload as u64, std::sync::atomic::Ordering::Release);
        if self.tracker.session_holder.inbound_user.is_some() {
            self.tracker
                .user_upload
                .fetch_add(upload as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.close_notify.try_recv() {
            Ok(_) => {
                debug!("connection closed by sig: {}", self.id());
                return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => {
                    debug!("connection closed drop: {}", self.id());
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
            },
        }

        let before = buf.filled().len();
        let v = Pin::new(self.inner.as_mut()).poll_read(cx, buf);
        let download = buf.filled().len().saturating_sub(before);
        if download > 0 {
            if let Some(proof) = &self.traffic_proof {
                proof.received(download);
            }
            self.manager.push_downloaded(download);
            self.tracker
                .download_total
                .fetch_add(download as u64, std::sync::atomic::Ordering::Release);
            if self.tracker.session_holder.inbound_user.is_some() {
                self.tracker.user_download.fetch_add(
                    download as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
        }

        v
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        match self.close_notify.try_recv() {
            Ok(_) => return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
            },
        }

        let v = Pin::new(self.inner.as_mut()).poll_write(cx, buf);
        let upload = match v {
            Poll::Ready(Ok(n)) => n,
            _ => return v,
        };
        if upload > 0 {
            self.manager.push_uploaded(upload);
            self.tracker
                .upload_total
                .fetch_add(upload as u64, std::sync::atomic::Ordering::Release);
            if self.tracker.session_holder.inbound_user.is_some() {
                self.tracker
                    .user_upload
                    .fetch_add(upload as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }

        v
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        match self.close_notify.try_recv() {
            Ok(_) => return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
            },
        }

        Pin::new(&mut self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        match self.close_notify.try_recv() {
            Ok(_) => return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
            },
        }

        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

#[async_trait]
pub trait ChainedDatagram:
    Stream<Item = UdpPacket> + Sink<UdpPacket, Error = io::Error> + Send + Sync + Unpin
{
    fn chain(&self) -> &ProxyChain;
    /// Local NIC paths used by physical sockets backing this datagram flow.
    /// Empty means the connector could not prove the path.
    fn network_path_ids(&self) -> Vec<NetworkPathId> {
        Vec::new()
    }
    async fn append_to_chain(&self, name: &str);
}

pub type BoxedChainedDatagram = Box<dyn ChainedDatagram + Send + Sync>;

#[async_trait]
impl<T> ChainedDatagram for ChainedDatagramWrapper<T>
where
    T: Sink<UdpPacket, Error = std::io::Error> + Unpin + Send + Sync + 'static,
    T: Stream<Item = UdpPacket>,
{
    fn chain(&self) -> &ProxyChain {
        &self.chain
    }

    fn network_path_ids(&self) -> Vec<NetworkPathId> {
        self.network_path_ids.clone()
    }

    async fn append_to_chain(&self, name: &str) {
        self.chain.push(name.to_owned()).await;
    }
}

pub struct ChainedDatagramWrapper<T> {
    inner: T,
    chain: ProxyChain,
    network_path_ids: Vec<NetworkPathId>,
}

impl<T> ChainedDatagramWrapper<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            chain: ProxyChain::default(),
            network_path_ids: Vec::new(),
        }
    }

    /// Keep the local socket path when a datagram wrapper is added by a proxy
    /// chain layer. Remote forwarding paths remain outside local observation.
    pub fn new_with_network_path_ids(
        inner: T,
        network_path_ids: Vec<NetworkPathId>,
    ) -> Self {
        let mut unique_paths = Vec::with_capacity(network_path_ids.len());
        for path_id in network_path_ids {
            if !unique_paths.contains(&path_id) {
                unique_paths.push(path_id);
            }
        }
        Self {
            inner,
            chain: ProxyChain::default(),
            network_path_ids: unique_paths,
        }
    }

    pub fn new_with_network_path_id(
        inner: T,
        network_path_id: Option<NetworkPathId>,
    ) -> Self {
        Self::new_with_network_path_ids(inner, network_path_id.into_iter().collect())
    }
}

impl<T> Stream for ChainedDatagramWrapper<T>
where
    T: Stream<Item = UdpPacket> + Unpin,
{
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

impl<T> Sink<UdpPacket> for ChainedDatagramWrapper<T>
where
    T: Sink<UdpPacket, Error = io::Error> + Unpin,
{
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_ready(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        Pin::new(&mut self.get_mut().inner).start_send(item)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

pub struct TrackedDatagram {
    inner: BoxedChainedDatagram,
    manager: Arc<StatisticsManager>,
    tracker: Arc<TrackerInfo>,
    close_notify: Receiver<()>,
}

impl TrackedDatagram {
    /// Build a tracked UDP association with a caller-owned ID so path Explain
    /// records can use the same identifier as `/flows`.
    pub async fn new_with_id(
        inner: BoxedChainedDatagram,
        manager: Arc<StatisticsManager>,
        sess: Session,
        rule: Option<&dyn RuleMatcher>,
        uuid: uuid::Uuid,
    ) -> Self {
        let chain = inner.chain().clone();
        let network_paths = inner.network_path_ids();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tracker = Arc::new(TrackerInfo {
            uuid,
            session_holder: sess,
            start_time: chrono::Utc::now(),
            rule: rule
                .map(|matcher| matcher.type_name().to_owned())
                .unwrap_or_default(),
            rule_payload: rule.map(|matcher| matcher.payload()).unwrap_or_default(),
            proxy_chain_holder: chain.clone(),
            network_paths,
            ..Default::default()
        });
        let s = Self {
            inner,
            manager: manager.clone(),
            tracker: tracker.clone(),
            close_notify: rx,
        };

        manager.track(Tracked(uuid, tracker), tx).await;

        s
    }

    pub fn id(&self) -> uuid::Uuid {
        self.tracker.uuid
    }

    #[allow(dead_code)]
    pub fn tracker_info(&self) -> Arc<TrackerInfo> {
        self.tracker.clone()
    }
}

impl Stream for TrackedDatagram {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        match self.close_notify.try_recv() {
            Ok(_) => return Poll::Ready(None),
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => return Poll::Ready(None),
            },
        }

        let r = Pin::new(self.inner.as_mut()).poll_next(cx);
        if let Poll::Ready(Some(ref pkt)) = r {
            let n = pkt.data.len();
            self.manager.push_downloaded(n);
            self.tracker
                .download_total
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            if self.tracker.session_holder.inbound_user.is_some() {
                self.tracker
                    .user_download
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
        r
    }
}

impl Sink<UdpPacket> for TrackedDatagram {
    type Error = std::io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        match self.close_notify.try_recv() {
            Ok(_) => return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
            },
        }
        Pin::new(self.inner.as_mut()).poll_ready(cx)
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        match self.close_notify.try_recv() {
            Ok(_) => return Err(std::io::ErrorKind::BrokenPipe.into()),
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
            },
        }

        let upload = item.data.len();
        self.manager.push_uploaded(upload);
        self.tracker
            .upload_total
            .fetch_add(upload as u64, std::sync::atomic::Ordering::Relaxed);
        if self.tracker.session_holder.inbound_user.is_some() {
            self.tracker
                .user_upload
                .fetch_add(upload as u64, std::sync::atomic::Ordering::Relaxed);
        }
        Pin::new(self.inner.as_mut()).start_send(item)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        match self.close_notify.try_recv() {
            Ok(_) => return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
            },
        }

        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        match self.close_notify.try_recv() {
            Ok(_) => return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Err(e) => match e {
                TryRecvError::Empty => {}
                TryRecvError::Closed => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
            },
        }

        Pin::new(self.inner.as_mut()).poll_close(cx)
    }
}

impl Drop for TrackedStream {
    fn drop(&mut self) {
        let manager = self.manager.clone();
        let id = self.id();
        debug!("untrack connection: {}", id);
        tokio::spawn(async move {
            manager.untrack(id).await;
        });
    }
}

impl Drop for TrackedDatagram {
    fn drop(&mut self) {
        let manager = self.manager.clone();
        let id = self.id();
        debug!("untrack connection: {}", id);
        tokio::spawn(async move {
            manager.untrack(id).await;
        });
    }
}

#[cfg(test)]
mod flow_context_tests {
    use std::{
        io,
        net::SocketAddr,
        pin::Pin,
        task::{Context, Poll},
    };

    #[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
    use crate::app::dispatcher::OwnedChunkChainedStreamWrapper;
    use crate::{
        app::{
            dispatcher::{StatisticsManager, tracked::ChainedStreamWrapper},
            flow::{AddressFamily, InterfaceId, NetworkPathId},
        },
        session::{Network, Session, SocksAddr, Type},
    };
    #[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
    use bytes::Bytes;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::{
        BoxedChainedDatagram, BoxedChainedStream, ChainedDatagramWrapper,
        TrackedDatagram, TrackedStream,
    };

    #[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
    fn poll_duplex_owned_chunks(
        stream: &mut tokio::io::DuplexStream,
        cx: &mut Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<io::Result<Option<usize>>> {
        if chunks.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        let mut storage = [0; 64];
        let mut read_buf = ReadBuf::new(&mut storage);
        match Pin::new(stream).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                Poll::Ready(Ok(None))
            }
            Poll::Ready(Ok(())) => {
                chunks[0] = Bytes::copy_from_slice(read_buf.filled());
                Poll::Ready(Ok(Some(1)))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    struct IdleDatagram;

    impl futures::Stream for IdleDatagram {
        type Item = crate::proxy::datagram::UdpPacket;

        fn poll_next(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            Poll::Ready(None)
        }
    }

    impl futures::Sink<crate::proxy::datagram::UdpPacket> for IdleDatagram {
        type Error = std::io::Error;

        fn poll_ready(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(
            self: Pin<&mut Self>,
            _: crate::proxy::datagram::UdpPacket,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn tracked_stream_counts_only_transferred_bytes() {
        let manager = StatisticsManager::new();
        let (io, mut peer) = tokio::io::duplex(64);
        let inner: BoxedChainedStream = Box::new(ChainedStreamWrapper::new(io));
        let mut tracked =
            TrackedStream::new(inner, manager.clone(), Session::default(), None)
                .await;
        let tracker = tracked.tracker_info();
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());

        let mut pending_storage = [0; 4];
        let mut pending_read = ReadBuf::new(&mut pending_storage);
        assert!(
            Pin::new(&mut tracked)
                .poll_read(&mut cx, &mut pending_read)
                .is_pending()
        );
        assert_eq!(
            tracker
                .download_total
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        assert_eq!(manager.summary().await.download_total, 0);

        assert!(matches!(
            Pin::new(&mut tracked).poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
        assert_eq!(
            tracker
                .upload_total
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        assert_eq!(manager.summary().await.upload_total, 0);

        peer.write_all(b"down").await.unwrap();
        let mut download_storage = [0; 4];
        let mut download = ReadBuf::new(&mut download_storage);
        assert!(matches!(
            Pin::new(&mut tracked).poll_read(&mut cx, &mut download),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(download.filled(), b"down");
        assert_eq!(
            tracker
                .download_total
                .load(std::sync::atomic::Ordering::Acquire),
            4
        );
        assert_eq!(manager.summary().await.download_total, 4);

        assert!(matches!(
            Pin::new(&mut tracked).poll_write(&mut cx, b"up"),
            Poll::Ready(Ok(2))
        ));
        let mut upload = [0; 2];
        peer.read_exact(&mut upload).await.unwrap();
        assert_eq!(&upload, b"up");
        assert_eq!(
            tracker
                .upload_total
                .load(std::sync::atomic::Ordering::Acquire),
            2
        );
        assert_eq!(manager.summary().await.upload_total, 2);

        drop(peer);
        let mut eof_storage = [0; 4];
        let mut eof = ReadBuf::new(&mut eof_storage);
        assert!(matches!(
            Pin::new(&mut tracked).poll_read(&mut cx, &mut eof),
            Poll::Ready(Ok(()))
        ));
        assert!(eof.filled().is_empty());
        assert!(matches!(
            Pin::new(&mut tracked).poll_write(&mut cx, b"error"),
            Poll::Ready(Err(_))
        ));
        assert_eq!(
            tracker
                .download_total
                .load(std::sync::atomic::Ordering::Acquire),
            4
        );
        assert_eq!(
            tracker
                .upload_total
                .load(std::sync::atomic::Ordering::Acquire),
            2
        );
        let summary = manager.summary().await;
        assert_eq!(summary.download_total, 4);
        assert_eq!(summary.upload_total, 2);
    }

    #[cfg(all(feature = "hysteria", feature = "transport-bench-api"))]
    #[tokio::test]
    async fn tracked_stream_counts_owned_chunks_and_authenticated_user_bytes() {
        let manager = StatisticsManager::new();
        let (io, mut peer) = tokio::io::duplex(64);
        let inner: BoxedChainedStream =
            Box::new(OwnedChunkChainedStreamWrapper::new_with_network_path_id(
                io,
                None,
                poll_duplex_owned_chunks,
            ));
        let session = Session {
            inbound_user: Some("alice".to_owned()),
            ..Default::default()
        };
        let mut tracked =
            TrackedStream::new(inner, manager.clone(), session, None).await;
        let tracker = tracked.tracker_info();
        let mut chunks: [Bytes; 2] = std::array::from_fn(|_| Bytes::new());
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());

        peer.write_all(b"owned").await.expect("fixture payload");
        assert!(matches!(
            tracked.poll_read_owned_chunks(&mut cx, &mut chunks),
            Poll::Ready(Ok(Some(1)))
        ));
        assert_eq!(chunks[0], Bytes::from_static(b"owned"));
        assert_eq!(
            tracker
                .download_total
                .load(std::sync::atomic::Ordering::Acquire),
            5
        );
        assert_eq!(
            tracker
                .user_download
                .load(std::sync::atomic::Ordering::Acquire),
            5
        );
        assert_eq!(manager.summary().await.download_total, 5);
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    #[tokio::test]
    async fn splice_trackers_include_authenticated_user_totals() {
        let manager = StatisticsManager::new();
        let (io, _peer) = tokio::io::duplex(64);
        let inner: BoxedChainedStream = Box::new(ChainedStreamWrapper::new(io));
        let session = Session {
            inbound_user: Some("alice".to_owned()),
            ..Default::default()
        };
        let tracked =
            TrackedStream::new(inner, manager.clone(), session, None).await;
        let (read_tracker, write_tracker) = tracked.trackers();

        read_tracker.track(19);
        write_tracker.track(7);

        let summary = manager.summary().await;
        assert_eq!(summary.download_total, 19);
        assert_eq!(summary.upload_total, 7);
        let user_stats = manager.drain_user_stats().await;
        let alice = user_stats.get("alice").expect("authenticated user stats");
        assert_eq!(alice.download, 19);
        assert_eq!(alice.upload, 7);
    }

    #[tokio::test]
    async fn tracked_tcp_flow_keeps_ingress_destination_without_changing_api_json() {
        let (io, _peer) = tokio::io::duplex(64);
        let inner: BoxedChainedStream = Box::new(ChainedStreamWrapper::new(io));
        let inbound_destination =
            SocksAddr::Ip("198.19.0.10:443".parse::<SocketAddr>().unwrap());
        let session = Session {
            network: Network::Tcp,
            typ: Type::Socks5,
            source: "192.0.2.10:51000".parse().unwrap(),
            destination: SocksAddr::Domain("example.com".to_string(), 443),
            ..Default::default()
        };
        let tracked = TrackedStream::new_with_inbound_destination(
            inner,
            StatisticsManager::new(),
            session,
            inbound_destination.clone(),
            None,
        )
        .await;

        let tracker = tracked.tracker_info();
        let flow = tracker.flow_context.as_ref().unwrap();
        assert_eq!(flow.id.as_uuid(), tracker.uuid);
        assert_eq!(flow.inbound_destination, inbound_destination);
        assert_eq!(
            flow.destination,
            SocksAddr::Domain("example.com".to_string(), 443)
        );

        let api_value = serde_json::to_value(tracker.as_ref()).unwrap();
        assert!(api_value.get("flowContext").is_none());
        assert!(api_value.get("flow_context").is_none());
    }

    #[tokio::test]
    async fn tracked_udp_flow_exposes_only_the_observed_local_path() {
        let path = NetworkPathId {
            interface: InterfaceId {
                name: "ethernet0".to_owned(),
                index: 7,
            },
            family: AddressFamily::Ipv6,
            source_address: Some("2001:db8::10".parse().unwrap()),
            network_generation: 3,
        };
        let inner: BoxedChainedDatagram =
            Box::new(ChainedDatagramWrapper::new_with_network_path_id(
                IdleDatagram,
                Some(path.clone()),
            ));
        let expected_flow_id = uuid::Uuid::new_v4();
        let tracked = TrackedDatagram::new_with_id(
            inner,
            StatisticsManager::new(),
            Session {
                network: Network::Udp,
                destination: SocksAddr::Domain("example.com".to_owned(), 53),
                ..Default::default()
            },
            None,
            expected_flow_id,
        )
        .await;

        // Dispatcher Explain records must be queryable with the same ID that
        // the active/closed `/flows` tracker publishes.
        assert_eq!(tracked.id(), expected_flow_id);
        let info = tracked.tracker_info();
        assert_eq!(info.network_paths, vec![path]);
        let json = serde_json::to_value(info.as_ref()).unwrap();
        assert_eq!(json["networkPaths"][0]["interface"]["name"], "ethernet0");
    }
}
