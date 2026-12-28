use async_trait::async_trait;
use futures::{FutureExt, Sink, Stream, StreamExt, stream::FuturesUnordered};
#[cfg(feature = "hysteria")]
use std::collections::HashMap;
use std::{
    collections::{HashSet, VecDeque},
    fmt::Debug,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::trace;

#[cfg(feature = "hysteria")]
use super::ToCanonical;
use super::{new_protected_tcp_stream, new_protected_tcp_stream_with_source};
use crate::{
    app::{
        dispatcher::{
            ChainedDatagram, ChainedDatagramWrapper, ChainedStream,
            ChainedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
        flow::{
            AddressFamily, DirectPathSelection, IntentStrength, InterfaceId,
            NetworkIntentSnapshot, NetworkPath, NetworkPathId, PathIntent,
            PathTarget, RouteDecision,
        },
        net::OutboundInterface,
        network::{NetworkStatus, PathCandidateObservation},
        path_policy::compile_path_plan,
    },
    common::errors::new_io_error,
    proxy::{
        AnyOutboundDatagram, AnyOutboundHandler, AnyStream, datagram::UdpPacket,
        direct::datagram::OutboundDatagramImpl, socks::ReplyFailure,
        utils::new_protected_udp_socket,
    },
    session::{Network, Session, SocksAddr, Type},
};

const DIRECT_TCP_ATTEMPT_LIMIT: usize = 3;
const DIRECT_TCP_PARALLEL_LIMIT: usize = 2;
const DIRECT_TCP_HEDGE_DELAY: Duration = Duration::from_millis(120);
const DIRECT_TCP_TOTAL_BUDGET: Duration = Duration::from_secs(5);
const PROXY_ENDPOINT_TCP_ATTEMPT_LIMIT: usize = 3;
const PROXY_ENDPOINT_TCP_PARALLEL_LIMIT: usize = 2;
const PROXY_ENDPOINT_TCP_ADDRESS_LIMIT: usize = 3;
const PROXY_ENDPOINT_TCP_HEDGE_DELAY: Duration = Duration::from_millis(120);
const PROXY_ENDPOINT_TCP_TOTAL_BUDGET: Duration = Duration::from_secs(5);
const PROXY_UDP_PATH_ATTEMPT_LIMIT: usize = 3;

// Adapted from meow-rs 058db74f, crates/meow-common/src/error.rs.
// No Meow-specific adapter admission limit exists in this runtime.
// Copyright (c) 2026 Max Lv
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#[cfg(unix)]
fn is_local_resource_io_error(e: &io::Error) -> bool {
    // `OutOfMemory` covers errno-less synthesized allocation failures.
    e.kind() == io::ErrorKind::OutOfMemory
        || matches!(
            e.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        )
}

/// Winsock equivalents of the unix set: `WSAEMFILE` (10024),
/// `WSAENOBUFS` (10055), `ERROR_NOT_ENOUGH_MEMORY` (8) and
/// `ERROR_OUTOFMEMORY` (14), which socket/allocation failures surface as
/// raw os errors.
#[cfg(windows)]
fn is_local_resource_io_error(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::OutOfMemory
        || matches!(e.raw_os_error(), Some(10024 | 10055 | 8 | 14))
}

#[cfg(not(any(unix, windows)))]
fn is_local_resource_io_error(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::OutOfMemory
}

// Keep the meow-rs resource category narrow. A local socket address
// conflict also makes a probe inconclusive, but cannot prove exhaustion.
// Higher variants win across attempts, regardless of completion order.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
enum LocalDialFailure {
    #[default]
    None,
    Address,
    Resource,
}

impl LocalDialFailure {
    fn detect(error: &io::Error) -> Self {
        if is_local_resource_io_error(error) {
            return Self::Resource;
        }
        // Policy errors (e.g. IPv6 disabled) may synthesize the same kind.
        if error.raw_os_error().is_some()
            && matches!(
                error.kind(),
                io::ErrorKind::AddrInUse | io::ErrorKind::AddrNotAvailable
            )
        {
            return Self::Address;
        }
        if let Some(inner) = error.get_ref() {
            if let Some(e) = inner.downcast_ref::<LocalDialError>() {
                return e.1;
            }
            if let Some(e) = inner.downcast_ref::<ProxyEndpointConnectError>() {
                return e.local_failure;
            }
        }
        Self::None
    }

    fn observe(&mut self, error: &io::Error) {
        *self = (*self).max(Self::detect(error));
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct LocalDialError(String, LocalDialFailure);

/// Preserve the resource attribution even if a later path timed out.
pub(crate) fn has_local_resource_error(error: &io::Error) -> bool {
    LocalDialFailure::detect(error) == LocalDialFailure::Resource
}

/// Local pressure and OS address conflicts are not node health samples.
pub(crate) fn has_local_dial_error(error: &io::Error) -> bool {
    LocalDialFailure::detect(error) != LocalDialFailure::None
}

/// Preserve the original I/O kind and text for callers. Diagnostics match
/// only the type, even when the underlying resolver includes a hostname.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DialDnsError {
    #[error("{0}")]
    Timeout(&'static str),
    #[error("can't resolve dns: {0}")]
    Resolve(String),
    #[error("no dns result")]
    NoAddress,
}

/// Structured endpoint-dial diagnostics retained through proxy protocol `?`
/// propagation so Dispatcher Explain can report the paths that were eligible
/// and attempted when the endpoint could not be reached.
#[derive(Debug)]
pub struct ProxyEndpointConnectError {
    local_failure: LocalDialFailure,
    kind: std::io::ErrorKind,
    message: String,
    candidate_paths: Vec<NetworkPathId>,
    attempted_paths: Vec<NetworkPathId>,
    rejected: Vec<crate::app::flow::CandidateRejection>,
}

impl ProxyEndpointConnectError {
    fn into_io_error(self) -> std::io::Error {
        std::io::Error::new(self.kind, self)
    }

    #[cfg(test)]
    pub(crate) fn refusal_after_for_test(first: &io::Error) -> io::Error {
        let mut local_failure = LocalDialFailure::default();
        local_failure.observe(first);
        local_failure.observe(&io::ErrorKind::ConnectionRefused.into());
        Self {
            local_failure,
            kind: io::ErrorKind::ConnectionRefused,
            message: "attempts exhausted".into(),
            candidate_paths: vec![],
            attempted_paths: vec![],
            rejected: vec![],
        }
        .into_io_error()
    }

    pub fn candidate_paths(&self) -> &[NetworkPathId] {
        &self.candidate_paths
    }

    pub fn attempted_paths(&self) -> &[NetworkPathId] {
        &self.attempted_paths
    }

    pub fn rejected(&self) -> &[crate::app::flow::CandidateRejection] {
        &self.rejected
    }
}

impl std::fmt::Display for ProxyEndpointConnectError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ProxyEndpointConnectError {}

#[derive(Clone, Debug, Default)]
pub struct NetworkPoolContext {
    pub network_generation: Option<u64>,
    pub path_id: Option<NetworkPathId>,
    /// `Some` means only these observed and policy-eligible paths may back a
    /// reusable connection. `None` keeps generation-only behavior when the
    /// connector has no shared observation source.
    pub eligible_path_ids: Option<HashSet<NetworkPathId>>,
    /// The socket intentionally used a local loopback route, which has no
    /// physical interface identity. Pool reuse still checks its generation.
    pub(crate) generation_only_local_route: bool,
    /// The connector explicitly confirmed that pathless local loopback sockets
    /// may use generation-scoped pooling.
    pub(crate) direct_local_route_pooling_supported: bool,
    pub(crate) reporter: Option<crate::app::runtime_state::TrafficReporter>,
}

impl NetworkPoolContext {
    pub fn for_generation(network_generation: Option<u64>) -> Self {
        Self {
            network_generation,
            ..Self::default()
        }
    }

    pub fn permits(
        &self,
        network_generation: Option<u64>,
        path_id: Option<&NetworkPathId>,
    ) -> bool {
        self.network_generation == network_generation
            && path_id
                .is_none_or(|id| Some(id.network_generation) == network_generation)
            && self.eligible_path_ids.as_ref().is_none_or(|eligible| {
                path_id.is_some_and(|path_id| eligible.contains(path_id))
            })
    }

    /// A pooled stream may be selected with a previously observed path and
    /// then delivered after an awaited handshake. Recheck its recorded socket
    /// generation and eligibility at the point it crosses the caller boundary.
    /// Missing path proof stays compatible with unobserved legacy connectors,
    /// but never passes a connector that has an explicit eligible path set.
    pub(crate) fn verify_reused_path(
        &self,
        connected: &Self,
    ) -> std::io::Result<()> {
        if !self.permits(connected.network_generation, connected.path_id.as_ref()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "network path changed while borrowing a pooled transport",
            ));
        }
        Ok(())
    }

    /// Replace pre-dial planning identity with the *completed chain's*
    /// reported socket path. If no hop reports a physical path, clear any
    /// stale planned path and generation, except for an explicitly identified
    /// local loopback route whose generation still scopes pool reuse.
    pub(crate) fn record_connected_paths(&mut self, paths: &[NetworkPathId]) {
        self.path_id = paths.first().cloned();
        self.network_generation = self
            .path_id
            .as_ref()
            .map(|path| path.network_generation)
            .or_else(|| {
                self.generation_only_local_route
                    .then_some(self.network_generation)
                    .flatten()
            });
        self.generation_only_local_route =
            self.generation_only_local_route && self.path_id.is_none();
    }

    pub fn can_pool_connected_path(&self) -> bool {
        self.eligible_path_ids.as_ref().is_none_or(|eligible| {
            self.path_id
                .as_ref()
                .is_some_and(|path_id| eligible.contains(path_id))
        })
    }

    pub(crate) fn target_response_proof(
        &self,
        kind: crate::app::runtime_state::TrafficKind,
        destination: &SocksAddr,
    ) -> Option<crate::app::runtime_state::TrafficProof> {
        let path_id = self.path_id.clone()?;
        Some(self.reporter.as_ref()?.capture_scoped(
            kind,
            Some(path_id),
            Some(destination.clone()),
        ))
    }
}

/// Options shared by UDP connector paths that need the observed network path
/// context and an optional socket receive-buffer request.
#[derive(Clone, Debug)]
pub struct UdpSocketConnectOptions {
    pub udp_recv_buffer_size: Option<usize>,
    pub pool_context: NetworkPoolContext,
}

#[derive(Clone)]
struct DirectStreamAttempt {
    endpoint: SocketAddr,
    path: Option<NetworkPath>,
}

struct PathHealthStream {
    inner: AnyStream,
    proof: crate::app::runtime_state::TrafficProof,
}

#[cfg(all(target_os = "linux", feature = "zero_copy", feature = "reality"))]
pub(crate) fn vision_spliced_tcp_stream_mut(
    stream: &mut AnyStream,
) -> Option<&mut tokio::net::TcpStream> {
    vision_spliced_tcp_stream_any_mut(stream.as_mut().as_any_mut())
}

#[cfg(all(target_os = "linux", feature = "zero_copy", feature = "reality"))]
fn vision_spliced_tcp_stream_any_mut(
    stream: &mut dyn std::any::Any,
) -> Option<&mut tokio::net::TcpStream> {
    if stream.is::<PathHealthStream>() {
        let observer = stream.downcast_mut::<PathHealthStream>()?;
        // Keep the observer in the copy path until it has seen the first
        // response. Once that one-shot proof is reported, bypassing its reads
        // cannot suppress the path-health success event.
        if !observer.proof.is_reported() {
            #[cfg(feature = "splice-diagnostics")]
            tracing::trace!(
                "raw socket access is waiting for the outer PathHealth response proof"
            );
            return None;
        }
        return vision_spliced_tcp_stream_mut(&mut observer.inner);
    }

    if stream.is::<chimera_reality_core::VisionStream>() {
        let vision = stream.downcast_mut::<chimera_reality_core::VisionStream>()?;
        let raw = vision.raw_io_mut_for_splice();
        #[cfg(feature = "splice-diagnostics")]
        tracing::trace!(
            raw_io_available = raw.is_some(),
            "Vision splice accessor checked its REALITY/VLESS layers"
        );
        let raw = raw?;
        return vision_spliced_tcp_stream_any_mut(raw.as_mut().as_any_mut());
    }

    if stream.is::<tokio::net::TcpStream>() {
        return stream.downcast_mut::<tokio::net::TcpStream>();
    }
    #[cfg(feature = "splice-diagnostics")]
    tracing::trace!(
        stream_type_id = ?stream.type_id(),
        "raw Vision I/O is neither a TcpStream, VisionStream, nor PathHealthStream"
    );
    None
}

#[cfg(all(target_os = "linux", feature = "zero_copy", feature = "reality"))]
pub(crate) fn is_vision_splice_candidate(stream: &mut AnyStream) -> bool {
    let stream = stream.as_mut();
    if let Some(observer) = stream.as_any_mut().downcast_mut::<PathHealthStream>() {
        return is_vision_splice_candidate(&mut observer.inner);
    }
    stream
        .as_any_mut()
        .is::<chimera_reality_core::VisionStream>()
}

impl AsyncRead for PathHealthStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(self.inner.as_mut()).poll_read(cx, buffer);
        match &result {
            Poll::Ready(Ok(())) => {
                let received = buffer.filled().len().saturating_sub(before);
                self.proof.received(received);
            }
            Poll::Ready(Err(error)) => self.proof.failed(error.kind()),
            Poll::Pending => {}
        }
        result
    }
}

impl AsyncWrite for PathHealthStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(self.inner.as_mut()).poll_write(cx, buffer);
        if let Poll::Ready(Err(error)) = &result {
            self.proof.failed(error.kind());
        }
        result
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

async fn observe_proxy_endpoint_stream(
    stream: AnyStream,
    source: &NetworkPathSource,
    path_id: crate::app::flow::NetworkPathId,
    endpoint: SocketAddr,
) -> AnyStream {
    let Some(reporter) = source.traffic_reporter().await else {
        return stream;
    };
    let proof = reporter.capture_scoped(
        crate::app::runtime_state::TrafficKind::ProxyEndpointTcp,
        Some(path_id),
        Some(SocksAddr::Ip(endpoint)),
    );
    Box::new(PathHealthStream {
        inner: stream,
        proof,
    })
}

struct PathHealthDatagram {
    inner: AnyOutboundDatagram,
    proof: crate::app::runtime_state::TrafficProof,
}

impl Stream for PathHealthDatagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(Some(packet)) => {
                this.proof.received(packet.data.len());
                Poll::Ready(Some(packet))
            }
            result => result,
        }
    }
}

impl Sink<UdpPacket> for PathHealthDatagram {
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_ready(cx);
        if let Poll::Ready(Err(error)) = &result {
            this.proof.failed(error.kind());
        }
        result
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).start_send(item);
        if let Err(error) = &result {
            this.proof.failed(error.kind());
        }
        result
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if let Poll::Ready(Err(error)) = &result {
            this.proof.failed(error.kind());
        }
        result
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_close(cx);
        if let Poll::Ready(Err(error)) = &result {
            this.proof.failed(error.kind());
        }
        result
    }
}

fn observe_proxy_endpoint_datagram(
    datagram: AnyOutboundDatagram,
    context: &NetworkPoolContext,
    destination: &SocksAddr,
) -> AnyOutboundDatagram {
    let Some(proof) = context.target_response_proof(
        crate::app::runtime_state::TrafficKind::ProxyEndpointUdp,
        destination,
    ) else {
        return datagram;
    };
    Box::new(PathHealthDatagram {
        inner: datagram,
        proof,
    })
}

#[cfg(feature = "hysteria")]
struct PathHealthQuinnSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    endpoint: SocketAddr,
    proof: crate::app::runtime_state::TrafficProof,
}

#[cfg(feature = "hysteria")]
impl std::fmt::Debug for PathHealthQuinnSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PathHealthQuinnSocket")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "hysteria")]
impl quinn::AsyncUdpSocket for PathHealthQuinnSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        let result = self.inner.try_send(transmit);
        if let Err(error) = &result
            && error.kind() != std::io::ErrorKind::WouldBlock
        {
            self.proof.failed(error.kind());
        }
        result
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let result = self.inner.poll_recv(cx, bufs, meta);
        match &result {
            Poll::Ready(Ok(count)) if *count > 0 => {
                // The socket is unconnected. Forward the entire batch to
                // Quinn, but only attribute the expected peer's response.
                let received_bytes = meta
                    .iter()
                    .take(*count)
                    .filter(|packet| packet.addr.to_canonical() == self.endpoint)
                    .map(|packet| packet.len)
                    .sum();
                self.proof.received(received_bytes);
            }
            Poll::Ready(Err(error))
                if error.kind() != std::io::ErrorKind::WouldBlock =>
            {
                self.proof.failed(error.kind());
            }
            _ => {}
        }
        result
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(feature = "hysteria")]
pub(crate) fn observe_proxy_endpoint_quinn_socket(
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    context: &NetworkPoolContext,
    destination: &SocksAddr,
) -> Arc<dyn quinn::AsyncUdpSocket> {
    let SocksAddr::Ip(endpoint) = destination else {
        return socket;
    };
    let Some(proof) = context.target_response_proof(
        crate::app::runtime_state::TrafficKind::ProxyEndpointUdp,
        destination,
    ) else {
        return socket;
    };
    Arc::new(PathHealthQuinnSocket {
        inner: socket,
        endpoint: endpoint.to_canonical(),
        proof,
    })
}

#[cfg(feature = "hysteria")]
struct PathHealthTargetDatagram {
    inner: AnyOutboundDatagram,
    context: NetworkPoolContext,
    pending: HashMap<SocksAddr, crate::app::runtime_state::TrafficProof>,
    pending_order: VecDeque<SocksAddr>,
}

#[cfg(feature = "hysteria")]
impl Stream for PathHealthTargetDatagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(Some(packet)) => {
                if let Some(proof) = this.pending.remove(&packet.src_addr) {
                    this.pending_order
                        .retain(|target| target != &packet.src_addr);
                    proof.received(packet.data.len());
                }
                Poll::Ready(Some(packet))
            }
            result => result,
        }
    }
}

#[cfg(feature = "hysteria")]
impl Sink<UdpPacket> for PathHealthTargetDatagram {
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_ready(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        let target = item.dst_addr.clone();
        let proof = this.context.target_response_proof(
            crate::app::runtime_state::TrafficKind::ProxyUdp,
            &target,
        );
        if let Err(error) = Pin::new(&mut this.inner).start_send(item) {
            if let Some(proof) = proof {
                proof.failed(error.kind());
            }
            return Err(error);
        }

        if let Some(proof) = proof {
            if !this.pending.contains_key(&target) {
                while this.pending.len() >= 64 {
                    let Some(expired) = this.pending_order.pop_front() else {
                        break;
                    };
                    this.pending.remove(&expired);
                }
                this.pending_order.push_back(target.clone());
            }
            this.pending.insert(target, proof);
        }
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}

#[cfg(feature = "hysteria")]
pub(crate) fn observe_proxy_target_datagram(
    datagram: AnyOutboundDatagram,
    context: &NetworkPoolContext,
) -> AnyOutboundDatagram {
    if context.path_id.is_none() || context.reporter.is_none() {
        return datagram;
    }
    Box::new(PathHealthTargetDatagram {
        inner: datagram,
        context: context.clone(),
        pending: HashMap::new(),
        pending_order: VecDeque::new(),
    })
}

pub(crate) fn observe_proxy_target_stream(
    stream: AnyStream,
    context: &NetworkPoolContext,
    destination: &SocksAddr,
    kind: crate::app::runtime_state::TrafficKind,
) -> AnyStream {
    let Some(proof) = context.target_response_proof(kind, destination) else {
        return stream;
    };
    Box::new(PathHealthStream {
        inner: stream,
        proof,
    })
}

pub(crate) type SharedNetworkStatus = Arc<tokio::sync::RwLock<NetworkStatus>>;

/// Runtime status is attached after the outbound graph has been constructed.
/// Proxy endpoint dials can then use current observations without pinning a
/// handler to the snapshot that existed during configuration loading.
#[derive(Clone, Default)]
pub(crate) struct NetworkPathSource {
    status: Arc<tokio::sync::RwLock<Option<SharedNetworkStatus>>>,
    traffic_reporter:
        Arc<tokio::sync::RwLock<Option<crate::app::runtime_state::TrafficReporter>>>,
}

impl Debug for NetworkPathSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkPathSource").finish_non_exhaustive()
    }
}

impl NetworkPathSource {
    pub(crate) async fn attach(&self, status: SharedNetworkStatus) {
        *self.status.write().await = Some(status);
    }

    pub(crate) async fn attach_traffic_reporter(
        &self,
        reporter: crate::app::runtime_state::TrafficReporter,
    ) {
        *self.traffic_reporter.write().await = Some(reporter);
    }

    pub(crate) async fn traffic_reporter(
        &self,
    ) -> Option<crate::app::runtime_state::TrafficReporter> {
        self.traffic_reporter.read().await.clone()
    }

    pub(crate) async fn snapshot(
        &self,
    ) -> Option<(
        u64,
        Vec<PathCandidateObservation>,
        bool,
        SharedNetworkStatus,
        NetworkIntentSnapshot,
    )> {
        let status = self.status.read().await.clone()?;
        let snapshot = status.write().await.path_planning_snapshot()?;
        Some((snapshot.0, snapshot.1, snapshot.2, status, snapshot.3))
    }
}

/// allows a proxy to get a connection to a remote server
#[async_trait]
pub trait RemoteConnector: Send + Sync + Debug {
    /// Current observed generation used for newly opened physical paths.
    /// Connectors without shared network observation return `None`.
    async fn network_generation(&self) -> Option<u64> {
        None
    }

    /// Paths on which an existing pooled connection remains eligible.
    /// Connectors without path-level metadata return a generation-only context.
    async fn connection_pool_context(
        &self,
        _iface: Option<&OutboundInterface>,
    ) -> NetworkPoolContext {
        NetworkPoolContext::for_generation(self.network_generation().await)
    }

    /// Opt in only when this connector can prove that a pathless pooled socket
    /// is a direct local loopback route. Unknown connectors stay fail-closed.
    #[doc(hidden)]
    fn supports_generation_only_local_route_pooling(&self) -> bool {
        false
    }

    /// Recommend an Hysteria2 UDP receive buffer for a connector-managed
    /// direct socket. Connectors that cannot safely tune their socket keep
    /// the operating-system default.
    #[cfg(feature = "hysteria")]
    #[doc(hidden)]
    fn recommended_hysteria2_udp_recv_buffer_size(
        &self,
        _quic_connections: usize,
    ) -> Option<usize> {
        None
    }

    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
    ) -> std::io::Result<AnyStream>;

    /// Establish a stream and return the path that actually won the dial.
    /// Connectors that cannot expose physical socket IDs must not propagate
    /// a caller-supplied *planned* path as evidence.
    async fn connect_stream_with_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
        mut pool_context: NetworkPoolContext,
    ) -> std::io::Result<(AnyStream, NetworkPoolContext)> {
        let stream = self
            .connect_stream(
                resolver,
                address,
                port,
                iface,
                #[cfg(target_os = "linux")]
                packet_mark,
            )
            .await?;
        pool_context.path_id = None;
        Ok((stream, pool_context))
    }

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
    ) -> std::io::Result<AnyOutboundDatagram>;

    /// Establish a datagram socket and return its physical path. Connectors
    /// without path awareness may retain generation-only planning metadata,
    /// but must clear caller-supplied planned path IDs.
    async fn connect_datagram_with_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
        mut pool_context: NetworkPoolContext,
    ) -> std::io::Result<(AnyOutboundDatagram, NetworkPoolContext)> {
        let datagram = self
            .connect_datagram(
                resolver,
                src,
                destination,
                iface,
                #[cfg(target_os = "linux")]
                packet_mark,
            )
            .await?;
        pool_context.path_id = None;
        Ok((datagram, pool_context))
    }

    /// Connect a datagram endpoint for Hysteria2 and optionally request an OS
    /// receive buffer size. Connectors that cannot apply an explicit size
    /// must return an error instead of silently ignoring the setting.
    #[cfg(feature = "hysteria")]
    async fn connect_datagram_with_recv_buffer_size_and_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
        options: UdpSocketConnectOptions,
    ) -> std::io::Result<(AnyOutboundDatagram, NetworkPoolContext)> {
        let UdpSocketConnectOptions {
            udp_recv_buffer_size,
            pool_context,
        } = options;
        if udp_recv_buffer_size.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "connector cannot apply the configured Hysteria2 UDP receive buffer size",
            ));
        }
        self.connect_datagram_with_pool_context(
            resolver,
            src,
            destination,
            iface,
            #[cfg(target_os = "linux")]
            packet_mark,
            pool_context,
        )
        .await
    }

    /// Expose the ordered proxy chain for HY2 pool identity. A physical
    /// interface alone cannot distinguish two relays using the same NIC.
    #[cfg(feature = "hysteria")]
    #[doc(hidden)]
    fn relay_hop(&self) -> Option<(&AnyOutboundHandler, &dyn RemoteConnector)> {
        None
    }

    /// Preserve this exact route for future port hops after a borrowed
    /// connector goes out of scope. Unsupported connectors fail before dial.
    #[cfg(feature = "hysteria")]
    #[doc(hidden)]
    fn clone_for_port_hopping(&self) -> Option<Arc<dyn RemoteConnector>> {
        None
    }

    /// Opt in when a connector can provide a Quinn socket without routing
    /// packets through the generic `Stream + Sink` datagram adapter.
    #[cfg(feature = "hysteria")]
    #[doc(hidden)]
    async fn connect_quinn_udp_socket_with_pool_context(
        &self,
        _resolver: ThreadSafeDNSResolver,
        _src: Option<SocketAddr>,
        _destination: SocksAddr,
        _iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] _packet_mark: Option<u32>,
        _pool_context: NetworkPoolContext,
    ) -> std::io::Result<Option<(Arc<dyn quinn::AsyncUdpSocket>, NetworkPoolContext)>>
    {
        Ok(None)
    }

    /// Establish an optional Quinn socket while honoring an explicit HY2
    /// receive buffer size. Keep the original method above for connector
    /// implementations that predate this option.
    #[cfg(feature = "hysteria")]
    #[doc(hidden)]
    async fn connect_quinn_udp_socket_with_recv_buffer_size_and_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] packet_mark: Option<u32>,
        options: UdpSocketConnectOptions,
    ) -> std::io::Result<Option<(Arc<dyn quinn::AsyncUdpSocket>, NetworkPoolContext)>>
    {
        let UdpSocketConnectOptions {
            udp_recv_buffer_size,
            pool_context,
        } = options;
        if udp_recv_buffer_size.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "connector cannot apply the configured Hysteria2 UDP receive buffer size",
            ));
        }
        self.connect_quinn_udp_socket_with_pool_context(
            resolver,
            src,
            destination,
            iface,
            #[cfg(target_os = "linux")]
            packet_mark,
            pool_context,
        )
        .await
    }
}

#[path = "proxy_connector/direct.rs"]
mod direct_connector;
pub use direct_connector::{DirectConnector, GLOBAL_DIRECT_CONNECTOR};

#[derive(Clone)]
pub struct ProxyConnector {
    proxy: AnyOutboundHandler,
    connector: Arc<dyn RemoteConnector>,
}

impl ProxyConnector {
    pub fn new(
        proxy: AnyOutboundHandler,
        connector: Box<dyn RemoteConnector>,
    ) -> Self {
        Self {
            proxy,
            connector: connector.into(),
        }
    }

    async fn connect_chained_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> std::io::Result<(AnyStream, Vec<NetworkPathId>)> {
        let sess = Session {
            network: Network::Tcp,
            typ: Type::Ignore,
            destination: SocksAddr::Domain(address.to_owned(), port),
            iface: iface.cloned(),
            #[cfg(target_os = "linux")]
            so_mark,
            ..Default::default()
        };

        trace!(
            "proxy connector `{}` connecting to {}:{}",
            self.proxy.name(),
            address,
            port
        );

        let stream = self
            .proxy
            .connect_stream_with_connector(&sess, resolver, self.connector.as_ref())
            .await
            .map_err(ReplyFailure::for_proxy_hop)?;
        let paths = stream.network_path_ids();
        let chained =
            ChainedStreamWrapper::new_with_network_path_ids(stream, paths.clone());
        chained.append_to_chain(self.proxy.name()).await;
        // Erase only after keeping a parallel path snapshot for callers using
        // `connect_stream_with_pool_context` at the next relay hop.
        Ok((Box::new(chained), paths))
    }

    async fn connect_chained_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> std::io::Result<(AnyOutboundDatagram, Vec<NetworkPathId>)> {
        let sess = Session {
            network: Network::Udp,
            typ: Type::Ignore,
            iface: iface.cloned(),
            destination: destination.clone(),
            #[cfg(target_os = "linux")]
            so_mark,
            ..Default::default()
        };
        let datagram = self
            .proxy
            .connect_datagram_with_connector(
                &sess,
                resolver,
                self.connector.as_ref(),
            )
            .await
            .map_err(ReplyFailure::for_proxy_hop)?;
        let path_ids = datagram.network_path_ids();
        let chained = ChainedDatagramWrapper::new_with_network_path_ids(
            datagram,
            path_ids.clone(),
        );
        chained.append_to_chain(self.proxy.name()).await;
        Ok((Box::new(chained), path_ids))
    }
}

impl Debug for ProxyConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConnector")
            .field("proxy", &self.proxy.name())
            .finish()
    }
}

#[async_trait]
impl RemoteConnector for ProxyConnector {
    #[cfg(feature = "hysteria")]
    fn relay_hop(&self) -> Option<(&AnyOutboundHandler, &dyn RemoteConnector)> {
        Some((&self.proxy, self.connector.as_ref()))
    }

    #[cfg(feature = "hysteria")]
    fn clone_for_port_hopping(&self) -> Option<Arc<dyn RemoteConnector>> {
        Some(Arc::new(self.clone()))
    }

    async fn network_generation(&self) -> Option<u64> {
        self.connector.network_generation().await
    }

    async fn connection_pool_context(
        &self,
        iface: Option<&OutboundInterface>,
    ) -> NetworkPoolContext {
        let mut context = self.connector.connection_pool_context(iface).await;
        context.direct_local_route_pooling_supported = false;
        context
    }

    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> std::io::Result<AnyStream> {
        self.connect_chained_stream(
            resolver,
            address,
            port,
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
        )
        .await
        .map(|(stream, _)| stream)
    }

    async fn connect_stream_with_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
        mut pool_context: NetworkPoolContext,
    ) -> std::io::Result<(AnyStream, NetworkPoolContext)> {
        let (stream, path_ids) = self
            .connect_chained_stream(
                resolver,
                address,
                port,
                iface,
                #[cfg(target_os = "linux")]
                so_mark,
            )
            .await?;
        // Never retain a pre-dial candidate when the completed physical
        // chain supplied no path evidence.
        pool_context.direct_local_route_pooling_supported = false;
        pool_context.record_connected_paths(&path_ids);
        Ok((stream, pool_context))
    }

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        _src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ) -> std::io::Result<AnyOutboundDatagram> {
        self.connect_chained_datagram(
            resolver,
            destination,
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
        )
        .await
        .map(|(datagram, _)| datagram)
    }

    async fn connect_datagram_with_pool_context(
        &self,
        resolver: ThreadSafeDNSResolver,
        _src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        #[cfg(target_os = "linux")] so_mark: Option<u32>,
        mut pool_context: NetworkPoolContext,
    ) -> std::io::Result<(AnyOutboundDatagram, NetworkPoolContext)> {
        let (datagram, path_ids) = self
            .connect_chained_datagram(
                resolver,
                destination,
                iface,
                #[cfg(target_os = "linux")]
                so_mark,
            )
            .await?;
        pool_context.direct_local_route_pooling_supported = false;
        pool_context.record_connected_paths(&path_ids);
        Ok((datagram, pool_context))
    }
}
