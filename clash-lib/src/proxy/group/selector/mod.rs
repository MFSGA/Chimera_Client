use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use tracing::warn;

use crate::{
    Error,
    app::{
        dispatcher::{BoxedChainedDatagram, BoxedChainedStream},
        dns::ThreadSafeDNSResolver,
        flow::{DirectPathSelection, NetworkPathId},
        remote_content_manager::providers::proxy_provider::ThreadSafeProxyProvider,
    },
    proxy::{
        AnyOutboundHandler, ConnectorType, DialWithConnector, HandlerCommonOptions,
        OutboundHandler, OutboundType, group::GroupProxyAPIResponse,
        utils::RemoteConnector,
    },
    session::Session,
};

#[async_trait]
pub trait SelectorControl {
    async fn select(&self, name: &str) -> Result<(), Error>;
    /// Apply an already validated selection only if nobody selected in between.
    #[cfg(feature = "mcp")]
    fn select_if_revision(&self, _revision: u64, _index: usize) -> bool {
        false
    }

    /// Read without touching a provider or changing the current selection.
    /// A controller without atomic provider snapshots cannot offer this view.
    async fn inspect(&self, _max_providers: usize) -> Option<SelectorSnapshot> {
        None
    }
    #[cfg(test)]
    async fn current(&self) -> String;
}

/// Ordered members and their revisions, for short-lived diagnostic comparisons.
pub struct SelectorSnapshot {
    pub(crate) revision: u64,
    pub(crate) provider_revisions: Vec<u64>,
    pub(crate) current: usize,
    pub(crate) members: Vec<AnyOutboundHandler>,
}

pub type ThreadSafeSelectorControl = Arc<dyn SelectorControl + Send + Sync>;

#[derive(Default, Clone)]
pub struct HandlerOptions {
    pub common_opts: HandlerCommonOptions,
    pub name: String,
    pub udp: bool,
}

#[derive(Clone)]
pub struct Handler {
    opts: HandlerOptions,
    providers: Vec<ThreadSafeProxyProvider>,
    // The fast path still reads one atomic. Publish the selection revision
    // and index together so a change away and back invalidates diagnostics.
    selection: Arc<AtomicU64>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selector")
            .field("name", &self.opts.name)
            .finish()
    }
}

/// One connection's immutable dynamic-group traversal. Changes to selectors,
/// fallback health, URL-test latency, or load-balance rotation only affect
/// subsequent captures, never a connection already being planned.
pub(crate) struct PinnedOutbound {
    pub(crate) handler: AnyOutboundHandler,
    pub(super) selector_chain: Vec<String>,
    selector_selection_identity: Vec<(String, String)>,
    pending_relay_depth: Option<usize>,
    pub(crate) feedback: super::smart::learning::Feedback,
}

impl PinnedOutbound {
    pub(crate) async fn capture(
        handler: AnyOutboundHandler,
        session: &Session,
    ) -> io::Result<Self> {
        Self::capture_inner(handler, session, 0).await
    }

    /// Resolve the association key without choosing new hops inside a Relay.
    /// A cached UDP sender already owns its connection to those hops.
    pub(crate) async fn capture_for_udp_packet(
        handler: AnyOutboundHandler,
        session: &Session,
        active: Option<&super::smart::learning::Feedback>,
    ) -> io::Result<Self> {
        Self::capture_until_relay(handler, session, 0, active).await
    }

    pub(crate) fn needs_relay_dial(&self) -> bool {
        self.pending_relay_depth.is_some()
    }

    pub(crate) async fn pin_relay_for_dial(
        &mut self,
        session: &Session,
    ) -> io::Result<()> {
        if let Some(depth) = self.pending_relay_depth {
            let relay = self
                .handler
                .try_as_group_handler()
                .and_then(GroupProxyAPIResponse::as_relay)
                .ok_or_else(|| io::Error::other("missing UDP relay hops"))?;
            self.handler = Box::pin(relay.pin_udp(session, depth)).await?;
            self.pending_relay_depth = None;
        }
        Ok(())
    }

    /// Nested captures only occur while validating the UDP hops of a
    /// Smart-selected relay. Carry the depth limit across relay boundaries.
    pub(super) async fn capture_inner(
        handler: AnyOutboundHandler,
        session: &Session,
        parent_depth: usize,
    ) -> io::Result<Self> {
        let mut pinned =
            Self::capture_until_relay(handler, session, parent_depth, None).await?;
        if pinned.needs_relay_dial() {
            pinned.pin_relay_for_dial(session).await?;
        }
        Ok(pinned)
    }

    async fn capture_until_relay(
        mut handler: AnyOutboundHandler,
        session: &Session,
        parent_depth: usize,
        active: Option<&super::smart::learning::Feedback>,
    ) -> io::Result<Self> {
        let mut selector_chain = Vec::new();
        let mut selector_selection_identity = Vec::new();
        let mut track_selector_selections = true;
        let mut visited = Vec::<AnyOutboundHandler>::new();
        let mut check_smart_udp = parent_depth > 0;
        let mut feedback = super::smart::learning::Feedback::default();
        loop {
            let proto = handler.proto();
            if !matches!(
                proto,
                OutboundType::Selector
                    | OutboundType::Fallback
                    | OutboundType::UrlTest
                    | OutboundType::Smart
                    | OutboundType::LoadBalance
            ) {
                let mut pending_relay_depth = None;
                if check_smart_udp && matches!(proto, OutboundType::Relay) {
                    let depth = parent_depth + visited.len() + 1;
                    if depth > 16 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "relay chain exceeds maximum depth",
                        ));
                    }
                    pending_relay_depth = Some(depth);
                } else if check_smart_udp && !handler.support_udp().await {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "selected Smart proxy does not support UDP",
                    ));
                }
                // Direct and reject outcomes say nothing about proxy quality.
                if matches!(proto, OutboundType::Direct | OutboundType::Reject) {
                    feedback.skip_learning();
                }
                return Ok(Self {
                    feedback,
                    handler,
                    selector_chain,
                    selector_selection_identity,
                    pending_relay_depth,
                });
            }
            if parent_depth + visited.len() >= 16
                || visited.iter().any(|prior| Arc::ptr_eq(prior, &handler))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxy group chain is cyclic or exceeds maximum depth",
                ));
            }
            let group = handler.try_as_group_handler().ok_or_else(|| {
                io::Error::other(format!(
                    "group `{}` does not expose its selected proxy",
                    handler.name()
                ))
            })?;
            // Smart requires a UDP-capable leaf. A capability preview of a
            // nested group can differ from the actual per-session choice and
            // would stall round-robin forever on an unsupported member.
            if matches!(proto, OutboundType::Smart)
                && session.network == crate::session::Network::Udp
            {
                check_smart_udp = true;
            }
            if check_smart_udp && !group.permits_udp_selection() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "UDP disabled in Smart group selection",
                ));
            }
            let selected = if let Some(smart) = group.as_smart() {
                smart.capture(session, &mut feedback, active).await?
            } else {
                group.select_proxy_for_connection(session).await?
            };
            if track_selector_selections && matches!(proto, OutboundType::Selector) {
                selector_selection_identity
                    .push((handler.name().to_owned(), selected.name().to_owned()));
            } else {
                // Once an automatic group chooses a branch, downstream
                // selectors are not part of the user's direct selection path.
                track_selector_selections = false;
            }
            selector_chain.push(handler.name().to_owned());
            visited.push(handler);
            handler = selected;
        }
    }

    /// Identifies the direct selections made by manual Selector groups.
    ///
    /// Automatic group leaf changes do not alter this value, so UDP owners do
    /// not retire sessions for Fallback, URL-test, or LoadBalance decisions.
    pub(crate) fn selection_identity(&self) -> Vec<(String, String)> {
        self.selector_selection_identity.clone()
    }

    pub(crate) async fn append_stream_chain(&self, stream: &BoxedChainedStream) {
        for name in self.selector_chain.iter().rev() {
            stream.append_to_chain(name).await;
        }
    }

    pub(crate) async fn append_datagram_chain(
        &self,
        datagram: &BoxedChainedDatagram,
    ) {
        for name in self.selector_chain.iter().rev() {
            datagram.append_to_chain(name).await;
        }
    }
}

impl Handler {
    pub async fn new(
        opts: HandlerOptions,
        providers: Vec<ThreadSafeProxyProvider>,
        selected: Option<String>,
    ) -> Self {
        let mut proxies = get_proxies_from_providers(&providers).await;
        if proxies.is_empty() {
            warn!("selector `{}` initialized with empty providers", opts.name);
        }

        let selected_index = selected
            .and_then(|s| proxies.iter().position(|p| p.name() == s))
            .unwrap_or(0) as u32;

        proxies.clear();

        Self {
            opts,
            providers,
            selection: Arc::new(AtomicU64::new(u64::from(selected_index))),
        }
    }

    async fn selected_proxy(&self, touch: bool) -> io::Result<AnyOutboundHandler> {
        // GLOBAL may include every subscription. Resolve the flat selection
        // index without waking unrelated providers or cloning later lists.
        let current_index = self.selection.load(Ordering::Relaxed) as u32 as usize;
        let mut offset = current_index;
        let mut fallback = None;
        for source in &self.providers {
            let provider = source.read().await;
            let proxies = provider.proxies().await;
            if let Some(proxy) = proxies.get(offset) {
                if touch {
                    provider.touch().await;
                }
                return Ok(proxy.clone());
            }
            if fallback.is_none()
                && let Some(first) = proxies.first()
            {
                fallback = Some((source, first.clone()));
            }
            offset -= proxies.len();
        }

        let Some((source, first)) = fallback else {
            return Err(io::Error::other(format!(
                "selector `{}` has no proxies",
                self.name()
            )));
        };
        warn!(
            "selector `{}` selected index {} out of bounds, fallback to first proxy",
            self.name(),
            current_index
        );
        if touch {
            source.read().await.touch().await;
        }
        Ok(first)
    }
}

async fn get_proxies_from_providers(
    providers: &[ThreadSafeProxyProvider],
) -> Vec<AnyOutboundHandler> {
    let mut proxies = Vec::new();
    for provider in providers {
        proxies.extend(provider.read().await.proxies().await);
    }
    proxies
}

impl DialWithConnector for Handler {}

#[async_trait]
impl SelectorControl for Handler {
    async fn select(&self, name: &str) -> Result<(), Error> {
        let proxies = get_proxies_from_providers(&self.providers).await;
        if let Some(index) = proxies.iter().position(|p| p.name() == name) {
            let index = u32::try_from(index)
                .map_err(|_| Error::Operation("selector index too large".into()))?;
            self.selection
                .update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                    let revision = ((old >> 32) as u32).saturating_add(1);
                    (u64::from(revision) << 32) | u64::from(index)
                });
            Ok(())
        } else {
            Err(Error::Operation(format!("proxy {name} not found")))
        }
    }

    #[cfg(feature = "mcp")]
    fn select_if_revision(&self, revision: u64, index: usize) -> bool {
        let Ok(index) = u32::try_from(index) else {
            return false;
        };
        let old = self.selection.load(Ordering::Acquire);
        if old >> 32 != revision || revision >= u64::from(u32::MAX) - 1 {
            return false;
        }
        self.selection
            .compare_exchange(
                old,
                ((revision + 1) << 32) | u64::from(index),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    async fn inspect(&self, max_providers: usize) -> Option<SelectorSnapshot> {
        if self.providers.len() > max_providers {
            return None;
        }
        let before = self.selection.load(Ordering::Relaxed);
        if before >> 32 == u64::from(u32::MAX) {
            return None;
        }
        let mut members = Vec::new();
        let mut provider_revisions = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            let snapshot = provider.read().await.strict_content_snapshot().await?;
            provider_revisions.push(snapshot.revision);
            members.extend(snapshot.proxies);
        }
        if before != self.selection.load(Ordering::Relaxed) || members.is_empty() {
            return None;
        }
        let index = before as u32 as usize;
        Some(SelectorSnapshot {
            revision: before >> 32,
            provider_revisions,
            current: if index < members.len() { index } else { 0 },
            members,
        })
    }

    #[cfg(test)]
    async fn current(&self) -> String {
        let proxies = get_proxies_from_providers(&self.providers).await;
        proxies
            .get(self.selection.load(Ordering::Relaxed) as u32 as usize)
            .map(|p| p.name().to_owned())
            .unwrap_or_default()
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Selector
    }

    async fn support_udp(&self) -> bool {
        if !self.permits_udp_selection() {
            return false;
        }
        match self.selected_proxy(false).await {
            Ok(proxy) => proxy.support_udp().await,
            Err(_) => false,
        }
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let selected = self.selected_proxy(true).await?;
        let s = selected.connect_stream(sess, resolver).await?;
        s.append_to_chain(self.name()).await;
        Ok(s)
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        let selected = self.selected_proxy(true).await?;
        let d = selected.connect_datagram(sess, resolver).await?;
        d.append_to_chain(self.name()).await;
        Ok(d)
    }

    async fn connect_stream_with_path_selection_result(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        selection: &DirectPathSelection,
    ) -> io::Result<(BoxedChainedStream, Option<NetworkPathId>)> {
        let selected = self.selected_proxy(true).await?;
        let (stream, path_id) = selected
            .connect_stream_with_path_selection_result(sess, resolver, selection)
            .await?;
        stream.append_to_chain(self.name()).await;
        Ok((stream, path_id))
    }

    async fn connect_datagram_with_path_selection(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        selection: &DirectPathSelection,
    ) -> io::Result<BoxedChainedDatagram> {
        let selected = self.selected_proxy(true).await?;
        let datagram = selected
            .connect_datagram_with_path_selection(sess, resolver, selection)
            .await?;
        datagram.append_to_chain(self.name()).await;
        Ok(datagram)
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let s = self
            .selected_proxy(true)
            .await?
            .connect_stream_with_connector(sess, resolver, connector)
            .await?;
        s.append_to_chain(self.name()).await;
        Ok(s)
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedDatagram> {
        self.selected_proxy(true)
            .await?
            .connect_datagram_with_connector(sess, resolver, connector)
            .await
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn permits_udp_selection(&self) -> bool {
        self.opts.udp
    }

    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        get_proxies_from_providers(&self.providers).await
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        self.selected_proxy(false).await.ok()
    }

    async fn select_proxy_for_connection(
        &self,
        _session: &Session,
    ) -> io::Result<AnyOutboundHandler> {
        self.selected_proxy(true).await
    }

    fn get_latency_test_url(&self) -> Option<String> {
        self.opts.common_opts.url.clone()
    }

    fn icon(&self) -> Option<String> {
        self.opts.common_opts.icon.clone()
    }
}

#[cfg(test)]
mod path_selection_tests {
    use std::{
        collections::HashMap,
        io,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };

    use async_trait::async_trait;
    use erased_serde::Serialize;
    use futures::{Sink, Stream};
    use tokio::sync::RwLock;

    use crate::{
        app::{
            dispatcher::{
                BoxedChainedDatagram, BoxedChainedStream, ChainedDatagramWrapper,
                ChainedStreamWrapper,
            },
            dns::ThreadSafeDNSResolver,
            flow::{
                AddressFamily, DirectPathSelection, InterfaceId, InterfaceKind,
                NetworkPath, NetworkPathId,
            },
            remote_content_manager::{
                ProxyManager,
                providers::{
                    Provider, ProviderType, ProviderVehicleType,
                    proxy_provider::{ProxyProvider, ThreadSafeProxyProvider},
                },
            },
        },
        config::internal::proxy::LoadBalanceStrategy,
        proxy::{
            AnyOutboundHandler, DialWithConnector, OutboundHandler, OutboundType,
            datagram::UdpPacket, utils::test_utils::noop::NoopResolver,
        },
        session::{Session, SocksAddr},
    };

    use super::{Handler, HandlerOptions, PinnedOutbound, SelectorControl};

    struct TestProvider {
        nodes: Vec<AnyOutboundHandler>,
        touches: AtomicUsize,
    }

    #[async_trait]
    impl Provider for TestProvider {
        fn name(&self) -> &str {
            "test"
        }
        fn vehicle_type(&self) -> ProviderVehicleType {
            ProviderVehicleType::Compatible
        }
        fn typ(&self) -> ProviderType {
            ProviderType::Proxy
        }
        async fn initialize(&self) -> io::Result<()> {
            Ok(())
        }
        async fn update(&self) -> io::Result<()> {
            Ok(())
        }
        async fn as_map(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
            HashMap::new()
        }
    }

    #[async_trait]
    impl ProxyProvider for TestProvider {
        async fn proxies(&self) -> Vec<AnyOutboundHandler> {
            self.nodes.clone()
        }
        async fn touch(&self) {
            self.touches.fetch_add(1, Ordering::Relaxed);
        }
        async fn healthcheck(&self) {}
    }

    struct IdleDatagram;

    impl Stream for IdleDatagram {
        type Item = UdpPacket;
        fn poll_next(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            Poll::Pending
        }
    }

    impl Sink<UdpPacket> for IdleDatagram {
        type Error = io::Error;
        fn poll_ready(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(self: Pin<&mut Self>, _: UdpPacket) -> io::Result<()> {
            Ok(())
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
    struct PathMock {
        name: &'static str,
        reported_path: Option<NetworkPathId>,
        tcp_path_calls: AtomicUsize,
        udp_path_calls: AtomicUsize,
    }

    fn mock_node(name: &'static str) -> Arc<PathMock> {
        Arc::new(PathMock {
            name,
            reported_path: None,
            tcp_path_calls: AtomicUsize::new(0),
            udp_path_calls: AtomicUsize::new(0),
        })
    }

    fn provider_for(nodes: Vec<AnyOutboundHandler>) -> Arc<RwLock<TestProvider>> {
        Arc::new(RwLock::new(TestProvider {
            nodes,
            touches: AtomicUsize::new(0),
        }))
    }

    #[tokio::test]
    async fn global_only_wakes_the_selected_provider() {
        use crate::proxy::group::GroupProxyAPIResponse;
        let first = provider_for(vec![mock_node("A"), mock_node("B")]);
        let second = provider_for(vec![mock_node("C")]);
        let selector = Handler::new(
            HandlerOptions {
                name: "GLOBAL".into(),
                udp: true,
                ..Default::default()
            },
            vec![provider_for(vec![]), first.clone(), second.clone()],
            None,
        )
        .await;
        selector.select("C").await.unwrap();
        let _ = selector.as_map().await;
        let _ = selector.support_udp().await;
        assert_eq!(first.read().await.touches.load(Ordering::Relaxed), 0);
        assert_eq!(second.read().await.touches.load(Ordering::Relaxed), 0);
        let session = Session::default();
        assert_eq!(
            selector
                .select_proxy_for_connection(&session)
                .await
                .unwrap()
                .name(),
            "C"
        );
        assert_eq!(first.read().await.touches.load(Ordering::Relaxed), 0);
        assert_eq!(second.read().await.touches.load(Ordering::Relaxed), 1);

        // A provider refresh invalidates the index. Only wake the fallback.
        second.write().await.nodes.clear();
        assert_eq!(
            selector
                .select_proxy_for_connection(&session)
                .await
                .unwrap()
                .name(),
            "A"
        );
        assert_eq!(first.read().await.touches.load(Ordering::Relaxed), 1);
        assert_eq!(second.read().await.touches.load(Ordering::Relaxed), 1);
    }

    impl DialWithConnector for PathMock {}

    #[async_trait]
    impl OutboundHandler for PathMock {
        fn name(&self) -> &str {
            self.name
        }
        fn proto(&self) -> OutboundType {
            if self.name == "DIRECT" {
                OutboundType::Direct
            } else {
                OutboundType::Vless
            }
        }
        async fn connect_stream(
            &self,
            _: &Session,
            _: ThreadSafeDNSResolver,
        ) -> io::Result<BoxedChainedStream> {
            let (stream, _other) = tokio::io::duplex(64);
            Ok(Box::new(ChainedStreamWrapper::new(stream)))
        }
        async fn connect_datagram(
            &self,
            _: &Session,
            _: ThreadSafeDNSResolver,
        ) -> io::Result<BoxedChainedDatagram> {
            Ok(Box::new(ChainedDatagramWrapper::new(IdleDatagram)))
        }
        async fn connect_stream_with_path_selection_result(
            &self,
            _: &Session,
            _: ThreadSafeDNSResolver,
            _: &DirectPathSelection,
        ) -> io::Result<(BoxedChainedStream, Option<NetworkPathId>)> {
            self.tcp_path_calls.fetch_add(1, Ordering::SeqCst);
            let (stream, _other) = tokio::io::duplex(64);
            Ok((
                Box::new(ChainedStreamWrapper::new_with_network_path_id(
                    stream,
                    self.reported_path.clone(),
                )),
                self.reported_path.clone(),
            ))
        }
        async fn connect_datagram_with_path_selection(
            &self,
            _: &Session,
            _: ThreadSafeDNSResolver,
            _: &DirectPathSelection,
        ) -> io::Result<BoxedChainedDatagram> {
            self.udp_path_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(ChainedDatagramWrapper::new_with_network_path_id(
                IdleDatagram,
                self.reported_path.clone(),
            )))
        }
    }

    #[tokio::test]
    async fn selector_forwards_tcp_and_udp_path_selection_and_preserves_observed_path()
     {
        let path_id = NetworkPathId {
            interface: InterfaceId {
                name: "en0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("192.0.2.10".parse().unwrap()),
            network_generation: 7,
        };
        let selected_path = NetworkPath {
            id: path_id.clone(),
            interface_kind: InterfaceKind::Ethernet,
            source_address: path_id.source_address,
            scope_id: None,
            gateway: None,
        };
        let selection = DirectPathSelection {
            ipv4: Some(selected_path.clone()),
            ipv4_candidates: vec![selected_path],
            network_generation: 7,
            required: true,
            ..Default::default()
        };
        let direct = Arc::new(PathMock {
            name: "DIRECT",
            reported_path: Some(path_id.clone()),
            tcp_path_calls: AtomicUsize::new(0),
            udp_path_calls: AtomicUsize::new(0),
        });
        let proxy = Arc::new(PathMock {
            name: "PROXY",
            reported_path: None,
            tcp_path_calls: AtomicUsize::new(0),
            udp_path_calls: AtomicUsize::new(0),
        });
        let provider: ThreadSafeProxyProvider =
            provider_for(vec![direct.clone(), proxy.clone()]);
        let selector = Handler::new(
            HandlerOptions {
                name: "SELECT".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![provider],
            Some("DIRECT".to_owned()),
        )
        .await;
        let session = Session {
            destination: SocksAddr::Ip("198.51.100.10:443".parse().unwrap()),
            ..Default::default()
        };
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);

        let (stream, tcp_path) = selector
            .connect_stream_with_path_selection_result(
                &session,
                resolver.clone(),
                &selection,
            )
            .await
            .unwrap();
        assert_eq!(tcp_path, Some(path_id.clone()));
        assert_eq!(stream.network_path_ids(), vec![path_id.clone()]);
        let datagram = selector
            .connect_datagram_with_path_selection(
                &session,
                resolver.clone(),
                &selection,
            )
            .await
            .unwrap();
        assert_eq!(datagram.network_path_ids(), vec![path_id]);
        assert_eq!(direct.tcp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct.udp_path_calls.load(Ordering::SeqCst), 1);

        selector.select("PROXY").await.unwrap();
        let (stream, tcp_path) = selector
            .connect_stream_with_path_selection_result(
                &session,
                resolver.clone(),
                &selection,
            )
            .await
            .unwrap();
        assert!(tcp_path.is_none());
        assert!(stream.network_path_ids().is_empty());
        let datagram = selector
            .connect_datagram_with_path_selection(&session, resolver, &selection)
            .await
            .unwrap();
        assert!(datagram.network_path_ids().is_empty());
        assert_eq!(proxy.tcp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(proxy.udp_path_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn pinned_selector_ignores_later_switch_for_tcp_and_udp() {
        let direct = Arc::new(PathMock {
            name: "DIRECT",
            reported_path: None,
            tcp_path_calls: AtomicUsize::new(0),
            udp_path_calls: AtomicUsize::new(0),
        });
        let proxy = Arc::new(PathMock {
            name: "PROXY",
            reported_path: None,
            tcp_path_calls: AtomicUsize::new(0),
            udp_path_calls: AtomicUsize::new(0),
        });
        let provider: ThreadSafeProxyProvider =
            provider_for(vec![direct.clone(), proxy.clone()]);
        let selector = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "SELECT".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider],
                Some("DIRECT".to_owned()),
            )
            .await,
        );
        let selected: AnyOutboundHandler = selector.clone();
        // Both connection plans capture DIRECT before an unrelated task
        // changes the selector. The actual dial must not re-read the selector.
        let pinned_tcp =
            PinnedOutbound::capture(selected.clone(), &Session::default())
                .await
                .unwrap();
        let pinned_udp =
            PinnedOutbound::capture(selected.clone(), &Session::default())
                .await
                .unwrap();
        assert_eq!(pinned_tcp.handler.name(), "DIRECT");
        assert_eq!(pinned_udp.handler.name(), "DIRECT");
        assert_eq!(
            pinned_udp.selection_identity(),
            [("SELECT".to_owned(), "DIRECT".to_owned())]
        );
        selector.select("PROXY").await.unwrap();

        let session = Session {
            destination: SocksAddr::Ip("198.51.100.10:443".parse().unwrap()),
            ..Default::default()
        };
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let selection = DirectPathSelection::default();
        let (stream, _) = pinned_tcp
            .handler
            .connect_stream_with_path_selection_result(
                &session,
                resolver.clone(),
                &selection,
            )
            .await
            .unwrap();
        pinned_tcp.append_stream_chain(&stream).await;
        assert_eq!(stream.chain().snapshot().await, ["SELECT"]);
        let datagram = pinned_udp
            .handler
            .connect_datagram_with_path_selection(
                &session,
                resolver.clone(),
                &selection,
            )
            .await
            .unwrap();
        pinned_udp.append_datagram_chain(&datagram).await;
        assert_eq!(datagram.chain().snapshot().await, ["SELECT"]);
        assert_eq!(direct.tcp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct.udp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(proxy.tcp_path_calls.load(Ordering::SeqCst), 0);
        assert_eq!(proxy.udp_path_calls.load(Ordering::SeqCst), 0);

        let next = PinnedOutbound::capture(selected, &Session::default())
            .await
            .unwrap();
        assert_eq!(next.handler.name(), "PROXY");
        assert_eq!(
            next.selection_identity(),
            [("SELECT".to_owned(), "PROXY".to_owned())]
        );
        let (stream, _) = next
            .handler
            .connect_stream_with_path_selection_result(
                &session, resolver, &selection,
            )
            .await
            .unwrap();
        next.append_stream_chain(&stream).await;
        assert_eq!(stream.chain().snapshot().await, ["SELECT"]);
        assert_eq!(proxy.tcp_path_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nested_selectors_pin_leaf_and_preserve_chain_order() {
        let direct: AnyOutboundHandler = Arc::new(PathMock {
            name: "DIRECT",
            reported_path: None,
            tcp_path_calls: AtomicUsize::new(0),
            udp_path_calls: AtomicUsize::new(0),
        });
        let proxy: AnyOutboundHandler = Arc::new(PathMock {
            name: "PROXY",
            reported_path: None,
            tcp_path_calls: AtomicUsize::new(0),
            udp_path_calls: AtomicUsize::new(0),
        });
        let inner = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "INNER".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(vec![direct, proxy])],
                Some("DIRECT".to_owned()),
            )
            .await,
        );
        let outer: AnyOutboundHandler = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "OUTER".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(vec![inner.clone()])],
                None,
            )
            .await,
        );
        let pinned = PinnedOutbound::capture(outer.clone(), &Session::default())
            .await
            .unwrap();
        assert_eq!(
            pinned.selection_identity(),
            [
                ("OUTER".to_owned(), "INNER".to_owned()),
                ("INNER".to_owned(), "DIRECT".to_owned()),
            ]
        );
        inner.select("PROXY").await.unwrap();
        assert_eq!(pinned.handler.name(), "DIRECT");
        let next = PinnedOutbound::capture(outer, &Session::default())
            .await
            .unwrap();
        assert_eq!(next.handler.name(), "PROXY");
        assert_ne!(
            pinned.selection_identity(),
            next.selection_identity(),
            "a nested manual selector change must remain observable"
        );
        let session = Session::default();
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let (stream, _) = pinned
            .handler
            .connect_stream_with_path_selection_result(
                &session,
                resolver,
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        pinned.append_stream_chain(&stream).await;
        assert_eq!(stream.chain().snapshot().await, ["INNER", "OUTER"]);
    }

    #[tokio::test]
    async fn fallback_health_change_does_not_change_captured_tcp_or_udp() {
        let a = mock_node("A");
        let b = mock_node("B");
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let manager = ProxyManager::new(resolver.clone(), None);
        manager.report_alive("A", true).await;
        manager.report_alive("B", true).await;
        let group: AnyOutboundHandler =
            Arc::new(crate::proxy::group::fallback::Handler::new(
                crate::proxy::group::fallback::HandlerOptions {
                    name: "FALLBACK".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(vec![a.clone(), b.clone()])],
                manager.clone(),
            ));
        let session = Session::default();
        let pinned_tcp = PinnedOutbound::capture(group.clone(), &session)
            .await
            .unwrap();
        let pinned_udp = PinnedOutbound::capture(group.clone(), &session)
            .await
            .unwrap();
        assert_eq!(pinned_tcp.handler.name(), "A");
        assert_eq!(pinned_udp.handler.name(), "A");
        manager.report_alive("A", false).await;
        let later = PinnedOutbound::capture(group, &session).await.unwrap();
        assert_eq!(later.handler.name(), "B");
        let (stream, _) = pinned_tcp
            .handler
            .connect_stream_with_path_selection_result(
                &session,
                resolver.clone(),
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        pinned_tcp.append_stream_chain(&stream).await;
        assert_eq!(stream.chain().snapshot().await, ["FALLBACK"]);
        let datagram = pinned_udp
            .handler
            .connect_datagram_with_path_selection(
                &session,
                resolver.clone(),
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        pinned_udp.append_datagram_chain(&datagram).await;
        assert_eq!(datagram.chain().snapshot().await, ["FALLBACK"]);
        assert_eq!(a.tcp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(a.udp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(b.tcp_path_calls.load(Ordering::SeqCst), 0);
        let (stream, _) = later
            .handler
            .connect_stream_with_path_selection_result(
                &session,
                resolver,
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        later.append_stream_chain(&stream).await;
        assert_eq!(stream.chain().snapshot().await, ["FALLBACK"]);
        assert_eq!(b.tcp_path_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn urltest_latency_change_does_not_change_captured_outbound() {
        let a = mock_node("A");
        let b = mock_node("B");
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let manager = ProxyManager::new(resolver.clone(), None);
        manager
            .report_delay("A", true, Some(Duration::from_millis(10)))
            .await;
        manager
            .report_delay("B", true, Some(Duration::from_millis(150)))
            .await;
        let group: AnyOutboundHandler =
            Arc::new(crate::proxy::group::urltest::Handler::new(
                crate::proxy::group::urltest::HandlerOptions {
                    name: "URLTEST".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                0,
                vec![provider_for(vec![a.clone(), b.clone()])],
                manager.clone(),
            ));
        let session = Session::default();
        let pinned_tcp = PinnedOutbound::capture(group.clone(), &session)
            .await
            .unwrap();
        let pinned_udp = PinnedOutbound::capture(group.clone(), &session)
            .await
            .unwrap();
        assert_eq!(pinned_tcp.handler.name(), "A");
        assert_eq!(pinned_udp.handler.name(), "A");
        manager
            .report_delay("A", true, Some(Duration::from_millis(300)))
            .await;
        manager
            .report_delay("B", true, Some(Duration::from_millis(5)))
            .await;
        let later = PinnedOutbound::capture(group, &session).await.unwrap();
        assert_eq!(later.handler.name(), "B");
        let (stream, _) = pinned_tcp
            .handler
            .connect_stream_with_path_selection_result(
                &session,
                resolver.clone(),
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        pinned_tcp.append_stream_chain(&stream).await;
        assert_eq!(stream.chain().snapshot().await, ["URLTEST"]);
        let datagram = pinned_udp
            .handler
            .connect_datagram_with_path_selection(
                &session,
                resolver.clone(),
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        pinned_udp.append_datagram_chain(&datagram).await;
        assert_eq!(datagram.chain().snapshot().await, ["URLTEST"]);
        assert_eq!(a.tcp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(a.udp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(b.tcp_path_calls.load(Ordering::SeqCst), 0);
        let (stream, _) = later
            .handler
            .connect_stream_with_path_selection_result(
                &session,
                resolver,
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        later.append_stream_chain(&stream).await;
        assert_eq!(b.tcp_path_calls.load(Ordering::SeqCst), 1);
    }

    fn smart_node(name: &str, udp: bool) -> AnyOutboundHandler {
        use crate::proxy::socks::outbound;
        Arc::new(outbound::Handler::new(outbound::HandlerOptions {
            name: name.into(),
            common_opts: Default::default(),
            server: "127.0.0.1".into(),
            port: 0,
            user: None,
            password: None,
            udp,
            tls_client: None,
        }))
    }

    fn learning_group(
        name: &str,
        members: Vec<AnyOutboundHandler>,
        manager: &ProxyManager,
    ) -> AnyOutboundHandler {
        use crate::proxy::group::smart;
        Arc::new(smart::Handler::new(
            smart::HandlerOptions {
                name: name.into(),
                udp: true,
                ..Default::default()
            },
            0,
            vec![provider_for(members)],
            manager.clone(),
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn smart_live_trend_changes_the_next_dial_after_warmup() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        for (name, ms) in [("A", 10), ("B", 22)] {
            manager
                .report_delay(name, true, Some(Duration::from_millis(ms)))
                .await;
        }
        let session = Session::default();
        for (samples, expected) in [
            ([20, 30, 40, 50], "B"),
            ([50, 40, 30, 20], "A"),
            ([30, 30, 30, 30], "A"),
            ([30, 30, 5000, 30], "A"),
        ] {
            let group = learning_group(
                "smart",
                vec![smart_node("A", true), smart_node("B", true)],
                &manager,
            );
            for ms in samples {
                let pinned = PinnedOutbound::capture(group.clone(), &session)
                    .await
                    .unwrap();
                assert_eq!(pinned.handler.name(), "A");
                pinned.feedback.success(Duration::from_millis(ms));
            }
            let next = PinnedOutbound::capture(group, &session).await.unwrap();
            assert_eq!(next.handler.name(), expected, "{samples:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn smart_live_retries_older_failures_before_recent_ones() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let group = learning_group(
            "smart",
            vec![smart_node("A", true), smart_node("B", true)],
            &manager,
        );
        let session = Session::default();
        let capture = || PinnedOutbound::capture(group.clone(), &session);
        // Concurrent dials are all attributed to A, even after it loses.
        let mut pending = Vec::new();
        for _ in 0..3 {
            pending.push(capture().await.unwrap());
        }
        for dial in pending {
            assert_eq!(dial.handler.name(), "A");
            dial.feedback
                .failure(&io::ErrorKind::ConnectionReset.into());
        }
        tokio::time::advance(Duration::from_secs(20)).await;
        for _ in 0..2 {
            let dial = capture().await.unwrap();
            assert_eq!(dial.handler.name(), "B");
            dial.feedback
                .failure(&io::ErrorKind::ConnectionReset.into());
        }
        // A has more failures, but its penalty has aged from 14 to 3.5.
        assert_eq!(capture().await.unwrap().handler.name(), "A");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_live_feedback_is_scoped_to_the_captured_group_and_transport() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let a = smart_node("A", true);
        let b = smart_node("B", true);
        let group = learning_group("smart", vec![a.clone(), b.clone()], &manager);
        let other = learning_group("other", vec![a, b], &manager);
        manager
            .report_delay("A", true, Some(Duration::from_millis(10)))
            .await;
        manager
            .report_delay("B", true, Some(Duration::from_millis(50)))
            .await;
        let session = Session::default();
        let capture = |g| PinnedOutbound::capture(g, &session);
        let pending = capture(group.clone()).await.unwrap();
        for _ in 0..2 {
            let pinned = capture(group.clone()).await.unwrap();
            assert_eq!(pinned.handler.name(), "A");
            pinned
                .feedback
                .failure(&io::ErrorKind::ConnectionReset.into());
        }
        assert_eq!(pending.handler.name(), "A");
        assert_eq!(capture(group.clone()).await.unwrap().handler.name(), "B");
        assert_eq!(capture(other).await.unwrap().handler.name(), "A");
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        assert_eq!(
            PinnedOutbound::capture(group.clone(), &udp)
                .await
                .unwrap()
                .handler
                .name(),
            "A"
        );
        assert!(manager.alive("A").await);
        assert_eq!(manager.delay_history("A").await.len(), 1);
        tokio::time::advance(Duration::from_secs(31)).await;
        assert_eq!(capture(group).await.unwrap().handler.name(), "A");
    }

    #[tokio::test]
    async fn smart_live_udp_does_not_promote_a_tcp_only_member() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let group = learning_group(
            "smart",
            vec![smart_node("A", true), smart_node("B", false)],
            &manager,
        );
        manager
            .report_delay("A", true, Some(Duration::from_millis(10)))
            .await;
        manager
            .report_delay("B", true, Some(Duration::from_millis(20)))
            .await;
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        for _ in 0..6 {
            let pinned = PinnedOutbound::capture(group.clone(), &udp).await.unwrap();
            assert_eq!(pinned.handler.name(), "A");
            pinned.feedback.success(Duration::from_millis(100));
        }
    }

    #[tokio::test]
    async fn smart_live_udp_skips_a_pool_with_no_udp_members() {
        use crate::proxy::group::loadbalance;
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let pool: AnyOutboundHandler = Arc::new(loadbalance::Handler::new(
            loadbalance::HandlerOptions {
                name: "pool".into(),
                udp: true,
                strategy: LoadBalanceStrategy::RoundRobin,
                ..Default::default()
            },
            vec![provider_for(vec![
                smart_node("B", false),
                smart_node("C", false),
            ])],
            manager.clone(),
        ));
        let manual = Handler::new(
            HandlerOptions {
                name: "manual".into(),
                udp: true,
                ..Default::default()
            },
            vec![provider_for(vec![smart_node("F", false)])],
            None,
        )
        .await;
        let nested = learning_group(
            "child",
            vec![
                smart_node("D", false),
                smart_node("E", true),
                Arc::new(manual),
            ],
            &manager,
        );
        manager.report_alive("E", false).await;
        let group = learning_group(
            "smart",
            vec![smart_node("A", true), pool, nested],
            &manager,
        );
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        for _ in 0..6 {
            let pinned = PinnedOutbound::capture(group.clone(), &udp).await.unwrap();
            assert_eq!(pinned.handler.name(), "A");
            pinned.feedback.success(Duration::from_millis(400));
        }
        manager.report_alive("E", true).await;
        let pinned = PinnedOutbound::capture(group, &udp).await.unwrap();
        assert_eq!(pinned.handler.name(), "E");
    }

    #[tokio::test]
    async fn smart_live_udp_reuse_skips_other_member_scores() {
        #[derive(Debug, Default)]
        struct Other(AtomicUsize);
        impl DialWithConnector for Other {}
        #[async_trait]
        impl OutboundHandler for Other {
            fn name(&self) -> &str {
                self.0.fetch_add(1, Ordering::Relaxed);
                "other"
            }
            fn proto(&self) -> OutboundType {
                OutboundType::Vless
            }
            async fn connect_stream(
                &self,
                _: &Session,
                _: ThreadSafeDNSResolver,
            ) -> io::Result<BoxedChainedStream> {
                unreachable!()
            }
            async fn connect_datagram(
                &self,
                _: &Session,
                _: ThreadSafeDNSResolver,
            ) -> io::Result<BoxedChainedDatagram> {
                unreachable!()
            }
        }

        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let other = Arc::new(Other::default());
        let group = learning_group(
            "smart",
            vec![smart_node("A", true), other.clone()],
            &manager,
        );
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        let first =
            PinnedOutbound::capture_for_udp_packet(group.clone(), &udp, None)
                .await
                .unwrap();
        let active = first.feedback.udp_choices().unwrap();
        other.0.store(0, Ordering::Relaxed);
        let next =
            PinnedOutbound::capture_for_udp_packet(group, &udp, Some(&active))
                .await
                .unwrap();
        assert!(Arc::ptr_eq(&first.handler, &next.handler));
        // Provider deduplication reads every name once. A second read
        // would look up the unrelated member in the health registry.
        assert_eq!(other.0.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn smart_live_udp_reuse_respects_probe_target_and_member_identity() {
        use crate::proxy::group::smart;
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let a = smart_node("A", true);
        let b = smart_node("B", true);
        let provider = provider_for(vec![a.clone(), b.clone()]);
        let target = "https://one.example/";
        let other = "https://two.example/";
        let mut opts = smart::HandlerOptions {
            name: "smart".into(),
            udp: true,
            ..Default::default()
        };
        opts.common_opts.url = Some(target.into());
        let group: AnyOutboundHandler = Arc::new(smart::Handler::new(
            opts,
            0,
            vec![provider.clone()],
            manager.clone(),
        ));
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        let first =
            PinnedOutbound::capture_for_udp_packet(group.clone(), &udp, None)
                .await
                .unwrap();
        assert!(Arc::ptr_eq(&first.handler, &a));
        let active = first.feedback.udp_choices().unwrap();
        let reuse = || {
            PinnedOutbound::capture_for_udp_packet(
                group.clone(),
                &udp,
                Some(&active),
            )
        };
        let report =
            |url, alive| manager.report_delay_for_url("A", url, alive, None);

        // The latest URL and the group's own target disagree in both directions.
        report(target, false).await;
        report(other, true).await;
        assert_eq!(reuse().await.unwrap().handler.name(), "B");
        report(target, true).await;
        report(other, false).await;
        assert_eq!(reuse().await.unwrap().handler.name(), "A");
        tokio::time::advance(Duration::from_secs(901)).await;
        assert_eq!(reuse().await.unwrap().handler.name(), "B");

        // B now wins a fresh selection. Only the original slot and instance
        // together can retain A across this change.
        manager.report_alive("A", true).await;
        manager
            .report_delay_for_url("B", target, true, Some(Duration::from_millis(1)))
            .await;
        assert!(Arc::ptr_eq(&reuse().await.unwrap().handler, &a));
        provider.write().await.nodes = vec![smart_node("A", true), b.clone()];
        assert_eq!(reuse().await.unwrap().handler.name(), "B");
        provider.write().await.nodes = vec![b, a];
        assert_eq!(reuse().await.unwrap().handler.name(), "B");
        provider.write().await.nodes.clear();
        assert!(reuse().await.is_err());
    }

    #[tokio::test]
    async fn smart_live_udp_rechecks_nested_health_on_reuse() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let child = learning_group(
            "child",
            vec![smart_node("E", true), smart_node("D", false)],
            &manager,
        );
        let parent =
            learning_group("parent", vec![child, smart_node("A", true)], &manager);
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        let first =
            PinnedOutbound::capture_for_udp_packet(parent.clone(), &udp, None)
                .await
                .unwrap();
        assert_eq!(first.handler.name(), "E");
        let active = first.feedback.udp_choices();
        manager.report_alive("E", false).await;
        let next =
            PinnedOutbound::capture_for_udp_packet(parent, &udp, active.as_deref())
                .await
                .unwrap();
        assert_eq!(next.handler.name(), "A");
    }

    #[tokio::test]
    async fn smart_live_udp_rechecks_sticky_health_without_advancing_rotation() {
        use crate::proxy::group::loadbalance;
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let pool = Arc::new(loadbalance::Handler::new(
            loadbalance::HandlerOptions {
                name: "sticky".into(),
                udp: true,
                strategy: LoadBalanceStrategy::StickySession,
                ..Default::default()
            },
            vec![provider_for(vec![
                smart_node("D", false),
                smart_node("E", true),
            ])],
            manager.clone(),
        ));
        manager.report_alive("E", false).await;
        let group =
            learning_group("smart", vec![smart_node("A", true), pool], &manager);
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        for _ in 0..5 {
            let pinned = PinnedOutbound::capture(group.clone(), &udp).await.unwrap();
            assert_eq!(pinned.handler.name(), "A");
            pinned.feedback.success(Duration::from_millis(400));
        }
    }

    #[tokio::test]
    async fn smart_live_udp_keeps_a_healthy_association_across_the_slow_threshold() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let group = learning_group(
            "smart",
            vec![smart_node("A", true), smart_node("B", true)],
            &manager,
        );
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        let mut active = None;
        for _ in 0..4 {
            let pinned =
                PinnedOutbound::capture_for_udp_packet(group.clone(), &udp, None)
                    .await
                    .unwrap();
            assert_eq!(pinned.handler.name(), "A");
            active = pinned.feedback.udp_choices();
            pinned.feedback.success(Duration::from_millis(400));
        }
        let next = |previous| {
            PinnedOutbound::capture_for_udp_packet(group.clone(), &udp, previous)
        };
        assert_eq!(next(None).await.unwrap().handler.name(), "B");
        assert_eq!(next(active.as_deref()).await.unwrap().handler.name(), "A");
        manager.report_alive("A", false).await;
        assert_eq!(next(active.as_deref()).await.unwrap().handler.name(), "B");
    }

    #[tokio::test(start_paused = true)]
    async fn smart_live_udp_skips_tcp_only_manual_choice_without_waking_it() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let source =
            provider_for(vec![smart_node("B", false), smart_node("C", true)]);
        let manual = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "manual".into(),
                    udp: true,
                    ..Default::default()
                },
                vec![source.clone()],
                None,
            )
            .await,
        );
        let group = learning_group(
            "smart",
            vec![smart_node("A", true), manual.clone()],
            &manager,
        );
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        let capture = || PinnedOutbound::capture(group.clone(), &udp);
        for _ in 0..5 {
            let pinned = capture().await.unwrap();
            assert_eq!(pinned.handler.name(), "A");
            pinned.feedback.success(Duration::from_millis(400));
        }
        assert_eq!(source.read().await.touches.load(Ordering::Relaxed), 0);
        manual.select("C").await.unwrap();
        assert_eq!(capture().await.unwrap().handler.name(), "C");
        assert_eq!(source.read().await.touches.load(Ordering::Relaxed), 1);
        manual.select("B").await.unwrap();
        tokio::time::advance(Duration::from_secs(301)).await;
        assert_eq!(capture().await.unwrap().handler.name(), "A");
        assert_eq!(source.read().await.touches.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn smart_udp_checks_the_actual_round_robin_member_once() {
        use crate::proxy::{
            group::{loadbalance, relay, smart},
            socks::outbound,
        };

        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let wrap = |child: AnyOutboundHandler| -> AnyOutboundHandler {
            Arc::new(smart::Handler::new(
                smart::HandlerOptions {
                    name: "smart".into(),
                    udp: true,
                    ..Default::default()
                },
                0,
                vec![provider_for(vec![child])],
                manager.clone(),
            ))
        };
        let pool = |udp, members| -> AnyOutboundHandler {
            Arc::new(loadbalance::Handler::new(
                loadbalance::HandlerOptions {
                    name: "pool".into(),
                    udp,
                    strategy: LoadBalanceStrategy::RoundRobin,
                    ..Default::default()
                },
                vec![provider_for(members)],
                manager.clone(),
            ))
        };
        let udp = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        // Distinct names are required because providers deduplicate by name.
        // Capturing a member never opens its SOCKS endpoint.
        let node = |name: &str, udp| -> AnyOutboundHandler {
            Arc::new(outbound::Handler::new(outbound::HandlerOptions {
                name: name.into(),
                common_opts: Default::default(),
                server: "127.0.0.1".into(),
                port: 0,
                user: None,
                password: None,
                udp,
                tls_client: None,
            }))
        };
        let b = node("b", true);
        let c = node("c", true);
        let group = wrap(pool(true, vec![node("a", false), b.clone(), c.clone()]));
        for expected in [None, Some(&b), Some(&c), None, Some(&b)] {
            assert_eq!(group.support_udp().await, expected.is_some());
            let selected = PinnedOutbound::capture(group.clone(), &udp).await;
            if let Some(member) = expected {
                assert!(Arc::ptr_eq(&selected.unwrap().handler, member));
            } else {
                assert_eq!(
                    selected.err().unwrap().kind(),
                    io::ErrorKind::Unsupported
                );
            }
        }

        // A Relay may hide a dynamic hop. It must keep its logical name
        // while checking the exact selected member, even for a single hop.
        for hops in [1, 2] {
            let mut members =
                vec![pool(true, vec![node("a", false), b.clone(), c.clone()])];
            if hops == 2 {
                members.push(node("last", true));
            }
            let relay = relay::Handler::new_with_path_source(
                relay::HandlerOptions {
                    name: "chain".into(),
                    ..Default::default()
                },
                vec![provider_for(members)],
                Default::default(),
            );
            let group = wrap(relay);
            for expected in [None, Some(&b), Some(&c), None] {
                assert_eq!(group.support_udp().await, expected.is_some());
                let selected = PinnedOutbound::capture(group.clone(), &udp).await;
                if let Some(member) = expected {
                    let selected = selected.unwrap();
                    assert_eq!(selected.handler.name(), "chain");
                    assert!(selected.handler.support_udp().await);
                    let pinned = selected.handler.try_as_group_handler().unwrap();
                    for _ in 0..2 {
                        let members = pinned.get_proxies().await;
                        assert_eq!(members.len(), hops);
                        assert!(Arc::ptr_eq(&members[0], member));
                        if hops == 2 {
                            assert_eq!(members[1].name(), "last");
                        }
                    }
                } else {
                    assert_eq!(
                        selected.err().unwrap().kind(),
                        io::ErrorKind::Unsupported
                    );
                }
            }
        }

        let disabled_selector = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "manual".into(),
                    udp: false,
                    ..Default::default()
                },
                vec![provider_for(vec![b.clone()])],
                None,
            )
            .await,
        );
        for disabled in [pool(false, vec![b]), pool(true, vec![disabled_selector])] {
            let result = PinnedOutbound::capture(wrap(disabled), &udp).await;
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::Unsupported);
        }
    }

    #[tokio::test]
    async fn loadbalance_round_robin_selects_once_per_connection() {
        let a = mock_node("A");
        let b = mock_node("B");
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let manager = ProxyManager::new(resolver.clone(), None);
        let group: AnyOutboundHandler =
            Arc::new(crate::proxy::group::loadbalance::Handler::new(
                crate::proxy::group::loadbalance::HandlerOptions {
                    name: "BALANCE".to_owned(),
                    udp: true,
                    strategy: LoadBalanceStrategy::RoundRobin,
                    ..Default::default()
                },
                vec![provider_for(vec![a.clone(), b.clone()])],
                manager,
            ));
        let session = Session::default();
        let first = PinnedOutbound::capture(group.clone(), &session)
            .await
            .unwrap();
        let second = PinnedOutbound::capture(group.clone(), &session)
            .await
            .unwrap();
        assert_eq!(first.handler.name(), "A");
        assert_eq!(second.handler.name(), "B");
        // Planning and dialing the first selected node must not advance
        // RoundRobin a second time or silently switch to the second node.
        let (stream, _) = first
            .handler
            .connect_stream_with_path_selection_result(
                &session,
                resolver.clone(),
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        first.append_stream_chain(&stream).await;
        assert_eq!(stream.chain().snapshot().await, ["BALANCE"]);
        let datagram = second
            .handler
            .connect_datagram_with_path_selection(
                &session,
                resolver,
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        second.append_datagram_chain(&datagram).await;
        assert_eq!(datagram.chain().snapshot().await, ["BALANCE"]);
        assert_eq!(a.tcp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(b.udp_path_calls.load(Ordering::SeqCst), 1);
        let third = PinnedOutbound::capture(group, &session).await.unwrap();
        assert_eq!(third.handler.name(), "A");
    }

    #[tokio::test]
    async fn manual_selector_identity_ignores_loadbalance_rotation_between_selectors()
     {
        let a = mock_node("A");
        let b = mock_node("B");
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let manager = ProxyManager::new(resolver, None);
        let selector_a: AnyOutboundHandler = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "SELECT-A".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(vec![a])],
                Some("A".to_owned()),
            )
            .await,
        );
        let selector_b: AnyOutboundHandler = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "SELECT-B".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(vec![b])],
                Some("B".to_owned()),
            )
            .await,
        );
        let balance: AnyOutboundHandler =
            Arc::new(crate::proxy::group::loadbalance::Handler::new(
                crate::proxy::group::loadbalance::HandlerOptions {
                    name: "BALANCE".to_owned(),
                    udp: true,
                    strategy: LoadBalanceStrategy::RoundRobin,
                    ..Default::default()
                },
                vec![provider_for(vec![selector_a, selector_b])],
                manager,
            ));
        let selector: AnyOutboundHandler = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "GLOBAL".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(vec![balance])],
                None,
            )
            .await,
        );

        let first = PinnedOutbound::capture(selector.clone(), &Session::default())
            .await
            .unwrap();
        let second = PinnedOutbound::capture(selector, &Session::default())
            .await
            .unwrap();

        assert_eq!(first.handler.name(), "A");
        assert_eq!(second.handler.name(), "B");
        assert_eq!(
            first.selection_identity(),
            [("GLOBAL".to_owned(), "BALANCE".to_owned())]
        );
        assert_eq!(
            first.selection_identity(),
            second.selection_identity(),
            "LoadBalance's automatic leaf rotation must not retire a GLOBAL UDP association"
        );
    }

    #[tokio::test]
    async fn selector_over_fallback_pins_direct_and_preserves_group_chain() {
        let direct = mock_node("DIRECT");
        let proxy = mock_node("PROXY");
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let manager = ProxyManager::new(resolver.clone(), None);
        manager.report_alive("DIRECT", true).await;
        manager.report_alive("PROXY", true).await;
        let fallback: AnyOutboundHandler =
            Arc::new(crate::proxy::group::fallback::Handler::new(
                crate::proxy::group::fallback::HandlerOptions {
                    name: "FALLBACK".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(vec![direct.clone(), proxy.clone()])],
                manager.clone(),
            ));
        let outer: AnyOutboundHandler = Arc::new(
            Handler::new(
                HandlerOptions {
                    name: "SELECT".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(vec![fallback])],
                None,
            )
            .await,
        );
        let session = Session::default();
        let pinned = PinnedOutbound::capture(outer.clone(), &session)
            .await
            .unwrap();
        assert_eq!(pinned.handler.name(), "DIRECT");
        assert_eq!(
            pinned.selection_identity(),
            [("SELECT".to_owned(), "FALLBACK".to_owned())]
        );
        manager.report_alive("DIRECT", false).await;
        let next = PinnedOutbound::capture(outer, &session).await.unwrap();
        assert_eq!(next.handler.name(), "PROXY");
        assert_eq!(
            next.selection_identity(),
            [("SELECT".to_owned(), "FALLBACK".to_owned())],
            "Fallback's automatic leaf change must not look like a manual selector change"
        );
        let datagram = pinned
            .handler
            .connect_datagram_with_path_selection(
                &session,
                resolver,
                &DirectPathSelection::default(),
            )
            .await
            .unwrap();
        pinned.append_datagram_chain(&datagram).await;
        assert_eq!(datagram.chain().snapshot().await, ["FALLBACK", "SELECT"]);
        assert_eq!(direct.udp_path_calls.load(Ordering::SeqCst), 1);
        assert_eq!(proxy.udp_path_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn empty_fallback_group_returns_error_not_panic() {
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let manager = ProxyManager::new(resolver, None);
        let group: AnyOutboundHandler =
            Arc::new(crate::proxy::group::fallback::Handler::new(
                crate::proxy::group::fallback::HandlerOptions {
                    name: "EMPTY".to_owned(),
                    udp: true,
                    ..Default::default()
                },
                vec![provider_for(Vec::new())],
                manager,
            ));
        assert!(
            PinnedOutbound::capture(group, &Session::default())
                .await
                .is_err()
        );
    }
}
