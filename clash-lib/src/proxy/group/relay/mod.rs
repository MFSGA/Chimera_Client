use std::{io, sync::Arc};

use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use tracing::debug;

use crate::{
    app::dispatcher::{
        BoxedChainedDatagram, BoxedChainedStream, ChainedDatagram,
        ChainedDatagramWrapper, ChainedStream, ChainedStreamWrapper,
    },
    app::{
        dns::ThreadSafeDNSResolver,
        remote_content_manager::providers::proxy_provider::ThreadSafeProxyProvider,
    },
    common::errors::new_io_error,
    proxy::{
        AnyOutboundHandler, ConnectorType, DialWithConnector, HandlerCommonOptions,
        OutboundHandler, OutboundType,
        group::{GroupProxyAPIResponse, selector::PinnedOutbound},
        utils::{
            DirectConnector, NetworkPathSource, ProxyConnector, RemoteConnector,
            provider_helper::get_proxies_from_providers,
        },
    },
    session::Session,
};

#[derive(Clone, Default)]
pub struct HandlerOptions {
    pub common_opts: HandlerCommonOptions,
    pub name: String,
}

enum Members {
    Providers(Vec<ThreadSafeProxyProvider>),
    Pinned {
        hops: Vec<AnyOutboundHandler>,
        last_chain: Vec<String>,
    },
}

pub struct Handler {
    opts: HandlerOptions,
    members: Members,
    /// Shared path observations let relay's first proxy hop use the same
    /// network-aware connector as ordinary outbound proxies.
    network_path_source: NetworkPathSource,
}

/// Build the same first-to-last TCP connector for normal relays and for
/// an isolated diagnostic round using its own path source.
pub(crate) fn tcp_connector(
    base: DirectConnector,
    prefix: &[AnyOutboundHandler],
) -> Box<dyn RemoteConnector> {
    let mut connector: Box<dyn RemoteConnector> = Box::new(base);
    for proxy in prefix {
        connector = Box::new(ProxyConnector::new(proxy.clone(), connector));
    }
    connector
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    #[allow(clippy::new_ret_no_self)]
    pub(crate) fn new_with_path_source(
        opts: HandlerOptions,
        providers: Vec<ThreadSafeProxyProvider>,
        network_path_source: NetworkPathSource,
    ) -> AnyOutboundHandler {
        Arc::new(Self {
            opts,
            members: Members::Providers(providers),
            network_path_source,
        })
    }

    async fn get_proxies(&self, touch: bool) -> Vec<AnyOutboundHandler> {
        match &self.members {
            Members::Providers(providers) => {
                get_proxies_from_providers(providers, touch).await
            }
            Members::Pinned { hops, .. } => hops.clone(),
        }
    }

    /// A diagnostic must be able to identify all hops again after dialing.
    /// Do not touch providers or silently deduplicate a repeated name here.
    pub(crate) async fn inspect(
        &self,
        limit: usize,
    ) -> Option<(Vec<u64>, Vec<AnyOutboundHandler>)> {
        let Members::Providers(providers) = &self.members else {
            return None;
        };
        if providers.len() > limit {
            return None;
        }
        let mut revisions = Vec::new();
        let mut members = Vec::new();
        for provider in providers {
            let snapshot = provider.read().await.strict_content_snapshot().await?;
            if snapshot.proxies.is_empty()
                || members.len() + snapshot.proxies.len() > limit
            {
                return None;
            }
            revisions.push(snapshot.revision);
            members.extend(snapshot.proxies);
        }
        Some((revisions, members))
    }

    /// A per-association view has no pool of its own. Its real hops must
    /// still be checked, but retaining this view would grow the pool index.
    pub(crate) fn is_pinned(&self) -> bool {
        matches!(self.members, Members::Pinned { .. })
    }

    /// Only used for a Smart UDP selection. Check the same prefix as
    /// support_udp, retaining the actual choices for the subsequent dial.
    pub(super) async fn pin_udp(
        &self,
        session: &Session,
        depth: usize,
    ) -> io::Result<AnyOutboundHandler> {
        let mut hops = self.get_proxies(true).await;
        if hops.is_empty() {
            return Err(new_io_error("no proxy available"));
        }
        let mut last_chain = Vec::new();
        let count = hops.len();
        for (index, hop) in hops.iter_mut().enumerate() {
            if matches!(hop.support_connector().await, ConnectorType::All) {
                break;
            }
            let selected =
                PinnedOutbound::capture_inner(hop.clone(), session, depth).await?;
            *hop = selected.handler;
            if index + 1 == count {
                last_chain = selected.selector_chain;
            }
        }
        Ok(Arc::new(Self {
            opts: self.opts.clone(),
            members: Members::Pinned { hops, last_chain },
            network_path_source: self.network_path_source.clone(),
        }))
    }

    async fn append_pinned_chain(&self, datagram: &BoxedChainedDatagram) {
        if let Members::Pinned { last_chain, .. } = &self.members {
            for group in last_chain.iter().rev() {
                datagram.append_to_chain(group).await;
            }
        }
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        self.opts.name.as_str()
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Relay
    }

    // A dynamic final hop may bind the destination. Do not select or wake
    // nested members just to classify an existing association.
    fn single_udp_destination(&self) -> bool {
        true
    }

    async fn support_udp(&self) -> bool {
        for proxy in self.get_proxies(false).await {
            match proxy.support_connector().await {
                ConnectorType::All => return true,
                ConnectorType::None | ConnectorType::Tcp => (),
            }
            if !proxy.support_udp().await {
                return false;
            }
        }
        true
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let proxies: Vec<AnyOutboundHandler> =
            stream::iter(self.get_proxies(true).await).collect().await;

        match proxies.len() {
            0 => Err(new_io_error("no proxy available")),
            1 => {
                let proxy = proxies[0].clone();
                debug!("tcp relay `{}` via proxy `{}`", self.name(), proxy.name());
                proxy.connect_stream(sess, resolver).await
            }
            _ => {
                let (proxies, last) = proxies.split_at(proxies.len() - 1);
                for proxy in proxies {
                    debug!(
                        "tcp relay `{}` via proxy `{}`",
                        self.name(),
                        proxy.name()
                    );
                }
                let connector = tcp_connector(
                    DirectConnector::with_path_source(
                        self.network_path_source.clone(),
                    ),
                    proxies,
                );

                debug!("relay `{}` via proxy `{}`", self.name(), last[0].name());
                let s = last[0]
                    .connect_stream_with_connector(
                        sess,
                        resolver,
                        connector.as_ref(),
                    )
                    .await?;

                // The relay wrapper must retain the physical NIC chosen for
                // the first proxy endpoint so flow diagnostics can explain
                // where this chain was opened.
                let paths = s.network_path_ids();
                let chained =
                    ChainedStreamWrapper::new_with_network_path_ids(s, paths);
                chained.append_to_chain(self.name()).await;
                Ok(Box::new(chained))
            }
        }
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        let proxies: Vec<AnyOutboundHandler> =
            stream::iter(self.get_proxies(true).await).collect().await;

        match proxies.len() {
            0 => Err(new_io_error("no proxy available")),
            1 => {
                let proxy = proxies[0].clone();
                debug!("udp relay `{}` via proxy `{}`", self.name(), proxy.name());
                let datagram = proxy.connect_datagram(sess, resolver).await?;
                self.append_pinned_chain(&datagram).await;
                Ok(datagram)
            }
            _ => {
                let mut connector: Box<dyn RemoteConnector> =
                    Box::new(DirectConnector::with_path_source(
                        self.network_path_source.clone(),
                    ));
                let (proxies, last) = proxies.split_at(proxies.len() - 1);
                for proxy in proxies {
                    debug!(
                        "udp relay `{}` via proxy `{}`",
                        self.name(),
                        proxy.name()
                    );
                    connector =
                        Box::new(ProxyConnector::new(proxy.clone(), connector));
                }

                debug!("relay `{}` via proxy `{}`", self.name(), last[0].name());
                let d = last[0]
                    .connect_datagram_with_connector(
                        sess,
                        resolver,
                        connector.as_ref(),
                    )
                    .await?;

                self.append_pinned_chain(&d).await;
                let paths = d.network_path_ids();
                let chained =
                    ChainedDatagramWrapper::new_with_network_path_ids(d, paths);
                chained.append_to_chain(self.name()).await;
                Ok(Box::new(chained))
            }
        }
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::None
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn as_relay(&self) -> Option<&Handler> {
        Some(self)
    }

    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        Handler::get_proxies(self, false).await
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        None
    }

    fn get_latency_test_url(&self) -> Option<String> {
        self.opts.common_opts.url.clone()
    }

    fn icon(&self) -> Option<String> {
        self.opts.common_opts.icon.clone()
    }
}
