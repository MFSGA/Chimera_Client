pub mod helpers;

use std::io;

use async_trait::async_trait;

use crate::{
    app::{
        dispatcher::{BoxedChainedDatagram, BoxedChainedStream},
        dns::ThreadSafeDNSResolver,
        remote_content_manager::{
            ProxyManager, providers::proxy_provider::ThreadSafeProxyProvider,
        },
    },
    config::internal::proxy::LoadBalanceStrategy,
    proxy::{
        AnyOutboundHandler, ConnectorType, DialWithConnector, HandlerCommonOptions,
        OutboundHandler, OutboundType,
        group::{
            GroupProxyAPIResponse,
            loadbalance::helpers::{ConsistentHash, RoundRobin, StickySession},
        },
        utils::{RemoteConnector, provider_helper::get_proxies_from_providers},
    },
    session::Session,
};

#[derive(Default, Clone)]
pub struct HandlerOptions {
    pub common_opts: HandlerCommonOptions,
    pub name: String,
    pub udp: bool,
    pub strategy: LoadBalanceStrategy,
}

enum Strategy {
    RoundRobin(RoundRobin),
    ConsistentHash(ConsistentHash),
    StickySession(StickySession),
}

impl Strategy {
    // Match the same default-session capability check without consuming a
    // turn or installing a sticky mapping for a synthetic connection.
    async fn peek(
        &self,
        proxies: &[AnyOutboundHandler],
    ) -> Option<AnyOutboundHandler> {
        match self {
            Self::RoundRobin(strategy) => strategy.peek(proxies),
            Self::ConsistentHash(strategy) => {
                strategy.select(proxies, &Session::default()).ok()
            }
            Self::StickySession(strategy) => {
                strategy.peek(proxies, &Session::default()).await
            }
        }
    }

    async fn select(
        &self,
        proxies: &[AnyOutboundHandler],
        session: &Session,
    ) -> io::Result<AnyOutboundHandler> {
        match self {
            Self::RoundRobin(strategy) => strategy.select(proxies),
            Self::ConsistentHash(strategy) => strategy.select(proxies, session),
            Self::StickySession(strategy) => strategy.select(proxies, session).await,
        }
    }
}

pub struct Handler {
    opts: HandlerOptions,
    providers: Vec<ThreadSafeProxyProvider>,
    strategy: Strategy,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadBalance")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(
        opts: HandlerOptions,
        providers: Vec<ThreadSafeProxyProvider>,
        proxy_manager: ProxyManager,
    ) -> Self {
        let strategy = match opts.strategy {
            LoadBalanceStrategy::RoundRobin => {
                Strategy::RoundRobin(RoundRobin::default())
            }
            LoadBalanceStrategy::ConsistentHashing => {
                Strategy::ConsistentHash(ConsistentHash)
            }
            LoadBalanceStrategy::StickySession => {
                Strategy::StickySession(StickySession::new(proxy_manager))
            }
        };
        Self {
            opts,
            providers,
            strategy,
        }
    }

    async fn get_proxies(&self, touch: bool) -> Vec<AnyOutboundHandler> {
        get_proxies_from_providers(&self.providers, touch).await
    }

    async fn selected_proxy(
        &self,
        session: &Session,
    ) -> io::Result<AnyOutboundHandler> {
        let proxies = self.get_proxies(true).await;
        self.strategy.select(&proxies, session).await
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::LoadBalance
    }

    async fn support_udp(&self) -> bool {
        if !self.permits_udp_selection() {
            return false;
        }
        let proxies = self.get_proxies(false).await;
        match self.strategy.peek(&proxies).await {
            Some(proxy) => proxy.support_udp().await,
            None => false,
        }
    }

    async fn connect_stream(
        &self,
        session: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let proxy = self.selected_proxy(session).await?;
        let stream = proxy.connect_stream(session, resolver).await?;
        stream.append_to_chain(self.name()).await;
        Ok(stream)
    }

    async fn connect_datagram(
        &self,
        session: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        let proxy = self.selected_proxy(session).await?;
        let datagram = proxy.connect_datagram(session, resolver).await?;
        datagram.append_to_chain(self.name()).await;
        Ok(datagram)
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream_with_connector(
        &self,
        session: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let stream = self
            .selected_proxy(session)
            .await?
            .connect_stream_with_connector(session, resolver, connector)
            .await?;
        stream.append_to_chain(self.name()).await;
        Ok(stream)
    }

    async fn connect_datagram_with_connector(
        &self,
        session: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedDatagram> {
        self.selected_proxy(session)
            .await?
            .connect_datagram_with_connector(session, resolver, connector)
            .await
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self)
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    fn permits_udp_selection(&self) -> bool {
        self.opts.udp
    }

    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        Handler::get_proxies(self, false).await
    }

    async fn udp_candidates(
        &self,
        session: Option<&Session>,
    ) -> Vec<AnyOutboundHandler> {
        let members = self.get_proxies(false).await;
        // Never block rotation on a TCP-only turn. Other strategies have
        // a deterministic session choice that can be read without writing.
        let selected = match (&self.strategy, session) {
            (Strategy::RoundRobin(_), _) => return members,
            (Strategy::StickySession(sticky), Some(session)) => {
                sticky.peek(&members, session).await
            }
            (Strategy::ConsistentHash(hash), Some(session)) => {
                hash.select(&members, session).ok()
            }
            (_, None) => self.strategy.peek(&members).await,
        };
        selected.into_iter().collect()
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        None
    }

    async fn select_proxy_for_connection(
        &self,
        session: &Session,
    ) -> io::Result<AnyOutboundHandler> {
        self.selected_proxy(session).await
    }

    fn get_latency_test_url(&self) -> Option<String> {
        self.opts.common_opts.url.clone()
    }

    fn icon(&self) -> Option<String> {
        self.opts.common_opts.icon.clone()
    }
}
