use std::{io, sync::atomic::AtomicU16, time::Duration};

use async_trait::async_trait;
use tracing::trace;

use crate::{
    app::{
        dispatcher::{BoxedChainedDatagram, BoxedChainedStream},
        dns::ThreadSafeDNSResolver,
        remote_content_manager::{
            ProxyManager, providers::proxy_provider::ThreadSafeProxyProvider,
        },
    },
    proxy::{
        AnyOutboundHandler, ConnectorType, DialWithConnector, HandlerCommonOptions,
        OutboundHandler, OutboundType,
        group::GroupProxyAPIResponse,
        utils::{RemoteConnector, provider_helper::get_proxies_from_providers},
    },
    session::Session,
};

#[derive(Default)]
pub struct HandlerOptions {
    pub common_opts: HandlerCommonOptions,
    pub name: String,
    pub udp: bool,
}

// Only a real selection wakes lazy providers and commits the tolerance baseline.
enum Pick {
    Preview,
    Connect,
}

pub struct Handler {
    opts: HandlerOptions,
    tolerance: u16,

    providers: Vec<ThreadSafeProxyProvider>,
    proxy_manager: ProxyManager,
    fastest_proxy_index: AtomicU16,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlTest")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(
        opts: HandlerOptions,
        tolerance: u16,
        providers: Vec<ThreadSafeProxyProvider>,
        proxy_manager: ProxyManager,
    ) -> Self {
        Self {
            opts,
            tolerance,
            providers,
            proxy_manager,
            fastest_proxy_index: AtomicU16::new(0),
        }
    }

    async fn get_proxies(&self, touch: bool) -> Vec<AnyOutboundHandler> {
        get_proxies_from_providers(&self.providers, touch).await
    }

    async fn fastest(&self, pick: Pick) -> Option<AnyOutboundHandler> {
        let proxy_manager = self.proxy_manager.clone();

        let proxies = self.get_proxies(matches!(pick, Pick::Connect)).await;
        if proxies.is_empty() {
            return None;
        }

        let current_fastest_index = std::cmp::min(
            self.fastest_proxy_index
                .load(std::sync::atomic::Ordering::Relaxed),
            proxies.len() as u16 - 1,
        ) as usize;

        let mut fastest = None;
        let mut current_alive = false;
        let mut current_delay = Duration::MAX;
        for (index, proxy) in proxies.iter().enumerate() {
            let (alive, delay) =
                proxy_manager.alive_and_last_delay(proxy.name()).await;
            if index == current_fastest_index {
                current_alive = alive;
            }
            if !alive {
                continue;
            }

            let delay = delay.unwrap_or(Duration::MAX);
            if index == current_fastest_index {
                current_delay = delay;
            }
            if match fastest {
                None => true,
                Some((_, fastest_delay)) => delay < fastest_delay,
            } {
                fastest = Some((index, delay));
            }
        }

        let (fastest_index, fastest_delay) = fastest.unwrap_or((0, Duration::MAX));
        let tolerance = Duration::from_millis(self.tolerance as u64);
        let switch_threshold = fastest_delay
            .checked_add(tolerance)
            .unwrap_or(Duration::MAX);
        let selected_index = if !current_alive || current_delay > switch_threshold {
            fastest_index
        } else {
            current_fastest_index
        };

        if !matches!(pick, Pick::Preview) {
            self.fastest_proxy_index
                .store(selected_index as u16, std::sync::atomic::Ordering::Relaxed);
        }

        let selected = &proxies[selected_index];
        let selected_delay = if selected_index == fastest_index {
            fastest_delay
        } else {
            current_delay
        };

        trace!(
            fastest = %selected.name(),
            delay = ?selected_delay,
            "`{}` fastest",
            self.name(),
        );

        Some(selected.clone())
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    /// The name of the outbound handler
    fn name(&self) -> &str {
        &self.opts.name
    }

    /// The protocol of the outbound handler
    fn proto(&self) -> OutboundType {
        OutboundType::UrlTest
    }

    /// whether the outbound handler support UDP
    async fn support_udp(&self) -> bool {
        if self.opts.udp {
            return true;
        }
        match self.fastest(Pick::Preview).await {
            Some(fastest) => fastest.support_udp().await,
            None => false,
        }
    }

    /// connect to remote target via TCP
    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let fastest = self.fastest(Pick::Connect).await.ok_or_else(|| {
            io::Error::other(format!("no proxy found for {}", self.name()))
        })?;
        let s = fastest.connect_stream(sess, resolver).await?;

        s.append_to_chain(self.name()).await;

        Ok(s)
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        let fastest = self.fastest(Pick::Connect).await.ok_or_else(|| {
            io::Error::other(format!("no proxy found for {}", self.name()))
        })?;
        let d = fastest.connect_datagram(sess, resolver).await?;

        d.append_to_chain(self.name()).await;

        Ok(d)
    }

    async fn support_connector(&self) -> ConnectorType {
        match self.fastest(Pick::Preview).await {
            Some(fastest) => fastest.support_connector().await,
            None => ConnectorType::Tcp,
        }
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let s = self
            .fastest(Pick::Connect)
            .await
            .ok_or_else(|| {
                io::Error::other(format!("no proxy found for {}", self.name()))
            })?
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
        self.fastest(Pick::Connect)
            .await
            .ok_or_else(|| {
                io::Error::other(format!("no proxy found for {}", self.name()))
            })?
            .connect_datagram_with_connector(sess, resolver, connector)
            .await
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        Handler::get_proxies(self, false).await
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        self.fastest(Pick::Preview).await
    }

    async fn select_proxy_for_connection(
        &self,
        _session: &Session,
    ) -> io::Result<AnyOutboundHandler> {
        self.fastest(Pick::Connect).await.ok_or_else(|| {
            io::Error::other(format!("url-test `{}` has no proxies", self.name()))
        })
    }

    fn get_latency_test_url(&self) -> Option<String> {
        self.opts.common_opts.url.clone()
    }

    fn icon(&self) -> Option<String> {
        self.opts.common_opts.icon.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;
    use erased_serde::Serialize;
    use tokio::sync::RwLock;

    use crate::{
        app::remote_content_manager::{
            ProxyManager,
            providers::{
                Provider, ProviderType, ProviderVehicleType,
                proxy_provider::ProxyProvider,
            },
        },
        proxy::{
            AnyOutboundHandler, OutboundHandler,
            group::GroupProxyAPIResponse,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        },
    };

    struct TestProxyProvider {
        proxies: Vec<AnyOutboundHandler>,
        touches: AtomicUsize,
    }

    #[async_trait]
    impl Provider for TestProxyProvider {
        fn name(&self) -> &str {
            "test"
        }

        fn vehicle_type(&self) -> ProviderVehicleType {
            ProviderVehicleType::Compatible
        }

        fn typ(&self) -> ProviderType {
            ProviderType::Proxy
        }

        async fn initialize(&self) -> std::io::Result<()> {
            Ok(())
        }

        async fn update(&self) -> std::io::Result<()> {
            Ok(())
        }

        async fn as_map(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
            HashMap::new()
        }
    }

    #[async_trait]
    impl ProxyProvider for TestProxyProvider {
        async fn proxies(&self) -> Vec<AnyOutboundHandler> {
            self.proxies.clone()
        }

        async fn touch(&self) {
            self.touches.fetch_add(1, Ordering::Relaxed);
        }

        async fn healthcheck(&self) {}
    }

    fn provider(proxies: Vec<AnyOutboundHandler>) -> Arc<RwLock<TestProxyProvider>> {
        Arc::new(RwLock::new(TestProxyProvider {
            proxies,
            touches: AtomicUsize::new(0),
        }))
    }

    #[tokio::test]
    async fn only_connections_wake_lazy_providers() {
        let member =
            provider(vec![Arc::new(NoopOutboundHandler { name: "a".into() })]);
        let resolver = Arc::new(NoopResolver);
        let handler = super::Handler::new(
            super::HandlerOptions::default(),
            0,
            vec![member.clone()],
            ProxyManager::new(resolver.clone(), None),
        );
        let _ = handler.as_map().await;
        let _ = handler.support_udp().await;
        let _ = handler.support_connector().await;
        assert_eq!(member.read().await.touches.load(Ordering::Relaxed), 0);

        let session = crate::session::Session::default();
        let _ = handler.select_proxy_for_connection(&session).await.unwrap();
        assert_eq!(member.read().await.touches.load(Ordering::Relaxed), 1);
        // Failed direct dials count as demand too. The mock never opens a socket.
        assert!(
            handler
                .connect_stream(&session, resolver.clone())
                .await
                .is_err()
        );
        assert!(handler.connect_datagram(&session, resolver).await.is_err());
        assert_eq!(member.read().await.touches.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn empty_provider_returns_none_active_proxy() {
        let proxy_manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let handler = super::Handler::new(
            super::HandlerOptions {
                name: "url-test".to_owned(),
                ..Default::default()
            },
            20,
            vec![provider(Vec::new())],
            proxy_manager,
        );

        assert!(handler.get_active_proxy().await.is_none());
    }

    #[tokio::test]
    async fn tolerance_and_liveness_select_proxy() {
        let proxies: Vec<AnyOutboundHandler> = vec![
            Arc::new(NoopOutboundHandler { name: "a".into() }),
            Arc::new(NoopOutboundHandler { name: "b".into() }),
        ];
        let proxy_manager = ProxyManager::new(Arc::new(NoopResolver), None);
        proxy_manager
            .report_delay("a", true, Some(Duration::from_millis(100)))
            .await;
        proxy_manager
            .report_delay("b", true, Some(Duration::from_millis(50)))
            .await;

        let handler = super::Handler::new(
            super::HandlerOptions {
                name: "url-test".to_owned(),
                ..Default::default()
            },
            20,
            vec![provider(proxies)],
            proxy_manager.clone(),
        );

        assert_eq!(handler.get_active_proxy().await.unwrap().name(), "b");
        assert_eq!(
            handler
                .fastest_proxy_index
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        // Real selection establishes the baseline used by the tolerance check.
        let selected = handler
            .select_proxy_for_connection(&crate::session::Session::default())
            .await
            .unwrap();
        assert_eq!(selected.name(), "b");

        proxy_manager
            .report_delay("a", true, Some(Duration::from_millis(40)))
            .await;
        assert_eq!(handler.get_active_proxy().await.unwrap().name(), "b");

        proxy_manager
            .report_delay("a", true, Some(Duration::from_millis(20)))
            .await;
        assert_eq!(handler.get_active_proxy().await.unwrap().name(), "a");

        proxy_manager
            .report_delay("a", false, Some(Duration::from_millis(20)))
            .await;
        assert_eq!(handler.get_active_proxy().await.unwrap().name(), "b");

        proxy_manager
            .report_delay("b", false, Some(Duration::from_millis(50)))
            .await;
        assert_eq!(handler.get_active_proxy().await.unwrap().name(), "a");
    }
}
