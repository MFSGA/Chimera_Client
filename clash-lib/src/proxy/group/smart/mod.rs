//! Conservative Smart proxy group: health, recent delay and hysteresis only.
//!
//! This baseline does not implement LightGBM, ASN-aware weighting, historical
//! failure tracking, traffic learning or persisted statistics. Unsupported
//! advanced configuration is rejected by `OutboundGroupSmart::validate`.
pub mod policy;

use std::{io, time::Duration};

use async_trait::async_trait;
use tokio::sync::Mutex;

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

pub struct Handler {
    opts: HandlerOptions,
    tolerance: Duration,
    providers: Vec<ThreadSafeProxyProvider>,
    proxy_manager: ProxyManager,
    selected_name: Mutex<Option<String>>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Smart")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(
        opts: HandlerOptions,
        tolerance_ms: u16,
        providers: Vec<ThreadSafeProxyProvider>,
        proxy_manager: ProxyManager,
    ) -> Self {
        Self {
            opts,
            tolerance: Duration::from_millis(tolerance_ms.into()),
            providers,
            proxy_manager,
            selected_name: Mutex::new(None),
        }
    }

    async fn get_proxies(&self, touch: bool) -> Vec<AnyOutboundHandler> {
        get_proxies_from_providers(&self.providers, touch).await
    }

    // API and capability queries preview the same policy without touching lazy
    // providers or changing the hysteresis baseline for the next connection.
    async fn select(&self, for_connection: bool) -> Option<AnyOutboundHandler> {
        let proxies = self.get_proxies(for_connection).await;
        let mut observations = Vec::with_capacity(proxies.len());
        for proxy in &proxies {
            let (alive, delay) =
                self.proxy_manager.alive_and_last_delay(proxy.name()).await;
            observations.push(policy::Candidate {
                name: proxy.name(),
                alive,
                last_delay: delay,
                // A health-check failure is currently reflected only in alive;
                // persistent per-node failure counters are not wired up yet.
                consecutive_failures: 0,
            });
        }

        let mut selected_name = self.selected_name.lock().await;
        let index =
            policy::choose(&observations, selected_name.as_deref(), self.tolerance)?;
        let selected = proxies[index].clone();
        if for_connection && selected_name.as_deref() != Some(selected.name()) {
            *selected_name = Some(selected.name().to_owned());
        }
        Some(selected)
    }

    async fn required_selection(&self) -> io::Result<AnyOutboundHandler> {
        self.select(true).await.ok_or_else(|| {
            io::Error::other(format!(
                "smart group `{}` has no healthy proxies",
                self.name()
            ))
        })
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Smart
    }

    async fn support_udp(&self) -> bool {
        if !self.opts.udp {
            return false;
        }
        match self.select(false).await {
            Some(selected) => selected.support_udp().await,
            None => false,
        }
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let selected = self.required_selection().await?;
        let stream = selected.connect_stream(sess, resolver).await?;
        stream.append_to_chain(self.name()).await;
        Ok(stream)
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        if !self.opts.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Smart UDP disabled",
            ));
        }
        let selected = self.required_selection().await?;
        let datagram = selected.connect_datagram(sess, resolver).await?;
        datagram.append_to_chain(self.name()).await;
        Ok(datagram)
    }

    async fn support_connector(&self) -> ConnectorType {
        match self.select(false).await {
            Some(selected) => selected.support_connector().await,
            None => ConnectorType::Tcp,
        }
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let selected = self.required_selection().await?;
        let stream = selected
            .connect_stream_with_connector(sess, resolver, connector)
            .await?;
        stream.append_to_chain(self.name()).await;
        Ok(stream)
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedDatagram> {
        if !self.opts.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Smart UDP disabled",
            ));
        }
        let selected = self.required_selection().await?;
        let datagram = selected
            .connect_datagram_with_connector(sess, resolver, connector)
            .await?;
        datagram.append_to_chain(self.name()).await;
        Ok(datagram)
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self)
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        Handler::get_proxies(self, false).await
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        self.select(false).await
    }

    async fn select_proxy_for_connection(
        &self,
        session: &Session,
    ) -> io::Result<AnyOutboundHandler> {
        if session.network == crate::session::Network::Udp && !self.opts.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Smart UDP disabled",
            ));
        }
        let selected = self.required_selection().await?;
        if session.network == crate::session::Network::Udp
            && !selected.support_udp().await
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "selected Smart proxy does not support UDP",
            ));
        }
        Ok(selected)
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
        io,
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
            AnyOutboundHandler, OutboundHandler, OutboundType,
            group::{
                GroupProxyAPIResponse, loadbalance, selector::PinnedOutbound,
                urltest,
            },
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        },
        session::Session,
    };

    #[derive(Debug)]
    struct TestProvider {
        proxies: Vec<AnyOutboundHandler>,
        touches: AtomicUsize,
    }

    #[async_trait]
    impl Provider for TestProvider {
        fn name(&self) -> &str {
            "smart-test"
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
            self.proxies.clone()
        }
        async fn touch(&self) {
            self.touches.fetch_add(1, Ordering::Relaxed);
        }
        async fn healthcheck(&self) {}
    }

    fn provider(names: &[&str]) -> Arc<RwLock<TestProvider>> {
        let proxies = names
            .iter()
            .map(|name| {
                Arc::new(NoopOutboundHandler {
                    name: (*name).to_owned(),
                }) as AnyOutboundHandler
            })
            .collect();
        Arc::new(RwLock::new(TestProvider {
            proxies,
            touches: AtomicUsize::new(0),
        }))
    }

    async fn inspect_nested_group(child: AnyOutboundHandler, manager: ProxyManager) {
        let members = provider(&[]);
        members.write().await.proxies.push(child);
        let smart = super::Handler::new(
            super::HandlerOptions {
                name: "smart".into(),
                udp: true,
                ..Default::default()
            },
            0,
            vec![members],
            manager,
        );
        let _ = smart.support_udp().await;
        let _ = smart.support_connector().await;
    }

    #[tokio::test]
    async fn preview_preserves_nested_round_robin_turn() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let child = Arc::new(loadbalance::Handler::new(
            loadbalance::HandlerOptions {
                name: "pool".into(),
                udp: true,
                strategy:
                    crate::config::internal::proxy::LoadBalanceStrategy::RoundRobin,
                ..Default::default()
            },
            vec![provider(&["a", "b"])],
            manager.clone(),
        ));
        for name in ["a", "b"] {
            inspect_nested_group(child.clone(), manager.clone()).await;
            assert_eq!(
                child
                    .select_proxy_for_connection(&Session::default())
                    .await
                    .unwrap()
                    .name(),
                name
            );
        }
    }

    #[tokio::test]
    async fn preview_preserves_nested_url_test_tolerance() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let child = Arc::new(urltest::Handler::new(
            urltest::HandlerOptions {
                name: "auto".into(),
                ..Default::default()
            },
            20,
            vec![provider(&["a", "b"])],
            manager.clone(),
        ));
        manager
            .report_delay("a", true, Some(Duration::from_millis(100)))
            .await;
        manager
            .report_delay("b", true, Some(Duration::from_millis(50)))
            .await;
        inspect_nested_group(child.clone(), manager.clone()).await;
        manager
            .report_delay("a", true, Some(Duration::from_millis(40)))
            .await;
        assert_eq!(
            child
                .select_proxy_for_connection(&Session::default())
                .await
                .unwrap()
                .name(),
            "a"
        );
    }

    #[tokio::test]
    async fn smart_inspection_does_not_seed_selection_or_touch_providers() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let members = provider(&["a", "b"]);
        let smart = super::Handler::new(
            super::HandlerOptions {
                name: "SMART".to_owned(),
                udp: true,
                ..Default::default()
            },
            20,
            vec![members.clone()],
            manager.clone(),
        );

        let snapshot = serde_json::to_value(smart.as_map().await).unwrap();
        assert_eq!(snapshot["all"], serde_json::json!(["a", "b"]));
        assert_eq!(snapshot["now"], "a");
        assert!(!smart.support_udp().await);
        assert!(matches!(
            smart.support_connector().await,
            crate::proxy::ConnectorType::None
        ));
        assert!(smart.selected_name.lock().await.is_none());
        assert_eq!(members.read().await.touches.load(Ordering::Relaxed), 0);
        assert!(manager.delay_history("a").await.is_empty());

        let chosen = smart
            .select_proxy_for_connection(&Session::default())
            .await
            .unwrap();
        assert_eq!(chosen.name(), "a");
        assert_eq!(smart.selected_name.lock().await.as_deref(), Some("a"));
        assert_eq!(members.read().await.touches.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn smart_preview_cannot_change_the_next_flow_within_tolerance() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        manager
            .report_delay("a", true, Some(Duration::from_millis(50)))
            .await;
        let smart = super::Handler::new(
            super::HandlerOptions::default(),
            20,
            vec![provider(&["a", "b"])],
            manager.clone(),
        );
        let session = Session::default();
        let first = smart.select_proxy_for_connection(&session).await.unwrap();
        assert_eq!(first.name(), "a");

        // Only the dashboard observes b temporarily beating the tolerance.
        manager
            .report_delay("b", true, Some(Duration::from_millis(10)))
            .await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");
        manager
            .report_delay("b", true, Some(Duration::from_millis(40)))
            .await;
        let next = smart.select_proxy_for_connection(&session).await.unwrap();
        assert_eq!(next.name(), "a");
    }

    #[tokio::test]
    async fn chooses_healthy_proxy_with_hysteresis_and_pins_for_flow() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        manager
            .report_delay("a", true, Some(Duration::from_millis(80)))
            .await;
        manager
            .report_delay("b", true, Some(Duration::from_millis(50)))
            .await;
        let smart = Arc::new(super::Handler::new(
            super::HandlerOptions {
                name: "SMART".to_owned(),
                udp: true,
                ..Default::default()
            },
            20,
            vec![provider(&["a", "b"])],
            manager.clone(),
        ));
        assert!(matches!(smart.proto(), OutboundType::Smart));
        let first = smart
            .select_proxy_for_connection(&Session::default())
            .await
            .unwrap();
        assert_eq!(first.name(), "b");
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");

        manager
            .report_delay("a", true, Some(Duration::from_millis(40)))
            .await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");

        manager
            .report_delay("a", true, Some(Duration::from_millis(20)))
            .await;
        let pinned = PinnedOutbound::capture(smart.clone(), &Session::default())
            .await
            .expect("Smart group must be resolved before dialing");
        assert_eq!(pinned.handler.name(), "a");
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "a");

        manager.report_alive("a", false).await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");
    }

    #[tokio::test]
    async fn pinned_udp_flow_respects_smart_udp_opt_out() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let smart: AnyOutboundHandler = Arc::new(super::Handler::new(
            super::HandlerOptions {
                name: "no-udp".to_owned(),
                udp: false,
                ..Default::default()
            },
            10,
            vec![provider(&["healthy"])],
            manager,
        ));
        let session = Session {
            network: crate::session::Network::Udp,
            ..Session::default()
        };
        assert!(!smart.support_udp().await);
        let Err(error) = PinnedOutbound::capture(smart, &session).await else {
            panic!("nested group selection must not bypass Smart UDP opt-out");
        };
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[tokio::test]
    async fn rejects_empty_or_entirely_unhealthy_proxy_set_without_dialing() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let empty = super::Handler::new(
            super::HandlerOptions {
                name: "empty".to_owned(),
                ..Default::default()
            },
            10,
            vec![provider(&[])],
            manager.clone(),
        );
        assert!(empty.get_active_proxy().await.is_none());
        assert!(
            empty
                .select_proxy_for_connection(&Session::default())
                .await
                .is_err()
        );

        manager.report_alive("dead", false).await;
        let unhealthy = super::Handler::new(
            super::HandlerOptions {
                name: "unhealthy".to_owned(),
                ..Default::default()
            },
            10,
            vec![provider(&["dead"])],
            manager,
        );
        assert!(unhealthy.get_active_proxy().await.is_none());
        assert!(
            unhealthy
                .select_proxy_for_connection(&Session::default())
                .await
                .is_err()
        );
        assert!(!unhealthy.support_udp().await);
    }
}
