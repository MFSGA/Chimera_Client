//! Smart scores recent probe stability, latency and failures in memory.
//! Traffic learning, ASN weighting and persistent profiles remain unsupported.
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
        let observations = self
            .proxy_manager
            .smart_candidates(&proxies, &self.opts.common_opts.url)
            .await;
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
        if !self.permits_udp_selection() {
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
    fn permits_udp_selection(&self) -> bool {
        self.opts.udp
    }

    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        Handler::get_proxies(self, false).await
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        self.select(false).await
    }

    async fn select_proxy_for_connection(
        &self,
        _session: &Session,
    ) -> io::Result<AnyOutboundHandler> {
        // PinnedOutbound checks UDP on the actual leaf after all dynamic
        // choices, avoiding a second selection with a synthetic session.
        self.required_selection().await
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
    fn pair(manager: &ProxyManager, target: Option<&str>) -> super::Handler {
        let mut options = super::HandlerOptions::default();
        options.common_opts.url = target.map(str::to_owned);
        super::Handler::new(options, 0, vec![provider(&["a", "b"])], manager.clone())
    }

    #[tokio::test]
    async fn quality_uses_stability_and_recovers_after_recent_failures() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let smart = pair(&manager, None);
        let report = |name, ms| {
            manager.report_delay(name, true, Some(Duration::from_millis(ms)))
        };
        for delay in [140, 1, 140, 5] {
            report("a", delay).await;
            report("b", 45).await;
        }
        // The last sample alone would prefer a. An isolated dip must not win.
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");
        for _ in 0..8 {
            report("a", 5).await;
        }
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "a");
        manager.report_delay("a", false, Some(Duration::ZERO)).await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");
        report("a", 0).await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");
        report("a", 0).await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "a");
    }

    #[tokio::test(start_paused = true)]
    async fn quality_uses_only_the_matched_target_and_expires_old_samples() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let target = "https://one.example/";
        let smart = pair(&manager, Some(target));
        for (name, ms) in [("a", 50), ("b", 10)] {
            manager
                .report_delay_for_url(
                    name,
                    target,
                    true,
                    Some(Duration::from_millis(ms)),
                )
                .await;
        }
        let other = pair(&manager, Some("https://two.example/"));
        manager
            .report_delay_for_url(
                "b",
                "https://two.example/",
                true,
                Some(Duration::from_secs(2)),
            )
            .await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");
        // A has no sample for the second target. A's faster first target
        // must not outrank a successful measurement for this host.
        assert_eq!(other.get_active_proxy().await.unwrap().name(), "b");
        manager
            .report_delay_for_url(
                "b",
                "https://two.example/",
                false,
                Some(Duration::ZERO),
            )
            .await;
        assert_eq!(other.get_active_proxy().await.unwrap().name(), "a");
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");
        manager.report_alive("b", false).await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "a");
        manager.report_alive("b", true).await;
        tokio::time::advance(Duration::from_secs(901)).await;
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "a");
        assert_eq!(manager.delay_history("b").await.len(), 3);
    }

    #[tokio::test]
    async fn quality_records_dial_failure_once_but_ignores_invalid_input() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let a = Arc::new(NoopOutboundHandler {
            name: "a".to_owned(),
        });
        assert!(
            manager
                .url_test(a.clone(), "not a URL", None)
                .await
                .is_err()
        );
        assert!(manager.alive("a").await);
        assert!(manager.delay_history("a").await.is_empty());
        assert!(
            manager
                .url_test(a, "http://one.example/", None)
                .await
                .is_err()
        );
        assert!(!manager.alive("a").await);
        assert_eq!(manager.delay_history("a").await.len(), 1);
        assert_eq!(
            pair(&manager, None)
                .get_active_proxy()
                .await
                .unwrap()
                .name(),
            "b"
        );
    }
}
