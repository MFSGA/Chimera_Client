//! Smart combines active probes with bounded, per-transport dial feedback.
//! Real demand can expedite a failed member's existing provider check.
mod decision;
pub(crate) mod learning;
mod penalty;
pub mod policy;
mod stats;

pub(crate) use decision::{SmartChoice, SmartDecision};

use std::{collections::HashSet, io, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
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
        utils::{RemoteConnector, provider_helper::collect_proxies},
    },
    session::{Network, Session},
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
    tcp: ArcSwap<Lane>,
    udp: ArcSwap<Lane>,
}

#[derive(Default)]
struct Lane {
    context: learning::Context,
    selected_name: Mutex<Option<String>>,
    history: Arc<learning::History>,
}

struct Selection {
    member: AnyOutboundHandler,
    ticket: learning::Ticket,
    explanation: SmartChoice,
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
            tcp: ArcSwap::default(),
            udp: ArcSwap::default(),
        }
    }

    async fn get_proxies(&self, touch: bool) -> Vec<AnyOutboundHandler> {
        collect_proxies::<true>(&self.providers, touch).await
    }

    fn lane(&self, network: Network) -> Arc<Lane> {
        match network {
            Network::Tcp => self.tcp.load_full(),
            Network::Udp => self.udp.load_full(),
        }
    }

    async fn udp_candidate(
        proxy: &AnyOutboundHandler,
        session: Option<&Session>,
    ) -> bool {
        if proxy.try_as_group_handler().is_none() {
            return proxy.support_udp().await;
        }
        // Look for a possible UDP path without consuming a turn or waking
        // providers. The actual session still decides for a mixed pool.
        // A child can lose its last UDP member during an association.
        let mut pending = vec![(proxy.clone(), 0)];
        let mut seen = HashSet::new();
        while let Some((node, depth)) = pending.pop() {
            let Some(group) = node.try_as_group_handler() else {
                if node.support_udp().await {
                    return true;
                }
                continue;
            };
            if depth >= 16
                || !group.permits_udp_selection()
                || !seen.insert(Arc::as_ptr(&node).addr())
            {
                continue;
            }
            match node.proto() {
                OutboundType::Selector
                | OutboundType::Fallback
                | OutboundType::UrlTest => {
                    if let Some(child) = group.get_active_proxy().await {
                        pending.push((child, depth + 1));
                    }
                }
                OutboundType::Smart | OutboundType::LoadBalance => {
                    let members = group.udp_candidates(session).await;
                    // A dead UDP node cannot make a TCP-only sibling usable.
                    // Each child Smart can have a different probe target.
                    let health = if let Some(smart) = group.as_smart() {
                        Some(
                            smart
                                .proxy_manager
                                .smart_candidates(
                                    &members,
                                    &smart.opts.common_opts.url,
                                )
                                .await,
                        )
                    } else {
                        None
                    };
                    for (index, member) in members.iter().enumerate() {
                        if health
                            .as_ref()
                            .is_some_and(|states| !states.members[index].alive)
                        {
                            continue;
                        }
                        if member.try_as_group_handler().is_some() {
                            pending.push((member.clone(), depth + 1));
                        } else if member.support_udp().await {
                            return true;
                        }
                    }
                }
                // Relay validates its actual hops only on a cache miss.
                _ => return true,
            }
        }
        false
    }

    // A preview can consult live quality, but never seeds hysteresis or
    // asks a lazy provider for a check.
    async fn select(
        &self,
        network: Network,
        session: Option<&Session>,
        active: Option<&learning::Feedback>,
    ) -> Option<Selection> {
        let for_connection = session.is_some();
        let proxies = self.get_proxies(for_connection).await;
        let lane = self.lane(network);
        let target = &self.opts.common_opts.url;
        // A live UDP association keeps its member while it remains eligible.
        // Only build the full set of scores if we need to select again.
        if let Some(index) = active
            .and_then(|choices| choices.matching_member(&lane.history, &proxies))
            && self
                .proxy_manager
                .smart_member_alive(proxies[index].name(), target)
                .await
            && (proxies.len() == 1
                || Self::udp_candidate(&proxies[index], session).await)
        {
            return Some(Selection {
                member: proxies[index].clone(),
                ticket: lane.history.ticket(None, index, &proxies[index]),
                explanation: SmartChoice::association(index, proxies.len()),
            });
        }
        let probes = self.proxy_manager.smart_candidates(&proxies, target).await;
        let probe = probes.leader?;
        let mut observations = probes.members;
        let site = lane.history.site(session);
        let preferred = lane.history.adjust(
            site,
            &proxies,
            &mut observations,
            self.tolerance,
            None,
        );
        let mut selected_name = lane.selected_name.lock().await;
        let preferred = preferred.map(|i| proxies[i].name());
        let rank = policy::rank(
            &observations,
            if site.is_some() {
                preferred
            } else {
                selected_name.as_deref()
            },
            self.tolerance,
        )?;
        let mut index = rank.winner;
        if network == Network::Udp && proxies.len() > 1 {
            drop(selected_name);
            // Only check the winner in the common case. Avoid promoting
            // a TCP-only fallback when learning downgrades the UDP path.
            if !Self::udp_candidate(&proxies[index], session).await {
                observations[index].alive = false;
                for (proxy, candidate) in proxies.iter().zip(&mut observations) {
                    if candidate.alive {
                        candidate.alive = Self::udp_candidate(proxy, session).await;
                    }
                }
                selected_name = lane.selected_name.lock().await;
                // If there is no usable alternative retain the original
                // choice so capture reports Unsupported as before.
                index = policy::choose(
                    &observations,
                    if site.is_some() {
                        preferred
                    } else {
                        selected_name.as_deref()
                    },
                    self.tolerance,
                )
                .unwrap_or(index);
            } else {
                selected_name = lane.selected_name.lock().await;
            }
        }
        let selected = proxies[index].clone();
        if for_connection
            && !crate::app::remote_content_manager::probing()
            && selected_name.as_deref() != Some(selected.name())
        {
            *selected_name = Some(selected.name().to_owned());
        }
        Some(Selection {
            ticket: lane.history.ticket(site, index, &selected),
            explanation: SmartChoice::ranked(
                network,
                site,
                &observations,
                probe,
                rank,
                index,
                self.tolerance,
            ),
            member: selected,
        })
    }

    async fn required_selection(
        &self,
        network: Network,
        session: &Session,
        active: Option<&learning::Feedback>,
    ) -> io::Result<Selection> {
        self.select(network, Some(session), active)
            .await
            .ok_or_else(|| {
                io::Error::other(format!(
                    "smart group `{}` has no healthy proxies",
                    self.name()
                ))
            })
    }

    pub(super) async fn capture(
        &self,
        session: &Session,
        feedback: &mut learning::Feedback,
        active: Option<&learning::Feedback>,
    ) -> io::Result<AnyOutboundHandler> {
        let choice = self
            .required_selection(session.network, session, active)
            .await?;
        feedback.explanation.get_or_insert(choice.explanation);
        feedback.push(choice.ticket);
        Ok(choice.member)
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

    async fn reset_connection_pool(&self) -> io::Result<u32> {
        // The runtime parks a scoped lane before publishing a new network.
        // The first flow may then retire pools again (e.g. DNS-only change).
        // Don't discard the newly restored history in that second reset.
        for slot in [&self.tcp, &self.udp] {
            slot.rcu(|lane| {
                if lane.history.scoped() {
                    lane.clone()
                } else {
                    Arc::default()
                }
            });
        }
        Ok(0)
    }

    async fn support_udp(&self) -> bool {
        if !self.permits_udp_selection() {
            return false;
        }
        match self.select(Network::Udp, None, None).await {
            Some(selection) => selection.member.support_udp().await,
            None => false,
        }
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let Selection {
            member: selected, ..
        } = self.required_selection(Network::Tcp, sess, None).await?;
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
        let Selection {
            member: selected, ..
        } = self.required_selection(Network::Udp, sess, None).await?;
        let datagram = selected.connect_datagram(sess, resolver).await?;
        datagram.append_to_chain(self.name()).await;
        Ok(datagram)
    }

    async fn support_connector(&self) -> ConnectorType {
        match self.select(Network::Tcp, None, None).await {
            Some(selection) => selection.member.support_connector().await,
            None => ConnectorType::Tcp,
        }
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let Selection {
            member: selected, ..
        } = self.required_selection(Network::Tcp, sess, None).await?;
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
        let Selection {
            member: selected, ..
        } = self.required_selection(Network::Udp, sess, None).await?;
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
    fn as_smart(&self) -> Option<&Handler> {
        Some(self)
    }

    fn permits_udp_selection(&self) -> bool {
        self.opts.udp
    }

    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        Handler::get_proxies(self, false).await
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        self.select(Network::Tcp, None, None)
            .await
            .map(|selection| selection.member)
    }

    async fn select_proxy_for_connection(
        &self,
        session: &Session,
    ) -> io::Result<AnyOutboundHandler> {
        // PinnedOutbound checks UDP on the actual leaf after all dynamic
        // choices, avoiding a second selection with a synthetic session.
        self.required_selection(session.network, session, None)
            .await
            .map(|selection| selection.member)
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
    async fn merged_members_keep_first_identity_and_touch_each_provider_only_on_use()
    {
        let empty = provider(&[]);
        let first = provider(&["a", "a", "b"]);
        let last = provider(&["b", "c", "a", "d", "d"]);
        let smart = super::Handler::new(
            super::HandlerOptions::default(),
            0,
            vec![empty.clone(), first.clone(), last.clone()],
            ProxyManager::new(Arc::new(NoopResolver), None),
        );
        for touch in [false, true] {
            let merged = smart.get_proxies(touch).await;
            assert_eq!(
                merged.iter().map(|p| p.name()).collect::<Vec<_>>(),
                ["a", "b", "c", "d"]
            );
            assert!(Arc::ptr_eq(&merged[0], &first.read().await.proxies[0]));
            assert!(Arc::ptr_eq(&merged[1], &first.read().await.proxies[2]));
            assert!(Arc::ptr_eq(&merged[2], &last.read().await.proxies[1]));
            assert!(Arc::ptr_eq(&merged[3], &last.read().await.proxies[3]));
            for source in [&empty, &first, &last] {
                assert_eq!(
                    source.read().await.touches.load(Ordering::Relaxed),
                    usize::from(touch)
                );
            }
        }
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
        let tcp = serde_json::to_value(
            smart.decision(crate::session::Network::Tcp, None).await,
        )
        .unwrap();
        assert_eq!(tcp["selected"], "a");
        assert_eq!(tcp["reason"], "lowest_score");
        let udp = serde_json::to_value(
            smart.decision(crate::session::Network::Udp, None).await,
        )
        .unwrap();
        assert!(udp["selected"].is_null());
        assert_eq!(udp["reason"], "no_udp_candidate");
        assert!(!smart.support_udp().await);
        assert!(matches!(
            smart.support_connector().await,
            crate::proxy::ConnectorType::None
        ));
        assert!(smart.tcp.load_full().selected_name.lock().await.is_none());
        assert_eq!(members.read().await.touches.load(Ordering::Relaxed), 0);
        assert!(manager.delay_history("a").await.is_empty());

        let chosen = smart
            .select_proxy_for_connection(&Session::default())
            .await
            .unwrap();
        assert_eq!(chosen.name(), "a");
        assert_eq!(
            smart.tcp.load_full().selected_name.lock().await.as_deref(),
            Some("a")
        );
        assert_eq!(members.read().await.touches.load(Ordering::Relaxed), 1);
    }

    fn target(host: &str) -> Session {
        Session {
            destination: crate::session::SocksAddr::try_from((host.to_owned(), 443))
                .unwrap(),
            ..Session::default()
        }
    }

    // Adapted from clash-rs smart/mod.rs::selection_tests (Apache-2.0): only
    // successful business dials establish a site's preferred member.
    #[tokio::test(start_paused = true)]
    async fn a_site_keeps_its_proxy_without_affecting_another_site() {
        use crate::session::Network;
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let members = provider(&["a", "b"]);
        let smart = super::Handler::new(
            super::HandlerOptions::default(),
            20,
            vec![members.clone()],
            manager.clone(),
        );
        let site = target("Video.Example.");
        let other = target("docs.example");
        let preview = async |sess: &Session| {
            serde_json::to_value(smart.decision(Network::Tcp, Some(sess)).await)
                .unwrap()
        };
        let mut feedback = super::learning::Feedback::default();
        assert_eq!(
            smart
                .capture(&site, &mut feedback, None)
                .await
                .unwrap()
                .name(),
            "a"
        );
        manager
            .report_delay("a", true, Some(Duration::from_millis(60)))
            .await;
        manager
            .report_delay("b", true, Some(Duration::from_millis(50)))
            .await;
        assert_eq!(preview(&site).await["selected"], "b", "unfinished dial");
        feedback.success(Duration::from_millis(30));
        let again = target("video.example");
        let view = preview(&again).await;
        assert_eq!(view["selected"], "a");
        assert_eq!(view["reason"], "tolerance");
        assert_eq!(view["explanation"]["basis"], "tolerance");
        assert_eq!(view["explanation"]["scores"]["scorePosition"], 2);
        assert_eq!(view["explanation"]["position"], 1);
        assert_eq!(view["previous"], "a");
        assert_eq!(view["candidates"][0]["recent"]["outcomes"], 1);
        assert_eq!(view, preview(&again).await);
        assert_eq!(preview(&other).await["selected"], "b");
        assert!(preview(&other).await["previous"].is_null());
        assert_eq!(members.read().await.touches.load(Ordering::Relaxed), 1);
        assert_eq!(
            smart
                .select_proxy_for_connection(&other)
                .await
                .unwrap()
                .name(),
            "b"
        );
        assert_eq!(
            smart
                .select_proxy_for_connection(&again)
                .await
                .unwrap()
                .name(),
            "a"
        );
        manager.report_alive("a", false).await;
        assert_eq!(preview(&again).await["selected"], "b");
        manager.report_alive("a", true).await;
        tokio::time::advance(Duration::from_secs(300)).await;
        assert!(preview(&again).await["previous"].is_null());
        assert!(preview(&again).await["candidates"][0]["recent"].is_null());
    }

    #[tokio::test(start_paused = true)]
    async fn dial_and_preview_share_the_same_latency_explanation() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        manager
            .report_delay("a", true, Some(Duration::from_millis(10)))
            .await;
        manager
            .report_delay("b", true, Some(Duration::from_millis(30)))
            .await;
        let smart = super::Handler::new(
            super::HandlerOptions::default(),
            0,
            vec![provider(&["a", "b"])],
            manager,
        );
        let slow = target("slow.example");
        for _ in 0..4 {
            let mut feedback = super::learning::Feedback::default();
            let member = smart.capture(&slow, &mut feedback, None).await.unwrap();
            assert_eq!(member.name(), "a");
            feedback.success(Duration::from_millis(100));
        }
        let view =
            serde_json::to_value(smart.decision(slow.network, Some(&slow)).await)
                .unwrap();
        let mut feedback = super::learning::Feedback::default();
        assert_eq!(
            smart
                .capture(&slow, &mut feedback, None)
                .await
                .unwrap()
                .name(),
            "b"
        );
        let actual = serde_json::to_value(feedback.explanation).unwrap();
        assert_eq!(actual, view["explanation"]);
        assert_eq!(actual["basis"], "learnedDelay");
        assert_eq!(actual["scores"]["probePosition"], 1);
        assert_eq!(actual["scores"]["scorePosition"], 2);
        assert_eq!(actual["scores"]["adjustedDelayMs"], 30);
        assert!(!actual.to_string().contains("slow.example"));
        assert_eq!(
            smart
                .select_proxy_for_connection(&target("fast.example"))
                .await
                .unwrap()
                .name(),
            "a"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_site_does_not_penalize_a_sibling_or_a_shared_ip() {
        use crate::session::Network;
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let smart = super::Handler::new(
            super::HandlerOptions::default(),
            0,
            vec![provider(&["a", "b"])],
            manager,
        );
        let mut site = target("bad.example");
        let mut other = target("good.example");
        site.resolved_ip = Some("192.0.2.1".parse().unwrap());
        other.resolved_ip = site.resolved_ip;
        for _ in 0..2 {
            let mut feedback = super::learning::Feedback::default();
            assert_eq!(
                smart
                    .capture(&site, &mut feedback, None)
                    .await
                    .unwrap()
                    .name(),
                "a"
            );
            feedback.failure(&io::ErrorKind::ConnectionReset.into());
        }
        assert_eq!(
            smart
                .select_proxy_for_connection(&site)
                .await
                .unwrap()
                .name(),
            "b"
        );
        for sess in [other, target("192.0.2.1")] {
            let view = serde_json::to_value(
                smart.decision(Network::Tcp, Some(&sess)).await,
            )
            .unwrap();
            assert_eq!(view["selected"], "a");
            assert!(view["candidates"][0]["recent"].is_null());
            assert_eq!(
                smart
                    .select_proxy_for_connection(&sess)
                    .await
                    .unwrap()
                    .name(),
                "a"
            );
        }
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(
            smart
                .select_proxy_for_connection(&site)
                .await
                .unwrap()
                .name(),
            "a"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn resetting_network_pools_detaches_both_lanes_and_inflight_feedback() {
        use crate::session::Network;
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let smart = super::Handler::new(
            super::HandlerOptions {
                udp: true,
                ..Default::default()
            },
            0,
            vec![provider(&["a", "b"])],
            manager,
        );
        let tcp = target("site.example");
        let udp = Session {
            network: Network::Udp,
            ..target("site.example")
        };
        let mut pending = Vec::new();
        for sess in [&tcp, &udp] {
            let mut feedback = super::learning::Feedback::default();
            smart.capture(sess, &mut feedback, None).await.unwrap();
            feedback.clone().success(Duration::from_millis(55));
            pending.push(feedback);
        }
        assert_eq!(smart.reset_connection_pool().await.unwrap(), 0);
        for feedback in pending {
            feedback.failure(&io::ErrorKind::ConnectionReset.into());
        }
        for sess in [&tcp, &udp] {
            for site in [Some(sess), None] {
                let view =
                    serde_json::to_value(smart.decision(sess.network, site).await)
                        .unwrap();
                assert!(view["previous"].is_null());
                assert!(view["candidates"][0]["recent"].is_null());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_direct_ip_counts_once_across_numeric_forms() {
        use crate::session::Network;
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let smart = super::Handler::new(
            super::HandlerOptions::default(),
            0,
            vec![provider(&["a", "b"])],
            manager,
        );
        let sess = target("192.0.2.3");
        let mut feedback = super::learning::Feedback::default();
        smart.capture(&sess, &mut feedback, None).await.unwrap();
        feedback.failure(&io::ErrorKind::ConnectionReset.into());
        for addr in ["192.0.2.3", "192.0.2.3.", "::ffff:192.0.2.3", "2001:db8::3"] {
            let view = serde_json::to_value(
                smart.decision(Network::Tcp, Some(&target(addr))).await,
            )
            .unwrap();
            assert_eq!(view["selected"], "a");
            let sample = &view["candidates"][0]["recent"];
            if addr.starts_with("2001") {
                assert!(sample.is_null());
            } else {
                assert_eq!(sample["failures"], 1);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn explain_separates_unprobed_slow_setup_from_confirmed_failures() {
        let smart = super::Handler::new(
            super::HandlerOptions::default(),
            15,
            vec![provider(&["a", "b"])],
            ProxyManager::new(Arc::new(NoopResolver), None),
        );
        let site = target("slow.example");
        let mut ticket = super::learning::Feedback::default();
        smart.capture(&site, &mut ticket, None).await.unwrap();
        let preview = async || {
            serde_json::to_value(smart.decision(site.network, Some(&site)).await)
                .unwrap()
        };
        for _ in 0..3 {
            ticket.clone().success(Duration::from_millis(320));
        }
        let cold = preview().await;
        assert_eq!(cold["selected"], "a");
        assert!(cold["candidates"][0].get("penaltySource").is_none());
        ticket.clone().success(Duration::from_millis(320));
        for expected in ["slowDial", "both"] {
            let next = preview().await;
            assert_eq!(next["selected"], "b");
            assert_eq!(next["candidates"][1]["penaltySource"], expected);
            let scores = &next["explanation"]["scores"];
            assert_eq!(scores["probeLeaderPenaltySource"], expected);
            let mut selected = super::learning::Feedback::default();
            smart.capture(&site, &mut selected, None).await.unwrap();
            assert_eq!(
                serde_json::to_value(selected.explanation).unwrap(),
                next["explanation"]
            );
            if expected == "slowDial" {
                for _ in 0..2 {
                    ticket
                        .clone()
                        .failure(&io::ErrorKind::ConnectionRefused.into());
                }
            }
        }
        tokio::time::advance(Duration::from_secs(31)).await;
        assert_eq!(
            preview().await["candidates"][1]["penaltySource"],
            "slowDial"
        );
        tokio::time::advance(Duration::from_secs(270)).await;
        assert_eq!(preview().await["selected"], "a");
    }

    #[tokio::test(start_paused = true)]
    async fn decision_tracks_actual_tolerance_and_short_lived_dial_failures() {
        use crate::session::Network;
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let members = provider(&["a", "b"]);
        let smart = super::Handler::new(
            super::HandlerOptions::default(),
            20,
            vec![members.clone()],
            manager.clone(),
        );
        let sess = Session::default();
        let mut feedback = super::learning::Feedback::default();
        assert_eq!(
            smart
                .capture(&sess, &mut feedback, None)
                .await
                .unwrap()
                .name(),
            "a"
        );
        manager
            .report_delay("a", true, Some(Duration::from_millis(60)))
            .await;
        manager
            .report_delay("b", true, Some(Duration::from_millis(50)))
            .await;
        let preview = async || {
            serde_json::to_value(smart.decision(Network::Tcp, None).await).unwrap()
        };
        let kept = preview().await;
        assert_eq!(kept["reason"], "tolerance");
        assert_eq!(kept["selected"], "a");
        assert_eq!(kept["candidates"][1]["reason"], "within_tolerance");
        for _ in 0..2 {
            feedback
                .clone()
                .failure(&io::ErrorKind::ConnectionRefused.into());
        }
        let changed = preview().await;
        assert_eq!(changed["selected"], "b");
        assert_eq!(changed["previous"], "a");
        let a = &changed["candidates"][1];
        assert_eq!(a["reason"], "higher_penalty");
        assert_eq!(a["recent"]["failures"], 2);
        assert_eq!(a["recent"]["penaltyRemainingMs"], 30000);
        assert_eq!(changed, preview().await);
        assert_eq!(smart.get_active_proxy().await.unwrap().name(), "b");
        assert_eq!(members.read().await.touches.load(Ordering::Relaxed), 1);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(preview().await["selected"], "a");
        manager.report_alive("a", false).await;
        manager.report_alive("b", false).await;
        assert_eq!(preview().await["reason"], "no_healthy_candidate");
        assert!(preview().await["selected"].is_null());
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
