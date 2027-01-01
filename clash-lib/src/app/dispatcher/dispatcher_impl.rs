#[cfg(test)]
mod udp_concurrency_tests;
mod udp_dispatch;

use super::attribution::{AttemptEvidence, Cause};
#[cfg(feature = "mcp")]
use crate::app::flow::evidence::{AttemptContext, Stage};
use futures::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, sync::RwLock, task::JoinHandle};
use tracing::{Instrument, debug, error, info_span, instrument, trace, warn};

use crate::{
    app::{
        dispatcher::{
            TrackedStream,
            statistics_manager::{FlowEndReason, StatisticsManager, TrackerInfo},
            tracked::TrackedDatagram,
        },
        dns::{ClashResolver, ThreadSafeDNSResolver},
        outbound::manager::ThreadSafeOutboundManager,
        path_policy::compile_path_plan,
        router::{RoutingSnapshot, ThreadSafeRouter},
        runtime_state::{DecisionContext, DecisionVersions},
    },
    common::io::{DEFAULT_BUFFER_SIZE, RelayBufferSize, ShutdownMode},
    config::{
        def::{FindProcessMode, RunMode},
        internal::proxy::{PROXY_DIRECT, PROXY_GLOBAL},
    },
    proxy::{
        AnyInboundDatagram, ClientStream, OutboundType,
        datagram::{UdpPacket, is_fatal_socket_error},
        group::smart::learning::{Feedback as SmartFeedback, UdpSample},
        utils::ToCanonical,
    },
    session::{Session, SocksAddr, find_process_name},
};

const UDP_SESSION_IDLE: Duration = Duration::from_secs(10);
const UDP_STALE_PACKET_MAX_RETRIES: usize = 3;
const ROUTE_NOT_EVALUATED: &str = "notEvaluated";

fn not_evaluated_route() -> crate::app::flow::RouteDecision {
    crate::app::flow::RouteDecision {
        outbound: ROUTE_NOT_EVALUATED.to_owned(),
        rule: None,
    }
}

/// A datagram can be in-flight when automatic network observation retires its
/// association. Replan the same packet on the new generation instead of
/// silently losing the only packet in a short-lived flow. Never retry a
/// packet that was already handed to a live outbound socket.
fn queue_udp_packet_retry(
    packet: UdpPacket,
    pending: &mut Option<UdpPacket>,
    retries: &mut usize,
) {
    if *retries < UDP_STALE_PACKET_MAX_RETRIES {
        *retries += 1;
        *pending = Some(packet);
    } else {
        warn!(
            retries = *retries,
            "dropping UDP packet after repeated concurrent network changes"
        );
    }
}
const UDP_FLOW_DECISION_MAX: usize = 1024;
const UDP_HEALTH_PROOF_MAX: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
struct DirectPathPlanningError {
    kind: std::io::ErrorKind,
    message: String,
    policy_generation: u64,
    network_generation: u64,
    candidate_paths: Vec<crate::app::flow::NetworkPathId>,
    rejected: Vec<crate::app::flow::CandidateRejection>,
}

impl DirectPathPlanningError {
    fn kind(&self) -> std::io::ErrorKind {
        self.kind
    }
}

impl std::fmt::Display for DirectPathPlanningError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for DirectPathPlanningError {}

fn classify_path_planning_failure(
    error: &DirectPathPlanningError,
    policy_generation: u64,
    network_generation: u64,
) -> (crate::app::flow::PathExecutionOutcome, String) {
    let network_changed = network_generation != error.network_generation;
    let policy_changed = policy_generation != error.policy_generation;
    if !network_changed && !policy_changed {
        return (
            crate::app::flow::PathExecutionOutcome::PathPlanningFailed,
            error.to_string(),
        );
    }

    let reason = if network_changed && policy_changed {
        "networkAndPolicyChangedDuringPathPlanning"
    } else if network_changed {
        "networkChangedDuringPathPlanning"
    } else {
        "policyChangedDuringPathPlanning"
    };
    (
        crate::app::flow::PathExecutionOutcome::StaleDecisionDiscarded,
        reason.to_owned(),
    )
}

fn dispatch_failure_record(
    flow_id: uuid::Uuid,
    versions_at_start: DecisionVersions,
    versions_at_failure: DecisionVersions,
    route: crate::app::flow::RouteDecision,
    destination: &SocksAddr,
    failure_kind: &str,
    reason: String,
) -> crate::app::flow::PathDecisionRecord {
    let decision_became_stale = versions_at_failure != versions_at_start;
    crate::app::flow::PathDecisionRecord {
        flow_id,
        config_version: versions_at_start.0,
        config_version_at_completion: (versions_at_failure.0 != versions_at_start.0)
            .then_some(versions_at_failure.0),
        policy_version: versions_at_failure.1,
        network_version: versions_at_failure.2,
        operation_id: versions_at_start.3,
        outcome: if decision_became_stale {
            crate::app::flow::PathExecutionOutcome::StaleDecisionDiscarded
        } else {
            crate::app::flow::PathExecutionOutcome::PathPlanningFailed
        },
        route,
        destination: Some(destination.to_string()),
        candidate_paths: Vec::new(),
        selected_path: None,
        rejected: Vec::new(),
        failure_kind: Some(failure_kind.to_owned()),
        reason,
        recorded_at_ms: chrono::Utc::now().timestamp_millis(),
    }
}

/// Resolve the outbound selected by routing without silently changing the
/// user's routing policy. DIRECT is only used when explicitly selected by
/// a rule, active group member, or Direct mode; missing names fail closed.
struct SelectedOutbound<H> {
    handler: H,
    effective_name: String,
}

async fn select_outbound_for_flow<H, F, Fut>(
    requested_name: &str,
    lookup: F,
) -> std::io::Result<Option<SelectedOutbound<H>>>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Option<H>>>,
{
    Ok(lookup(requested_name.to_owned())
        .await?
        .map(|handler| SelectedOutbound {
            handler,
            effective_name: requested_name.to_owned(),
        }))
}

async fn explain_versions_from_status(
    status: Option<&Arc<RwLock<crate::app::network::NetworkStatus>>>,
    fallback_network_version: u64,
) -> DecisionVersions {
    match status {
        Some(status) => status.read().await.decision_versions(),
        None => (0, 0, fallback_network_version, 0),
    }
}

async fn udp_path_cache_versions(
    status: Option<&Arc<RwLock<crate::app::network::NetworkStatus>>>,
    fallback_network_version: u64,
) -> (u64, u64) {
    match status {
        Some(status) => status
            .write()
            .await
            .path_cache_versions()
            .unwrap_or((fallback_network_version, 0)),
        None => (fallback_network_version, 0),
    }
}

// A path can be superseded solely by policy. Only a changed network or
// socket generation establishes that the network was invalidated.
fn discarded_udp_path(
    planned_network: u64,
    observed_network: u64,
    sockets_changed: bool,
) -> crate::app::flow::PathExecutionOutcome {
    use crate::app::flow::PathExecutionOutcome;
    if sockets_changed || planned_network != observed_network {
        PathExecutionOutcome::StaleNetworkDiscarded
    } else {
        PathExecutionOutcome::StaleDecisionDiscarded
    }
}

async fn udp_path_selection_is_current(
    status: Option<&Arc<RwLock<crate::app::network::NetworkStatus>>>,
    selection: &crate::app::flow::DirectPathSelection,
) -> bool {
    let Some(status) = status else {
        return false;
    };
    status.write().await.path_cache_versions()
        == Some((selection.network_generation, selection.policy_generation))
}

async fn store_path_decision(
    status: Option<&Arc<RwLock<crate::app::network::NetworkStatus>>>,
    decision: crate::app::flow::PathDecisionRecord,
) {
    if let Some(status) = status {
        let _ = status.write().await.record_path_decision(decision);
    }
}

async fn store_attempt(
    status: Option<&Arc<RwLock<crate::app::network::NetworkStatus>>>,
    #[cfg(feature = "mcp")] context: Option<Box<AttemptContext>>,
    evidence: AttemptEvidence,
    decision: crate::app::flow::PathDecisionRecord,
) {
    if let Some(status) = status {
        status.write().await.record_dial(
            decision,
            Some(evidence),
            #[cfg(feature = "mcp")]
            context,
        );
    }
}

fn confirmed_udp_path(
    planned: Option<&crate::app::flow::NetworkPathId>,
    observed: Option<&crate::app::flow::NetworkPathId>,
) -> Option<crate::app::flow::NetworkPathId> {
    observed.filter(|actual| Some(*actual) == planned).cloned()
}

/// DIRECT has a planned path to compare against the socket's reported path.
/// Proxy outbounds have no DIRECT PathPlan here, so only their connector's
/// observed local socket path can scope proxy-UDP health evidence.
fn udp_health_path(
    outbound_name: &str,
    planned: Option<&crate::app::flow::NetworkPathId>,
    observed: Option<&crate::app::flow::NetworkPathId>,
) -> Option<crate::app::flow::NetworkPathId> {
    if outbound_name == PROXY_DIRECT {
        confirmed_udp_path(planned, observed)
    } else {
        observed.cloned()
    }
}

fn capture_udp_health_proof(
    reporter: &crate::app::runtime_state::TrafficReporter,
    outbound_name: &str,
    planned: Option<&crate::app::flow::NetworkPathId>,
    observed: Option<&crate::app::flow::NetworkPathId>,
    destination: &SocksAddr,
) -> Option<crate::app::runtime_state::TrafficProof> {
    let path = udp_health_path(outbound_name, planned, observed)?;
    let direct = outbound_name == PROXY_DIRECT;
    let kind = if direct {
        crate::app::runtime_state::TrafficKind::DirectUdp
    } else {
        crate::app::runtime_state::TrafficKind::ProxyUdp
    };
    // A proxied response proves the local path used to reach the proxy, not a
    // direct path to the remote UDP target.
    let health_destination = direct
        .then(|| direct_udp_health_destination(destination))
        .flatten();
    Some(reporter.capture_scoped(kind, Some(path), health_destination))
}

fn classify_flow_end_reason(
    result: &Result<
        crate::common::io::BidirectionalCopyReport,
        crate::common::io::CopyBidirectionalError,
    >,
    network_changed: bool,
) -> FlowEndReason {
    match result {
        Ok(report) if report.idle_timeout => FlowEndReason::IdleTimeout,
        Ok(_) => FlowEndReason::Completed,
        Err(
            crate::common::io::CopyBidirectionalError::LeftClosed(error)
            | crate::common::io::CopyBidirectionalError::RightClosed(error)
            | crate::common::io::CopyBidirectionalError::Other(error),
        ) if error.kind() == std::io::ErrorKind::TimedOut => {
            FlowEndReason::IdleTimeout
        }
        Err(_) if network_changed => FlowEndReason::NetworkChanged,
        Err(crate::common::io::CopyBidirectionalError::LeftClosed(_)) => {
            FlowEndReason::InboundClosed
        }
        Err(crate::common::io::CopyBidirectionalError::RightClosed(_)) => {
            FlowEndReason::OutboundClosed
        }
        Err(crate::common::io::CopyBidirectionalError::Other(_)) => {
            FlowEndReason::IoError
        }
    }
}

fn should_track_global_selector(mode: RunMode, outbound_type: OutboundType) -> bool {
    matches!(mode, RunMode::Global)
        && matches!(outbound_type, OutboundType::Selector)
}

pub struct Dispatcher {
    pub(crate) routing: Arc<RoutingSnapshot>,
    resolver: ThreadSafeDNSResolver,
    manager: Arc<StatisticsManager>,
    tcp_buffer_size: Option<usize>,
    proxy_resolve_local: bool,
    mode: Arc<RwLock<RuntimeModeState>>,
    configured_mode: RunMode,
    find_process_mode: FindProcessMode,
    #[cfg(feature = "mcp")]
    pub(crate) capture_dials: bool,
    network_generation: Arc<AtomicU64>,
    traffic_reporter: OnceLock<crate::app::runtime_state::TrafficReporter>,
    network_status: OnceLock<Arc<RwLock<crate::app::network::NetworkStatus>>>,
}

struct RuntimeModeState {
    effective: RunMode,
    override_mode: Option<RunMode>,
    revision: u64,
}

impl RuntimeModeState {
    fn apply_override(&mut self, mode: RunMode) {
        self.revision = self.revision.wrapping_add(1);
        self.effective = mode;
        self.override_mode = Some(mode);
    }

    fn clear_override(&mut self, configured_mode: RunMode) {
        self.revision = self.revision.wrapping_add(1);
        self.effective = configured_mode;
        self.override_mode = None;
    }
}

impl Debug for Dispatcher {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatcher").finish()
    }
}

impl Dispatcher {
    async fn explain_versions(&self) -> DecisionVersions {
        explain_versions_from_status(self.network_status.get(), 0).await
    }

    async fn record_path_decision(
        &self,
        decision: crate::app::flow::PathDecisionRecord,
    ) {
        store_path_decision(self.network_status.get(), decision).await;
    }

    pub fn new(
        outbound_manager: ThreadSafeOutboundManager,
        router: ThreadSafeRouter,
        resolver: ThreadSafeDNSResolver,
        mode: RunMode,
        statistics_manager: Arc<StatisticsManager>,
        tcp_buffer_size: Option<usize>,
        proxy_resolve_local: bool,
    ) -> Self {
        Self::new_with_process_mode(
            outbound_manager,
            router,
            resolver,
            mode,
            FindProcessMode::Strict,
            statistics_manager,
            tcp_buffer_size,
            proxy_resolve_local,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_process_mode(
        outbound_manager: ThreadSafeOutboundManager,
        router: ThreadSafeRouter,
        resolver: ThreadSafeDNSResolver,
        mode: RunMode,
        find_process_mode: FindProcessMode,
        statistics_manager: Arc<StatisticsManager>,
        tcp_buffer_size: Option<usize>,
        proxy_resolve_local: bool,
    ) -> Self {
        Self {
            routing: Arc::new(RoutingSnapshot {
                router,
                outbound_manager,
            }),
            resolver,
            manager: statistics_manager,
            tcp_buffer_size,
            proxy_resolve_local,
            mode: Arc::new(RwLock::new(RuntimeModeState {
                effective: mode,
                override_mode: None,
                revision: 0,
            })),
            configured_mode: mode,
            find_process_mode,
            #[cfg(feature = "mcp")]
            capture_dials: false,
            network_generation: Arc::new(AtomicU64::new(0)),
            traffic_reporter: OnceLock::new(),
            network_status: OnceLock::new(),
        }
    }

    pub(crate) fn attach_traffic_reporter(
        &self,
        reporter: crate::app::runtime_state::TrafficReporter,
    ) {
        let _ = self.traffic_reporter.set(reporter);
    }

    pub(crate) fn attach_network_status(
        &self,
        status: Arc<RwLock<crate::app::network::NetworkStatus>>,
    ) {
        let _ = self.network_status.set(status);
    }

    async fn plan_direct_path(
        &self,
        outbound_name: &str,
        rule: Option<&dyn crate::app::router::RuleMatcher>,
        connect_sess: &Session,
    ) -> Result<
        Option<(crate::app::flow::DirectPathSelection, u64)>,
        DirectPathPlanningError,
    > {
        let endpoint_family = if outbound_name == PROXY_DIRECT {
            match &connect_sess.destination {
                SocksAddr::Ip(address) => {
                    Some(crate::app::flow::AddressFamily::from(address.ip()))
                }
                SocksAddr::Domain(_, _) => None,
            }
        } else {
            None
        };
        Self::plan_direct_path_with_status(
            self.network_status.get().cloned(),
            outbound_name,
            rule,
            connect_sess,
            endpoint_family,
        )
        .await
    }

    async fn plan_direct_path_with_status(
        network_status: Option<Arc<RwLock<crate::app::network::NetworkStatus>>>,
        outbound_name: &str,
        rule: Option<&dyn crate::app::router::RuleMatcher>,
        connect_sess: &Session,
        endpoint_family: Option<crate::app::flow::AddressFamily>,
    ) -> Result<
        Option<(crate::app::flow::DirectPathSelection, u64)>,
        DirectPathPlanningError,
    > {
        if outbound_name == PROXY_DIRECT
            && connect_sess.iface.is_none()
            && matches!(
                &connect_sess.destination,
                SocksAddr::Ip(address)
                    if address.ip().is_loopback()
                        || address.ip().is_unspecified()
                        || address.ip().is_multicast()
            )
        {
            // Local and group destinations do not traverse an observed
            // physical default path. Preserve the system-managed socket path.
            return Ok(None);
        }
        let Some(status) = network_status.as_ref() else {
            return Ok(None);
        };
        let observation = status.write().await.path_planning_snapshot();
        let Some((network_generation, observations, tun_enabled, mut intent)) =
            observation
        else {
            return Ok(None);
        };

        let route = crate::app::flow::RouteDecision {
            outbound: outbound_name.to_string(),
            rule: rule.map(|matcher| rule_summary(Some(matcher))),
        };
        let requires_interface = connect_sess.iface.is_some();
        let explicit_interface =
            connect_sess
                .iface
                .as_ref()
                .map(|iface| crate::app::flow::PathIntent {
                    strength: crate::app::flow::IntentStrength::Require,
                    target: crate::app::flow::PathTarget::Interface(
                        crate::app::flow::InterfaceId {
                            name: iface.name.clone(),
                            index: iface.index,
                        },
                    ),
                });
        intent.intents.extend(explicit_interface);
        let result = compile_path_plan(
            &observations,
            &intent,
            network_generation,
            route.clone(),
            endpoint_family,
        );
        let can_apply = outbound_name == PROXY_DIRECT && !tun_enabled;
        let mut selection = crate::app::flow::DirectPathSelection {
            policy_generation: intent.policy_generation,
            network_generation,
            required: requires_interface,
            ..Default::default()
        };
        let mut family_decisions = Vec::new();
        if can_apply {
            for family in [
                crate::app::flow::AddressFamily::Ipv4,
                crate::app::flow::AddressFamily::Ipv6,
            ] {
                if endpoint_family.is_some_and(|known| known != family) {
                    continue;
                }
                let family_result = compile_path_plan(
                    &observations,
                    &intent,
                    network_generation,
                    route.clone(),
                    Some(family),
                );
                let selected_path = family_result
                    .decision
                    .selected
                    .as_ref()
                    .and_then(|selected| {
                        family_result
                            .plan
                            .candidates
                            .iter()
                            .find(|candidate| &candidate.id == selected)
                            .cloned()
                    });
                let mut candidates = family_result.plan.candidates;
                if let Some(selected) = selected_path.as_ref() {
                    candidates.sort_by_key(|candidate| candidate.id != selected.id);
                }
                if let Some(path) = selected_path.as_ref() {
                    match family {
                        crate::app::flow::AddressFamily::Ipv4 => {
                            selection.ipv4 = Some(path.clone());
                            selection.ipv4_candidates = candidates;
                        }
                        crate::app::flow::AddressFamily::Ipv6 => {
                            selection.ipv6 = Some(path.clone());
                            selection.ipv6_candidates = candidates;
                        }
                    }
                } else if !candidates.is_empty() {
                    match family {
                        crate::app::flow::AddressFamily::Ipv4 => {
                            selection.ipv4_candidates = candidates;
                        }
                        crate::app::flow::AddressFamily::Ipv6 => {
                            selection.ipv6_candidates = candidates;
                        }
                    }
                }
                selection
                    .rejected
                    .extend(family_result.decision.rejected.iter().cloned());
                family_decisions.push((
                    family,
                    family_result.decision.reason,
                    selected_path.map(|path| path.id),
                    family_result.decision.rejected,
                ));
            }
        }
        let has_selected_path = selection.ipv4.is_some() || selection.ipv6.is_some();
        let has_candidate_path = !selection.ipv4_candidates.is_empty()
            || !selection.ipv6_candidates.is_empty()
            || has_selected_path;
        let execution = if has_candidate_path {
            "directSocketPathApplied"
        } else {
            "shadowOnly"
        };
        debug!(
            outbound = outbound_name,
            rule = ?result.plan.route.rule,
            policy_generation = result.plan.policy_generation,
            network_generation = result.plan.network_generation,
            endpoint_family = ?endpoint_family,
            eligible_candidates = result.plan.candidates.len(),
            selected_path = ?result.decision.selected,
            selection_reason = ?result.decision.reason,
            rejected_candidates = ?result.decision.rejected,
            family_decisions = ?family_decisions,
            execution,
            "compiled network path plan"
        );
        if can_apply && !has_candidate_path && requires_interface {
            let rejected = family_decisions
                .iter()
                .flat_map(|(_, _, _, rejected)| rejected.iter().cloned())
                .collect::<Vec<_>>();
            let mut candidate_paths = rejected
                .iter()
                .map(|rejection| rejection.path.clone())
                .collect::<Vec<_>>();
            candidate_paths.dedup();
            return Err(DirectPathPlanningError {
                kind: std::io::ErrorKind::NetworkUnreachable,
                message: format!(
                    "required outbound interface is unavailable for the resolved destination family: {family_decisions:?}"
                ),
                policy_generation: intent.policy_generation,
                network_generation,
                candidate_paths,
                rejected,
            });
        }
        Ok(has_candidate_path.then_some((selection, network_generation)))
    }

    pub fn tcp_buffer_size(&self) -> usize {
        self.tcp_buffer_size.unwrap_or(DEFAULT_BUFFER_SIZE)
    }

    /// Retire reusable UDP sockets bound to a previous network.
    pub(crate) fn invalidate_network_sessions(&self) {
        self.network_generation.fetch_add(1, Ordering::AcqRel);
    }

    pub fn resolver(&self) -> ThreadSafeDNSResolver {
        self.resolver.clone()
    }

    fn resolver_for_outbound(
        resolver: &ThreadSafeDNSResolver,
        outbound_name: &str,
    ) -> ThreadSafeDNSResolver {
        if outbound_name == PROXY_DIRECT {
            resolver
                .direct_resolver()
                .unwrap_or_else(|| resolver.clone())
        } else {
            resolver.clone()
        }
    }

    async fn maybe_resolve_proxy_destination_locally(
        resolver: &ThreadSafeDNSResolver,
        enabled: bool,
        outbound_name: &str,
        sess: &mut Session,
    ) {
        if !enabled || outbound_name == PROXY_DIRECT {
            return;
        }

        let (host, port) = match &sess.destination {
            SocksAddr::Domain(host, port) => (host.clone(), *port),
            SocksAddr::Ip(_) => return,
        };

        let mut resolved = sess.resolved_ip;
        if let Some(ip) = resolved
            && resolver.fake_ip_enabled()
            && resolver.is_fake_ip(ip).await
        {
            resolved = None;
        }

        if resolved.is_none() {
            let lookup_resolver = resolver
                .direct_resolver()
                .unwrap_or_else(|| resolver.clone());
            match lookup_resolver.resolve(&host, false).await {
                Ok(ip) => resolved = ip,
                Err(error) => {
                    debug!(
                        outbound_name,
                        host = %host,
                        error = %error,
                        "local proxy destination resolution failed; keeping domain target"
                    );
                    return;
                }
            }
        }

        let Some(ip) = resolved else {
            debug!(
                outbound_name,
                host = %host,
                "local proxy destination resolution returned no address; keeping domain target"
            );
            return;
        };

        if resolver.fake_ip_enabled() && resolver.is_fake_ip(ip).await {
            warn!(
                outbound_name,
                host = %host,
                ip = %ip,
                "local proxy destination resolution returned a fake IP; keeping domain target"
            );
            return;
        }

        sess.resolved_ip = Some(ip);
        sess.destination = SocksAddr::Ip(SocketAddr::new(ip, port));
        debug!(
            outbound_name,
            host = %host,
            ip = %ip,
            "resolved proxy destination locally"
        );
    }

    pub fn statistics_manager(&self) -> Arc<StatisticsManager> {
        self.manager.clone()
    }

    pub async fn get_mode(&self) -> RunMode {
        self.mode.read().await.effective
    }

    pub fn configured_mode(&self) -> RunMode {
        self.configured_mode
    }

    pub async fn set_mode(&self, mode: RunMode) {
        self.mode.write().await.apply_override(mode);
    }

    pub async fn mode_override(&self) -> Option<RunMode> {
        self.mode.read().await.override_mode
    }

    pub async fn clear_mode_override(&self) -> RunMode {
        self.mode.write().await.clear_override(self.configured_mode);
        self.configured_mode
    }

    #[instrument(skip(self, sess, lhs))]
    pub async fn dispatch_stream(&self, sess: Session, lhs: Box<dyn ClientStream>) {
        self.dispatch_stream_to(sess, lhs, None).await;
    }

    pub(crate) async fn dispatch_stream_to(
        &self,
        mut sess: Session,
        mut lhs: Box<dyn ClientStream>,
        fixed_outbound: Option<&str>,
    ) {
        let inbound_destination = sess.destination.clone();
        let process_destination = process_lookup_destination(&inbound_destination);
        if !self.resolver.ipv6()
            && sess.destination.ip().is_some_and(|ip| {
                SocketAddr::new(ip, 0).to_canonical().ip().is_ipv6()
            })
        {
            warn!(
                destination = %inbound_destination,
                "dropping stream because IPv6 is disabled"
            );
            return;
        }
        // Capture versions before reverse lookup so failures before route
        // selection retain the same Explain attempt context.
        let explain_flow_id = uuid::Uuid::new_v4();
        let explain_versions_at_start = self.explain_versions().await;
        let dest: SocksAddr = match reverse_lookup(
            &self.resolver,
            &sess.destination,
            &mut sess.resolved_ip,
        )
        .await
        {
            Some(dest) => dest,
            None => {
                let versions_at_failure = self.explain_versions().await;
                self.record_path_decision(dispatch_failure_record(
                    explain_flow_id,
                    explain_versions_at_start,
                    versions_at_failure,
                    not_evaluated_route(),
                    &inbound_destination,
                    "fakeIpMappingMissing",
                    "fake-IP destination has no reverse mapping; route selection was skipped"
                        .to_owned(),
                ))
                .await;
                warn!(
                    "dropping flow with fake-IP destination because its domain mapping is missing: {}",
                    sess
                );
                return;
            }
        };

        sess.destination = dest.clone();
        let mode = self.mode.read().await.effective;
        let find_process_mode = self.find_process_mode;
        let mut process_lookup_attempted = false;
        let mut find_process = |sess: &mut Session| {
            if process_lookup_attempted {
                return;
            }
            process_lookup_attempted = true;
            if sess.process_name.is_none()
                && find_process_mode != FindProcessMode::Off
            {
                sess.process_name = find_process_name(
                    sess.source,
                    process_destination,
                    sess.network,
                );
            }
        };
        if find_process_mode == FindProcessMode::Always {
            find_process(&mut sess);
        }
        #[cfg(feature = "mcp")]
        let mut capture =
            AttemptContext::start(self.capture_dials, &sess, find_process_mode);
        let (outbound_name, rule) = match (fixed_outbound, mode) {
            (Some(name), _) => (name, None),
            (None, RunMode::Global) => (PROXY_GLOBAL, None),
            (None, RunMode::Rule) => {
                let matching = self
                    .routing
                    .router
                    .match_route_with_process(&mut sess, &mut find_process);
                #[cfg(feature = "mcp")]
                let matching =
                    AttemptContext::during(&mut capture, Stage::Rule, matching);
                matching.await
            }
            (None, RunMode::Direct) => (PROXY_DIRECT, None),
        };

        let rule_summary = rule_summary(rule.map(Box::as_ref));
        let explain_route = crate::app::flow::RouteDecision {
            outbound: outbound_name.to_owned(),
            rule: Some(rule_summary.clone()),
        };

        if let Err(err) = crate::app::router::apply_rule_interface(
            &mut sess,
            rule.map(Box::as_ref),
        )
        .await
        {
            let versions_at_failure = self.explain_versions().await;
            self.record_path_decision(dispatch_failure_record(
                explain_flow_id,
                explain_versions_at_start,
                versions_at_failure,
                explain_route,
                &sess.destination,
                "ruleInterfaceResolutionFailed",
                err.to_string(),
            ))
            .await;
            warn!(error = %err, "rule-selected interface unavailable; closing TCP flow");
            let _ = lhs.shutdown().await;
            return;
        }

        debug!("dispatching {} to {}[{}]", sess, outbound_name, mode);

        let mgr = &self.routing.outbound_manager;
        let selected = match select_outbound_for_flow(
            outbound_name,
            |name| async move { mgr.get_outbound_for_new_flow(&name).await },
        )
        .await
        {
            Ok(Some(selected)) => selected,
            Ok(None) => {
                let versions_at_failure = self.explain_versions().await;
                self.record_path_decision(dispatch_failure_record(
                    explain_flow_id,
                    explain_versions_at_start,
                    versions_at_failure,
                    explain_route.clone(),
                    &sess.destination,
                    "outboundNotFound",
                    format!("configured outbound `{outbound_name}` is missing"),
                ))
                .await;
                warn!(
                    requested_outbound = outbound_name,
                    "configured outbound is missing; closing TCP flow without DIRECT fallback"
                );
                let _ = lhs.shutdown().await;
                return;
            }
            Err(error) => {
                let versions_at_failure = self.explain_versions().await;
                self.record_path_decision(dispatch_failure_record(
                    explain_flow_id,
                    explain_versions_at_start,
                    versions_at_failure,
                    explain_route.clone(),
                    &sess.destination,
                    "outboundPoolNotReady",
                    error.to_string(),
                ))
                .await;
                warn!(requested_outbound = outbound_name, error = %error, "could not select outbound; closing flow");
                let _ = lhs.shutdown().await;
                return;
            }
        };
        let is_dynamic_group = matches!(
            selected.handler.proto(),
            OutboundType::Selector
                | OutboundType::Fallback
                | OutboundType::UrlTest
                | OutboundType::Smart
                | OutboundType::LoadBalance
        );
        let pinned = match crate::proxy::group::selector::PinnedOutbound::capture(
            selected.handler,
            &sess,
        )
        .await
        {
            Ok(pinned) => pinned,
            Err(error) => {
                let versions_at_failure = self.explain_versions().await;
                self.record_path_decision(dispatch_failure_record(
                    explain_flow_id,
                    explain_versions_at_start,
                    versions_at_failure,
                    explain_route.clone(),
                    &sess.destination,
                    "outboundGroupSelectionFailed",
                    error.to_string(),
                ))
                .await;
                warn!(requested_outbound = outbound_name, error = %error, "could not capture selector's outbound; closing flow");
                let _ = lhs.shutdown().await;
                return;
            }
        };
        // No failed child pool may be reused even if another group member is healthy.
        if let Err(error) = mgr
            .ensure_outbound_ready_for_new_flow(&pinned.handler)
            .await
        {
            let versions_at_failure = self.explain_versions().await;
            self.record_path_decision(dispatch_failure_record(
                explain_flow_id,
                explain_versions_at_start,
                versions_at_failure,
                explain_route.clone(),
                &sess.destination,
                "outboundPoolNotReady",
                error.to_string(),
            ))
            .await;
            warn!(requested_outbound = outbound_name, actual_outbound = pinned.handler.name(), error = %error, "outbound pool is not safe for new TCP flow");
            let _ = lhs.shutdown().await;
            return;
        }
        // Use this same pinned child for both path planning and the actual dial.
        let physical_outbound_name = if is_dynamic_group {
            pinned.handler.name().to_owned()
        } else {
            selected.effective_name
        };
        let outbound_name = physical_outbound_name.as_str();

        let connect_resolver =
            Self::resolver_for_outbound(&self.resolver, outbound_name);
        let mut connect_sess = sess.clone();
        if self.proxy_resolve_local && outbound_name != PROXY_DIRECT {
            let resolving = Self::maybe_resolve_proxy_destination_locally(
                &self.resolver,
                self.proxy_resolve_local,
                outbound_name,
                &mut connect_sess,
            );
            #[cfg(feature = "mcp")]
            let resolving = AttemptContext::during(
                &mut capture,
                Stage::ProxyResolution,
                resolving,
            );
            resolving.await;
        }

        let selected_path = match self
            .plan_direct_path(
                outbound_name,
                rule.as_ref().map(|matcher| matcher.as_ref()),
                &connect_sess,
            )
            .await
        {
            Ok(path) => path,
            Err(err) => {
                let current_versions = self.explain_versions().await;
                self.record_path_decision(crate::app::flow::PathDecisionRecord {
                    flow_id: explain_flow_id,
                    config_version: explain_versions_at_start.0,
                    config_version_at_completion: (current_versions.0
                        != explain_versions_at_start.0)
                        .then_some(current_versions.0),
                    policy_version: err.policy_generation,
                    network_version: current_versions.2,
                    operation_id: explain_versions_at_start.3,
                    outcome: if current_versions.2 != err.network_generation {
                        crate::app::flow::PathExecutionOutcome::StaleNetworkDiscarded
                    } else {
                        crate::app::flow::PathExecutionOutcome::PathPlanningFailed
                    },
                    route: explain_route.clone(),
                    destination: Some(sess.destination.to_string()),
                    candidate_paths: err.candidate_paths.clone(),
                    selected_path: None,
                    rejected: err.rejected.clone(),
                    failure_kind: Some(err.kind().to_string()),
                    reason: if current_versions.2 != err.network_generation {
                        "networkChangedDuringPathPlanning".to_owned()
                    } else {
                        err.to_string()
                    },
                    recorded_at_ms: chrono::Utc::now().timestamp_millis(),
                })
                .await;
                warn!(
                    outbound_name,
                    destination = %connect_sess.destination,
                    error = %err,
                    "required network path is unavailable"
                );
                if let Err(close_error) = lhs.shutdown().await {
                    warn!("error closing local connection {}: {}", sess, close_error)
                }
                return;
            }
        };

        let mut traffic_proof = self.traffic_reporter.get().map(|reporter| {
            let kind = if outbound_name == PROXY_DIRECT {
                crate::app::runtime_state::TrafficKind::DirectTcp
            } else {
                crate::app::runtime_state::TrafficKind::ProxyTcp
            };
            let health_path = match &connect_sess.destination {
                SocksAddr::Ip(address) => {
                    selected_path.as_ref().and_then(|(selection, _)| {
                        let candidates = selection.candidates_for_family(
                            crate::app::flow::AddressFamily::from(address.ip()),
                        );
                        (candidates.len() == 1).then(|| candidates[0].id.clone())
                    })
                }
                SocksAddr::Domain(_, _) => None,
            };
            match health_path {
                Some(path_id) => reporter.capture_scoped(
                    kind,
                    Some(path_id),
                    Some(connect_sess.destination.clone()),
                ),
                None => reporter.capture(kind),
            }
        });
        let mut executed_path_id = None;
        let smart_choice = pinned.feedback.explanation;
        let smart_started = pinned.feedback.start();
        let dial = async {
            if let Some((selection, _)) = &selected_path {
                match pinned
                    .handler
                    .connect_stream_with_path_selection_result(
                        &connect_sess,
                        connect_resolver,
                        selection,
                    )
                    .instrument(info_span!(
                        "connect_stream",
                        outbound_name = outbound_name,
                    ))
                    .await
                {
                    Ok((stream, path_id)) => {
                        executed_path_id = path_id;
                        Ok(stream)
                    }
                    Err(error) => Err(error),
                }
            } else {
                pinned
                    .handler
                    .connect_stream(&connect_sess, connect_resolver)
                    .instrument(info_span!(
                        "connect_stream",
                        outbound_name = outbound_name,
                    ))
                    .await
            }
        };
        #[cfg(feature = "mcp")]
        let (connect_result, dial_context) = AttemptContext::dial(
            capture,
            &connect_sess,
            process_lookup_attempted,
            dial,
        )
        .await;
        #[cfg(not(feature = "mcp"))]
        let connect_result = dial.await;
        let smart_elapsed = smart_started.map(|start| start.elapsed());
        if connect_result.is_ok()
            && selected_path.is_some()
            && let Some(proof) = traffic_proof.as_mut()
        {
            proof.set_path_id(executed_path_id.clone());
        }
        match connect_result {
            Ok(mut rhs) => {
                pinned.append_stream_chain(&rhs).await;
                let observed_path_ids = rhs.network_path_ids();
                let opened_network_generation = observed_path_ids
                    .first()
                    .map(|path| path.network_generation)
                    .or_else(|| {
                        selected_path.as_ref().map(|(_, generation)| *generation)
                    });
                let current_versions = self.explain_versions().await;
                if opened_network_generation
                    .is_some_and(|generation| generation != current_versions.2)
                {
                    let _ = rhs.shutdown().await;
                    if let Err(close_error) = lhs.shutdown().await {
                        warn!(
                            "error closing stale local connection {}: {}",
                            sess, close_error
                        )
                    }
                    self.record_path_decision(
                        crate::app::flow::PathDecisionRecord {
                            flow_id: explain_flow_id,
                            config_version: explain_versions_at_start.0,
                            config_version_at_completion:
                                (current_versions.0 != explain_versions_at_start.0)
                                    .then_some(current_versions.0),
                            policy_version: selected_path
                                .as_ref()
                                .map_or(explain_versions_at_start.1, |(selection, _)| {
                                    selection.policy_generation
                                }),
                            network_version: current_versions.2,
                            operation_id: explain_versions_at_start.3,
                            outcome: crate::app::flow::PathExecutionOutcome::StaleNetworkDiscarded,
                            route: explain_route.clone(),
                            destination: Some(sess.destination.to_string()),
                            candidate_paths: Vec::new(),
                            selected_path: None,
                            rejected: Vec::new(),
                            failure_kind: None,
                            reason: "networkChangedDuringDial".to_owned(),
                            recorded_at_ms: chrono::Utc::now().timestamp_millis(),
                        },
                    )
                    .await;
                    warn!(
                        outbound_name,
                        opened_network_generation = ?opened_network_generation,
                        current_network_generation = current_versions.2,
                        destination = %connect_sess.destination,
                        "discarded connection completed on a stale network path"
                    );
                    return;
                }
                if let Some(elapsed) = smart_elapsed
                    && DecisionContext::from(explain_versions_at_start)
                        == current_versions.into()
                {
                    pinned.feedback.success(elapsed);
                }
                debug!(
                    outbound_name,
                    rule = %rule_summary,
                    mode = %mode,
                    source = %sess.source,
                    destination = %sess.destination,
                    "remote connection established"
                );
                let connection_network_generation = opened_network_generation
                    .or_else(|| {
                        self.network_status.get().map(|_| current_versions.2)
                    });
                let rhs = TrackedStream::new_with_inbound_destination_and_id(
                    rhs,
                    self.manager.clone(),
                    sess.clone(),
                    inbound_destination,
                    rule.map(|matcher| matcher.as_ref()),
                    explain_flow_id,
                )
                .await
                .with_network_generation(connection_network_generation);
                let tracker_info = rhs.tracker_info();
                let mut candidate_paths = selected_path
                    .as_ref()
                    .map(|(selection, _)| {
                        selection
                            .ipv4_candidates
                            .iter()
                            .chain(selection.ipv6_candidates.iter())
                            .map(|path| path.id.clone())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                candidate_paths.dedup();
                let selected_explain_path = executed_path_id
                    .clone()
                    .or_else(|| tracker_info.network_paths.first().cloned());
                let policy_version = selected_path
                    .as_ref()
                    .map_or(explain_versions_at_start.1, |(selection, _)| {
                        selection.policy_generation
                    });
                let network_version =
                    opened_network_generation.unwrap_or(current_versions.2);
                let reason = if executed_path_id.is_some() {
                    "connectedOnBoundPath"
                } else if selected_explain_path.is_some() {
                    "connectedOnObservedPath"
                } else if selected_path.is_some() {
                    "connectedUsingSystemRouteFallback"
                } else if outbound_name == PROXY_DIRECT {
                    "connectedUsingSystemRoute"
                } else {
                    "connectedPathUnknown"
                };
                store_attempt(
                    self.network_status.get(),
                    #[cfg(feature = "mcp")]
                    AttemptContext::opened(
                        dial_context,
                        selected_explain_path.as_ref(),
                        &tracker_info.network_paths,
                    ),
                    AttemptEvidence {
                        started: explain_versions_at_start.into(),
                        network: crate::session::Network::Tcp,
                        smart: smart_choice,
                        failure: None,
                    },
                    crate::app::flow::PathDecisionRecord {
                        flow_id: rhs.id(),
                        config_version: explain_versions_at_start.0,
                        config_version_at_completion: (current_versions.0
                            != explain_versions_at_start.0)
                            .then_some(current_versions.0),
                        policy_version,
                        network_version,
                        operation_id: explain_versions_at_start.3,
                        outcome: crate::app::flow::PathExecutionOutcome::Connected,
                        route: explain_route.clone(),
                        destination: Some(sess.destination.to_string()),
                        candidate_paths,
                        selected_path: selected_explain_path,
                        rejected: selected_path
                            .as_ref()
                            .map(|(selection, _)| selection.rejected.clone())
                            .unwrap_or_default(),
                        failure_kind: None,
                        reason: reason.to_owned(),
                        recorded_at_ms: chrono::Utc::now().timestamp_millis(),
                    },
                )
                .await;
                let flow_tracker = rhs.tracker_info();
                let flow_network_generation = rhs.network_generation();
                let mut rhs = rhs.with_traffic_proof(traffic_proof);
                let shutdown_mode = if sess.typ == crate::session::Type::HttpConnect
                {
                    ShutdownMode::FlushOnly
                } else {
                    ShutdownMode::HalfClose
                };
                let copy_result = crate::common::io::copy_bidirectional_with_report(
                    lhs,
                    &mut rhs,
                    // Keep full SS2022 frames and explicit user capacities intact.
                    if self.tcp_buffer_size.is_none()
                        && outbound_name == PROXY_DIRECT
                    {
                        RelayBufferSize::Adaptive
                    } else {
                        RelayBufferSize::Fixed(self.tcp_buffer_size())
                    },
                    Duration::from_secs(10),
                    Duration::from_secs(10),
                    shutdown_mode,
                )
                .instrument(info_span!(
                    "copy_bidirectional",
                    outbound_name = outbound_name,
                ))
                .await;
                if flow_tracker.end_reason() == FlowEndReason::Unknown {
                    let network_changed = if copy_result.is_err()
                        && let Some(opened_generation) = flow_network_generation
                        && let Some(status) = self.network_status.get()
                    {
                        status.read().await.shadow_path_snapshot().is_some_and(
                            |(generation, _, _)| generation != opened_generation,
                        )
                    } else {
                        false
                    };
                    // The flow could not be resumed at the transport layer.
                    // A concurrent network-generation change is useful
                    // diagnostic evidence, not proof of sole causality.
                    flow_tracker.set_end_reason(classify_flow_end_reason(
                        &copy_result,
                        network_changed,
                    ));
                }
                match copy_result {
                    Ok(report) => {
                        debug!(
                            "connection {} closed with {} bytes up, {} bytes down",
                            sess, report.uploaded, report.downloaded
                        );
                    }
                    Err(err) => match err {
                        crate::common::io::CopyBidirectionalError::LeftClosed(
                            err,
                        ) => match err.kind() {
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe => {
                                debug!(
                                    "connection {} closed with error {} by local",
                                    sess, err
                                );
                            }
                            _ => {
                                warn!(
                                    "connection {} closed with error {} by local",
                                    sess, err
                                );
                            }
                        },
                        crate::common::io::CopyBidirectionalError::RightClosed(
                            err,
                        ) => match err.kind() {
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe => {
                                debug!(
                                    "connection {} closed with error {} by remote",
                                    sess, err
                                );
                            }
                            _ => {
                                warn!(
                                    "connection {} closed with error {} by remote",
                                    sess, err
                                );
                            }
                        },
                        crate::common::io::CopyBidirectionalError::Other(err) => {
                            match err.kind() {
                                std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe => {
                                    debug!(
                                        "connection {} closed with error {}",
                                        sess, err
                                    );
                                }
                                _ => {
                                    warn!(
                                        "connection {} closed with error {}",
                                        sess, err
                                    );
                                }
                            }
                        }
                    },
                }
            }
            Err(err) => {
                if let Some(proof) = &traffic_proof {
                    proof.failed(err.kind());
                }
                let current_versions = self.explain_versions().await;
                let proxy_endpoint_error = err.get_ref().and_then(|source| {
                    source.downcast_ref::<
                            crate::proxy::utils::ProxyEndpointConnectError,
                        >()
                });
                let mut candidate_paths = selected_path
                    .as_ref()
                    .map(|(selection, generation)| {
                        if *generation == current_versions.2 {
                            selection
                                .ipv4_candidates
                                .iter()
                                .chain(selection.ipv6_candidates.iter())
                                .map(|path| path.id.clone())
                                .collect::<Vec<_>>()
                        } else {
                            Vec::new()
                        }
                    })
                    .unwrap_or_default();
                if let Some(failure) = proxy_endpoint_error {
                    candidate_paths
                        .extend(failure.candidate_paths().iter().cloned());
                }
                candidate_paths.dedup();
                let mut rejected = selected_path
                    .as_ref()
                    .map(|(selection, _)| selection.rejected.clone())
                    .unwrap_or_default();
                if let Some(failure) = proxy_endpoint_error {
                    rejected.extend(failure.rejected().iter().cloned());
                    rejected.dedup_by(|left, right| left == right);
                }
                let stale_network =
                    current_versions.2 != explain_versions_at_start.2;
                if smart_elapsed.is_some()
                    && DecisionContext::from(explain_versions_at_start)
                        == current_versions.into()
                {
                    pinned.feedback.failure(&err);
                }
                let reason = if outbound_name == PROXY_DIRECT {
                    "directDialFailed".to_owned()
                } else if let Some(failure) = proxy_endpoint_error {
                    format!(
                        "proxyEndpointDialFailed; attemptedPaths={:?}; {err}",
                        failure.attempted_paths(),
                    )
                } else {
                    "proxyDialFailedPathUnknown".to_owned()
                };
                store_attempt(
                    self.network_status.get(),
                    #[cfg(feature = "mcp")]
                    dial_context,
                    AttemptEvidence {
                        started: explain_versions_at_start.into(),
                        network: crate::session::Network::Tcp,
                        smart: smart_choice,
                        failure: Some(Cause::dial(&err, pinned.handler.proto())),
                    },
                    crate::app::flow::PathDecisionRecord {
                        flow_id: explain_flow_id,
                        config_version: explain_versions_at_start.0,
                        config_version_at_completion: (current_versions.0
                            != explain_versions_at_start.0)
                            .then_some(current_versions.0),
                        policy_version: selected_path
                            .as_ref()
                            .map_or(explain_versions_at_start.1, |(selection, _)| {
                                selection.policy_generation
                            }),
                        network_version: current_versions.2,
                        operation_id: explain_versions_at_start.3,
                        outcome: if stale_network {
                            crate::app::flow::PathExecutionOutcome::StaleNetworkDiscarded
                        } else {
                            crate::app::flow::PathExecutionOutcome::DialFailed
                        },
                        route: explain_route,
                        destination: Some(sess.destination.to_string()),
                        candidate_paths,
                        selected_path: None,
                        rejected,
                        failure_kind: Some(err.kind().to_string()),
                        reason: if stale_network {
                            format!("networkChangedDuringDial; {reason}")
                        } else {
                            reason
                        },
                        recorded_at_ms: chrono::Utc::now().timestamp_millis(),
                    },
                )
                .await;
                warn!(
                    outbound_name,
                    rule = %rule_summary,
                    mode = %mode,
                    source = %sess.source,
                    destination = %sess.destination,
                    error = %err,
                    "failed to establish remote connection"
                );
                if let Err(e) = lhs.shutdown().await {
                    warn!("error closing local connection {}: {}", sess, e)
                }
            }
        }
    }

    /// Dispatch a UDP packet to outbound handler
    /// returns the close sender
    #[instrument]
    #[must_use]
    pub async fn dispatch_datagram(
        &self,
        sess: Session,
        udp_inbound: AnyInboundDatagram,
    ) -> tokio::sync::oneshot::Sender<u8> {
        self.dispatch_datagram_to(sess, udp_inbound, None).await
    }

    pub(crate) async fn dispatch_datagram_to(
        &self,
        sess: Session,
        udp_inbound: AnyInboundDatagram,
        fixed_outbound: Option<String>,
    ) -> tokio::sync::oneshot::Sender<u8> {
        let outbound_handle_guard =
            TimeoutUdpSessionManager::new(self.network_generation.clone());

        let routing = self.routing.clone();
        let resolver = self.resolver.clone();
        let find_process_mode = self.find_process_mode;
        #[cfg(feature = "mcp")]
        let capture_dials = self.capture_dials;
        let mode = self.mode.clone();
        let manager = self.manager.clone();
        let proxy_resolve_local = self.proxy_resolve_local;
        let traffic_reporter = self.traffic_reporter.get().cloned();
        let network_status = self.network_status.get().cloned();

        #[rustfmt::skip]
        /*
         *  implement details
         *
         *  data structure:
         *    local_r, local_w: stream/sink pair
         *    remote_r, remote_w: stream/sink pair
         *    remote_receiver_r, remote_receiver_w: channel pair
         *    remote_sender, remote_forwarder: channel pair
         *
         *  data flow:
         *    => local_r => init packet => connect_datagram => remote_sender     => remote_forwarder         => remote_w
         *    => local_w                                    <= remote_receiver_r <= NAT + remote_receiver_w  <= remote_r
         *
         *  notice:
         *    the NAT is binded to the session in the dispatch_datagram function arg and the closure
         *    so we need not to add a global NAT table and do the translation
         */
        let (mut local_w, mut local_r) = udp_inbound.split();
        let (remote_receiver_w, mut remote_receiver_r) =
            tokio::sync::mpsc::channel(256);

        let s = sess.clone();
        let ss = sess.clone();
        // A UDP tunnel dispatches its entire listening socket here. A failure
        // for one source must not end the listener for all other clients.
        let shared_tunnel = sess.typ == crate::session::Type::Tunnel;
        let mut t1 = tokio::spawn(async move {
            use crate::app::router::udp::{RouteVersions, UdpRoutes};
            use udp_dispatch::{Association, Outcome};
            let routes = UdpRoutes::new(&routing.router);
            let smart_in_use = std::sync::atomic::AtomicBool::new(false);
            let dispatch = async |packet: UdpPacket,
                                  source: SocketAddr,
                                  has_capacity: bool| {
                let packet_generation =
                    outbound_handle_guard.generation.load(Ordering::Acquire);
                let mut sess = sess.clone();

                // The scheduler canonicalizes IPv4-mapped destinations before
                // choosing a queue. Keep the real IP for fake-IP restoration.
                if let SocksAddr::Ip(addr) = &packet.dst_addr {
                    sess.resolved_ip = Some(addr.ip());
                }
                if !resolver.ipv6()
                    && packet.dst_addr.ip().is_some_and(|ip| ip.is_ipv6())
                {
                    warn!(
                        destination = %packet.dst_addr,
                        "dropping UDP packet because IPv6 is disabled"
                    );
                    if shared_tunnel {
                        return Outcome::Failed;
                    }
                    return Outcome::Stop;
                }

                let explain_versions_at_start = explain_versions_from_status(
                    network_status.as_ref(),
                    packet_generation,
                )
                .await;
                let dest = match reverse_lookup(
                    &resolver,
                    &packet.dst_addr,
                    &mut sess.resolved_ip,
                )
                .await
                {
                    Some(dest) => dest,
                    None => {
                        let versions_at_failure = explain_versions_from_status(
                            network_status.as_ref(),
                            packet_generation,
                        )
                        .await;
                        store_path_decision(
                            network_status.as_ref(),
                            dispatch_failure_record(
                                uuid::Uuid::new_v4(),
                                explain_versions_at_start,
                                versions_at_failure,
                                not_evaluated_route(),
                                &packet.dst_addr,
                                "fakeIpMappingMissing",
                                "fake-IP destination has no reverse mapping; route selection was skipped"
                                    .to_owned(),
                            ),
                        )
                        .await;
                        warn!(
                            "dropping flow with fake-IP destination because its domain mapping is missing: {}",
                            sess
                        );
                        return Outcome::Failed;
                    }
                };

                // for TUN or Tproxy, we need the original destination address
                let orig_dest = packet.dst_addr.clone();
                sess.source = source;
                sess.destination = dest;
                sess.inbound_user = packet.inbound_user.clone();
                let (mode, mode_revision) = {
                    let mode = mode.read().await;
                    (mode.effective, mode.revision)
                };
                let process_destination = orig_dest.clone().try_into_socket_addr();
                let mut process_lookup_attempted = false;
                let mut find_process = |sess: &mut Session| {
                    if process_lookup_attempted {
                        return;
                    }
                    process_lookup_attempted = true;
                    if sess.process_name.is_none()
                        && find_process_mode != FindProcessMode::Off
                    {
                        sess.process_name = find_process_name(
                            sess.source,
                            process_destination,
                            sess.network,
                        );
                    }
                };
                if find_process_mode == FindProcessMode::Always {
                    find_process(&mut sess);
                }

                let route_versions = RouteVersions {
                    mode: mode_revision,
                    sockets: packet_generation,
                    decision: explain_versions_at_start,
                };
                let (outbound_name, rule, rule_index) =
                    match (fixed_outbound.as_deref(), mode) {
                        (Some(name), _) => (name, None, None),
                        (None, RunMode::Global) => (PROXY_GLOBAL, None, None),
                        (None, RunMode::Rule) => {
                            routes
                                .match_route(
                                    &mut sess,
                                    &orig_dest,
                                    route_versions,
                                    &mut find_process,
                                )
                                .await
                        }
                        (None, RunMode::Direct) => (PROXY_DIRECT, None, None),
                    };

                // Reused sockets already have a flow ID. Only allocate an
                // Explain record for setup or a failed routing decision.
                let summarize_rule = || rule_summary(rule.map(Box::as_ref));
                let requested_route = || crate::app::flow::RouteDecision {
                    outbound: outbound_name.to_owned(),
                    rule: Some(summarize_rule()),
                };

                if let Err(err) = crate::app::router::apply_rule_interface(
                    &mut sess,
                    rule.map(Box::as_ref),
                )
                .await
                {
                    let versions_at_failure = explain_versions_from_status(
                        network_status.as_ref(),
                        packet_generation,
                    )
                    .await;
                    store_path_decision(
                        network_status.as_ref(),
                        dispatch_failure_record(
                            uuid::Uuid::new_v4(),
                            explain_versions_at_start,
                            versions_at_failure,
                            requested_route(),
                            &sess.destination,
                            "ruleInterfaceResolutionFailed",
                            err.to_string(),
                        ),
                    )
                    .await;
                    warn!(error = %err, "dropping UDP packet because the rule-selected interface is unavailable");
                    if shared_tunnel {
                        return Outcome::Failed;
                    }
                    return Outcome::Stop;
                }

                let requested_outbound_name = outbound_name;
                let mgr = &routing.outbound_manager;
                let selected = match select_outbound_for_flow(
                    requested_outbound_name,
                    |name| async move { mgr.get_outbound_for_new_flow(&name).await },
                )
                .await
                {
                    Ok(Some(selected)) => selected,
                    Ok(None) => {
                        let versions_at_failure = explain_versions_from_status(
                            network_status.as_ref(),
                            packet_generation,
                        )
                        .await;
                        store_path_decision(
                            network_status.as_ref(),
                            dispatch_failure_record(
                                uuid::Uuid::new_v4(),
                                explain_versions_at_start,
                                versions_at_failure,
                                requested_route(),
                                &sess.destination,
                                "outboundNotFound",
                                format!(
                                    "configured outbound `{requested_outbound_name}` is missing"
                                ),
                            ),
                        )
                        .await;
                        warn!(requested_outbound = %requested_outbound_name, "configured outbound is missing; dropping UDP packet without DIRECT fallback");
                        return Outcome::Failed;
                    }
                    Err(error) => {
                        let versions_at_failure = explain_versions_from_status(
                            network_status.as_ref(),
                            packet_generation,
                        )
                        .await;
                        store_path_decision(
                            network_status.as_ref(),
                            dispatch_failure_record(
                                uuid::Uuid::new_v4(),
                                explain_versions_at_start,
                                versions_at_failure,
                                requested_route(),
                                &sess.destination,
                                "outboundPoolNotReady",
                                error.to_string(),
                            ),
                        )
                        .await;
                        warn!(requested_outbound = %requested_outbound_name, error = %error, "could not select outbound for UDP flow");
                        return Outcome::Failed;
                    }
                };
                let track_global_selector = (fixed_outbound.is_none()
                    || outbound_name == PROXY_GLOBAL)
                    && should_track_global_selector(mode, selected.handler.proto());
                let is_dynamic_group = matches!(
                    selected.handler.proto(),
                    OutboundType::Selector
                        | OutboundType::Fallback
                        | OutboundType::UrlTest
                        | OutboundType::Smart
                        | OutboundType::LoadBalance
                );
                let record_selection_failure =
                    async |kind: &str, error: &std::io::Error| {
                        let versions_at_failure = explain_versions_from_status(
                            network_status.as_ref(),
                            packet_generation,
                        )
                        .await;
                        store_path_decision(
                            network_status.as_ref(),
                            dispatch_failure_record(
                                uuid::Uuid::new_v4(),
                                explain_versions_at_start,
                                versions_at_failure,
                                requested_route(),
                                &sess.destination,
                                kind,
                                error.to_string(),
                            ),
                        )
                        .await;
                    };
                // The root pointer is only a lookup hint. The Smart lane
                // and member identities are checked against live candidates.
                let root = Arc::as_ptr(&selected.handler).addr();
                let mut selector_epoch = outbound_handle_guard.selector_epoch();
                let active =
                    if is_dynamic_group && smart_in_use.load(Ordering::Relaxed) {
                        outbound_handle_guard
                            .smart_choices(
                                sess.source,
                                root,
                                packet_generation,
                                &sess.destination,
                            )
                            .await
                    } else {
                        None
                    };
                let mut pinned =
                    match crate::proxy::group::selector::PinnedOutbound::capture_for_udp_packet(
                        selected.handler,
                        &sess,
                        active.as_deref(),
                    )
                    .await
                    {
                        Ok(pinned) => pinned,
                        Err(error) => {
                            record_selection_failure("outboundGroupSelectionFailed", &error).await;
                            warn!(requested_outbound = %requested_outbound_name, error = %error, "could not capture selector's outbound for UDP flow");
                            return Outcome::Failed;
                        }
                    };
                if selector_epoch != outbound_handle_guard.selector_epoch() {
                    return Outcome::Retry(packet);
                }
                if track_global_selector {
                    let selection_identity = pinned.selection_identity();
                    let Some(changed) = outbound_handle_guard
                        .observe_global_selector_selection(
                            selection_identity,
                            selector_epoch,
                        )
                        .await
                    else {
                        return Outcome::Retry(packet);
                    };
                    if changed {
                        selector_epoch = outbound_handle_guard.selector_epoch();
                        debug!(
                            outbound_name = %pinned.handler.name(),
                            "retired UDP associations after GLOBAL selector change"
                        );
                    }
                }
                if !pinned.needs_relay_dial()
                    && let Err(error) = mgr
                        .ensure_outbound_ready_for_new_flow(&pinned.handler)
                        .await
                {
                    record_selection_failure("outboundPoolNotReady", &error).await;
                    warn!(requested_outbound = %requested_outbound_name, actual_outbound = pinned.handler.name(), error = %error, "outbound pool is not safe for new UDP flow");
                    return Outcome::Failed;
                }
                let handler = &pinned.handler;
                let outbound_name = if is_dynamic_group {
                    handler.name().to_owned()
                } else if let Some(group) = handler.try_as_group_handler() {
                    group
                        .get_active_proxy()
                        .await
                        .map(|x| x.name().to_owned())
                        .unwrap_or(selected.effective_name)
                } else {
                    selected.effective_name
                };

                let explain_route = || crate::app::flow::RouteDecision {
                    outbound: outbound_name.clone(),
                    rule: Some(summarize_rule()),
                };
                let mut connect_sess = sess.clone();
                Self::maybe_resolve_proxy_destination_locally(
                    &resolver,
                    proxy_resolve_local,
                    &outbound_name,
                    &mut connect_sess,
                )
                .await;
                let mut resolved_direct_target = None;
                let can_resolve_for_path = if outbound_name == PROXY_DIRECT {
                    match network_status.as_ref() {
                        Some(status) => status
                            .read()
                            .await
                            .shadow_path_snapshot()
                            .is_some_and(|(_, _, tun_enabled)| !tun_enabled),
                        None => false,
                    }
                } else {
                    false
                };
                if can_resolve_for_path
                    && let SocksAddr::Domain(host, port) = &sess.destination
                {
                    let known_real_ip = match (&orig_dest, sess.resolved_ip) {
                        (SocksAddr::Ip(original), Some(resolved))
                            if original.ip() == resolved =>
                        {
                            let is_fake = resolver.fake_ip_enabled()
                                && resolver.is_fake_ip(resolved).await;
                            (!is_fake).then_some(resolved)
                        }
                        _ => None,
                    };
                    let resolved_ip = if let Some(ip) = known_real_ip {
                        Some(ip)
                    } else {
                        let lookup =
                            Self::resolver_for_outbound(&resolver, &outbound_name);
                        match lookup.resolve_all(host, false).await {
                            Ok(addresses) => preferred_udp_path_address(&addresses),
                            Err(error) => {
                                debug!(
                                    outbound_name,
                                    host,
                                    error = %error,
                                    "UDP path planning could not resolve the logical destination; retaining the existing resolver path"
                                );
                                None
                            }
                        }
                    };
                    if let Some(ip) = resolved_ip
                        && (!resolver.fake_ip_enabled()
                            || !resolver.is_fake_ip(ip).await)
                    {
                        let target = SocketAddr::new(ip, *port);
                        resolved_direct_target = Some(target);
                        connect_sess.destination = target.into();
                    }
                }

                // A literal or resolved DIRECT target supplies the family for
                // this UDP destination. Fake-IP is never used as a network
                // destination or family hint.
                let direct_target = if outbound_name == PROXY_DIRECT {
                    resolved_direct_target.or_else(|| {
                        match (&orig_dest, &sess.destination) {
                            (SocksAddr::Ip(original), SocksAddr::Ip(logical))
                                if original.ip() == logical.ip() =>
                            {
                                Some(*logical)
                            }
                            _ => None,
                        }
                    })
                } else {
                    None
                };
                let target_family = direct_target.map(|target| {
                    crate::app::flow::AddressFamily::from(target.ip())
                });
                let (network_version, policy_generation) = udp_path_cache_versions(
                    network_status.as_ref(),
                    packet_generation,
                )
                .await;
                let mut path_selection = None;
                let mut path_failure = None;
                let mut path_decision_cache_hit = false;
                if let Some(target) = direct_target {
                    let decision_key = UdpFlowDecisionKey::direct(
                        &sess,
                        &orig_dest,
                        target,
                        route_versions,
                        rule_index,
                        (network_version, policy_generation),
                    );
                    if let Some(cached) =
                        outbound_handle_guard.get_flow_decision(&decision_key).await
                    {
                        path_decision_cache_hit = true;
                        path_selection = cached.selection;
                        path_failure = cached.failure;
                    } else {
                        match Self::plan_direct_path_with_status(
                            network_status.clone(),
                            &outbound_name,
                            rule.as_ref().map(|matcher| matcher.as_ref()),
                            &connect_sess,
                            target_family,
                        )
                        .await
                        {
                            Ok(Some((selection, observed_version)))
                                if observed_version == network_version
                                    && selection.policy_generation
                                        == policy_generation =>
                            {
                                path_selection = Some(selection);
                            }
                            Ok(Some((selection, observed_version))) => {
                                let current_versions = explain_versions_from_status(
                                    network_status.as_ref(),
                                    packet_generation,
                                )
                                .await;
                                store_path_decision(
                                    network_status.as_ref(),
                                    crate::app::flow::PathDecisionRecord {
                                        flow_id: uuid::Uuid::new_v4(),
                                        config_version: explain_versions_at_start.0,
                                        config_version_at_completion:
                                            (current_versions.0
                                                != explain_versions_at_start.0)
                                                .then_some(current_versions.0),
                                        policy_version: explain_versions_at_start.1,
                                        network_version: current_versions.2,
                                        operation_id: explain_versions_at_start.3,
                                        outcome: discarded_udp_path(network_version, observed_version, false),
                                        route: explain_route(),
                                        destination: Some(sess.destination.to_string()),
                                        candidate_paths: Vec::new(),
                                        selected_path: None,
                                        rejected: Vec::new(),
                                        failure_kind: None,
                                        reason: format!(
                                            "networkOrPolicyChangedDuringUdpPathPlanning:network={observed_version},policy={}",
                                            selection.policy_generation
                                        ),
                                        recorded_at_ms: chrono::Utc::now()
                                            .timestamp_millis(),
                                    },
                                )
                                .await;
                                warn!(
                                    outbound_name = %outbound_name,
                                    source = %source,
                                    destination = %sess.destination,
                                    expected_network_version = network_version,
                                    observed_network_version = observed_version,
                                    expected_policy_generation = policy_generation,
                                    observed_policy_generation = selection.policy_generation,
                                    "dropping UDP packet because path decision became stale"
                                );
                                return Outcome::Failed;
                            }
                            Ok(None) => {}
                            Err(error) => {
                                path_failure = Some(error);
                            }
                        }
                        outbound_handle_guard
                            .insert_flow_decision(
                                decision_key,
                                path_selection.clone(),
                                path_failure.clone(),
                            )
                            .await;
                    }
                }
                if resolved_direct_target.is_some()
                    && path_selection.is_none()
                    && path_failure.is_none()
                {
                    // No unambiguous automatic path was observed. Keep the
                    // pre-existing system-managed DNS and UDP behavior.
                    connect_sess.destination = sess.destination.clone();
                }
                let outbound_dest = connect_sess.destination.clone();
                if let Some(planning_error) = path_failure {
                    let current_versions = explain_versions_from_status(
                        network_status.as_ref(),
                        packet_generation,
                    )
                    .await;
                    let (outcome, reason) = classify_path_planning_failure(
                        &planning_error,
                        current_versions.1,
                        current_versions.2,
                    );
                    store_path_decision(
                        network_status.as_ref(),
                        crate::app::flow::PathDecisionRecord {
                            flow_id: uuid::Uuid::new_v4(),
                            config_version: explain_versions_at_start.0,
                            config_version_at_completion: (current_versions.0
                                != explain_versions_at_start.0)
                                .then_some(current_versions.0),
                            policy_version: planning_error.policy_generation,
                            network_version: current_versions.2,
                            operation_id: explain_versions_at_start.3,
                            outcome,
                            route: explain_route(),
                            destination: Some(sess.destination.to_string()),
                            candidate_paths: planning_error.candidate_paths.clone(),
                            selected_path: None,
                            rejected: planning_error.rejected.clone(),
                            failure_kind: Some(planning_error.kind().to_string()),
                            reason,
                            recorded_at_ms: chrono::Utc::now().timestamp_millis(),
                        },
                    )
                    .await;
                    warn!(
                        outbound_name = %outbound_name,
                        source = %source,
                        orig_dest = %orig_dest,
                        resolved_dest = %sess.destination,
                        error = %planning_error,
                        "dropping UDP packet because required network path is unavailable"
                    );
                    if shared_tunnel {
                        return Outcome::Failed;
                    }
                    // A hard interface requirement is a property of the UDP
                    // association, not just this datagram. End that
                    // association so later packets cannot look like a live
                    // flow that is silently black-holed.
                    return Outcome::Stop;
                }
                let path_id = target_family
                    .and_then(|family| {
                        path_selection
                            .as_ref()
                            .and_then(|selection| selection.for_family(family))
                    })
                    .map(|path| path.id.clone());
                // `path_id` is the planned association/cache key, not proof
                // that the socket actually opened on that interface.
                if !outbound_handle_guard.generation_is_current(packet_generation)
                    || selector_epoch != outbound_handle_guard.selector_epoch()
                {
                    debug!(
                        source = %source,
                        destination = %sess.destination,
                        "replanning UDP packet after stale network generation"
                    );
                    return Outcome::Retry(packet);
                }
                if let Some(selection) = path_selection.as_ref()
                    && !udp_path_selection_is_current(
                        network_status.as_ref(),
                        selection,
                    )
                    .await
                {
                    debug!(
                        source = %source,
                        destination = %sess.destination,
                        selected_network_version = selection.network_generation,
                        selected_policy_generation = selection.policy_generation,
                        "replanning UDP packet after stale network or policy version"
                    );
                    return Outcome::Retry(packet);
                }

                debug!(
                    outbound_name = %outbound_name,
                    rule = %summarize_rule(),
                    mode = %mode,
                    source = %sess.source,
                    orig_dest = %orig_dest,
                    resolved_dest = %sess.destination,
                    connect_dest = %outbound_dest,
                    target_family = ?target_family,
                    policy_generation = path_selection
                        .as_ref()
                        .map(|selection| selection.policy_generation)
                        .unwrap_or(0),
                    network_version,
                    selected_path = ?path_id,
                    path_decision_cache_hit,
                    path_execution = if path_id.is_some() {
                        "pathPlanned"
                    } else {
                        "systemManaged"
                    },
                    "dispatching udp packet"
                );

                // Use the original Relay instance, not its per-dial pinned view.
                let key = OutboundHandleKey {
                    outbound_name: outbound_name.clone(),
                    src_addr: source,
                    path_id: path_id.clone(),
                    iface: udp_interface(&connect_sess),
                    destination: pinned
                        .handler
                        .single_udp_destination()
                        .then(|| outbound_dest.clone()),
                    handler: Some(udp_dispatch::HandlerId::new(&pinned.handler)),
                };
                let association = outbound_handle_guard
                    .association(
                        &key,
                        packet_generation,
                        selector_epoch,
                        has_capacity,
                    )
                    .await;
                if !outbound_handle_guard.generation_is_current(packet_generation)
                    || selector_epoch != outbound_handle_guard.selector_epoch()
                {
                    return Outcome::Retry(packet);
                }
                match association {
                    Association::Failed => Outcome::Failed,
                    // Keep the larger, cold setup future off the per-packet stack.
                    Association::Dial(_reservation) => Box::pin(async {
                        let explain_flow_id = uuid::Uuid::new_v4();
                        debug!(
                            outbound_name = %outbound_name,
                            rule = %summarize_rule(),
                            source = %sess.source,
                            orig_dest = %orig_dest,
                            resolved_dest = %sess.destination,
                            "building outbound datagram"
                        );
                        // The Relay name identifies the association. Only
                        // a new socket needs a fresh choice of its inner hops.
                        if pinned.needs_relay_dial() {
                            if let Err(error) =
                                pinned.pin_relay_for_dial(&sess).await
                            {
                                record_selection_failure(
                                    "outboundGroupSelectionFailed",
                                    &error,
                                )
                                .await;
                                warn!(requested_outbound = %requested_outbound_name, error = %error, "could not select UDP relay hops");
                                return Outcome::Failed;
                            }
                            if let Err(error) = mgr
                                .ensure_outbound_ready_for_new_flow(&pinned.handler)
                                .await
                            {
                                record_selection_failure(
                                    "outboundPoolNotReady",
                                    &error,
                                )
                                .await;
                                warn!(requested_outbound = %requested_outbound_name, error = %error, "UDP relay pool is not ready");
                                return Outcome::Failed;
                            }
                            if !outbound_handle_guard
                                .generation_is_current(packet_generation)
                            {
                                return Outcome::Retry(packet);
                            }
                        }
                        let handler = &pinned.handler;
                        let connect_resolver =
                            Self::resolver_for_outbound(&resolver, &outbound_name);
                        let traffic_proof =
                            traffic_reporter.as_ref().map(|reporter| {
                                let kind = if outbound_name == PROXY_DIRECT {
                                    crate::app::runtime_state::TrafficKind::DirectUdp
                                } else {
                                    crate::app::runtime_state::TrafficKind::ProxyUdp
                                };
                                reporter.capture(kind)
                            });
                        pinned.feedback.bind_udp_site(&sess);
                        let smart_choice = pinned.feedback.explanation;
                        let smart = pinned
                            .feedback
                            .udp_choices()
                            .map(|choices| SmartAssociation {
                                root,
                                choices,
                                bound: key.destination.as_ref()
                                    .map(|_| Arc::new(sess.destination.clone())),
                            });
                        let mut smart_sample = UdpSample::begin(
                            std::mem::take(&mut pinned.feedback),
                            &outbound_handle_guard.generation,
                            packet_generation,
                            network_status.as_ref(),
                            explain_versions_at_start,
                        );
                        let dial = async {
                            match path_selection.as_ref() {
                                Some(selection) => handler
                                    .connect_datagram_with_path_selection(
                                        &connect_sess,
                                        connect_resolver,
                                        selection,
                                    )
                                    .await,
                                None => handler
                                    .connect_datagram(&connect_sess, connect_resolver)
                                    .await,
                            }
                        };
                        #[cfg(feature = "mcp")]
                        let (connect_result, dial_context) = AttemptContext::dial(
                            AttemptContext::start_udp(
                                capture_dials, &sess, find_process_mode, requested_outbound_name,
                            ),
                            &connect_sess,
                            process_lookup_attempted,
                            dial,
                        ).await;
                        #[cfg(not(feature = "mcp"))]
                        let connect_result = dial.await;
                        // A GLOBAL switch can retire an in-flight dial even if
                        // the same name is selected again before it completes.
                        if selector_epoch != outbound_handle_guard.selector_epoch()
                            || (connect_result.is_err() && !outbound_handle_guard.generation_is_current(packet_generation))
                        {
                            return Outcome::Retry(packet);
                        }
                        let outbound_datagram = match connect_result {
                            Ok(v) => v,
                            Err(err) => {
                                let current_versions = explain_versions_from_status(
                                    network_status.as_ref(),
                                    packet_generation,
                                )
                                .await;
                                let proxy_endpoint_error = err
                                    .get_ref()
                                    .and_then(|source| {
                                        source.downcast_ref::<
                                            crate::proxy::utils::ProxyEndpointConnectError,
                                        >()
                                    });
                                let mut candidate_paths = target_family
                                    .and_then(|family| {
                                        path_selection.as_ref().map(|selection| {
                                            selection
                                                .candidates_for_family(family)
                                                .iter()
                                                .map(|path| path.id.clone())
                                                .collect::<Vec<_>>()
                                        })
                                    })
                                    .unwrap_or_default();
                                if let Some(failure) = proxy_endpoint_error {
                                    candidate_paths.extend(
                                        failure.candidate_paths().iter().cloned(),
                                    );
                                }
                                candidate_paths.dedup();
                                let mut rejected = path_selection
                                    .as_ref()
                                    .map(|selection| selection.rejected.clone())
                                    .unwrap_or_default();
                                if let Some(failure) = proxy_endpoint_error {
                                    rejected
                                        .extend(failure.rejected().iter().cloned());
                                    rejected.dedup_by(|left, right| left == right);
                                }
                                let stale_network = current_versions.2
                                    != explain_versions_at_start.2;
                                if !stale_network && let Some(sample) = smart_sample
                                {
                                    sample.finish(Some(&err));
                                }
                                let reason = if outbound_name == PROXY_DIRECT {
                                    "directUdpDialFailed".to_owned()
                                } else if let Some(failure) = proxy_endpoint_error {
                                    format!(
                                        "proxyUdpEndpointDialFailed; attemptedPaths={:?}; {err}",
                                        failure.attempted_paths(),
                                    )
                                } else {
                                    "proxyUdpDialFailedPathUnknown".to_owned()
                                };
                                store_attempt(
                                    network_status.as_ref(),
                                    #[cfg(feature = "mcp")]
                                    dial_context,
                                    AttemptEvidence {
                                        started: explain_versions_at_start.into(),
                                        network: crate::session::Network::Udp,
                                        smart: smart_choice,
                                        failure: Some(Cause::dial(&err, pinned.handler.proto())),
                                    },
                                    crate::app::flow::PathDecisionRecord {
                                        flow_id: explain_flow_id,
                                        config_version: explain_versions_at_start.0,
                                        config_version_at_completion:
                                            (current_versions.0
                                                != explain_versions_at_start.0)
                                                .then_some(current_versions.0),
                                        policy_version: path_selection
                                            .as_ref()
                                            .map_or(explain_versions_at_start.1, |selection| {
                                                selection.policy_generation
                                            }),
                                        network_version: current_versions.2,
                                        operation_id: explain_versions_at_start.3,
                                        outcome: if stale_network {
                                            crate::app::flow::PathExecutionOutcome::StaleNetworkDiscarded
                                        } else {
                                            crate::app::flow::PathExecutionOutcome::DialFailed
                                        },
                                        route: explain_route(),
                                        destination: Some(sess.destination.to_string()),
                                        candidate_paths,
                                        selected_path: None,
                                        rejected,
                                        failure_kind: Some(err.kind().to_string()),
                                        reason: if stale_network {
                                            format!("networkChangedDuringUdpDial; {reason}")
                                        } else {
                                            reason
                                        },
                                        recorded_at_ms: chrono::Utc::now()
                                            .timestamp_millis(),
                                    },
                                )
                                .await;
                                error!(
                                    outbound_name = %outbound_name,
                                    rule = %summarize_rule(),
                                    source = %sess.source,
                                    orig_dest = %orig_dest,
                                    resolved_dest = %sess.destination,
                                    error = %err,
                                    "failed to connect outbound datagram"
                                );
                                if !shared_tunnel
                                    && path_selection
                                        .as_ref()
                                        .is_some_and(|selection| selection.required)
                                {
                                    return Outcome::Stop;
                                }
                                return Outcome::Failed;
                            }
                        };

                        if let Some(sample) = smart_sample.as_mut() {
                            sample.connected(&outbound_dest);
                        }
                        pinned.append_datagram_chain(&outbound_datagram).await;
                        let observed_path_id =
                            outbound_datagram.network_path_ids().first().cloned();
                        let flow_health_proof =
                            traffic_reporter.as_ref().and_then(|reporter| {
                                capture_udp_health_proof(
                                    reporter,
                                    &outbound_name,
                                    path_id.as_ref(),
                                    observed_path_id.as_ref(),
                                    &outbound_dest,
                                )
                            });

                        let stale_network_path =
                            if let Some(selection) = path_selection.as_ref() {
                                !udp_path_selection_is_current(
                                    network_status.as_ref(),
                                    selection,
                                )
                                .await
                            } else {
                                false
                            };
                        let sockets_changed = !outbound_handle_guard
                            .generation_is_current(packet_generation);
                        if sockets_changed || stale_network_path {
                            let current_versions = explain_versions_from_status(
                                network_status.as_ref(),
                                packet_generation,
                            )
                            .await;
                            store_path_decision(
                                network_status.as_ref(),
                                crate::app::flow::PathDecisionRecord {
                                    flow_id: explain_flow_id,
                                    config_version: explain_versions_at_start.0,
                                    config_version_at_completion:
                                        (current_versions.0
                                            != explain_versions_at_start.0)
                                            .then_some(current_versions.0),
                                    policy_version: path_selection
                                        .as_ref()
                                        .map_or(explain_versions_at_start.1, |selection| {
                                            selection.policy_generation
                                        }),
                                    network_version: current_versions.2,
                                    operation_id: explain_versions_at_start.3,
                                    outcome: discarded_udp_path(network_version, current_versions.2, sockets_changed),
                                    route: explain_route(),
                                    destination: Some(sess.destination.to_string()),
                                    candidate_paths: Vec::new(),
                                    selected_path: observed_path_id.clone(),
                                    rejected: path_selection
                                        .as_ref()
                                        .map(|selection| selection.rejected.clone())
                                        .unwrap_or_default(),
                                    failure_kind: None,
                                    reason: "networkOrPolicyChangedWhileOpeningUdpAssociation".to_owned(),
                                    recorded_at_ms: chrono::Utc::now()
                                        .timestamp_millis(),
                                },
                            )
                            .await;
                            drop(outbound_datagram);
                            debug!(
                                source = %source,
                                destination = %sess.destination,
                                "discarding UDP socket created for a stale network path; replanning packet"
                            );
                            return Outcome::Retry(packet);
                        }

                        debug!(
                            outbound_name = %outbound_name,
                            rule = %summarize_rule(),
                            source = %sess.source,
                            orig_dest = %orig_dest,
                            resolved_dest = %sess.destination,
                            "outbound datagram connected"
                        );

                        let outbound_datagram = TrackedDatagram::new_with_id(
                            outbound_datagram,
                            manager.clone(),
                            sess.clone(),
                            rule.map(|matcher| matcher.as_ref()),
                            explain_flow_id,
                        )
                        .await;
                        let tracked_flow_id = outbound_datagram.id();
                        let tracker_info = outbound_datagram.tracker_info();

                        let (mut remote_w, mut remote_r) = outbound_datagram.split();
                        let (remote_sender, mut remote_forwarder) =
                            tokio::sync::mpsc::channel::<OutboundDatagramPacket>(
                                256,
                            );
                        let sess_for_rw = sess.clone();
                        let outbound_name_for_rw = outbound_name.clone();

                        let remote_receiver_w = remote_receiver_w.clone();
                        let rw_handle = tokio::spawn(async move {
                            const ORIG_MAP_MAX: usize = 256;
                            let mut orig_map: HashMap<SocksAddr, SocksAddr> =
                                HashMap::new();
                            let mut health_proofs =
                                PendingUdpHealthProofs::default();
                            // Adopt clash-rs relay_udp_session's reply attribution.
                            // An unmatched IP is ambiguous after a second target.
                            let mut last_orig_addr: Option<SocksAddr> = None;
                            let mut many_origs = false;
                            let mut plain_domains = std::collections::HashSet::new();

                            loop {
                                tokio::select! {
                                    packet = remote_forwarder.recv() => {
                                        let Some(OutboundDatagramPacket {
                                            mut packet,
                                            destination: dest,
                                            health_proof,
                                        }) = packet else { break };
                                        let orig = std::mem::replace(&mut packet.dst_addr, dest);
                                        if orig != packet.dst_addr {
                                            if orig_map.len() >= ORIG_MAP_MAX
                                                && !orig_map.contains_key(&packet.dst_addr)
                                                && let Some(key) = orig_map.keys().next().cloned()
                                            {
                                                orig_map.remove(&key);
                                            }
                                            orig_map.insert(packet.dst_addr.clone(), orig.clone());
                                        } else {
                                            // A direct request supersedes any earlier alias
                                            // of this exact peer, including a fake IP.
                                            orig_map.remove(&orig);
                                            if orig.is_domain() && plain_domains.len() < ORIG_MAP_MAX {
                                                plain_domains.insert(orig.clone());
                                            }
                                        }

                                        if let Some(proof) = health_proof.as_ref() {
                                            health_proofs.insert(
                                                packet.dst_addr.clone(),
                                                proof.clone(),
                                                Instant::now(),
                                            );
                                        }

                                        // A shared socket is not proof of quality for
                                        // the first destination after another peer joins.
                                        if smart_sample.as_ref().is_some_and(|sample|
                                            !sample.sent_to(&packet.dst_addr)
                                            || last_orig_addr.as_ref().is_some_and(|prev| prev != &orig))
                                        {
                                            smart_sample = None;
                                        }
                                        if let Err(err) = remote_w.send(packet).await {
                                            if let Some(sample) = smart_sample.take() {
                                                sample.finish(Some(&err));
                                            }
                                            if let Some(proof) = &health_proof {
                                                proof.failed(err.kind());
                                            }
                                            if let Some(proof) = &traffic_proof {
                                                proof.failed(err.kind());
                                            }
                                            warn!(
                                                outbound_name = %outbound_name_for_rw,
                                                session = %sess_for_rw,
                                                orig_dest = %orig,
                                                error = ?err,
                                                "failed to send packet to remote"
                                            );
                                            break;
                                        }
                                        if !many_origs && last_orig_addr.as_ref().is_some_and(|prev| prev != &orig) {
                                            many_origs = true;
                                        }
                                        last_orig_addr = Some(orig);
                                    }

                                    packet = remote_r.next() => {
                                        let Some(mut packet) = packet else { break };
                                        if smart_sample.as_ref().is_some_and(|sample| sample.accepts_reply(&packet.src_addr))
                                            && !packet.data.is_empty() && last_orig_addr.is_some()
                                            && let Some(sample) = smart_sample.take()
                                        {
                                            sample.finish(None);
                                        }
                                        if let Some(proof) = &traffic_proof { proof.received(packet.data.len()); }
                                        health_proofs.received(
                                            &packet.src_addr,
                                            packet.data.len(),
                                            Instant::now(),
                                        );
                                        let orig = orig_map.get(&packet.src_addr).or_else(|| {
                                            match &packet.src_addr {
                                                SocksAddr::Domain(..) if plain_domains.contains(&packet.src_addr) => None,
                                                // A domain cannot reach IP-only inbounds such as TUN.
                                                SocksAddr::Domain(..) => last_orig_addr.as_ref(),
                                                SocksAddr::Ip(_) if orig_map.is_empty() || many_origs => None,
                                                SocksAddr::Ip(_) => last_orig_addr.as_ref().filter(|addr| !addr.is_domain()),
                                            }
                                        });
                                        if let Some(orig) = orig {
                                            packet.src_addr = orig.clone();
                                        }
                                        packet.dst_addr = sess.source.into();

                                        debug!(
                                            outbound_name = %outbound_name_for_rw,
                                            session = %sess_for_rw,
                                            packet = ?packet,
                                            "udp nat remote packet"
                                        );
                                        if let Err(err) = remote_receiver_w.send(packet).await {
                                            warn!(
                                                outbound_name = %outbound_name_for_rw,
                                                session = %sess_for_rw,
                                                error = %err,
                                                "failed to send packet to local"
                                            );
                                            break;
                                        }
                                    }
                                }
                            }
                        });

                        if smart.is_some() {
                            smart_in_use.store(true, Ordering::Relaxed);
                        }
                        if !outbound_handle_guard
                            .insert(
                                key,
                                rw_handle,
                                remote_sender.clone(),
                                OutboundUdpSessionState {
                                    selector_epoch,
                                    smart,
                                    tracker: tracker_info.clone(),
                                    generation: packet_generation,
                                },
                            )
                            .await
                        {
                            let changed = selector_epoch
                                != outbound_handle_guard.selector_epoch();
                            let current_versions = explain_versions_from_status(
                                network_status.as_ref(),
                                packet_generation,
                            )
                            .await;
                            store_path_decision(
                                network_status.as_ref(),
                                crate::app::flow::PathDecisionRecord {
                                    flow_id: tracked_flow_id,
                                    config_version: explain_versions_at_start.0,
                                    config_version_at_completion:
                                        (current_versions.0
                                            != explain_versions_at_start.0)
                                            .then_some(current_versions.0),
                                    policy_version: path_selection
                                        .as_ref()
                                        .map_or(explain_versions_at_start.1, |selection| {
                                            selection.policy_generation
                                        }),
                                    network_version: current_versions.2,
                                    operation_id: explain_versions_at_start.3,
                                    outcome: if changed { crate::app::flow::PathExecutionOutcome::StaleDecisionDiscarded } else { crate::app::flow::PathExecutionOutcome::StaleNetworkDiscarded },
                                    route: explain_route(),
                                    destination: Some(sess.destination.to_string()),
                                    candidate_paths: Vec::new(),
                                    selected_path: udp_health_path(
                                        &outbound_name,
                                        path_id.as_ref(),
                                        observed_path_id.as_ref(),
                                    ),
                                    rejected: path_selection
                                        .as_ref()
                                        .map(|selection| selection.rejected.clone())
                                        .unwrap_or_default(),
                                    failure_kind: None,
                                    reason: if changed { "selectorChangedBeforeUdpAssociationRegistration" } else { "networkChangedBeforeUdpAssociationRegistration" }.to_owned(),
                                    recorded_at_ms: chrono::Utc::now()
                                        .timestamp_millis(),
                                },
                            )
                            .await;
                            return Outcome::Retry(packet);
                        }

                        let current_versions = explain_versions_from_status(
                            network_status.as_ref(),
                            packet_generation,
                        )
                        .await;
                        let mut candidate_paths = target_family
                            .and_then(|family| {
                                path_selection.as_ref().map(|selection| {
                                    selection
                                        .candidates_for_family(family)
                                        .iter()
                                        .map(|path| path.id.clone())
                                        .collect::<Vec<_>>()
                                })
                            })
                            .unwrap_or_default();
                        candidate_paths.dedup();
                        let selected_explain_path =
                            tracker_info.network_paths.first().cloned();
                        store_attempt(
                            network_status.as_ref(),
                            #[cfg(feature = "mcp")]
                            AttemptContext::opened(
                                dial_context,
                                selected_explain_path.as_ref(),
                                &tracker_info.network_paths,
                            ),
                            AttemptEvidence {
                                started: explain_versions_at_start.into(),
                                network: crate::session::Network::Udp,
                                smart: smart_choice,
                                failure: None,
                            },
                            crate::app::flow::PathDecisionRecord {
                                flow_id: tracked_flow_id,
                                config_version: explain_versions_at_start.0,
                                config_version_at_completion:
                                    (current_versions.0
                                        != explain_versions_at_start.0)
                                        .then_some(current_versions.0),
                                policy_version: path_selection
                                    .as_ref()
                                    .map_or(explain_versions_at_start.1, |selection| {
                                        selection.policy_generation
                                    }),
                                network_version: current_versions.2,
                                operation_id: explain_versions_at_start.3,
                                outcome: crate::app::flow::PathExecutionOutcome::Connected,
                                route: explain_route(),
                                destination: Some(sess.destination.to_string()),
                                candidate_paths,
                                selected_path: selected_explain_path.clone(),
                                rejected: path_selection
                                    .as_ref()
                                    .map(|selection| selection.rejected.clone())
                                    .unwrap_or_default(),
                                failure_kind: None,
                                reason: if selected_explain_path.is_some() {
                                    "udpAssociationOpenedOnObservedPath".to_owned()
                                } else {
                                    "udpAssociationOpenedWithPathUnknown".to_owned()
                                },
                                recorded_at_ms: chrono::Utc::now()
                                    .timestamp_millis(),
                            },
                        )
                        .await;

                        if !outbound_handle_guard.generation_is_current(packet_generation)
                            || selector_epoch != outbound_handle_guard.selector_epoch()
                        {
                            return Outcome::Retry(packet);
                        }
                        try_queue_outbound_packet(
                            &remote_sender,
                            packet,
                            outbound_dest,
                            flow_health_proof.clone(),
                            &sess,
                            &outbound_name,
                            &orig_dest,
                        );
                        Outcome::Sent
                    }).await,
                    Association::Live(handle, waited) => {
                        if waited
                            && let Some(selection) = path_selection.as_ref()
                            && !udp_path_selection_is_current(
                                network_status.as_ref(),
                                selection,
                            )
                            .await
                        {
                            return Outcome::Retry(packet);
                        }
                        let observed_path = handle.observed_path;
                        let flow_health_proof =
                            observed_path.as_ref().and_then(|path| {
                                traffic_reporter.as_ref().and_then(|reporter| {
                                    capture_udp_health_proof(
                                        reporter,
                                        &outbound_name,
                                        path_id.as_ref(),
                                        Some(path),
                                        &outbound_dest,
                                    )
                                })
                            });
                        if !outbound_handle_guard.generation_is_current(packet_generation)
                            || selector_epoch != outbound_handle_guard.selector_epoch()
                        {
                            return Outcome::Retry(packet);
                        }
                        try_queue_outbound_packet(
                            &handle.sender,
                            packet,
                            outbound_dest,
                            flow_health_proof,
                            &sess,
                            &outbound_name,
                            &orig_dest,
                        );
                        debug!(
                            outbound_name = %outbound_name,
                            rule = %summarize_rule(),
                            source = %sess.source,
                            orig_dest = %orig_dest,
                            resolved_dest = %sess.destination,
                            "reusing outbound datagram"
                        );
                        Outcome::Sent
                    }
                }
            };
            udp_dispatch::forward(&mut local_r, |packet, source, capacity| {
                dispatch(packet, source, capacity)
            })
            .await;
            trace!("UDP session local -> remote finished for {}", ss);
        });

        let ss = s.clone();
        let mut t2 = tokio::spawn(async move {
            while let Some(packet) = remote_receiver_r.recv().await {
                if let Err(err) = local_w.send(packet).await {
                    warn!("failed to send packet to local: {}", err);
                    // An oversized reply only invalidates that packet. The
                    // tunnel socket still serves the other source addresses.
                    if !shared_tunnel || is_fatal_socket_error(&err) {
                        break;
                    }
                }
            }
            trace!("UDP session remote -> local finished for {}", ss);
        });

        let (close_sender, close_receiver) = tokio::sync::oneshot::channel::<u8>();

        tokio::spawn(async move {
            // End both halves when the owner closes or either half finishes.
            // This also releases idle per-client QUIC datagram sessions.
            tokio::select! {
                _ = close_receiver => trace!("UDP close signal for {s}"),
                _ = &mut t1 => trace!("UDP inbound ended for {s}"),
                _ = &mut t2 => trace!("UDP outbound ended for {s}"),
            }
            t1.abort();
            t2.abort();
        });

        close_sender
    }
}

fn preferred_udp_path_address(addresses: &[IpAddr]) -> Option<IpAddr> {
    addresses
        .iter()
        .copied()
        .find(IpAddr::is_ipv4)
        .or_else(|| addresses.first().copied())
}

fn direct_udp_health_destination(destination: &SocksAddr) -> Option<SocksAddr> {
    matches!(destination, SocksAddr::Ip(_)).then(|| destination.clone())
}

fn process_lookup_destination(destination: &SocksAddr) -> Option<SocketAddr> {
    destination.clone().try_into_socket_addr()
}

// helper function to resolve the destination address
// if the destination is an IP address, check if it's a fake IP
// or look for cached IP
// if the destination is a domain name, don't resolve
async fn reverse_lookup(
    resolver: &Arc<dyn ClashResolver>,
    dst: &SocksAddr,
    resolved_ip: &mut Option<IpAddr>,
) -> Option<SocksAddr> {
    let dst = match dst {
        crate::session::SocksAddr::Ip(socket_addr) => {
            if resolver.fake_ip_enabled() {
                let ip = socket_addr.ip();
                if resolver.is_fake_ip(ip).await {
                    // Keep the inbound address for process attribution and replies.
                    // IP rules must not treat a synthetic address as a DNS answer.
                    if *resolved_ip == Some(ip) {
                        *resolved_ip = None;
                    }
                    trace!("looking up fake ip: {}", socket_addr.ip());
                    match resolver.reverse_lookup(ip).await {
                        Some(host) => (host, socket_addr.port())
                            .try_into()
                            .expect("must be valid domain"),
                        None => {
                            return None;
                        }
                    }
                } else {
                    (*socket_addr).into()
                }
            } else {
                trace!("looking up resolve cache ip: {}", socket_addr.ip());
                match resolver.cached_for(socket_addr.ip()).await {
                    Some(host) => (host, socket_addr.port())
                        .try_into()
                        .expect("must be valid domain"),
                    None => (*socket_addr).into(),
                }
            }
        }
        crate::session::SocksAddr::Domain(_, _) => dst.clone(),
    };
    Some(dst)
}

fn rule_summary(rule: Option<&dyn crate::app::router::RuleMatcher>) -> String {
    rule.map(|rule| {
        let payload = rule.payload();
        if payload.is_empty() {
            rule.type_name().to_string()
        } else {
            format!("{} {}", rule.type_name(), payload)
        }
    })
    .unwrap_or_else(|| "implicit MATCH".to_string())
}

struct OutboundDatagramPacket {
    packet: UdpPacket,
    destination: SocksAddr,
    health_proof: Option<crate::app::runtime_state::TrafficProof>,
}

#[derive(Default)]
struct PendingUdpHealthProofs {
    entries: HashMap<SocksAddr, (crate::app::runtime_state::TrafficProof, Instant)>,
}

impl PendingUdpHealthProofs {
    fn insert(
        &mut self,
        destination: SocksAddr,
        proof: crate::app::runtime_state::TrafficProof,
        now: Instant,
    ) {
        self.expire_at(now);
        if self.entries.len() >= UDP_HEALTH_PROOF_MAX
            && !self.entries.contains_key(&destination)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, updated))| updated)
                .map(|(destination, _)| destination.clone())
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(destination, (proof, now));
    }

    fn received(&mut self, source: &SocksAddr, bytes: usize, now: Instant) -> bool {
        self.expire_at(now);
        if let Some((proof, _)) = self.entries.remove(source) {
            proof.received(bytes);
            true
        } else {
            false
        }
    }

    fn expire_at(&mut self, now: Instant) {
        self.entries.retain(|_, (_, updated)| {
            now.duration_since(*updated) < UDP_SESSION_IDLE
        });
    }
}

type OutboundPacketSender = tokio::sync::mpsc::Sender<OutboundDatagramPacket>;

fn try_queue_outbound_packet(
    sender: &OutboundPacketSender,
    packet: UdpPacket,
    dest: SocksAddr,
    health_proof: Option<crate::app::runtime_state::TrafficProof>,
    sess: &Session,
    outbound_name: &str,
    orig_dest: &SocksAddr,
) {
    match sender.try_send(OutboundDatagramPacket {
        packet,
        destination: dest,
        health_proof,
    }) {
        Ok(()) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            warn!(
                outbound_name,
                source = %sess.source,
                orig_dest = %orig_dest,
                resolved_dest = %sess.destination,
                "dropping UDP packet because outbound session queue is full"
            );
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            warn!(
                outbound_name,
                source = %sess.source,
                orig_dest = %orig_dest,
                resolved_dest = %sess.destination,
                "failed to send packet to remote: outbound session is closed"
            );
        }
    }
}

struct TimeoutUdpSessionManager {
    dials: udp_dispatch::Dials,
    selector_epoch: AtomicU64,
    map: Arc<RwLock<OutboundHandleMap>>,
    generation: Arc<AtomicU64>,

    cleaner: Option<JoinHandle<()>>,
}

// Keep only a weak link to the live socket in the NAT table. No source
// or destination address enters the Smart group's learning history.
struct SmartUdpChoice {
    sender: tokio::sync::mpsc::WeakSender<OutboundDatagramPacket>,
    association: SmartAssociation,
}

struct SmartAssociation {
    root: usize,
    choices: Arc<SmartFeedback>,
    // Only a destination-specific socket needs a matching logical target.
    bound: Option<Arc<SocksAddr>>,
}

impl SmartUdpChoice {
    fn live(&self) -> Option<Arc<SmartFeedback>> {
        (!self.sender.upgrade()?.is_closed())
            .then(|| self.association.choices.clone())
    }
}

type SmartUdpIndex = HashMap<(SocketAddr, usize), SmartUdpChoices>;

#[derive(Default)]
struct SmartUdpChoices {
    shared: Option<Arc<SmartUdpChoice>>,
    bound: HashMap<Arc<SocksAddr>, Arc<SmartUdpChoice>>,
}

impl SmartUdpChoices {
    fn lookup(&self, destination: &SocksAddr) -> Option<Arc<SmartFeedback>> {
        self.bound
            .get(destination)
            .and_then(|choice| choice.live())
            .or_else(|| self.shared.as_ref()?.live())
    }

    fn insert(&mut self, choice: &Arc<SmartUdpChoice>) {
        if let Some(target) = &choice.association.bound {
            self.bound.insert(target.clone(), choice.clone());
        } else {
            self.shared = Some(choice.clone());
        }
    }

    // A new physical socket may have taken over the same logical target.
    // Retiring the old one must neither delete its successor nor rely on
    // senders held by in-flight packets being dropped promptly.
    fn retire(
        index: &mut SmartUdpIndex,
        source: SocketAddr,
        value: &OutboundHandleVal,
    ) {
        let Some(choice) = &value.smart else { return };
        let key = (source, choice.association.root);
        let Some(group) = index.get_mut(&key) else {
            return;
        };
        let same = |current: &Arc<SmartUdpChoice>| Arc::ptr_eq(current, choice);
        if let Some(target) = &choice.association.bound {
            if group.bound.get(target).is_some_and(same) {
                group.bound.remove(target);
            }
        } else if group.shared.as_ref().is_some_and(same) {
            group.shared = None;
        }
        if group.bound.is_empty() && group.shared.is_none() {
            index.remove(&key);
        }
    }
}

struct OutboundUdpSessionState {
    selector_epoch: u64,
    smart: Option<SmartAssociation>,
    tracker: Arc<TrackerInfo>,
    generation: u64,
}

impl Drop for TimeoutUdpSessionManager {
    fn drop(&mut self) {
        trace!("dropping timeout udp session manager");
        if let Some(x) = self.cleaner.take() {
            x.abort()
        }
    }
}

impl TimeoutUdpSessionManager {
    fn new(generation: Arc<AtomicU64>) -> Self {
        let map = Arc::new(RwLock::new(OutboundHandleMap::new()));
        let timeout = UDP_SESSION_IDLE;

        let map_cloned = map.clone();
        let cleaner_generation = generation.clone();

        let cleaner = tokio::spawn(async move {
            trace!("timeout udp session cleaner scanning");
            let mut interval = tokio::time::interval(Duration::from_secs(1));

            loop {
                interval.tick().await;
                trace!("timeout udp session cleaner ticking");

                let mut g = map_cloned.write().await;
                g.refresh_generation(cleaner_generation.load(Ordering::Acquire));
                g.expire_flow_decisions(Instant::now(), timeout);
                let (alived, expired) = g.expire_sessions(Instant::now(), timeout);
                trace!(
                    "timeout udp session cleaner finished, alived: {}, expired: {}",
                    alived, expired
                );
            }
        });

        Self {
            dials: udp_dispatch::Dials::default(),
            selector_epoch: AtomicU64::new(0),
            map,
            generation,

            cleaner: Some(cleaner),
        }
    }

    async fn insert(
        &self,
        key: OutboundHandleKey,
        rw_handle: JoinHandle<()>,
        sender: OutboundPacketSender,
        session: OutboundUdpSessionState,
    ) -> bool {
        // Cancellation while waiting for the map must also stop the relay.
        let rw_handle = tokio_util::task::AbortOnDropHandle::new(rw_handle);
        let mut map = self.map.write().await;
        if session.selector_epoch != self.selector_epoch() {
            session
                .tracker
                .set_end_reason(FlowEndReason::OutboundChanged);
            return false;
        }
        let current = self.generation.load(Ordering::Acquire);
        map.refresh_generation(current);
        if session.generation != current {
            session
                .tracker
                .set_end_reason(FlowEndReason::NetworkChanged);
            return false;
        }
        map.insert(
            key,
            rw_handle.detach(),
            sender,
            session.tracker,
            session.smart,
        );
        true
    }

    async fn smart_choices(
        &self,
        source: SocketAddr,
        root: usize,
        generation: u64,
        destination: &SocksAddr,
    ) -> Option<Arc<SmartFeedback>> {
        let map = self.map.read().await;
        if map.1 != generation {
            return None;
        }
        map.4.get(&(source, root))?.lookup(destination)
    }

    #[cfg(test)]
    async fn get_outbound_sender_mut(
        &self,
        outbound_name: &str,
        src_addr: SocketAddr,
        path_id: Option<crate::app::flow::NetworkPathId>,
    ) -> Option<LiveSession> {
        let mut map = self.map.write().await;
        map.refresh_generation(self.generation.load(Ordering::Acquire));
        map.lookup(&OutboundHandleKey::test(outbound_name, src_addr, path_id))
    }

    async fn get_flow_decision(
        &self,
        key: &UdpFlowDecisionKey,
    ) -> Option<CachedUdpPathDecision> {
        let mut map = self.map.write().await;
        map.refresh_generation(self.generation.load(Ordering::Acquire));
        map.get_flow_decision(key)
    }

    async fn insert_flow_decision(
        &self,
        key: UdpFlowDecisionKey,
        selection: Option<crate::app::flow::DirectPathSelection>,
        failure: Option<DirectPathPlanningError>,
    ) {
        let mut map = self.map.write().await;
        map.refresh_generation(self.generation.load(Ordering::Acquire));
        map.insert_flow_decision(key, selection, failure);
    }

    async fn observe_global_selector_selection(
        &self,
        selection_identity: Vec<(String, String)>,
        expected_epoch: u64,
    ) -> Option<bool> {
        let mut map = self.map.write().await;
        if expected_epoch != self.selector_epoch() {
            return None;
        }
        map.refresh_generation(self.generation.load(Ordering::Acquire));
        let changed = map.observe_global_selector_selection(selection_identity);
        if changed {
            self.selector_epoch.fetch_add(1, Ordering::Relaxed);
        }
        Some(changed)
    }

    fn selector_epoch(&self) -> u64 {
        self.selector_epoch.load(Ordering::Relaxed)
    }

    fn generation_is_current(&self, generation: u64) -> bool {
        self.generation.load(Ordering::Acquire) == generation
    }
}

/// Key identifying a unique UDP NAT session.
/// Scoped to outbound plus client source, one socket per client for full-cone NAT.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct OutboundHandleKey {
    outbound_name: String,
    src_addr: SocketAddr,
    path_id: Option<crate::app::flow::NetworkPathId>,
    iface: Option<crate::app::flow::InterfaceId>,
    destination: Option<SocksAddr>,
    handler: Option<udp_dispatch::HandlerId>,
}

impl OutboundHandleKey {
    fn same_client(&self, other: &Self) -> bool {
        self.src_addr == other.src_addr && self.outbound_name == other.outbound_name
    }

    #[cfg(test)]
    fn test(
        name: &str,
        src_addr: SocketAddr,
        path_id: Option<crate::app::flow::NetworkPathId>,
    ) -> Self {
        Self {
            outbound_name: name.into(),
            src_addr,
            path_id,
            iface: None,
            destination: None,
            handler: None,
        }
    }
}

fn udp_interface(sess: &Session) -> Option<crate::app::flow::InterfaceId> {
    sess.iface
        .as_ref()
        .map(|iface| crate::app::flow::InterfaceId {
            name: iface.name.clone(),
            index: iface.index,
        })
}

/// DIRECT path plans are destination and policy specific. Equal address
/// families can still switch between physical and system-managed loopback
/// routes. A provider can change the winning rule without changing its name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct UdpFlowDecisionKey {
    inbound: crate::session::Type,
    source: SocketAddr,
    process_name: Option<String>,
    inbound_user: Option<String>,
    original_destination: SocksAddr,
    logical_destination: SocksAddr,
    target: SocketAddr,
    versions: crate::app::router::udp::RouteVersions,
    rule_index: Option<usize>,
    iface: Option<crate::app::flow::InterfaceId>,
    network_version: u64,
    policy_generation: u64,
}

impl UdpFlowDecisionKey {
    fn direct(
        sess: &Session,
        original: &SocksAddr,
        target: SocketAddr,
        versions: crate::app::router::udp::RouteVersions,
        rule_index: Option<usize>,
        (network_version, policy_generation): (u64, u64),
    ) -> Self {
        Self {
            inbound: sess.typ,
            source: sess.source,
            process_name: sess.process_name.clone(),
            inbound_user: sess.inbound_user.clone(),
            original_destination: original.clone(),
            logical_destination: sess.destination.clone(),
            target,
            versions,
            rule_index,
            iface: udp_interface(sess),
            network_version,
            policy_generation,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedUdpPathDecision {
    selection: Option<crate::app::flow::DirectPathSelection>,
    failure: Option<DirectPathPlanningError>,
    last_active: Instant,
}

struct LiveSession {
    sender: OutboundPacketSender,
    observed_path: Option<crate::app::flow::NetworkPathId>,
}

struct OutboundHandleVal {
    /// Handles both local-to-remote and remote-to-local packet forwarding.
    rw_handle: JoinHandle<()>,
    sender: OutboundPacketSender,
    /// Lets session retirement report why the forwarding task was stopped.
    tracker: Arc<TrackerInfo>,
    smart: Option<Arc<SmartUdpChoice>>,
    last_download: u64,
    last_active: Instant,
}

struct OutboundHandleMap(
    HashMap<OutboundHandleKey, OutboundHandleVal>,
    u64,
    HashMap<UdpFlowDecisionKey, CachedUdpPathDecision>,
    Option<Vec<(String, String)>>,
    SmartUdpIndex,
);

impl OutboundHandleMap {
    fn new() -> Self {
        Self(HashMap::new(), 0, HashMap::new(), None, HashMap::new())
    }

    fn observe_global_selector_selection(
        &mut self,
        selection_identity: Vec<(String, String)>,
    ) -> bool {
        let changed = self
            .3
            .as_ref()
            .is_some_and(|current| current != &selection_identity);
        if changed {
            for (_, value) in self.0.drain() {
                value.tracker.set_end_reason(FlowEndReason::OutboundChanged);
                value.rw_handle.abort();
            }
            self.2.clear();
            self.4.clear();
        }
        self.3 = Some(selection_identity);
        changed
    }

    fn refresh_generation(&mut self, generation: u64) {
        if self.1 != generation {
            for (_, value) in self.0.drain() {
                // Set the reason before abort: dropping TrackedDatagram
                // schedules asynchronous untracking, which snapshots it.
                value.tracker.set_end_reason(FlowEndReason::NetworkChanged);
                value.rw_handle.abort();
            }
            self.2.clear();
            self.4.clear();
            self.1 = generation;
        }
    }

    fn expire_sessions(&mut self, now: Instant, idle: Duration) -> (usize, usize) {
        let mut alived = 0;
        let mut expired = 0;
        self.0.retain(|key, value| {
            // Like clash-rs, keep reply-only traffic alive. TrackedDatagram
            // already counts payload bytes, so sample the counter at sweep
            // time without extra per-packet synchronization or timestamps.
            let downloaded = value.tracker.download_total.load(Ordering::Relaxed);
            if downloaded != value.last_download {
                value.last_download = downloaded;
                value.last_active = now;
            }
            let alive = now.duration_since(value.last_active) < idle;
            if alive {
                alived += 1;
            } else {
                expired += 1;
                trace!("udp session expired: {:?}", key);
                SmartUdpChoices::retire(&mut self.4, key.src_addr, value);
                value.tracker.set_end_reason(FlowEndReason::IdleTimeout);
                value.rw_handle.abort();
            }
            alive
        });
        (alived, expired)
    }

    fn insert(
        &mut self,
        key: OutboundHandleKey,
        rw_handle: JoinHandle<()>,
        sender: OutboundPacketSender,
        tracker: Arc<TrackerInfo>,
        smart: Option<SmartAssociation>,
    ) {
        // As in clash-rs, bound destination-specific sockets per client and
        // outbound. A full-cone association does not need this scan.
        const UDP_SESSION_MAX_DESTINATIONS: usize = 256;
        if key.destination.is_some() && self.0.len() >= UDP_SESSION_MAX_DESTINATIONS
        {
            let own = self.0.iter().filter(|(k, _)| k.same_client(&key));
            if own.clone().take(UDP_SESSION_MAX_DESTINATIONS).count()
                == UDP_SESSION_MAX_DESTINATIONS
                && let Some(oldest) = own
                    .min_by_key(|(_, v)| v.last_active)
                    .map(|(k, _)| k.clone())
                && let Some(old) = self.0.remove(&oldest)
            {
                SmartUdpChoices::retire(&mut self.4, oldest.src_addr, &old);
                old.rw_handle.abort();
            }
        }
        let source = key.src_addr;
        let smart = smart.map(|association| {
            let index = (source, association.root);
            let choice = Arc::new(SmartUdpChoice {
                sender: sender.downgrade(),
                association,
            });
            self.4.entry(index).or_default().insert(&choice);
            choice
        });
        if let Some(old) = self.0.insert(
            key,
            OutboundHandleVal {
                rw_handle,
                smart,
                sender,
                last_download: tracker.download_total.load(Ordering::Relaxed),
                tracker,
                last_active: Instant::now(),
            },
        ) {
            SmartUdpChoices::retire(&mut self.4, source, &old);
            old.rw_handle.abort();
        }
    }

    // Read the actual socket path and sender from the same entry. A finished
    // relay must not be kept alive by more packets hitting its stale key.
    fn lookup(&mut self, key: &OutboundHandleKey) -> Option<LiveSession> {
        let val = self.0.get_mut(key)?;
        if val.sender.is_closed() || val.rw_handle.is_finished() {
            SmartUdpChoices::retire(&mut self.4, key.src_addr, val);
            val.rw_handle.abort();
            self.0.remove(key);
            return None;
        }
        val.last_active = Instant::now();
        Some(LiveSession {
            sender: val.sender.clone(),
            observed_path: udp_health_path(
                &key.outbound_name,
                key.path_id.as_ref(),
                val.tracker.network_paths.first(),
            ),
        })
    }

    fn get_flow_decision(
        &mut self,
        key: &UdpFlowDecisionKey,
    ) -> Option<CachedUdpPathDecision> {
        self.2.get_mut(key).map(|decision| {
            decision.last_active = Instant::now();
            decision.clone()
        })
    }

    fn insert_flow_decision(
        &mut self,
        key: UdpFlowDecisionKey,
        selection: Option<crate::app::flow::DirectPathSelection>,
        failure: Option<DirectPathPlanningError>,
    ) {
        if self.2.len() >= UDP_FLOW_DECISION_MAX
            && !self.2.contains_key(&key)
            && let Some(oldest) = self
                .2
                .iter()
                .min_by_key(|(_, decision)| decision.last_active)
                .map(|(key, _)| key.clone())
        {
            self.2.remove(&oldest);
        }
        self.2.insert(
            key,
            CachedUdpPathDecision {
                selection,
                failure,
                last_active: Instant::now(),
            },
        );
    }

    fn expire_flow_decisions(&mut self, now: Instant, idle: Duration) {
        self.2
            .retain(|_, decision| now.duration_since(decision.last_active) < idle);
    }
}

#[allow(clippy::items_after_test_module)]
#[cfg(test)]
mod tests {
    use super::{
        DirectPathPlanningError, Dispatcher, OutboundDatagramPacket,
        OutboundHandleMap, PendingUdpHealthProofs, ROUTE_NOT_EVALUATED,
        RuntimeModeState, UDP_HEALTH_PROOF_MAX, UDP_SESSION_IDLE,
        UdpFlowDecisionKey, capture_udp_health_proof, classify_flow_end_reason,
        classify_path_planning_failure, confirmed_udp_path,
        direct_udp_health_destination, dispatch_failure_record,
        preferred_udp_path_address, process_lookup_destination,
        queue_udp_packet_retry, reverse_lookup, select_outbound_for_flow,
        should_track_global_selector, try_queue_outbound_packet, udp_health_path,
        udp_path_cache_versions, udp_path_selection_is_current,
    };
    use crate::{
        app::{
            dns::{ClashResolver, MockClashResolver, ThreadSafeDNSResolver},
            outbound::manager::OutboundManager,
            router::Router,
        },
        config::def::RunMode,
        config::internal::proxy::PROXY_DIRECT,
        config::internal::rule::RuleType,
        proxy::{
            AnyOutboundHandler, DialWithConnector, OutboundHandler, OutboundType,
            datagram::UdpPacket,
            utils::{NetworkPathSource, OutboundHandlerRegistry},
        },
        session::{Network, Session, SocksAddr, Type},
    };

    use std::{
        future::pending,
        net::{IpAddr, SocketAddr},
        str::FromStr,
        sync::Arc,
        time::{Duration, Instant},
    };
    use tokio::sync::mpsc;

    #[derive(Debug)]
    struct PoolResetFailureHandler;

    impl DialWithConnector for PoolResetFailureHandler {}

    #[async_trait::async_trait]
    impl OutboundHandler for PoolResetFailureHandler {
        fn name(&self) -> &str {
            "pool-failure"
        }

        fn proto(&self) -> OutboundType {
            OutboundType::Vless
        }

        async fn reset_connection_pool(&self) -> std::io::Result<u32> {
            Err(std::io::Error::other("injected pool reset failure"))
        }

        async fn connect_stream(
            &self,
            _sess: &Session,
            _resolver: ThreadSafeDNSResolver,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedStream> {
            unreachable!("the test fails before attempting a connection")
        }

        async fn connect_datagram(
            &self,
            _sess: &Session,
            _resolver: ThreadSafeDNSResolver,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedDatagram> {
            unreachable!("the test fails before attempting a connection")
        }
    }

    #[derive(Debug)]
    struct OnePacketInboundDatagram {
        packets: std::collections::VecDeque<UdpPacket>,
    }

    impl futures::Stream for OnePacketInboundDatagram {
        type Item = UdpPacket;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Ready(self.packets.pop_front())
        }
    }

    impl futures::Sink<UdpPacket> for OnePacketInboundDatagram {
        type Error = std::io::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            self: std::pin::Pin<&mut Self>,
            _item: UdpPacket,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn client_capability_clearing_mode_override_restores_configured_mode() {
        let mut state = RuntimeModeState {
            effective: RunMode::Rule,
            override_mode: None,
            revision: 0,
        };

        state.apply_override(RunMode::Direct);
        assert!(matches!(state.effective, RunMode::Direct));
        assert!(matches!(state.override_mode, Some(RunMode::Direct)));

        state.clear_override(RunMode::Global);
        assert!(matches!(state.effective, RunMode::Global));
        assert!(state.override_mode.is_none());
    }

    #[test]
    fn path_planning_failure_is_discarded_after_policy_or_network_change() {
        let error = DirectPathPlanningError {
            kind: std::io::ErrorKind::NetworkUnreachable,
            message: "required path is unavailable".to_owned(),
            policy_generation: 3,
            network_generation: 7,
            candidate_paths: Vec::new(),
            rejected: Vec::new(),
        };

        assert_eq!(
            classify_path_planning_failure(&error, 3, 7),
            (
                crate::app::flow::PathExecutionOutcome::PathPlanningFailed,
                "required path is unavailable".to_owned(),
            )
        );
        assert_eq!(
            classify_path_planning_failure(&error, 4, 7),
            (
                crate::app::flow::PathExecutionOutcome::StaleDecisionDiscarded,
                "policyChangedDuringPathPlanning".to_owned(),
            )
        );
        assert_eq!(
            classify_path_planning_failure(&error, 3, 8),
            (
                crate::app::flow::PathExecutionOutcome::StaleDecisionDiscarded,
                "networkChangedDuringPathPlanning".to_owned(),
            )
        );
        assert_eq!(
            classify_path_planning_failure(&error, 4, 8),
            (
                crate::app::flow::PathExecutionOutcome::StaleDecisionDiscarded,
                "networkAndPolicyChangedDuringPathPlanning".to_owned(),
            )
        );
    }

    #[test]
    fn pre_dispatch_failure_records_route_destination_and_stale_versions() {
        let versions = (4, 7, 11, 13);
        let route = crate::app::flow::RouteDecision {
            outbound: "selector".to_owned(),
            rule: Some("MATCH".to_owned()),
        };
        let destination = SocksAddr::from_str("example.test:443").unwrap();
        let current = dispatch_failure_record(
            uuid::Uuid::new_v4(),
            versions,
            versions,
            route.clone(),
            &destination,
            "outboundPoolNotReady",
            "pool reset failed".to_owned(),
        );
        assert_eq!(
            current.outcome,
            crate::app::flow::PathExecutionOutcome::PathPlanningFailed
        );
        assert_eq!(current.route, route);
        assert_eq!(current.destination.as_deref(), Some("example.test:443"));
        assert_eq!(
            current.failure_kind.as_deref(),
            Some("outboundPoolNotReady")
        );
        assert_eq!(current.reason, "pool reset failed");

        let stale = dispatch_failure_record(
            uuid::Uuid::new_v4(),
            versions,
            (5, 8, 12, 14),
            current.route,
            &destination,
            "outboundPoolNotReady",
            "network changed during lookup".to_owned(),
        );
        assert_eq!(
            stale.outcome,
            crate::app::flow::PathExecutionOutcome::StaleDecisionDiscarded
        );
        assert_eq!(stale.config_version, 4);
        assert_eq!(stale.config_version_at_completion, Some(5));
        assert_eq!(stale.policy_version, 8);
        assert_eq!(stale.network_version, 12);
        assert_eq!(stale.reason, "network changed during lookup");
    }

    #[test]
    fn stale_udp_first_packet_is_replayed_with_a_bounded_retry_budget() {
        let address = SocksAddr::from_str("127.0.0.1:12345").unwrap();
        let original = UdpPacket::new(vec![1, 2, 3], address.clone(), address);
        let mut pending = None;
        let mut retries = 0;
        for expected in 1..=super::UDP_STALE_PACKET_MAX_RETRIES {
            queue_udp_packet_retry(original.clone(), &mut pending, &mut retries);
            assert_eq!(retries, expected);
            assert_eq!(pending.take().unwrap().data, original.data);
        }
        queue_udp_packet_retry(original, &mut pending, &mut retries);
        assert!(
            pending.is_none(),
            "network flapping must not cause unbounded replay"
        );
        assert_eq!(retries, super::UDP_STALE_PACKET_MAX_RETRIES);
    }

    #[test]
    fn flow_end_reason_links_transport_failure_to_network_change() {
        let reset = Err(crate::common::io::CopyBidirectionalError::Other(
            std::io::Error::from(std::io::ErrorKind::ConnectionReset),
        ));
        assert_eq!(
            classify_flow_end_reason(&reset, true),
            super::FlowEndReason::NetworkChanged
        );
        assert_eq!(
            classify_flow_end_reason(&reset, false),
            super::FlowEndReason::IoError
        );

        let idle_timeout = Err(crate::common::io::CopyBidirectionalError::Other(
            std::io::Error::from(std::io::ErrorKind::TimedOut),
        ));
        assert_eq!(
            classify_flow_end_reason(&idle_timeout, true),
            super::FlowEndReason::IdleTimeout,
            "idle timeout remains distinguishable from a concurrent path change"
        );
        assert_eq!(
            classify_flow_end_reason(
                &Ok(crate::common::io::BidirectionalCopyReport {
                    uploaded: 4,
                    downloaded: 8,
                    idle_timeout: false,
                }),
                true,
            ),
            super::FlowEndReason::Completed
        );
        assert_eq!(
            classify_flow_end_reason(
                &Ok(crate::common::io::BidirectionalCopyReport {
                    uploaded: 4,
                    downloaded: 8,
                    idle_timeout: true,
                }),
                false,
            ),
            super::FlowEndReason::IdleTimeout
        );
    }

    #[tokio::test]
    async fn smart_udp_choices_prefer_each_live_destination_then_shared() {
        let sessions = super::TimeoutUdpSessionManager::new(Arc::new(
            std::sync::atomic::AtomicU64::new(0),
        ));
        let source = "127.0.0.1:53000".parse().unwrap();
        let x = super::SocksAddr::Domain("x.example".into(), 53);
        let y = super::SocksAddr::Domain("y.example".into(), 53);
        let z = super::SocksAddr::Domain("z.example".into(), 53);
        let install = async |bound: Option<super::SocksAddr>, port: u16| {
            let mut key = super::OutboundHandleKey::test("A", source, None);
            // The physical socket key may differ from the logical name.
            key.destination = bound
                .as_ref()
                .map(|_| super::SocksAddr::Ip(([127, 0, 0, 1], port).into()));
            let (sender, receiver) = mpsc::channel(1);
            let choices = Arc::new(super::SmartFeedback::default());
            assert!(
                sessions
                    .insert(
                        key.clone(),
                        tokio::spawn(pending()),
                        sender.clone(),
                        super::OutboundUdpSessionState {
                            selector_epoch: 0,
                            smart: Some(super::SmartAssociation {
                                root: 1,
                                choices: choices.clone(),
                                bound: bound.map(Arc::new),
                            }),
                            tracker: Arc::new(super::TrackerInfo::default()),
                            generation: 0,
                        },
                    )
                    .await
            );
            (key, choices, sender, receiver)
        };
        let choice = async |target: &super::SocksAddr| {
            sessions.smart_choices(source, 1, 0, target).await.unwrap()
        };
        let (x_key, x_choice, _x_sender, x_receiver) =
            install(Some(x.clone()), 3001).await;
        let (y_key, y_choice, _y_sender, y_receiver) =
            install(Some(y.clone()), 3002).await;
        assert!(Arc::ptr_eq(&choice(&x).await, &x_choice));
        assert!(Arc::ptr_eq(&choice(&y).await, &y_choice));
        let (_, shared, _sender, _receiver) = install(None, 0).await;
        assert!(Arc::ptr_eq(&choice(&z).await, &shared));
        assert!(Arc::ptr_eq(&choice(&x).await, &x_choice));
        assert!(Arc::ptr_eq(&choice(&y).await, &y_choice));
        drop(x_receiver);
        assert!(Arc::ptr_eq(&choice(&x).await, &shared));
        assert!(sessions.map.write().await.lookup(&x_key).is_none());
        assert!(Arc::ptr_eq(&choice(&y).await, &y_choice));
        let (_, replacement, _new_sender, _new_receiver) =
            install(Some(y.clone()), 3003).await;
        drop(y_receiver);
        assert!(sessions.map.write().await.lookup(&y_key).is_none());
        assert!(Arc::ptr_eq(&choice(&y).await, &replacement));
        let mut map = sessions.map.write().await;
        // Holding an extra sender must not resurrect an expired hint.
        assert_eq!(
            map.expire_sessions(Instant::now() + UDP_SESSION_IDLE, UDP_SESSION_IDLE),
            (0, 2)
        );
        assert!(map.4.is_empty());
    }

    #[tokio::test]
    async fn smart_live_udp_choice_expires_with_socket_and_is_scoped_to_source_and_route()
     {
        let sessions = super::TimeoutUdpSessionManager::new(Arc::new(
            std::sync::atomic::AtomicU64::new(0),
        ));
        let source = "127.0.0.1:53000".parse().unwrap();
        let other = "127.0.0.1:53001".parse().unwrap();
        let (sender, _receiver) = mpsc::channel(1);
        let choices = Arc::new(super::SmartFeedback::default());
        let dest = super::SocksAddr::Domain("one.example".into(), 53);
        assert!(
            sessions
                .insert(
                    super::OutboundHandleKey::test("A", source, None),
                    tokio::spawn(pending()),
                    sender,
                    super::OutboundUdpSessionState {
                        selector_epoch: 0,
                        smart: Some(super::SmartAssociation {
                            root: 1,
                            choices: choices.clone(),
                            bound: Some(Arc::new(dest.clone()))
                        }),
                        tracker: Arc::new(super::TrackerInfo::default()),
                        generation: 0,
                    }
                )
                .await
        );
        assert!(Arc::ptr_eq(
            &sessions.smart_choices(source, 1, 0, &dest).await.unwrap(),
            &choices
        ));
        assert!(
            sessions
                .smart_choices(
                    source,
                    1,
                    0,
                    &super::SocksAddr::Domain("two.example".into(), 53)
                )
                .await
                .is_none()
        );
        assert!(sessions.smart_choices(other, 1, 0, &dest).await.is_none());
        assert!(sessions.smart_choices(source, 2, 0, &dest).await.is_none());
        assert!(sessions.smart_choices(source, 1, 1, &dest).await.is_none());
        let mut map = sessions.map.write().await;
        assert_eq!(
            map.expire_sessions(Instant::now() + UDP_SESSION_IDLE, UDP_SESSION_IDLE),
            (0, 1)
        );
        assert!(map.4.is_empty());
        drop(map);
        assert!(sessions.smart_choices(source, 1, 0, &dest).await.is_none());
    }

    #[tokio::test]
    async fn network_change_retires_udp_socket_and_rejects_stale_dial() {
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let sessions = super::TimeoutUdpSessionManager::new(generation.clone());
        let source = "127.0.0.1:53000".parse().unwrap();
        let (sender, mut receiver) = mpsc::channel(1);
        let tracker = Arc::new(super::TrackerInfo::default());
        assert!(
            sessions
                .insert(
                    super::OutboundHandleKey::test("DIRECT", source, None),
                    tokio::spawn(pending()),
                    sender,
                    super::OutboundUdpSessionState {
                        selector_epoch: 0,
                        smart: None,
                        tracker: tracker.clone(),
                        generation: 0,
                    },
                )
                .await
        );
        assert!(
            sessions
                .get_outbound_sender_mut("DIRECT", source, None)
                .await
                .is_some()
        );
        generation.store(1, std::sync::atomic::Ordering::Release);
        assert!(
            sessions
                .get_outbound_sender_mut("DIRECT", source, None)
                .await
                .is_none()
        );
        assert_eq!(
            tracker.end_reason(),
            super::FlowEndReason::NetworkChanged,
            "retiring the old UDP association records its terminal cause"
        );
        assert!(receiver.recv().await.is_none());
        let (sender, mut receiver) = mpsc::channel(1);
        let stale_tracker = Arc::new(super::TrackerInfo::default());
        assert!(
            !sessions
                .insert(
                    super::OutboundHandleKey::test("DIRECT", source, None),
                    tokio::spawn(pending()),
                    sender,
                    super::OutboundUdpSessionState {
                        selector_epoch: 0,
                        smart: None,
                        tracker: stale_tracker.clone(),
                        generation: 0,
                    },
                )
                .await
        );
        assert_eq!(
            stale_tracker.end_reason(),
            super::FlowEndReason::NetworkChanged
        );
        assert!(receiver.recv().await.is_none());
        let (sender, _receiver) = mpsc::channel(1);
        assert!(
            sessions
                .insert(
                    super::OutboundHandleKey::test("DIRECT", source, None),
                    tokio::spawn(pending()),
                    sender,
                    super::OutboundUdpSessionState {
                        selector_epoch: 0,
                        smart: None,
                        tracker: Arc::new(super::TrackerInfo::default()),
                        generation: 1,
                    },
                )
                .await
        );
        assert!(
            sessions
                .get_outbound_sender_mut("DIRECT", source, None)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn global_selector_change_retires_udp_association_and_path_cache() {
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let sessions = super::TimeoutUdpSessionManager::new(generation);
        let source = "127.0.0.1:53000".parse().unwrap();
        let destination = SocksAddr::from_str("8.8.8.8:53").unwrap();
        let decision_key = UdpFlowDecisionKey {
            inbound: Type::Socks5,
            source,
            process_name: None,
            inbound_user: None,
            original_destination: destination.clone(),
            logical_destination: destination,
            target: "8.8.8.8:53".parse().unwrap(),
            versions: crate::app::router::udp::RouteVersions {
                sockets: 0,
                ..Default::default()
            },
            rule_index: None,
            iface: None,
            network_version: 0,
            policy_generation: 0,
        };

        assert!(
            !sessions
                .observe_global_selector_selection(
                    vec![("GLOBAL".to_owned(), "PROXY-A".to_owned()),],
                    sessions.selector_epoch()
                )
                .await
                .unwrap(),
            "the initial selection must not retire sessions"
        );
        sessions
            .insert_flow_decision(decision_key.clone(), None, None)
            .await;

        let (sender, mut receiver) = mpsc::channel(1);
        let tracker = Arc::new(super::TrackerInfo::default());
        assert!(
            sessions
                .insert(
                    super::OutboundHandleKey::test("PROXY-A", source, None),
                    tokio::spawn(pending()),
                    sender,
                    super::OutboundUdpSessionState {
                        selector_epoch: 0,
                        smart: None,
                        tracker: tracker.clone(),
                        generation: 0,
                    },
                )
                .await
        );
        assert!(
            sessions
                .get_outbound_sender_mut("PROXY-A", source, None)
                .await
                .is_some()
        );
        assert!(sessions.get_flow_decision(&decision_key).await.is_some());

        assert!(
            !sessions
                .observe_global_selector_selection(
                    vec![("GLOBAL".to_owned(), "PROXY-A".to_owned()),],
                    sessions.selector_epoch()
                )
                .await
                .unwrap(),
            "an unchanged selector must keep its active association"
        );
        assert!(
            sessions
                .get_outbound_sender_mut("PROXY-A", source, None)
                .await
                .is_some()
        );

        assert!(
            sessions
                .observe_global_selector_selection(
                    vec![("GLOBAL".to_owned(), "PROXY-B".to_owned()),],
                    sessions.selector_epoch()
                )
                .await
                .unwrap()
        );
        assert_eq!(tracker.end_reason(), super::FlowEndReason::OutboundChanged);
        assert!(receiver.recv().await.is_none());
        assert!(
            sessions
                .get_outbound_sender_mut("PROXY-A", source, None)
                .await
                .is_none()
        );
        assert!(
            sessions.get_flow_decision(&decision_key).await.is_none(),
            "path decisions tied to the old outbound must be cleared"
        );

        assert_eq!(
            serde_json::to_value(super::FlowEndReason::OutboundChanged).unwrap(),
            "outboundChanged"
        );
    }

    #[test]
    fn only_global_manual_selectors_track_selection_changes() {
        use crate::proxy::OutboundType;

        assert!(should_track_global_selector(
            RunMode::Global,
            OutboundType::Selector
        ));
        assert!(!should_track_global_selector(
            RunMode::Rule,
            OutboundType::Selector
        ));
        assert!(!should_track_global_selector(
            RunMode::Global,
            OutboundType::Fallback
        ));
        assert!(!should_track_global_selector(
            RunMode::Global,
            OutboundType::LoadBalance
        ));
    }

    #[tokio::test]
    async fn udp_session_idle_expiry_records_idle_timeout() {
        let mut map = OutboundHandleMap::new();
        let source = "127.0.0.1:53000".parse().unwrap();
        let tracker = Arc::new(super::TrackerInfo::default());
        let (sender, _receiver) = mpsc::channel(1);
        map.insert(
            super::OutboundHandleKey::test("DIRECT", source, None),
            tokio::spawn(pending()),
            sender,
            tracker.clone(),
            None,
        );

        let (alive, expired) =
            map.expire_sessions(Instant::now() + UDP_SESSION_IDLE, UDP_SESSION_IDLE);

        assert_eq!((alive, expired), (0, 1));
        assert_eq!(tracker.end_reason(), super::FlowEndReason::IdleTimeout);
    }

    // Both stream and datagram dispatch use this shared selection function.
    #[tokio::test]
    async fn missing_named_outbound_does_not_look_up_direct() {
        use crate::proxy::{AnyOutboundHandler, direct};

        let direct_handler: AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));
        let mut lookups = Vec::new();
        let selected = select_outbound_for_flow("REMOVED-PROXY", |name| {
            lookups.push(name.clone());
            let direct_handler = direct_handler.clone();
            async move {
                Ok::<_, std::io::Error>(
                    (name == PROXY_DIRECT).then_some(direct_handler),
                )
            }
        })
        .await
        .unwrap();

        assert!(
            selected.is_none(),
            "missing named proxy must never silently connect DIRECT"
        );
        assert_eq!(
            lookups,
            ["REMOVED-PROXY"],
            "DIRECT must not even be queried after a missing proxy"
        );
    }

    #[tokio::test]
    async fn explicit_direct_route_is_unchanged() {
        use crate::proxy::{AnyOutboundHandler, OutboundType, direct};

        let handler: AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));
        let mut lookups = Vec::new();
        let selected = select_outbound_for_flow(PROXY_DIRECT, |name| {
            lookups.push(name.clone());
            let handler = handler.clone();
            async move {
                Ok::<_, std::io::Error>((name == PROXY_DIRECT).then_some(handler))
            }
        })
        .await
        .unwrap()
        .expect("explicit DIRECT route should still resolve");
        assert_eq!(lookups, [PROXY_DIRECT]);
        assert_eq!(selected.handler.name(), PROXY_DIRECT);
        assert!(matches!(selected.handler.proto(), OutboundType::Direct));
    }

    #[tokio::test]
    async fn outbound_lookup_failure_never_falls_back_to_direct() {
        use std::io;

        let mut lookups = Vec::new();
        let selected = select_outbound_for_flow("PROXY", |name| {
            lookups.push(name.clone());
            async move { Ok::<_, io::Error>(Some(name)) }
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(lookups, ["PROXY"]);
        assert_eq!(selected.effective_name, "PROXY");

        let mut lookups = Vec::new();
        let failure = select_outbound_for_flow("BROKEN", |name| {
            lookups.push(name);
            async { Err::<Option<String>, _>(io::Error::other("pool reset failed")) }
        })
        .await;
        assert!(failure.is_err());
        assert_eq!(lookups, ["BROKEN"]);

        let missing = select_outbound_for_flow("UNKNOWN", |_name| async {
            Ok::<_, io::Error>(None::<String>)
        })
        .await
        .unwrap();
        assert!(missing.is_none());
    }

    async fn test_dispatcher(
        temp: &tempfile::TempDir,
        resolver: ThreadSafeDNSResolver,
        handler: AnyOutboundHandler,
        snapshot: crate::app::network::NetworkSnapshot,
    ) -> (Dispatcher, crate::proxy::utils::SharedNetworkStatus) {
        use crate::app::{network::NetworkStatus, profile::ThreadSafeCacheFile};
        use std::collections::HashMap;
        use tokio::sync::RwLock;

        let status = Arc::new(RwLock::new(NetworkStatus::default()));
        {
            let mut status = status.write().await;
            status.set_automatic_supported_for_test(true);
            status.observed(&snapshot);
        }
        let network_path_source = NetworkPathSource::default();
        network_path_source.attach(status.clone()).await;
        let registry: OutboundHandlerRegistry =
            Arc::new(RwLock::new(HashMap::new()));
        let name = handler.name().to_owned();
        let manager = OutboundManager::new_with_network_path_source(
            vec![handler],
            Vec::new(),
            HashMap::new(),
            vec![name.clone()],
            resolver.clone(),
            ThreadSafeCacheFile::new(
                temp.path().join("cache.db").to_str().unwrap(),
                false,
            ),
            crate::app::outbound::manager::OutboundContext {
                cwd: temp.path().to_string_lossy().to_string(),
                #[cfg(feature = "plugin")]
                plugins: Default::default(),
            },
            None,
            registry,
            network_path_source,
            false,
            false,
        )
        .await
        .expect("failed to construct outbound manager");
        let rule = RuleType::try_from(format!("MATCH,{name}"))
            .expect("failed to parse test route");
        let router = Arc::new(
            Router::new(
                vec![rule],
                HashMap::new(),
                resolver.clone(),
                None,
                None,
                None,
                temp.path().to_string_lossy().to_string(),
            )
            .await
            .expect("failed to construct test router"),
        );
        let dispatcher = Dispatcher::new(
            Arc::new(manager),
            router,
            resolver,
            RunMode::Rule,
            crate::app::dispatcher::StatisticsManager::new(),
            None,
            false,
        );
        dispatcher.attach_network_status(status.clone());
        (dispatcher, status)
    }

    const FAILED_DIAL_PORT: u16 = 10001;
    const OVERSIZED_REPLY_PORT: u16 = 10002;

    #[derive(Debug)]
    struct TunnelEchoHandler {
        failures: mpsc::UnboundedSender<u16>,
    }

    impl DialWithConnector for TunnelEchoHandler {}

    #[async_trait::async_trait]
    impl OutboundHandler for TunnelEchoHandler {
        fn name(&self) -> &str {
            PROXY_DIRECT
        }

        fn proto(&self) -> OutboundType {
            OutboundType::Direct
        }

        async fn support_udp(&self) -> bool {
            true
        }

        async fn connect_stream(
            &self,
            _sess: &Session,
            _resolver: ThreadSafeDNSResolver,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedStream> {
            unreachable!("UDP only")
        }

        async fn connect_datagram(
            &self,
            _sess: &Session,
            _resolver: ThreadSafeDNSResolver,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedDatagram> {
            unreachable!("the tunnel requires an explicit path")
        }

        async fn connect_datagram_with_path_selection(
            &self,
            sess: &Session,
            _resolver: ThreadSafeDNSResolver,
            selection: &crate::app::flow::DirectPathSelection,
        ) -> std::io::Result<crate::app::dispatcher::BoxedChainedDatagram> {
            use crate::app::dispatcher::ChainedDatagramWrapper;
            use crate::proxy::datagram::ChannelDatagram;

            assert!(selection.required);
            if sess.source.port() == FAILED_DIAL_PORT {
                self.failures.send(sess.source.port()).unwrap();
                return Err(std::io::ErrorKind::AddrNotAvailable.into());
            }
            let (tx, rx) = mpsc::channel(4);
            Ok(Box::new(ChainedDatagramWrapper::new(ChannelDatagram::new(
                tx, rx,
            ))))
        }
    }

    async fn check_tunnel_udp_client_isolation(failed_client: u16) {
        use crate::{
            app::{
                flow::{AddressFamily, InterfaceId, InterfaceKind},
                net::OutboundInterface,
                network::{
                    BindingStatus, DefaultRouteEvidence, NetworkSnapshot,
                    PathCandidateObservation,
                },
            },
            proxy::{
                datagram::ChannelDatagram, utils::test_utils::noop::NoopResolver,
            },
        };

        let iface = OutboundInterface {
            name: "fake-en0".into(),
            index: 17,
            addr_v4: Some("192.0.2.77".parse().unwrap()),
            netmask_v4: None,
            broadcast_v4: None,
            addr_v6: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        };
        let snapshot = NetworkSnapshot {
            path_candidates: vec![PathCandidateObservation {
                interface: InterfaceId {
                    name: iface.name.clone(),
                    index: iface.index,
                },
                interface_kind: InterfaceKind::Ethernet,
                family: AddressFamily::Ipv4,
                source_address: iface.addr_v4.unwrap().into(),
                scope_id: None,
                gateway: Some("192.0.2.1".parse().unwrap()),
                default_route: DefaultRouteEvidence::PrimaryDefaultRoute,
                binding: BindingStatus::Verified,
                binding_error: None,
            }],
            ..Default::default()
        };
        let temp = tempfile::tempdir().unwrap();
        let (failures, mut failed) = mpsc::unbounded_channel();
        let (dispatcher, _status) = test_dispatcher(
            &temp,
            Arc::new(NoopResolver),
            Arc::new(TunnelEchoHandler {
                failures: failures.clone(),
            }),
            snapshot,
        )
        .await;
        let session = Session {
            network: Network::Udp,
            typ: Type::Tunnel,
            iface: Some(iface),
            ..Default::default()
        };
        let (requests, incoming) = mpsc::channel(4);
        let (outgoing, mut replies) = mpsc::channel(4);
        let inbound = ChannelDatagram::with_codec(
            outgoing,
            incoming,
            move |packet| {
                if packet.dst_addr.port() == OVERSIZED_REPLY_PORT {
                    failures.send(packet.dst_addr.port()).unwrap();
                    #[cfg(unix)]
                    let err = std::io::Error::from_raw_os_error(libc::EMSGSIZE);
                    #[cfg(windows)]
                    let err = std::io::Error::from_raw_os_error(10040); // WSAEMSGSIZE
                    #[cfg(not(any(unix, windows)))]
                    let err = std::io::Error::other("oversized UDP reply");
                    return Err(err);
                }
                Ok(packet)
            },
            Some,
        );
        let mut close = dispatcher
            .dispatch_datagram(session, Box::new(inbound))
            .await;
        let request = |port: u16| {
            UdpPacket::new(
                port.to_be_bytes().to_vec(),
                SocketAddr::from(([127, 0, 0, 1], port)).into(),
                SocketAddr::from(([192, 0, 2, 11], 8000)).into(),
            )
        };

        tokio::time::timeout(Duration::from_secs(3), async {
            requests.send(request(failed_client)).await.unwrap();
            assert_eq!(failed.recv().await, Some(failed_client));

            let healthy = request(10003);
            requests
                .send(healthy.clone())
                .await
                .expect("tunnel still receiving");
            let reply = replies.recv().await.expect("tunnel still sending");
            assert_eq!(reply.dst_addr, healthy.src_addr);
            assert_eq!(reply.data, healthy.data);

            // A permanently closed reply sink must still end dispatch.
            drop(replies);
            requests.send(healthy).await.unwrap();
            close.closed().await;
        })
        .await
        .expect("tunnel stopped responding or failed to shut down");
    }

    #[tokio::test]
    async fn tunnel_udp_survives_required_path_dial_error() {
        check_tunnel_udp_client_isolation(FAILED_DIAL_PORT).await;
    }

    #[tokio::test]
    async fn tunnel_udp_survives_oversized_reply() {
        check_tunnel_udp_client_isolation(OVERSIZED_REPLY_PORT).await;
    }

    #[tokio::test]
    async fn outbound_pool_reset_failure_is_recorded_for_tcp_and_udp() {
        use crate::proxy::utils::test_utils::noop::NoopResolver;
        use tokio::io::AsyncReadExt;

        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let temp = tempfile::tempdir().unwrap();
        let (dispatcher, status) = test_dispatcher(
            &temp,
            resolver,
            Arc::new(PoolResetFailureHandler),
            Default::default(),
        )
        .await;

        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let session = Session {
            source: "127.0.0.1:12345".parse().unwrap(),
            destination: SocksAddr::from(target_addr),
            ..Session::default()
        };
        let (mut client, server) = tokio::io::duplex(64);
        tokio::time::timeout(
            Duration::from_secs(3),
            dispatcher.dispatch_stream(session, Box::new(server)),
        )
        .await
        .expect("dispatcher did not finish the failed outbound flow");
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err(),
            "failed pool reset must not fall back to a DIRECT connection"
        );

        let mut udp_target = None;
        for _ in 0..16 {
            let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            if target.local_addr().unwrap().port() != target_addr.port() {
                udp_target = Some(target);
                break;
            }
        }
        let udp_target = udp_target
            .expect("could not reserve a UDP port distinct from the TCP target");
        let udp_destination = SocksAddr::from(udp_target.local_addr().unwrap());
        let udp_source =
            SocksAddr::from("127.0.0.1:12346".parse::<SocketAddr>().unwrap());
        let udp_session = Session {
            network: Network::Udp,
            typ: Type::Socks5,
            source: "127.0.0.1:12346".parse().unwrap(),
            destination: udp_destination.clone(),
            ..Session::default()
        };
        let inbound = OnePacketInboundDatagram {
            packets: [UdpPacket::new(
                b"pool failure".to_vec(),
                udp_source,
                udp_destination.clone(),
            )]
            .into_iter()
            .collect(),
        };
        let close_udp = dispatcher
            .dispatch_datagram(udp_session, Box::new(inbound))
            .await;
        let decisions = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let decisions = status.write().await.path_decisions_snapshot();
                let has_tcp = decisions.iter().any(|decision| {
                    decision.destination.as_deref()
                        == Some(target_addr.to_string().as_str())
                });
                let has_udp = decisions.iter().any(|decision| {
                    decision.destination.as_deref()
                        == Some(udp_destination.to_string().as_str())
                });
                if has_tcp && has_udp {
                    break decisions;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("TCP and UDP pool failures were not both recorded");
        let tcp_decision = decisions
            .iter()
            .find(|decision| {
                decision.destination.as_deref()
                    == Some(target_addr.to_string().as_str())
            })
            .unwrap();
        let udp_decision = decisions
            .iter()
            .find(|decision| {
                decision.destination.as_deref()
                    == Some(udp_destination.to_string().as_str())
            })
            .unwrap();
        let _ = close_udp.send(0);

        let mut received = [0u8; 32];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                udp_target.recv_from(&mut received),
            )
            .await
            .is_err(),
            "failed pool reset must not forward a UDP packet through DIRECT"
        );

        for decision in [tcp_decision, udp_decision] {
            assert_eq!(
                decision.outcome,
                crate::app::flow::PathExecutionOutcome::PathPlanningFailed
            );
            assert_eq!(decision.route.outbound, "pool-failure");
            assert_eq!(decision.route.rule.as_deref(), Some("Match"));
            assert_eq!(
                decision.failure_kind.as_deref(),
                Some("outboundPoolNotReady")
            );
            assert!(decision.reason.contains("injected pool reset failure"));
            assert!(decision.candidate_paths.is_empty());
            assert!(decision.selected_path.is_none());
        }
        assert_eq!(
            tcp_decision.destination.as_deref(),
            Some(target_addr.to_string().as_str())
        );
        assert_eq!(
            udp_decision.destination.as_deref(),
            Some(udp_destination.to_string().as_str())
        );
    }

    #[tokio::test]
    async fn missing_fake_ip_mapping_is_recorded_for_tcp_and_udp() {
        use tokio::io::AsyncReadExt;

        let fake_ip: IpAddr = "198.18.0.10".parse().unwrap();
        let mut resolver = MockClashResolver::new();
        resolver.expect_ipv6().return_const(false);
        resolver
            .expect_fake_ip_enabled()
            .times(2)
            .return_const(true);
        resolver
            .expect_is_fake_ip()
            .times(2)
            .returning(move |ip| ip == fake_ip);
        resolver
            .expect_reverse_lookup()
            .times(2)
            .returning(|_| None);
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);

        let temp = tempfile::tempdir().unwrap();
        let (dispatcher, status) = test_dispatcher(
            &temp,
            resolver,
            Arc::new(PoolResetFailureHandler),
            Default::default(),
        )
        .await;
        let expected_versions = dispatcher.explain_versions().await;

        let tcp_destination = SocksAddr::from(SocketAddr::new(fake_ip, 443));
        let tcp_session = Session {
            source: "127.0.0.1:12345".parse().unwrap(),
            destination: tcp_destination.clone(),
            ..Session::default()
        };
        let (mut client, server) = tokio::io::duplex(64);
        tokio::time::timeout(
            Duration::from_secs(3),
            dispatcher.dispatch_stream(tcp_session, Box::new(server)),
        )
        .await
        .expect("dispatcher did not finish the missing fake-IP flow");
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);

        let udp_destination = SocksAddr::from(SocketAddr::new(fake_ip, 5353));
        let udp_source =
            SocksAddr::from("127.0.0.1:12346".parse::<SocketAddr>().unwrap());
        let udp_session = Session {
            network: Network::Udp,
            typ: Type::Socks5,
            source: "127.0.0.1:12346".parse().unwrap(),
            destination: udp_destination.clone(),
            ..Session::default()
        };
        let inbound = OnePacketInboundDatagram {
            packets: [UdpPacket::new(
                b"missing fake-IP mapping".to_vec(),
                udp_source,
                udp_destination.clone(),
            )]
            .into_iter()
            .collect(),
        };
        let close_udp = dispatcher
            .dispatch_datagram(udp_session, Box::new(inbound))
            .await;

        let decisions = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let decisions = status.write().await.path_decisions_snapshot();
                let has_tcp = decisions.iter().any(|decision| {
                    decision.destination.as_deref()
                        == Some(tcp_destination.to_string().as_str())
                });
                let has_udp = decisions.iter().any(|decision| {
                    decision.destination.as_deref()
                        == Some(udp_destination.to_string().as_str())
                });
                if has_tcp && has_udp {
                    break decisions;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("TCP and UDP fake-IP failures were not both recorded");
        let _ = close_udp.send(0);

        for destination in [tcp_destination, udp_destination] {
            let decision = decisions
                .iter()
                .find(|decision| {
                    decision.destination.as_deref()
                        == Some(destination.to_string().as_str())
                })
                .expect("missing fake-IP mapping decision");
            assert_eq!(
                decision.outcome,
                crate::app::flow::PathExecutionOutcome::PathPlanningFailed
            );
            assert_eq!(decision.route.outbound, ROUTE_NOT_EVALUATED);
            assert!(decision.route.rule.is_none());
            assert_eq!(
                decision.failure_kind.as_deref(),
                Some("fakeIpMappingMissing")
            );
            assert!(decision.reason.contains("route selection was skipped"));
            assert_eq!(decision.config_version, expected_versions.0);
            assert_eq!(decision.config_version_at_completion, None);
            assert_eq!(decision.policy_version, expected_versions.1);
            assert_eq!(decision.network_version, expected_versions.2);
            assert_eq!(decision.operation_id, expected_versions.3);
            assert_eq!(
                decision.destination.as_deref(),
                Some(destination.to_string().as_str())
            );
            assert!(decision.candidate_paths.is_empty());
            assert!(decision.selected_path.is_none());
        }
    }

    #[test]
    fn direct_outbound_uses_direct_resolver_when_configured() {
        let direct: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let expected = direct.clone();

        let mut primary = MockClashResolver::new();
        primary
            .expect_direct_resolver()
            .once()
            .returning(move || Some(expected.clone()));
        let primary: ThreadSafeDNSResolver = Arc::new(primary);

        let selected = Dispatcher::resolver_for_outbound(&primary, PROXY_DIRECT);
        assert!(Arc::ptr_eq(&selected, &direct));
    }

    #[test]
    fn non_direct_outbound_keeps_primary_resolver() {
        let primary: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let selected = Dispatcher::resolver_for_outbound(&primary, "PROXY");
        assert!(Arc::ptr_eq(&selected, &primary));
    }

    #[tokio::test]
    async fn proxy_remote_domain_mode_never_invokes_local_resolver() {
        // An unexpected DNS lookup is a mock panic. Both transports use this
        // helper after the selected outbound has been determined.
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        for (host, port) in [("proxied.example", 443), ("udp-proxy.example", 53)] {
            let destination = SocksAddr::Domain(host.to_owned(), port);
            let mut sess = Session {
                destination: destination.clone(),
                ..Default::default()
            };
            Dispatcher::maybe_resolve_proxy_destination_locally(
                &resolver, false, "PROXY", &mut sess,
            )
            .await;
            assert_eq!(sess.destination, destination);
            assert_eq!(sess.resolved_ip, None);
        }
    }

    #[tokio::test]
    async fn proxy_local_resolution_replaces_connect_destination() {
        let real_ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().once().return_const(false);
        resolver.expect_direct_resolver().once().return_const(None);
        resolver
            .expect_resolve()
            .withf(|host, enhanced| host == "www.google.com" && !enhanced)
            .once()
            .returning(move |_, _| Ok(Some(real_ip)));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);

        let mut sess = Session {
            destination: SocksAddr::Domain("www.google.com".to_owned(), 443),
            ..Default::default()
        };

        Dispatcher::maybe_resolve_proxy_destination_locally(
            &resolver, true, "PROXY", &mut sess,
        )
        .await;

        assert_eq!(sess.resolved_ip, Some(real_ip));
        assert_eq!(
            sess.destination,
            SocksAddr::Ip(SocketAddr::new(real_ip, 443))
        );
    }

    #[tokio::test]
    async fn proxy_local_resolution_prefers_direct_resolver() {
        let real_ip: IpAddr = "203.0.113.9".parse().unwrap();

        let mut direct = MockClashResolver::new();
        direct
            .expect_resolve()
            .withf(|host, enhanced| host == "www.google.com" && !enhanced)
            .once()
            .returning(move |_, _| Ok(Some(real_ip)));
        let direct: ThreadSafeDNSResolver = Arc::new(direct);
        let expected = direct.clone();

        let mut primary = MockClashResolver::new();
        primary.expect_fake_ip_enabled().once().return_const(false);
        primary
            .expect_direct_resolver()
            .once()
            .returning(move || Some(expected.clone()));
        let primary: ThreadSafeDNSResolver = Arc::new(primary);

        let mut sess = Session {
            destination: SocksAddr::Domain("www.google.com".to_owned(), 443),
            ..Default::default()
        };

        Dispatcher::maybe_resolve_proxy_destination_locally(
            &primary, true, "PROXY", &mut sess,
        )
        .await;

        assert_eq!(sess.resolved_ip, Some(real_ip));
        assert_eq!(
            sess.destination,
            SocksAddr::Ip(SocketAddr::new(real_ip, 443))
        );
    }

    #[tokio::test]
    async fn direct_outbound_keeps_domain_when_proxy_local_resolution_is_enabled() {
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let original = SocksAddr::Domain("www.example.com".to_owned(), 443);
        let mut sess = Session {
            destination: original.clone(),
            ..Default::default()
        };

        Dispatcher::maybe_resolve_proxy_destination_locally(
            &resolver,
            true,
            PROXY_DIRECT,
            &mut sess,
        )
        .await;

        assert_eq!(sess.destination, original);
        assert_eq!(sess.resolved_ip, None);
    }

    #[tokio::test]
    async fn proxy_local_resolution_replaces_existing_fake_resolved_ip() {
        let fake_ip: IpAddr = "198.19.0.10".parse().unwrap();
        let real_ip: IpAddr = "203.0.113.8".parse().unwrap();
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_fake_ip_enabled()
            .times(2)
            .return_const(true);
        resolver.expect_direct_resolver().once().return_const(None);
        resolver
            .expect_is_fake_ip()
            .times(2)
            .returning(move |ip| ip == fake_ip);
        resolver
            .expect_resolve()
            .withf(|host, enhanced| host == "www.google.com" && !enhanced)
            .once()
            .returning(move |_, _| Ok(Some(real_ip)));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);

        let mut sess = Session {
            destination: SocksAddr::Domain("www.google.com".to_owned(), 443),
            resolved_ip: Some(fake_ip),
            ..Default::default()
        };

        Dispatcher::maybe_resolve_proxy_destination_locally(
            &resolver, true, "PROXY", &mut sess,
        )
        .await;

        assert_eq!(sess.resolved_ip, Some(real_ip));
        assert_eq!(
            sess.destination,
            SocksAddr::Ip(SocketAddr::new(real_ip, 443))
        );
    }

    #[tokio::test]
    async fn outbound_handle_map_reuses_session_by_source_for_full_cone_nat() {
        let mut map = OutboundHandleMap::new();
        let src_addr = SocketAddr::from_str("127.0.0.1:53000").unwrap();
        let dest_a = SocksAddr::from_str("8.8.8.8:53").unwrap();
        let dest_b = SocksAddr::from_str("1.1.1.1:53").unwrap();

        let (sender_a, mut receiver_a) = mpsc::channel(1);
        let (sender_b, mut receiver_b) = mpsc::channel(1);

        map.insert(
            super::OutboundHandleKey::test("DIRECT", src_addr, None),
            tokio::spawn(pending()),
            sender_a,
            Arc::new(super::TrackerInfo::default()),
            None,
        );
        map.insert(
            super::OutboundHandleKey::test("DIRECT", src_addr, None),
            tokio::spawn(pending()),
            sender_b,
            Arc::new(super::TrackerInfo::default()),
            None,
        );

        let handle_a = map
            .lookup(&super::OutboundHandleKey::test("DIRECT", src_addr, None))
            .expect("session should exist");
        let handle_b = map
            .lookup(&super::OutboundHandleKey::test("DIRECT", src_addr, None))
            .expect("session should still exist");

        assert!(receiver_a.try_recv().is_err());

        handle_a
            .sender
            .send(OutboundDatagramPacket {
                packet: Default::default(),
                destination: dest_a,
                health_proof: None,
            })
            .await
            .unwrap();
        assert!(receiver_b.recv().await.is_some());

        handle_b
            .sender
            .send(OutboundDatagramPacket {
                packet: Default::default(),
                destination: dest_b,
                health_proof: None,
            })
            .await
            .unwrap();
        assert!(receiver_b.recv().await.is_some());
    }

    #[tokio::test]
    async fn outbound_handle_map_separates_sockets_by_selected_path() {
        let mut map = OutboundHandleMap::new();
        let src_addr = SocketAddr::from_str("127.0.0.1:53000").unwrap();
        let path_a = crate::app::flow::NetworkPathId {
            interface: crate::app::flow::InterfaceId {
                name: "en0".to_string(),
                index: 4,
            },
            family: crate::app::flow::AddressFamily::Ipv4,
            source_address: Some("192.0.2.2".parse().unwrap()),
            network_generation: 0,
        };
        let path_b = crate::app::flow::NetworkPathId {
            interface: crate::app::flow::InterfaceId {
                name: "en1".to_string(),
                index: 5,
            },
            family: crate::app::flow::AddressFamily::Ipv4,
            source_address: Some("198.51.100.2".parse().unwrap()),
            network_generation: 1,
        };
        let (sender_a, mut receiver_a) = mpsc::channel(1);
        let (sender_b, mut receiver_b) = mpsc::channel(1);
        map.insert(
            super::OutboundHandleKey::test("DIRECT", src_addr, Some(path_a.clone())),
            tokio::spawn(pending()),
            sender_a,
            Arc::new(super::TrackerInfo {
                network_paths: vec![path_a.clone()],
                ..Default::default()
            }),
            None,
        );
        map.insert(
            super::OutboundHandleKey::test("DIRECT", src_addr, Some(path_b.clone())),
            tokio::spawn(pending()),
            sender_b,
            Arc::new(super::TrackerInfo {
                network_paths: vec![path_b.clone()],
                ..Default::default()
            }),
            None,
        );

        assert_eq!(
            map.lookup(&super::OutboundHandleKey::test(
                "DIRECT",
                src_addr,
                Some(path_a.clone())
            ))
            .unwrap()
            .observed_path,
            Some(path_a.clone()),
        );
        assert_eq!(
            map.lookup(&super::OutboundHandleKey::test(
                "DIRECT",
                src_addr,
                Some(path_b.clone())
            ))
            .unwrap()
            .observed_path,
            Some(path_b.clone()),
        );
        map.lookup(&super::OutboundHandleKey::test(
            "DIRECT",
            src_addr,
            Some(path_a),
        ))
        .unwrap()
        .sender
        .send(super::OutboundDatagramPacket {
            packet: Default::default(),
            destination: SocksAddr::from_str("8.8.8.8:53").unwrap(),
            health_proof: None,
        })
        .await
        .unwrap();
        map.lookup(&super::OutboundHandleKey::test(
            "DIRECT",
            src_addr,
            Some(path_b),
        ))
        .unwrap()
        .sender
        .send(super::OutboundDatagramPacket {
            packet: Default::default(),
            destination: SocksAddr::from_str("1.1.1.1:53").unwrap(),
            health_proof: None,
        })
        .await
        .unwrap();

        assert!(receiver_a.recv().await.is_some());
        assert!(receiver_b.recv().await.is_some());
    }

    #[tokio::test]
    async fn planned_udp_path_is_not_treated_as_observed_socket_path() {
        use crate::app::flow::{AddressFamily, InterfaceId, NetworkPathId};

        let planned = NetworkPathId {
            interface: InterfaceId {
                name: "en0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("192.0.2.5".parse().unwrap()),
            network_generation: 9,
        };
        let observed = NetworkPathId {
            interface: InterfaceId {
                name: "en1".to_owned(),
                index: 5,
            },
            family: planned.family,
            source_address: planned.source_address,
            network_generation: planned.network_generation,
        };
        assert_eq!(confirmed_udp_path(Some(&planned), None), None);
        assert_eq!(confirmed_udp_path(Some(&planned), Some(&observed)), None);
        assert_eq!(
            confirmed_udp_path(Some(&planned), Some(&planned)),
            Some(planned.clone())
        );

        let mut cache = OutboundHandleMap::new();
        let source: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let (sender, _receiver) = mpsc::channel(1);
        cache.insert(
            super::OutboundHandleKey::test("DIRECT", source, Some(planned.clone())),
            tokio::spawn(pending()),
            sender,
            Arc::new(super::TrackerInfo::default()),
            None,
        );
        assert!(
            cache
                .lookup(&super::OutboundHandleKey::test(
                    "DIRECT",
                    source,
                    Some(planned.clone())
                ))
                .is_some()
        );
        assert_eq!(
            cache
                .lookup(&super::OutboundHandleKey::test(
                    "DIRECT",
                    source,
                    Some(planned)
                ))
                .unwrap()
                .observed_path,
            None
        );

        let (proxy_sender, _proxy_receiver) = mpsc::channel(1);
        cache.insert(
            super::OutboundHandleKey::test("proxy-outbound", source, None),
            tokio::spawn(pending()),
            proxy_sender,
            Arc::new(super::TrackerInfo {
                network_paths: vec![observed.clone()],
                ..Default::default()
            }),
            None,
        );
        assert_eq!(
            cache
                .lookup(&super::OutboundHandleKey::test(
                    "proxy-outbound",
                    source,
                    None
                ))
                .unwrap()
                .observed_path,
            Some(observed),
            "proxy associations may scope health to the connector-observed socket path"
        );
    }

    #[test]
    fn udp_path_cache_tracks_mode_rule_interface_and_real_endpoint() {
        use crate::app::{net::OutboundInterface, router::udp::RouteVersions};
        let mut logical = Session {
            typ: Type::Socks5,
            source: "127.0.0.1:53000".parse().unwrap(),
            destination: SocksAddr::Domain("local.test".into(), 53),
            network: Network::Udp,
            ..Default::default()
        };
        let orig = SocksAddr::from_str("198.18.0.8:53").unwrap();
        let target: SocketAddr = "192.0.2.10:53".parse().unwrap();
        let mut mode = RuntimeModeState {
            effective: RunMode::Direct,
            override_mode: None,
            revision: 0,
        };
        let key = |session: &Session, dest, revision, rule| {
            UdpFlowDecisionKey::direct(
                session,
                &orig,
                dest,
                RouteVersions {
                    mode: revision,
                    sockets: 7,
                    decision: (2, 3, 7, 0),
                },
                rule,
                (7, 3),
            )
        };
        let mut map = OutboundHandleMap::new();
        let direct = key(&logical, target, mode.revision, None);
        map.insert_flow_decision(direct.clone(), None, None);
        assert!(map.get_flow_decision(&direct).is_some());
        mode.apply_override(RunMode::Rule);
        assert!(
            map.get_flow_decision(&key(&logical, target, mode.revision, None))
                .is_none()
        );
        mode.clear_override(RunMode::Direct);
        assert!(
            map.get_flow_decision(&key(&logical, target, mode.revision, None))
                .is_none()
        );

        mode.apply_override(RunMode::Rule);
        logical.iface = Some(OutboundInterface {
            name: "uplink-b".to_string(),
            index: 7,
            addr_v4: None,
            addr_v6: None,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        });
        let bound = key(&logical, target, mode.revision, Some(2));
        assert!(map.get_flow_decision(&bound).is_none());
        map.insert_flow_decision(bound.clone(), None, None);
        assert!(
            map.get_flow_decision(&key(&logical, target, mode.revision, Some(2)))
                .is_some()
        );
        // A refreshed provider can select another rule with the same target.
        assert!(
            map.get_flow_decision(&key(&logical, target, mode.revision, Some(3)))
                .is_none()
        );
        // The original and logical names stay the same when DNS answers change.
        for next in ["192.0.2.11:53", "127.0.0.1:53", "[::1]:53"] {
            let changed =
                key(&logical, next.parse().unwrap(), mode.revision, Some(2));
            assert!(map.get_flow_decision(&changed).is_none());
        }
        logical.iface.as_mut().unwrap().index = 8;
        assert!(
            map.get_flow_decision(&key(&logical, target, mode.revision, Some(2)))
                .is_none()
        );
        logical.iface.as_mut().unwrap().index = 7;
        logical.iface.as_mut().unwrap().name = "uplink-c".to_owned();
        assert!(
            map.get_flow_decision(&key(&logical, target, mode.revision, Some(2)))
                .is_none()
        );
        logical.iface = None;
        assert!(
            map.get_flow_decision(&key(&logical, target, mode.revision, Some(2)))
                .is_none()
        );
        assert!(map.get_flow_decision(&bound).is_some());
    }

    #[test]
    fn udp_flow_decision_cache_is_scoped_to_target_and_inbound_user() {
        let mut map = OutboundHandleMap::new();
        let source = SocketAddr::from_str("127.0.0.1:53000").unwrap();
        let destination = SocksAddr::from_str("8.8.8.8:53").unwrap();
        let base = UdpFlowDecisionKey {
            inbound: Type::Socks5,
            source,
            process_name: Some("resolver".to_string()),
            inbound_user: Some("alice".to_string()),
            original_destination: destination.clone(),
            logical_destination: destination,
            target: "8.8.8.8:53".parse().unwrap(),
            versions: crate::app::router::udp::RouteVersions {
                sockets: 2,
                ..Default::default()
            },
            rule_index: None,
            iface: None,
            network_version: 7,
            policy_generation: 0,
        };
        let mut other_user = base.clone();
        other_user.inbound_user = Some("bob".to_string());
        let mut other_target = base.clone();
        other_target.original_destination =
            SocksAddr::from_str("1.1.1.1:53").unwrap();
        let mut other_family = base.clone();
        other_family.target = "[2001:db8::1]:53".parse().unwrap();

        map.insert_flow_decision(base.clone(), None, None);
        let rejected_path = crate::app::flow::NetworkPathId {
            interface: crate::app::flow::InterfaceId {
                name: "en0".to_owned(),
                index: 4,
            },
            family: crate::app::flow::AddressFamily::Ipv4,
            source_address: Some("192.0.2.10".parse().unwrap()),
            network_generation: 7,
        };
        let failure = DirectPathPlanningError {
            kind: std::io::ErrorKind::PermissionDenied,
            message: "required path is unavailable".to_owned(),
            policy_generation: 3,
            network_generation: 7,
            candidate_paths: vec![rejected_path.clone()],
            rejected: vec![crate::app::flow::CandidateRejection {
                path: rejected_path,
                reason:
                    crate::app::flow::PathRejectionReason::RequiredIntentMismatch,
                intent_index: Some(0),
            }],
        };
        map.insert_flow_decision(other_user.clone(), None, Some(failure.clone()));
        map.insert_flow_decision(other_target.clone(), None, None);
        map.insert_flow_decision(other_family.clone(), None, None);

        assert_eq!(map.2.len(), 4);
        assert!(map.get_flow_decision(&base).unwrap().failure.is_none());
        assert_eq!(
            map.get_flow_decision(&other_user).unwrap().failure,
            Some(failure),
            "cache hits must retain the Explain metadata and error kind"
        );
        assert!(map.get_flow_decision(&other_target).is_some());
        assert!(map.get_flow_decision(&other_family).is_some());

        map.expire_flow_decisions(
            Instant::now() + super::UDP_SESSION_IDLE,
            super::UDP_SESSION_IDLE,
        );
        assert!(map.2.is_empty());
    }

    #[tokio::test]
    async fn udp_flow_decision_cache_invalidates_after_policy_change() {
        use crate::app::{
            flow::{AddressFamily, InterfaceKind, PathPriority},
            network::{NetworkSnapshot, NetworkStatus},
        };

        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        status.observed(&NetworkSnapshot::default());
        let status = Arc::new(tokio::sync::RwLock::new(status));
        let (network_version, policy_generation) =
            udp_path_cache_versions(Some(&status), 7).await;
        let source = SocketAddr::from_str("127.0.0.1:53000").unwrap();
        let destination = SocksAddr::from_str("198.51.100.3:53").unwrap();
        let mut cache = OutboundHandleMap::new();
        let base = UdpFlowDecisionKey {
            inbound: Type::Socks5,
            source,
            process_name: None,
            inbound_user: None,
            original_destination: destination.clone(),
            logical_destination: destination,
            target: "198.51.100.3:53".parse().unwrap(),
            versions: crate::app::router::udp::RouteVersions {
                sockets: 7,
                ..Default::default()
            },
            rule_index: None,
            iface: None,
            network_version,
            policy_generation,
        };
        cache.insert_flow_decision(base.clone(), None, None);
        assert!(cache.get_flow_decision(&base).is_some());

        let expected_policy_version = status
            .write()
            .await
            .set_path_priority(
                vec![PathPriority {
                    interface: InterfaceKind::Ethernet,
                    family: AddressFamily::Ipv4,
                }],
                None,
            )
            .unwrap()
            .policy_version;
        let (new_network_version, new_policy_generation) =
            udp_path_cache_versions(Some(&status), 7).await;
        assert_eq!(new_network_version, network_version);
        assert_eq!(new_policy_generation, expected_policy_version);
        assert_ne!(new_policy_generation, policy_generation);
        let next = UdpFlowDecisionKey {
            policy_generation: new_policy_generation,
            ..base.clone()
        };
        assert!(cache.get_flow_decision(&next).is_none());
        assert!(cache.get_flow_decision(&base).is_some());

        let selected = crate::app::flow::DirectPathSelection {
            network_generation: network_version,
            policy_generation,
            ..Default::default()
        };
        assert!(!udp_path_selection_is_current(Some(&status), &selected).await);
        use crate::app::flow::PathExecutionOutcome;
        assert_eq!(
            super::discarded_udp_path(network_version, new_network_version, false),
            PathExecutionOutcome::StaleDecisionDiscarded
        );
        assert_eq!(
            super::discarded_udp_path(network_version, new_network_version, true),
            PathExecutionOutcome::StaleNetworkDiscarded
        );
        let updated = crate::app::flow::DirectPathSelection {
            policy_generation: new_policy_generation,
            ..selected.clone()
        };
        assert!(udp_path_selection_is_current(Some(&status), &updated).await);
        let wrong_network = crate::app::flow::DirectPathSelection {
            network_generation: network_version + 1,
            ..updated
        };
        assert!(!udp_path_selection_is_current(Some(&status), &wrong_network).await);
        assert_eq!(
            super::discarded_udp_path(
                wrong_network.network_generation,
                new_network_version,
                false
            ),
            PathExecutionOutcome::StaleNetworkDiscarded
        );
    }

    #[test]
    fn direct_udp_domain_path_prefers_ipv4_and_uses_ipv6_when_needed() {
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::10".parse().unwrap();
        assert_eq!(preferred_udp_path_address(&[v6, v4]), Some(v4));
        assert_eq!(preferred_udp_path_address(&[v6]), Some(v6));
        assert_eq!(preferred_udp_path_address(&[]), None);
    }

    #[test]
    fn direct_udp_health_destination_uses_the_resolved_socket_target() {
        let logical_domain = SocksAddr::Domain("example.test".to_owned(), 443);
        let resolved_endpoint = SocksAddr::from_str("192.0.2.10:443").unwrap();

        assert_eq!(
            direct_udp_health_destination(&resolved_endpoint),
            Some(resolved_endpoint)
        );
        assert_eq!(direct_udp_health_destination(&logical_domain), None);
    }

    #[tokio::test]
    async fn proxy_udp_health_uses_observed_path_without_attributing_target_health()
    {
        let mut status = crate::app::network::NetworkStatus::default();
        status.lifecycle(crate::app::runtime_state::Lifecycle::Running, "test");
        let (tx, mut rx) = mpsc::channel(1);
        let reporter = status.traffic_reporter(tx);
        let path_id = crate::app::flow::NetworkPathId {
            interface: crate::app::flow::InterfaceId {
                name: "en0".to_owned(),
                index: 4,
            },
            family: crate::app::flow::AddressFamily::Ipv4,
            source_address: Some("192.0.2.2".parse().unwrap()),
            network_generation: 0,
        };
        let target = SocksAddr::from_str("203.0.113.20:443").unwrap();

        assert_eq!(
            udp_health_path("proxy-outbound", None, Some(&path_id)),
            Some(path_id.clone())
        );
        assert_eq!(
            udp_health_path(PROXY_DIRECT, None, Some(&path_id)),
            None,
            "DIRECT health requires a planned path to match the observed socket path"
        );

        let proof = capture_udp_health_proof(
            &reporter,
            "proxy-outbound",
            None,
            Some(&path_id),
            &target,
        )
        .expect("proxy socket path should scope its UDP response proof");
        proof.received(24);
        status
            .record_traffic(rx.recv().await.expect("proof event should be queued"));

        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["trafficEvidence"][0]["kind"], "proxyUdp");
        assert_eq!(
            value["pathHealth"][0]["path"],
            serde_json::to_value(path_id).unwrap()
        );
        assert_eq!(value["pathHealth"][0]["state"], "available");
        assert_eq!(value["destinationPathHealth"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn direct_loopback_destination_keeps_system_managed_path() {
        let session = Session {
            destination: SocksAddr::from_str("127.0.0.1:53").unwrap(),
            ..Default::default()
        };
        let decision = Dispatcher::plan_direct_path_with_status(
            None,
            PROXY_DIRECT,
            None,
            &session,
            Some(crate::app::flow::AddressFamily::Ipv4),
        )
        .await
        .unwrap();
        assert!(decision.is_none());
    }

    #[tokio::test]
    async fn udp_health_proofs_follow_the_matching_nat_response_source() {
        let mut status = crate::app::network::NetworkStatus::default();
        status.lifecycle(crate::app::runtime_state::Lifecycle::Running, "test");
        let (tx, mut rx) = mpsc::channel(4);
        let reporter = status.traffic_reporter(tx);
        let path_id = crate::app::flow::NetworkPathId {
            interface: crate::app::flow::InterfaceId {
                name: "en0".to_string(),
                index: 4,
            },
            family: crate::app::flow::AddressFamily::Ipv4,
            source_address: Some("192.0.2.2".parse().unwrap()),
            network_generation: 0,
        };
        let target_a = SocksAddr::from_str("8.8.8.8:53").unwrap();
        let target_b = SocksAddr::from_str("1.1.1.1:53").unwrap();
        let mut pending = PendingUdpHealthProofs::default();
        pending.insert(
            target_a.clone(),
            reporter.capture_scoped(
                crate::app::runtime_state::TrafficKind::DirectUdp,
                Some(path_id.clone()),
                Some(target_a.clone()),
            ),
            Instant::now(),
        );
        pending.insert(
            target_b.clone(),
            reporter.capture_scoped(
                crate::app::runtime_state::TrafficKind::DirectUdp,
                Some(path_id.clone()),
                Some(target_b.clone()),
            ),
            Instant::now(),
        );

        assert!(!pending.received(
            &SocksAddr::from_str("9.9.9.9:53").unwrap(),
            12,
            Instant::now(),
        ));
        assert!(pending.received(&target_b, 12, Instant::now()));
        status.record_traffic(rx.recv().await.unwrap());
        assert!(pending.received(&target_a, 8, Instant::now()));
        status.record_traffic(rx.recv().await.unwrap());

        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["pathHealth"][0]["state"], "available");
        assert_eq!(value["pathHealth"][0]["successfulResponses"], 2);
        assert_eq!(value["destinationPathHealth"].as_array().unwrap().len(), 2);
        assert!(
            value["destinationPathHealth"]
                .as_array()
                .unwrap()
                .iter()
                .all(|health| health["state"] == "available")
        );

        let old_destination = SocksAddr::from_str("203.0.113.8:443").unwrap();
        let mut expiring = PendingUdpHealthProofs::default();
        expiring.insert(
            old_destination,
            reporter.capture_scoped(
                crate::app::runtime_state::TrafficKind::DirectUdp,
                Some(path_id.clone()),
                None,
            ),
            Instant::now() - UDP_SESSION_IDLE,
        );
        expiring.expire_at(Instant::now());
        assert!(expiring.entries.is_empty());

        let mut bounded = PendingUdpHealthProofs::default();
        for index in 0..=UDP_HEALTH_PROOF_MAX {
            let destination = SocksAddr::Ip(SocketAddr::new(
                "203.0.113.9".parse().unwrap(),
                40000 + index as u16,
            ));
            bounded.insert(
                destination.clone(),
                reporter.capture_scoped(
                    crate::app::runtime_state::TrafficKind::DirectUdp,
                    Some(path_id.clone()),
                    Some(destination),
                ),
                Instant::now(),
            );
        }
        assert_eq!(bounded.entries.len(), UDP_HEALTH_PROOF_MAX);
    }

    #[test]
    fn try_queue_outbound_packet_drops_when_session_queue_is_full() {
        let (sender, mut receiver) = mpsc::channel(1);
        let sess = Session {
            network: Network::Udp,
            typ: Type::Ignore,
            source: SocketAddr::from_str("127.0.0.1:53000").unwrap(),
            destination: SocksAddr::from_str("8.8.8.8:53").unwrap(),
            resolved_ip: None,
            so_mark: None,
            iface: None,
            country: None,
            asn: None,
            traffic_stats: None,
            process_name: None,
            inbound_user: None,
        };

        sender
            .try_send(super::OutboundDatagramPacket {
                packet: UdpPacket::default(),
                destination: sess.destination.clone(),
                health_proof: None,
            })
            .unwrap();
        try_queue_outbound_packet(
            &sender,
            Default::default(),
            sess.destination.clone(),
            None,
            &sess,
            "DIRECT",
            &sess.destination,
        );

        assert!(receiver.try_recv().is_ok());
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn reverse_lookup_rejects_fake_ip_when_mapping_is_missing() {
        let fake_ip: std::net::IpAddr = "198.18.0.10".parse().unwrap();
        let destination = SocksAddr::from_str("198.18.0.10:443").unwrap();

        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(true);
        resolver
            .expect_is_fake_ip()
            .returning(move |ip| ip == fake_ip);
        resolver.expect_reverse_lookup().returning(|_| None);

        let resolved = reverse_lookup(
            &(Arc::new(resolver) as Arc<dyn ClashResolver>),
            &destination,
            &mut None,
        )
        .await;

        assert!(resolved.is_none());
    }

    #[tokio::test]
    async fn reverse_lookup_restores_domain_for_fake_ip() {
        let fake_ip: IpAddr = "198.18.0.11".parse().unwrap();
        let destination = SocksAddr::from_str("198.18.0.11:8443").unwrap();
        let process_destination = process_lookup_destination(&destination);

        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(true);
        resolver
            .expect_is_fake_ip()
            .returning(move |ip| ip == fake_ip);
        resolver
            .expect_reverse_lookup()
            .returning(|_| Some("mapped.example.test".to_owned()));

        resolver
            .expect_fake_ip_for_host()
            .return_const(Some(fake_ip));
        let real_ip: IpAddr = "192.0.2.8".parse().unwrap();
        resolver
            .expect_resolve()
            .withf(|name, enhanced| name == "mapped.example.test" && !enhanced)
            .once()
            .returning(move |_, _| Ok(Some(real_ip)));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let mut sess = Session {
            network: Network::Udp,
            resolved_ip: Some(fake_ip),
            ..Default::default()
        };
        sess.destination =
            reverse_lookup(&resolver, &destination, &mut sess.resolved_ip)
                .await
                .unwrap();
        assert_eq!(
            sess.destination,
            SocksAddr::Domain("mapped.example.test".to_owned(), 8443)
        );
        assert_eq!(process_destination, Some(SocketAddr::new(fake_ip, 8443)));

        let rules = [
            "IP-CIDR,198.18.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,192.0.2.0/24,REJECT",
            "MATCH,DIRECT",
        ]
        .into_iter()
        .map(|s| RuleType::try_from(s.to_owned()).unwrap())
        .collect();
        let router = Router::new(
            rules,
            Default::default(),
            resolver,
            None,
            None,
            None,
            String::new(),
        )
        .await
        .unwrap();
        assert_eq!(router.match_route(&mut sess).await.0, "REJECT");
        assert_eq!(sess.resolved_ip, Some(real_ip));
    }

    #[tokio::test]
    async fn reverse_lookup_keeps_real_udp_ip_for_cached_host() {
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(false);
        resolver
            .expect_cached_for()
            .return_const(Some("cached.example.test".to_owned()));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let dst = SocksAddr::from_str("192.0.2.8:8443").unwrap();
        let mut resolved = dst.ip();
        let logical = reverse_lookup(&resolver, &dst, &mut resolved)
            .await
            .unwrap();
        assert_eq!(logical.domain(), Some("cached.example.test"));
        assert_eq!(resolved, dst.ip());
    }
}

impl Drop for OutboundHandleMap {
    fn drop(&mut self) {
        trace!(
            "dropping inner outbound handle map that has {} sessions",
            self.0.len()
        );
        for (_, val) in self.0.drain() {
            val.rw_handle.abort();
        }
    }
}
