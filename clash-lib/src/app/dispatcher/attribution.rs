//! Preserve typed failure evidence at the dial boundary. Never classify
//! from error text, a destination string, or another flow's DNS status.
use std::io;

use serde::Serialize;

use super::{FlowEndReason, FlowLifecycle};
use crate::{
    app::{
        flow::PathExecutionOutcome,
        runtime_state::{
            DecisionContext, DecisionVersions, RuntimeStatus, StoredPathDecision,
        },
    },
    proxy::{
        OutboundType,
        socks::{ReplyFailure, ReplyScope},
        utils::{DialDnsError, ProxyEndpointConnectError},
    },
    session::Network,
};

/// Optional facts retained alongside the bounded Explain record.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AttemptEvidence {
    pub started: DecisionContext,
    pub network: Network,
    pub failure: Option<Cause>,
    pub smart: Option<crate::proxy::group::smart::SmartChoice>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Cause {
    FakeIpMappingMissing,
    InterfaceUnavailable,
    OutboundMissing,
    PoolNotReady,
    GroupSelection,
    PathPlanning,
    DnsTimeout,
    DnsFailure,
    NoAddress,
    LocalResources,
    Unsupported,
    ProxyPolicy,
    ProxyAuthentication,
    ProxyServer,
    ProxyEndpoint,
    ProxyReply,
    TargetRefused,
    TargetUnreachable,
    TlsCertificate,
    TlsHandshake,
    DirectDial,
    Rejected,
    Dial,
    NetworkChanged,
    DecisionChanged,
    OutboundChanged,
    TransferError,
    IdleTimeout,
    ControllerClosed,
    Closed,
    Opened,
    Conflict,
    Unknown,
}

impl Cause {
    pub(crate) fn dial(error: &io::Error, outbound: OutboundType) -> Self {
        if matches!(outbound, OutboundType::Reject) {
            return Self::Rejected;
        }
        if crate::proxy::utils::has_local_resource_error(error) {
            return Self::LocalResources;
        }
        if let Some(inner) = error.get_ref() {
            if let Some(dns) = inner.downcast_ref::<DialDnsError>() {
                return match dns {
                    DialDnsError::Timeout(_) => Self::DnsTimeout,
                    DialDnsError::Resolve(_) => Self::DnsFailure,
                    DialDnsError::NoAddress => Self::NoAddress,
                };
            }
            if let Some(reply) = inner.downcast_ref::<ReplyFailure>() {
                return match reply {
                    ReplyFailure::Authentication => Self::ProxyAuthentication,
                    ReplyFailure::Method => Self::Unsupported,
                    ReplyFailure::Response { code, scope, .. } => match code {
                        1 => Self::ProxyServer,
                        2 => Self::ProxyPolicy,
                        3 | 4 if matches!(scope, ReplyScope::Destination) => {
                            Self::TargetUnreachable
                        }
                        5 if matches!(scope, ReplyScope::Destination) => {
                            Self::TargetRefused
                        }
                        7 | 8 => Self::Unsupported,
                        _ => Self::ProxyReply,
                    },
                };
            }
            if let Some(tls) = inner.downcast_ref::<rustls::Error>() {
                return match tls {
                    rustls::Error::InvalidCertificate(_) => Self::TlsCertificate,
                    _ => Self::TlsHandshake,
                };
            }
            if !matches!(outbound, OutboundType::Direct)
                && inner.is::<ProxyEndpointConnectError>()
            {
                // This includes planning the proxy endpoint. It does not
                // prove that packets reached that endpoint.
                return Self::ProxyEndpoint;
            }
        }
        if error.kind() == io::ErrorKind::Unsupported {
            Self::Unsupported
        } else if matches!(outbound, OutboundType::Direct) {
            Self::DirectDial
        } else {
            Self::Dial
        }
    }
}

impl StoredPathDecision {
    pub(crate) fn current(&self, versions: DecisionVersions) -> bool {
        let d = &self.decision;
        let (config, policy, network, _) = versions;
        !matches!(
            d.outcome,
            PathExecutionOutcome::StaleNetworkDiscarded
                | PathExecutionOutcome::StaleDecisionDiscarded
        ) && self.evidence.is_none_or(|e| e.started == versions.into())
            && config == d.config_version
            && policy == d.policy_version
            && network == d.network_version
            && d.config_version_at_completion.is_none_or(|at| config == at)
    }

    pub(crate) fn cause(&self) -> Cause {
        let d = &self.decision;
        match d.outcome {
            PathExecutionOutcome::PathPlanningFailed => match d
                .failure_kind
                .as_deref()
            {
                Some("fakeIpMappingMissing") => Cause::FakeIpMappingMissing,
                Some("ruleInterfaceResolutionFailed") => Cause::InterfaceUnavailable,
                Some("outboundNotFound") => Cause::OutboundMissing,
                Some("outboundPoolNotReady") => Cause::PoolNotReady,
                Some("outboundGroupSelectionFailed") => Cause::GroupSelection,
                _ => Cause::PathPlanning,
            },
            PathExecutionOutcome::DialFailed => {
                self.evidence.and_then(|e| e.failure).unwrap_or(Cause::Dial)
            }
            PathExecutionOutcome::StaleNetworkDiscarded => Cause::NetworkChanged,
            PathExecutionOutcome::StaleDecisionDiscarded => Cause::DecisionChanged,
            PathExecutionOutcome::Connected => Cause::Opened,
        }
    }
}

/// This is a sample of the bounded decision history, never a failure
/// rate or a claim about a particular physical proxy.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Related {
    attempts: usize,
    same_cause: usize,
    later_opened: bool,
    #[cfg(feature = "mcp")]
    #[serde(skip)]
    peers: Option<ProcessPeers>,
}

/// Same logical destination, protocol, outbound and versions within 120 s.
/// Compare executable basenames only. They do not identify unique processes.
#[cfg(feature = "mcp")]
#[derive(Debug, Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProcessPeers {
    same_name_opened: usize,
    same_name_failed: usize,
    other_name_opened: usize,
    other_name_failed: usize,
    unknown_name: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_comparable: Option<LaterAttempt>,
}

#[cfg(feature = "mcp")]
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct LaterAttempt {
    flow_id: uuid::Uuid,
    cause: Cause,
    same_name: Option<bool>,
}

#[cfg(feature = "mcp")]
impl ProcessPeers {
    fn observe(
        &mut self,
        name: Option<&str>,
        entry: &StoredPathDecision,
        later: bool,
    ) {
        let other = entry.context.as_deref().and_then(|f| f.process.as_deref());
        let same = name.zip(other).map(|(a, b)| a == b);
        let opened = entry.decision.outcome == PathExecutionOutcome::Connected;
        match (same, opened) {
            (Some(true), true) => self.same_name_opened += 1,
            (Some(true), false) => self.same_name_failed += 1,
            (Some(false), true) => self.other_name_opened += 1,
            (Some(false), false) => self.other_name_failed += 1,
            (None, _) => self.unknown_name += 1,
        }
        // Newest first. Prefer the most recent same-name attempt. An earlier
        // opening followed by a fresh failure must not imply recovery.
        if later
            && self.latest_comparable.is_none_or(|prior| {
                same == Some(true) && prior.same_name != Some(true)
            })
        {
            self.latest_comparable = Some(LaterAttempt {
                flow_id: entry.decision.flow_id,
                cause: entry.cause(),
                same_name: same,
            });
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Comparison {
    Recorded,
    #[cfg(feature = "mcp")]
    Logical,
}

impl Comparison {
    pub(crate) fn same_outbound(
        self,
        selected: &StoredPathDecision,
        other: &StoredPathDecision,
    ) -> bool {
        // Preserve the Controller's existing per-node UDP comparisons. MCP
        // instead follows the original group, including after a node change.
        #[cfg(feature = "mcp")]
        if matches!(self, Self::Logical)
            && selected.evidence.is_some_and(|e| e.network == Network::Udp)
        {
            let group = |entry: &StoredPathDecision| {
                entry.context.as_ref().and_then(|c| c.udp_group)
            };
            return group(selected).is_some_and(|g| Some(g) == group(other));
        }
        selected.decision.route.outbound == other.decision.route.outbound
    }
}

impl Related {
    fn for_attempt(
        status: &RuntimeStatus,
        versions: DecisionVersions,
        selected: &StoredPathDecision,
        comparison: Comparison,
    ) -> Option<Self> {
        let d = &selected.decision;
        if !selected.current(versions)
            || d.outcome != PathExecutionOutcome::DialFailed
            || d.destination.as_deref().is_none_or(str::is_empty)
            || d.route.outbound.is_empty()
        {
            return None;
        }
        let evidence = selected.evidence?;
        let mut summary = Self {
            attempts: 0,
            same_cause: 0,
            later_opened: false,
            #[cfg(feature = "mcp")]
            peers: None,
        };
        let mut newer = true;
        for entry in status.recent_path_decisions() {
            let other = &entry.decision;
            if other.flow_id == d.flow_id {
                newer = false;
            }
            if !matches!(
                other.outcome,
                PathExecutionOutcome::DialFailed | PathExecutionOutcome::Connected
            ) || entry.evidence.is_none_or(|e| e.network != evidence.network)
                || !entry.current(versions)
                || other.destination != d.destination
                || !comparison.same_outbound(selected, entry)
                || entry
                    .stored_at
                    .max(selected.stored_at)
                    .duration_since(entry.stored_at.min(selected.stored_at))
                    > std::time::Duration::from_secs(120)
            {
                continue;
            }
            #[cfg(feature = "mcp")]
            if matches!(comparison, Comparison::Logical)
                && other.flow_id != d.flow_id
                && let Some(c) = selected.context.as_deref()
            {
                summary.peers.get_or_insert_default().observe(
                    c.process.as_deref(),
                    entry,
                    newer,
                );
            }
            summary.attempts += 1;
            if other.outcome == PathExecutionOutcome::Connected {
                summary.later_opened |= newer;
            } else if entry.cause() == selected.cause()
                && d.failure_kind == other.failure_kind
            {
                summary.same_cause += 1;
            }
        }
        (summary.same_cause != 0).then_some(summary)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Attribution {
    cause: Cause,
    certainty: &'static str,
    current: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    related: Option<Related>,
}

impl Attribution {
    #[cfg(feature = "mcp")]
    pub(crate) fn peers(&self) -> Option<ProcessPeers> {
        self.related.as_ref()?.peers
    }
    #[cfg(feature = "mcp")]
    pub(crate) fn conflict(&self) -> bool {
        self.cause == Cause::Conflict
    }

    pub(crate) fn describe(
        status: &RuntimeStatus,
        versions: DecisionVersions,
        attempt: Option<&StoredPathDecision>,
        flow: Option<&FlowLifecycle>,
        comparison: Comparison,
    ) -> Self {
        let cause = match (attempt.map(|e| e.decision.outcome), flow) {
            (
                Some(
                    PathExecutionOutcome::DialFailed
                    | PathExecutionOutcome::PathPlanningFailed,
                ),
                Some(_),
            ) => Cause::Conflict,
            // A retired UDP socket may briefly have both a tracker and
            // a discarded decision. The discard takes precedence.
            (Some(outcome), _) if outcome != PathExecutionOutcome::Connected => {
                attempt.map_or(Cause::Unknown, StoredPathDecision::cause)
            }
            (_, Some(flow)) => match flow.end_reason() {
                None => Cause::Opened,
                Some(FlowEndReason::NetworkChanged) => Cause::NetworkChanged,
                Some(FlowEndReason::OutboundChanged) => Cause::OutboundChanged,
                Some(FlowEndReason::IoError) => Cause::TransferError,
                Some(FlowEndReason::IdleTimeout) => Cause::IdleTimeout,
                Some(FlowEndReason::ControllerRequested) => Cause::ControllerClosed,
                Some(FlowEndReason::Unknown) => Cause::Unknown,
                Some(_) => Cause::Closed,
            },
            (Some(_), None) => Cause::Opened,
            (None, None) => Cause::Unknown,
        };
        let certainty = match cause {
            Cause::Conflict => "conflict",
            Cause::PathPlanning
            | Cause::Dial
            | Cause::DirectDial
            | Cause::ProxyEndpoint
            | Cause::ProxyReply
            | Cause::TransferError
            | Cause::Unknown => "limited",
            _ => "observed",
        };
        Self {
            cause,
            certainty,
            current: attempt.map(|e| e.current(versions)),
            related: attempt
                .filter(|_| flow.is_none())
                .and_then(|e| Related::for_attempt(status, versions, e, comparison)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::flow::{PathDecisionRecord, RouteDecision};
    use std::time::Duration;
    use uuid::Uuid;

    #[test]
    fn typed_failures_survive_without_matching_untrusted_text() {
        let classify = |e| Cause::dial(&e, OutboundType::Socks5);
        for (code, expected) in [
            (1, Cause::ProxyServer),
            (2, Cause::ProxyPolicy),
            (3, Cause::TargetUnreachable),
            (4, Cause::TargetUnreachable),
            (5, Cause::TargetRefused),
            (6, Cause::ProxyReply),
            (7, Cause::Unsupported),
            (8, Cause::Unsupported),
            (250, Cause::ProxyReply),
        ] {
            let error = io::Error::other(ReplyFailure::Response {
                code,
                message: "private message",
                scope: ReplyScope::Destination,
            });
            assert_eq!(classify(error), expected);
        }
        assert_eq!(
            classify(io::Error::other(ReplyFailure::Authentication)),
            Cause::ProxyAuthentication
        );
        assert_eq!(
            classify(io::Error::other(DialDnsError::NoAddress)),
            Cause::NoAddress
        );
        assert_eq!(
            classify(io::Error::other(DialDnsError::Resolve("private".into()))),
            Cause::DnsFailure
        );
        assert_eq!(
            classify(io::Error::new(
                io::ErrorKind::TimedOut,
                DialDnsError::Timeout("private")
            )),
            Cause::DnsTimeout
        );
        assert_eq!(
            classify(io::Error::other(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired
            ))),
            Cause::TlsCertificate
        );
        assert_eq!(
            classify(io::Error::other(
                "SOCKS5 request failed with connection refused"
            )),
            Cause::Dial
        );
        assert_eq!(classify(io::Error::other("no dns result")), Cause::Dial);
        assert_eq!(
            classify(io::ErrorKind::OutOfMemory.into()),
            Cause::LocalResources
        );
        #[cfg(unix)]
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert_eq!(
                classify(io::Error::from_raw_os_error(errno)),
                Cause::LocalResources
            );
        }
        #[cfg(windows)]
        for errno in [10024, 10055, 8, 14] {
            assert_eq!(
                classify(io::Error::from_raw_os_error(errno)),
                Cause::LocalResources
            );
        }
    }

    fn failed(status: &RuntimeStatus) -> PathDecisionRecord {
        let (config_version, policy_version, network_version, operation_id) =
            status.decision_versions();
        PathDecisionRecord {
            flow_id: Uuid::new_v4(),
            config_version,
            config_version_at_completion: None,
            network_version,
            policy_version,
            operation_id,
            outcome: PathExecutionOutcome::DialFailed,
            route: RouteDecision {
                outbound: "private node".into(),
                rule: None,
            },
            destination: Some("private.example:443".into()),
            candidate_paths: vec![],
            rejected: vec![],
            selected_path: None,
            failure_kind: Some("private error".into()),
            reason: "private data".into(),
            recorded_at_ms: 1,
        }
    }

    #[cfg(feature = "mcp")]
    #[tokio::test]
    async fn udp_peers_follow_the_requested_group_while_http_keeps_the_effective_node()
     {
        use crate::{
            Session, app::flow::evidence::AttemptContext,
            config::def::FindProcessMode,
        };
        let mut status = RuntimeStatus::default();
        let versions = status.decision_versions();
        let session = Session {
            network: Network::Udp,
            ..Default::default()
        };
        for (group, node, opened) in [
            ("group-one", "node-a", false),
            ("group-two", "node-a", true),
            ("group-one", "node-b", false),
        ] {
            let mut d = failed(&status);
            d.route.outbound = node.into();
            if opened {
                d.outcome = PathExecutionOutcome::Connected;
            }
            let e = AttemptEvidence {
                started: versions.into(),
                network: Network::Udp,
                failure: (!opened).then_some(Cause::DirectDial),
                smart: None,
            };
            let context = AttemptContext::start_udp(
                true,
                &session,
                FindProcessMode::Off,
                group,
            );
            assert!(status.record_dial(d, Some(e), context));
        }
        let selected = status.recent_path_decisions().last();
        let sample = |comparison| {
            Attribution::describe(&status, versions, selected, None, comparison)
                .related
                .unwrap()
        };
        let http = sample(Comparison::Recorded);
        assert!(http.later_opened);
        let mcp = sample(Comparison::Logical);
        assert!(!mcp.later_opened);
        assert_eq!((mcp.attempts, mcp.same_cause), (2, 2));
    }

    #[cfg(feature = "mcp")]
    #[tokio::test(start_paused = true)]
    async fn process_peers_use_latest_same_application_within_the_existing_window() {
        use crate::{
            Session, app::flow::evidence::AttemptContext,
            config::def::FindProcessMode,
        };
        let mut status = RuntimeStatus::default();
        let versions = status.decision_versions();
        let mut flows = Vec::new();
        for (name, opened) in [
            ("Browser", false),
            ("Browser", true),
            ("Browser", false),
            ("Other", true),
        ] {
            let session = Session {
                process_name: Some(name.into()),
                ..Default::default()
            };
            let (_, context) = AttemptContext::capture(
                true,
                &session,
                FindProcessMode::Always,
                true,
                async {},
            )
            .await;
            let mut d = failed(&status);
            if opened {
                d.outcome = PathExecutionOutcome::Connected;
            }
            flows.push(d.flow_id);
            let e = AttemptEvidence {
                started: versions.into(),
                network: Network::Tcp,
                failure: (!opened).then_some(Cause::DirectDial),
                smart: None,
            };
            assert!(status.record_dial(d, Some(e), context));
        }
        let first = status.recent_path_decisions().last();
        let attribution = Attribution::describe(
            &status,
            versions,
            first,
            None,
            Comparison::Logical,
        );
        let peers = attribution.peers().unwrap();
        assert_eq!(peers.other_name_opened, 1);
        assert_eq!(peers.same_name_failed, 1);
        assert_eq!(peers.latest_comparable.unwrap().flow_id, flows[2]);
        assert!(
            !serde_json::to_string(&attribution)
                .unwrap()
                .contains("peers")
        );
        tokio::time::advance(Duration::from_secs(121)).await;
        let new = failed(&status);
        assert!(status.record_attempt(
            new,
            Some(AttemptEvidence {
                started: versions.into(),
                network: Network::Tcp,
                failure: Some(Cause::DirectDial),
                smart: None
            })
        ));
        let first = status.recent_path_decisions().last();
        assert_eq!(
            Attribution::describe(
                &status,
                versions,
                first,
                None,
                Comparison::Logical
            )
            .peers()
            .unwrap()
            .unknown_name,
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn only_comparable_attempts_contribute_and_recovery_is_ordered() {
        let mut status = RuntimeStatus::default();
        let evidence = AttemptEvidence {
            started: status.decision_versions().into(),
            network: Network::Tcp,
            failure: Some(Cause::ProxyServer),
            smart: None,
        };
        let mut opened = failed(&status);
        opened.outcome = PathExecutionOutcome::Connected;
        let connected = AttemptEvidence {
            failure: None,
            ..evidence
        };
        let selected = failed(&status);
        let describe = |status: &RuntimeStatus| {
            let entry = status
                .recent_path_decisions()
                .find(|entry| entry.decision.flow_id == selected.flow_id)
                .unwrap();
            let result = Attribution::describe(
                status,
                status.decision_versions(),
                Some(entry),
                None,
                Comparison::Recorded,
            );
            assert!(!serde_json::to_string(&result).unwrap().contains("private"));
            result.related.unwrap()
        };
        status.record_attempt(failed(&status), Some(evidence));
        tokio::time::advance(Duration::from_secs(121)).await;
        status.record_attempt(opened.clone(), Some(connected));
        status.record_attempt(selected.clone(), Some(evidence));
        for change in 0..10 {
            let mut other = failed(&status);
            let mut other_evidence = evidence;
            match change {
                0 => other.config_version += 1,
                1 => other.policy_version += 1,
                2 => {
                    other.config_version_at_completion =
                        Some(other.config_version + 1)
                }
                3 => other.destination = Some("private.example:444".into()),
                4 => other.route.outbound = "other".into(),
                5 => other_evidence.network = Network::Udp,
                6 => other_evidence.started.policy += 1,
                7 => other_evidence.started.config += 1,
                8 => {
                    // A socket without a path witness can open across a change.
                    // Its completion network alone is not evidence of recovery.
                    other.outcome = PathExecutionOutcome::Connected;
                    other_evidence = connected;
                    other_evidence.started.network += 1;
                }
                _ => other.outcome = PathExecutionOutcome::StaleNetworkDiscarded,
            }
            status.record_attempt(other, Some(other_evidence));
        }
        let related = describe(&status);
        assert_eq!(
            (related.attempts, related.same_cause, related.later_opened),
            (2, 1, false)
        );
        status.record_attempt(failed(&status), Some(evidence));
        opened.flow_id = Uuid::new_v4();
        status.record_attempt(opened, Some(connected));
        let related = describe(&status);
        assert_eq!(
            (related.attempts, related.same_cause, related.later_opened),
            (4, 2, true)
        );
        tokio::time::advance(Duration::from_secs(121)).await;
        status.record_attempt(failed(&status), Some(evidence));
        assert_eq!(describe(&status).same_cause, 2);
        tokio::time::advance(Duration::from_secs(180)).await;
        assert_eq!(status.recent_path_decisions().count(), 1);
    }

    #[test]
    fn opening_across_a_version_boundary_is_not_current() {
        let mut status = RuntimeStatus::default();
        let (config, policy, network, operation) = status.decision_versions();
        let mut d = failed(&status);
        d.outcome = PathExecutionOutcome::Connected;
        let evidence = AttemptEvidence {
            started: (config, policy + 1, network + 1, operation).into(),
            network: Network::Udp,
            failure: None,
            smart: None,
        };
        assert!(status.record_attempt(d, Some(evidence)));
        let attempt = status.recent_path_decisions().next();
        let result = Attribution::describe(
            &status,
            status.decision_versions(),
            attempt,
            None,
            Comparison::Recorded,
        );
        assert_eq!(result.cause, Cause::Opened);
        assert_eq!(result.current, Some(false));
        assert!(result.related.is_none());
    }

    #[test]
    fn stale_records_never_identify_a_current_failure() {
        let mut status = RuntimeStatus::default();
        let mut d = failed(&status);
        d.outcome = PathExecutionOutcome::StaleDecisionDiscarded;
        let evidence = AttemptEvidence {
            started: status.decision_versions().into(),
            network: Network::Tcp,
            failure: Some(Cause::ProxyServer),
            smart: None,
        };
        status.record_attempt(d, Some(evidence));
        let first = status.recent_path_decisions().next().unwrap();
        let result = Attribution::describe(
            &status,
            status.decision_versions(),
            Some(first),
            None,
            Comparison::Recorded,
        );
        assert_eq!(result.cause, Cause::DecisionChanged);
        assert_eq!(result.current, Some(false));
        assert!(result.related.is_none());
    }
}
