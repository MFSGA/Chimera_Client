//! Passive, allowlisted evidence. Never serialize a session, destination, rule,
//! provider name, interface, raw error, or the full decision into these views.
use std::{collections::HashMap, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::IntoResponse,
    routing::get,
};
use http::{StatusCode, header::CACHE_CONTROL};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    GlobalState,
    app::{
        api::AppState,
        dispatcher::{
            FlowLifecycle, RecentClosure, StatisticsManager,
            attribution::{Attribution, Cause, Comparison},
        },
        dns::{DnsHealthStatus, ThreadSafeDNSResolver},
        flow::{PathDecisionRecord, PathExecutionOutcome},
        router::RulePlanSummary,
        runtime_state::{
            DecisionVersions, NetworkPhase, RuntimeStatus, StoredPathDecision,
        },
    },
};

#[derive(Clone)]
struct Diagnostics {
    instance_id: Uuid,
    statistics: Arc<StatisticsManager>,
    global: Arc<tokio::sync::Mutex<GlobalState>>,
    resolver: ThreadSafeDNSResolver,
    routing: RulePlanSummary,
    #[cfg(feature = "tun")]
    tun: crate::proxy::tun::runner::TunRuntime,
}

pub fn routes(
    instance_id: Uuid,
    statistics: Arc<StatisticsManager>,
    global: Arc<tokio::sync::Mutex<GlobalState>>,
    resolver: ThreadSafeDNSResolver,
    routing: RulePlanSummary,
    #[cfg(feature = "tun")] tun: crate::proxy::tun::runner::TunRuntime,
) -> Router<Arc<AppState>> {
    Router::new()
        .route("/diagnostics", get(overview))
        .route("/flows/{flow_id}", get(flow_detail))
        .with_state(Diagnostics {
            instance_id,
            statistics,
            global,
            resolver,
            routing,
            #[cfg(feature = "tun")]
            tun,
        })
}

const EVENT_LIMIT: usize = 16;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FailedAttempt {
    flow_id: Uuid,
    recorded_at_ms: i64,
    outcome: PathExecutionOutcome,
    cause: Cause,
    current: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Overview {
    schema_version: u8,
    instance_id: Uuid,
    captured_at_ms: i64,
    config_version: u64,
    policy_version: u64,
    network_version: u64,
    phase: NetworkPhase,
    dns_status: DnsHealthStatus,
    routing: RulePlanSummary,
    tun_status: &'static str,
    #[cfg(feature = "mcp")]
    #[serde(skip_serializing_if = "Option::is_none")]
    clusters: Option<serde_json::Value>,
    attempts: Vec<FailedAttempt>,
    closures: Vec<RecentClosure>,
}

// Both event lists share a single bounded scan and a single version
// snapshot. A closure can outlive its decision, so do not guess by address.
fn recent_attempts(
    status: &RuntimeStatus,
    versions: DecisionVersions,
    closures: &mut [RecentClosure],
) -> Vec<FailedAttempt> {
    let mut pending: HashMap<_, _> = closures
        .iter_mut()
        .map(|entry| (entry.flow_id, &mut entry.current))
        .collect();
    let mut attempts = Vec::new();
    for entry in status.recent_path_decisions() {
        let decision = &entry.decision;
        if let Some(current) = pending.remove(&decision.flow_id) {
            *current = Some(entry.current(versions));
        }
        if attempts.len() < EVENT_LIMIT
            && decision.outcome != PathExecutionOutcome::Connected
        {
            attempts.push(FailedAttempt {
                flow_id: decision.flow_id,
                recorded_at_ms: decision.recorded_at_ms,
                outcome: decision.outcome,
                cause: entry.cause(),
                current: entry.current(versions),
            });
        }
        if pending.is_empty() && attempts.len() == EVENT_LIMIT {
            break;
        }
    }
    attempts
}

#[cfg(feature = "mcp")]
#[derive(Clone)]
pub(crate) struct GroupEvidence;
async fn overview(
    State(state): State<Diagnostics>,
    #[cfg(feature = "mcp")] grouped: Option<axum::Extension<GroupEvidence>>,
) -> impl IntoResponse {
    let status = state.global.lock().await.network_status.clone();
    let mut closures = state.statistics.recent_closures(EVENT_LIMIT).await;
    #[cfg(feature = "mcp")]
    let clusters;
    let (phase, (config_version, policy_version, network_version, _), attempts) = {
        let status = status.read().await;
        let versions = status.decision_versions();
        #[cfg(feature = "mcp")]
        {
            clusters = grouped.map(|_| {
                crate::app::api::mcp::intelligence::clusters(
                    status.recent_path_decisions(),
                    versions,
                    &closures,
                )
            });
        }
        let attempts = recent_attempts(&status, versions, &mut closures);
        (status.phase(), versions, attempts)
    };
    // Task readiness does not prove the OS routed a specific flow through TUN.
    #[cfg(feature = "tun")]
    let tun_status = if state.tun.is_ready() {
        "ready"
    } else {
        "inactive"
    };
    #[cfg(not(feature = "tun"))]
    let tun_status = "unsupported";
    let dns_status = state.resolver.dns_health_status();
    (
        [(CACHE_CONTROL, "no-store")],
        Json(Overview {
            schema_version: 1,
            instance_id: state.instance_id,
            captured_at_ms: chrono::Utc::now().timestamp_millis(),
            config_version,
            policy_version,
            network_version,
            phase,
            dns_status,
            routing: state.routing,
            tun_status,
            #[cfg(feature = "mcp")]
            clusters,
            attempts,
            closures,
        }),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstanceQuery {
    instance_id: Option<Uuid>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Decision {
    flow_id: Uuid,
    config_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_version_at_completion: Option<u64>,
    policy_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_version_at_start: Option<u64>,
    network_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_version_at_start: Option<u64>,
    outcome: PathExecutionOutcome,
    outbound_kind: &'static str,
    path_recorded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    smart: Option<crate::proxy::group::smart::SmartChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_kind: Option<&'static str>,
    recorded_at_ms: i64,
}

impl From<&PathDecisionRecord> for Decision {
    fn from(record: &PathDecisionRecord) -> Self {
        Self {
            flow_id: record.flow_id,
            config_version: record.config_version,
            config_version_at_completion: record.config_version_at_completion,
            policy_version: record.policy_version,
            policy_version_at_start: None,
            network_version: record.network_version,
            network_version_at_start: None,
            outcome: record.outcome,
            outbound_kind: match record.route.outbound.as_str() {
                "DIRECT" => "direct",
                "REJECT" => "reject",
                "" | "notEvaluated" => "unknown",
                _ => "named",
            },
            path_recorded: record.selected_path.is_some(),
            smart: None,
            failure_kind: record.failure_kind.as_deref().map(|kind| match kind {
                "fakeIpMappingMissing" => "fakeIpMappingMissing",
                "ruleInterfaceResolutionFailed" => "ruleInterfaceResolutionFailed",
                "outboundNotFound" => "outboundNotFound",
                "outboundPoolNotReady" => "outboundPoolNotReady",
                "outboundGroupSelectionFailed" => "outboundGroupSelectionFailed",
                // Rust I/O error labels are not a stable wire format. Only
                // recognized categories leave the core, never the input text.
                "connection refused" => "connectionRefused",
                "connection reset" => "connectionReset",
                "timed out" => "timedOut",
                "network unreachable" => "networkUnreachable",
                "host unreachable" => "hostUnreachable",
                _ => "unknown",
            }),
            recorded_at_ms: record.recorded_at_ms,
        }
    }
}

impl From<&StoredPathDecision> for Decision {
    fn from(entry: &StoredPathDecision) -> Self {
        let mut view = Decision::from(&entry.decision);
        if let Some(evidence) = entry.evidence {
            view.smart = evidence.smart;
            let started = evidence.started;
            view.policy_version_at_start =
                (started.policy != view.policy_version).then_some(started.policy);
            view.network_version_at_start =
                (started.network != view.network_version).then_some(started.network);
        }
        view
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FlowDetail {
    instance_id: Uuid,
    flow_id: Uuid,
    config_version: u64,
    policy_version: u64,
    network_version: u64,
    lifecycle: Option<FlowLifecycle>,
    decision: Option<Decision>,
    attribution: Attribution,
    #[cfg(feature = "mcp")]
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<serde_json::Value>,
}

async fn flow_detail(
    State(state): State<Diagnostics>,
    Path(id): Path<String>,
    Query(query): Query<InstanceQuery>,
    #[cfg(feature = "mcp")] request: Option<
        axum::Extension<crate::app::api::mcp::context::Request>,
    >,
) -> impl IntoResponse {
    let headers = [(CACHE_CONTROL, "no-store")];
    let Ok(flow_id) = Uuid::parse_str(&id) else {
        return (headers, StatusCode::BAD_REQUEST).into_response();
    };
    if query.instance_id.is_some_and(|id| id != state.instance_id) {
        return (headers, StatusCode::CONFLICT).into_response();
    }
    // The two retention windows are independent. A failed attempt may never
    // have entered statistics, while a long-lived tracker can outlast Explain.
    let lifecycle = state.statistics.flow_lifecycle(flow_id).await;
    #[cfg(feature = "mcp")]
    let context;
    let status = state.global.lock().await.network_status.clone();
    let (
        (config_version, policy_version, network_version, _),
        decision,
        attribution,
    ) = {
        let status = status.read().await;
        let attempt = status
            .recent_path_decisions()
            .find(|entry| entry.decision.flow_id == flow_id);
        let versions = status.decision_versions();
        let comparison = Comparison::Recorded;
        #[cfg(feature = "mcp")]
        let comparison = if request.is_some() {
            Comparison::Logical
        } else {
            comparison
        };
        let attribution = Attribution::describe(
            &status,
            versions,
            attempt,
            lifecycle.as_ref(),
            comparison,
        );
        #[cfg(feature = "mcp")]
        {
            context = request
                .map(|request| request.snapshot(&status, attempt, &attribution));
        }
        let decision = attempt.map(Decision::from);
        (versions, decision, attribution)
    };
    if lifecycle.is_none() && decision.is_none() {
        return (headers, StatusCode::NOT_FOUND).into_response();
    }
    (
        headers,
        Json(FlowDetail {
            instance_id: state.instance_id,
            flow_id,
            config_version,
            policy_version,
            network_version,
            lifecycle,
            decision,
            attribution,
            #[cfg(feature = "mcp")]
            context: context.map(|facts| facts.report(state.instance_id)),
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "mcp")]
    fn history(n: usize) -> Vec<StoredPathDecision> {
        (0..n)
            .map(|i| {
                let mut decision = record();
                decision.destination = Some(format!("private{i}.example.co.uk:443"));
                StoredPathDecision {
                    decision,
                    evidence: None,
                    context: None,
                    stored_at: tokio::time::Instant::now(),
                }
            })
            .collect()
    }
    #[cfg(feature = "mcp")]
    #[test]
    fn incident_grouping_is_bounded_private_and_current() {
        use crate::app::api::mcp::intelligence::clusters;
        let mut events = history(130);
        events[0].decision.outcome = PathExecutionOutcome::Connected;
        events[1].decision.network_version = 1;
        events[2].decision.route.outbound = "other".into();
        let result = clusters(events.iter(), (2, 3, 4, 5), &[]);
        assert_eq!(result[0]["count"], 125);
        assert_eq!(result[0]["laterOpened"], true);
        assert_eq!(result[1]["count"], 1);
        assert!(!result.to_string().contains("private"));
    }
    #[cfg(feature = "mcp")]
    #[test]
    #[ignore = "on-demand comparative timing"]
    fn incident_timing() {
        use crate::app::api::mcp::intelligence::clusters;
        for n in [0, 16, 128, 1024] {
            let events = history(n);
            let start = std::time::Instant::now();
            for _ in 0..250 {
                std::hint::black_box(clusters(events.iter(), (2, 3, 4, 5), &[]));
            }
            eprintln!("incident scan {n}: {:?}/call", start.elapsed() / 250);
        }
    }
    fn record() -> PathDecisionRecord {
        PathDecisionRecord {
            flow_id: Uuid::new_v4(),
            config_version: 2,
            config_version_at_completion: None,
            policy_version: 3,
            network_version: 4,
            operation_id: 5,
            outcome: PathExecutionOutcome::PathPlanningFailed,
            route: crate::app::flow::RouteDecision {
                outbound: "notEvaluated".into(),
                rule: Some("private rule".into()),
            },
            destination: Some("private.example:443".into()),
            candidate_paths: vec![],
            selected_path: None,
            rejected: vec![],
            failure_kind: Some("private error".into()),
            reason: "private message".into(),
            recorded_at_ms: 6,
        }
    }

    #[test]
    fn only_expose_distinct_start_versions_on_crossing() {
        use crate::app::dispatcher::attribution::AttemptEvidence;

        let mut entry = StoredPathDecision {
            decision: record(),
            evidence: None,
            #[cfg(feature = "mcp")]
            context: None,
            stored_at: tokio::time::Instant::now(),
        };
        entry.decision.outcome = PathExecutionOutcome::Connected;
        for (policy, network) in [(3, 4), (2, 4), (3, 0), (2, 0)] {
            entry.evidence = Some(AttemptEvidence {
                started: (2, policy, network, 5).into(),
                network: crate::session::Network::Tcp,
                failure: None,
                smart: None,
            });
            let view = serde_json::to_value(Decision::from(&entry)).unwrap();
            assert_eq!(view["networkVersion"], 4);
            assert_eq!(view["policyVersion"], 3);
            assert_eq!(
                view.get("networkVersionAtStart").and_then(|n| n.as_u64()),
                (network != 4).then_some(network)
            );
            assert_eq!(
                view.get("policyVersionAtStart").and_then(|n| n.as_u64()),
                (policy != 3).then_some(policy)
            );
            assert!(!view.to_string().contains("private"));
        }
    }

    #[test]
    fn decision_keeps_only_known_categories() {
        let mut record = record();
        let decision = Decision::from(&record);
        assert_eq!(decision.outbound_kind, "unknown");
        assert_eq!(decision.failure_kind, Some("unknown"));
        assert!(
            !serde_json::to_string(&decision)
                .unwrap()
                .contains("private")
        );
        record.failure_kind = Some("fakeIpMappingMissing".into());
        assert_eq!(
            Decision::from(&record).failure_kind,
            Some("fakeIpMappingMissing")
        );
        record.outcome = PathExecutionOutcome::DialFailed;
        record.failure_kind =
            Some(std::io::ErrorKind::ConnectionRefused.to_string());
        assert_eq!(
            Decision::from(&record).failure_kind,
            Some("connectionRefused")
        );
    }
}
