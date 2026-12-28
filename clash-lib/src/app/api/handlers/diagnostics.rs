//! Passive, allowlisted evidence. Never serialize a session, destination, rule,
//! provider name, interface, raw error, or the full decision into these views.
use std::sync::Arc;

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
            attribution::{Attribution, Cause},
        },
        dns::{DnsHealthStatus, ThreadSafeDNSResolver},
        flow::{PathDecisionRecord, PathExecutionOutcome},
        router::RulePlanSummary,
        runtime_state::NetworkPhase,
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
    attempts: Vec<FailedAttempt>,
    closures: Vec<RecentClosure>,
}

async fn overview(State(state): State<Diagnostics>) -> impl IntoResponse {
    let status = state.global.lock().await.network_status.clone();
    let (phase, (config_version, policy_version, network_version, _), attempts) = {
        let status = status.read().await;
        let attempts = status
            .recent_path_decisions()
            .filter(|entry| {
                entry.decision.outcome != PathExecutionOutcome::Connected
            })
            .take(EVENT_LIMIT)
            .map(|entry| FailedAttempt {
                flow_id: entry.decision.flow_id,
                recorded_at_ms: entry.decision.recorded_at_ms,
                outcome: entry.decision.outcome,
                cause: entry.cause(),
                current: entry.current(&status),
            })
            .collect();
        (status.phase(), status.decision_versions(), attempts)
    };
    let closures = state.statistics.recent_closures(EVENT_LIMIT).await;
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
    network_version: u64,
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
            network_version: record.network_version,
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
}

async fn flow_detail(
    State(state): State<Diagnostics>,
    Path(id): Path<String>,
    Query(query): Query<InstanceQuery>,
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
        let attribution =
            Attribution::describe(&status, attempt, lifecycle.as_ref());
        let decision = attempt.map(|entry| Decision {
            smart: entry.evidence.and_then(|e| e.smart),
            ..Decision::from(&entry.decision)
        });
        (status.decision_versions(), decision, attribution)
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
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_keeps_only_known_categories() {
        let mut record = PathDecisionRecord {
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
        };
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
