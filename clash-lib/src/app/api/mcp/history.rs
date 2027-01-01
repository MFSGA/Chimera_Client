//! Passive, bounded evidence for the MCP reader. Reuse the runtime's ring
//! rather than collecting a second history. Like clash-rs 0b623aa9
//! proxy_quality and meow-http 387a890e diagnostics, retain ordering and
//! isolate a run. No raw sessions, process labels, targets or errors here.
use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{Extension, Json, Router, http::StatusCode, routing::get};
use rmcp::ErrorData;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{sync::Mutex, time::Instant};
use uuid::Uuid;

use super::{actions::Execution, context, monitor::Alert};
use crate::{
    GlobalState,
    app::{
        dispatcher::{
            FlowEndReason, RecentClosure, StatisticsManager,
            attribution::{Cause, Comparison},
        },
        flow::{
            PathExecutionOutcome as Outcome,
            evidence::{AttemptContext, Lookup},
        },
        runtime_state::{
            DecisionVersions, NetworkPhase, OperationToken, RuntimeStatus,
            StoredPathDecision,
        },
    },
    session::Network,
};

mod comparison;
mod impact;
mod timeline;

pub(super) const PATH: &str = "/__mcp/incident-history";
const CAP: usize = 256;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Timeline {
    instance_id: String,
    /// Omit for the incident overview. A flow restricts traffic to its exact target and protocol.
    flow_id: Option<String>,
    /// Look back 1..300 seconds, default 120.
    window_seconds: Option<u16>,
    /// Most recent 1..64 events, returned oldest first. Default 32.
    limit: Option<u8>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Impact {
    instance_id: String,
    flow_id: String,
    /// Look back 1..300 seconds, default 120.
    window_seconds: Option<u16>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct RepairCheck {
    instance_id: String,
    before_flow_id: String,
    /// For a manual repair, supply the new connection ID instead of an action ID.
    after_flow_id: Option<String>,
    /// For an approved action, use its unexpired receipt under the same grant.
    action_id: Option<String>,
    /// Action comparison window per side or manual lookback, 1..120 seconds.
    window_seconds: Option<u16>,
}

#[derive(Clone, Copy)]
pub(super) enum View {
    Timeline { limit: usize },
    Apps,
    Manual(Uuid),
    Action(Uuid),
}

pub(super) struct Query {
    pub instance: Uuid,
    focus: Option<Uuid>,
    window: Duration,
    pub view: View,
}

fn invalid(reason: &'static str) -> ErrorData {
    ErrorData::invalid_params(reason, None)
}

fn id(s: &str) -> Result<Uuid, ErrorData> {
    Uuid::parse_str(s)
        .map_err(|_| invalid("Expected a UUID from the current controller."))
}

impl Query {
    fn new(
        instance: String,
        flow: Option<String>,
        seconds: Option<u16>,
        view: View,
    ) -> Result<Self, ErrorData> {
        let seconds = seconds.unwrap_or(120);
        let max = if matches!(view, View::Action(_) | View::Manual(_)) {
            120
        } else {
            300
        };
        if !(1..=max).contains(&seconds) {
            return Err(invalid("Invalid history window. Check window_seconds."));
        }
        Ok(Self {
            instance: id(&instance)?,
            focus: flow.as_deref().map(id).transpose()?,
            window: Duration::from_secs(seconds.into()),
            view,
        })
    }
}

impl Timeline {
    pub(super) fn query(self) -> Result<Query, ErrorData> {
        let limit = self.limit.unwrap_or(32);
        if !(1..=64).contains(&limit) {
            return Err(invalid("limit must be 1..64"));
        }
        Query::new(
            self.instance_id,
            self.flow_id,
            self.window_seconds,
            View::Timeline {
                limit: limit.into(),
            },
        )
    }
}

impl Impact {
    pub(super) fn query(self) -> Result<Query, ErrorData> {
        Query::new(
            self.instance_id,
            Some(self.flow_id),
            self.window_seconds,
            View::Apps,
        )
    }
}

impl RepairCheck {
    pub(super) fn query(self) -> Result<Query, ErrorData> {
        let view = match (self.action_id, self.after_flow_id) {
            (Some(action), None) => View::Action(id(&action)?),
            (None, Some(after)) => View::Manual(id(&after)?),
            _ => {
                return Err(invalid(
                    "Specify exactly one of action_id or after_flow_id.",
                ));
            }
        };
        Query::new(
            self.instance_id,
            Some(self.before_flow_id),
            self.window_seconds,
            view,
        )
    }
}

pub(super) struct Request {
    pub query: Query,
    pub alerts: Vec<Alert>,
    pub executions: Vec<Execution>,
}

pub(in crate::app::api) fn routes(
    instance: Uuid,
    stats: Arc<StatisticsManager>,
    global: Arc<Mutex<GlobalState>>,
) -> Router {
    Router::new().route(
        PATH,
        get(
            move |Extension(request): Extension<Arc<Request>>| async move {
                if instance != request.query.instance {
                    return Err(StatusCode::CONFLICT);
                }
                let state = global.lock().await.network_status.clone();
                // Never take a tracker lock while holding the network read lock. Only
                // copy compact typed evidence here. JSON is built after releasing it.
                let mut snapshot = {
                    let status = state.read().await;
                    Snapshot::read(&status, &request.query)?
                };
                snapshot.attach(&stats, request.query.focus.is_some()).await;
                let result = snapshot.report(&request);
                // Do not publish a comparison as current across a concurrent reload.
                if state.read().await.decision_versions() != snapshot.versions {
                    return Err(StatusCode::CONFLICT);
                }
                Ok::<_, StatusCode>(Json(result))
            },
        ),
    )
}

#[derive(Clone, Copy)]
struct Sample {
    id: Uuid,
    at: Instant,
    recorded: i64,
    started: Option<Instant>,
    current: bool,
    protocol: Option<Network>,
    outcome: Outcome,
    cause: Cause,
    same_route: bool,
    app: Option<u64>,
    dns: Lookup,
    received: Option<bool>,
    closed: Option<(i64, FlowEndReason, bool)>,
}

impl Sample {
    fn opened(&self) -> bool {
        self.outcome == Outcome::Connected
    }
    fn comparable(&self) -> bool {
        self.current
            && matches!(self.outcome, Outcome::Connected | Outcome::DialFailed)
    }
    fn conflict(&self) -> bool {
        self.closed.is_some() && !self.opened()
    }
    fn silent(&self) -> bool {
        self.closed.is_some_and(|(_, _, silent)| silent)
    }
    fn io_error(&self) -> bool {
        self.closed
            .is_some_and(|(_, end, _)| end == FlowEndReason::IoError)
    }
    fn setup_us(&self) -> Option<u64> {
        self.at
            .checked_duration_since(self.started?)
            .map(|d| d.as_micros() as u64)
    }
    fn key(&self) -> Option<String> {
        self.app.map(|n| format!("{n:016x}"))
    }
    fn event(&self) -> Value {
        json!({"flowId":self.id,"protocol":self.protocol,"cause":if self.conflict(){Cause::Conflict}else{self.cause},
            "outcome":self.outcome,"current":self.current,"processKey":self.key(),
            "targetDns":self.dns,"setupUs":self.setup_us()})
    }
}

struct Snapshot {
    now: Instant,
    wall: i64,
    versions: DecisionVersions,
    phase: NetworkPhase,
    changes: Vec<(i64, NetworkPhase, NetworkPhase, OperationToken)>,
    samples: Vec<Sample>,
    selected: Option<usize>,
    group: Option<u64>,
    full: bool,
    closures_full: bool,
    unlinked: Vec<RecentClosure>,
}

fn protocol(entry: &StoredPathDecision) -> Option<Network> {
    entry.evidence.map(|e| e.network)
}

impl Snapshot {
    fn read(status: &RuntimeStatus, q: &Query) -> Result<Self, StatusCode> {
        let now = Instant::now();
        let wall = chrono::Utc::now().timestamp_millis();
        let versions = status.decision_versions();
        let entries: Vec<_> = status.recent_path_decisions().take(CAP).collect();
        let full = entries.len() == CAP;
        let mut group = None;
        let anchor = if let Some(key) = q.focus {
            let entry = entries
                .iter()
                .copied()
                .find(|e| e.decision.flow_id == key)
                .ok_or(StatusCode::NOT_FOUND)?;
            if !entry.current(versions)
                || protocol(entry).is_none()
                || entry
                    .decision
                    .destination
                    .as_deref()
                    .is_none_or(str::is_empty)
                || entry.decision.route.outbound.is_empty()
            {
                return Err(StatusCode::CONFLICT);
            }
            group = match protocol(entry) {
                Some(Network::Tcp) => {
                    Some(AttemptContext::group_key(&entry.decision.route.outbound))
                }
                _ => entry.context.as_ref().and_then(|c| c.udp_group),
            };
            Some(entry)
        } else {
            None
        };
        let mut selected = None;
        let mut samples = Vec::with_capacity(entries.len());
        let lookback = if matches!(q.view, View::Action(_)) {
            Duration::from_secs(300)
        } else {
            q.window
        };
        for e in entries {
            let d = &e.decision;
            let current = e.current(versions);
            let network = protocol(e);
            if now.saturating_duration_since(e.stored_at) > lookback {
                continue;
            }
            let mut same_route = false;
            if let Some(a) = anchor {
                if !current
                    || d.destination != a.decision.destination
                    || network != protocol(a)
                {
                    continue;
                }
                same_route = Comparison::Logical.same_outbound(a, e);
                if a.decision.flow_id == d.flow_id {
                    selected = Some(samples.len());
                }
            }
            let ctx = e.context.as_deref().filter(|_| current);
            samples.push(Sample {
                id: d.flow_id,
                at: e.stored_at,
                recorded: d.recorded_at_ms,
                started: ctx.map(|c| c.started_at),
                current,
                protocol: network,
                outcome: d.outcome,
                cause: e.cause(),
                same_route,
                app: ctx
                    .and_then(|c| c.process.as_deref())
                    .map(|name| context::code(q.instance, "application", name)),
                dns: ctx.map_or(Lookup::Unobserved, |c| c.target.resolution()),
                received: None,
                closed: None,
            });
        }
        if q.focus.is_some() && selected.is_none() {
            return Err(StatusCode::NOT_FOUND);
        }
        let changes = if matches!(q.view, View::Timeline { .. }) {
            status.phase_history().collect()
        } else {
            Vec::new()
        };
        Ok(Self {
            now,
            wall,
            versions,
            phase: status.phase(),
            changes,
            samples,
            selected,
            group,
            full,
            closures_full: false,
            unlinked: vec![],
        })
    }

    async fn attach(&mut self, stats: &StatisticsManager, focused: bool) {
        let mut open_ids = Vec::new();
        if focused {
            open_ids
                .extend(self.samples.iter().filter(|s| s.opened()).map(|s| s.id));
        }
        let live = stats.reply_flags(&open_ids).await;
        let closed = stats.recent_closures(CAP).await;
        self.closures_full = closed.len() == CAP;
        let mut closures: HashMap<_, _> =
            closed.into_iter().map(|c| (c.flow_id, c)).collect();
        for s in &mut self.samples {
            if let Some(c) = closures.remove(&s.id) {
                s.closed = Some((c.closed_at_ms, c.end_reason, c.silent));
                s.received = Some(c.received);
            } else {
                s.received = live.get(&s.id).copied();
            }
        }
        if !focused {
            self.unlinked = closures.into_values().collect();
        }
    }

    fn report(&self, r: &Request) -> Value {
        let q = &r.query;
        let anchor = self.selected.map(|i| &self.samples[i]);
        let mut report = match (q.view, anchor) {
            (View::Timeline { limit }, _) => timeline::report(self, r, limit),
            (View::Apps, Some(s)) => impact::report(self, s),
            (View::Manual(id), Some(s)) => comparison::manual(self, s, id),
            (View::Action(id), Some(s)) => comparison::approved(self, r, s, id),
            _ => json!({"status":"insufficient_evidence"}),
        };
        let (config, policy, network, _) = self.versions;
        report["instanceId"] = json!(q.instance);
        report["flowId"] = json!(q.focus);
        report["capturedAtMs"] = json!(self.wall);
        report["windowSeconds"] = json!(q.window.as_secs());
        report["networkVersion"] = json!(network);
        report["configVersion"] = json!(config);
        report["policyVersion"] = json!(policy);
        report["phase"] = json!(self.phase);
        report["history"] = json!({"maxDecisions":CAP,"decisionRingFull":self.full,"closureRingFull":self.closures_full,
            "complete":false});
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incident_scope_excludes_unknown_apps_other_routes_and_overlapping_retries() {
        let now = Instant::now();
        let at = now - Duration::from_secs(5);
        let anchor = Sample {
            id: Uuid::new_v4(),
            at,
            recorded: 5000,
            started: Some(at - Duration::from_millis(2)),
            current: true,
            protocol: Some(Network::Tcp),
            outcome: Outcome::DialFailed,
            cause: Cause::TargetRefused,
            same_route: true,
            app: Some(1),
            dns: Lookup::Unobserved,
            received: None,
            closed: None,
        };
        let peer = Sample {
            id: Uuid::new_v4(),
            app: Some(2),
            ..anchor
        };
        let retry = Sample {
            id: Uuid::new_v4(),
            at: now,
            recorded: 10000,
            outcome: Outcome::Connected,
            cause: Cause::Opened,
            ..anchor
        };
        let mut snapshot = Snapshot {
            now,
            wall: 10000,
            versions: (1, 1, 1, 1),
            phase: NetworkPhase::Observing,
            changes: vec![],
            samples: vec![
                retry,
                Sample {
                    id: Uuid::new_v4(),
                    app: None,
                    ..anchor
                },
                Sample {
                    same_route: false,
                    ..peer
                },
                anchor,
            ],
            selected: Some(3),
            group: None,
            full: false,
            closures_full: false,
            unlinked: vec![],
        };
        assert_eq!(
            impact::report(&snapshot, &anchor)["identifiedApplications"],
            1
        );
        snapshot.samples[2] = peer;
        assert_eq!(
            impact::report(&snapshot, &anchor)["signal"],
            "same_failure_across_applications"
        );
        let action = Execution {
            id: Uuid::new_v4(),
            started: now - Duration::from_secs(3),
            finished: now - Duration::from_secs(2),
            kind: super::super::store::EventKind::Mode,
            status: "verified",
            versions: (1, 1, 1),
            group: None,
        };
        let r = Request {
            query: Query {
                instance: Uuid::new_v4(),
                focus: Some(anchor.id),
                window: Duration::from_secs(10),
                view: View::Action(action.id),
            },
            alerts: vec![],
            executions: vec![action],
        };
        let report = snapshot.report(&r);
        assert_eq!(report["excluded"]["overlapping"], 1);
        assert_eq!(report["status"], "awaiting_retry");
        snapshot.samples[0].started = Some(now - Duration::from_secs(1));
        assert_eq!(snapshot.report(&r)["after"]["opened"], 1);
        let pair = comparison::manual(&snapshot, &anchor, retry.id);
        assert_eq!(pair["status"], "observed");
        assert!(pair["otherOperationsInWindow"].is_null());
        let timeline = timeline::report(&snapshot, &r, 2);
        assert_eq!(timeline["truncated"], true);
        assert_eq!(timeline["events"][0]["type"], "operation");
        assert_eq!(timeline["events"][1]["flowId"], json!(retry.id));
    }
}
