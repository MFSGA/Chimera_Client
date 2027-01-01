//! Chronology, not causation. Only materialize JSON for the newest page.
use serde_json::{Value, json};

use super::{
    Alert, Execution, FlowEndReason, NetworkPhase, OperationToken, RecentClosure,
    Request, Sample, Snapshot,
};

type Transition = (i64, NetworkPhase, NetworkPhase, OperationToken);
enum Event<'a> {
    Setup(&'a Sample),
    Close(&'a Sample, FlowEndReason, bool),
    Unlinked(&'a RecentClosure),
    Network(&'a Transition),
    Alert(&'a Alert),
    Action(&'a Execution),
}

fn meaningful(end: FlowEndReason, silent: bool) -> bool {
    silent
        || matches!(
            end,
            FlowEndReason::IoError
                | FlowEndReason::NetworkChanged
                | FlowEndReason::OutboundChanged
                | FlowEndReason::IdleTimeout
        )
}

impl Event<'_> {
    fn describe(&self, at: i64, focused: bool) -> Value {
        let (kind, mut data) = match self {
            Self::Setup(s) => ("attempt", s.event()),
            Self::Close(s, end, silent) => (
                "closure",
                json!({"flowId":s.id,"current":s.current,
                "endReason":end,"sentWithoutReply":silent,"receivedData":s.received,"processKey":s.key()}),
            ),
            Self::Unlinked(c) => (
                "closure",
                json!({"flowId":c.flow_id,"current":null,"endReason":c.end_reason,
                "sentWithoutReply":c.silent,"receivedData":c.received,"decisionUnavailable":true}),
            ),
            Self::Network((_, from, to, token)) => {
                ("network", json!({"from":from,"to":to,"versions":token}))
            }
            Self::Alert(a) => ("alert", json!({"finding":a})),
            Self::Action(a) => (
                "operation",
                json!({"actionId":a.id,"operation":a.kind,"status":a.status,
                "durationMs":a.finished.saturating_duration_since(a.started).as_millis() as u64}),
            ),
        };
        match self {
            Self::Setup(s) | Self::Close(s, ..) if focused => {
                data["scope"] = json!("same_target_protocol");
                data["sameLogicalOutbound"] = json!(s.same_route);
            }
            Self::Setup(_) | Self::Close(..) | Self::Unlinked(_) => {
                data["scope"] = json!("flow")
            }
            Self::Action(_) => data["scope"] = json!("this_grant"),
            _ => data["scope"] = json!("controller"),
        }
        data["atMs"] = json!(at);
        data["type"] = json!(kind);
        data
    }
}

pub(super) fn report(s: &Snapshot, r: &Request, limit: usize) -> Value {
    let focused = s.selected.is_some();
    let cutoff = s.wall.saturating_sub(r.query.window.as_millis() as i64);
    let mut events = Vec::new();
    for item in s.samples.iter().rev() {
        if focused || !item.opened() || item.conflict() {
            events.push((item.recorded, Event::Setup(item)));
        }
        if let Some((at, end, silent)) = item.closed
            && (focused || meaningful(end, silent))
        {
            events.push((at, Event::Close(item, end, silent)));
        }
    }
    for c in &s.unlinked {
        if meaningful(c.end_reason, c.silent) {
            events.push((c.closed_at_ms, Event::Unlinked(c)));
        }
    }
    for change in &s.changes {
        events.push((change.0, Event::Network(change)));
    }
    for alert in &r.alerts {
        events.push((alert.at_ms, Event::Alert(alert)));
    }
    for action in &r.executions {
        let at = s.wall_at(action.finished);
        events.push((at, Event::Action(action)));
    }
    events.retain(|(at, _)| (cutoff..=s.wall).contains(at));
    events.sort_by_key(|(at, _)| *at);
    let total = events.len();
    let page: Vec<_> = events
        .into_iter()
        .skip(total.saturating_sub(limit))
        .map(|(at, e)| e.describe(at, focused))
        .collect();
    json!({"events":page,"matchingEvents":total,"truncated":total>limit,"order":"oldest_first",
        "scope":if focused{"target_and_controller"}else{"incidents_and_controller"},
        "limits":["bounded_history","controller_events_are_context_only","operations_same_grant_unexpired","no_causality_inferred"]})
}
