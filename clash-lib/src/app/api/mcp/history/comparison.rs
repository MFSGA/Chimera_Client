//! Compare association/dial outcomes, never claim that a change repaired a
//! service. A proposal time or an open pre-existing socket is not a retry.
use serde_json::{Value, json};
use tokio::time::Instant;
use uuid::Uuid;

use super::super::store::EventKind;
use super::{Execution, Request, Sample, Snapshot, impact::Stats};

#[derive(Default)]
struct Side {
    counts: Stats,
    setup: Vec<u64>,
}

impl Side {
    fn push(&mut self, mut s: Sample, cutoff: Option<i64>) {
        // Tracker bytes have no individual timestamps. Before an intervention,
        // only a connection already closed can be used as reply evidence.
        if let Some(cutoff) = cutoff
            && s.closed.is_none_or(|(at, _, _)| at >= cutoff)
        {
            s.received = None;
            s.closed = None;
        }
        self.counts.record(&s);
        if s.opened()
            && let Some(t) = s.setup_us()
        {
            self.setup.push(t);
        }
    }

    fn median(&mut self) -> Option<u64> {
        let n = self.setup.len();
        if n == 0 {
            return None;
        }
        let (left, mid, _) = self.setup.select_nth_unstable(n / 2);
        if n.is_multiple_of(2) {
            Some(mid.midpoint(*left.iter().max()?))
        } else {
            Some(*mid)
        }
    }
}

fn skip(reason: &str) -> Value {
    json!({"status":"not_comparable","reason":reason,"serviceVerified":false,"causalityProven":false})
}

fn rate(c: &Stats) -> Option<i64> {
    (c.attempts > 0).then(|| (c.failed() * 10000 / c.attempts) as i64)
}

fn compare(
    anchor: &Sample,
    mut before: Side,
    mut after: Side,
    app_matched: bool,
    other_operations: usize,
) -> Value {
    let t1 = before.median();
    let t2 = after.median();
    let b = &before.counts;
    let a = &after.counts;
    let delta = rate(a).zip(rate(b)).map(|(a, b)| a - b);
    let repeated = b.attempts >= 2 && a.attempts >= 2;
    let signal = if a.attempts == 0 {
        "no_post_observation"
    } else if other_operations != 0 {
        "other_operations_in_window"
    } else if !app_matched {
        "target_only"
    } else if !repeated {
        "single_or_sparse_observations"
    } else if a.failed() == a.attempts && b.opened == 0 {
        "persisting_dial_failures"
    } else if delta.is_some_and(|d| d > 0) {
        "more_dial_failures"
    } else if a.errors > 0 || a.silent > 0 {
        "post_transfer_concerns"
    } else if delta.is_some_and(|d| d < 0) {
        "fewer_dial_failures"
    } else {
        "unchanged_dial_failure_rate"
    };
    let status = if a.attempts == 0 {
        "awaiting_retry"
    } else {
        "observed"
    };
    json!({"status":status,"signal":signal,"protocol":anchor.protocol,"processKey":anchor.key(),
        "scope":if app_matched{"same_target_protocol_outbound_and_process_key"}else{"same_target_protocol_and_outbound_only"},
        "before":b.summary(),"after":a.summary(),
        "beforeMedianOpenUs":t1,"afterMedianOpenUs":t2,
        "deltaMedianOpenUs":t1.zip(t2).map(|(x,y)|y as i64-x as i64),
        "deltaDialFailureBasisPoints":delta,"otherOperationsInWindow":other_operations,
        "serviceVerified":false,"causalityProven":false,
        "limits":["bounded_non_random_sample","basename_keys_can_collide","udp_association_only",
            "setup_is_not_rtt","pre_action_bytes_only_for_already_closed_flows",
            "other_grants_and_external_changes_not_observable","received_bytes_are_not_service_verification"]})
}

fn eligible(s: &Sample) -> bool {
    s.comparable() && !s.conflict() && s.same_route
}

impl Snapshot {
    pub(super) fn wall_at(&self, t: Instant) -> i64 {
        self.wall
            .saturating_sub(self.now.saturating_duration_since(t).as_millis() as i64)
    }
}

pub(super) fn manual(s: &Snapshot, anchor: &Sample, after_id: Uuid) -> Value {
    let Some(next) = s.samples.iter().find(|a| a.id == after_id) else {
        return skip("after_flow_missing_stale_or_different_target_or_protocol");
    };
    if !eligible(anchor) || !eligible(next) {
        return skip("different_logical_outbound_or_invalid_attempt");
    }
    if anchor.id == after_id || next.started.is_none_or(|t| t <= anchor.at) {
        return skip("retry_not_strictly_later");
    }
    if anchor.app.zip(next.app).is_some_and(|(a, b)| a != b) {
        return skip("different_applications");
    }
    let mut before = Side::default();
    let mut after = Side::default();
    before.push(*anchor, next.started.map(|t| s.wall_at(t)));
    after.push(*next, None);
    let mut result = compare(
        anchor,
        before,
        after,
        anchor.app.is_some() && anchor.app == next.app,
        0,
    );
    // Manual pairs do not inspect operation receipts.
    result["otherOperationsInWindow"] = Value::Null;
    result["mode"] = json!("manual_pair");
    result["afterFlowId"] = json!(after_id);
    result
}

fn applicable(a: &Execution, s: &Snapshot) -> bool {
    match (a.kind, a.status) {
        (EventKind::Switch, "selection_verified")
        | (EventKind::Repair, "selection_and_tls_verified") => {
            a.group.is_some() && a.group == s.group
        }
        (EventKind::Mode | EventKind::Config, "verified")
        | (EventKind::Dns, "dns_reset") => true,
        _ => false,
    }
}

pub(super) fn approved(
    s: &Snapshot,
    r: &Request,
    anchor: &Sample,
    id: Uuid,
) -> Value {
    let Some(action) = r.executions.iter().find(|e| e.id == id) else {
        return skip("no_current_execution_receipt");
    };
    let (config, policy, network, _) = s.versions;
    if action.versions != (config, policy, network) {
        return skip("versions_changed");
    }
    if !applicable(action, s) {
        return skip("action_unverified_rolled_back_or_out_of_scope");
    }
    let window = r.query.window;
    let start = action.started;
    let end = action.finished;
    if !eligible(anchor)
        || anchor.at >= start
        || start.duration_since(anchor.at) > window
    {
        return skip("anchor_not_in_before_window");
    }

    let mut before = Side::default();
    let mut after = Side::default();
    let mut other_app = 0;
    let mut unrelated = 0;
    let mut overlapping = 0;
    let mut unobserved = 0;
    let cutoff = s.wall_at(start);
    for sample in &s.samples {
        if start.saturating_duration_since(sample.at) > window
            || sample.at.saturating_duration_since(end) > window
        {
            continue;
        }
        if !eligible(sample) {
            unrelated += 1;
            continue;
        }
        if anchor.app.is_some() && sample.app != anchor.app {
            other_app += 1;
            continue;
        }
        if sample.at < start {
            before.push(*sample, Some(cutoff));
        } else if let Some(t) = sample.started {
            if t > end {
                after.push(*sample, None);
            } else {
                overlapping += 1;
            }
        } else {
            unobserved += 1;
        }
    }
    let other = r
        .executions
        .iter()
        .filter(|e| {
            e.id != id
                && start.saturating_duration_since(e.finished) <= window
                && e.started.saturating_duration_since(end) <= window
                && !matches!(e.kind, EventKind::Probe)
        })
        .count();
    let mut result = compare(anchor, before, after, anchor.app.is_some(), other);
    result["mode"] = json!("approved_action");
    result["action"] = json!({"id":id,"kind":action.kind,"status":action.status,"startedAtMs":cutoff,
        "finishedAtMs":s.wall_at(end),"observedAfterMs":s.now.saturating_duration_since(end).min(window).as_millis() as u64});
    result["excluded"] = json!({"overlapping":overlapping,"missingStart":unobserved,
        "otherOrUnknownApplication":other_app,"otherOutboundOrInvalid":unrelated});
    result
}
