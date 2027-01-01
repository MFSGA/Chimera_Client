//! Deterministic, advisory policies. Observations cannot authorize a probe or a write.
use super::{
    intelligence,
    store::{Event, EventKind},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Copy, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum Policy {
    Observe,
    #[default]
    Diagnose,
    AssistedRepair,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(super) enum Signal {
    RollbackUnverified,
    ActionUnverified,
    RolledBack,
    SwitchChurn,
    NetworkUnavailable,
    TunStopped,
    DnsUnavailable,
    ProviderLoss,
    NetworkDegraded,
    DnsDegraded,
    RepeatedFailure,
    ServiceChecksFailed,
    LogBurst,
    Recovered,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(super) enum Severity {
    Critical,
    Warning,
    Notice,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Finding {
    pub kind: Signal,
    pub evidence: &'static str,
    pub samples: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clusters: Option<u8>,
    pub awaiting_confirmation: bool,
}

impl Signal {
    pub(super) fn with(self, evidence: &'static str, samples: u64) -> Finding {
        Finding {
            kind: self,
            evidence,
            samples,
            clusters: (self == Signal::RepeatedFailure).then_some(1),
            awaiting_confirmation: false,
        }
    }
}

impl Finding {
    pub(super) fn severity(self) -> Severity {
        use Signal::*;
        if self.awaiting_confirmation {
            return Severity::Notice;
        }
        match self.kind {
            RollbackUnverified | ActionUnverified | NetworkUnavailable
            | DnsUnavailable | TunStopped => Severity::Critical,
            LogBurst | Recovered => Severity::Notice,
            _ => Severity::Warning,
        }
    }
    fn checks(self) -> (&'static [&'static str], &'static str) {
        use Signal::*;
        match self.kind {
            RolledBack | RollbackUnverified | ActionUnverified | SwitchChurn => (
                &["get_status", "list_proxies", "get_config"],
                "confirm_current_state_locally_before_retry",
            ),
            NetworkUnavailable | NetworkDegraded => (
                &["get_status", "list_connection_failures"],
                "wait_for_network_then_check_new_traffic",
            ),
            TunStopped => (
                &["get_tun_status", "get_config"],
                "verify_os_routes_locally",
            ),
            ProviderLoss => (
                &["list_proxy_providers", "list_proxies"],
                "compare_subscription_members_locally",
            ),
            DnsUnavailable | DnsDegraded => (
                &["get_dns_health", "inspect_dns_privacy"],
                "check_fresh_dns_observations",
            ),
            ServiceChecksFailed => (
                &["get_status", "get_dns_health"],
                "review_service_status_and_access",
            ),
            RepeatedFailure => match self.evidence {
                "inspect_dns_health" => (
                    &["get_dns_health", "inspect_dns_privacy"],
                    "check_fresh_dns_observations",
                ),
                "inspect_group_health" | "inspect_proxy_path" => (
                    &["list_proxies", "list_proxy_providers"],
                    "compare_same_group_and_recheck_original_target",
                ),
                "review_routing_policy" => (
                    &["list_rules", "explain_route"],
                    "compare_target_and_controls",
                ),
                "verify_proxy_credentials_locally" | "inspect_tls_configuration" => {
                    (
                        &["list_connection_failures"],
                        "review_credentials_or_tls_locally",
                    )
                }
                _ => (
                    &[
                        "list_connection_failures",
                        "diagnose_failure",
                        "get_incident_timeline",
                        "analyze_app_impact",
                    ],
                    "verify_same_flow_and_check_for_recurrence",
                ),
            },
            Recovered => (&[], "observe"),
            LogBurst => (
                &["get_recent_logs", "diagnose_network"],
                "corroborate_log_category_with_current_evidence",
            ),
        }
    }
}

pub(super) fn findings(snapshot: &Value, history: &[Event]) -> Vec<Finding> {
    use Signal::*;
    let mut out = Vec::new();
    let now = snapshot["capturedAtMs"].as_i64().unwrap_or_default();
    match snapshot["phase"].as_str() {
        Some("waitingForNetwork") => {
            out.push(NetworkUnavailable.with("waiting_for_network", 1))
        }
        Some("degraded") => out.push(NetworkDegraded.with("runtime_degraded", 1)),
        _ => {}
    }
    match snapshot["dnsStatus"].as_str() {
        Some("degraded") => out.push(DnsDegraded.with("passive_dns", 1)),
        Some("unavailable") => out.push(DnsUnavailable.with("passive_dns", 1)),
        _ => {}
    }
    // Never count rereads of the same cluster. A later open weakens the signal.
    for cluster in snapshot["clusters"]
        .as_array()
        .into_iter()
        .flatten()
        .take(12)
    {
        let Some(at) = cluster["lastAtMs"].as_i64() else {
            continue;
        };
        if cluster["laterOpened"] != false
            || !(0..=120_000).contains(&now.saturating_sub(at))
            || cluster["recentCount"].as_u64().unwrap_or(0) < 3
        {
            continue;
        }
        let ranked;
        let top = if cluster["rankedCauses"].is_array() {
            &cluster["rankedCauses"][0]
        } else {
            ranked = intelligence::rank(cluster);
            &ranked[0]
        };
        // Only a homogeneous cluster can use recentCount as same-stage evidence.
        let samples = cluster["recentCount"].as_u64().unwrap_or(0);
        let cause = top["signal"].as_str().unwrap_or_default();
        if matches!(cause, "rejected" | "proxyPolicy" | "conflict" | "unknown")
            || top["confidence"] != "high"
        {
            continue;
        }
        let step = super::insight::next_step(cause);
        if step == "no_failure_inferred" {
            continue;
        }
        // A proxy failure alone cannot identify a manual group. Keep the
        // cluster count even when several failures suggest the same check.
        let step = if step == "inspect_group_health" && cause != "groupSelection" {
            "inspect_proxy_path"
        } else {
            step
        };
        if let Some(prior) = out
            .iter_mut()
            .find(|f| f.kind == RepeatedFailure && f.evidence == step)
        {
            prior.samples = prior.samples.saturating_add(samples);
            prior.clusters = prior.clusters.map(|n| n + 1);
        } else {
            out.push(RepeatedFailure.with(step, samples));
        }
    }
    let recent = history
        .iter()
        .filter(|e| (0..300).contains(&(now / 1000).saturating_sub(e.at)));
    let changes = recent
        .clone()
        .filter(|e| {
            matches!(e.kind, EventKind::Switch | EventKind::Repair)
                && e.verified != Some(false)
        })
        .count();
    if changes >= 3 {
        out.push(SwitchChurn.with("recent_selection_operations", changes as u64));
    }
    let failures = recent
        .filter(|e| matches!(e.kind, EventKind::Service | EventKind::Chain))
        .take_while(|e| e.verified == Some(false))
        .count();
    if failures >= 3 {
        out.push(
            ServiceChecksFailed
                .with("unmatched_comparisons_across_services", failures as u64),
        );
    }
    out
}

pub(super) fn plan(policy: Policy, mut findings: Vec<Finding>) -> Value {
    // Highest-risk blocker first. Avoid proposing a switch during a platform incident.
    findings.sort_by_key(|f| (f.severity(), f.kind, std::cmp::Reverse(f.samples)));
    let mut result = json!({"policy":policy,"execution":"advisory_only","findings":findings,
        "nextStep":"observe","readOnlyChecks":[],"proposedActions":[]});
    if let Some(first) = findings.first() {
        result["severity"] = json!(first.severity());
        if !matches!(policy, Policy::Observe) {
            let (checks, verify) = first.checks();
            result["nextStep"] = if first.awaiting_confirmation {
                json!("await_fresh_evidence")
            } else {
                json!(first.evidence)
            };
            result["readOnlyChecks"] = json!(checks);
            result["verify"] = json!(verify);
            result["stopIf"] = json!([
                "stale_or_conflicting_evidence",
                "recovery",
                "scope_not_granted"
            ]);
            if matches!(policy, Policy::AssistedRepair)
                && first.kind == Signal::RepeatedFailure
                && first.evidence == "inspect_group_health"
                && first.clusters == Some(1)
                && findings.iter().all(|f| {
                    f.evidence == first.evidence || f.kind == Signal::LogBurst
                })
            {
                result["proposedActions"] = json!([
                    {"tool":"check_node_health","requires":"chimera:probe","onlyIf":"user_requests_fixed_target_comparison"},
                    {"tool":"plan_node_switch","requires":"chimera:probe","onlyIf":"fresh_verified_same_group_backup"},
                    {"tool":"prepare_action","kind":"repair_route","requires":"chimera:probe chimera:operate",
                     "onlyIf":"reviewed_failed_current_and_verified_backup","requiresLocalApproval":true,
                     "verify":"action_status","rollback":"conditional_on_unchanged_selection"}
                ]);
            }
        }
    }
    result
}

#[test]
fn monitor_policy_suppresses_stale_recovered_and_denied_flows_and_blocks_switches() {
    let cluster = json!({"lastAtMs":220000,"count":4,"recentCount":4,"laterOpened":false,"signals":{"groupSelection":4}});
    let mut snapshot =
        json!({"capturedAtMs":230000,"clusters":[cluster],"dnsStatus":"unknown"});
    let plan_for = |s: &Value| plan(Policy::AssistedRepair, findings(s, &[]));
    let p = plan_for(&snapshot);
    assert_eq!(p["proposedActions"][2]["requiresLocalApproval"], true);
    assert_eq!(
        plan(Policy::Observe, findings(&snapshot, &[]))["readOnlyChecks"],
        json!([])
    );
    snapshot["clusters"] = json!([cluster, cluster]);
    let ambiguous = plan_for(&snapshot);
    assert_eq!(ambiguous["findings"][0]["clusters"], 2);
    assert_eq!(ambiguous["proposedActions"], json!([]));
    snapshot["clusters"] = json!([cluster]);
    snapshot["dnsStatus"] = json!("unavailable");
    let p = plan_for(&snapshot);
    assert_eq!(p["readOnlyChecks"][0], "get_dns_health");
    assert_eq!(p["proposedActions"], json!([]));
    snapshot["dnsStatus"] = json!("unknown");
    for (field, value) in [
        ("laterOpened", json!(true)),
        ("lastAtMs", json!(1)),
        ("recentCount", json!(1)),
        ("signals", json!({"groupSelection":3,"dnsFailure":1})),
        ("signals", json!({"rejected":4})),
        ("signals", json!({"conflict":4})),
    ] {
        snapshot["clusters"][0] = cluster.clone();
        snapshot["clusters"][0][field] = value;
        assert!(findings(&snapshot, &[]).is_empty());
    }
}
