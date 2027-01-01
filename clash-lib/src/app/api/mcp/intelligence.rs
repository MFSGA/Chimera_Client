//! On-demand grouping. Destination, rule and outbound never leave this pass.
use crate::app::{
    dispatcher::RecentClosure,
    flow::PathExecutionOutcome,
    runtime_state::{DecisionVersions, StoredPathDecision},
};
use serde_json::{Value, json};
use std::collections::HashMap;

// From clash-rs 0b623aa9, clash-lib/src/app/api/mcp/suggest.rs (Apache-2.0).
const TWO_LEVEL_SLDS: &[&str] = &[
    "co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go", "gob",
];

/// Approximates the registrable domain without a public suffix list.
fn domain_suffix(host: &str) -> String {
    // Same approximation as upstream, without a labels Vec or join per flow.
    let host = host.trim_end_matches('.');
    let mut labels = host.rsplit('.');
    let tld = labels.next().unwrap_or_default();
    let Some(second) = labels.next() else {
        return host.to_ascii_lowercase();
    };
    let mut bytes = tld.len() + 1 + second.len();
    if tld.len() == 2
        && TWO_LEVEL_SLDS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(second))
        && let Some(third) = labels.next()
    {
        bytes += third.len() + 1;
    }
    host[host.len() - bytes..].to_ascii_lowercase()
}

fn destination(raw: &str) -> (String, Option<u16>) {
    if let Ok(addr) = raw.parse::<std::net::SocketAddr>() {
        return (addr.ip().to_string(), Some(addr.port()));
    }
    if raw.parse::<std::net::IpAddr>().is_ok() {
        return (raw.to_owned(), None);
    }
    let (host, port) = raw
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h, Some(p.parse().ok()?))))
        .unwrap_or((raw, None));
    (domain_suffix(host), port)
}

pub(crate) fn clusters<'a>(
    entries: impl Iterator<Item = &'a StoredPathDecision>,
    versions: DecisionVersions,
    closed: &[RecentClosure],
) -> Value {
    struct Cluster {
        flow: uuid::Uuid,
        at: i64,
        later: bool,
        count: usize,
        recent: usize,
        signals: Vec<(Option<crate::app::dispatcher::attribution::Cause>, usize)>,
    }
    let now = chrono::Utc::now().timestamp_millis();
    let mut groups = HashMap::new();
    let mut rows = Vec::new();
    for e in entries.take(128).filter(|e| e.current(versions)) {
        let d = &e.decision;
        let silent = d.outcome == PathExecutionOutcome::Connected
            && closed.iter().any(|c| c.flow_id == d.flow_id && c.silent);
        let Some(raw) = d
            .destination
            .as_deref()
            .filter(|s| !s.is_empty() && s.len() <= 320)
        else {
            continue;
        };
        let key = (destination(raw), &d.route.outbound, &d.route.rule);
        let (row, recovered) = groups.entry(key).or_insert((None, false));
        if d.outcome == PathExecutionOutcome::Connected && !silent {
            if row.is_none() {
                *recovered = true
            }
            continue;
        }
        let cause = (!silent).then(|| e.cause());
        let i = *row.get_or_insert_with(|| {
            rows.push(Cluster {
                flow: d.flow_id,
                at: d.recorded_at_ms,
                later: *recovered,
                count: 0,
                recent: 0,
                signals: Vec::new(),
            });
            rows.len() - 1
        });
        let item = &mut rows[i];
        item.count += 1;
        item.recent += usize::from(
            (0..=120_000).contains(&now.saturating_sub(d.recorded_at_ms)),
        );
        if let Some((_, n)) = item.signals.iter_mut().find(|(c, _)| *c == cause) {
            *n += 1
        } else {
            item.signals.push((cause, 1))
        }
    }
    rows.sort_by_key(|v| std::cmp::Reverse(v.count));
    Value::Array(rows.into_iter().take(12).map(|row|{
        let mut signals=json!({});
        for (cause,n) in row.signals {
            let label=cause.map(|c|json!(c)).unwrap_or_else(||json!("noResponse"));
            signals[label.as_str().unwrap_or("unknown")]=json!(n);
        }
        json!({"sampleFlowId":row.flow,"lastAtMs":row.at,"laterOpened":row.later,"count":row.count,"recentCount":row.recent,"signals":signals})
    }).collect())
}

// A confidence label describes support for an observation, not a probability.
pub(super) fn rank(cluster: &Value) -> Value {
    let mut rows: Vec<_> = cluster["signals"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(cause, n)| Some((cause.as_str(), n.as_u64()?)))
        .collect();
    rows.sort_unstable_by_key(|&(cause, count)| (std::cmp::Reverse(count), cause));
    let total = cluster["count"].as_u64().unwrap_or(0);
    let recovered = cluster["laterOpened"] == true;
    let conflict = rows.iter().any(|&(c, _)| c == "conflict");
    let mut ranked = Vec::with_capacity(3);
    for (cause, count) in rows.into_iter().take(3) {
        let step = super::insight::next_step(cause);
        let specific =
            !matches!(cause, "proxyEndpoint" | "proxyReply" | "noResponse")
                && step != "collect_more_evidence";
        let (confidence, reason, next) = if conflict {
            (
                "insufficient",
                "conflicting_identity",
                "verify_flow_identity",
            )
        } else if recovered {
            ("low", "later_connection_opened", "check_for_recurrence")
        } else if count <= total / 2 {
            ("low", "mixed_signals", "collect_more_evidence")
        } else if !specific {
            ("low", "ambiguous_stage", "compare_service_paths")
        } else if count >= 3 && count == total {
            ("high", "repeated_consistent_stage", step)
        } else {
            ("medium", "observed_stage", step)
        };
        ranked.push(json!({"signal":cause,"samples":count,"confidence":confidence,"reason":reason,"nextStep":next}));
    }
    Value::Array(ranked)
}

// Reuse Smart's penalty-first ranking. A live HTTP measurement already
// includes DNS-independent dial, TLS and response time; don't add them again.
pub(super) fn recommend(report: &mut Value, smart: Option<&Value>) {
    use crate::proxy::group::smart::policy;
    use std::time::Duration;
    let chain = !report["chainId"].is_null();
    let mut scores = Vec::new();
    let mut details = Vec::new();
    for (index, node) in report["nodes"].as_array().into_iter().flatten().enumerate()
    {
        if node["matched"] != true || (chain && index == 0) {
            continue;
        }
        let (Some(name), Some(ms)) =
            (node["nodeId"].as_str(), node["elapsedMs"].as_u64())
        else {
            continue;
        };
        let candidate = smart.and_then(|s| {
            s["alternatives"]
                .as_array()?
                .iter()
                .find(|v| v["id"] == name)
        });
        if smart.is_some() && candidate.is_none() {
            continue;
        }
        let penalty = candidate
            .and_then(|v| v["penalty"].as_u64())
            .unwrap_or(0)
            .min(u32::MAX as u64) as u32;
        let adjusted = candidate.and_then(|v| v["adjustedDelayMs"].as_u64());
        let delay = adjusted.map_or(ms, |d| ms.saturating_add(d) / 2);
        scores.push(policy::Candidate {
            name,
            alive: true,
            adjusted_delay: Some(Duration::from_millis(delay)),
            penalty,
            penalty_source: None,
        });
        details.push(json!({"id":name,"httpStatus":node["http"]["statusCode"],"serviceMs":ms,"smartDelayMs":adjusted,"penalty":penalty,"scoreMs":delay,"recent":candidate.map(|c|&c["recent"])}));
    }
    let winner = policy::choose(&scores, None, Duration::ZERO);
    let result = winner.map(|i| details[i].clone()).unwrap_or(Value::Null);
    report["status"] = json!(if winner.is_none() {
        "insufficient_evidence"
    } else {
        "candidate"
    });
    report["basis"] = json!(if smart.is_some() {
        "service_and_smart"
    } else if chain {
        "full_chain_alternative"
    } else {
        "service_sample"
    });
    report[if smart.is_some() || chain {
        "backup"
    } else {
        "bestMeasured"
    }] = result;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matched_service_and_smart_policy_are_both_required() {
        let mut r = json!({"nodes":[
         {"nodeId":"blocked","matched":false,"elapsedMs":1},
         {"nodeId":"unstable","matched":true,"elapsedMs":2},
         {"nodeId":"healthy","matched":true,"elapsedMs":45},
         {"nodeId":"outside","matched":true,"elapsedMs":3}
        ]});
        let smart = json!({"alternatives":[
         {"id":"blocked","penalty":0},
         {"id":"unstable","penalty":2,"adjustedDelayMs":5},
         {"id":"healthy","penalty":0,"adjustedDelayMs":55}
        ]});
        recommend(&mut r, Some(&smart));
        assert_eq!(r["backup"]["id"], "healthy");
        assert_eq!(r["backup"]["scoreMs"], 50);
        recommend(&mut r, Some(&json!({"alternatives":[]})));
        assert!(r["backup"].is_null());
    }
    #[test]
    fn ranked_signals_require_consistent_evidence() {
        for (signals, later, expected) in [
            (json!({"dnsTimeout":3}), false, "high"),
            (json!({"tlsHandshake":1}), false, "medium"),
            (json!({"noResponse":4}), false, "low"),
            (json!({"unknown":4}), false, "low"),
            (json!({"proxyEndpoint":5}), false, "low"),
            (json!({"dnsTimeout":3,"tlsHandshake":3}), false, "low"),
            (json!({"dnsFailure":4}), true, "low"),
            (json!({"dnsFailure":5,"conflict":1}), false, "insufficient"),
        ] {
            let count: u64 = signals
                .as_object()
                .unwrap()
                .values()
                .map(|v| v.as_u64().unwrap())
                .sum();
            let ranked =
                rank(&json!({"count":count,"signals":signals,"laterOpened":later}));
            assert_eq!(ranked[0]["confidence"], expected, "{ranked}");
        }
    }
}
