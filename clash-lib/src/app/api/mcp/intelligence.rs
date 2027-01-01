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
pub fn domain_suffix(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host;
    }
    let keep = if labels[n - 1].len() == 2 && TWO_LEVEL_SLDS.contains(&labels[n - 2])
    {
        3
    } else {
        2
    };
    labels[n - keep..].join(".")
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
        let cause = if silent {
            json!("noResponse")
        } else {
            json!(e.cause())
        };
        let i=*row.get_or_insert_with(||{
      rows.push(json!({"sampleFlowId":d.flow_id,"lastAtMs":d.recorded_at_ms,"laterOpened":*recovered,"count":0,"signals":{}}));
      rows.len()-1
   });
        let item = &mut rows[i];
        item["count"] = json!(item["count"].as_u64().unwrap_or(0) + 1);
        let count = &mut item["signals"][cause.as_str().unwrap_or("unknown")];
        *count = json!(count.as_u64().unwrap_or(0) + 1);
    }
    rows.sort_by_key(|v| std::cmp::Reverse(v["count"].as_u64()));
    rows.truncate(12);
    Value::Array(rows)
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
    let ranked=rows.into_iter().take(3).map(|(cause,count)|{
 let advice=super::insight::diagnosis(&json!({"attribution":{"cause":cause,"current":true}}));
 let step=advice["nextStep"].as_str().unwrap_or("collect_more_evidence");
 let specific=!matches!(cause,"proxyEndpoint"|"proxyReply"|"noResponse")&&step!="collect_more_evidence";
 let (confidence,reason,next)=if conflict{("insufficient","conflicting_identity","verify_flow_identity")}
 else if recovered{("low","later_connection_opened","check_for_recurrence")}
 else if count<=total/2{("low","mixed_signals","collect_more_evidence")}
 else if !specific{("low","ambiguous_stage","compare_service_paths")}
 else if count>=3 && count==total{("high","repeated_consistent_stage",step)}
 else{("medium","observed_stage",step)};
 json!({"signal":cause,"samples":count,"confidence":confidence,"reason":reason,"nextStep":next})
 }).collect();
    Value::Array(ranked)
}

#[cfg(test)]
mod tests {
    use super::*;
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
