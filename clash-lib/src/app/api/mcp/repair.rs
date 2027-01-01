//! Short-lived evidence from *approved* route repairs. Only rank candidates
//! which passed the new comparison. Never feed synthetic probes into Smart.
use std::{collections::VecDeque, sync::Mutex, time::Duration};

use serde_json::{Value, json};
use tokio::time::Instant;
use uuid::Uuid;

use super::providers::id;

const KEEP: usize = 64;
const WINDOW: Duration = Duration::from_secs(30 * 60);
const COOLDOWN: Duration = Duration::from_secs(5 * 60);

#[derive(PartialEq)]
struct Scope {
    grant: String,
    instance: Uuid,
    config: u64,
    network: u64,
    policy: u64,
    providers: String,
    group: Uuid,
    previous: Uuid,
    target: String,
    failure: String,
    phase: String,
}

fn failed(report: &Value, node: Uuid) -> Option<(&str, &str)> {
    let path = if node == id("DIRECT") {
        &report["direct"]
    } else {
        let key = node.to_string();
        report["nodes"]
            .as_array()?
            .iter()
            .find(|n| n["nodeId"] == key)?
    };
    let phase = path["phase"].as_str()?;
    if !matches!(phase, "dial" | "tls") {
        return None;
    }
    let status = path["status"].as_str()?;
    matches!(
        status,
        "dialFailed" | "refused" | "unreachable" | "tlsFailed" | "timedOut"
    )
    .then_some((phase, status))
}

impl Scope {
    fn from_report(grant: &str, selector: &Value, report: &Value) -> Option<Self> {
        let previous = report["currentId"].as_str()?.parse().ok()?;
        let (phase, failure) = failed(report, previous)?;
        let (_, providers) = selector["revision"].as_str()?.split_once('.')?;
        Some(Self {
            grant: grant.to_owned(),
            instance: report["instanceId"].as_str()?.parse().ok()?,
            config: report["configVersion"].as_u64()?,
            network: report["networkVersion"].as_u64()?,
            policy: report["policyVersion"].as_u64()?,
            providers: providers.to_owned(),
            group: report["groupId"].as_str()?.parse().ok()?,
            previous,
            target: report["target"].as_str()?.to_owned(),
            phase: phase.to_owned(),
            failure: failure.to_owned(),
        })
    }
}

struct Observation {
    at: Instant,
    scope: Scope,
    node: Uuid,
    improved: bool,
}

#[derive(Default)]
pub(super) struct Memory(Mutex<VecDeque<Observation>>);

impl Memory {
    // A readback or a failed recheck alone cannot establish a counterfactual.
    // Use the original path in the same second comparison as a control.
    pub(super) fn record(
        &self,
        grant: &str,
        selector: &Value,
        before: &Value,
        node: Uuid,
        after: &Value,
    ) -> &'static str {
        let Some(scope) = Scope::from_report(grant, selector, before) else {
            return "no_failed_baseline";
        };
        if after["currentId"] != node.to_string()
            || before["target"] != after["target"]
            || [
                "instanceId",
                "networkVersion",
                "configVersion",
                "policyVersion",
                "groupId",
            ]
            .iter()
            .any(|k| before[*k] != after[*k])
        {
            return "context_changed";
        }
        let improved = super::active::verified(after, node);
        if improved && failed(after, scope.previous).is_none() {
            return "no_control_failure";
        }
        if !improved && failed(after, node).is_none() {
            return "inconclusive";
        }
        let mut history = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if history.len() >= KEEP {
            history.pop_front();
        }
        history.push_back(Observation {
            at: Instant::now(),
            scope,
            node,
            improved,
        });
        if improved {
            "alternative_verified_control_failed"
        } else {
            "alternative_failed"
        }
    }

    pub(super) fn advice(
        &self,
        grant: &str,
        selector: &Value,
        report: &Value,
    ) -> Option<Value> {
        let scope = Scope::from_report(grant, selector, report)?;
        let mut candidates = Vec::new();
        let mut winner = None;
        let history = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for row in report["nodes"].as_array()? {
            if row["status"] != "verified" {
                continue;
            }
            let node = row["nodeId"].as_str()?.parse::<Uuid>().ok()?;
            if node == scope.previous {
                continue;
            }
            let mut good = 0usize;
            let mut bad = 0usize;
            let mut cooldown = false;
            for sample in
                history.iter().rev().take_while(|s| s.at.elapsed() < WINDOW)
            {
                if sample.node != node || sample.scope != scope {
                    continue;
                }
                if good + bad == 0 {
                    cooldown = !sample.improved && sample.at.elapsed() < COOLDOWN;
                }
                if sample.improved { good += 1 } else { bad += 1 }
            }
            // Favour repeatable outcomes, then the current measurement.
            // A single lucky result does not outrank an untried healthy path.
            let priority = if good >= 2 && good > bad {
                0
            } else if bad > good {
                2
            } else {
                1
            };
            let delay = row["elapsedMs"].as_u64()?;
            let score = (priority, delay);
            if !cooldown && winner.is_none_or(|(best, _)| score < best) {
                winner = Some((score, node));
            }
            candidates.push(json!({"nodeId":node,"improved":good,"failed":bad,"cooldown":cooldown,"elapsedMs":delay}));
        }
        Some(
            json!({"failure":scope.failure,"phase":scope.phase,"scope":"same_group_target_network_grant","windowSeconds":WINDOW.as_secs(),
            "recommendedId":winner.map(|(_,id)|id),"candidates":candidates,"requiresApproval":true}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_verified_pairs_affect_future_repair_order() {
        let memory = Memory::default();
        let (a, b, c) = (id("old"), id("fast"), id("stable"));
        let selector = json!({"revision":"1.9"});
        let before = json!({"currentId":a,"instanceId":Uuid::new_v4(),"groupId":id("group"),"target":"test",
            "configVersion":1,"policyVersion":2,"networkVersion":3,
            "nodes":[{"nodeId":a,"status":"timedOut","phase":"dial"},{"nodeId":b,"status":"verified","elapsedMs":2},{"nodeId":c,"status":"verified","elapsedMs":50}]});
        let mut after = before.clone();
        after["currentId"] = json!(c);
        let pick = |grant: &str, options: &Value, report: &Value| {
            memory.advice(grant, options, report).unwrap()["recommendedId"].clone()
        };
        assert_eq!(pick("g", &selector, &before), json!(b));
        for _ in 0..2 {
            memory.record("g", &selector, &before, c, &after);
        }
        assert_eq!(pick("g", &json!({"revision":"5.9"}), &before), json!(c));
        assert_eq!(pick("g", &json!({"revision":"5.10"}), &before), json!(b));
        assert_eq!(pick("other", &selector, &before), json!(b));
        let mut changed = before.clone();
        changed["nodes"][0]["phase"] = json!("tls");
        assert_eq!(pick("g", &selector, &changed), json!(b));
        changed["nodes"][0]["phase"] = json!("dial");
        changed["networkVersion"] = json!(4);
        assert_eq!(pick("g", &selector, &changed), json!(b));
        after["nodes"][0]["status"] = json!("verified");
        assert_eq!(
            memory.record("g", &selector, &before, c, &after),
            "no_control_failure"
        );
        after["nodes"][2]["phase"] = json!("tls");
        after["nodes"][2]["status"] = json!("tlsFailed");
        memory.record("g", &selector, &before, c, &after);
        assert_eq!(pick("g", &selector, &before), json!(b));
        let mut unavailable = before.clone();
        unavailable["nodes"][1]["status"] = json!("skipped");
        assert!(pick("g", &selector, &unavailable).is_null());
    }
}
