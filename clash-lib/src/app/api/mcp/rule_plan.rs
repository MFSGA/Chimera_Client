//! Exact rule candidates only. Adapted from clash-rs 0b623aa9
//! mcp/suggest.rs::rule_line (Apache-2.0). Never infer a suffix or export
//! the original rule payload from traffic observed on this machine.
use std::net::IpAddr;

use axum::{
    Json, Router,
    http::{Method, StatusCode},
    routing::post,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    actions::{Result, error, send},
    providers::{destination, id},
    tools::ChimeraMcp,
};
use crate::{
    app::{
        api::handlers::provider::match_session,
        outbound::manager::ThreadSafeOutboundManager,
        router::{RoutePreview, ThreadSafeRouter, map_rule_type},
    },
    config::internal::rule::RuleType,
    session::{Network, SocksAddr},
};

const MAX_CONTROLS: usize = 8;

#[derive(Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ExactRule {
    /// A single explicit ASCII hostname or IP, without a port or wildcard.
    host: String,
    /// An existing group name provided by the user, or DIRECT.
    via: String,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Simulation {
    rule: ExactRule,
    /// Up to eight other synthetic destinations (host or host:port).
    #[serde(default)]
    controls: Vec<String>,
}

impl ExactRule {
    pub(super) fn line(&self) -> Option<String> {
        let via = &self.via;
        if via.is_empty()
            || via.len() > 128
            || via.trim() != via
            || matches!(via.as_str(), "GLOBAL" | "REJECT" | "REJECT-DROP" | "MATCH")
            || !via
                .chars()
                .all(|c| c.is_alphanumeric() || " _.-".contains(c))
        {
            return None;
        }
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            let prefix = if ip.is_ipv6() { 128 } else { 32 };
            return Some(format!("IP-CIDR,{ip}/{prefix},{via},no-resolve"));
        }
        if self.host.contains(':') {
            return None;
        }
        let SocksAddr::Domain(host, _) = destination(&self.host)? else {
            return None;
        };
        Some(format!("DOMAIN,{host},{via}"))
    }

    pub(super) async fn placement(&self, mcp: &ChimeraMcp) -> Result<Value> {
        let plan = simulate(
            mcp,
            Simulation {
                rule: self.clone(),
                controls: vec![],
            },
        )
        .await?;
        if plan["decision"] != "ready" {
            return Err(error(
                "Rule cannot be inserted. Run plan_rule and review the first match.",
            ));
        }
        Ok(plan)
    }
}

pub(super) async fn simulate(mcp: &ChimeraMcp, input: Simulation) -> Result<Value> {
    if input.controls.len() > MAX_CONTROLS
        || input.rule.line().is_none()
        || input.controls.iter().any(|c| destination(c).is_none())
    {
        return Err(error(
            "Expected an exact host or IP, a simple group name or DIRECT, and up to eight controls.",
        ));
    }
    let mode = mcp.read("/configs/mode").await?;
    if mode["effectiveMode"] != "rule" || mode["configuredMode"] != "rule" {
        return Err(error(
            "Rule previews require configured and effective rule mode.",
        ));
    }
    send(mcp, Method::POST, "/__mcp/plan-rule", json!(input)).await
}

pub(super) fn routes(
    outbound: ThreadSafeOutboundManager,
    router: ThreadSafeRouter,
) -> Router {
    let preview = move |Json(input): Json<Simulation>| async move {
        let invalid = StatusCode::UNPROCESSABLE_ENTITY;
        let rule = input.rule;
        let line = rule.line().ok_or(invalid)?;
        let via = outbound.get_outbound(&rule.via).await.ok_or(invalid)?;
        if rule.via != "DIRECT" && via.try_as_group_handler().is_none() {
            return Err(invalid);
        }
        let parsed = line.parse::<RuleType>().map_err(|_| invalid)?;
        let matcher =
            map_rule_type(parsed, None, None, None).map_err(|_| invalid)?;
        let primary = destination(&rule.host).ok_or(invalid)?;
        // A candidate is placed immediately before the fallback, preserving
        // every explicit earlier policy. No DNS, route mutation or probes.
        let mut placement = None;
        let mut decision = "ready";
        let mut cases = Vec::new();
        for (index, raw) in std::iter::once(&rule.host)
            .chain(&input.controls)
            .enumerate()
        {
            let addr = if index == 0 {
                primary.clone()
            } else {
                destination(raw).ok_or(invalid)?
            };
            for network in [Network::Tcp, Network::Udp] {
                let mut session = match_session(addr.clone());
                session.network = network;
                let mut row = json!({"sample":index,"network":if network==Network::Tcp{"tcp"}else{"udp"}});
                match router.preview_route(&mut session) {
                    RoutePreview::Incomplete(i, reason) => {
                        row["incomplete"] = json!({"index":i,"reason":reason});
                        if index == 0 {
                            decision = "incomplete";
                        }
                    }
                    RoutePreview::Implicit => {
                        row["implicit"] = json!(true);
                        if index == 0 {
                            decision = "explicit_fallback_required";
                        }
                    }
                    RoutePreview::Matched(i, matched) => {
                        let before = matched.target();
                        let fallback =
                            matched.type_name().eq_ignore_ascii_case("match")
                                && i + 1 == router.rule_types().len();
                        let protected = matched.interface().is_some()
                            || matches!(before, "REJECT" | "REJECT-DROP");
                        let applies =
                            fallback && !protected && matcher.apply(&session);
                        let after = if applies { matcher.target() } else { before };
                        row["before"] = json!({"index":i,"type":matched.type_name(),"outboundId":id(before)});
                        row["afterId"] = json!(id(after));
                        row["changed"] = json!(after != before);
                        if index == 0 {
                            if protected {
                                decision = "protected_policy";
                            } else if before == matcher.target() {
                                decision = "already_routed";
                            } else if !applies {
                                decision = "earlier_rule_wins";
                            } else {
                                placement = Some((i, id(before)));
                            }
                        }
                    }
                }
                cases.push(row);
            }
        }
        let mut result = json!({"rule":line,"decision":decision,"applied":false,
            "scope":"all_ports_synthetic","cases":cases,"viaId":id(&rule.via)});
        if decision == "ready" {
            let (i, old) = placement.ok_or(invalid)?;
            result["insertBeforeIndex"] = json!(i);
            result["fallbackId"] = json!(old);
        }
        Ok::<_, StatusCode>(Json(result))
    };
    Router::new().route("/__mcp/plan-rule", post(preview))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(host: &str) -> ExactRule {
        ExactRule {
            host: host.into(),
            via: "AI".into(),
        }
    }
    #[test]
    fn renders_only_single_exact_targets() {
        for (host, line) in [
            ("Api.Example.org.", "DOMAIN,api.example.org,AI"),
            ("192.0.2.3", "IP-CIDR,192.0.2.3/32,AI,no-resolve"),
            ("2001:db8::3", "IP-CIDR,2001:db8::3/128,AI,no-resolve"),
        ] {
            assert_eq!(rule(host).line().as_deref(), Some(line));
            let matcher =
                map_rule_type(line.parse().unwrap(), None, None, None).unwrap();
            assert!(matcher.apply(&match_session(destination(host).unwrap())));
            assert!(
                !matcher.apply(&match_session(
                    destination("other.example.org").unwrap()
                ))
            );
        }
        for raw in [
            "*.example",
            "api.example:443",
            "foo,REJECT",
            "https://example.org",
            "192.0.2.0/24",
        ] {
            assert!(rule(raw).line().is_none());
        }
        let mut spec = rule("example.org");
        spec.via = "AI,no-resolve".to_owned();
        assert!(spec.line().is_none());
    }
}
