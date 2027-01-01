// Route preview adapted from clash-rs 54577e31 (Apache-2.0).
use std::{collections::HashSet, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, Query},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    providers::{destination, id},
    tools::summary,
};
use crate::{
    Session,
    app::{
        api::handlers::provider::match_session,
        outbound::manager::ThreadSafeOutboundManager,
        router::{RoutePreview, ThreadSafeRouter},
    },
    proxy::{AnyOutboundHandler, OutboundType, group::smart::policy},
    session::Network,
};

pub(super) fn next_step(cause: &str) -> &'static str {
    match cause {
        "dnsTimeout" | "dnsFailure" | "noAddress" | "fakeIpMappingMissing" => {
            "inspect_dns_health"
        }
        "interfaceUnavailable"
        | "networkChanged"
        | "decisionChanged"
        | "outboundChanged" => "refresh_network_state",
        "proxyAuthentication" => "verify_proxy_credentials_locally",
        "tlsCertificate" | "tlsHandshake" => "inspect_tls_configuration",
        "proxyPolicy" | "rejected" | "outboundMissing" => "review_routing_policy",
        "targetUnreachable" | "targetRefused" => "check_destination_availability",
        "groupSelection" | "proxyEndpoint" | "proxyServer" | "proxyReply"
        | "poolNotReady" => "inspect_group_health",
        "localResources" => "inspect_local_resources",
        "opened" | "closed" | "controllerClosed" | "idleTimeout" => {
            "no_failure_inferred"
        }
        _ => "collect_more_evidence",
    }
}

// The original typed cause is authoritative. An opening does not verify a
// service, and another application cannot confirm a repair for this one.
fn retry_state(flow: &Value) -> &'static str {
    let evidence = &flow["attribution"];
    if evidence["current"] != true || evidence["certainty"] == "conflict" {
        return "inconclusive";
    }
    let context = &flow["context"];
    let later = &context["process"]["peersWithin120s"]["latestComparable"];
    if later.is_object() {
        return if later["sameName"] == false {
            "other_application"
        } else if later["sameName"] != true {
            "application_unknown"
        } else if later["cause"] != "opened" {
            "retry_failed"
        } else if context["protocol"] == "Udp" {
            "association_created"
        } else {
            "connection_opened"
        };
    }
    if evidence["related"]["laterOpened"] == true {
        "later_opening"
    } else {
        "no_retry_observed"
    }
}

fn context_step(flow: &Value, cause: &str) -> &'static str {
    let ctx = &flow["context"];
    let target = &ctx["dns"]["target"]["resolution"];
    let peers = &ctx["process"]["peersWithin120s"];
    if matches!(cause, "dnsFailure" | "dnsTimeout" | "noAddress") {
        if ctx["dns"]["target"]["stages"]["outbound"] == false
            && target != "unobserved"
        {
            return "compare_resolution_stages";
        }
        return match target.as_str() {
            Some("nx_domain") => "verify_target_name_and_dns_policy",
            Some("no_data") => "check_requested_address_family",
            Some("refused") => "review_resolver_policy",
            Some("serv_fail") => "check_resolver_availability",
            Some("partial" | "addresses" | "mixed") => "compare_resolution_stages",
            Some("unobserved")
                if matches!(
                    ctx["dns"]["otherDuringSetup"]["resolution"].as_str(),
                    Some(
                        "nx_domain"
                            | "no_data"
                            | "exchange_failed"
                            | "refused"
                            | "serv_fail"
                    )
                ) =>
            {
                "inspect_auxiliary_dns"
            }
            _ => next_step(cause),
        };
    }
    if matches!(cause, "directDial" | "dial" | "targetUnreachable") {
        if peers["otherNameOpened"].as_u64().is_some_and(|n| n > 0)
            && peers["sameNameOpened"] == 0
        {
            return "compare_application_settings";
        }
        if target == "addresses" || target == "partial" {
            return "check_transport_after_resolution";
        }
    }
    next_step(cause)
}

pub(super) fn diagnosis(flow: &Value) -> Value {
    let evidence = &flow["attribution"];
    let cause = evidence["cause"].as_str().unwrap_or("unknown");
    let retry = retry_state(flow);
    let step = if evidence["current"] == false {
        "refresh_snapshot"
    } else if evidence["certainty"] == "conflict" || cause == "conflict" {
        "verify_flow_identity"
    } else {
        match retry {
            "retry_failed" => "inspect_latest_failure",
            "other_application" | "application_unknown"
                if evidence["related"]["laterOpened"] == true =>
            {
                "verify_same_application"
            }
            "connection_opened" | "association_created" => "verify_service_response",
            "later_opening" => "check_for_recurrence",
            _ => context_step(flow, cause),
        }
    };
    let mut result = summary(
        flow,
        &[
            "flowId",
            "instanceId",
            "networkVersion",
            "policyVersion",
            "configVersion",
        ],
    );
    result["attribution"] =
        summary(evidence, &["cause", "certainty", "current", "related"]);
    result["decision"] = summary(
        &flow["decision"],
        &[
            "outcome",
            "failureKind",
            "outboundKind",
            "smart",
            "recordedAtMs",
        ],
    );
    if let Some(ctx) = flow.get("context") {
        let mut facts = summary(
            ctx,
            &[
                "status",
                "protocol",
                "inbound",
                "currentPhase",
                "process",
                "flowPath",
            ],
        );
        if let Some(dns) = ctx.get("dns") {
            facts["dns"] = dns.clone();
        }
        result["correlation"] = facts;
        result["repairCheck"] = json!({"status":retry,"serviceVerified":false});
    }
    result["nextStep"] = json!(step);
    result
}

#[derive(serde::Deserialize)]
struct Preview {
    target: String,
    mode: String,
    network: String,
    resolved_ip: Option<std::net::IpAddr>,
}

#[derive(serde::Deserialize)]
struct Backup {
    #[serde(default)]
    service: bool,
    target: Option<String>,
}

fn smart_view(report: &Value) -> Value {
    let mut view = summary(
        report,
        &[
            "scope",
            "network",
            "reason",
            "total",
            "truncated",
            "explanation",
        ],
    );
    view["predictedId"] = json!(report["selected"].as_str().map(id));
    view
}

fn smart_backup(report: &Value, service: bool) -> Value {
    let mut view = smart_view(report);
    let selected = report["selected"].as_str();
    // SmartDecision already orders candidates by penalty, adjusted delay and provider order.
    let alternatives: Vec<_> = report["candidates"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let name = entry["name"].as_str()?;
            if name == selected?
                || matches!(name, "DIRECT" | "REJECT" | "")
                || entry["eligible"] != true
                || entry["nested"] != false
                || entry["recent"]["penaltyRemainingMs"]
                    .as_u64()
                    .is_some_and(|ms| ms > 0)
                // Service recommendations require a fresh HTTP sample downstream.
                || (!service && !entry["probeDelayMs"].is_u64())
            {
                return None;
            }
            let mut result = summary(
                entry,
                &[
                    "probeDelayMs",
                    "adjustedDelayMs",
                    "penalty",
                    "penaltySource",
                    "recent",
                    "position",
                ],
            );
            result["id"] = json!(id(name));
            Some(result)
        })
        .take(if service { usize::MAX } else { 1 })
        .collect();
    view["backup"] = alternatives.first().cloned().unwrap_or(Value::Null);
    if service {
        view["alternatives"] = Value::Array(alternatives);
    }
    view
}

async fn manual_backup(
    outbound: &ThreadSafeOutboundManager,
    group: &AnyOutboundHandler,
) -> Result<Value, StatusCode> {
    let control = outbound
        .get_selector_control(group.name())
        .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
    let snapshot = control.inspect(64).await.ok_or(StatusCode::CONFLICT)?;
    let current = snapshot
        .members
        .get(snapshot.current)
        .ok_or(StatusCode::CONFLICT)?;
    let mut scores = outbound.diagnostic_scores(&snapshot.members).await;
    let mut names = HashSet::new();
    for (member, score) in snapshot.members.iter().zip(&mut scores) {
        if !names.insert(member.name()) {
            return Err(StatusCode::CONFLICT);
        }
        score.alive &= member.name() != current.name()
            && score.adjusted_delay.is_some()
            && member.try_as_group_handler().is_none()
            && !matches!(
                member.proto(),
                OutboundType::Direct | OutboundType::Reject
            );
    }
    let choice = policy::choose(&scores, None, Duration::ZERO).map(|i| {
        let score = scores[i];
        json!({
            "id": id(score.name),
            "penalty": score.penalty,
            "adjustedDelayMs": score.adjusted_delay.map(|d| d.as_millis())
        })
    });
    let after = control.inspect(64).await.ok_or(StatusCode::CONFLICT)?;
    if after.revision != snapshot.revision
        || after.provider_revisions != snapshot.provider_revisions
        || after.current != snapshot.current
    {
        return Err(StatusCode::CONFLICT);
    }
    Ok(
        json!({"currentId":id(current.name()),"backup":choice,"scope":"group_cached_probes","network":"tcp"}),
    )
}

async fn chain(
    outbound: &ThreadSafeOutboundManager,
    name: &str,
    session: &Session,
) -> Value {
    let Some(mut handler) = outbound.get_outbound(name).await else {
        return json!({"status":"outbound_missing","id":id(name)});
    };
    let mut hops = Vec::new();
    let mut seen = HashSet::new();
    let status = loop {
        if !seen.insert(handler.name().to_owned()) || hops.len() >= 16 {
            break "cycle_or_depth_limit";
        }
        let mut hop =
            json!({"id":id(handler.name()),"type":handler.proto().to_string()});
        let Some(group) = handler.try_as_group_handler() else {
            hops.push(hop);
            break "leaf";
        };
        if let Some(smart) = group.as_smart() {
            let report = json!(smart.decision(session.network, Some(session)).await);
            hop["smart"] = smart_view(&report);
            hops.push(hop);
            break "smart_preview";
        }
        if matches!(handler.proto(), OutboundType::Relay) {
            let members = group.get_proxies().await;
            let configured: Vec<_> = members
                .iter()
                .take(16)
                .map(|member| {
                    json!({
                        "id":id(member.name()),"type":member.proto().to_string()
                    })
                })
                .collect();
            hop["configuredHops"] = json!(configured);
            hop["truncated"] = json!(members.len() > 16);
            hops.push(hop);
            break "relay_topology";
        }
        hops.push(hop);
        if !matches!(
            handler.proto(),
            OutboundType::Selector | OutboundType::Fallback | OutboundType::UrlTest
        ) {
            break "dynamic_group";
        }
        let Some(next) = group.get_active_proxy().await else {
            break "selection_unavailable";
        };
        handler = next;
    };
    json!({"status":status,"hops":hops})
}

pub(super) fn routes(
    outbound: ThreadSafeOutboundManager,
    router: ThreadSafeRouter,
) -> Router {
    let manager = outbound.clone();
    let preview = move |Query(q): Query<Preview>| async move {
        let mut session =
            match_session(destination(&q.target).ok_or(StatusCode::BAD_REQUEST)?);
        session.resolved_ip = q.resolved_ip;
        session.network = match q.network.as_str() {
            "tcp" => Network::Tcp,
            "udp" => Network::Udp,
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        let mut view = json!({
            "scope":"synthetic","mode":q.mode,"network":q.network,
            "providedIp":q.resolved_ip.is_some(),"port":session.destination.port(),
            "source":"unspecified"
        });
        let target = match q.mode.as_str() {
            "global" => "GLOBAL",
            "direct" => "DIRECT",
            "rule" => match router.preview_route(&mut session) {
                RoutePreview::Matched(index, rule) => {
                    view["rule"] = json!({"index":index,"type":rule.type_name(),"interfaceRequired":rule.interface().is_some()});
                    rule.target()
                }
                RoutePreview::Incomplete(index, reason) => {
                    view["incomplete"] = json!({"index":index,"reason":reason});
                    return Ok(Json(view));
                }
                RoutePreview::Implicit => {
                    view["implicit"] = json!(true);
                    "MATCH"
                }
            },
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        view["route"] = chain(&manager, target, &session).await;
        Ok(Json(view))
    };
    let backup = move |Path(key): Path<Uuid>, Query(q): Query<Backup>| async move {
        let session = q
            .target
            .as_deref()
            .map(|s| {
                destination(s)
                    .map(match_session)
                    .ok_or(StatusCode::BAD_REQUEST)
            })
            .transpose()?;
        let group = outbound
            .diagnostic_group(key)
            .await
            .ok_or(StatusCode::NOT_FOUND)?;
        let mut report = if let Some(smart) =
            group.try_as_group_handler().and_then(|g| g.as_smart())
        {
            smart_backup(
                &json!(smart.decision(Network::Tcp, session.as_ref()).await),
                q.service,
            )
        } else if matches!(group.proto(), OutboundType::Selector) {
            manual_backup(&outbound, &group).await?
        } else {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        };
        report["groupId"] = json!(key);
        report["status"] = json!(if report["backup"].is_null() {
            "insufficient_evidence"
        } else {
            "candidate"
        });
        Ok::<_, StatusCode>(Json(report))
    };
    Router::new()
        .route("/__mcp/route", get(preview))
        .route("/__mcp/backup/{id}", get(backup))
}

// Limit advice to the same destination/outbound/version evidence already
// correlated by Attribution. Never expose a destination or generate broad rules.
pub(super) fn rule_advice(flow: &Value) -> Value {
    let evidence = &flow["attribution"];
    let same = evidence["related"]["sameCause"].as_u64().unwrap_or(0);
    let cause = evidence["cause"].as_str().unwrap_or("unknown");
    let action = if evidence["current"] != true
        || evidence["certainty"] == "conflict"
    {
        "refresh_evidence"
    } else if retry_state(flow) == "retry_failed" {
        "inspect_latest_failure"
    } else if evidence["related"]["laterOpened"] == true {
        match retry_state(flow) {
            "other_application" | "application_unknown" => "verify_same_application",
            "connection_opened" | "association_created" => "verify_service_response",
            _ => "observe_recovery",
        }
    } else if matches!(cause, "rejected" | "proxyPolicy") {
        "review_intentional_policy"
    } else if cause == "outboundMissing" {
        "repair_missing_rule_target"
    } else if context_step(flow, cause) == "compare_application_settings" {
        "compare_application_settings"
    } else if same >= 2
        && matches!(
            cause,
            "directDial" | "proxyEndpoint" | "proxyServer" | "targetUnreachable"
        )
    {
        "compare_exact_destination_before_changing_rule"
    } else {
        "keep_current_rules"
    };
    json!({"flowId":flow["flowId"],"cause":cause,"sameCause":same,"advice":action,"applied":false})
}

pub(super) fn privacy_review(state: &Value, config: &Value) -> Value {
    let mut checks = Vec::new();
    if config["mode"] == "direct" {
        checks.push("direct_mode");
    }
    if config["tun"]["enable"] == true {
        if state["tunStatus"] != "ready" {
            checks.push("verify_tun_readiness");
        }
        if config["tun"]["auto-route"] == false {
            checks.push("verify_manual_routes");
        }
    }
    if state["dnsStatus"] == "disabled" {
        checks.push("verify_system_resolver_path");
    }
    if config["ipv6"] == true {
        checks.push("verify_ipv6_egress");
    }
    json!({"scope":"passive","publicIpChecked":false,"dnsEgressChecked":false,"leakConfirmed":null,"review":checks})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::api::mcp::{providers::fixture, tools::ChimeraMcp};

    #[tokio::test]
    async fn offline_preview_respects_order_and_stops_on_missing_facts() {
        let dir = tempfile::tempdir().unwrap();
        let mcp = ChimeraMcp {
            api: fixture(dir.path()).await,
        };
        for (target, network, index) in [
            ("example.test", "tcp", 0),
            ("other.test", "udp", 1),
            ("192.0.2.3", "tcp", 2),
        ] {
            let path =
                format!("/__mcp/route?mode=rule&network={network}&target={target}");
            let result = mcp.read(&path).await.unwrap();
            assert_eq!(result["rule"]["index"], index);
            assert_eq!(result["route"]["status"], "leaf");
            assert!(!result.to_string().contains(target));
        }
        for (target, reason) in [
            ("other.test", "ip_required"),
            ("198.51.100.1", "process_required"),
        ] {
            let path = format!("/__mcp/route?mode=rule&network=tcp&target={target}");
            let result = mcp.read(&path).await.unwrap();
            assert_eq!(result["incomplete"]["reason"], reason);
            assert!(result.get("route").is_none());
        }
        for (mode, count) in [("global", 2), ("direct", 1)] {
            let path =
                format!("/__mcp/route?mode={mode}&network=tcp&target=other.test");
            let result = mcp.read(&path).await.unwrap();
            assert_eq!(result["route"]["hops"].as_array().unwrap().len(), count);
            assert!(result.get("rule").is_none());
        }
    }

    #[test]
    fn retry_feedback_requires_the_same_application_and_service_verification() {
        let mut flow = json!({"attribution":{"cause":"directDial","current":true,
            "related":{"sameCause":2,"laterOpened":true}},"context":{"protocol":"Tcp",
                "process":{"peersWithin120s":{"latestComparable":{"sameName":false,"cause":"opened"}}}}});
        assert_eq!(diagnosis(&flow)["nextStep"], "verify_same_application");
        assert_eq!(rule_advice(&flow)["advice"], "verify_same_application");
        flow["context"]["process"]["peersWithin120s"]["latestComparable"]["sameName"] =
            json!(true);
        assert_eq!(diagnosis(&flow)["nextStep"], "verify_service_response");
        flow["context"]["protocol"] = json!("Udp");
        assert_eq!(
            diagnosis(&flow)["repairCheck"]["status"],
            "association_created"
        );
        flow["context"]["process"]["peersWithin120s"]["latestComparable"]["cause"] =
            json!("dnsFailure");
        assert_eq!(diagnosis(&flow)["nextStep"], "inspect_latest_failure");
        flow["attribution"]["current"] = json!(false);
        assert_eq!(diagnosis(&flow)["repairCheck"]["status"], "inconclusive");
    }

    #[test]
    fn stale_and_recovered_failures_do_not_blame_current_nodes() {
        let mut flow = json!({"attribution":{"cause":"proxyEndpoint","current":false,"certainty":"limited","related":{"laterOpened":true}},"lifecycle":{"host":"secret.example"}});
        assert_eq!(diagnosis(&flow)["nextStep"], "refresh_snapshot");
        flow["attribution"]["current"] = json!(true);
        assert_eq!(diagnosis(&flow)["nextStep"], "check_for_recurrence");
        flow["attribution"]["related"]["laterOpened"] = json!(false);
        assert_eq!(diagnosis(&flow)["nextStep"], "inspect_group_health");
        flow["attribution"]["certainty"] = json!("conflict");
        assert_eq!(diagnosis(&flow)["nextStep"], "verify_flow_identity");
        assert!(!diagnosis(&flow).to_string().contains("secret.example"));
    }

    #[test]
    fn smart_recommendation_requires_measured_eligible_alternative() {
        let mut report = json!({"selected":"private-primary","candidates":[
            {"name":"private-primary","eligible":true,"nested":false,"probeDelayMs":2},
            {"name":"private-penalty","eligible":true,"nested":false,"probeDelayMs":1,"recent":{"penaltyRemainingMs":123}},
            {"name":"private-down","eligible":false,"nested":false,"probeDelayMs":3},
            {"name":"private-group","eligible":true,"nested":true,"probeDelayMs":4},
            {"name":"private-unknown","eligible":true,"nested":false,"probeDelayMs":null},
            {"name":"DIRECT","eligible":true,"nested":false,"probeDelayMs":1}
        ]});
        assert!(smart_backup(&report, false)["backup"].is_null());
        let service = smart_backup(&report, true);
        let mut measured = json!({"nodes":[{"nodeId":id("private-unknown"),"matched":true,"elapsedMs":27}]});
        super::super::intelligence::recommend(&mut measured, Some(&service));
        assert_eq!(measured["backup"]["scoreMs"], 27);
        measured["nodes"][0]["matched"] = json!(false);
        super::super::intelligence::recommend(&mut measured, Some(&service));
        assert!(measured["backup"].is_null());
        report["candidates"].as_array_mut().unwrap().push(json!({"name":"private-backup","eligible":true,"nested":false,"probeDelayMs":30,"penalty":1}));
        let view = smart_backup(&report, false);
        assert_eq!(view["backup"]["id"], json!(id("private-backup")));
        assert!(!view.to_string().contains("private-"));
    }
}

#[cfg(test)]
mod advice_tests {
    use super::*;
    #[test]
    fn advice_never_overrides_recovery_or_policy() {
        let mut flow = json!({"attribution":{"current":true,"cause":"directDial","related":{"sameCause":2,"laterOpened":false}}});
        assert_eq!(
            rule_advice(&flow)["advice"],
            "compare_exact_destination_before_changing_rule"
        );
        flow["attribution"]["related"]["laterOpened"] = json!(true);
        assert_eq!(rule_advice(&flow)["advice"], "observe_recovery");
        flow["attribution"]["current"] = json!(false);
        assert_eq!(rule_advice(&flow)["advice"], "refresh_evidence");
        assert_eq!(
            rule_advice(&json!({"attribution":{"current":true,"cause":"rejected"}}))
                ["advice"],
            "review_intentional_policy"
        );
    }
    #[test]
    fn passive_review_cannot_claim_a_leak() {
        let report = privacy_review(
            &json!({"tunStatus":"inactive","dnsStatus":"disabled"}),
            &json!({"mode":"direct","tun":{"enable":true,"auto-route":false}}),
        );
        assert!(report["leakConfirmed"].is_null());
        assert_eq!(report["review"].as_array().unwrap().len(), 4);
    }
}
