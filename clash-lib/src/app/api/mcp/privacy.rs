//! Passive counterpart of clash-rs 54577e31 dns_egress. Dynamic routes
//! remain unknown until real path evidence is available.
use crate::app::dns::{DnsHealthSnapshot, ThreadSafeDNSResolver};
use axum::{Json, Router, routing::get};
use serde_json::{Value, json};

pub(in crate::app::api) fn routes(resolver: ThreadSafeDNSResolver) -> Router {
    Router::new().route(
        "/__mcp/dns-privacy",
        get(move || async move { Json(report(resolver.dns_health_snapshot())) }),
    )
}

fn report(snapshot: Option<DnsHealthSnapshot>) -> Value {
    let mut paths = Vec::new();
    let mut plain_direct = 0;
    let mut plain_other = 0;
    let mut encrypted = 0;
    let mut unknown = 0;
    let mut ecs = 0;
    let mut total = 0;
    let mut recent_direct = 0;
    let mut dynamic = 0;
    for group in snapshot.iter().flat_map(|s| &s.groups) {
        let role = match group.name.as_str() {
            "main" | "fallback" | "policy" | "bootstrap" | "proxy_server"
            | "direct" | "dhcp" => group.name.as_str(),
            _ => "auxiliary",
        };
        for upstream in &group.upstreams {
            total += 1;
            let p = upstream.privacy;
            let transport = p.transport.unwrap_or("unknown");
            let route = p.route.unwrap_or("unknown");
            if route != "direct" {
                dynamic += 1;
            }
            let risk = match (transport, route) {
                ("udp" | "tcp", "direct") => {
                    plain_direct += 1;
                    if upstream.last_success_at.is_some()
                        && upstream.status
                            == crate::app::dns::DnsHealthStatus::Healthy
                    {
                        recent_direct += 1;
                    }
                    "review_direct_plaintext"
                }
                ("tcp" | "udp", _) => {
                    plain_other += 1;
                    "verify_plaintext_route"
                }
                ("dot" | "doh", _) => {
                    encrypted += 1;
                    "encrypted_transport"
                }
                _ => {
                    unknown += 1;
                    "verify_resolver"
                }
            };
            if p.ecs {
                ecs += 1;
            }
            if paths.len() < 64 {
                paths.push(json!({"role":role,"transport":transport,"route":route,"configuredEcs":p.ecs,"health":upstream.status,"assessment":risk}));
            }
        }
    }
    json!({"scope":"passive_runtime_profiles","status":if total==0{"unavailable"}else if unknown>0 || dynamic>0{"partial"}else{"classified"},
        "total":total,"unresolvedRoutes":dynamic,"directPlaintext":plain_direct,"healthyDirectPlaintext":recent_direct,"otherPlaintext":plain_other,"encrypted":encrypted,"unknown":unknown,"configuredEcs":ecs,
        "paths":paths,"truncated":total>64,"dnsEgressChecked":false,"leakConfirmed":null,
        "limitations":["no_packet_capture","dynamic_paths_unresolved","missing_named_outbound_may_fall_back_to_direct","incoming_ecs_not_observed"]})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::{
        DnsGroupHealth, DnsHealthStatus, DnsUpstreamHealth, health::PrivacyProfile,
    };
    #[test]
    fn privacy_is_bounded_and_never_infers_leaks_from_transport() {
        let mut snapshot = DnsHealthSnapshot::disabled();
        snapshot.enabled = true;
        let upstream = |transport, route, ecs| DnsUpstreamHealth {
            server: "private-server".into(),
            status: DnsHealthStatus::Healthy,
            successes: 1,
            failures: 0,
            consecutive_failures: 0,
            last_success_at: Some(1),
            last_failure_at: None,
            last_error: Some("private-error".into()),
            privacy: PrivacyProfile {
                transport: Some(transport),
                route: Some(route),
                ecs,
            },
        };
        let mut upstreams = vec![
            upstream("udp", "direct", true),
            upstream("tcp", "rules", false),
            upstream("udp", "named_outbound", false),
            upstream("dhcp", "dynamic", false),
            upstream("dot", "direct", false),
        ];
        upstreams.extend(vec![upstream("doh", "direct", false); 64]);
        snapshot.groups.push(DnsGroupHealth {
            name: "private-group".into(),
            status: DnsHealthStatus::Healthy,
            upstreams,
        });
        let wire = json!(&snapshot);
        assert!(wire["groups"][0]["upstreams"][0].get("privacy").is_none());
        let r = report(Some(snapshot));
        assert_eq!(r["directPlaintext"], 1);
        assert_eq!(r["healthyDirectPlaintext"], 1);
        assert_eq!(r["otherPlaintext"], 2);
        assert_eq!(r["encrypted"], 65);
        assert_eq!(r["configuredEcs"], 1);
        assert_eq!(r["unknown"], 1);
        assert_eq!(r["unresolvedRoutes"], 3);
        assert_eq!(r["truncated"], true);
        assert_eq!(r["paths"].as_array().unwrap().len(), 64);
        assert!(!r.to_string().contains("private-"));
        assert!(r["leakConfirmed"].is_null());
        assert_eq!(report(None)["status"], "unavailable");
    }
}
