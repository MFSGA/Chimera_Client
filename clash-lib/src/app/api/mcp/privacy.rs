//! Passive counterpart of clash-rs 54577e31 dns_egress. Dynamic routes
//! remain unknown until real path evidence is available.
use crate::app::dns::{DnsHealthSnapshot, ThreadSafeDNSResolver};
use axum::{Json, Router, routing::get};
use serde_json::{Value, json};

use crate::app::network::PathCandidateObservation;
use std::sync::Arc;
use tokio::sync::Mutex;

pub(in crate::app::api) fn routes(
    resolver: ThreadSafeDNSResolver,
    global: Arc<Mutex<crate::GlobalState>>,
) -> Router {
    Router::new().route(
        "/__mcp/dns-privacy",
        get(move || async move {
            let status = global.lock().await.network_status.clone();
            let snapshot = resolver.dns_health_snapshot();
            let network = {
                let guard = status.read().await;
                guard
                    .diagnostic_paths()
                    .map(|(generation, paths)| (generation, paths.to_vec()))
            };
            Json(report(
                snapshot,
                network
                    .as_ref()
                    .map(|(generation, paths)| (*generation, paths.as_slice())),
            ))
        }),
    )
}

fn evidence(
    upstream: &crate::app::dns::DnsUpstreamHealth,
    network: Option<(u64, &[PathCandidateObservation])>,
) -> Value {
    use crate::app::dns::DnsHealthStatus;
    if upstream.status != DnsHealthStatus::Healthy {
        return json!({"status":"no_recent_success"});
    }
    let Some(path) = &upstream.socket else {
        return json!({"status":"no_unique_socket"});
    };
    match candidate(path, network) {
        Ok(c) => {
            json!({"status":"observed","family":path.family,"interfaceKind":c.interface_kind,"lastSuccessAt":upstream.last_success_at})
        }
        Err(status) => json!({"status":status}),
    }
}

pub(super) fn candidate<'a>(
    path: &crate::app::flow::NetworkPathId,
    network: Option<(u64, &'a [PathCandidateObservation])>,
) -> Result<&'a PathCandidateObservation, &'static str> {
    let (generation, candidates) = network.ok_or("network_unknown")?;
    if path.network_generation != generation {
        return Err("stale_network");
    }
    candidates
        .iter()
        .find(|c| {
            c.interface == path.interface
                && c.family == path.family
                && Some(c.source_address) == path.source_address
        })
        .ok_or("unmatched_socket")
}

fn report(
    snapshot: Option<DnsHealthSnapshot>,
    network: Option<(u64, &[PathCandidateObservation])>,
) -> Value {
    let mut observed = 0;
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
            let socket = evidence(upstream, network);
            if socket["status"] == "observed" {
                observed += 1;
            }
            if paths.len() < 64 {
                paths.push(json!({"socket":socket,"role":role,"transport":transport,"route":route,"configuredEcs":p.ecs,"health":upstream.status,"assessment":risk}));
            }
        }
    }
    json!({"scope":"recent_dns_socket_paths","observedSockets":observed,"publicResolverVerified":false,"status":if total==0{"unavailable"}else if unknown>0 || dynamic>0{"partial"}else{"classified"},
        "total":total,"unresolvedRoutes":dynamic,"directPlaintext":plain_direct,"healthyDirectPlaintext":recent_direct,"otherPlaintext":plain_other,"encrypted":encrypted,"unknown":unknown,"configuredEcs":ecs,
        "paths":paths,"truncated":total>64,"dnsEgressChecked":observed>0,"leakConfirmed":null,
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
            socket: None,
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
        use crate::app::{
            flow::{AddressFamily, InterfaceId, InterfaceKind, NetworkPathId},
            network::{BindingStatus, DefaultRouteEvidence},
        };
        let candidate = PathCandidateObservation {
            interface: InterfaceId {
                name: "private-wifi".into(),
                index: 3,
            },
            interface_kind: InterfaceKind::Wifi,
            family: AddressFamily::Ipv4,
            source_address: "192.0.2.7".parse().unwrap(),
            gateway: None,
            scope_id: None,
            binding: BindingStatus::Verified,
            binding_error: None,
            default_route: DefaultRouteEvidence::PrimaryDefaultRoute,
        };
        snapshot.groups[0].upstreams[0].socket = Some(NetworkPathId {
            interface: candidate.interface.clone(),
            family: candidate.family,
            source_address: Some(candidate.source_address),
            network_generation: 7,
        });
        let candidates = [candidate];
        let matched = report(Some(snapshot.clone()), Some((7, &candidates)));
        assert_eq!(matched["observedSockets"], 1);
        assert!(!matched.to_string().contains("private-"));
        assert!(!matched.to_string().contains("192.0.2"));
        assert_eq!(
            report(Some(snapshot.clone()), Some((8, &candidates)))["observedSockets"],
            0
        );
        let wire = json!(&snapshot);
        assert!(wire["groups"][0]["upstreams"][0].get("socket").is_none());
        assert!(wire["groups"][0]["upstreams"][0].get("privacy").is_none());
        let r = report(Some(snapshot), None);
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
        assert_eq!(report(None, None)["status"], "unavailable");
    }
}
