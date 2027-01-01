//! Private projection for one retained attempt. Match inside the same
//! version snapshot as Attribution. Format outside the runtime read lock.
use serde_json::{Value, json};
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hash},
    sync::LazyLock,
};
use uuid::Uuid;

use crate::app::{
    dispatcher::attribution::{Attribution, ProcessPeers},
    flow::{
        InterfaceKind, NetworkPathId, PathExecutionOutcome,
        evidence::{AttemptContext, DnsFacts, EXECUTABLE_PATH_SOURCE},
    },
    network::{BindingStatus, DefaultRouteEvidence, PathCandidateObservation},
    runtime_state::{NetworkPhase, RuntimeStatus, StoredPathDecision},
};
use crate::session::Network;

use super::privacy::candidate;

const PLAN_LIMIT: usize = 4;
type Paths<'a> = Option<(u64, &'a [PathCandidateObservation])>;

/// Only an in-process request extension can enable this projection.
#[derive(Clone, Copy)]
pub(in crate::app::api) struct Request {
    pub labels: bool,
}

pub(super) fn code(instance: Uuid, kind: &str, value: impl Hash) -> u64 {
    static SALT: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    SALT.hash_one((instance, kind, value))
}

fn key(instance: Uuid, kind: &str, value: impl Hash) -> String {
    format!("{:016x}", code(instance, kind, value))
}

pub(super) fn application_key(instance: Uuid, name: &str) -> String {
    key(instance, "application", name)
}

pub(super) fn interface_key(
    instance: Uuid,
    interface: &crate::app::flow::InterfaceId,
) -> String {
    key(instance, "interface", interface)
}

struct Link {
    id: NetworkPathId,
    kind: InterfaceKind,
    binding: BindingStatus,
    route: DefaultRouteEvidence,
}

type Match = Result<Link, &'static str>;

fn link(path: Option<&NetworkPathId>, paths: Paths<'_>) -> Match {
    let path = path.ok_or("unobserved")?;
    let found = candidate(path, paths)?;
    Ok(Link {
        id: path.clone(),
        kind: found.interface_kind,
        binding: found.binding,
        route: found.default_route,
    })
}

fn socket(dns: &DnsFacts, paths: Paths<'_>) -> Match {
    if dns.mixed_paths {
        Err("multiple_paths")
    } else if dns.incomplete_path {
        Err("incomplete")
    } else {
        link(dns.path.as_deref(), paths)
    }
}

fn relation(dns: &Match, flow: &Match) -> &'static str {
    match (dns, flow) {
        (Ok(a), Ok(b)) if a.id == b.id => "same_path",
        (Ok(a), Ok(b)) if a.id.interface == b.id.interface => "same_interface",
        (Ok(_), Ok(_)) => "different_interfaces",
        _ => "unknown",
    }
}

fn interface(link: &Match, instance: Uuid, labels: bool) -> Value {
    let link = match link {
        Ok(link) => link,
        Err(reason) => return json!({"status":reason}),
    };
    let id = &link.id.interface;
    let mut view = json!({
        "status":"matched","interfaceKey":interface_key(instance,id),
        "kind":link.kind,"family":link.id.family,
        "currentDefaultRoute":link.route,"currentBindCheck":link.binding,
    });
    if labels
        && (1..=64).contains(&id.name.len())
        && id
            .name
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-+:".contains(c))
    {
        view["name"] = json!(id.name);
    }
    view
}

struct Details {
    context: Box<AttemptContext>,
    flow: Match,
    target: Match,
    other: Match,
    peers: Option<ProcessPeers>,
    network: Option<Network>,
    planned: Vec<Match>,
    plan_count: usize,
    labels: bool,
}

pub(in crate::app::api) struct Snapshot {
    phase: NetworkPhase,
    details: Result<Details, &'static str>,
}

impl Request {
    pub(in crate::app::api) fn snapshot(
        &self,
        status: &RuntimeStatus,
        entry: Option<&StoredPathDecision>,
        attribution: &Attribution,
    ) -> Snapshot {
        let details = match entry {
            _ if attribution.conflict() => Err("conflict"),
            None => Err("decision_unavailable"),
            Some(e) if !e.current(status.decision_versions()) => Err("stale"),
            Some(e) => {
                self.details(status.diagnostic_paths(), e, attribution.peers())
            }
        };
        Snapshot {
            phase: status.phase(),
            details,
        }
    }

    fn details(
        &self,
        paths: Paths<'_>,
        entry: &StoredPathDecision,
        peers: Option<ProcessPeers>,
    ) -> Result<Details, &'static str> {
        let context = entry.context.as_ref().ok_or("dial_unobserved")?;
        let decision = &entry.decision;
        // A failed plan or dial cannot identify the egress actually used.
        let selected = (decision.outcome == PathExecutionOutcome::Connected)
            .then_some(decision.selected_path.as_ref())
            .flatten();
        Ok(Details {
            flow: if context.multiple_flow_paths {
                Err("multiple_paths")
            } else {
                link(selected, paths)
            },
            target: socket(&context.target, paths),
            other: socket(&context.other, paths),
            network: entry.evidence.map(|e| e.network),
            context: context.clone(),
            peers,
            labels: self.labels,
            plan_count: decision.candidate_paths.len(),
            planned: decision
                .candidate_paths
                .iter()
                .take(PLAN_LIMIT)
                .map(|p| link(Some(p), paths))
                .collect(),
        })
    }
}

impl Snapshot {
    pub(in crate::app::api) fn report(self, instance: Uuid) -> Value {
        let details = match self.details {
            Ok(d) => d,
            Err(reason) => return json!({"status":reason,"currentPhase":self.phase}),
        };
        let c = details.context;
        let mut process =
            json!({"status":c.process_status,"lookupMode":c.lookup_mode});
        if let Some(name) = c.process.as_deref() {
            process["key"] = json!(application_key(instance, name));
            if !EXECUTABLE_PATH_SOURCE {
                process["labelStatus"] = json!("anonymous_only");
            } else if details.labels {
                process["name"] = json!(name);
            }
        }
        if let Some(peers) = details.peers {
            process["peersWithin120s"] = json!(peers);
        }
        let describe = |path: &Match| interface(path, instance, details.labels);
        let dns = |facts: &DnsFacts, path: &Match| {
            json!({
                "stages":facts.stages,"resolution":facts.resolution(),"a":facts.a,"aaaa":facts.aaaa,"completedExchanges":facts.exchanges,
                "responses":facts.responses,"transport":facts.transport,"configuredRoute":facts.route,
                "responsePath":describe(path),"relationToFlow":relation(path,&details.flow)
            })
        };
        json!({
            "status":"recorded","currentPhase":self.phase,
            "protocol":details.network,"inbound":c.inbound,"preDialAddressFamily":c.resolved_family,
            "process":process,"flowPath":describe(&details.flow),
            "plannedOnly":details.planned.iter().map(describe).collect::<Vec<_>>(),
            "planCount":details.plan_count,"planTruncated":details.plan_count>PLAN_LIMIT,
            "dns":{"target":dns(&c.target,&details.target),"otherDuringSetup":dns(&c.other,&details.other)},
            "captureScope": if details.network==Some(Network::Udp) {"udp_association_dial"} else {"tcp_setup"},
            "limits":["dns_response_path_not_winner_or_public_exit","process_key_is_basename","opening_is_not_service_success"]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Session,
        app::{
            dns::health::PrivacyProfile,
            flow::{
                AddressFamily, InterfaceId,
                evidence::{self, Lookup},
            },
        },
        config::def::FindProcessMode,
        session::SocksAddr,
    };
    use hickory_proto::{
        op::{Message, Query, ResponseCode},
        rr::{Name, RecordType},
    };

    fn path() -> (NetworkPathId, PathCandidateObservation) {
        let c = PathCandidateObservation {
            interface: InterfaceId {
                name: "private-nic".into(),
                index: 99,
            },
            interface_kind: InterfaceKind::Wifi,
            family: AddressFamily::Ipv4,
            source_address: "192.0.2.9".parse().unwrap(),
            scope_id: None,
            gateway: None,
            default_route: DefaultRouteEvidence::PrimaryDefaultRoute,
            binding: BindingStatus::Verified,
            binding_error: Some("private-error".into()),
        };
        (
            NetworkPathId {
                interface: c.interface.clone(),
                family: c.family,
                source_address: Some(c.source_address),
                network_generation: 7,
            },
            c,
        )
    }

    async fn captured(host: &str, socket: &NetworkPathId) -> Box<AttemptContext> {
        let session = Session {
            destination: SocksAddr::Domain(host.into(), 443),
            process_name: Some("/private/bin/Browser".into()),
            ..Session::default()
        };
        let mut q = Message::query();
        q.add_query(Query::query(
            Name::from_ascii("Target.TEST.").unwrap(),
            RecordType::A,
        ));
        let mut v6 = Message::query();
        v6.add_query(Query::query(
            Name::from_ascii("target.test.").unwrap(),
            RecordType::AAAA,
        ));
        let (_, facts) = AttemptContext::capture(
            true,
            &session,
            FindProcessMode::Strict,
            true,
            async {
                evidence::lookup(&q, Some(ResponseCode::NoError), true);
                tokio::task::yield_now().await;
                evidence::exchange(&q, true, Some(socket), PrivacyProfile::default);
                evidence::lookup(&v6, Some(ResponseCode::ServFail), false);
            },
        )
        .await;
        facts.unwrap()
    }

    // Development-only measurement. Excludes the actual DNS, OS lookup,
    // socket and forwarding costs. No timing assertions in CI.
    #[tokio::test]
    #[ignore = "manual context timing"]
    async fn flow_context_timing() {
        use std::hint::black_box;
        let session = Session {
            destination: SocksAddr::Domain("target.test".into(), 443),
            process_name: Some("/private/bin/Browser".into()),
            ..Session::default()
        };
        let mut q = Message::query();
        q.add_query(Query::query(
            Name::from_ascii("target.test.").unwrap(),
            RecordType::A,
        ));
        for (enabled, lookup) in [(false, false), (true, false), (true, true)] {
            let start = std::time::Instant::now();
            for _ in 0..20_000 {
                let mut facts = AttemptContext::start(
                    black_box(enabled),
                    &session,
                    FindProcessMode::Strict,
                );
                AttemptContext::during(&mut facts, evidence::Stage::Rule, async {})
                    .await;
                let (_, facts) =
                    AttemptContext::dial(facts, &session, true, async {
                        if black_box(lookup) {
                            evidence::lookup(&q, Some(ResponseCode::NoError), true);
                        }
                    })
                    .await;
                black_box(facts);
            }
            eprintln!(
                "capture={enabled} lookup={lookup} {:?}/setup",
                start.elapsed() / 20_000
            );
        }
    }

    #[tokio::test]
    async fn logical_idn_is_matched_before_the_dial_destination_is_rewritten() {
        let session = Session {
            destination: SocksAddr::Domain("例子.test".into(), 443),
            ..Session::default()
        };
        let mut facts = AttemptContext::start(true, &session, FindProcessMode::Off);
        let mut q = Message::query();
        q.add_query(Query::query(
            Name::from_ascii("xn--fsqu00a.test.").unwrap(),
            RecordType::A,
        ));
        AttemptContext::during(
            &mut facts,
            evidence::Stage::ProxyResolution,
            async {
                evidence::lookup(&q, Some(ResponseCode::NoError), true);
            },
        )
        .await;
        let dialed = Session {
            destination: SocksAddr::Ip("192.0.2.8:443".parse().unwrap()),
            resolved_ip: Some("2001:db8::8".parse().unwrap()),
            ..session
        };
        let (_, facts) = AttemptContext::dial(facts, &dialed, false, async {}).await;
        let c = facts.unwrap();
        assert_eq!(c.target.a, Lookup::Addresses);
        assert_eq!(c.other.a, Lookup::Unobserved);
        assert_eq!(c.resolved_family, Some(AddressFamily::Ipv4));
        assert_eq!(c.process_status, "disabled");
    }

    #[tokio::test]
    async fn dns_paths_are_isolated_fresh_and_redacted() {
        let (id, c) = path();
        let (a, b) =
            tokio::join!(captured("target.test", &id), captured("else.test", &id));
        assert_eq!(a.target.resolution(), Lookup::Partial);
        assert_eq!(b.target.resolution(), Lookup::Unobserved);
        assert_eq!(b.other.a, Lookup::Addresses);
        let paths = [c];
        let network = Some((7, paths.as_slice()));
        let flow = link(Some(&id), network);
        let matched = socket(&a.target, network);
        assert_eq!(relation(&matched, &flow), "same_path");
        let mut other = id.clone();
        other.interface.index += 1;
        let ambiguous =
            AttemptContext::opened(Some(a.clone()), Some(&id), &[id.clone(), other]);
        assert!(ambiguous.unwrap().multiple_flow_paths);
        let stale = socket(&a.target, Some((8, &paths)));
        assert_eq!(relation(&stale, &flow), "unknown");
        let mut mixed = a.target.clone();
        mixed.mixed_paths = true;
        assert_eq!(relation(&socket(&mixed, network), &flow), "unknown");
        let view = |labels| {
            Snapshot {
                phase: NetworkPhase::Observing,
                details: Ok(Details {
                    context: a.clone(),
                    flow: link(Some(&id), network),
                    target: socket(&a.target, network),
                    other: Err("unobserved"),
                    peers: None,
                    network: Some(Network::Tcp),
                    planned: vec![],
                    plan_count: 0,
                    labels,
                }),
            }
            .report(Uuid::nil())
        };
        let hidden = view(false);
        let shown = view(true);
        if EXECUTABLE_PATH_SOURCE {
            assert_eq!(shown["process"]["name"], "Browser");
        } else {
            assert_eq!(shown["process"]["labelStatus"], "anonymous_only");
            assert!(shown["process"]["name"].is_null());
            assert!(evidence::basename("worker --job /private").is_none());
        }
        assert_eq!(shown["flowPath"]["name"], "private-nic");
        assert_eq!(shown["process"]["key"], hidden["process"]["key"]);
        assert!(hidden["process"]["name"].is_null());
        for sensitive in ["Browser", "private", "192.0.2", "target.test"] {
            assert!(!hidden.to_string().contains(sensitive));
        }
        assert!(!shown.to_string().contains("/private"));
        assert!(!shown.to_string().contains("private-error"));
        let (_, disabled) = AttemptContext::capture(
            false,
            &Session::default(),
            FindProcessMode::Off,
            false,
            async {
                let mut q = Message::query();
                q.add_query(Query::query(
                    Name::from_ascii("target.test.").unwrap(),
                    RecordType::A,
                ));
                evidence::exchange(&q, false, None, || panic!("unexpected capture"));
            },
        )
        .await;
        assert!(disabled.is_none());
    }
}
