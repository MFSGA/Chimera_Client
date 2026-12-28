//! Adapted from clash-rs 624b4265 smart::Handler::decision (Apache-2.0).
//! Chimera orders a penalty/delay pair. Keep both values visible rather
//! than inventing a combined score. A preview is never a historical choice.
use std::time::Duration;

use serde::Serialize;

use super::{
    Handler,
    learning::{Recent, Site, Summary},
    policy,
};
use crate::{
    proxy::OutboundHandler,
    session::{Network, Session},
};

const LIMIT: usize = 128;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SmartDecision {
    group: String,
    learning: Summary,
    scope: &'static str,
    network: &'static str,
    selected: Option<String>,
    previous: Option<String>,
    tolerance_ms: u64,
    reason: &'static str,
    total: usize,
    truncated: bool,
    candidates: Vec<SmartCandidate>,
    explanation: Option<SmartChoice>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SmartCandidate {
    position: usize,
    name: String,
    alive: bool,
    eligible: bool,
    nested: bool,
    reason: &'static str,
    probe_delay_ms: Option<u64>,
    adjusted_delay_ms: Option<u64>,
    probe_penalty: u32,
    penalty: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    penalty_source: Option<policy::PenaltySource>,
    recent: Option<Recent>,
}

/// Snapshot of the outermost Smart selection, with one-based positions
/// in that group's provider order at the time. No names or site keys.
/// The two leaders are measured before UDP capability checks. Probing
/// other UDP candidates on the live fast path would change its cost.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SmartChoice {
    network: &'static str,
    scope: &'static str,
    basis: Basis,
    position: usize,
    total: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    scores: Option<Scores>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
enum Basis {
    OnlyHealthy,
    ProviderOrder,
    LowestScore,
    LearnedPenalty,
    LearnedDelay,
    Tolerance,
    UdpEligibility,
    Association,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Scores {
    probe_position: usize,
    score_position: usize,
    probe_penalty: u32,
    probe_leader_penalty: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_leader_penalty_source: Option<policy::PenaltySource>,
    probe_delay_ms: Option<u64>,
    probe_leader_delay_ms: Option<u64>,
    score_delay_ms: Option<u64>,
    penalty: u32,
    adjusted_delay_ms: Option<u64>,
    tolerance_ms: u64,
}

impl SmartChoice {
    pub(super) fn ranked(
        network: Network,
        site: Option<Site>,
        candidates: &[policy::Candidate<'_>],
        (probe, original): (usize, policy::Candidate<'_>),
        rank: policy::Ranking,
        chosen: usize,
        tolerance: Duration,
    ) -> Self {
        let selected = candidates[chosen];
        let basis = if chosen != rank.winner {
            Basis::UdpEligibility
        } else if chosen != rank.best {
            Basis::Tolerance
        } else if rank.only_healthy {
            Basis::OnlyHealthy
        } else if probe != chosen {
            if candidates[probe].penalty_source.is_some() {
                Basis::LearnedPenalty
            } else {
                Basis::LearnedDelay
            }
        } else if rank.tied {
            Basis::ProviderOrder
        } else {
            Basis::LowestScore
        };
        Self {
            network: match network {
                Network::Tcp => "tcp",
                Network::Udp => "udp",
            },
            scope: Site::scope(site),
            basis,
            position: chosen + 1,
            total: candidates.len(),
            scores: Some(Scores {
                probe_position: probe + 1,
                score_position: rank.best + 1,
                probe_penalty: original.penalty,
                probe_leader_penalty: candidates[probe].penalty,
                probe_leader_penalty_source: candidates[probe].penalty_source,
                probe_delay_ms: original
                    .adjusted_delay
                    .map(|d| d.as_millis() as u64),
                probe_leader_delay_ms: candidates[probe]
                    .adjusted_delay
                    .map(|d| d.as_millis() as u64),
                score_delay_ms: candidates[rank.best]
                    .adjusted_delay
                    .map(|d| d.as_millis() as u64),
                penalty: selected.penalty,
                adjusted_delay_ms: selected
                    .adjusted_delay
                    .map(|d| d.as_millis() as u64),
                tolerance_ms: tolerance.as_millis() as u64,
            }),
        }
    }

    // If an existing association disappears between capture and lookup,
    // the replacement socket inherits a healthy choice without re-ranking.
    pub(super) fn association(index: usize, total: usize) -> Self {
        Self {
            network: "udp",
            scope: "group",
            basis: Basis::Association,
            position: index + 1,
            total,
            scores: None,
        }
    }
}

impl Handler {
    /// Predict a new flow. Do not touch providers, pin a member, advance
    /// load balancing or use an existing UDP association as the next choice.
    pub(crate) async fn decision(
        &self,
        network: Network,
        target: Option<&Session>,
    ) -> SmartDecision {
        let proxies = self.get_proxies(false).await;
        let lane = self.lane(network);
        let probes = self
            .proxy_manager
            .smart_candidates(&proxies, &self.opts.common_opts.url)
            .await;
        let leader = probes.leader;
        let probes = probes.members;
        let mut candidates = probes.clone();
        let mut recent = vec![None; proxies.len()];
        let site = lane.history.site(target);
        let preferred = lane.history.adjust(
            site,
            &proxies,
            &mut candidates,
            self.tolerance,
            Some(&mut recent),
        );

        let previous = if site.is_some() {
            preferred.map(|i| proxies[i].name().to_owned())
        } else {
            lane.selected_name.lock().await.clone()
        };
        let initial = policy::rank(&candidates, previous.as_deref(), self.tolerance);
        let disabled = network == Network::Udp && !self.opts.udp;
        if network == Network::Udp {
            for (proxy, member) in proxies.iter().zip(&mut candidates) {
                member.alive = member.alive
                    && !disabled
                    && Self::udp_candidate(proxy, target).await;
            }
        }
        let final_rank = if network == Network::Udp {
            policy::rank(&candidates, previous.as_deref(), self.tolerance)
        } else {
            initial
        };
        let best = final_rank.map(|rank| rank.best);
        let chosen = final_rank.map(|rank| rank.winner);
        let explanation = chosen.and_then(|index| {
            Some(SmartChoice::ranked(
                network,
                site,
                &candidates,
                leader?,
                initial?,
                index,
                self.tolerance,
            ))
        });
        let reason = match chosen {
            _ if disabled => "udp_disabled",
            None if candidates.is_empty() => "no_candidates",
            None if probes.iter().any(|p| p.alive) => "no_udp_candidate",
            None => "no_healthy_candidate",
            Some(_) if chosen != best => "tolerance",
            Some(_) => "lowest_score",
        };

        let mut order = (0..proxies.len()).collect::<Vec<_>>();
        order.sort_by_key(|&i| {
            (
                Some(i) != chosen,
                !candidates[i].alive,
                candidates[i].score(),
            )
        });
        let report = order
            .into_iter()
            .take(LIMIT)
            .map(|i| {
                let candidate = candidates[i];
                let probe = probes[i];
                let why = match chosen {
                    _ if disabled => "udp_disabled",
                    _ if !probe.alive => "unhealthy",
                    _ if !candidate.alive => "udp_unsupported",
                    Some(j) if j == i => reason,
                    Some(j) if candidate.penalty > candidates[j].penalty => {
                        "higher_penalty"
                    }
                    Some(j)
                        if chosen != best
                            && candidate.score() <= candidates[j].score() =>
                    {
                        "within_tolerance"
                    }
                    Some(j) if candidate.score() == candidates[j].score() => {
                        "provider_order"
                    }
                    _ => "delay",
                };
                SmartCandidate {
                    position: i + 1,
                    name: candidate.name.to_owned(),
                    alive: probe.alive,
                    eligible: candidate.alive,
                    nested: proxies[i].try_as_group_handler().is_some(),
                    reason: why,
                    probe_delay_ms: probe
                        .adjusted_delay
                        .map(|d| d.as_millis() as u64),
                    adjusted_delay_ms: candidate
                        .adjusted_delay
                        .map(|d| d.as_millis() as u64),
                    probe_penalty: probe.penalty,
                    penalty: candidate.penalty,
                    penalty_source: candidate.penalty_source,
                    recent: recent[i],
                }
            })
            .collect();

        SmartDecision {
            group: self.name().to_owned(),
            learning: lane.context.summary(),
            scope: Site::scope(site),
            network: match network {
                Network::Tcp => "tcp",
                Network::Udp => "udp",
            },
            selected: chosen.map(|i| candidates[i].name.to_owned()),
            previous,
            tolerance_ms: self.tolerance.as_millis() as u64,
            reason,
            total: proxies.len(),
            truncated: proxies.len() > LIMIT,
            candidates: report,
            explanation,
        }
    }
}
