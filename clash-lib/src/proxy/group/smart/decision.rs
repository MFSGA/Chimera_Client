//! Adapted from clash-rs 624b4265 smart::Handler::decision (Apache-2.0).
//! Chimera orders a penalty/delay pair. Keep both values visible rather
//! than inventing a combined score. A preview is never a historical choice.
use std::time::Duration;

use serde::Serialize;

use super::{Handler, learning::Recent, policy};
use crate::{
    proxy::OutboundHandler,
    session::{Network, Session},
};

const LIMIT: usize = 128;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SmartDecision {
    group: String,
    network: &'static str,
    selected: Option<String>,
    previous: Option<String>,
    tolerance_ms: u64,
    reason: &'static str,
    total: usize,
    truncated: bool,
    candidates: Vec<SmartCandidate>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SmartCandidate {
    name: String,
    alive: bool,
    eligible: bool,
    nested: bool,
    reason: &'static str,
    probe_delay_ms: Option<u64>,
    adjusted_delay_ms: Option<u64>,
    probe_penalty: u32,
    penalty: u32,
    recent: Option<Recent>,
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
        let mut candidates = probes.clone();
        let mut recent = vec![None; proxies.len()];
        lane.history.adjust_and_inspect(
            &proxies,
            &mut candidates,
            self.tolerance,
            Some(&mut recent),
        );

        let disabled = network == Network::Udp && !self.opts.udp;
        if network == Network::Udp {
            for (proxy, member) in proxies.iter().zip(&mut candidates) {
                member.alive = member.alive
                    && !disabled
                    && Self::udp_candidate(proxy, target).await;
            }
        }
        let previous = lane.selected_name.lock().await.clone();
        let best = policy::choose(&candidates, None, Duration::ZERO);
        let chosen =
            policy::choose(&candidates, previous.as_deref(), self.tolerance);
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
                    recent: recent[i],
                }
            })
            .collect();

        SmartDecision {
            group: self.name().to_owned(),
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
        }
    }
}
