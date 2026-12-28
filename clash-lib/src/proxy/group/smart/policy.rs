//! Bounded, per-target Smart quality and deterministic candidate selection.
use std::time::Duration;
use tokio::time::Instant;

// Accumulate samples for one (proxy, probe target) in the existing registry.
// No per-connection writes, target history scans, sorting or floating point.
const FRESH_FOR: Duration = Duration::from_secs(15 * 60);
const DECAY: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Default)]
pub(crate) struct Quality {
    network: u64,
    alive: bool,
    updated: Option<Instant>,
    latency: Option<Duration>,
    variation: Duration,
    successes: u8,
    penalty: u8,
}

impl Quality {
    fn age(&self, now: Instant) -> Duration {
        self.updated
            .map_or(Duration::MAX, |at| now.saturating_duration_since(at))
    }

    fn penalty_at(&self, age: Duration) -> u8 {
        self.penalty.saturating_sub(
            (age.as_secs() / DECAY.as_secs()).min(u8::MAX as u64) as u8,
        )
    }

    pub(crate) fn observe_on(
        &mut self,
        network: u64,
        alive: bool,
        delay: Option<Duration>,
        now: Instant,
    ) {
        if self.network != network {
            *self = Self::default();
        }
        self.observe(alive, delay, now);
        self.network = network;
    }

    // A network switch is not a recovery probe. Retain the availability
    // gate, but don't borrow a previous network's latency or cost.
    pub(crate) fn score_on(
        &self,
        network: u64,
        now: Instant,
    ) -> (Option<bool>, Option<Duration>, u8) {
        let score = self.score(now);
        if self.network == network {
            score
        } else {
            (score.0, None, 0)
        }
    }

    pub(crate) fn observe(
        &mut self,
        alive: bool,
        delay: Option<Duration>,
        now: Instant,
    ) {
        let age = self.age(now);
        if age >= FRESH_FOR {
            *self = Self::default();
        }
        self.alive = alive;
        self.updated = Some(now);
        self.penalty = self.penalty_at(age);
        if !alive {
            // Keep a penalty through the first successful recovery check.
            self.penalty = self.penalty.saturating_add(2).min(6);
            return;
        }
        if let Some(sample) = delay {
            self.penalty = self.penalty.saturating_sub(1);
            let previous = self.latency.unwrap_or(sample);
            let delta = previous.abs_diff(sample);
            self.variation = self.variation / 2 + delta / 2;
            self.latency = Some(if sample >= previous {
                sample - delta / 4
            } else {
                sample + delta / 4
            });
            self.successes = self.successes.saturating_add(1);
        }
    }

    pub(crate) fn score(
        &self,
        now: Instant,
    ) -> (Option<bool>, Option<Duration>, u8) {
        let age = self.age(now);
        if age >= FRESH_FOR {
            return (None, None, 0);
        }
        let latency = self.latency.map(|delay| {
            if self.successes >= 4 {
                delay.saturating_add(self.variation / 2)
            } else {
                delay
            }
        });
        (Some(self.alive), latency, self.penalty_at(age))
    }
}

/// What actually added cost to the probe score on this selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum PenaltySource {
    SlowDial,
    Failures,
    Both,
}

/// A single candidate's most recent, already collected health observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate<'a> {
    pub name: &'a str,
    pub alive: bool,
    pub adjusted_delay: Option<Duration>,
    pub penalty: u32,
    pub(crate) penalty_source: Option<PenaltySource>,
}

impl Candidate<'_> {
    pub(super) fn score(&self) -> (u32, Duration) {
        (self.penalty, self.adjusted_delay.unwrap_or(Duration::MAX))
    }
}

/// Remember the probe leader while reading health, before adjusting any
/// scores. Keeping one copy avoids cloning or rescanning a subscription.
pub(crate) struct ProbeSet<'a> {
    pub members: Vec<Candidate<'a>>,
    pub leader: Option<(usize, Candidate<'a>)>,
}

impl<'a> FromIterator<Candidate<'a>> for ProbeSet<'a> {
    fn from_iter<I: IntoIterator<Item = Candidate<'a>>>(iter: I) -> Self {
        let mut leader: Option<(usize, Candidate<'a>)> = None;
        let members = iter
            .into_iter()
            .enumerate()
            .map(|(index, member)| {
                if member.alive
                    && leader.is_none_or(|(_, best)| member.score() < best.score())
                {
                    leader = Some((index, member));
                }
                member
            })
            .collect();
        Self { members, leader }
    }
}

/// Choose an eligible candidate in provider order, returning its index.
///
/// Only alive candidates are eligible. Prefer a lower recent failure penalty, then
/// lower known delay, retaining provider order on ties. A missing delay sorts
/// after measured delays. If the previously chosen name is still alive, has
/// the same penalty as the best candidate, and is within the delay
/// tolerance, retain it to prevent needless switching. Names rather than
/// indices preserve stickiness when a provider reorders its candidates.
///
/// An empty or entirely unhealthy candidate set has no selection; it must
/// never silently pick a dead endpoint.
pub fn choose(
    candidates: &[Candidate<'_>],
    previous_name: Option<&str>,
    tolerance: Duration,
) -> Option<usize> {
    rank(candidates, previous_name, tolerance).map(|rank| rank.winner)
}

#[derive(Clone, Copy)]
pub(super) struct Ranking {
    pub best: usize,
    pub winner: usize,
    pub tied: bool,
    pub only_healthy: bool,
}

// Keep the pre-tolerance leader and the actual choice in a single pass.
// No sorting, allocation or second policy implementation for Explain.
pub(super) fn rank(
    candidates: &[Candidate<'_>],
    previous_name: Option<&str>,
    tolerance: Duration,
) -> Option<Ranking> {
    let mut eligible = candidates.iter().enumerate().filter(|(_, c)| c.alive);
    let (mut best, first) = eligible.next()?;
    let mut previous = (previous_name == Some(first.name)).then_some(best);
    let mut tied = false;
    let mut only_healthy = true;
    for (index, candidate) in eligible {
        only_healthy = false;
        if previous.is_none() && previous_name == Some(candidate.name) {
            previous = Some(index);
        }
        match candidate.score().cmp(&candidates[best].score()) {
            std::cmp::Ordering::Less => {
                best = index;
                tied = false;
            }
            std::cmp::Ordering::Equal => tied = true,
            std::cmp::Ordering::Greater => {}
        }
    }
    let (penalty, delay) = candidates[best].score();
    let winner = previous
        .filter(|&index| {
            let score = candidates[index].score();
            score.0 == penalty && score.1 <= delay.saturating_add(tolerance)
        })
        .unwrap_or(best);
    Some(Ranking {
        best,
        winner,
        tied,
        only_healthy,
    })
}

#[cfg(test)]
mod tests {
    use super::{Candidate, choose};
    use std::time::Duration;

    #[test]
    fn recent_failures_are_bounded_and_decay_without_traffic() {
        let mut quality = super::Quality::default();
        let now = tokio::time::Instant::now();
        for _ in 0..50 {
            quality.observe(false, Some(Duration::ZERO), now);
        }
        assert_eq!(quality.score(now), (Some(false), None, 6));
        let delay = Some(Duration::from_millis(50));
        quality.observe(true, delay, now);
        assert_eq!(quality.score(now + super::DECAY), (Some(true), delay, 4));
        let later = now + super::FRESH_FOR;
        assert_eq!(quality.score(later), (None, None, 0));
        quality.observe(true, Some(Duration::ZERO), later);
        assert_eq!(quality.score(later), (Some(true), Some(Duration::ZERO), 0));
    }

    fn candidate(
        name: &'static str,
        alive: bool,
        delay_ms: Option<u64>,
        failures: u32,
    ) -> Candidate<'static> {
        Candidate {
            name,
            alive,
            adjusted_delay: delay_ms.map(Duration::from_millis),
            penalty: failures,
            penalty_source: None,
        }
    }

    #[test]
    fn explanation_and_probe_leader_match_the_original_choice_policy() {
        let options = [
            (false, None, 0),
            (true, None, 0),
            (true, Some(5), 0),
            (true, Some(20), 0),
            (true, Some(5), 2),
            (true, Some(25), 2),
        ];
        for a in options {
            for b in options {
                for c in options {
                    let members = [("a", a), ("b", b), ("c", c)].map(
                        |(name, (alive, delay, penalty))| {
                            candidate(name, alive, delay, penalty)
                        },
                    );
                    let best = members
                        .iter()
                        .enumerate()
                        .filter(|(_, member)| member.alive)
                        .min_by_key(|(_, member)| member.score())
                        .map(|(i, _)| i);
                    let probes: super::ProbeSet<'_> = members.into_iter().collect();
                    assert_eq!(probes.leader.map(|(index, _)| index), best);
                    assert_eq!(probes.members, members);
                    for previous in
                        [None, Some("a"), Some("b"), Some("c"), Some("missing")]
                    {
                        for tolerance in [
                            Duration::ZERO,
                            Duration::from_millis(15),
                            Duration::MAX,
                        ] {
                            let expected = best.map(|i| {
                                let (penalty, delay) = members[i].score();
                                members
                                    .iter()
                                    .position(|m| {
                                        m.alive
                                            && Some(m.name) == previous
                                            && m.penalty == penalty
                                            && m.score().1
                                                <= delay.saturating_add(tolerance)
                                    })
                                    .unwrap_or(i)
                            });
                            assert_eq!(
                                choose(&members, previous, tolerance),
                                expected
                            );
                            let rank = super::rank(&members, previous, tolerance);
                            assert_eq!(rank.map(|r| r.best), best);
                            if let Some(rank) = rank {
                                assert_eq!(
                                    rank.tied,
                                    members
                                        .iter()
                                        .filter(|m| m.alive
                                            && m.score()
                                                == members[rank.best].score())
                                        .count()
                                        > 1
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn no_candidate_or_no_healthy_candidate_never_selects_a_dead_endpoint() {
        assert_eq!(choose(&[], None, Duration::ZERO), None);
        assert_eq!(
            choose(
                &[candidate("dead", false, Some(1), 0)],
                Some("dead"),
                Duration::ZERO
            ),
            None
        );
    }

    #[test]
    fn fewer_failures_win_before_latency_and_ties_keep_provider_order() {
        let candidates = [
            candidate("flaky", true, Some(1), 2),
            candidate("stable", true, Some(80), 0),
            candidate("stable-two", true, Some(80), 0),
        ];
        assert_eq!(choose(&candidates, None, Duration::ZERO), Some(1));
    }

    #[test]
    fn measured_latency_wins_over_unknown_latency() {
        let candidates = [
            candidate("unmeasured", true, None, 0),
            candidate("measured", true, Some(50), 0),
        ];
        assert_eq!(choose(&candidates, None, Duration::ZERO), Some(1));
    }

    #[test]
    fn previous_name_survives_provider_reordering_within_tolerance() {
        let candidates = [
            candidate("fast", true, Some(30), 0),
            candidate("previous", true, Some(45), 0),
        ];
        assert_eq!(
            choose(&candidates, Some("previous"), Duration::from_millis(20)),
            Some(1)
        );
        assert_eq!(
            choose(&candidates, Some("previous"), Duration::from_millis(14)),
            Some(0)
        );
    }

    #[test]
    fn dead_or_unreliable_previous_candidate_is_replaced() {
        let candidates = [
            candidate("fast", true, Some(30), 0),
            candidate("previous", true, Some(1), 3),
        ];
        assert_eq!(
            choose(&candidates, Some("previous"), Duration::MAX),
            Some(0)
        );
        let candidates = [
            candidate("fast", true, Some(30), 0),
            candidate("previous", false, Some(1), 0),
        ];
        assert_eq!(
            choose(&candidates, Some("previous"), Duration::MAX),
            Some(0)
        );
    }

    #[test]
    fn tolerance_overflow_is_saturated() {
        let candidates = [
            candidate("fast", true, Some(20), 0),
            candidate("current", true, None, 0),
        ];
        assert_eq!(choose(&candidates, Some("current"), Duration::MAX), Some(1));
    }
}
