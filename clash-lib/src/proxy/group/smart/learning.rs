//! Passive, short-lived observations. Each Smart instance owns two independent
//! lanes. Only a completed business dial can insert a sample.
use std::{
    io::ErrorKind,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use tokio::time::Instant;

use super::{penalty::ProxyPenalty, policy::Candidate, stats::SiteStats};
use crate::proxy::{AnyOutboundHandler, OutboundHandler};

const CAPACITY: usize = 32;
const FRESH_FOR: Duration = Duration::from_secs(300);
const FAILURE_WINDOW: Duration = Duration::from_secs(30);

/// A read-only view of the bounded outcome window, never a lifetime total.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Recent {
    outcomes: usize,
    failures: usize,
    delay_samples: usize,
    adjusted_dial_ms: Option<u64>,
    penalty_remaining_ms: Option<u64>,
}

#[derive(Default)]
struct Quality {
    updated: Option<Instant>,
    last_failure: Option<Instant>,
    last_success: Option<Instant>,
    stats: SiteStats,
    penalty: ProxyPenalty,
    penalized: bool,
    delay: Option<Duration>,
}

impl Quality {
    fn recent(&self, now: Instant) -> Option<Recent> {
        if now.saturating_duration_since(self.updated?) >= FRESH_FOR {
            return None;
        }
        let has_latency = self
            .last_success
            .is_some_and(|last| now.saturating_duration_since(last) < FRESH_FOR);
        let remaining = self.last_failure.map(|last| {
            FAILURE_WINDOW.saturating_sub(now.saturating_duration_since(last))
        });
        let outcomes = if remaining == Some(Duration::ZERO) {
            &[][..]
        } else {
            self.stats.success_history.as_slice()
        };
        Some(Recent {
            outcomes: outcomes.len(),
            failures: outcomes.iter().filter(|&&success| !success).count(),
            delay_samples: if has_latency {
                self.stats.delay_history.len()
            } else {
                0
            },
            adjusted_dial_ms: self
                .delay
                .filter(|_| has_latency)
                .map(|d| d.as_millis() as u64),
            penalty_remaining_ms: remaining
                .filter(|d| self.penalized && !d.is_zero())
                .map(|duration| duration.as_millis() as u64),
        })
    }

    fn forgive(&mut self) {
        self.last_failure = None;
        self.penalty = ProxyPenalty::default();
        self.penalized = false;
        self.stats.success_history.clear();
    }

    fn record(&mut self, delay: Option<Duration>, now: Instant) {
        // Completions can take the lock in a different order.
        let previous = self.updated.unwrap_or(now);
        let now = now.max(previous);
        let elapsed = now.duration_since(previous);
        if elapsed >= FRESH_FOR {
            *self = Self::default();
        } else if let Some(failure) = self.last_failure {
            if now.duration_since(failure) >= FAILURE_WINDOW {
                self.forgive();
            } else {
                self.penalty.decay(elapsed);
            }
        }
        self.updated = Some(now);
        if let Some(delay) = delay {
            if self
                .last_success
                .is_some_and(|t| now.duration_since(t) >= FRESH_FOR)
            {
                self.stats.delay_history.clear();
            }
            self.last_success = Some(now);
            let ms = delay.as_millis().min(u16::MAX as u128) as u16;
            self.stats.add_result(ms, true);
            self.delay = self
                .stats
                .connection_score()
                .map(|ms| Duration::from_secs_f64(ms / 1000.0));
            if self.last_failure.is_none() {
                return;
            }
            if self.stats.success_history.ends_with(&[true, true]) {
                self.forgive();
                return;
            }
            self.penalty.reward();
        } else {
            self.stats.add_result(0, false);
            self.last_failure = Some(now);
            self.penalty.add_penalty();
        }
        // One failure alone must never change the route.
        let outcomes = &self.stats.success_history;
        self.penalized = outcomes.ends_with(&[false, false])
            || (outcomes.len() >= 3 && self.stats.success_rate() <= 0.5);
    }

    fn apply(
        &self,
        candidate: &mut Candidate<'_>,
        now: Instant,
        tolerance: Duration,
    ) {
        if !candidate.alive {
            return;
        }
        if self.penalized
            && self
                .last_failure
                .is_some_and(|t| now.duration_since(t) < FAILURE_WINDOW)
            && let Some(updated) = self.updated
        {
            // Only failing members need decay. Keep reads idempotent and
            // rank repeated failure below a slow but working member.
            let mut penalty = self.penalty;
            penalty.decay(now.duration_since(updated));
            candidate.penalty = candidate
                .penalty
                .saturating_add((penalty.value().round() as u32).max(2));
        }
        if let Some(dial) = self.delay
            && self
                .last_success
                .is_some_and(|t| now.duration_since(t) < FRESH_FOR)
        {
            if let Some(probe) = candidate.adjusted_delay {
                candidate.adjusted_delay = Some(probe / 2 + dial / 2);
            } else {
                // With probes disabled, an untried member otherwise always
                // loses to a known latency, no matter how slow it is.
                if dial > Duration::from_millis(250).saturating_add(tolerance) {
                    candidate.penalty = candidate.penalty.saturating_add(1);
                }
                candidate.adjusted_delay = Some(dial);
            }
        }
    }
}

struct Entry {
    index: usize,
    member: Weak<dyn OutboundHandler>,
    quality: Quality,
}

#[derive(Default)]
pub(super) struct History(Mutex<Vec<Entry>>);

impl History {
    // Visit only members with actual observations. No second scan or name
    // lookups across a large subscription. A moved or replaced slot is cold.
    pub(super) fn adjust(
        &self,
        proxies: &[AnyOutboundHandler],
        candidates: &mut [Candidate<'_>],
        tolerance: Duration,
    ) {
        self.adjust_and_inspect(proxies, candidates, tolerance, None);
    }

    pub(super) fn adjust_and_inspect(
        &self,
        proxies: &[AnyOutboundHandler],
        candidates: &mut [Candidate<'_>],
        tolerance: Duration,
        mut report: Option<&mut [Option<Recent>]>,
    ) {
        let entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if entries.is_empty() {
            return;
        }
        let now = Instant::now();
        for entry in entries.iter() {
            if let Some(proxy) = proxies.get(entry.index)
                && std::ptr::addr_eq(entry.member.as_ptr(), Arc::as_ptr(proxy))
            {
                entry
                    .quality
                    .apply(&mut candidates[entry.index], now, tolerance);
                if let Some(report) = report.as_deref_mut() {
                    report[entry.index] = entry.quality.recent(now);
                }
            }
        }
    }

    pub(super) fn ticket(
        self: &Arc<Self>,
        index: usize,
        member: &AnyOutboundHandler,
    ) -> Ticket {
        Ticket {
            history: self.clone(),
            index,
            member: Arc::downgrade(member),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Ticket {
    history: Arc<History>,
    index: usize,
    member: Weak<dyn OutboundHandler>,
}

impl Ticket {
    fn record(self, delay: Option<Duration>, now: Instant) {
        let mut entries = self.history.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = entries
            .iter_mut()
            .find(|e| e.index == self.index && Weak::ptr_eq(&e.member, &self.member))
        {
            entry.quality.record(delay, now);
            return;
        }
        if entries.len() == CAPACITY
            && let Some(oldest) =
                entries.iter_mut().min_by_key(|e| e.quality.updated)
        {
            oldest.index = self.index;
            oldest.member = self.member;
            oldest.quality = Quality::default();
            oldest.quality.record(delay, now);
            return;
        }
        let mut quality = Quality::default();
        quality.record(delay, now);
        entries.push(Entry {
            index: self.index,
            member: self.member,
            quality,
        });
    }
}

// One ticket fits inline. Nested groups each learn about their own
// direct member, never about a re-selected leaf.
#[derive(Clone, Default)]
pub(crate) struct Feedback {
    first: Option<Ticket>,
    nested: Vec<Ticket>,
}

impl Feedback {
    // A live UDP socket can keep its chosen members without retaining the
    // handlers themselves. Match the exact Smart instance and member slot.
    pub(crate) fn udp_choices(&self) -> Option<Arc<Self>> {
        self.first.as_ref().map(|_| Arc::new(self.clone()))
    }

    // Check identity only. The caller must still validate live health.
    pub(super) fn matching_member(
        &self,
        lane: &Arc<History>,
        proxies: &[AnyOutboundHandler],
    ) -> Option<usize> {
        let ticket = self
            .first
            .iter()
            .chain(&self.nested)
            .find(|t| Arc::ptr_eq(&t.history, lane))?;
        let proxy = proxies.get(ticket.index)?;
        std::ptr::addr_eq(ticket.member.as_ptr(), Arc::as_ptr(proxy))
            .then_some(ticket.index)
    }

    pub(crate) fn push(&mut self, ticket: Ticket) {
        if self.first.is_none() {
            self.first = Some(ticket);
        } else {
            self.nested.push(ticket);
        }
    }

    pub(crate) fn start(&self) -> Option<Instant> {
        self.first.as_ref().map(|_| Instant::now())
    }

    fn finish(self, delay: Option<Duration>) {
        if let Some(first) = self.first {
            let now = Instant::now();
            first.record(delay, now);
            for ticket in self.nested {
                ticket.record(delay, now);
            }
        }
    }

    pub(crate) fn success(self, delay: Duration) {
        self.finish(Some(delay));
    }

    pub(crate) fn failure(self, error: &std::io::Error) {
        // Protocol errors, local resource failures and policy denials
        // must not all become node failures just because they use Other.
        // A timeout may be DNS or path planning, not a dial.
        let attributable = match error.kind() {
            ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof => true,
            ErrorKind::Other => error
                .get_ref()
                .is_some_and(|e| e.is::<crate::proxy::socks::ServerFailure>()),
            ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::TimedOut => error
                .get_ref()
                .and_then(|e| {
                    e.downcast_ref::<crate::proxy::utils::ProxyEndpointConnectError>(
                    )
                })
                .is_some_and(|e| !e.attempted_paths().is_empty()),
            _ => false,
        };
        if attributable {
            self.finish(None);
        }
    }
}

// Only a new association gets a timer. A local UDP socket by itself is
// not proof that a remote endpoint answered.
pub(crate) struct UdpSample {
    feedback: Feedback,
    start: Instant,
    dial_time: Option<Duration>,
    generation: Arc<std::sync::atomic::AtomicU64>,
    expected: u64,
}

impl UdpSample {
    pub(crate) fn begin(
        feedback: Feedback,
        generation: &Arc<std::sync::atomic::AtomicU64>,
        expected: u64,
    ) -> Option<Box<Self>> {
        let start = feedback.start()?;
        Some(Box::new(Self {
            feedback,
            start,
            dial_time: None,
            generation: generation.clone(),
            expected,
        }))
    }

    // A response confirms success, but application idle time and server
    // processing time are not part of opening the association.
    pub(crate) fn connected(&mut self) {
        self.dial_time = Some(self.start.elapsed());
    }

    pub(crate) fn finish(self, error: Option<&std::io::Error>) {
        let elapsed = self.start.elapsed();
        if self.generation.load(std::sync::atomic::Ordering::Acquire)
            != self.expected
            || elapsed >= FAILURE_WINDOW
        {
            return;
        }
        match error {
            Some(err) => self.feedback.failure(err),
            None => {
                if let Some(delay) = self.dial_time {
                    self.feedback.success(delay);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::utils::test_utils::noop::NoopOutboundHandler;
    use std::sync::atomic::AtomicU64;

    fn node() -> AnyOutboundHandler {
        Arc::new(NoopOutboundHandler {
            name: "same".into(),
        })
    }

    fn candidate() -> Candidate<'static> {
        Candidate {
            name: "same",
            alive: true,
            penalty: 0,
            adjusted_delay: None,
        }
    }

    fn score(quality: &Quality, now: Instant) -> Candidate<'static> {
        let mut c = candidate();
        quality.apply(&mut c, now, Duration::ZERO);
        c
    }

    #[test]
    fn failure_cost_grows_exponentially_and_ages_without_reads_mutating_it() {
        let now = Instant::now();
        let mut q = Quality::default();
        for expected in [0, 6, 14, 30] {
            q.record(None, now);
            assert_eq!(score(&q, now).penalty, expected);
        }
        let later = now + Duration::from_secs(10);
        assert_eq!(score(&q, later).penalty, 15);
        assert_eq!(score(&q, later).penalty, 15);
        q.record(Some(Duration::from_millis(20)), later);
        assert_eq!(score(&q, later).penalty, 3);
        q.record(Some(Duration::from_millis(20)), later);
        assert_eq!(score(&q, later).penalty, 0);
        q.record(None, later);
        assert_eq!(score(&q, later).penalty, 0);
    }

    #[test]
    fn jitter_cost_distinguishes_equal_averages_without_a_trend() {
        let now = Instant::now();
        let mut stable = Quality::default();
        let mut jitter = Quality::default();
        for ms in [20, 50, 20, 5000] {
            stable.record(Some(Duration::from_millis(30)), now);
            jitter.record(Some(Duration::from_millis(ms)), now);
        }
        let stable = score(&stable, now).adjusted_delay.unwrap();
        let jitter = score(&jitter, now).adjusted_delay.unwrap();
        assert_eq!(stable, Duration::from_millis(30));
        assert!(
            jitter > Duration::from_millis(37) && jitter < Duration::from_millis(38)
        );
    }

    #[test]
    fn an_unprobed_trend_respects_tolerance_and_ignores_a_single_failure() {
        let mut q = Quality::default();
        let now = Instant::now();
        for ms in [135, 215, 295, 375] {
            q.record(Some(Duration::from_millis(ms)), now);
        }
        let slow = score(&q, now);
        assert_eq!(slow.penalty, 1);
        q.record(None, now);
        assert_eq!(score(&q, now), slow);
        let mut tolerant = candidate();
        q.apply(&mut tolerant, now, Duration::from_millis(20));
        assert_eq!(tolerant.penalty, 0);
        assert_eq!(tolerant.adjusted_delay, slow.adjusted_delay);
    }

    #[test]
    fn idle_members_restart_with_a_cold_success_rate() {
        let mut q = Quality::default();
        let now = Instant::now();
        let ok = Some(Duration::from_millis(5));
        for _ in 0..12 {
            q.record(ok, now);
        }
        let restart = now + FRESH_FOR;
        for outcome in [None, ok, None] {
            q.record(outcome, restart);
        }
        let c = score(&q, restart);
        assert!(c.penalty >= 2);
        assert_eq!(c.adjusted_delay, None);
        q.record(None, restart + FAILURE_WINDOW);
        assert_eq!(score(&q, restart + FAILURE_WINDOW).penalty, 0);
    }

    #[test]
    fn failure_cap_survives_ranking_and_never_overflows_probe_cost() {
        let now = Instant::now();
        let mut q = Quality::default();
        for _ in 0..2000 {
            q.record(None, now);
        }
        let mut c = candidate();
        c.penalty = 6;
        q.apply(&mut c, now, Duration::ZERO);
        assert_eq!(c.penalty, 100_006);
        assert_eq!(score(&q, now + FAILURE_WINDOW).penalty, 0);
    }

    #[test]
    fn failure_penalty_beats_a_slow_working_member_then_recovers() {
        let now = Instant::now();
        let mut fast = Quality::default();
        let mut slow = Quality::default();
        for _ in 0..4 {
            fast.record(Some(Duration::from_millis(10)), now);
            slow.record(Some(Duration::from_millis(350)), now);
        }
        fast.record(None, now);
        assert_eq!(score(&fast, now).penalty, 0);
        fast.record(None, now);
        assert!(score(&fast, now).penalty > score(&slow, now).penalty);
        assert_eq!(score(&fast, now + FAILURE_WINDOW).penalty, 0);
        for _ in 0..2 {
            fast.record(Some(Duration::from_millis(10)), now);
        }
        assert_eq!(score(&fast, now).penalty, 0);
    }

    #[test]
    fn failures_do_not_keep_an_old_success_latency_alive() {
        let now = Instant::now();
        let mut q = Quality::default();
        for ms in [10, 10, 5000, 10] {
            q.record(Some(Duration::from_millis(ms)), now);
        }
        assert_eq!(
            score(&q, now).adjusted_delay,
            Some(Duration::from_millis(10))
        );
        for tick in 1..=30 {
            q.record(None, now + Duration::from_secs(tick * 10));
        }
        assert_eq!(score(&q, now + FRESH_FOR).adjusted_delay, None);
        q.record(Some(Duration::from_millis(5)), now + FRESH_FOR);
        assert_eq!(score(&q, now + FRESH_FOR).adjusted_delay, None);
    }

    #[test]
    fn passive_feedback_never_revives_a_dead_candidate() {
        let mut q = Quality::default();
        let now = Instant::now();
        for _ in 0..20 {
            q.record(Some(Duration::from_millis(1)), now);
        }
        let mut dead = Candidate {
            alive: false,
            ..candidate()
        };
        let before = dead;
        q.apply(&mut dead, now, Duration::ZERO);
        assert_eq!(dead, before);
    }

    #[test]
    fn replacement_and_late_feedback_never_cross_member_identity() {
        let history = Arc::new(History::default());
        let original = node();
        let late = history.ticket(0, &original);
        history.ticket(0, &original).record(None, Instant::now());
        drop(original);
        let new = node();
        late.record(None, Instant::now());
        let mut candidates = [candidate()];
        history.adjust(&[new], &mut candidates, Duration::ZERO);
        assert_eq!(candidates[0], candidate());
        for index in 0..CAPACITY * 4 {
            history.ticket(index, &node()).record(None, Instant::now());
        }
        assert_eq!(history.0.lock().unwrap().len(), CAPACITY);
    }

    #[test]
    fn eviction_reuses_storage_without_inheriting_a_score() {
        let history = Arc::new(History::default());
        let first = node();
        let now = Instant::now();
        for _ in 0..4 {
            history
                .ticket(0, &first)
                .record(Some(Duration::from_millis(800)), now);
        }
        for _ in 0..2 {
            history.ticket(0, &first).record(None, now);
        }
        for index in 1..CAPACITY {
            history
                .ticket(index, &node())
                .record(None, now + Duration::from_secs(1));
        }
        let buffers = |q: &Quality| {
            (
                q.stats.delay_history.as_ptr(),
                q.stats.success_history.as_ptr(),
            )
        };
        let before = buffers(&history.0.lock().unwrap()[0].quality);
        let replacement = node();
        let later = now + Duration::from_secs(2);
        history.ticket(0, &replacement).record(None, later);
        let entries = history.0.lock().unwrap();
        assert_eq!(entries.len(), CAPACITY);
        let q = &entries.iter().find(|e| e.index == 0).unwrap().quality;
        assert_eq!(buffers(q), before);
        assert!(q.stats.delay_history.is_empty());
        assert_eq!(q.stats.success_history.as_slice(), [false]);
        assert_eq!(score(q, later), candidate());
    }

    #[test]
    fn cancellation_and_unattributed_or_local_errors_do_not_train() {
        let history = Arc::new(History::default());
        let proxy = node();
        for kind in [
            ErrorKind::InvalidInput,
            ErrorKind::Interrupted,
            ErrorKind::Unsupported,
            ErrorKind::PermissionDenied,
            ErrorKind::AddrNotAvailable,
            ErrorKind::OutOfMemory,
            ErrorKind::Other,
        ] {
            let mut feedback = Feedback::default();
            feedback.push(history.ticket(0, &proxy));
            feedback.failure(&kind.into());
        }
        let mut cancelled = Feedback::default();
        cancelled.push(history.ticket(0, &proxy));
        assert!(cancelled.start().is_some());
        drop(cancelled);
        assert!(history.0.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn udp_needs_a_reply_on_the_original_generation() {
        let history = Arc::new(History::default());
        let proxy = node();
        let generation = Arc::new(AtomicU64::new(1));
        let start = |epoch| {
            let mut feedback = Feedback::default();
            feedback.push(history.ticket(0, &proxy));
            UdpSample::begin(feedback, &generation, epoch).unwrap()
        };
        drop(start(1));
        let mut stale = start(0);
        stale.connected();
        stale.finish(None);
        start(0).finish(Some(&ErrorKind::ConnectionReset.into()));
        assert!(history.0.lock().unwrap().is_empty());
        let mut sample = start(1);
        tokio::time::advance(Duration::from_millis(5)).await;
        sample.connected();
        tokio::time::advance(Duration::from_secs(5)).await;
        sample.finish(None);
        let entries = history.0.lock().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].quality.stats.success_history.as_slice(), [true]);
        assert_eq!(entries[0].quality.stats.delay_history.as_slice(), [5]);
    }
}
