//! Passive, short-lived observations. Each Smart instance owns two independent
//! lanes. Only a completed business dial can insert a sample.
mod identity;
mod memory;
mod state;

pub(crate) use memory::Memory;
use std::{
    hash::{BuildHasher, RandomState},
    io::ErrorKind,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use lru_time_cache::LruCache;
use tokio::{sync::RwLock, time::Instant};

use super::{
    penalty::ProxyPenalty,
    policy::{Candidate, PenaltySource},
    stats::SiteStats,
};
use crate::{
    app::{
        flow::InterfaceKind,
        runtime_state::{DecisionContext, DecisionVersions, RuntimeStatus},
    },
    proxy::{AnyOutboundHandler, OutboundHandler},
    session::{Session, SocksAddr},
};

const CAPACITY: usize = 32;
const FRESH_FOR: Duration = Duration::from_secs(300);
const FAILURE_WINDOW: Duration = Duration::from_secs(30);

// Only the read-only decision endpoint inspects storage status. The
// business path need not read it, take a bank lock or fetch a snapshot.
#[derive(Clone, Default)]
pub(super) struct Context {
    primary: Option<Arc<Mutex<InterfaceKind>>>,
    enabled: bool,
    write_failed: Option<Arc<AtomicBool>>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Summary {
    environment: &'static str,
    primary_interface_kind: InterfaceKind,
    persistence: &'static str,
}

impl Context {
    pub(super) fn summary(&self) -> Summary {
        let persistence = match &self.write_failed {
            _ if self.primary.is_none() => "memoryOnly",
            _ if !self.enabled => "disabled",
            None => "unavailable",
            Some(flag) if flag.load(Ordering::Acquire) => "retryPending",
            Some(_) => "enabled",
        };
        Summary {
            environment: if self.primary.is_some() {
                "identified"
            } else {
                "temporary"
            },
            primary_interface_kind: self
                .primary
                .as_ref()
                .map_or(InterfaceKind::Unknown, |kind| {
                    *kind.lock().unwrap_or_else(|e| e.into_inner())
                }),
            persistence,
        }
    }
}

/// A read-only view of the bounded outcome window, never a lifetime total.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Recent {
    outcomes: usize,
    failures: usize,
    delay_samples: usize,
    adjusted_dial_ms: Option<u64>,
    penalty_remaining_ms: Option<u64>,
    #[serde(flatten)]
    restored: Option<Restored>,
}

// Restored observations form a prefix of each rolling window. A new
// business result evicts the oldest entry only when that window is full.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Restored {
    restored_from: state::Origin,
    restored_outcomes: u8,
    restored_delay_samples: u8,
}

#[derive(Clone, Default)]
struct Quality {
    restored: Option<Restored>,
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
        let restored = self.restored.and_then(|mut samples| {
            if !has_latency {
                samples.restored_delay_samples = 0;
            }
            if outcomes.is_empty() {
                samples.restored_outcomes = 0;
            }
            (samples.restored_outcomes > 0 || samples.restored_delay_samples > 0)
                .then_some(samples)
        });
        Some(Recent {
            restored,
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
        // A different site can trigger a checkpoint before we see another
        // result. Keep updated == max(success, failure) without renewing it.
        self.updated = self.last_success;
        self.penalty = ProxyPenalty::default();
        self.penalized = false;
        self.stats.success_history.clear();
        if let Some(saved) = &mut self.restored {
            saved.restored_outcomes = 0;
        }
    }

    fn record(&mut self, delay: Option<Duration>, now: Instant) {
        // Completions can take the lock in a different order.
        let previous = self.updated.unwrap_or(now);
        let now = now.max(previous);
        let elapsed = now.duration_since(previous);
        if elapsed >= FRESH_FOR {
            // Older clean histories contribute at most two real latencies.
            // Two fresh successes are still required before they can score.
            let seed = delay.and_then(|_| self.seed(now));
            *self = Self::default();
            if let Some((source, samples)) = seed {
                self.stats.delay_history.extend(samples);
                self.restored = Some(Restored {
                    restored_from: source,
                    restored_outcomes: 0,
                    restored_delay_samples: 2,
                });
            }
        } else if let Some(failure) = self.last_failure {
            if now.duration_since(failure) >= FAILURE_WINDOW {
                self.forgive();
            } else {
                self.penalty.decay(elapsed);
            }
        }
        if let Some(saved) = &mut self.restored
            && self.stats.success_history.is_full()
        {
            saved.restored_outcomes = saved.restored_outcomes.saturating_sub(1);
        }
        self.updated = Some(now);
        if let Some(delay) = delay {
            if self
                .last_success
                .is_some_and(|t| now.duration_since(t) >= FRESH_FOR)
            {
                self.stats.delay_history.clear();
                if let Some(saved) = &mut self.restored {
                    saved.restored_delay_samples = 0;
                }
            } else if let Some(saved) = &mut self.restored
                && self.stats.delay_history.is_full()
            {
                saved.restored_delay_samples =
                    saved.restored_delay_samples.saturating_sub(1);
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
        self.penalized |= outcomes.ends_with(&[false, false])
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
            candidate.penalty_source = Some(PenaltySource::Failures);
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
                    candidate.penalty_source =
                        Some(if candidate.penalty_source.is_some() {
                            PenaltySource::Both
                        } else {
                            PenaltySource::SlowDial
                        });
                    candidate.penalty = candidate.penalty.saturating_add(1);
                }
                candidate.adjusted_delay = Some(dial);
            }
        }
    }
}

#[derive(Clone)]
struct Entry {
    index: usize,
    member: Weak<dyn OutboundHandler>,
    quality: Quality,
}

/// Site preference and result attribution adapted from clash-rs
/// 624b4265 smart/state.rs (Apache-2.0). The two keys in the upstream
/// implementation coincide for an IP literal. Use exactly one logical
/// target here. A locally resolved IP may be shared or never dialed.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    serde::Deserialize,
    serde::Serialize,
)]
pub(super) enum Site {
    Domain(u64),
    Ip(u64),
}

impl Site {
    pub(super) fn scope(site: Option<Self>) -> &'static str {
        match site {
            Some(Self::Domain(_)) => "domain",
            Some(Self::Ip(_)) => "ip",
            None => "group",
        }
    }
}

#[derive(Clone, Default)]
struct Window {
    entries: Vec<Entry>,
    // Slot in this window, not a name that could be reused by another provider.
    last_used: Option<usize>,
}

impl Window {
    fn record(
        &mut self,
        ticket: &Ticket,
        delay: Option<Duration>,
        now: Instant,
        capacity: usize,
    ) {
        let slot = if let Some(slot) = self.entries.iter().position(|entry| {
            entry.index == ticket.index
                && Weak::ptr_eq(&entry.member, &ticket.member)
        }) {
            slot
        } else {
            let entry = Entry {
                index: ticket.index,
                member: ticket.member.clone(),
                quality: Quality::default(),
            };
            if self.entries.len() == capacity {
                let Some((slot, oldest)) = self
                    .entries
                    .iter_mut()
                    .enumerate()
                    .min_by_key(|(_, e)| e.quality.updated)
                else {
                    return;
                };
                if self.last_used == Some(slot) {
                    self.last_used = None;
                }
                *oldest = entry;
                slot
            } else {
                self.entries.push(entry);
                self.entries.len() - 1
            }
        };
        let quality = &mut self.entries[slot].quality;
        quality.record(delay, now);
        // Keep Chimera's single-blip protection. A confirmed failure
        // forgets only this member's preference, never a later winner.
        if delay.is_some() {
            self.last_used = Some(slot);
        } else if quality.penalized && self.last_used == Some(slot) {
            self.last_used = None;
        }
    }
}

const SITE_LIMIT: usize = 128;
const SITE_MEMBERS: usize = 8;

#[derive(Default)]
struct Windows {
    dirty: bool,
    // Keep the unscoped /proxies and group preview compatible. Never
    // consult this aggregate while routing a specific destination.
    group: Window,
    sites: Option<LruCache<Site, Window>>,
}

#[derive(Default)]
pub(super) struct History {
    windows: Mutex<Windows>,
    hasher: RandomState,
    scope: Option<identity::Scope>,
}

impl History {
    pub(super) fn scoped(&self) -> bool {
        self.scope.is_some()
    }

    fn fingerprint(&self, bytes: &[u8]) -> u64 {
        match self.scope {
            Some(scope) => scope.site(bytes),
            None => self.hasher.hash_one(bytes),
        }
    }

    fn ip_site(&self, ip: std::net::IpAddr) -> Site {
        Site::Ip(match ip.to_canonical() {
            std::net::IpAddr::V4(ip) => self.fingerprint(&ip.octets()),
            std::net::IpAddr::V6(ip) => self.fingerprint(&ip.octets()),
        })
    }

    // A keyed, lane-local fingerprint avoids retaining user destinations.
    // No lookup, heap allocation or storage on a cold preview.
    pub(super) fn site(&self, session: Option<&Session>) -> Option<Site> {
        let dest = &session?.destination;
        if let Some(ip) = dest.ip() {
            return (!ip.to_canonical().is_unspecified() || dest.port() != 0)
                .then(|| self.ip_site(ip));
        }
        let name = dest.domain()?;
        let name = if let Some(trimmed) = name.strip_suffix('.') {
            if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                return Some(self.ip_site(ip));
            }
            trimmed
        } else {
            name
        };
        if name.is_empty() || name.len() > 253 {
            return None;
        }
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            let mut bytes = [0u8; 253];
            let lower = &mut bytes[..name.len()];
            lower.copy_from_slice(name.as_bytes());
            lower.make_ascii_lowercase();
            Some(Site::Domain(self.fingerprint(lower)))
        } else {
            Some(Site::Domain(self.fingerprint(name.as_bytes())))
        }
    }

    // Visit only members with actual observations. A moved or replaced
    // slot is cold. A read must not extend expiry or affect eviction order.
    pub(super) fn adjust(
        &self,
        site: Option<Site>,
        proxies: &[AnyOutboundHandler],
        candidates: &mut [Candidate<'_>],
        tolerance: Duration,
        mut report: Option<&mut [Option<Recent>]>,
    ) -> Option<usize> {
        let windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let window = match site {
            Some(site) => windows.sites.as_ref()?.peek(&site)?,
            None => &windows.group,
        };
        let now = Instant::now();
        let mut previous = None;
        for (slot, entry) in window.entries.iter().enumerate() {
            if let Some(proxy) = proxies.get(entry.index)
                && std::ptr::addr_eq(entry.member.as_ptr(), Arc::as_ptr(proxy))
            {
                entry
                    .quality
                    .apply(&mut candidates[entry.index], now, tolerance);
                if let Some(report) = report.as_deref_mut() {
                    report[entry.index] = entry.quality.recent(now);
                }
                if window.last_used == Some(slot)
                    && entry.quality.last_success.is_some_and(|last| {
                        now.saturating_duration_since(last) < FRESH_FOR
                    })
                {
                    previous = Some(entry.index);
                }
            }
        }
        previous
    }

    pub(super) fn ticket(
        self: &Arc<Self>,
        site: Option<Site>,
        index: usize,
        member: &AnyOutboundHandler,
    ) -> Ticket {
        Ticket {
            history: self.clone(),
            site,
            index,
            member: Arc::downgrade(member),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Ticket {
    history: Arc<History>,
    site: Option<Site>,
    index: usize,
    member: Weak<dyn OutboundHandler>,
}

impl Ticket {
    fn record(self, delay: Option<Duration>, now: Instant) {
        let mut windows = self
            .history
            .windows
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        windows.dirty = true;
        windows.group.record(&self, delay, now, CAPACITY);
        if let Some(site) = self.site {
            let sites = windows
                .sites
                .get_or_insert_with(|| LruCache::with_capacity(SITE_LIMIT));
            sites
                .entry(site)
                .or_insert_with(|| Window {
                    entries: Vec::with_capacity(1),
                    ..Window::default()
                })
                .record(&self, delay, now, SITE_MEMBERS);
        }
    }
}

// One ticket fits inline. Nested groups each learn about their own
// direct member, never about a re-selected leaf.
#[derive(Clone, Default)]
pub(crate) struct Feedback {
    pub(crate) explanation: Option<super::SmartChoice>,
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

    // A reuse hint can outlive its socket or lead to a different path.
    // Compute the new target only on actual association creation.
    pub(crate) fn bind_udp_site(&mut self, session: &Session) {
        for ticket in self.first.iter_mut().chain(&mut self.nested) {
            if ticket.site.is_none() {
                ticket.site = ticket.history.site(Some(session));
            }
        }
    }

    pub(crate) fn skip_learning(&mut self) {
        self.first = None;
        self.nested.clear();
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
        if crate::proxy::utils::has_local_dial_error(error) {
            return;
        }
        let attributable = match error.kind() {
            ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof => true,
            ErrorKind::Other => error
                .get_ref()
                .and_then(|e| e.downcast_ref::<crate::proxy::socks::ReplyFailure>())
                .is_some_and(|reply| {
                    matches!(
                        reply,
                        crate::proxy::socks::ReplyFailure::Response { code: 1, .. }
                    )
                }),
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
    dial: Option<(Duration, SocksAddr)>,
    generation: Arc<std::sync::atomic::AtomicU64>,
    expected: u64,
    runtime: Option<(Weak<RwLock<RuntimeStatus>>, DecisionContext)>,
}

impl UdpSample {
    pub(crate) fn begin(
        feedback: Feedback,
        generation: &Arc<std::sync::atomic::AtomicU64>,
        expected: u64,
        status: Option<&Arc<RwLock<RuntimeStatus>>>,
        versions: DecisionVersions,
    ) -> Option<Box<Self>> {
        let start = feedback.start()?;
        Some(Box::new(Self {
            feedback,
            start,
            dial: None,
            generation: generation.clone(),
            expected,
            runtime: status.map(|status| (Arc::downgrade(status), versions.into())),
        }))
    }

    // A response confirms success, but application idle time and server
    // processing time are not part of opening the association.
    pub(crate) fn connected(&mut self, peer: &SocksAddr) {
        self.dial = Some((self.start.elapsed(), peer.clone()));
    }

    pub(crate) fn sent_to(&self, destination: &SocksAddr) -> bool {
        self.dial
            .as_ref()
            .is_some_and(|(_, peer)| peer == destination)
    }

    // A remote DNS proxy may reply with an IP for the sole queried
    // domain. The dispatcher drops the pending sample before a second
    // destination is sent, just as it stops guessing UDP reply aliases.
    pub(crate) fn accepts_reply(&self, source: &SocksAddr) -> bool {
        self.dial.as_ref().is_some_and(|(_, peer)| {
            peer == source
                || (peer.is_domain()
                    && source.ip().is_some()
                    && peer.port() == source.port())
        })
    }

    pub(crate) fn finish(self, error: Option<&std::io::Error>) {
        let elapsed = self.start.elapsed();
        if self.generation.load(std::sync::atomic::Ordering::Acquire)
            != self.expected
            || elapsed >= FAILURE_WINDOW
        {
            return;
        }
        // Check only once, on a real outcome. Never delay a reply behind a
        // runtime writer or count a sample whose context we cannot confirm.
        if let Some((status, started)) = self.runtime {
            let Some(status) = status.upgrade() else {
                return;
            };
            let Ok(status) = status.try_read() else {
                return;
            };
            if started != status.decision_versions().into() {
                return;
            }
        }
        match error {
            Some(err) => self.feedback.failure(err),
            None => {
                if let Some((delay, _)) = self.dial {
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
            penalty_source: None,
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
        fast.record(Some(Duration::from_millis(10)), now);
        assert!(
            score(&fast, now).penalty > 0,
            "recovery needs two successes"
        );
        fast.record(Some(Duration::from_millis(10)), now);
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
        let late = history.ticket(None, 0, &original);
        history
            .ticket(None, 0, &original)
            .record(None, Instant::now());
        drop(original);
        let new = node();
        late.record(None, Instant::now());
        let mut candidates = [candidate()];
        history.adjust(None, &[new], &mut candidates, Duration::ZERO, None);
        assert_eq!(candidates[0], candidate());
        for index in 0..CAPACITY * 4 {
            history
                .ticket(None, index, &node())
                .record(None, Instant::now());
        }
        assert_eq!(
            history.windows.lock().unwrap().group.entries.len(),
            CAPACITY
        );
    }

    #[test]
    fn eviction_reuses_storage_without_inheriting_a_score() {
        let history = Arc::new(History::default());
        let first = node();
        let now = Instant::now();
        for _ in 0..4 {
            history
                .ticket(None, 0, &first)
                .record(Some(Duration::from_millis(800)), now);
        }
        for _ in 0..2 {
            history.ticket(None, 0, &first).record(None, now);
        }
        for index in 1..CAPACITY {
            history
                .ticket(None, index, &node())
                .record(None, now + Duration::from_secs(1));
        }
        let buffers = |q: &Quality| {
            (
                q.stats.delay_history.as_ptr(),
                q.stats.success_history.as_ptr(),
            )
        };
        let before =
            buffers(&history.windows.lock().unwrap().group.entries[0].quality);
        let replacement = node();
        let later = now + Duration::from_secs(2);
        history.ticket(None, 0, &replacement).record(None, later);
        let windows = history.windows.lock().unwrap();
        let entries = &windows.group.entries;
        assert_eq!(entries.len(), CAPACITY);
        let q = &entries.iter().find(|e| e.index == 0).unwrap().quality;
        assert_eq!(buffers(q), before);
        assert!(q.stats.delay_history.is_empty());
        assert_eq!(q.stats.success_history.as_slice(), [false]);
        assert_eq!(score(q, later), candidate());
    }

    #[test]
    fn only_unambiguous_refusals_train_the_failure_window() {
        use crate::proxy::utils::ProxyEndpointConnectError;

        let history = Arc::new(History::default());
        let proxy = node();
        let mut feedback = Feedback::default();
        feedback.push(history.ticket(None, 0, &proxy));
        let refuse_after = |first| {
            feedback
                .clone()
                .failure(&ProxyEndpointConnectError::refusal_after_for_test(&first));
        };
        refuse_after(ErrorKind::OutOfMemory.into());
        #[cfg(unix)]
        refuse_after(std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL));
        #[cfg(windows)]
        refuse_after(std::io::Error::from_raw_os_error(10049));
        assert!(history.windows.lock().unwrap().group.entries.is_empty());

        refuse_after(ErrorKind::ConnectionRefused.into());
        let windows = history.windows.lock().unwrap();
        assert_eq!(windows.group.entries.len(), 1);
        assert_eq!(
            windows.group.entries[0]
                .quality
                .stats
                .success_history
                .as_slice(),
            [false]
        );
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
            feedback.push(history.ticket(None, 0, &proxy));
            feedback.failure(&kind.into());
        }
        let mut cancelled = Feedback::default();
        cancelled.push(history.ticket(None, 0, &proxy));
        assert!(cancelled.start().is_some());
        drop(cancelled);
        assert!(history.windows.lock().unwrap().group.entries.is_empty());
    }

    #[test]
    fn targets_and_members_are_bounded_and_previews_cannot_refresh_them() {
        let history = Arc::new(History::default());
        let node = node();
        let now = Instant::now();
        let oldest = Site::Domain(0);
        let adjust = || {
            history.adjust(
                Some(oldest),
                std::slice::from_ref(&node),
                &mut [candidate()],
                Duration::ZERO,
                None,
            )
        };
        assert_eq!(adjust(), None);
        assert!(history.windows.lock().unwrap().sites.is_none());
        for n in 0..SITE_LIMIT {
            history
                .ticket(Some(Site::Domain(n as u64)), 0, &node)
                .record(Some(Duration::ZERO), now);
        }
        assert_eq!(adjust(), Some(0));
        let ip = Site::Ip(1);
        for n in 0..SITE_MEMBERS * 2 {
            history.ticket(Some(ip), n, &node).record(None, now);
        }
        assert_eq!(adjust(), None);
        let windows = history.windows.lock().unwrap();
        let sites = windows.sites.as_ref().unwrap();
        assert_eq!(sites.len(), SITE_LIMIT);
        assert_eq!(sites.peek(&ip).unwrap().entries.len(), SITE_MEMBERS);
        assert!(sites.peek(&Site::Domain(1)).is_some());
    }

    #[test]
    fn only_the_last_successful_site_member_is_kept_and_replacements_are_cold() {
        let history = Arc::new(History::default());
        let members = [node(), node()];
        let now = Instant::now();
        let site = Some(Site::Domain(42));
        let record = |i: usize, ok: bool| {
            history
                .ticket(site, i, &members[i])
                .record(ok.then_some(Duration::ZERO), now)
        };
        let adjust = |nodes: &[AnyOutboundHandler]| {
            history.adjust(site, nodes, &mut [candidate(); 2], Duration::ZERO, None)
        };
        record(0, true);
        record(1, true);
        record(0, false);
        record(0, false);
        assert_eq!(adjust(&members), Some(1));
        assert_eq!(adjust(&[members[0].clone(), node()]), None);
        assert_eq!(adjust(&[members[1].clone(), members[0].clone()]), None);
        record(1, false);
        assert_eq!(adjust(&members), Some(1));
        record(1, false);
        assert_eq!(adjust(&members), None);
    }

    #[tokio::test(start_paused = true)]
    async fn udp_samples_require_an_unambiguous_peer() {
        let history = Arc::new(History::default());
        let proxy = node();
        let generation = Arc::new(AtomicU64::new(1));
        let mut feedback = Feedback::default();
        feedback.push(history.ticket(None, 0, &proxy));
        let domain = SocksAddr::Domain("one.example".into(), 53);
        let other = SocksAddr::Domain("two.example".into(), 53);
        let peer: SocksAddr = "192.0.2.1:53".parse().unwrap();
        let mut sample =
            UdpSample::begin(feedback, &generation, 1, None, Default::default())
                .unwrap();
        assert!(!sample.accepts_reply(&peer));
        sample.connected(&domain);
        assert!(sample.sent_to(&domain));
        assert!(!sample.sent_to(&other));
        assert!(!sample.sent_to(&peer));
        assert!(sample.accepts_reply(&domain));
        assert!(sample.accepts_reply(&peer));
        assert!(!sample.accepts_reply(&other));
        assert!(!sample.accepts_reply(&"192.0.2.1:54".parse().unwrap()));
        sample.connected(&peer);
        assert!(!sample.accepts_reply(&"192.0.2.2:53".parse().unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn udp_skips_feedback_on_expiry_change_or_unavailable_runtime() {
        let history = Arc::new(History::default());
        let proxy = node();
        let generation = Arc::new(AtomicU64::new(1));
        let mut status = RuntimeStatus::default();
        status.set_automatic_supported_for_test(true);
        status.set_path_priority(vec![], Some(1_000)).unwrap();
        let status = Arc::new(RwLock::new(status));
        let start = |versions| {
            let mut feedback = Feedback::default();
            feedback.push(history.ticket(None, 0, &proxy));
            let mut sample =
                UdpSample::begin(feedback, &generation, 1, Some(&status), versions)
                    .unwrap();
            sample.connected(&SocksAddr::any_ipv4());
            sample
        };
        let old = status.read().await.decision_versions();
        let delayed = start(old);
        tokio::time::advance(Duration::from_secs(1)).await;
        delayed.finish(None);
        start(old).finish(Some(&ErrorKind::ConnectionReset.into()));
        let current = status.read().await.decision_versions();
        let busy = start(current);
        let guard = status.write().await;
        busy.finish(None);
        drop(guard);
        let retired = start(current);
        let (config, policy, network, operation) = current;
        start((config + 1, policy, network, operation)).finish(None);
        start((config, policy, network + 1, operation)).finish(None);
        assert!(history.windows.lock().unwrap().group.entries.is_empty());
        start((config, policy, network, operation + 1)).finish(None);
        drop(status);
        retired.finish(Some(&ErrorKind::ConnectionReset.into()));
        let windows = history.windows.lock().unwrap();
        assert_eq!(windows.group.entries.len(), 1);
        assert_eq!(
            windows.group.entries[0]
                .quality
                .stats
                .success_history
                .as_slice(),
            [true]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn udp_needs_a_reply_on_the_original_generation() {
        let history = Arc::new(History::default());
        let proxy = node();
        let generation = Arc::new(AtomicU64::new(1));
        let start = |epoch| {
            let mut feedback = Feedback::default();
            feedback.push(history.ticket(None, 0, &proxy));
            UdpSample::begin(feedback, &generation, epoch, None, Default::default())
                .unwrap()
        };
        drop(start(1));
        let mut stale = start(0);
        stale.connected(&SocksAddr::any_ipv4());
        stale.finish(None);
        start(0).finish(Some(&ErrorKind::ConnectionReset.into()));
        assert!(history.windows.lock().unwrap().group.entries.is_empty());
        let mut sample = start(1);
        tokio::time::advance(Duration::from_millis(5)).await;
        sample.connected(&SocksAddr::any_ipv4());
        tokio::time::advance(Duration::from_secs(5)).await;
        sample.finish(None);
        let windows = history.windows.lock().unwrap();
        let entries = &windows.group.entries;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].quality.stats.success_history.as_slice(), [true]);
        assert_eq!(entries[0].quality.stats.delay_history.as_slice(), [5]);
    }
}
