//! Import and export bounded Smart state. Adapted from clash-rs 624b4265
//! smart/state.rs and smart/stats.rs (Apache-2.0). Keep the live windows
//! separate from their wire representation and their original clocks.
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use lru_time_cache::LruCache;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    CAPACITY, Entry, FAILURE_WINDOW, FRESH_FOR, History, Quality, SITE_LIMIT,
    SITE_MEMBERS, Site, Window, Windows,
    identity::{Salt, Scope},
};
use crate::proxy::{AnyOutboundHandler, OutboundHandler};

const MAX_AGE: Duration = Duration::from_secs(24 * 3600);
pub(super) const MAX_ROWS: usize = 2048;
const MAX_NETWORKS: usize = 4;
const VERSION: u8 = 1;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Origin {
    Cache,
    NetworkReturn,
}

// Only persistence crosses clock domains. A read must never renew a sample.
#[derive(Clone, Copy)]
pub(super) struct Clock {
    now: Instant,
    wall_ms: u64,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            now: Instant::now(),
            wall_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        }
    }
}

impl Clock {
    // Keep a single wall/monotonic anchor for the entire runtime. Network
    // changes must not extend cooldowns when the system clock is adjusted.
    pub(super) fn current(self) -> Self {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.now).as_millis() as u64;
        Self {
            now,
            wall_ms: self.wall_ms.saturating_add(elapsed),
        }
    }

    fn stamp(self, instant: Instant) -> u64 {
        self.wall_ms.saturating_sub(
            self.now.saturating_duration_since(instant).as_millis() as u64,
        )
    }

    fn instant(self, stamp: u64) -> Option<Instant> {
        let elapsed = Duration::from_millis(self.wall_ms.checked_sub(stamp)?);
        self.now.checked_sub(elapsed)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Row {
    environment: u64,
    lane: u64,
    site: Option<Site>,
    node: u64,
    index: usize,
    preferred: bool,
    updated: u64,
    success: Option<u64>,
    failure: Option<u64>,
    delays: Vec<u16>,
    outcomes: Vec<bool>,
    penalty: f64,
    penalized: bool,
    // Across a live switch also require the *same* provider object.
    #[serde(skip)]
    live: Option<Weak<dyn OutboundHandler>>,
}

impl Quality {
    pub(super) fn seed(&self, now: Instant) -> Option<(Origin, [u16; 2])> {
        let restored = self.restored?;
        if usize::from(restored.restored_delay_samples)
            != self.stats.delay_history.len()
            || now.saturating_duration_since(self.last_success?) >= MAX_AGE
            || !self.stats.success_history.ends_with(&[true; 4])
        {
            return None;
        }
        let [.., penultimate, last] = self.stats.delay_history.as_slice() else {
            return None;
        };
        Some((restored.restored_from, [*penultimate, *last]))
    }
}

impl Row {
    fn fresh(&self, clock: Clock) -> bool {
        let Some(elapsed) = clock.wall_ms.checked_sub(self.updated) else {
            return false;
        };
        let elapsed = Duration::from_millis(elapsed);
        elapsed < FRESH_FOR
            || (elapsed < MAX_AGE
                && self.success == Some(self.updated)
                && self.outcomes.ends_with(&[true; 4])
                && self.delays.len() >= 4)
    }

    fn restore(&self, clock: Clock) -> Option<Quality> {
        if !self.fresh(clock)
            || self.success.max(self.failure) != Some(self.updated)
            || self.success.is_some() == self.delays.is_empty()
            || (self.penalized
                && self.outcomes.iter().filter(|&&ok| !ok).count() < 2)
            || (self.failure.is_none()
                && (self.penalty != 0.0 || self.outcomes.contains(&false)))
        {
            return None;
        }
        let mut quality = Quality {
            updated: Some(clock.instant(self.updated)?),
            last_success: self.success.and_then(|at| clock.instant(at)),
            last_failure: self.failure.and_then(|at| clock.instant(at)),
            penalty: super::ProxyPenalty::from_saved(self.penalty)?,
            penalized: self.penalized,
            restored: Some(super::Restored {
                restored_from: if self.live.is_some() {
                    Origin::NetworkReturn
                } else {
                    Origin::Cache
                },
                restored_outcomes: self.outcomes.len().try_into().ok()?,
                restored_delay_samples: self.delays.len().try_into().ok()?,
            }),
            ..Default::default()
        };
        let stats = &mut quality.stats;
        stats
            .delay_history
            .try_extend_from_slice(&self.delays)
            .ok()?;
        stats
            .success_history
            .try_extend_from_slice(&self.outcomes)
            .ok()?;
        quality.delay = stats
            .connection_score()
            .map(|ms| Duration::from_secs_f64(ms / 1000.0));
        if quality.last_failure.is_some_and(|at| {
            clock.now.saturating_duration_since(at) >= FAILURE_WINDOW
        }) {
            quality.forgive();
            quality.last_success?;
        }
        Some(quality)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SmartStateData {
    version: u8,
    pub(super) salt: Salt,
    rows: Vec<Row>,
}

impl Default for SmartStateData {
    fn default() -> Self {
        Self {
            version: VERSION,
            salt: rand::random(),
            rows: Vec::new(),
        }
    }
}

impl SmartStateData {
    pub(super) fn valid(&self) -> bool {
        self.version == VERSION && self.rows.len() <= MAX_ROWS
    }

    pub(super) fn forget(&mut self, environment: u64) -> bool {
        let before = self.rows.len();
        self.rows.retain(|r| r.environment != environment);
        self.rows.len() != before
    }

    pub(super) fn has_lane(&self, scope: Scope) -> bool {
        self.rows
            .iter()
            .any(|r| r.environment == scope.environment && r.lane == scope.lane)
    }

    pub(super) fn prune(&mut self, clock: Clock) -> bool {
        let before = self.rows.len();
        self.rows.sort_by_key(|r| std::cmp::Reverse(r.updated));
        let mut networks = HashSet::new();
        self.rows.retain(|row| {
            row.fresh(clock)
                && (networks.contains(&row.environment)
                    || (networks.len() < MAX_NETWORKS
                        && networks.insert(row.environment)))
        });
        self.rows.truncate(MAX_ROWS);
        before != self.rows.len()
    }

    pub(super) fn save(&mut self, history: &History, clock: Clock) -> bool {
        let Some(scope) = history.scope else {
            return false;
        };
        // Never hold the history lock for hashing, serialization or IO.
        let (group, sites) = {
            let mut windows =
                history.windows.lock().unwrap_or_else(|e| e.into_inner());
            if !std::mem::take(&mut windows.dirty) {
                return false;
            }
            let sites = windows
                .sites
                .as_ref()
                .into_iter()
                .flat_map(|s| s.peek_iter())
                .map(|(site, window)| (*site, window.clone()))
                .collect::<Vec<_>>();
            (windows.group.clone(), sites)
        };
        let before = self.rows.len();
        self.rows.retain(|row| {
            row.lane != scope.lane || row.environment != scope.environment
        });
        let retained = self.rows.len();
        // Compute the endpoint key once even if many sites use this member.
        let mut nodes = HashMap::new();
        for (site, window) in std::iter::once((None, group))
            .chain(sites.into_iter().map(|(k, v)| (Some(k), v)))
        {
            for (slot, entry) in window.entries.into_iter().enumerate() {
                let q = &entry.quality;
                let Some(at) = q.updated else {
                    continue;
                };
                if clock.now.saturating_duration_since(at) >= FRESH_FOR
                    && !(clock.now.saturating_duration_since(at) < MAX_AGE
                        && q.stats.success_history.ends_with(&[true; 4]))
                {
                    continue;
                }
                let ptr = entry.member.as_ptr().addr();
                let Some(node) = *nodes.entry(ptr).or_insert_with(|| {
                    scope.member(entry.member.upgrade()?.as_ref())
                }) else {
                    continue;
                };
                self.rows.push(Row {
                    environment: scope.environment,
                    lane: scope.lane,
                    site,
                    node,
                    index: entry.index,
                    preferred: window.last_used == Some(slot),
                    updated: clock.stamp(at),
                    success: q.last_success.map(|t| clock.stamp(t)),
                    failure: q.last_failure.map(|t| clock.stamp(t)),
                    delays: q.stats.delay_history.to_vec(),
                    outcomes: q.stats.success_history.to_vec(),
                    penalty: q.penalty.value(),
                    penalized: q.penalized,
                    live: Some(entry.member),
                });
            }
        }
        if self.rows.len() == retained && before == retained {
            return false;
        }
        // Bound staging even for many independent Smart groups.
        if self.rows.len() >= MAX_ROWS * 2 {
            self.prune(clock);
        }
        true
    }

    pub(super) fn history(
        &mut self,
        scope: Scope,
        proxies: &[AnyOutboundHandler],
        clock: Clock,
    ) -> History {
        let mut windows = Windows::default();
        let mut nodes = HashMap::new();
        for row in
            self.rows.iter_mut().rev().filter(|r| {
                r.environment == scope.environment && r.lane == scope.lane
            })
        {
            let Some(proxy) = proxies.get(row.index) else {
                continue;
            };
            if row.live.as_ref().is_some_and(|old| {
                !std::ptr::addr_eq(old.as_ptr(), Arc::as_ptr(proxy))
            }) || *nodes
                .entry(row.index)
                .or_insert_with(|| scope.member(proxy.as_ref()))
                != Some(row.node)
            {
                continue;
            }
            let Some(quality) = row.restore(clock) else {
                continue;
            };
            let member = Arc::downgrade(proxy);
            row.live = Some(member.clone());
            let (window, limit) = match row.site {
                Some(site) => {
                    let sites = windows
                        .sites
                        .get_or_insert_with(|| LruCache::with_capacity(SITE_LIMIT));
                    (
                        sites.entry(site).or_insert_with(Window::default),
                        SITE_MEMBERS,
                    )
                }
                None => (&mut windows.group, CAPACITY),
            };
            // Import oldest first to preserve site eviction order. If two
            // generations of the same endpoint finished, keep the newer one.
            let slot = window
                .entries
                .iter()
                .position(|e| e.index == row.index)
                .unwrap_or(window.entries.len());
            if slot >= limit {
                continue;
            }
            if row.preferred && row.site.is_some() && !quality.penalized {
                window.last_used = Some(slot);
            } else if window.last_used == Some(slot) {
                window.last_used = None;
            }
            let entry = Entry {
                index: row.index,
                member,
                quality,
            };
            if slot == window.entries.len() {
                window.entries.push(entry);
            } else {
                window.entries[slot] = entry;
            }
        }
        History {
            windows: std::sync::Mutex::new(windows),
            scope: Some(scope),
            ..Default::default()
        }
    }
}
