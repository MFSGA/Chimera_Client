//! Passive per-upstream DNS health observations. Only actual upstream network
//! exchanges update this registry. Cache, hosts and synthetic Fake-IP answers
//! cannot affect these counters; no active probes are performed.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use serde::Serialize;

use super::{Client, ThreadSafeDNSClient};

/// Runtime capabilities of one resolver, independent of its observed success.
#[cfg(feature = "mcp")]
#[derive(Clone, Copy, Debug, Default)]
pub struct PrivacyProfile {
    pub(crate) transport: Option<&'static str>,
    pub(crate) route: Option<&'static str>,
    pub(crate) ecs: bool,
}

/// Passive observations expire without new queries; silence is not health.
const OBSERVATION_MAX_AGE_SECS: u64 = 300;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsHealthStatus {
    Disabled,
    Unknown,
    Healthy,
    Degraded,
    Unavailable,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsUpstreamHealth {
    #[cfg(feature = "mcp")]
    #[serde(skip)]
    pub(crate) socket: Option<crate::app::flow::NetworkPathId>,
    #[cfg(feature = "mcp")]
    #[serde(skip)]
    pub privacy: PrivacyProfile,
    pub server: String,
    pub status: DnsHealthStatus,
    pub successes: u64,
    pub failures: u64,
    pub consecutive_failures: u64,
    pub last_success_at: Option<u64>,
    pub last_failure_at: Option<u64>,
    pub last_error: Option<String>,
}

impl DnsUpstreamHealth {
    fn current_status(&self, now: u64) -> &DnsHealthStatus {
        let last_observed = self.last_success_at.max(self.last_failure_at);
        if last_observed.is_none_or(|timestamp| {
            now.saturating_sub(timestamp) > OBSERVATION_MAX_AGE_SECS
        }) {
            &DnsHealthStatus::Unknown
        } else {
            &self.status
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsGroupHealth {
    pub name: String,
    pub status: DnsHealthStatus,
    pub upstreams: Vec<DnsUpstreamHealth>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsHealthSnapshot {
    pub enabled: bool,
    /// State of the main+fallback path, based on each upstream's last result.
    /// Auxiliary groups (bootstrap/policy/direct) are reported independently.
    pub status: DnsHealthStatus,
    pub passive: bool,
    pub groups: Vec<DnsGroupHealth>,
}

impl DnsHealthSnapshot {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            status: DnsHealthStatus::Disabled,
            passive: true,
            groups: Vec::new(),
        }
    }
}

#[derive(Default, Debug)]
struct TrackerState {
    clients: Vec<(String, DnsUpstreamHealth)>,
}

#[derive(Default, Debug)]
pub(crate) struct DnsHealthTracker {
    inner: Mutex<TrackerState>,
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl DnsHealthTracker {
    fn lock(&self) -> std::sync::MutexGuard<'_, TrackerState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn register(&self, group: &str, server: String) -> usize {
        let mut state = self.lock();
        let index = state.clients.len();
        state.clients.push((
            group.to_owned(),
            DnsUpstreamHealth {
                #[cfg(feature = "mcp")]
                privacy: Default::default(),
                #[cfg(feature = "mcp")]
                socket: None,
                server,
                status: DnsHealthStatus::Unknown,
                successes: 0,
                failures: 0,
                consecutive_failures: 0,
                last_success_at: None,
                last_failure_at: None,
                last_error: None,
            },
        ));
        index
    }

    fn record(&self, index: usize, result: &Result<Message>) {
        self.record_response(
            index,
            result,
            #[cfg(feature = "mcp")]
            None,
        );
    }

    fn record_response(
        &self,
        index: usize,
        result: &Result<Message>,
        #[cfg(feature = "mcp")] socket: Option<crate::app::flow::NetworkPathId>,
    ) {
        let mut state = self.lock();
        let Some((_, entry)) = state.clients.get_mut(index) else {
            return;
        };
        #[cfg(feature = "mcp")]
        {
            entry.socket = socket;
        }
        let timestamp = unix_timestamp();
        let failure = match result {
            Ok(message) => match message.metadata.response_code {
                ResponseCode::NoError | ResponseCode::NXDomain => None,
                code => Some(format!("DNS response code {code}")),
            },
            Err(error) => Some(error.to_string()),
        };
        if let Some(message) = failure {
            entry.status = DnsHealthStatus::Unavailable;
            entry.failures = entry.failures.saturating_add(1);
            entry.consecutive_failures =
                entry.consecutive_failures.saturating_add(1);
            entry.last_failure_at = Some(timestamp);
            // Bound the returned diagnostic payload. It can contain error
            // contexts supplied by transports, never DNS request payloads.
            entry.last_error = Some(message.chars().take(512).collect());
        } else {
            entry.status = DnsHealthStatus::Healthy;
            entry.successes = entry.successes.saturating_add(1);
            entry.consecutive_failures = 0;
            entry.last_success_at = Some(timestamp);
            entry.last_error = None;
        }
    }

    pub(crate) fn record_initialization_failure(
        &self,
        group: &str,
        server: String,
        error: &str,
    ) {
        let index = self.register(group, server);
        self.record(
            index,
            &Err(anyhow::anyhow!("initialization failed: {error}")),
        );
    }

    pub(crate) fn invalidate(&self) {
        // Network-path changes make previous observations stale. Keep the
        // history, but require a fresh real upstream exchange before claiming
        // the new path is healthy or unavailable.
        for (_, entry) in &mut self.lock().clients {
            entry.status = DnsHealthStatus::Unknown;
        }
    }

    /// Read the primary path without copying upstream names or error details.
    pub(crate) fn status(&self) -> DnsHealthStatus {
        let state = self.lock();
        let now = unix_timestamp();
        let mut main = GroupStatus::default();
        let mut fallback = GroupStatus::default();
        for (group, client) in &state.clients {
            let target = match group.as_str() {
                "main" => &mut main,
                "fallback" => &mut fallback,
                _ => continue,
            };
            target.observe(client.current_status(now));
        }
        overall_status(main.finish(), fallback.finish())
    }

    pub(crate) fn snapshot(&self) -> DnsHealthSnapshot {
        let state = self.lock();
        let mut groups: BTreeMap<String, Vec<DnsUpstreamHealth>> = BTreeMap::new();
        let now = unix_timestamp();
        for (group, client) in &state.clients {
            let mut current = client.clone();
            current.status = client.current_status(now).clone();
            groups.entry(group.clone()).or_default().push(current);
        }
        drop(state);
        let groups: Vec<_> = groups
            .into_iter()
            .map(|(name, upstreams)| {
                let mut group = GroupStatus::default();
                for client in &upstreams {
                    group.observe(&client.status);
                }
                DnsGroupHealth {
                    name,
                    status: group.finish().unwrap_or(DnsHealthStatus::Unknown),
                    upstreams,
                }
            })
            .collect();

        let status_for = |name: &str| {
            groups
                .iter()
                .find(|g| g.name == name)
                .map(|g| g.status.clone())
        };
        DnsHealthSnapshot {
            enabled: true,
            status: overall_status(status_for("main"), status_for("fallback")),
            passive: true,
            groups,
        }
    }
}

#[derive(Default)]
struct GroupStatus {
    healthy: bool,
    unavailable: bool,
    unknown: bool,
}

impl GroupStatus {
    fn observe(&mut self, status: &DnsHealthStatus) {
        match status {
            DnsHealthStatus::Unknown => self.unknown = true,
            DnsHealthStatus::Healthy => self.healthy = true,
            _ => self.unavailable = true,
        }
    }

    fn finish(self) -> Option<DnsHealthStatus> {
        match (self.unknown, self.healthy, self.unavailable) {
            (true, _, _) => Some(DnsHealthStatus::Unknown),
            (false, true, true) => Some(DnsHealthStatus::Degraded),
            (false, true, false) => Some(DnsHealthStatus::Healthy),
            (false, false, true) => Some(DnsHealthStatus::Unavailable),
            (false, false, false) => None,
        }
    }
}

fn overall_status(
    main: Option<DnsHealthStatus>,
    fallback: Option<DnsHealthStatus>,
) -> DnsHealthStatus {
    use DnsHealthStatus::{Degraded, Healthy, Unavailable, Unknown};
    match (main, fallback) {
        (None, _) => Unknown,
        (Some(main), None) => main,
        (Some(Healthy), Some(Unavailable | Degraded)) => Degraded,
        (Some(Healthy), _) => Healthy,
        (Some(Unavailable), Some(Unavailable)) => Unavailable,
        (Some(Unknown), _) | (_, Some(Unknown)) => Unknown,
        _ => Degraded,
    }
}

#[derive(Debug)]
struct ObservedClient {
    inner: ThreadSafeDNSClient,
    tracker: Arc<DnsHealthTracker>,
    index: usize,
}

#[async_trait]
impl Client for ObservedClient {
    fn id(&self) -> String {
        self.inner.id()
    }

    #[cfg(feature = "mcp")]
    fn privacy_profile(&self) -> PrivacyProfile {
        self.inner.privacy_profile()
    }

    async fn exchange(&self, request: &Message) -> Result<Message> {
        #[cfg(feature = "mcp")]
        let (result, socket) = match self.inner.exchange_observed(request).await {
            Ok((reply, mut paths)) => {
                let socket =
                    paths.pop().filter(|p| paths.iter().all(|other| other == p));
                (Ok(reply), socket)
            }
            Err(err) => (Err(err), None),
        };
        #[cfg(not(feature = "mcp"))]
        let result = self.inner.exchange(request).await;
        #[cfg(feature = "mcp")]
        crate::app::flow::evidence::exchange(
            request,
            result.is_ok(),
            socket.as_ref(),
            || self.inner.privacy_profile(),
        );
        self.tracker.record_response(
            self.index,
            &result,
            #[cfg(feature = "mcp")]
            socket,
        );
        result
    }

    async fn reset_transport(&self) -> Result<u32> {
        self.inner.reset_transport().await
    }

    fn mark_query_timeout(&self) {
        self.tracker.record(
            self.index,
            &Err(anyhow::anyhow!(
                "upstream did not respond before DNS batch timeout"
            )),
        );
    }
}

pub(crate) fn observe_clients(
    clients: Vec<ThreadSafeDNSClient>,
    group: &str,
    tracker: &Arc<DnsHealthTracker>,
) -> Vec<ThreadSafeDNSClient> {
    clients
        .into_iter()
        .map(|client| {
            let index = tracker.register(group, client.id());
            #[cfg(feature = "mcp")]
            {
                let profile = client.privacy_profile();
                tracker.lock().clients[index].1.privacy = profile;
            }
            Arc::new(ObservedClient {
                inner: client,
                tracker: tracker.clone(),
                index,
            }) as ThreadSafeDNSClient
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, OpCode};

    #[test]
    fn status_matches_snapshot_across_path_changes_and_expiry() {
        use DnsHealthStatus::{Degraded, Healthy, Unavailable, Unknown};

        let tracker = DnsHealthTracker::default();
        let check = |expected| {
            assert_eq!(tracker.status(), expected);
            assert_eq!(tracker.snapshot().status, expected);
        };
        let success = Ok(Message::response(0, OpCode::Query));
        let failure = Err(anyhow::anyhow!("timeout"));
        check(Unknown);
        let bootstrap = tracker.register("bootstrap", "bootstrap".into());
        tracker.record(bootstrap, &success);
        let main = tracker.register("main", "primary".into());
        tracker.record(main, &failure);
        check(Unavailable);
        let backup = tracker.register("fallback", "backup".into());
        check(Unknown);
        tracker.record(backup, &failure);
        check(Unavailable);
        tracker.record(main, &success);
        check(Degraded);
        tracker.lock().clients[backup].1.last_failure_at = Some(0);
        check(Healthy);
        tracker.record(backup, &success);
        let second = tracker.register("main", "secondary".into());
        check(Unknown);
        tracker.record(second, &failure);
        check(Degraded);
        tracker.lock().clients[second].1.last_failure_at = Some(0);
        check(Unknown);
        tracker.record(second, &success);
        check(Healthy);
        tracker.invalidate();
        check(Unknown);
    }

    #[test]
    fn new_health_is_unknown_and_not_assumed_healthy() {
        let tracker = DnsHealthTracker::default();
        tracker.register("main", "dns-1".into());
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.status, DnsHealthStatus::Unknown);
        assert_eq!(snapshot.groups[0].upstreams[0].successes, 0);
        assert!(snapshot.passive);
    }

    #[test]
    fn records_failures_and_recovery_separately_from_dns_negative_answers() {
        let tracker = DnsHealthTracker::default();
        let a = tracker.register("main", "a".into());
        let b = tracker.register("main", "b".into());
        tracker.record(a, &Err(anyhow::anyhow!("timeout")));
        tracker.record(b, &Err(anyhow::anyhow!("refused")));
        assert_eq!(tracker.snapshot().status, DnsHealthStatus::Unavailable);
        tracker.record(
            b,
            &Ok({
                let mut m = Message::response(0, OpCode::Query);
                m.metadata.response_code = ResponseCode::NXDomain;
                m
            }),
        );
        let status = tracker.snapshot();
        assert_eq!(status.status, DnsHealthStatus::Degraded);
        assert_eq!(status.groups[0].upstreams[1].successes, 1);
        assert_eq!(status.groups[0].upstreams[1].consecutive_failures, 0);
        tracker.record(a, &Ok(Message::response(0, OpCode::Query)));
        assert_eq!(tracker.snapshot().status, DnsHealthStatus::Healthy);
    }

    #[test]
    fn batch_timeout_marks_inflight_upstream_as_unavailable() {
        #[derive(Debug)]
        struct PendingClient;
        #[async_trait]
        impl Client for PendingClient {
            fn id(&self) -> String {
                "never-responding".into()
            }
            async fn exchange(&self, _: &Message) -> Result<Message> {
                std::future::pending().await
            }
        }
        let tracker = Arc::new(DnsHealthTracker::default());
        let clients =
            observe_clients(vec![Arc::new(PendingClient)], "main", &tracker);
        assert_eq!(tracker.snapshot().status, DnsHealthStatus::Unknown);
        clients[0].mark_query_timeout();
        let health = tracker.snapshot();
        assert_eq!(health.status, DnsHealthStatus::Unavailable);
        assert_eq!(health.groups[0].upstreams[0].failures, 1);
    }

    #[test]
    fn auxiliary_success_does_not_hide_main_dns_failure() {
        let tracker = DnsHealthTracker::default();
        let main = tracker.register("main", "main-1".into());
        let bootstrap = tracker.register("bootstrap", "bootstrap-1".into());
        tracker.record(main, &Err(anyhow::anyhow!("down")));
        tracker.record(bootstrap, &Ok(Message::response(0, OpCode::Query)));
        assert_eq!(tracker.snapshot().status, DnsHealthStatus::Unavailable);
    }

    #[test]
    fn failed_bootstrap_initialization_is_visible_in_health_snapshot() {
        let tracker = DnsHealthTracker::default();
        tracker.record_initialization_failure(
            "bootstrap",
            "unresolvable.example:53".into(),
            "bootstrap lookup failed",
        );
        let health = tracker.snapshot();
        assert_eq!(health.groups[0].status, DnsHealthStatus::Unavailable);
        assert_eq!(health.status, DnsHealthStatus::Unknown);
        assert!(
            health.groups[0].upstreams[0]
                .last_error
                .as_deref()
                .unwrap()
                .contains("bootstrap lookup failed")
        );
    }

    #[test]
    fn network_reset_invalidates_stale_health_without_erasing_history() {
        let tracker = DnsHealthTracker::default();
        let main = tracker.register("main", "upstream".into());
        tracker.record(main, &Ok(Message::response(0, OpCode::Query)));
        assert_eq!(tracker.snapshot().status, DnsHealthStatus::Healthy);
        tracker.invalidate();
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.status, DnsHealthStatus::Unknown);
        assert_eq!(snapshot.groups[0].upstreams[0].successes, 1);
    }

    #[test]
    fn old_observation_expires_to_unknown() {
        let tracker = DnsHealthTracker::default();
        let main = tracker.register("main", "old-dns".into());
        tracker.record(main, &Ok(Message::response(0, OpCode::Query)));
        tracker.lock().clients[main].1.last_success_at =
            Some(unix_timestamp().saturating_sub(OBSERVATION_MAX_AGE_SECS + 1));
        let health = tracker.snapshot();
        assert_eq!(health.status, DnsHealthStatus::Unknown);
        assert_eq!(health.groups[0].upstreams[0].successes, 1);
    }

    #[test]
    fn fallback_success_means_degraded_not_totally_down() {
        let tracker = DnsHealthTracker::default();
        let main = tracker.register("main", "primary".into());
        let fallback = tracker.register("fallback", "backup".into());
        tracker.record(main, &Err(anyhow::anyhow!("timeout")));
        assert_eq!(tracker.snapshot().status, DnsHealthStatus::Unknown);
        tracker.record(fallback, &Ok(Message::response(0, OpCode::Query)));
        assert_eq!(tracker.snapshot().status, DnsHealthStatus::Degraded);
    }
}
