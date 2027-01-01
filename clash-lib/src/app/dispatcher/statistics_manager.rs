use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, RwLock as StdRwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use chrono::{DateTime, Utc};
#[cfg(not(target_os = "linux"))]
use memory_stats::memory_stats;
use serde::Serialize;
use tokio::sync::{Mutex, RwLock, oneshot::Sender};

use crate::app::flow::{FlowContext, NetworkPathId};
use crate::{app::dispatcher::tracked::Tracked, session::Session};

#[derive(Serialize, Clone, Debug, Default)]
pub struct UserTraffic {
    pub upload: u64,
    pub download: u64,
}

#[derive(Default, Clone, Debug)]
pub struct ProxyChain(Arc<RwLock<Vec<String>>>);

impl ProxyChain {
    pub async fn push(&self, s: String) {
        let mut chain = self.0.write().await;
        chain.push(s);
    }

    pub async fn snapshot(&self) -> Vec<String> {
        self.0.read().await.clone()
    }
}

type ConnectionMap = HashMap<uuid::Uuid, (Tracked, Sender<()>)>;

/// Why a tracked flow left the active connection table.
///
/// For TCP, `NetworkChanged` is recorded when a transport error coincides with
/// an observed network-generation change. For UDP, it also records proactive
/// association retirement or stale-dial rejection at a generation boundary.
/// `OutboundChanged` identifies a UDP association retired after an explicit
/// selector change. These values identify the lifecycle trigger, not proof
/// that it was the sole cause of a transport failure.
#[derive(Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum FlowEndReason {
    Completed,
    InboundClosed,
    OutboundClosed,
    IdleTimeout,
    NetworkChanged,
    OutboundChanged,
    IoError,
    ControllerRequested,
    #[default]
    Unknown,
}

/// Small projection used for a bounded diagnostic timeline.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RecentClosure {
    #[cfg(feature = "mcp")]
    #[serde(skip)]
    pub(crate) silent: bool,
    #[cfg(feature = "mcp")]
    #[serde(skip)]
    pub(crate) received: bool,
    pub flow_id: uuid::Uuid,
    // Filled by diagnostics only if a decision for this exact ID still exists.
    pub current: Option<bool>,
    pub(crate) closed_at_ms: i64,
    pub(crate) end_reason: FlowEndReason,
}

/// Minimal per-tracker evidence. Never serialize the session or proxy chain.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FlowLifecycle {
    id: uuid::Uuid,
    protocol: String,
    started_at: DateTime<Utc>,
    upload: u64,
    download: u64,
    #[serde(flatten)]
    state: FlowLifecycleState,
}

#[derive(Debug, Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum FlowLifecycleState {
    Active,
    Closed {
        closed_at: DateTime<Utc>,
        end_reason: FlowEndReason,
    },
}

impl FlowLifecycle {
    pub(crate) fn end_reason(&self) -> Option<FlowEndReason> {
        match self.state {
            FlowLifecycleState::Active => None,
            FlowLifecycleState::Closed { end_reason, .. } => Some(end_reason),
        }
    }
}

/// Lightweight snapshot kept after a connection closes.
///
/// Unlike `TrackerInfo`, this does not retain the full `Session` or
/// `ProxyChain`, so the closed-flow history cannot keep those heavier runtime
/// objects alive after the connection is gone.
#[derive(Serialize, Clone, Debug)]
pub struct ClosedFlowInfo {
    #[serde(rename = "id")]
    pub uuid: uuid::Uuid,
    #[serde(rename = "upload")]
    pub upload_total: u64,
    #[serde(rename = "download")]
    pub download_total: u64,
    #[serde(rename = "start")]
    pub start_time: DateTime<Utc>,
    /// When the core observed this tracker leaving the active table.
    #[serde(rename = "closedAt")]
    pub closed_at: DateTime<Utc>,
    #[serde(rename = "chains")]
    pub proxy_chain: Vec<String>,
    /// Physical local paths actually reported by the outbound connector.
    #[serde(rename = "networkPaths", skip_serializing_if = "Vec::is_empty")]
    pub network_paths: Vec<NetworkPathId>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
    pub host: String,
    pub destination_port: u16,
    pub network: String,
    pub source_ip: String,
    pub country: Option<String>,
    pub asn: Option<String>,
    #[serde(rename = "endReason")]
    pub end_reason: FlowEndReason,
}

impl ClosedFlowInfo {
    async fn from_tracker_info(
        info: &TrackerInfo,
        closed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            uuid: info.uuid,
            upload_total: info.upload_total.load(Ordering::Acquire),
            download_total: info.download_total.load(Ordering::Acquire),
            start_time: info.start_time,
            closed_at,
            proxy_chain: info.proxy_chain_holder.snapshot().await,
            network_paths: info.network_paths.clone(),
            rule: info.rule.clone(),
            rule_payload: info.rule_payload.clone(),
            host: info.session_holder.destination.host(),
            destination_port: info.session_holder.destination.port(),
            network: info.protocol().to_owned(),
            source_ip: info.session_holder.source.ip().to_string(),
            country: info.session_holder.country.clone(),
            asn: info.session_holder.asn.clone(),
            end_reason: info.end_reason(),
        }
    }
}

const DEFAULT_CLOSED_FLOWS_CAP: usize = 50;

static CLOSED_FLOWS_CAP: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_CLOSED_FLOWS_CAP);

pub fn set_closed_flows_cap(cap: Option<usize>) {
    CLOSED_FLOWS_CAP
        .store(cap.unwrap_or(DEFAULT_CLOSED_FLOWS_CAP), Ordering::Release);
}

fn closed_flows_cap() -> usize {
    CLOSED_FLOWS_CAP.load(Ordering::Acquire)
}

pub struct StatisticsManager {
    connections: Arc<Mutex<ConnectionMap>>,
    closed_flows: Arc<Mutex<VecDeque<ClosedFlowInfo>>>,
    upload_temp: AtomicU64,
    download_temp: AtomicU64,
    upload_blip: AtomicU64,
    download_blip: AtomicU64,
    upload_total: AtomicU64,
    download_total: AtomicU64,
    user_period_stats: Arc<Mutex<HashMap<String, UserTraffic>>>,
}

impl StatisticsManager {
    pub fn new() -> Arc<Self> {
        let v = Arc::new(Self {
            connections: Arc::new(Mutex::new(HashMap::new())),
            closed_flows: Arc::new(Mutex::new(VecDeque::new())),
            upload_temp: AtomicU64::new(0),
            download_temp: AtomicU64::new(0),
            upload_blip: AtomicU64::new(0),
            download_blip: AtomicU64::new(0),
            upload_total: AtomicU64::new(0),
            download_total: AtomicU64::new(0),
            user_period_stats: Arc::new(Mutex::new(HashMap::new())),
        });
        let c = v.clone();
        tokio::spawn(async move {
            c.kick_off().await;
        });
        v
    }

    async fn kick_off(&self) {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            ticker.tick().await;
            self.upload_blip
                .store(self.upload_temp.load(Ordering::Relaxed), Ordering::Relaxed);
            self.upload_temp.store(0, Ordering::Relaxed);
            self.download_blip.store(
                self.download_temp.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            self.download_temp.store(0, Ordering::Relaxed);
        }
    }

    pub async fn track(&self, item: Tracked, close_notify: Sender<()>) {
        let mut connections = self.connections.lock().await;

        connections.insert(item.id(), (item, close_notify));
    }

    pub async fn untrack(&self, id: uuid::Uuid) {
        let Some((tracked, _)) = self.connections.lock().await.remove(&id) else {
            return;
        };

        self.record_closed(tracked, Utc::now()).await;
    }

    async fn record_closed(&self, tracked: Tracked, closed_at: DateTime<Utc>) {
        let info = tracked.tracker_info();
        let upload = info.user_upload.swap(0, Ordering::AcqRel);
        let download = info.user_download.swap(0, Ordering::AcqRel);
        if let Some(user) = &info.session_holder.inbound_user
            && (upload > 0 || download > 0)
        {
            let mut stats = self.user_period_stats.lock().await;
            let entry = stats.entry(user.clone()).or_default();
            entry.upload += upload;
            entry.download += download;
        }

        let flow = ClosedFlowInfo::from_tracker_info(&info, closed_at).await;
        drop(info);

        let mut closed_flows = self.closed_flows.lock().await;
        closed_flows.push_back(flow);
        let cap = closed_flows_cap();
        while closed_flows.len() > cap {
            closed_flows.pop_front();
        }
    }

    pub async fn active_connections_snapshot(&self) -> Vec<Arc<TrackerInfo>> {
        let connections = self.connections.lock().await;
        connections
            .values()
            .map(|(tracked, _)| tracked.tracker_info())
            .collect()
    }

    pub async fn closed_flows_snapshot(&self) -> Vec<ClosedFlowInfo> {
        let closed_flows = self.closed_flows.lock().await;
        closed_flows.iter().cloned().collect()
    }

    pub(crate) async fn recent_closures(&self, limit: usize) -> Vec<RecentClosure> {
        self.closed_flows
            .lock()
            .await
            .iter()
            .rev()
            .take(limit)
            .map(|entry| RecentClosure {
                flow_id: entry.uuid,
                #[cfg(feature = "mcp")]
                silent: entry.upload_total > 0 && entry.download_total == 0,
                #[cfg(feature = "mcp")]
                received: entry.download_total > 0,
                current: None,
                closed_at_ms: entry.closed_at.timestamp_millis(),
                end_reason: entry.end_reason,
            })
            .collect()
    }

    /// Only the requested live IDs, never a copy of all connections or sessions.
    /// A missing tracker can be in handoff, so it does not count as a failure.
    #[cfg(feature = "mcp")]
    pub(crate) async fn reply_flags(
        &self,
        ids: &[uuid::Uuid],
    ) -> HashMap<uuid::Uuid, bool> {
        let mut flags = HashMap::with_capacity(ids.len());
        if ids.is_empty() {
            return flags;
        }
        let connections = self.connections.lock().await;
        for id in ids {
            if let Some((tracker, _)) = connections.get(id) {
                flags.insert(
                    *id,
                    tracker
                        .tracker_info()
                        .download_total
                        .load(Ordering::Relaxed)
                        > 0,
                );
            }
        }
        flags
    }

    /// Read one tracker without copying either table or joining by destination.
    /// A miss can also occur during handoff to closed history or after eviction.
    pub(crate) async fn flow_lifecycle(
        &self,
        id: uuid::Uuid,
    ) -> Option<FlowLifecycle> {
        {
            let connections = self.connections.lock().await;
            if let Some((tracked, _)) = connections.get(&id) {
                let info = tracked.tracker_info();
                return Some(FlowLifecycle {
                    id,
                    protocol: info.protocol().to_owned(),
                    started_at: info.start_time,
                    upload: info.upload_total.load(Ordering::Acquire),
                    download: info.download_total.load(Ordering::Acquire),
                    state: FlowLifecycleState::Active,
                });
            }
        }

        let closed = self.closed_flows.lock().await;
        let info = closed.iter().rev().find(|entry| entry.uuid == id)?;
        Some(FlowLifecycle {
            id,
            protocol: info.network.clone(),
            started_at: info.start_time,
            upload: info.upload_total,
            download: info.download_total,
            state: FlowLifecycleState::Closed {
                closed_at: info.closed_at,
                end_reason: info.end_reason,
            },
        })
    }

    pub async fn drain_user_stats(&self) -> HashMap<String, UserTraffic> {
        let mut result = {
            let mut stats = self.user_period_stats.lock().await;
            std::mem::take(&mut *stats)
        };

        let connections = self.connections.lock().await;
        for (tracked, _) in connections.values() {
            let info = tracked.tracker_info();
            if let Some(user) = &info.session_holder.inbound_user {
                let upload = info.user_upload.swap(0, Ordering::AcqRel);
                let download = info.user_download.swap(0, Ordering::AcqRel);
                if upload > 0 || download > 0 {
                    let entry = result.entry(user.clone()).or_default();
                    entry.upload += upload;
                    entry.download += download;
                }
            }
        }

        result
    }

    pub async fn summary(&self) -> ConnectionSummary {
        let connection_count = self.connections.lock().await.len();
        ConnectionSummary {
            download_total: self.download_total.load(Ordering::Relaxed),
            upload_total: self.upload_total.load(Ordering::Relaxed),
            connection_count,
        }
    }

    pub async fn snapshot(&self) -> Snapshot {
        let tracked = {
            let connections = self.connections.lock().await;
            connections
                .values()
                .map(|(tracked, _)| tracked.tracker_info())
                .collect::<Vec<_>>()
        };

        let mut connections = Vec::with_capacity(tracked.len());
        for tracker in tracked {
            let chain = tracker.proxy_chain_holder.snapshot().await;
            connections.push(TrackerInfo {
                uuid: tracker.uuid,
                session: tracker.session_holder.as_map(),
                upload_total: AtomicU64::new(
                    tracker.upload_total.load(Ordering::Acquire),
                ),
                download_total: AtomicU64::new(
                    tracker.download_total.load(Ordering::Acquire),
                ),
                start_time: tracker.start_time,
                proxy_chain: chain,
                network_paths: tracker.network_paths.clone(),
                rule: tracker.rule.clone(),
                rule_payload: tracker.rule_payload.clone(),
                ..Default::default()
            });
        }

        Snapshot {
            download_total: self.download_total.load(Ordering::Relaxed),
            upload_total: self.upload_total.load(Ordering::Relaxed),
            memory: self.memory_usage(),
            connections,
        }
    }

    pub async fn close(&self, id: uuid::Uuid) -> bool {
        let tracked = self.connections.lock().await.remove(&id);

        match tracked {
            Some((tracked, tx)) => {
                tracked
                    .tracker_info()
                    .set_end_reason(FlowEndReason::ControllerRequested);
                let _ = tx.send(());
                self.record_closed(tracked, Utc::now()).await;
                true
            }
            None => false,
        }
    }

    pub async fn close_all(&self) -> usize {
        let tracked_connections = {
            let mut connections = self.connections.lock().await;
            connections
                .drain()
                .map(|(_, (tracked, tx))| (tracked, tx))
                .collect::<Vec<_>>()
        };

        // All trackers left the table together. Waiting on earlier snapshots
        // must not shift the observed close time of later entries.
        let closed_at = Utc::now();
        let count = tracked_connections.len();
        for (tracked, tx) in tracked_connections {
            tracked
                .tracker_info()
                .set_end_reason(FlowEndReason::ControllerRequested);
            let _ = tx.send(());
            self.record_closed(tracked, closed_at).await;
        }
        count
    }

    pub fn push_downloaded(&self, n: usize) {
        self.download_temp
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        self.download_total
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn push_uploaded(&self, n: usize) {
        self.upload_temp
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        self.upload_total
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn now(&self) -> (u64, u64) {
        (
            self.upload_blip.load(Ordering::Relaxed),
            self.download_blip.load(Ordering::Relaxed),
        )
    }

    pub fn total(&self) -> (u64, u64) {
        (
            self.upload_total.load(Ordering::Relaxed),
            self.download_total.load(Ordering::Relaxed),
        )
    }

    #[allow(dead_code)]
    pub fn reset_statistic(&self) {
        self.upload_temp.store(0, Ordering::Relaxed);
        self.upload_blip.store(0, Ordering::Relaxed);
        self.upload_total.store(0, Ordering::Relaxed);
        self.download_temp.store(0, Ordering::Relaxed);
        self.download_blip.store(0, Ordering::Relaxed);
        self.download_total.store(0, Ordering::Relaxed);
    }

    pub fn memory_usage(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            linux_resident_memory_bytes().unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            memory_stats().map(|x| x.physical_mem).unwrap_or(0)
        }
    }
}

/// The Linux API exposes resident memory only. `memory-stats` also computes
/// virtual memory with `usize` arithmetic, which overflows on 32-bit Linux
/// when the process has a large virtual address space (e.g. under QEMU).
/// Read only the RSS column instead of calculating an unused virtual size.
#[cfg(target_os = "linux")]
fn linux_resident_memory_bytes() -> Option<usize> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    // SAFETY: sysconf(_SC_PAGESIZE) reads a process-level OS setting.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
    }
    parse_linux_statm_resident_bytes(&statm, page_size as u64)
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_statm_resident_bytes(statm: &str, page_size: u64) -> Option<usize> {
    if page_size == 0 {
        return None;
    }
    let mut columns = statm.split_whitespace();
    // The first column is virtual pages, which can exceed the size of a
    // 32-bit usize. We do not need it for the API's RSS measurement.
    columns.next()?.parse::<u64>().ok()?;
    let resident_pages = columns.next()?.parse::<u64>().ok()?;
    let resident_bytes = resident_pages.saturating_mul(page_size);
    Some(usize::try_from(resident_bytes).unwrap_or(usize::MAX))
}

#[derive(Serialize, Default)]
pub struct TrackerInfo {
    #[serde(rename = "id")]
    pub uuid: uuid::Uuid,
    #[serde(rename = "metadata")]
    pub session: HashMap<String, Box<dyn erased_serde::Serialize + Send + Sync>>,

    #[serde(rename = "upload")]
    pub upload_total: AtomicU64,
    #[serde(rename = "download")]
    pub download_total: AtomicU64,
    #[serde(rename = "start")]
    pub start_time: DateTime<Utc>,
    #[serde(rename = "chains")]
    pub proxy_chain: Vec<String>,
    /// Local path identities captured when this stream or datagram was opened.
    #[serde(rename = "networkPaths", skip_serializing_if = "Vec::is_empty")]
    pub network_paths: Vec<NetworkPathId>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,

    #[serde(skip)]
    pub proxy_chain_holder: ProxyChain,
    #[serde(skip)]
    pub session_holder: Session,

    /// Per-connection facts. UDP trackers aggregate traffic by outbound and
    /// client source, so only true single-destination flows populate this.
    #[serde(skip)]
    pub flow_context: Option<FlowContext>,

    /// Per-user byte counters, separate from `upload_total`/`download_total`.
    /// Only incremented when `session_holder.inbound_user` is set.
    /// Swapped to 0 on drain — never touched by `snapshot()`.
    #[serde(skip)]
    pub user_upload: AtomicU64,
    #[serde(skip)]
    pub user_download: AtomicU64,

    /// Updated at the stream boundary and copied into the lightweight closed
    /// history. Keeping it out of the active connection JSON preserves that
    /// API's existing shape.
    #[serde(skip)]
    pub(super) end_reason: StdRwLock<FlowEndReason>,
}

impl TrackerInfo {
    fn protocol(&self) -> &'static str {
        match self.session_holder.network {
            crate::session::Network::Tcp => "tcp",
            crate::session::Network::Udp => "udp",
        }
    }

    pub fn set_end_reason(&self, reason: FlowEndReason) {
        if let Ok(mut current) = self.end_reason.write() {
            *current = reason;
        }
    }

    pub fn end_reason(&self) -> FlowEndReason {
        self.end_reason
            .read()
            .map(|reason| *reason)
            .unwrap_or(FlowEndReason::Unknown)
    }
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSummary {
    pub download_total: u64,
    pub upload_total: u64,
    pub connection_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub download_total: u64,
    pub upload_total: u64,
    pub memory: usize,
    pub connections: Vec<TrackerInfo>,
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{Arc, atomic::AtomicU64},
    };

    use chrono::Utc;

    use crate::{
        app::{
            dispatcher::{ChainedStreamWrapper, TrackedStream},
            flow::{AddressFamily, InterfaceId, NetworkPathId},
        },
        session::{Network, Session, SocksAddr},
    };

    use super::{
        ClosedFlowInfo, FlowEndReason, StatisticsManager, TrackerInfo,
        parse_linux_statm_resident_bytes,
    };

    #[test]
    fn linux_statm_ignores_virtual_size_that_overflows_32_bit() {
        // 2_097_152 virtual pages * 4096 = 8 GiB (> u32::MAX), but
        // physical RSS is a modest 64 pages. Never multiply virtual pages.
        assert_eq!(
            parse_linux_statm_resident_bytes("2097152 64 0 0 0 0 0", 4096),
            Some(262_144)
        );
    }

    #[test]
    fn linux_statm_rejects_bad_fields_and_clamps_large_rss() {
        assert_eq!(parse_linux_statm_resident_bytes("123", 4096), None);
        assert_eq!(parse_linux_statm_resident_bytes("123 nope", 4096), None);
        assert_eq!(parse_linux_statm_resident_bytes("123 5", 0), None);
        assert_eq!(parse_linux_statm_resident_bytes("nope 5", 4096), None);
        assert_eq!(
            parse_linux_statm_resident_bytes(
                "18446744073709551615 18446744073709551615",
                4096
            ),
            Some(usize::MAX)
        );
    }

    #[tokio::test]
    async fn closed_flow_info_extracts_only_flow_fields() {
        let chain = super::ProxyChain::default();
        chain.push("proxy-a".to_string()).await;
        let path = NetworkPathId {
            interface: InterfaceId {
                name: "wifi0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("192.0.2.10".parse().unwrap()),
            network_generation: 7,
        };
        let info = TrackerInfo {
            uuid: uuid::Uuid::new_v4(),
            upload_total: AtomicU64::new(12),
            download_total: AtomicU64::new(34),
            start_time: Utc::now(),
            proxy_chain_holder: chain,
            network_paths: vec![path.clone()],
            rule: "MATCH".to_string(),
            rule_payload: "payload".to_string(),
            session_holder: Session {
                network: Network::Udp,
                source: "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
                destination: SocksAddr::Domain("example.com".to_string(), 443),
                country: Some("US".to_string()),
                asn: Some("AS-example".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let closed_at = Utc::now();
        let flow = ClosedFlowInfo::from_tracker_info(&info, closed_at).await;

        assert_eq!(flow.uuid, info.uuid);
        assert_eq!(flow.closed_at, closed_at);
        assert_eq!(flow.upload_total, 12);
        assert_eq!(flow.download_total, 34);
        assert_eq!(flow.host, "example.com");
        assert_eq!(flow.destination_port, 443);
        assert_eq!(flow.network, "udp");
        assert_eq!(flow.source_ip, "127.0.0.1");
        assert_eq!(flow.proxy_chain, vec!["proxy-a"]);
        assert_eq!(flow.network_paths, vec![path]);
        assert_eq!(flow.country.as_deref(), Some("US"));
        assert_eq!(flow.asn.as_deref(), Some("AS-example"));
        assert_eq!(flow.end_reason, FlowEndReason::Unknown);
    }

    #[tokio::test]
    async fn controller_close_is_retained_with_an_explicit_reason() {
        let manager = StatisticsManager::new();
        let (io, _peer) = tokio::io::duplex(64);
        let stream = crate::app::dispatcher::TrackedStream::new(
            Box::new(crate::app::dispatcher::ChainedStreamWrapper::new(io)),
            manager.clone(),
            Session::default(),
            None,
        )
        .await;
        let id = stream.id();

        assert!(manager.close(id).await);
        drop(stream);

        let closed = manager.closed_flows_snapshot().await;
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].uuid, id);
        assert_eq!(closed[0].end_reason, FlowEndReason::ControllerRequested);
        let json = serde_json::to_value(&closed[0]).unwrap();
        assert_eq!(json["endReason"], "controllerRequested");
    }

    async fn tracked_pair(
        manager: &Arc<StatisticsManager>,
    ) -> (TrackedStream, tokio::io::DuplexStream) {
        let (io, peer) = tokio::io::duplex(64);
        let stream = TrackedStream::new(
            Box::new(ChainedStreamWrapper::new(io)),
            manager.clone(),
            Session {
                network: Network::Tcp,
                source: "127.0.0.1:54321".parse().unwrap(),
                destination: SocksAddr::Domain("private.example".to_owned(), 443),
                inbound_user: Some("private-user".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await;
        (stream, peer)
    }

    #[tokio::test]
    async fn flow_lifecycle_reports_only_the_selected_tracker() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let manager = StatisticsManager::new();
        let (mut first, mut peer) = tracked_pair(&manager).await;
        let (second, _peer) = tracked_pair(&manager).await;
        let id = first.id();
        let info = first.tracker_info();
        info.proxy_chain_holder
            .push("private-proxy".to_owned())
            .await;
        first.write_all(b"abc").await.unwrap();
        peer.write_all(b"reply").await.unwrap();
        first.read_exact(&mut [0; 5]).await.unwrap();
        info.set_end_reason(FlowEndReason::IdleTimeout);
        let active = manager.flow_lifecycle(id).await.unwrap();
        let mut expected = serde_json::json!({
            "id": id, "state": "active", "protocol": "tcp",
            "startedAt": info.start_time, "upload": 3, "download": 5,
        });
        assert_eq!(serde_json::to_value(active).unwrap(), expected);

        manager.untrack(id).await;
        assert!(manager.close(second.id()).await);
        let first_closed = manager.flow_lifecycle(id).await.unwrap();
        let closed_at = manager.closed_flows.lock().await[0].closed_at;
        expected["state"] = "closed".into();
        expected["endReason"] = "idleTimeout".into();
        expected["closedAt"] = serde_json::json!(closed_at);
        assert_eq!(serde_json::to_value(first_closed).unwrap(), expected);
        let second_closed = manager.flow_lifecycle(second.id()).await.unwrap();
        let other = serde_json::to_value(second_closed).unwrap();
        let recent = manager.recent_closures(1).await;
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].flow_id, second.id());
        assert_eq!(other["endReason"], "controllerRequested");
        assert_eq!(other["upload"], 0);
    }

    #[tokio::test]
    async fn flow_lifecycle_waiting_for_history_releases_the_active_table() {
        let manager = StatisticsManager::new();
        let history = manager.closed_flows.lock().await;
        let read = manager.flow_lifecycle(uuid::Uuid::new_v4());
        tokio::pin!(read);
        assert!(futures::poll!(&mut read).is_pending());
        assert!(manager.connections.try_lock().is_ok());
        drop(history);
        assert!(read.await.is_none());
    }

    #[tokio::test]
    async fn flow_lifecycle_misses_during_handoff_and_after_eviction() {
        let manager = StatisticsManager::new();
        let (stream, _peer) = tracked_pair(&manager).await;
        let id = stream.id();
        let info = stream.tracker_info();
        // Pause history publication after the active entry has been removed.
        let chain = info.proxy_chain_holder.0.write().await;
        let finish = manager.untrack(id);
        tokio::pin!(finish);
        assert!(futures::poll!(&mut finish).is_pending());
        assert!(manager.flow_lifecycle(id).await.is_none());
        drop(chain);
        finish.await;
        assert!(manager.flow_lifecycle(id).await.is_some());
        // Fill this manager's ring without changing the process-wide cap.
        for _ in 0..super::closed_flows_cap() {
            let (next, _peer) = tracked_pair(&manager).await;
            manager.untrack(next.id()).await;
        }
        assert!(manager.flow_lifecycle(id).await.is_none());
    }

    #[tokio::test]
    async fn summary_reports_accumulated_totals() {
        let manager = StatisticsManager::new();
        manager.push_uploaded(7);
        manager.push_downloaded(11);

        let summary = manager.summary().await;

        assert_eq!(summary.upload_total, 7);
        assert_eq!(summary.download_total, 11);
        assert_eq!(summary.connection_count, 0);
    }
}
