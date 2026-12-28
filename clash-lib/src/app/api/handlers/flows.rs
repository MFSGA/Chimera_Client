use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Query, State, WebSocketUpgrade, ws::Message},
    response::IntoResponse,
    routing::get,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{
    app::{
        api::AppState,
        dispatcher::{FlowEndReason, StatisticsManager},
        flow::NetworkPathId,
    },
    session::Network,
};

#[derive(Clone)]
pub(crate) struct FlowState {
    pub statistics_manager: Arc<StatisticsManager>,
}

pub fn routes(statistics_manager: Arc<StatisticsManager>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(handle))
        .with_state(FlowState { statistics_manager })
}

#[derive(Deserialize)]
pub struct FlowQuery {
    pub top: Option<usize>,
    #[allow(dead_code)]
    pub group_by: Option<String>,
    pub include_closed: Option<bool>,
    #[allow(dead_code)]
    pub interval: Option<u64>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FlowRecord {
    pub dst_host: String,
    pub dst_port: u16,
    pub protocol: String,
    pub src_ips: Vec<String>,
    pub conn_count: usize,
    pub active_count: usize,
    pub closed_count: usize,
    pub upload_total: u64,
    pub download_total: u64,
    pub bytes_total: u64,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    /// Tracker IDs folded into this aggregate, allowing callers to join a
    /// connection-level Explain record without changing the aggregate key.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flow_ids: Vec<uuid::Uuid>,
    /// Unique local NIC paths reported by flows folded into this aggregate.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub network_paths: Vec<NetworkPathId>,
    pub country: Option<String>,
    pub asn: Option<String>,
    pub last_seen: DateTime<Utc>,
    /// Counts of terminal reasons among the closed flows folded into this
    /// aggregate. Empty when this record only contains active connections.
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub end_reasons: HashMap<FlowEndReason, usize>,
}

#[derive(Hash, PartialEq, Eq)]
struct FlowKey {
    dst_host: String,
    dst_port: u16,
    protocol: String,
}

struct ConnEntry {
    flow_id: uuid::Uuid,
    src_ip: String,
    upload: u64,
    download: u64,
    rule: String,
    rule_payload: String,
    chains: Vec<String>,
    network_paths: Vec<NetworkPathId>,
    country: Option<String>,
    asn: Option<String>,
    start_time: DateTime<Utc>,
    is_active: bool,
    end_reason: Option<FlowEndReason>,
}

struct Acc {
    src_ips: Vec<String>,
    conn_count: usize,
    active_count: usize,
    closed_count: usize,
    upload_total: u64,
    download_total: u64,
    rule: String,
    rule_payload: String,
    chains: Vec<String>,
    flow_ids: BTreeSet<uuid::Uuid>,
    network_paths: Vec<NetworkPathId>,
    country: Option<String>,
    asn: Option<String>,
    last_seen: DateTime<Utc>,
    end_reasons: HashMap<FlowEndReason, usize>,
}

impl Acc {
    fn apply(&mut self, entry: ConnEntry) {
        if !entry.src_ip.is_empty() && !self.src_ips.contains(&entry.src_ip) {
            self.src_ips.push(entry.src_ip);
        }
        self.conn_count += 1;
        self.flow_ids.insert(entry.flow_id);
        if entry.is_active {
            self.active_count += 1;
        } else {
            self.closed_count += 1;
            if let Some(reason) = entry.end_reason {
                *self.end_reasons.entry(reason).or_default() += 1;
            }
        }
        self.upload_total += entry.upload;
        self.download_total += entry.download;
        if self.rule.is_empty() && !entry.rule.is_empty() {
            self.rule = entry.rule;
        }
        if self.rule_payload.is_empty() && !entry.rule_payload.is_empty() {
            self.rule_payload = entry.rule_payload;
        }
        if self.chains.is_empty() && !entry.chains.is_empty() {
            self.chains = entry.chains;
        }
        for path in entry.network_paths {
            if !self.network_paths.contains(&path) {
                self.network_paths.push(path);
            }
        }
        if self.country.is_none() && entry.country.is_some() {
            self.country = entry.country;
        }
        if self.asn.is_none() && entry.asn.is_some() {
            self.asn = entry.asn;
        }
        if entry.start_time > self.last_seen {
            self.last_seen = entry.start_time;
        }
    }
}

async fn build_flow_records(
    mgr: &StatisticsManager,
    top: usize,
    include_closed: bool,
) -> Vec<FlowRecord> {
    use std::sync::atomic::Ordering;

    let mut map: HashMap<FlowKey, Acc> = HashMap::new();

    macro_rules! merge_info {
        ($info:expr, $chains:expr, $is_active:expr) => {{
            let info = $info;
            let dst_host = info.session_holder.destination.host();
            let dst_port = info.session_holder.destination.port();
            let protocol = match info.session_holder.network {
                Network::Tcp => "tcp".to_string(),
                Network::Udp => "udp".to_string(),
            };
            let key = FlowKey {
                dst_host,
                dst_port,
                protocol,
            };
            let acc = map.entry(key).or_insert_with(|| Acc {
                src_ips: Vec::new(),
                conn_count: 0,
                active_count: 0,
                closed_count: 0,
                upload_total: 0,
                download_total: 0,
                rule: String::new(),
                rule_payload: String::new(),
                chains: Vec::new(),
                flow_ids: BTreeSet::new(),
                network_paths: Vec::new(),
                country: None,
                asn: None,
                last_seen: DateTime::<Utc>::MIN_UTC,
                end_reasons: HashMap::new(),
            });
            acc.apply(ConnEntry {
                flow_id: info.uuid,
                src_ip: info.session_holder.source.ip().to_string(),
                upload: info.upload_total.load(Ordering::Relaxed),
                download: info.download_total.load(Ordering::Relaxed),
                rule: info.rule.clone(),
                rule_payload: info.rule_payload.clone(),
                chains: $chains,
                network_paths: info.network_paths.clone(),
                country: info.session_holder.country.clone(),
                asn: info.session_holder.asn.clone(),
                start_time: info.start_time,
                is_active: $is_active,
                end_reason: None,
            });
        }};
    }

    let active = mgr.active_connections_snapshot().await;
    for info in &active {
        let chains = info.proxy_chain_holder.snapshot().await;
        merge_info!(info, chains, true);
    }

    if include_closed {
        let closed = mgr.closed_flows_snapshot().await;
        for info in &closed {
            let key = FlowKey {
                dst_host: info.host.clone(),
                dst_port: info.destination_port,
                protocol: info.network.clone(),
            };
            let acc = map.entry(key).or_insert_with(|| Acc {
                src_ips: Vec::new(),
                conn_count: 0,
                active_count: 0,
                closed_count: 0,
                upload_total: 0,
                download_total: 0,
                rule: String::new(),
                rule_payload: String::new(),
                chains: Vec::new(),
                flow_ids: BTreeSet::new(),
                network_paths: Vec::new(),
                country: None,
                asn: None,
                last_seen: DateTime::<Utc>::MIN_UTC,
                end_reasons: HashMap::new(),
            });
            acc.apply(ConnEntry {
                flow_id: info.uuid,
                src_ip: info.source_ip.clone(),
                upload: info.upload_total,
                download: info.download_total,
                rule: info.rule.clone(),
                rule_payload: info.rule_payload.clone(),
                chains: info.proxy_chain.clone(),
                network_paths: info.network_paths.clone(),
                country: info.country.clone(),
                asn: info.asn.clone(),
                start_time: info.start_time,
                is_active: false,
                end_reason: Some(info.end_reason),
            });
        }
    }

    let mut records: Vec<FlowRecord> = map
        .into_iter()
        .map(|(key, acc)| {
            let bytes_total = acc.upload_total + acc.download_total;
            FlowRecord {
                dst_host: key.dst_host,
                dst_port: key.dst_port,
                protocol: key.protocol,
                src_ips: acc.src_ips,
                conn_count: acc.conn_count,
                active_count: acc.active_count,
                closed_count: acc.closed_count,
                upload_total: acc.upload_total,
                download_total: acc.download_total,
                bytes_total,
                rule: acc.rule,
                rule_payload: acc.rule_payload,
                chains: acc.chains,
                flow_ids: acc.flow_ids.into_iter().collect(),
                network_paths: acc.network_paths,
                country: acc.country,
                asn: acc.asn,
                last_seen: acc.last_seen,
                end_reasons: acc.end_reasons,
            }
        })
        .collect();

    records.sort_by_key(|record| std::cmp::Reverse(record.bytes_total));
    records.truncate(top);
    records
}

pub async fn handle(
    State(state): State<FlowState>,
    Query(q): Query<FlowQuery>,
) -> impl IntoResponse {
    let top = q.top.unwrap_or(20).clamp(1, 500);
    let include_closed = q.include_closed.unwrap_or(true);

    let records =
        build_flow_records(&state.statistics_manager, top, include_closed).await;
    Json(records).into_response()
}

#[derive(Deserialize)]
pub struct WsFlowQuery {
    pub interval: Option<u64>,
    pub top: Option<usize>,
    pub include_closed: Option<bool>,
}

pub async fn ws_handle(
    ws: WebSocketUpgrade,
    axum::Extension(shutdown): axum::Extension<CancellationToken>,
    State(state): State<Arc<AppState>>,
    Query(q): Query<WsFlowQuery>,
) -> impl IntoResponse {
    let top = q.top.unwrap_or(20).clamp(1, 500);
    let include_closed = q.include_closed.unwrap_or(true);
    let interval_secs = q.interval.unwrap_or(5).max(1);

    let callback = async move |mut socket: axum::extract::ws::WebSocket| {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        loop {
            ticker.tick().await;
            let records =
                build_flow_records(&state.statistics_manager, top, include_closed)
                    .await;
            let body = match serde_json::to_string(&records) {
                Ok(body) => body,
                Err(err) => {
                    warn!("failed to serialize flow records: {}", err);
                    break;
                }
            };

            if let Err(err) = socket.send(Message::Text(body.into())).await {
                debug!("ws/flows send error: {}", err);
                break;
            }
        }
    };

    ws.on_failed_upgrade(|err| warn!("ws/flows upgrade error: {}", err))
        .on_upgrade(async move |socket| {
            // Upgraded sockets otherwise keep the old statistics manager
            // alive when the controller is replaced at the same address.
            shutdown.run_until_cancelled(callback(socket)).await;
        })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use crate::{
        app::dispatcher::{
            ChainedStreamWrapper, FlowEndReason, StatisticsManager, TrackedStream,
        },
        app::flow::{AddressFamily, InterfaceId, NetworkPathId},
        session::{Network, Session, SocksAddr},
    };

    use super::build_flow_records;

    #[tokio::test]
    async fn closed_flow_reason_is_visible_in_aggregate_api_record() {
        let manager = StatisticsManager::new();
        let (io, _peer) = tokio::io::duplex(64);
        let path = NetworkPathId {
            interface: InterfaceId {
                name: "wifi0".to_owned(),
                index: 4,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("192.0.2.10".parse().unwrap()),
            network_generation: 7,
        };
        let stream = TrackedStream::new(
            Box::new(ChainedStreamWrapper::new_with_network_path_id(
                io,
                Some(path.clone()),
            )),
            manager.clone(),
            Session {
                network: Network::Tcp,
                source: "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
                destination: SocksAddr::Domain("test.example".to_owned(), 443),
                ..Default::default()
            },
            None,
        )
        .await;
        let flow_id = stream.id();
        assert!(manager.close(flow_id).await);
        drop(stream);

        let records = build_flow_records(&manager, 20, true).await;
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0]
                .end_reasons
                .get(&FlowEndReason::ControllerRequested),
            Some(&1)
        );
        let json = serde_json::to_value(&records[0]).unwrap();
        assert!(json["dstHost"].is_string());
        assert!(json["dstPort"].is_u64());
        assert!(json["protocol"].is_string());
        assert!(json["srcIps"].is_array());
        assert!(json["connCount"].is_u64());
        assert!(json["activeCount"].is_u64());
        assert!(json["closedCount"].is_u64());
        assert!(json["uploadTotal"].is_u64());
        assert!(json["downloadTotal"].is_u64());
        assert!(json["bytesTotal"].is_u64());
        assert!(json["rule"].is_string());
        assert!(json["rulePayload"].is_string());
        assert!(json["chains"].is_array());
        assert!(json["lastSeen"].is_string());
        assert_eq!(json["endReasons"]["controllerRequested"], 1);
        assert_eq!(records[0].network_paths, vec![path]);
        assert_eq!(records[0].flow_ids, vec![flow_id]);
        let network_path = &json["networkPaths"][0];
        assert_eq!(network_path["interface"]["name"], "wifi0");
        assert_eq!(network_path["interface"]["index"], 4);
        assert_eq!(network_path["family"], "ipv4");
        assert_eq!(network_path["sourceAddress"], "192.0.2.10");
        assert_eq!(network_path["networkGeneration"], 7);
        assert_eq!(json["flowIds"][0], flow_id.to_string());
    }
}
