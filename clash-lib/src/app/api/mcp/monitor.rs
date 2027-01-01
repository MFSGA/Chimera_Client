//! Bounded, controller-local alerts. No timer, task or network probe when idle.
//! Fold repeated observations and resume by revision as in meow-rs 387a890e
//! (logbook). Only allowlisted categories live here, never raw messages.
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use rmcp::{ErrorData, RoleServer, service::RequestContext};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    sync::{Semaphore, watch},
    time::Instant,
};
use uuid::Uuid;

use super::{
    McpShared,
    playbook::{self, Finding, Policy, Signal},
    store,
    tools::ChimeraMcp,
};

const CAP: usize = 64;
const REFRESH: Duration = Duration::from_secs(3);

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Watch {
    /// Omit for the first page. Reuse the previous cursor to get new alerts.
    after: Option<String>,
    /// Wait up to 15 seconds for new observations. Zero returns immediately.
    #[serde(default)]
    wait_seconds: u8,
    /// Suggestions only. No policy grants permission to change the system.
    #[serde(default)]
    policy: Policy,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Alert {
    sequence: u64,
    pub(super) at_ms: i64,
    severity: playbook::Severity,
    #[serde(flatten)]
    finding: Finding,
}

#[derive(Default)]
struct Window {
    times: VecDeque<Instant>,
    emitted: Option<Instant>,
}

#[derive(Default)]
struct State {
    sequence: u64,
    alerts: VecDeque<Alert>,
    warnings: HashMap<&'static str, Window>,
    current: Vec<Finding>,
    captured: i64,
    tun_seen: bool,
    members: Option<u64>,
}

impl State {
    fn emit(&mut self, finding: Finding, tx: &watch::Sender<u64>) {
        self.sequence += 1;
        if self.alerts.len() == CAP {
            self.alerts.pop_front();
        }
        self.alerts.push_back(Alert {
            sequence: self.sequence,
            at_ms: chrono::Utc::now().timestamp_millis(),
            severity: finding.severity(),
            finding,
        });
        tx.send_replace(self.sequence);
    }

    fn active(&self) -> Vec<Finding> {
        let mut findings = self.current.clone();
        let now = chrono::Utc::now().timestamp_millis();
        for alert in self.alerts.iter().rev() {
            use Signal::*;
            let f = alert.finding;
            let ttl = match f.kind {
                LogBurst => 60_000,
                RollbackUnverified | ActionUnverified | RolledBack => 300_000,
                _ => continue,
            };
            if (0..ttl).contains(&now.saturating_sub(alert.at_ms))
                && !findings
                    .iter()
                    .any(|v| v.kind == f.kind && v.evidence == f.evidence)
            {
                findings.push(f);
            }
        }
        findings
    }
}

pub(super) struct Monitor {
    epoch: Uuid,
    state: Mutex<State>,
    changes: watch::Sender<u64>,
    watchers: Semaphore,
    refreshed: tokio::sync::Mutex<Option<Instant>>,
}

impl Default for Monitor {
    fn default() -> Self {
        Self {
            epoch: Uuid::new_v4(),
            state: Default::default(),
            changes: watch::channel(0).0,
            watchers: Semaphore::new(4),
            refreshed: Default::default(),
        }
    }
}

impl Monitor {
    pub(super) fn warning(&self, category: &'static str) {
        if category == "other" {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let window = state.warnings.entry(category).or_default();
        let now = Instant::now();
        if window
            .emitted
            .is_some_and(|t| now - t < Duration::from_secs(60))
        {
            return;
        }
        while window
            .times
            .front()
            .is_some_and(|t| now - *t > Duration::from_secs(30))
        {
            window.times.pop_front();
        }
        window.times.push_back(now);
        if window.times.len() == 4 {
            window.times.clear();
            window.emitted = Some(now);
            state.emit(Signal::LogBurst.with(category, 4), &self.changes);
        }
    }

    pub(super) fn action(&self, result: &Value) {
        let signal = match result["status"].as_str() {
            Some("rollback_unverified") => Signal::RollbackUnverified,
            Some("rolled_back") => Signal::RolledBack,
            Some("unverified") => Signal::ActionUnverified,
            _ => return,
        };
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .emit(signal.with("review_recent_operation", 1), &self.changes);
    }

    fn observe(
        &self,
        snapshot: &Value,
        members: Option<u64>,
        history: &[store::Event],
    ) {
        let mut findings = playbook::findings(snapshot, history);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let captured = snapshot["capturedAtMs"].as_i64().unwrap_or_default();
        if captured < state.captured {
            return;
        }
        state.captured = captured;
        // Inactive by itself is normal on a host with TUN disabled.
        if snapshot["tunStatus"] == "ready" {
            state.tun_seen = true;
        } else if state.tun_seen && snapshot["tunStatus"] == "inactive" {
            findings.push(Signal::TunStopped.with("previously_ready", 1));
        }
        if let Some(count) = members {
            let previous = state.members.get_or_insert(count);
            if *previous > 0 && count <= *previous / 2 {
                findings.push(
                    Signal::ProviderLoss.with(
                        "published_members_at_least_halved",
                        *previous - count,
                    ),
                );
            } else {
                *previous = count;
            }
        }
        // Unknown or missing measurements cannot establish recovery.
        for i in 0..state.current.len() {
            use Signal::*;
            let old = state.current[i];
            let pending = match old.kind {
                ProviderLoss => members.is_none(),
                DnsDegraded | DnsUnavailable => snapshot["dnsStatus"] == "unknown",
                NetworkDegraded | NetworkUnavailable => matches!(
                    snapshot["phase"].as_str(),
                    Some("recovering" | "awaitingTraffic" | "observing")
                ),
                _ => false,
            };
            if pending {
                findings.push(Finding {
                    awaiting_confirmation: true,
                    ..old
                });
                continue;
            }
            let recovered = match old.kind {
                DnsDegraded | DnsUnavailable
                    if snapshot["dnsStatus"] == "healthy" =>
                {
                    "dns_healthy"
                }
                TunStopped if snapshot["tunStatus"] == "ready" => "tun_ready",
                NetworkUnavailable | NetworkDegraded
                    if snapshot["phase"] == "trafficVerified" =>
                {
                    "traffic_verified"
                }
                ProviderLoss
                    if members.is_some()
                        && !findings.iter().any(|f| f.kind == ProviderLoss) =>
                {
                    "member_count_above_threshold"
                }
                _ => continue,
            };
            state.emit(Recovered.with(recovered, 1), &self.changes);
        }
        for &f in &findings {
            if !state.current.iter().any(|v| {
                v.kind == f.kind
                    && v.evidence == f.evidence
                    && v.clusters == f.clusters
                    && (f.awaiting_confirmation || !v.awaiting_confirmation)
            }) {
                state.emit(f, &self.changes);
            }
        }
        state.current = findings;
    }

    fn cursor(&self, after: Option<&str>) -> Result<Option<(Uuid, u64)>, ErrorData> {
        let Some(cursor) = after else {
            return Ok(None);
        };
        let invalid = || {
            ErrorData::invalid_params(
                "Expected the previous watch_network cursor.",
                None,
            )
        };
        if cursor.len() > 57 {
            return Err(invalid());
        }
        let (epoch, n) = cursor.split_once(':').ok_or_else(invalid)?;
        let epoch = Uuid::parse_str(epoch).map_err(|_| invalid())?;
        let n = n.parse().map_err(|_| invalid())?;
        Ok(Some((epoch, n)))
    }

    fn page(
        &self,
        after: Option<(Uuid, u64)>,
        policy: Policy,
        expired: bool,
    ) -> Option<Value> {
        let (seq, reset, alerts, active, captured) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let reset = after.is_some_and(|(epoch, n)| {
                epoch != self.epoch
                    || n > state.sequence
                    || n < state.sequence.saturating_sub(CAP as u64)
            });
            let from = if reset {
                0
            } else {
                after.map_or(0, |(_, n)| n)
            };
            if !expired && !reset && state.sequence == from {
                return None;
            }
            let alerts = state
                .alerts
                .iter()
                .filter(|r| r.sequence > from)
                .copied()
                .collect::<Vec<_>>();
            (
                state.sequence,
                reset,
                alerts,
                state.active(),
                state.captured,
            )
        };
        Some(
            json!({"cursor":format!("{}:{seq}",self.epoch),"reset":reset,"alerts":alerts,
            "capturedAtMs":captured,"operationsPlan":playbook::plan(policy,active)}),
        )
    }
}

#[derive(Clone)]
pub(super) struct Reader {
    shared: Arc<McpShared>,
    grant: String,
    expires: i64,
}

impl Reader {
    pub(super) fn new(shared: Arc<McpShared>, grant: String, expires: i64) -> Self {
        Self {
            shared,
            grant,
            expires,
        }
    }
    pub(super) fn require(
        ctx: &RequestContext<RoleServer>,
    ) -> Result<Self, ErrorData> {
        ctx.extensions
            .get::<http::request::Parts>()
            .and_then(|p| p.extensions.get::<Self>())
            .cloned()
            .ok_or_else(|| {
                ErrorData::invalid_request("Reconnect with chimera:read.", None)
            })
    }
    pub(super) fn grant(&self) -> Result<store::Grant, ErrorData> {
        if self.shared.cancel.is_cancelled() || self.expires <= store::now() {
            return Err(ErrorData::invalid_request(
                "Observation expired. Reconnect.",
                None,
            ));
        }
        self.shared.store.grant(&self.grant).ok_or_else(|| {
            ErrorData::invalid_request("Observation expired. Reconnect.", None)
        })
    }
    fn check(&self) -> Result<(), ErrorData> {
        self.grant().map(|_| ())
    }
    pub(super) async fn history(
        &self,
        api: &ChimeraMcp,
        query: super::history::Query,
    ) -> Result<Value, ErrorData> {
        use super::history::{Request, View};
        self.check()?;
        let alerts = if matches!(query.view, View::Timeline { .. }) {
            self.shared
                .monitor
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .alerts
                .iter()
                .copied()
                .collect()
        } else {
            Vec::new()
        };
        let executions =
            if matches!(query.view, View::Timeline { .. } | View::Action(_)) {
                self.shared.actions.executions(&self.grant, query.instance)
            } else {
                Vec::new()
            };
        let request = Request {
            query,
            alerts,
            executions,
        };
        let builder =
            http::Request::get(super::history::PATH).extension(Arc::new(request));
        let result = api.read_request(builder).await?;
        self.check()?;
        Ok(result)
    }

    async fn observe(
        &self,
        api: &ChimeraMcp,
        snapshot: &Value,
        history: &[store::Event],
    ) {
        let members = api
            .read("/__mcp/provider-members")
            .await
            .ok()
            .and_then(|v| v.as_u64());
        self.shared.monitor.observe(snapshot, members, history);
    }
    pub(super) async fn enrich(
        &self,
        api: &ChimeraMcp,
        report: &mut Value,
    ) -> Result<(), ErrorData> {
        let history = self.shared.store.events();
        self.observe(api, report, &history).await;
        self.check()?;
        let active = self
            .shared
            .monitor
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active();
        report["operationsPlan"] = playbook::plan(Policy::Diagnose, active);
        report["operationHistory"] = json!(history);
        Ok(())
    }
    pub(super) async fn watch(
        &self,
        api: &ChimeraMcp,
        input: Watch,
    ) -> Result<Value, ErrorData> {
        if input.wait_seconds > 15 {
            return Err(ErrorData::invalid_params(
                "wait_seconds must be 0..15.",
                None,
            ));
        }
        let monitor = &self.shared.monitor;
        let after = monitor.cursor(input.after.as_deref())?;
        let _permit = monitor.watchers.try_acquire().map_err(|_| {
            ErrorData::invalid_request(
                "Four watchers already active. Retry later.",
                None,
            )
        })?;
        let mut changed = monitor.changes.subscribe();
        let deadline =
            Instant::now() + Duration::from_secs(input.wait_seconds.into());
        loop {
            self.check()?;
            // Coalesce concurrent watchers. This mutex only serializes refreshes;
            // neither alert producers nor any packet handler ever acquires it.
            let next = {
                let mut refreshed = monitor.refreshed.lock().await;
                if refreshed.is_none_or(|t| t.elapsed() >= REFRESH) {
                    let snapshot = api.read("/__mcp/incidents").await?;
                    self.observe(api, &snapshot, &self.shared.store.events())
                        .await;
                    *refreshed = Some(Instant::now());
                }
                refreshed.unwrap_or_else(Instant::now) + REFRESH
            };
            self.check()?;
            if let Some(page) =
                monitor.page(after, input.policy, Instant::now() >= deadline)
            {
                return Ok(page);
            }
            tokio::select! {
                _=self.shared.cancel.cancelled()=>return Err(ErrorData::invalid_request("Observer stopped.",None)),
                _=changed.changed()=>{},
                _=tokio::time::sleep_until(next.min(deadline))=>{}
            }
        }
    }
}

#[test]
fn monitor_folds_bursts_and_resets_stale_cursors_without_exposing_payloads() {
    let m = Monitor::default();
    let page = |after| m.page(after, Policy::Diagnose, true).unwrap();
    let cursor = m.cursor(page(None)["cursor"].as_str()).unwrap();
    for _ in 0..12 {
        m.warning("tls");
    }
    assert_eq!(page(cursor)["alerts"].as_array().unwrap().len(), 1);
    let snapshot =
        json!({"capturedAtMs":1,"tunStatus":"ready","dnsStatus":"healthy"});
    m.observe(&snapshot, Some(10), &[]);
    let stopped =
        json!({"capturedAtMs":2,"tunStatus":"inactive","dnsStatus":"degraded"});
    for _ in 0..3 {
        m.observe(&stopped, Some(4), &[]);
    }
    let recent = page(cursor);
    assert_eq!(recent["alerts"].as_array().unwrap().len(), 4);
    assert_eq!(
        recent["operationsPlan"]["findings"][0]["kind"],
        "tun_stopped"
    );
    let next = m.cursor(recent["cursor"].as_str()).unwrap();
    assert!(m.page(next, Policy::Diagnose, false).is_none());
    m.observe(
        &json!({"capturedAtMs":3,"tunStatus":"ready","dnsStatus":"healthy"}),
        Some(9),
        &[],
    );
    let recovery = page(next);
    let recovered = recovery["alerts"].as_array().unwrap();
    assert_eq!(recovered.len(), 3);
    assert!(recovered.iter().all(|r| r["kind"] == "recovered"));
    m.observe(&json!({"capturedAtMs":4,"phase":"waitingForNetwork","dnsStatus":"unavailable"}),Some(9),&[]);
    let failed = m.cursor(page(None)["cursor"].as_str()).unwrap();
    for phase in ["recovering", "awaitingTraffic"] {
        m.observe(
            &json!({"capturedAtMs":5,"phase":phase,"dnsStatus":"unknown"}),
            Some(9),
            &[],
        );
        let pending = page(failed);
        assert_eq!(pending["alerts"], json!([]));
        assert_eq!(
            pending["operationsPlan"]["findings"][0]["awaitingConfirmation"],
            true
        );
    }
    m.observe(
        &json!({"capturedAtMs":6,"phase":"trafficVerified","dnsStatus":"healthy"}),
        Some(9),
        &[],
    );
    let resumed = page(failed);
    assert_eq!(resumed["alerts"].as_array().unwrap().len(), 2);
    assert!(
        resumed["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["kind"] == "recovered")
    );
    m.observe(
        &json!({"capturedAtMs":7,"phase":"waitingForNetwork"}),
        Some(9),
        &[],
    );
    m.observe(
        &json!({"capturedAtMs":8,"phase":"recovering","dnsStatus":"unavailable"}),
        Some(9),
        &[],
    );
    let urgent = page(None);
    assert_eq!(urgent["operationsPlan"]["severity"], "critical");
    assert_eq!(
        urgent["operationsPlan"]["readOnlyChecks"][0],
        "get_dns_health"
    );
    for _ in 0..=CAP {
        m.action(&json!({"status":"rollback_unverified","private":"hidden"}));
    }
    let gap = page(next);
    assert_eq!(gap["reset"], true);
    assert_eq!(gap["alerts"].as_array().unwrap().len(), CAP);
    assert!(!gap.to_string().contains("hidden"));
    assert_eq!(page(Some((Uuid::new_v4(), 0)))["reset"], true);
    assert!(m.cursor(Some("bad")).is_err());
}

#[tokio::test]
async fn monitor_waiter_wakes_on_redacted_logs_with_read_scope_only() {
    use super::tests::{connect, send};
    use crate::{app::logging::LogEvent, config::def::LogLevel};
    use axum::{Json, Router, routing::get};
    let dir = tempfile::tempdir().unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(8);
    let ready = Arc::new(tokio::sync::Notify::new());
    let signal = ready.clone();
    let api = Router::new().route(
        "/diagnostics",
        get(move || async move {
            signal.notify_one();
            Json(json!({"phase":"observing","capturedAtMs":1}))
        }),
    );
    let app = super::attach(
        Router::new(),
        api,
        dir.path().to_str().unwrap(),
        Some("fixture".into()),
        Default::default(),
        Some(&tx),
    )
    .unwrap();
    let token = connect(&app, false, false).await;
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"watch_network","arguments":{"wait_seconds":15}}});
    let wait = send(&app, "POST", "/mcp", &token, request.to_string());
    let logs = async {
        ready.notified().await;
        for _ in 0..4 {
            assert!(
                tx.send(LogEvent {
                    level: LogLevel::Warning,
                    msg: "dns private-payload".into(),
                })
                .is_ok()
            );
        }
    };
    let ((status, _, response), ()) =
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(wait, logs)
        })
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert!(
        response.contains("log_burst")
            && response.contains("dns")
            && !response.contains("private-payload")
    );
}
