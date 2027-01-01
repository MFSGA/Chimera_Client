//! Fixed-target diagnostics. Reuse the controller's policy, gate and selector checks.
//! The OAuth request extension follows clash-rs 54577e31 (Apache-2.0).
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::{Body, to_bytes},
    http::{Request, header, request::Parts},
};
use rmcp::{ErrorData, RoleServer, service::RequestContext};
use serde_json::{Value, json};
use tokio::time::Instant;
use tower::ServiceExt;
use uuid::Uuid;

use super::{
    McpShared,
    providers::id,
    tools::{ChimeraMcp, summary},
};

type Result<T> = std::result::Result<T, ErrorData>;
const TTL: Duration = Duration::from_secs(120);
const CONTEXT: [&str; 4] = [
    "instanceId",
    "configVersion",
    "policyVersion",
    "networkVersion",
];
const PATH: &str = "/diagnostics/probes";

fn invalid(s: &'static str) -> ErrorData {
    ErrorData::invalid_params(s, None)
}
fn stale() -> ErrorData {
    invalid("Evidence missing or stale. Refresh options and run a new comparison.")
}
fn unavailable() -> ErrorData {
    ErrorData::internal_error("Diagnostic unavailable", None)
}

#[derive(Clone)]
struct Evidence {
    grant: String,
    at: Instant,
    key: Uuid,
    context: Value,
    selector: Value,
    report: Value,
}

#[derive(Default)]
pub(super) struct Reports(Mutex<VecDeque<Evidence>>);

impl Reports {
    fn save(&self, e: Evidence) -> Result<()> {
        let mut rows = self.0.lock().map_err(|_| unavailable())?;
        rows.retain(|r| r.at.elapsed() < TTL);
        if rows.len() >= 32 {
            rows.pop_front();
        }
        rows.push_back(e);
        Ok(())
    }
    // Reuse recent authorized comparisons. Never start a measurement for a trend.
    fn service_trends(
        &self,
        grant: &str,
        context: &Value,
        started: Instant,
        report: &mut Value,
    ) -> Result<()> {
        let rows = self.0.lock().map_err(|_| unavailable())?;
        let service = report["serviceId"].clone();
        for node in report["nodes"].as_array_mut().into_iter().flatten() {
            let mut previous = rows
                .iter()
                .rev()
                .filter(|s| {
                    s.at < started
                        && s.at.elapsed() < TTL
                        && s.grant == grant
                        && s.context == *context
                        && s.report["serviceId"] == service
                })
                .filter_map(|s| {
                    s.report["nodes"]
                        .as_array()?
                        .iter()
                        .find(|n| n["nodeId"] == node["nodeId"])
                });
            let (Some(a), Some(b)) = (previous.next(), previous.next()) else {
                continue;
            };
            if [a, b, &*node].iter().any(|n| n["matched"] != true) {
                continue;
            }
            let (Some(x), Some(y), Some(ms)) = (
                a["elapsedMs"].as_u64(),
                b["elapsedMs"].as_u64(),
                node["elapsedMs"].as_u64(),
            ) else {
                continue;
            };
            let slower = x.max(y);
            if ms >= slower.saturating_mul(3) && ms.saturating_sub(slower) >= 250 {
                node["latencyWarning"] = json!({"baselineUpperMs":slower,"previousSamples":2,
                    "scope":"same_service_and_node_id","nextStep":"confirm_with_fresh_measurement"});
            }
        }
        Ok(())
    }
    /// Bind a switch receipt to the requested group without retaining its name.
    pub(super) fn group_key(&self, grant: &str, key: Uuid) -> Option<u64> {
        let rows = self.0.lock().ok()?;
        let row = rows
            .iter()
            .find(|e| e.grant == grant && e.key == key && e.at.elapsed() < TTL)?;
        Some(crate::app::flow::evidence::AttemptContext::group_key(
            row.selector["group"].as_str()?,
        ))
    }

    fn find(&self, grant: &str, key: Uuid) -> Result<Evidence> {
        self.0
            .lock()
            .map_err(|_| unavailable())?
            .iter()
            .find(|e| e.grant == grant && e.key == key && e.at.elapsed() < TTL)
            .cloned()
            .ok_or_else(stale)
    }
}

#[derive(Clone)]
pub(super) struct Access {
    shared: Arc<McpShared>,
    grant: String,
}

impl Access {
    pub(super) fn new(shared: Arc<McpShared>, grant: String) -> Self {
        Self { shared, grant }
    }
    pub(super) fn require(ctx: &RequestContext<RoleServer>) -> Result<Self> {
        ctx.extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<Self>())
            .cloned()
            .ok_or_else(|| ErrorData::invalid_request(
                "Reconnect with chimera:read chimera:probe and approve active diagnostics.",
                None,
            ))
    }

    // This is an in-process Router. No caller-supplied paths or headers.
    async fn call(
        &self,
        mcp: &ChimeraMcp,
        query: &str,
        selection: Option<(Value, bool)>,
    ) -> Result<Value> {
        self.call_inner(mcp, query, selection, None).await
    }
    async fn call_inner(
        &self,
        mcp: &ChimeraMcp,
        query: &str,
        selection: Option<(Value, bool)>,
        exit: Option<crate::app::api::handlers::probes::ExitCheck>,
    ) -> Result<Value> {
        if self.shared.store.grant(&self.grant).is_none() {
            return Err(stale());
        }
        let builder = if matches!(selection, Some((_, true))) {
            Request::post(PATH)
                .extension(crate::app::api::handlers::probes::DirectBaseline)
        } else if selection.is_some() {
            Request::post(PATH)
        } else {
            Request::get(format!("{PATH}?{query}"))
        };
        let builder = if let Some(check) = exit {
            builder.extension(check)
        } else {
            builder
        };
        let secret = self.shared.secret.as_ref().ok_or_else(unavailable)?;
        let mut auth = http::HeaderValue::from_str(&format!("Bearer {secret}"))
            .map_err(|_| unavailable())?;
        auth.set_sensitive(true);
        let request = builder
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(
                selection
                    .map(|(v, _)| Body::from(v.to_string()))
                    .unwrap_or_default(),
            )
            .map_err(|_| unavailable())?;
        let response = tokio::time::timeout(
            Duration::from_secs(22),
            mcp.api.clone().oneshot(request),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        if !response.status().is_success() {
            return Err(ErrorData::invalid_params(
                format!(
                    "Probe rejected ({}). Refresh options, check policy or wait for cooldown.",
                    response.status()
                ),
                None,
            ));
        }
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .map_err(|_| unavailable())?;
        serde_json::from_slice(&bytes).map_err(|_| unavailable())
    }

    async fn options(&self, mcp: &ChimeraMcp, group: Option<Uuid>) -> Result<Value> {
        let state = mcp.read("/diagnostics").await?;
        let instance = state["instanceId"]
            .as_str()
            .and_then(|s| s.parse::<Uuid>().ok())
            .ok_or_else(unavailable)?;
        let mut query = format!("instanceId={instance}");
        let mut options = self.call(mcp, &query, None).await?;
        if let Some(key) = group {
            let name = resolve(&options["groups"], key)?.to_owned();
            query.push('&');
            query.push_str(
                &url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("group", &name)
                    .finish(),
            );
            options = self.call(mcp, &query, None).await?;
            if options["selector"]["group"] != name {
                return Err(stale());
            }
        }
        if summary(&state, &CONTEXT) != summary(&options, &CONTEXT) {
            return Err(stale());
        }
        Ok(options)
    }

    pub(super) async fn service_backup(
        &self,
        mcp: &ChimeraMcp,
        group: &str,
        service: &str,
    ) -> Result<Value> {
        if !self.services_allowed() {
            return Err(invalid("Approve service checks first."));
        }
        let opts = self.options(mcp, None).await?;
        let context = summary(&opts, &CONTEXT);
        let host = opts["services"]
            .as_array()
            .and_then(|items| items.iter().find(|p| p["id"] == service))
            .and_then(|p| p["host"].as_str())
            .ok_or_else(stale)?;
        let sample = self
            .shared
            .services
            .0
            .lock()
            .map_err(|_| unavailable())?
            .iter()
            .rev()
            .find(|s| {
                s.grant == self.grant
                    && s.context == context
                    && s.report["serviceId"] == service
            })
            .cloned()
            .ok_or_else(stale)?;
        if sample.at.elapsed() >= TTL {
            return Err(stale());
        }
        let query = super::tools::target_query(host)?;
        let scores = mcp
            .read(&format!("/__mcp/backup/{group}?{query}&service=true"))
            .await?;
        if !scores["alternatives"].is_array() {
            return Err(invalid("Use a Smart group."));
        }
        if summary(&mcp.read("/diagnostics").await?, &CONTEXT) != context
            || sample.at.elapsed() >= TTL
            || !self.services_allowed()
        {
            return Err(stale());
        }
        let mut result = sample.report;
        super::intelligence::recommend(&mut result, Some(&scores));
        result["groupId"] = json!(group);
        result["scope"] = scores["scope"].clone();
        result["sampleAgeMs"] = json!(sample.at.elapsed().as_millis());
        Ok(result)
    }
    fn services_allowed(&self) -> bool {
        self.shared
            .store
            .grant(&self.grant)
            .is_some_and(|g| g.services)
    }
    async fn scoped_options(
        &self,
        mcp: &ChimeraMcp,
        group: Option<Uuid>,
        chain: Option<Uuid>,
    ) -> Result<Value> {
        if chain.is_some() && (group.is_some() || !self.services_allowed()) {
            return Err(invalid(
                "Chain checks need service consent and no manual group.",
            ));
        }
        let base = self.options(mcp, group).await?;
        let Some(chain) = chain else { return Ok(base) };
        let name = resolve(&base["chains"], chain)?;
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair(
                "instanceId",
                base["instanceId"].as_str().ok_or_else(stale)?,
            )
            .append_pair("chain", name)
            .finish();
        let scope = self.call(mcp, &query, None).await?;
        if scope["chain"]["name"] != name
            || summary(&scope, &CONTEXT) != summary(&base, &CONTEXT)
        {
            return Err(stale());
        }
        Ok(scope)
    }
    pub(super) async fn service(
        &self,
        mcp: &ChimeraMcp,
        service: &str,
        chain: Option<Uuid>,
        keys: &[Uuid],
    ) -> Result<Value> {
        if !self.services_allowed() {
            return Err(invalid("Reconnect and approve service checks."));
        }
        let options = self.scoped_options(mcp, None, chain).await?;
        let profile = options["services"]
            .as_array()
            .and_then(|v| v.iter().find(|s| s["id"] == service))
            .ok_or_else(|| invalid("Choose a configured service ID."))?;
        let mut names = Vec::new();
        if chain.is_some() {
            names.push(options["proxies"][0].as_str().ok_or_else(stale)?);
        }
        for k in keys {
            let name = resolve(&options["proxies"], *k)?;
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if chain.is_some() && names.len() > 2 {
            return Err(invalid("Only one alternative front is allowed."));
        }
        let mut req = summary(&options, &CONTEXT);
        req["target"] = profile["host"].clone();
        req["serviceId"] = json!(service);
        req["requestId"] = json!(Uuid::new_v4());
        req["chain"] = options["chain"].clone();
        req["proxies"] = json!(names);
        let started = Instant::now();
        let raw = self.call(mcp, "", Some((req.clone(), false))).await?;
        if summary(&req, &CONTEXT) != summary(&raw, &CONTEXT)
            || ["requestId", "serviceId", "target", "chain"]
                .iter()
                .any(|k| raw[*k] != req[*k])
        {
            return Err(stale());
        }
        let mut report = service_report(&raw, &names, chain)?;
        if !self.services_allowed() {
            return Err(stale());
        }
        if chain.is_none() {
            let context = summary(&options, &CONTEXT);
            self.shared.services.service_trends(
                &self.grant,
                &context,
                started,
                &mut report,
            )?;
            self.shared.services.save(Evidence {
                grant: self.grant.clone(),
                at: started,
                key: Uuid::new_v4(),
                context,
                selector: Value::Null,
                report: report.clone(),
            })?;
        }
        super::intelligence::recommend(&mut report, None);
        use super::store::EventKind;
        self.shared
            .store
            .record(
                if chain.is_some() {
                    EventKind::Chain
                } else {
                    EventKind::Service
                },
                report["anyMatched"].as_bool(),
            )
            .await;
        Ok(report)
    }
    pub(super) async fn list(
        &self,
        mcp: &ChimeraMcp,
        group: Option<Uuid>,
        chain: Option<Uuid>,
    ) -> Result<Value> {
        let options = self.scoped_options(mcp, group, chain).await?;
        let mut result = summary(&options, &CONTEXT);
        if self.services_allowed() {
            result["chains"] = ids(&options["chains"]);
            result["chainId"] = json!(chain);
            result["chainsTruncated"] = options["chainsTruncated"].clone();
            result["services"] = json!(
                options["services"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|s| summary(s, &["id", "allowDirect", "expectedStatus"]))
                    .collect::<Vec<_>>()
            );
        }
        result["groups"] = ids(&options["groups"]);
        result["nodes"] = ids(&options["proxies"]);
        result["groupId"] = json!(group);
        result["currentId"] = json!(options["selector"]["current"].as_str().map(id));
        result["truncated"] = json!(
            options["truncated"] == true || options["groupsTruncated"] == true
        );
        result["targets"] = options["targets"].clone();
        Ok(result)
    }

    pub(super) async fn run(
        &self,
        mcp: &ChimeraMcp,
        group: Option<Uuid>,
        keys: &[Uuid],
        target: &str,
    ) -> Result<Value> {
        let options = self.options(mcp, group).await?;
        self.measure(mcp, &options, keys, target, false).await
    }

    async fn measure(
        &self,
        mcp: &ChimeraMcp,
        options: &Value,
        keys: &[Uuid],
        target: &str,
        direct_baseline: bool,
    ) -> Result<Value> {
        let names = selection(options, keys, target, direct_baseline)?;
        let mut request = summary(options, &CONTEXT);
        let key = Uuid::new_v4();
        request["requestId"] = json!(key);
        request["target"] = json!(target);
        request["proxies"] = json!(names);
        request["selector"] = options["selector"].clone();
        let at = Instant::now();
        let raw = self.call(mcp, "", Some((request, direct_baseline))).await?;
        if raw["requestId"] != key.to_string()
            || raw["target"] != target
            || raw["selector"] != options["selector"]
            || summary(&raw, &CONTEXT) != summary(options, &CONTEXT)
        {
            return Err(stale());
        }
        let mut report = analyze(&raw, &names)?;
        if let Some(advice) =
            self.shared
                .repairs
                .advice(&self.grant, &options["selector"], &report)
        {
            report["repairAdvice"] = advice;
        }
        self.shared.reports.save(Evidence {
            grant: self.grant.clone(),
            at,
            key,
            context: summary(options, &CONTEXT),
            selector: options["selector"].clone(),
            report: report.clone(),
        })?;
        Ok(report)
    }

    pub(super) fn evidence(&self, key: Uuid) -> Result<Value> {
        Ok(self.shared.reports.find(&self.grant, key)?.report)
    }

    pub(super) async fn egress(
        &self,
        mcp: &ChimeraMcp,
        node: Uuid,
    ) -> Result<Value> {
        let target = "www.cloudflare.com";
        let options = self.options(mcp, None).await?;
        let names = selection(&options, &[node], target, false)?;
        let mut request = summary(&options, &CONTEXT);
        let key = Uuid::new_v4();
        request["proxies"] = json!(names);
        request["target"] = json!(target);
        request["requestId"] = json!(key);
        let check = crate::app::api::handlers::probes::ExitCheck::default();
        let raw = self
            .call_inner(mcp, "", Some((request, false)), Some(check.clone()))
            .await?;
        if raw["requestId"] != key.to_string()
            || raw["target"] != target
            || summary(&raw, &CONTEXT) != summary(&options, &CONTEXT)
        {
            return Err(stale());
        }
        let same = check.comparison();
        Ok(
            json!({"status":if same.is_some(){"compared"}else{"inconclusive"},"sameExit":same,"scope":"fixed_site_only"}),
        )
    }

    pub(super) async fn apply_selection(
        &self,
        mcp: &ChimeraMcp,
        key: Uuid,
        node: Uuid,
        repair: bool,
    ) -> Result<Value> {
        use super::actions::send;
        let before = self.shared.reports.find(&self.grant, key)?;
        let plan = self.switch(mcp, key, node, false).await?;
        let revision = before.selector["revision"].as_str().ok_or_else(stale)?;
        let (rev, providers) = revision.split_once('.').ok_or_else(stale)?;
        let next = rev
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(stale)?;
        if repair && before.at.elapsed() > Duration::from_secs(90) {
            return Err(stale());
        }
        let change = |from: Value, to: Value, revision: &str| json!({"group":plan["groupId"],"from":from,"to":to,"revision":revision});
        let path = "/__mcp/select";
        send(
            mcp,
            http::Method::PUT,
            path,
            change(plan["fromId"].clone(), json!(node), revision),
        )
        .await?;
        if !repair {
            return Ok(
                json!({"status":"selection_verified","rollbackId":plan["fromId"]}),
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut effect = "inconclusive";
        if let Ok(result) = self.switch(mcp, key, node, true).await {
            effect = self.shared.repairs.record(
                &self.grant,
                &before.selector,
                &before.report,
                node,
                &result["comparison"],
            );
            if result["status"] == "selection_and_tls_verified" {
                return Ok(
                    json!({"status":"selection_and_tls_verified","rollbackId":plan["fromId"],"effect":effect}),
                );
            }
        }
        let rollback = change(
            json!(node),
            plan["fromId"].clone(),
            &format!("{next}.{providers}"),
        );
        let restored = send(mcp, http::Method::PUT, path, rollback).await.is_ok();
        Ok(
            json!({"status":if restored{"rolled_back"}else{"rollback_unverified"},"effect":effect}),
        )
    }

    pub(super) async fn switch(
        &self,
        mcp: &ChimeraMcp,
        key: Uuid,
        node: Uuid,
        verify: bool,
    ) -> Result<Value> {
        let before = self.shared.reports.find(&self.grant, key)?;
        let group = id(before.selector["group"].as_str().ok_or_else(stale)?);
        let options = self.options(mcp, Some(group)).await?;
        let current = precheck(&before, &options, node, verify)?;
        let mut result = json!({"groupId":group,"fromId":current,"toId":node,"rollbackId":current,"reportId":key,"appliedByTool":false});
        if !verify {
            result["status"] = json!("ready_for_manual_confirmation");
            result["nextStep"] = json!(
                "Switch in the local controller, then call verify_node_switch with the same report and node IDs."
            );
            return Ok(result);
        }
        let mut keys = vec![node];
        if current != id("DIRECT") {
            keys.push(current);
        }
        let target = before.report["target"].as_str().ok_or_else(stale)?;
        let after = self
            .measure(mcp, &options, &keys, target, current == id("DIRECT"))
            .await?;
        let passed = verified(&after, node);
        result["status"] = json!(if passed {
            "selection_and_tls_verified"
        } else {
            "selection_changed_path_unverified"
        });
        result["comparison"] = after;
        Ok(result)
    }
}

fn ids(values: &Value) -> Value {
    Value::Array(
        values
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|name| json!(id(name)))
            .collect(),
    )
}
fn resolve(values: &Value, key: Uuid) -> Result<&str> {
    values
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find(|v| id(v) == key)
        .ok_or_else(stale)
}

fn selection<'a>(
    options: &'a Value,
    keys: &[Uuid],
    target: &str,
    direct_baseline: bool,
) -> Result<Vec<&'a str>> {
    if !matches!(target, "www.gstatic.com" | "www.cloudflare.com")
        || !options["targets"]
            .as_array()
            .is_some_and(|v| v.iter().any(|s| s == target))
    {
        return Err(invalid("Use a supported diagnostic target."));
    }
    if keys.is_empty() || keys.len() > 3 {
        return Err(invalid("Select one to three nodes."));
    }
    let mut names = Vec::new();
    if let Some(current) = options["selector"]["current"]
        .as_str()
        .filter(|s| *s != "DIRECT")
    {
        names.push(current);
    }
    for key in keys {
        let name = resolve(&options["proxies"], *key)?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.len() > 3
        || (!direct_baseline
            && !options["selector"].is_null()
            && names.iter().all(|v| options["selector"]["current"] == *v))
    {
        return Err(invalid(
            "Select an alternative. At most three members including the current proxy.",
        ));
    }
    Ok(names)
}

fn step(value: &Value) -> Value {
    let mut row = summary(
        value,
        &["status", "phase", "elapsedMs", "reason", "dialMs", "tlsMs"],
    );
    row["nextStep"] = json!(match value["status"].as_str() {
        Some("verified" | "resolved") => "none",
        Some("skipped" | "blocked") => "check_policy",
        _ if value["phase"] == "dns" => "inspect_dns_health",
        _ if value["phase"] == "tls" => "inspect_certificate_and_tls",
        _ => "inspect_tcp_path",
    });
    row
}

fn analyze(raw: &Value, names: &[&str]) -> Result<Value> {
    let paths = raw["proxies"]
        .as_array()
        .filter(|v| v.len() == names.len())
        .ok_or_else(unavailable)?;
    let mut report = summary(raw, &CONTEXT);
    report["reportId"] = raw["requestId"].clone();
    report["target"] = raw["target"].clone();
    report["startedAtMs"] = raw["startedAtMs"].clone();
    report["dns"] = step(&raw["dns"]);
    report["direct"] = step(&raw["direct"]);
    report["groupId"] = json!(raw["selector"]["group"].as_str().map(id));
    report["currentId"] = json!(raw["selector"]["current"].as_str().map(id));
    let rows: Vec<_> = names
        .iter()
        .zip(paths)
        .map(|(name, path)| {
            let mut row = step(path);
            row["nodeId"] = json!(id(name));
            row
        })
        .collect();
    report["fastestVerifiedId"] = rows
        .iter()
        .filter(|row| row["status"] == "verified" && row["elapsedMs"].is_u64())
        .min_by_key(|row| row["elapsedMs"].as_u64())
        .map(|row| row["nodeId"].clone())
        .unwrap_or(Value::Null);
    report["nodes"] = Value::Array(rows);
    Ok(report)
}

fn service_step(path: &Value) -> Value {
    let mut row = step(path);
    let http = summary(&path["http"], &["status", "statusCode", "elapsedMs"]);
    let code = http["statusCode"].as_u64();
    let matched = path["status"] == "verified"
        && http["status"] == "matched"
        && code.is_some_and(|n| (200..400).contains(&n));
    if path["status"] == "verified" && !matched {
        row["nextStep"] = json!(match code {
            Some(401 | 403) => "check_service_access",
            Some(429) => "respect_rate_limit",
            Some(500..=599) => "check_service_status",
            _ => "inspect_http_response",
        });
    }
    row["http"] = http;
    row["matched"] = json!(matched);
    row
}
fn service_report(
    raw: &Value,
    names: &[&str],
    chain: Option<Uuid>,
) -> Result<Value> {
    let paths = raw["proxies"]
        .as_array()
        .filter(|v| v.len() == names.len())
        .ok_or_else(unavailable)?;
    let mut report = summary(raw, &CONTEXT);
    report["serviceId"] = raw["serviceId"].clone();
    report["chainId"] = json!(chain);
    report["dns"] = step(&raw["dns"]);
    report["direct"] = service_step(&raw["direct"]);
    report["startedAtMs"] = raw["startedAtMs"].clone();
    let mut nodes = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let mut node = if chain.is_some() {
            let comparison = raw["chainResults"].get(i).ok_or_else(unavailable)?;
            let mut full = service_step(&comparison["path"]);
            full["frontOnly"] = service_step(&paths[i]);
            full["transportDiagnosis"] = comparison["diagnosis"].clone();
            full
        } else {
            service_step(&paths[i])
        };
        node["nodeId"] = json!(id(name));
        nodes.push(node);
    }
    report["anyMatched"] = json!(nodes.iter().any(|n| n["matched"] == true));
    report["nodes"] = Value::Array(nodes);
    Ok(report)
}
pub(super) fn verified(report: &Value, node: Uuid) -> bool {
    report["nodes"].as_array().is_some_and(|rows| {
        rows.iter()
            .any(|r| r["nodeId"] == node.to_string() && r["status"] == "verified")
    })
}

fn precheck(
    before: &Evidence,
    options: &Value,
    node: Uuid,
    verify: bool,
) -> Result<Uuid> {
    let old = &before.selector;
    let new = &options["selector"];
    let current = id(old["current"].as_str().ok_or_else(stale)?);
    if before.at.elapsed() >= TTL
        || before.context != summary(options, &CONTEXT)
        || current == node
        || !verified(&before.report, node)
        || old["group"] != new["group"]
    {
        return Err(stale());
    }
    let name = resolve(&options["proxies"], node)?;
    if verify {
        let (rev, providers) = old["revision"]
            .as_str()
            .and_then(|s| s.split_once('.'))
            .ok_or_else(stale)?;
        let next = rev
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(stale)?;
        if new["current"] != name || new["revision"] != format!("{next}.{providers}")
        {
            return Err(stale());
        }
    } else if old != new {
        return Err(stale());
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::api::mcp::{
        attach,
        tests::{connect, send},
    };
    use axum::{Json, Router, extract::Query, routing::get};
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicBool, Ordering},
    };

    #[test]
    fn monitor_latency_uses_two_matching_successes_from_the_same_grant() {
        let history = Reports::default();
        let now = Instant::now();
        let context = json!({"networkVersion":2});
        let row = |ms| json!({"serviceId":"test","nodes":[{"nodeId":"member","matched":true,"elapsedMs":ms}]});
        for ms in [30, 70] {
            history
                .save(Evidence {
                    grant: "viewer".into(),
                    context: context.clone(),
                    selector: Value::Null,
                    key: Uuid::new_v4(),
                    at: now - Duration::from_secs(1),
                    report: row(ms),
                })
                .unwrap();
        }
        let mut report = row(400);
        history
            .service_trends("other", &context, now, &mut report)
            .unwrap();
        assert!(report["nodes"][0]["latencyWarning"].is_null());
        history
            .service_trends("viewer", &context, now, &mut report)
            .unwrap();
        assert_eq!(report["nodes"][0]["latencyWarning"]["baselineUpperMs"], 70);
    }

    fn options(changed: bool) -> Value {
        let (current, rev) = if changed {
            ("private-b", "8.3")
        } else {
            ("private-a", "7.3")
        };
        json!({"instanceId":Uuid::nil(),"policyVersion":1,"configVersion":1,"networkVersion":1,
            "targets":["www.gstatic.com"],"groups":["private-group"],"proxies":["private-a","private-b"],
            "selector":{"group":"private-group","current":current,"revision":rev}})
    }

    fn raw(mut v: Value) -> Value {
        v["dns"] = json!({"status":"resolved","phase":"dns","elapsedMs":3,"address":"private-ip"});
        v["direct"] = json!({"status":"tlsFailed","phase":"tls","elapsedMs":1});
        v["proxies"] = json!([
            {"status":"verified","phase":"tls","elapsedMs":30,"dialMs":20,"tlsMs":10},
            {"status":"verified","phase":"tls","elapsedMs":20,"dialMs":16,"tlsMs":4}
        ]);
        v
    }

    #[test]
    fn direct_switch_compares_the_new_member_with_the_builtin_direct_step() {
        let mut first = options(false);
        first["selector"]["current"] = json!("DIRECT");
        let next = options(true);
        let node = id("private-b");
        let evidence = Evidence {
            grant: "test".into(),
            at: Instant::now(),
            key: Uuid::new_v4(),
            context: summary(&first, &CONTEXT),
            selector: first["selector"].clone(),
            report: json!({"nodes":[{"nodeId":node,"status":"verified"}]}),
        };
        assert_eq!(
            precheck(&evidence, &first, node, false).unwrap(),
            id("DIRECT")
        );
        assert_eq!(
            precheck(&evidence, &next, node, true).unwrap(),
            id("DIRECT")
        );
        assert_eq!(
            selection(&next, &[node], "www.gstatic.com", true).unwrap(),
            ["private-b"]
        );
        assert!(selection(&next, &[node], "www.gstatic.com", false).is_err());
    }

    #[test]
    fn comparison_is_bounded_and_fails_closed() {
        let opts = options(false);
        let target = "www.gstatic.com";
        assert!(selection(&opts, &[id("private-b")], "other.test", false).is_err());
        assert!(selection(&opts, &[id("private-a")], target, false).is_err());
        assert!(selection(&opts, &[id("unknown")], target, false).is_err());
        let names = selection(&opts, &[id("private-b")], target, false).unwrap();
        assert_eq!(names, ["private-a", "private-b"]);
        let mut reply = raw(opts.clone());
        reply["proxies"][1] =
            json!({"status":"tlsFailed","phase":"tls","elapsedMs":1});
        let report = analyze(&reply, &names).unwrap();
        assert_eq!(report["fastestVerifiedId"], json!(id("private-a")));
        assert_eq!(
            report["nodes"][1]["nextStep"],
            "inspect_certificate_and_tls"
        );
        assert!(!report.to_string().contains("private-"));
        assert!(analyze(&reply, &names[..1]).is_err());
        assert!(!verified(&report, id("private-b")));
    }

    #[tokio::test(start_paused = true)]
    async fn evidence_requires_same_grant_fresh_versions_and_exact_switch() {
        let opts = options(false);
        let key = Uuid::new_v4();
        let node = id("private-b");
        let cache = Reports::default();
        let first = Evidence {
            key,
            grant: "one".into(),
            at: Instant::now(),
            context: summary(&opts, &CONTEXT),
            selector: opts["selector"].clone(),
            report: analyze(&raw(opts.clone()), &["private-a", "private-b"])
                .unwrap(),
        };
        cache.save(first.clone()).unwrap();
        assert!(cache.find("two", key).is_err());
        assert!(precheck(&first, &opts, node, false).is_ok());
        assert!(precheck(&first, &opts, node, true).is_err());
        let mut after = options(true);
        assert!(precheck(&first, &after, node, true).is_ok());
        for rev in ["9.3", "8.4"] {
            after["selector"]["revision"] = json!(rev);
            assert!(precheck(&first, &after, node, true).is_err());
        }
        after = options(true);
        after["networkVersion"] = json!(2);
        assert!(precheck(&first, &after, node, true).is_err());
        tokio::time::advance(TTL).await;
        assert!(cache.find("one", key).is_err());
        assert!(precheck(&first, &opts, node, false).is_err());
    }

    async fn invoke(app: &Router, token: &str, name: &str, args: Value) -> String {
        let req = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":name,"arguments":args}});
        let (_, _, data) = send(app, "POST", "/mcp", token, req.to_string()).await;
        assert!(!data.contains("private-"), "{data}");
        data
    }

    #[tokio::test]
    async fn service_consent_and_chain() {
        let dir = tempfile::tempdir().unwrap();
        let settings = |Query(q): Query<HashMap<String, String>>| async move {
            let mut o = options(false);
            o["selector"] = Value::Null;
            o["services"] =
                json!([{"id":"github","host":"github.com","path":"/private-path"}]);
            o["chains"] = json!(["private-chain"]);
            if q.contains_key("chain") {
                o["chain"] = json!({"name":"private-chain"});
            }
            Json(o)
        };
        let run = |Json(mut v): Json<Value>| async move {
            assert_eq!(v["target"], "github.com");
            assert_eq!(v["serviceId"], "github");
            assert_eq!(v["proxies"], json!(["private-a", "private-b"]));
            let ok = json!({"status":"verified","http":{"status":"matched","statusCode":200,"elapsedMs":5},"elapsedMs":21});
            let denied = json!({"status":"verified","http":{"status":"unexpected","statusCode":403},"elapsedMs":1});
            v["proxies"] = json!([ok, ok]);
            v["chainResults"] = json!([{"path":denied,"diagnosis":"reached"},{"path":ok,"diagnosis":"reached"}]);
            Json(v)
        };
        let api = Router::new()
            .route("/diagnostics", get(|| async { Json(options(false)) }))
            .route("/__mcp/backup/{group}",get(|Query(args):Query<HashMap<String,String>>|async move{
assert_eq!(args["target"],"github.com:443");
assert_eq!(args["service"],"true");
Json(json!({"scope":"domain","alternatives":[{"id":id("private-b"),"penalty":0,"adjustedDelayMs":19}]}))
}))
            .route(PATH, get(settings).post(run));
        let app = attach(
            Router::new(),
            api,
            dir.path().to_str().unwrap(),
            Some("fixture".into()),
            Default::default(),
            None,
        )
        .unwrap();
        let args = json!({"service_id":"github","chain_id":id("private-chain"),"node_ids":[id("private-b")]});
        let old = connect(&app, true, true).await;
        assert!(
            invoke(&app, &old, "check_service", args.clone())
                .await
                .contains("approve service")
        );
        let token =
            super::super::tests::connect_services(&app, true, true, false, true)
                .await;
        let data = invoke(&app, &token, "check_service", args).await;
        assert!(
            data.contains(&id("private-b").to_string())
                && data.contains("full_chain_alternative"),
            "{data}"
        );
        assert!(
            data.contains("check_service_access") && data.contains("frontOnly"),
            "{data}"
        );
        let backup = json!({"service_id":"github","group_id":id("private-smart")});
        assert!(
            invoke(&app, &token, "recommend_backup", backup.clone())
                .await
                .contains("stale")
        );
        let probe = json!({"service_id":"github","node_ids":[id("private-a"),id("private-b")]});
        assert!(
            invoke(&app, &token, "check_service", probe)
                .await
                .contains("bestMeasured")
        );
        let response =
            invoke(&app, &token, "recommend_backup", backup.clone()).await;
        assert!(
            response.contains("service_and_smart") && response.contains("scoreMs"),
            "{response}"
        );
        let other =
            super::super::tests::connect_services(&app, true, true, false, true)
                .await;
        assert!(
            invoke(&app, &other, "recommend_backup", backup)
                .await
                .contains("stale")
        );
    }
    #[tokio::test]
    async fn explicit_consent_comparison_plan_and_verified_readback() {
        let dir = tempfile::tempdir().unwrap();
        let changed = Arc::new(AtomicBool::new(false));
        let state = changed.clone();
        let settings = move |Query(q): Query<HashMap<String, String>>| async move {
            let mut value = options(state.load(Ordering::SeqCst));
            if !q.contains_key("group") {
                value["selector"] = Value::Null;
            }
            Json(value)
        };
        let run = |headers: http::HeaderMap, Json(v): Json<Value>| async move {
            assert_eq!(headers["authorization"], "Bearer fixture");
            assert_eq!(v["target"], "www.gstatic.com");
            assert_eq!(v["proxies"][0], v["selector"]["current"]);
            Json(raw(v))
        };
        let api = Router::new()
            .route("/diagnostics", get(|| async { Json(options(false)) }))
            .route(PATH, get(settings).post(run));
        let app = attach(
            Router::new(),
            api,
            dir.path().to_str().unwrap(),
            Some("fixture".into()),
            Default::default(),
            None,
        )
        .unwrap();
        let denied = connect(&app, true, false).await;
        assert!(
            invoke(&app, &denied, "list_probe_options", json!({}))
                .await
                .contains("chimera:probe")
        );
        let token = connect(&app, true, true).await;
        let node = id("private-b");
        let args = json!({"group_id":id("private-group"),"node_ids":[node]});
        let result = invoke(&app, &token, "check_node_health", args).await;
        assert!(result.contains("fastestVerifiedId"), "{result}");
        let data: Value = serde_json::from_str(&result).unwrap();
        let key = &data["result"]["structuredContent"]["reportId"];
        assert!(key.is_string(), "{result}");
        let args = json!({"report_id":key,"node_id":node});
        assert!(
            invoke(
                &app,
                &token,
                "get_diagnostic_report",
                json!({"report_id":key})
            )
            .await
            .contains("comparisonCurrent")
        );
        assert!(
            invoke(&app, &token, "plan_node_switch", args.clone())
                .await
                .contains("ready_for_manual_confirmation")
        );
        assert!(
            invoke(&app, &token, "verify_node_switch", args.clone())
                .await
                .contains("stale")
        );
        changed.store(true, Ordering::SeqCst);
        assert!(
            invoke(&app, &token, "verify_node_switch", args)
                .await
                .contains("selection_and_tls_verified")
        );
    }

    #[tokio::test]
    async fn approved_repair_reverts_only_its_own_revision_on_failed_tls() {
        let dir = tempfile::tempdir().unwrap();
        let changed = Arc::new(AtomicBool::new(false));
        let read = changed.clone();
        let write = changed.clone();
        let api=Router::new()
            .route("/diagnostics",get(||async{Json(options(false))}))
            .route(PATH,get(move||async move{Json(options(read.load(Ordering::SeqCst)))})
                .post(|Json(request):Json<Value>|async move{
                    let failed=request["selector"]["revision"]=="8.3";
                    let mut report=raw(request);
                    if failed{report["proxies"][0]["status"]=json!("tlsFailed");}
                    Json(report)
                }))
            .route("/__mcp/select",axum::routing::put(move|Json(v):Json<Value>|async move{
                let switched=write.load(Ordering::SeqCst);
                let (from,to,rev)=if switched{("private-b","private-a","8.3")}else{("private-a","private-b","7.3")};
                assert_eq!(v,json!({"group":id("private-group"),"revision":rev,"from":id(from),"to":id(to)}));
                write.store(!switched,Ordering::SeqCst);
                Json(json!({"selected":id(to)}))
            }));
        let app = attach(
            Router::new(),
            api,
            dir.path().to_str().unwrap(),
            Some("fixture".into()),
            Default::default(),
            None,
        )
        .unwrap();
        let token =
            super::super::tests::connect_scoped(&app, true, true, true).await;
        let node = id("private-b");
        let data = invoke(
            &app,
            &token,
            "check_node_health",
            json!({"group_id":id("private-group"),"node_ids":[node]}),
        )
        .await;
        let report: Value = serde_json::from_str(&data).unwrap();
        let key = &report["result"]["structuredContent"]["reportId"];
        let data = invoke(
            &app,
            &token,
            "prepare_action",
            json!({"action":{"kind":"repair_route","node_id":node,"report_id":key}}),
        )
        .await;
        let proposal: Value = serde_json::from_str(&data).unwrap();
        let ticket = proposal["result"]["structuredContent"]["actionId"]
            .as_str()
            .unwrap();
        let (_, _, result) = send(
            &app,
            "POST",
            &format!("/mcp/actions/{ticket}"),
            "",
            "secret=fixture".into(),
        )
        .await;
        assert!(result.contains("rolled_back"), "{result}");
        assert!(!changed.load(Ordering::SeqCst));
    }
}
