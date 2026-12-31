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

    pub(super) async fn list(
        &self,
        mcp: &ChimeraMcp,
        group: Option<Uuid>,
    ) -> Result<Value> {
        let options = self.options(mcp, group).await?;
        let mut result = summary(&options, &CONTEXT);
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
        let report = analyze(&raw, &names)?;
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

fn verified(report: &Value, node: Uuid) -> bool {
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
}
