//! Single-use local approval for bounded controller operations.
//! Adapted from clash-rs 54577e31 MCP tool boundaries (Apache-2.0).
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, Method, Request, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use rmcp::{ErrorData, RoleServer, service::RequestContext};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::time::Instant;
use tower::ServiceExt;
use uuid::Uuid;

use super::{
    McpShared,
    active::Access,
    oauth,
    tools::{ChimeraMcp, summary},
};

pub(super) type Result<T> = std::result::Result<T, ErrorData>;
pub(super) fn error(msg: &'static str) -> ErrorData {
    ErrorData::invalid_params(msg, None)
}
const TTL: Duration = Duration::from_secs(120);

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Proposal {
    action: Action,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    action_id: String,
}

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    SetMode {
        mode: String,
    },
    CloseConnection {
        connection_id: String,
    },
    CloseAllConnections,
    SelectProxy {
        report_id: String,
        node_id: String,
    },
    RepairRoute {
        report_id: String,
        node_id: String,
    },
    DnsQuery {
        domain: String,
        record_type: String,
    },
    FlushDnsCache,
    UpdateProxyProvider {
        provider_id: String,
    },
    UpdateRuleProvider {
        provider_id: String,
    },
    HealthcheckProxyProvider {
        provider_id: String,
    },
    UpdateConfig {
        ipv6: bool,
    },
    InsertRule {
        rule: super::rule_plan::ExactRule,
    },
    PersistConfig {
        mode: Option<String>,
        ipv6: Option<bool>,
    },
    RestoreVersion {
        version_id: String,
    },
    ReloadConfig,
    CheckEgress {
        node_id: String,
    },
}

#[derive(Clone)]
struct Ticket {
    grant: String,
    base: String,
    action: Action,
    context: Value,
    before: Value,
    at: Instant,
    result: Value,
    group: Option<u64>,
    executed: Option<(Instant, Instant, super::store::EventKind)>,
}

/// Minimal copy of a completed receipt, kept within its original grant and TTL.
/// Never include arguments, approval URLs, destinations, node IDs or secrets.
#[derive(Clone, Copy)]
pub(super) struct Execution {
    pub id: Uuid,
    pub started: Instant,
    pub finished: Instant,
    pub kind: super::store::EventKind,
    pub status: &'static str,
    pub versions: (u64, u64, u64),
    pub group: Option<u64>,
}

#[derive(Default)]
pub(super) struct Queue {
    entries: Mutex<HashMap<Uuid, Ticket>>,
    serial: tokio::sync::Mutex<()>,
}

impl Queue {
    pub(super) fn executions(&self, grant: &str, instance: Uuid) -> Vec<Execution> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        entries
            .iter()
            .filter_map(|(id, t)| {
                let (started, finished, kind) = t.executed?;
                if t.grant != grant
                    || t.at.elapsed() >= TTL
                    || t.context["instanceId"].as_str()?.parse::<Uuid>().ok()?
                        != instance
                {
                    return None;
                }
                let status = match t.result["status"].as_str() {
                    Some("verified") => "verified",
                    Some("selection_verified") => "selection_verified",
                    Some("selection_and_tls_verified") => {
                        "selection_and_tls_verified"
                    }
                    Some("rolled_back") => "rolled_back",
                    Some("rollback_unverified") => "rollback_unverified",
                    Some("dns_reset") => "dns_reset",
                    Some("saved") => "saved",
                    Some("completed") => "completed",
                    Some("accepted") => "accepted",
                    _ => "unverified",
                };
                Some(Execution {
                    id: *id,
                    started,
                    finished,
                    kind,
                    status,
                    versions: (
                        t.context["configVersion"].as_u64()?,
                        t.context["policyVersion"].as_u64()?,
                        t.context["networkVersion"].as_u64()?,
                    ),
                    group: t.group,
                })
            })
            .collect()
    }

    fn lookup(&self, key: Uuid) -> Option<Ticket> {
        let mut entries = self.entries.lock().ok()?;
        entries.retain(|_, t| t.at.elapsed() < TTL);
        entries.get(&key).cloned()
    }
}

#[derive(Clone)]
pub(super) struct Operator {
    shared: Arc<McpShared>,
    grant: String,
    base: String,
    probe: bool,
}

fn parse(s: &str) -> Result<Uuid> {
    s.parse().map_err(|_| error("Expected UUID"))
}
fn conflict() -> ErrorData {
    error("Action expired or state changed. Review a fresh proposal.")
}
async fn context(mcp: &ChimeraMcp) -> Result<Value> {
    let state = mcp.read("/diagnostics").await?;
    let fields = [
        "instanceId",
        "configVersion",
        "policyVersion",
        "networkVersion",
    ];
    if fields.iter().any(|field| state[*field].is_null()) {
        return Err(conflict());
    }
    Ok(summary(&state, &fields))
}

impl Operator {
    pub(super) fn new(
        shared: Arc<McpShared>,
        grant: String,
        base: String,
        probe: bool,
    ) -> Self {
        Self {
            shared,
            grant,
            base,
            probe,
        }
    }
    pub(super) fn require(ctx: &RequestContext<RoleServer>) -> Result<Self> {
        ctx.extensions.get::<Parts>().and_then(|p|p.extensions.get::<Self>()).cloned()
            .ok_or_else(||error("Reconnect with chimera:operate to propose locally approved actions."))
    }

    pub(super) async fn prepare(
        &self,
        mcp: &ChimeraMcp,
        input: Proposal,
    ) -> Result<Value> {
        self.plan(mcp, input.action, None).await
    }

    pub(super) async fn restore(
        &self,
        mcp: &ChimeraMcp,
        receipt: Receipt,
    ) -> Result<Value> {
        let source = self
            .shared
            .actions
            .lookup(parse(&receipt.action_id)?)
            .filter(|t| {
                t.grant == self.grant
                    && t.base == self.base
                    && t.result["status"] == "verified"
            })
            .ok_or_else(conflict)?;
        let (action, expected) = match &source.action {
            Action::SetMode { .. } => {
                let mode = source.result["restore"]
                    .as_str()
                    .ok_or_else(conflict)?
                    .to_owned();
                (Action::SetMode { mode }, source.result["mode"].clone())
            }
            Action::UpdateConfig { .. } => {
                let ipv6 = source.before["ipv6"].as_bool().ok_or_else(conflict)?;
                (
                    Action::UpdateConfig { ipv6 },
                    source.result["settings"].clone(),
                )
            }
            _ => return Err(conflict()),
        };
        self.plan(mcp, action, Some((source, expected))).await
    }

    async fn plan(
        &self,
        mcp: &ChimeraMcp,
        action: Action,
        restore: Option<(Ticket, Value)>,
    ) -> Result<Value> {
        let snapshot = context(mcp).await?;
        let access = Access::new(self.shared.clone(), self.grant.clone());
        let before = action.inspect(mcp, &access, self.probe).await?;
        if let Some((source, expected)) = restore
            && (source.context != snapshot
                || before != expected
                || source.at.elapsed() >= TTL)
        {
            return Err(conflict());
        }
        let key = Uuid::new_v4();
        let description = action.description();
        let result = json!({"actionId":key,"approvalUrl":format!("{}/mcp/actions/{key}",self.base),"status":"pending","expiresInSeconds":120,"effect":description,"before":before});
        let group = match &action {
            Action::SelectProxy { report_id, .. }
            | Action::RepairRoute { report_id, .. } => self
                .shared
                .reports
                .group_key(&self.grant, parse(report_id)?),
            _ => None,
        };
        let ticket = Ticket {
            group,
            executed: None,
            grant: self.grant.clone(),
            base: self.base.clone(),
            action,
            context: snapshot,
            before,
            at: Instant::now(),
            result: json!({"status":"pending"}),
        };
        let mut entries =
            self.shared.actions.entries.lock().map_err(|_| conflict())?;
        entries.retain(|_, t| t.at.elapsed() < TTL);
        if entries.len() >= 32
            || entries
                .values()
                .filter(|t| t.grant == self.grant && t.result["status"] == "pending")
                .count()
                >= 4
        {
            return Err(error("Too many outstanding actions"));
        }
        entries.insert(key, ticket);
        Ok(result)
    }
    pub(super) fn status(&self, receipt: Receipt) -> Result<Value> {
        let entry = self
            .shared
            .actions
            .lookup(parse(&receipt.action_id)?)
            .filter(|t| t.grant == self.grant)
            .ok_or_else(conflict)?;
        Ok(entry.result)
    }
}

pub(super) async fn send(
    mcp: &ChimeraMcp,
    method: Method,
    path: &str,
    payload: Value,
) -> Result<Value> {
    send_checked(mcp, method, path, payload, None).await
}

async fn send_checked(
    mcp: &ChimeraMcp,
    method: Method,
    path: &str,
    payload: Value,
    before: Option<&Value>,
) -> Result<Value> {
    let mut builder = Request::builder();
    if let Some(value) = before {
        builder = builder.extension(
            crate::app::api::handlers::config::ExpectedSettings(value.clone()),
        );
    }
    let request = builder
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .map_err(|_| conflict())?;
    let response = mcp
        .api
        .clone()
        .oneshot(request)
        .await
        .map_err(|_| conflict())?;
    if !response.status().is_success() {
        return Err(ErrorData::invalid_params(
            format!("Controller rejected action ({})", response.status()),
            None,
        ));
    }
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .map_err(|_| conflict())?;
    Ok(serde_json::from_slice(&body).unwrap_or(Value::Null))
}

impl Action {
    fn description(&self) -> &'static str {
        use Action::*;
        match self {
            SetMode { .. } => {
                "Override routing for new connections. Direct mode exposes your network address. configured clears the override."
            }
            CloseConnection { .. } => {
                "Interrupt one live connection. Cannot be undone."
            }
            CloseAllConnections => {
                "Interrupt ALL live connections. Cannot be undone."
            }
            SelectProxy { .. } => {
                "Switch and persist the measured group member after checking current revisions. No automatic rollback."
            }
            RepairRoute { .. } => {
                "Switch, repeat the public direct and proxy TLS checks, then attempt rollback if verification fails and the group is unchanged."
            }
            DnsQuery { .. } => {
                "Resolve this domain via your configured resolver. Its upstream may receive the domain."
            }
            FlushDnsCache => {
                "Reset enhanced DNS transports and response caches. Existing fake IP assignments are retained."
            }
            UpdateProxyProvider { .. } | UpdateRuleProvider { .. } => {
                "Refresh this configured provider. It may contact its origin and change routing."
            }
            HealthcheckProxyProvider { .. } => {
                "Run this subscription's configured health checks, potentially contacting every node."
            }
            UpdateConfig { .. } => {
                "Change IPv6 resolution in the running controller. The config file stays unchanged."
            }
            InsertRule { .. } => {
                "Insert one exact host/IP rule before the final MATCH in the current YAML. Affects all ports, including UDP. DIRECT exposes your network address. Reload or restart separately to apply."
            }
            PersistConfig { .. } | RestoreVersion { .. } => {
                "Replace one setting or undo an approved rule insertion in the current YAML. Applies on reload or restart. Direct mode exposes your network address."
            }
            ReloadConfig => {
                "Reload the current on-disk configuration, replacing runtime overrides. The controller may disconnect."
            }
            CheckEgress { .. } => {
                "Compare direct and proxy public exit addresses via Cloudflare. Both exits are visible to that service. Only comparison results are returned."
            }
        }
    }
    async fn inspect(
        &self,
        mcp: &ChimeraMcp,
        access: &Access,
        probe: bool,
    ) -> Result<Value> {
        use Action::*;
        match self {
            SetMode { mode } => {
                if !matches!(
                    mode.as_str(),
                    "direct" | "global" | "rule" | "configured"
                ) {
                    return Err(error("Unsupported mode"));
                }
                mcp.read("/configs/mode").await
            }
            CloseConnection { connection_id } => {
                parse(connection_id)?;
                Ok(Value::Null)
            }
            SelectProxy { report_id, node_id }
            | RepairRoute { report_id, node_id } => {
                if !probe {
                    return Err(error(
                        "Select requires chimera:probe and chimera:operate",
                    ));
                }
                access
                    .switch(mcp, parse(report_id)?, parse(node_id)?, false)
                    .await
            }
            CheckEgress { node_id } => {
                if !probe {
                    return Err(error(
                        "Exit comparison requires both probe and operate",
                    ));
                }
                let key = parse(node_id)?;
                let options = access.list(mcp, None, None).await?;
                if !options["nodes"]
                    .as_array()
                    .is_some_and(|nodes| nodes.contains(&json!(key)))
                {
                    return Err(conflict());
                }
                Ok(Value::Null)
            }
            DnsQuery {
                domain,
                record_type,
            } => {
                if !matches!(record_type.as_str(), "A" | "AAAA")
                    || domain.contains(':')
                    || !super::providers::destination(domain)
                        .is_some_and(|d| d.is_domain())
                {
                    return Err(error("Expected an ASCII domain and A or AAAA"));
                }
                Ok(Value::Null)
            }
            UpdateProxyProvider { provider_id }
            | UpdateRuleProvider { provider_id }
            | HealthcheckProxyProvider { provider_id } => {
                parse(provider_id)?;
                Ok(Value::Null)
            }
            UpdateConfig { .. } => {
                let current = mcp.read("/configs").await?;
                let ipv6 = current["ipv6"].as_bool().ok_or_else(conflict)?;
                Ok(json!({"ipv6":ipv6}))
            }
            InsertRule { rule } => {
                let placement = rule.placement(mcp).await?;
                send(
                    mcp,
                    Method::POST,
                    "/__mcp/versions",
                    json!({"action":self,"placement":placement}),
                )
                .await
            }
            PersistConfig { .. } | RestoreVersion { .. } => {
                send(mcp, Method::POST, "/__mcp/versions", json!({"action":self}))
                    .await
            }
            FlushDnsCache | CloseAllConnections | ReloadConfig => Ok(Value::Null),
        }
    }

    async fn execute(
        &self,
        mcp: &ChimeraMcp,
        access: &Access,
        before: &Value,
    ) -> Result<Value> {
        use Action::*;
        let done = json!({"status":"accepted"});
        match self {
            SetMode { mode } => {
                let method = if mode == "configured" {
                    Method::DELETE
                } else {
                    Method::PUT
                };
                send_checked(
                    mcp,
                    method,
                    "/configs/mode",
                    json!({"mode":mode}),
                    Some(before),
                )
                .await?;
                let after = mcp.read("/configs/mode").await?;
                let expected = if mode == "configured" {
                    before["configuredMode"].clone()
                } else {
                    json!(mode)
                };
                let expected_override = if mode == "configured" {
                    Value::Null
                } else {
                    json!(mode)
                };
                if after["effectiveMode"] != expected
                    || after["overrideMode"] != expected_override
                {
                    return Err(conflict());
                }
                Ok(
                    json!({"status":"verified","mode":after,"restore":before["overrideMode"].as_str().unwrap_or("configured")}),
                )
            }
            CloseConnection { connection_id } => {
                send(
                    mcp,
                    Method::DELETE,
                    &format!("/connections/{}", parse(connection_id)?),
                    Value::Null,
                )
                .await?;
                Ok(done)
            }
            CloseAllConnections => {
                send(mcp, Method::DELETE, "/connections", Value::Null).await?;
                Ok(done)
            }
            SelectProxy { report_id, node_id }
            | RepairRoute { report_id, node_id } => {
                access
                    .apply_selection(
                        mcp,
                        parse(report_id)?,
                        parse(node_id)?,
                        matches!(self, RepairRoute { .. }),
                    )
                    .await
            }
            DnsQuery {
                domain,
                record_type,
            } => {
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("name", domain)
                    .append_pair("type", record_type)
                    .finish();
                let response = mcp.read(&format!("/dns/query?{query}")).await?;
                let answers = response["Answer"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(32)
                    .map(|v| summary(v, &["type", "TTL"]))
                    .collect::<Vec<_>>();
                Ok(
                    json!({"status":"completed","rcode":response["Status"],"answers":answers,"truncated":response["TC"]}),
                )
            }
            FlushDnsCache => {
                let r = send(mcp, Method::POST, "/dns/reset", Value::Null).await?;
                Ok(
                    json!({"status":"dns_reset","transportsReset":r["transportsReset"]}),
                )
            }
            UpdateProxyProvider { provider_id }
            | UpdateRuleProvider { provider_id }
            | HealthcheckProxyProvider { provider_id } => {
                let kind = match self {
                    UpdateProxyProvider { .. } => "proxies",
                    UpdateRuleProvider { .. } => "rules",
                    _ => "health",
                };
                send(
                    mcp,
                    Method::POST,
                    &format!("/__mcp/provider/{kind}/{}", parse(provider_id)?),
                    Value::Null,
                )
                .await
            }
            UpdateConfig { ipv6 } => {
                let patch = json!({"ipv6":ipv6});
                send_checked(
                    mcp,
                    Method::PATCH,
                    "/configs",
                    patch.clone(),
                    Some(before),
                )
                .await?;
                let after = mcp.read("/configs").await?;
                if after["ipv6"] != *ipv6 {
                    return Err(conflict());
                }
                Ok(json!({"status":"verified","settings":patch,"restore":before}))
            }
            InsertRule { .. } | PersistConfig { .. } | RestoreVersion { .. } => {
                send(
                    mcp,
                    Method::POST,
                    "/__mcp/versions",
                    json!({"action":self,"expected":before}),
                )
                .await
            }
            ReloadConfig => {
                send(mcp, Method::PUT, "/configs", json!({})).await?;
                Ok(done)
            }
            CheckEgress { node_id } => access.egress(mcp, parse(node_id)?).await,
        }
    }
}

#[derive(Clone)]
struct Approval {
    shared: Arc<McpShared>,
    mcp: ChimeraMcp,
}

pub(super) fn routes(shared: Arc<McpShared>, api: Router) -> Router {
    Router::new()
        .route("/mcp/actions/{id}", get(review).post(confirm))
        .with_state(Approval {
            shared,
            mcp: ChimeraMcp { api },
        })
}

async fn review(
    State(app): State<Approval>,
    Path(key): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let Some(ticket) = app.shared.actions.lookup(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if oauth::base_url(&headers).as_ref() != Some(&ticket.base)
        || ticket.result["status"] != "pending"
    {
        return StatusCode::CONFLICT.into_response();
    }
    let Some(grant) = app.shared.store.grant(&ticket.grant) else {
        return StatusCode::GONE.into_response();
    };
    let details = oauth::escape(
        &json!({"client":grant.client_name,"action":ticket.action,"before":ticket.before}).to_string(),
    );
    let body = format!(
        r#"<h1>Review Chimera action</h1><p class="warn">{}</p><code>{details}</code><form method="post"><label>Controller secret <input name="secret" type="password" required autocomplete="off"></label><button>Approve once</button></form>"#,
        ticket.action.description()
    );
    let mut response = Html(oauth::page(&body)).into_response();
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, http::HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        http::HeaderValue::from_static("no-referrer"),
    );
    response
}

#[derive(Deserialize)]
struct Confirmation {
    secret: String,
}

async fn confirm(
    State(app): State<Approval>,
    Path(key): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<Confirmation>,
) -> Response {
    let Some(ticket) = app.shared.actions.lookup(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if oauth::base_url(&headers).as_ref() != Some(&ticket.base)
        || headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
            != Some(ticket.base.as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if app.shared.pending.secret_locked() {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !app
        .shared
        .secret
        .as_ref()
        .is_some_and(|s| bool::from(form.secret.as_bytes().ct_eq(s.as_bytes())))
    {
        app.shared.pending.record_bad_secret();
        return StatusCode::UNAUTHORIZED.into_response();
    }
    {
        let Ok(mut entries) = app.shared.actions.entries.lock() else {
            return StatusCode::CONFLICT.into_response();
        };
        let Some(t) = entries.get_mut(&key) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if t.result["status"] != "pending" || t.at.elapsed() >= TTL {
            return StatusCode::CONFLICT.into_response();
        }
        t.result = json!({"status":"running"});
    }
    // Do not abandon a switch between mutation and rollback on browser disconnect.
    let task = tokio::spawn(async move {
        // Exclude every dial overlapping validation, mutation, verification
        // or rollback. The proposal timestamp is not an execution boundary.
        let started = Instant::now();
        let result = apply(&app,&ticket).await.unwrap_or_else(|_| {
            json!({"status":"unverified","nextStep":"refresh_state_before_retry"})
        });
        let finished = Instant::now();
        use super::store::EventKind as K;
        use Action::*;
        let kind = match &ticket.action {
            SetMode { .. } => K::Mode,
            CloseConnection { .. } | CloseAllConnections => K::Close,
            SelectProxy { .. } => K::Switch,
            RepairRoute { .. } => K::Repair,
            DnsQuery { .. } | FlushDnsCache => K::Dns,
            UpdateProxyProvider { .. }
            | UpdateRuleProvider { .. }
            | HealthcheckProxyProvider { .. } => K::Provider,
            InsertRule { .. } | UpdateConfig { .. } | PersistConfig { .. } => {
                K::Config
            }
            RestoreVersion { .. } => K::Restore,
            ReloadConfig => K::Reload,
            CheckEgress { .. } => K::Probe,
        };
        app.shared.monitor.action(&result);
        app.shared
            .store
            .record(
                kind,
                match result["status"].as_str() {
                    Some("verified" | "selection_and_tls_verified") => Some(true),
                    Some("unverified" | "rolled_back" | "rollback_unverified") => {
                        Some(false)
                    }
                    _ => None,
                },
            )
            .await;
        if let Ok(mut entries) = app.shared.actions.entries.lock()
            && let Some(t) = entries.get_mut(&key)
        {
            t.executed = Some((started, finished, kind));
            t.result = result.clone();
        }
        result
    });
    match task.await {
        Ok(result) => Json(result).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn apply(app: &Approval, ticket: &Ticket) -> Result<Value> {
    let _lock = app
        .shared
        .actions
        .serial
        .try_lock()
        .map_err(|_| conflict())?;
    let access = Access::new(app.shared.clone(), ticket.grant.clone());
    let grant = app.shared.store.grant(&ticket.grant).ok_or_else(conflict)?;
    let has_scope =
        |scope: &str| grant.scope.split_ascii_whitespace().any(|s| s == scope);
    if !has_scope("chimera:operate")
        || app.shared.cancel.is_cancelled()
        || context(&app.mcp).await? != ticket.context
        || ticket
            .action
            .inspect(&app.mcp, &access, has_scope("chimera:probe"))
            .await?
            != ticket.before
        || ticket.at.elapsed() >= TTL
        || app.shared.cancel.is_cancelled()
        || app.shared.store.grant(&ticket.grant).is_none()
    {
        return Err(conflict());
    }
    ticket
        .action
        .execute(&app.mcp, &access, &ticket.before)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_patch_only_accepts_verifiable_resolver_setting() {
        let decode = |action: Value| {
            serde_json::from_value::<Proposal>(json!({"action":action}))
        };
        assert!(decode(json!({"kind":"update_config","ipv6":false})).is_ok());
        assert!(
            decode(json!({"kind":"update_config","log_level":"debug","ipv6":true}))
                .is_err()
        );
        assert!(
            decode(json!({"kind":"update_config","payload":"port: 0"})).is_err()
        );
    }
}
