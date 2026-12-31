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
        log_level: Option<String>,
        ipv6: Option<bool>,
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
}

#[derive(Default)]
pub(super) struct Queue {
    entries: Mutex<HashMap<Uuid, Ticket>>,
    serial: tokio::sync::Mutex<()>,
}

impl Queue {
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
        let action = input.action;
        let snapshot = context(mcp).await?;
        let access = Access::new(self.shared.clone(), self.grant.clone());
        let before = action.inspect(mcp, &access, self.probe).await?;
        let key = Uuid::new_v4();
        let description = action.description();
        let result = json!({"actionId":key,"approvalUrl":format!("{}/mcp/actions/{key}",self.base),"status":"pending","expiresInSeconds":120,"effect":description,"before":before});
        let ticket = Ticket {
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
    let request = Request::builder()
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
                "Apply runtime log level or IPv6 settings. Verbose logs may expose traffic metadata. The config file stays unchanged."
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
                let options = access.list(mcp, None).await?;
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
            UpdateConfig { log_level, ipv6 } => {
                if (log_level.is_none() && ipv6.is_none())
                    || log_level.as_deref().is_some_and(|v| {
                        !matches!(
                            v,
                            "info" | "warning" | "error" | "debug" | "trace"
                        )
                    })
                {
                    return Err(error("Invalid runtime settings"));
                }
                Ok(summary(
                    &mcp.read("/configs").await?,
                    &["log-level", "ipv6"],
                ))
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
                send(mcp, method, "/configs/mode", json!({"mode":mode})).await?;
                let after = mcp.read("/configs/mode").await?;
                let expected = if mode == "configured" {
                    before["configuredMode"].clone()
                } else {
                    json!(mode)
                };
                if after["effectiveMode"] != expected {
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
            UpdateConfig { log_level, ipv6 } => {
                let mut patch = json!({});
                if let Some(level) = log_level {
                    patch["log-level"] = json!(level);
                }
                if let Some(value) = ipv6 {
                    patch["ipv6"] = json!(value);
                }
                send(mcp, Method::PATCH, "/configs", patch.clone()).await?;
                let after = mcp.read("/configs").await?;
                if !patch
                    .as_object()
                    .is_some_and(|map| map.iter().all(|(k, v)| after[k] == *v))
                {
                    return Err(conflict());
                }
                Ok(json!({"status":"verified","settings":patch,"restore":before}))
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
        let result = apply(&app,&ticket).await.unwrap_or_else(|_| {
            json!({"status":"unverified","nextStep":"refresh_state_before_retry"})
        });
        if let Ok(mut entries) = app.shared.actions.entries.lock()
            && let Some(t) = entries.get_mut(&key)
        {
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
