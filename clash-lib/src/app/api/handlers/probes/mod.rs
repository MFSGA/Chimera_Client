//! Explicit, bounded comparisons. No worker, target URL, user traffic replay,
//! selector change, or delay-history write is required by these routes.
mod budget;
mod chain;
mod http_check;
mod selector;
mod transport;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, Request, State, rejection::JsonRejection,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    GlobalState,
    app::{
        api::AppState,
        dns::{self, ThreadSafeDNSResolver},
        network::NetworkStatus,
        outbound::manager::ThreadSafeOutboundManager,
    },
    config::internal::diagnostics::{DiagnosticTargets, Service},
    proxy::AnyOutboundHandler,
};

const TARGETS: [&str; 2] = ["www.gstatic.com", "www.cloudflare.com"];
const MAX_PROXIES: usize = 3;
const MAX_CHOICES: usize = 128;

#[derive(Clone)]
pub(crate) struct ProbePolicy {
    mark: Option<u32>,
    local_destination: bool,
    services: DiagnosticTargets,
}

impl ProbePolicy {
    /// Never replace a user's DNS route with system DNS or advance a nested
    /// auto group merely to run a diagnostic.
    pub(crate) fn new(
        cfg: &dns::Config,
        mark: Option<u32>,
        local_destination: bool,
        services: DiagnosticTargets,
    ) -> Option<Self> {
        if cfg.enable
            && (cfg.respect_rules
                || cfg
                    .nameserver
                    .iter()
                    .chain(&cfg.fallback)
                    .chain(&cfg.default_nameserver)
                    .chain(cfg.proxy_server_nameserver.iter().flatten())
                    .chain(cfg.direct_nameserver.iter().flatten())
                    .chain(cfg.nameserver_policy.values().flatten())
                    .chain(
                        cfg.proxy_server_nameserver_policy
                            .iter()
                            .flat_map(|(_, ns)| ns),
                    )
                    .any(|ns| ns.proxy.is_some()))
        {
            return None;
        }
        Some(Self {
            mark,
            local_destination,
            services,
        })
    }
}

struct Probes {
    id: Uuid,
    global: Arc<tokio::sync::Mutex<GlobalState>>,
    dns: ThreadSafeDNSResolver,
    manager: ThreadSafeOutboundManager,
    shutdown: CancellationToken,
    policy: Option<ProbePolicy>,
    gate: budget::Gate,
}

pub(crate) fn routes(
    id: Uuid,
    global: Arc<tokio::sync::Mutex<GlobalState>>,
    dns: ThreadSafeDNSResolver,
    manager: ThreadSafeOutboundManager,
    shutdown: CancellationToken,
    secret: Option<&str>,
    policy: Option<ProbePolicy>,
) -> Router<Arc<AppState>> {
    let bearer = secret
        .filter(|s| !s.trim().is_empty())
        .map(|s| Arc::new(format!("Bearer {s}")));
    Router::new()
        .route("/diagnostics/probes", get(options).post(compare))
        .route("/diagnostics/probes/{id}", delete(cancel))
        .layer(DefaultBodyLimit::max(8192))
        .route_layer(middleware::from_fn_with_state(bearer, authorize))
        .with_state(Arc::new(Probes {
            id,
            global,
            dns,
            manager,
            shutdown,
            policy,
            gate: budget::Gate::default(),
        }))
}

// TCP can be configured without a secret. Local IPC does not pass through
// the TCP auth layer. Active probes require a Bearer token on both.
async fn authorize(
    State(bearer): State<Option<Arc<String>>>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = match bearer {
        None => StatusCode::FORBIDDEN.into_response(),
        Some(token)
            if request
                .headers()
                .get(header::AUTHORIZATION)
                .is_some_and(|h| h.as_bytes() == token.as_bytes()) =>
        {
            next.run(request).await
        }
        _ => StatusCode::UNAUTHORIZED.into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Instance {
    instance_id: Uuid,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Context {
    schema_version: u8,
    instance_id: Uuid,
    config_version: u64,
    policy_version: u64,
    network_version: u64,
}

type Versions = (u64, u64, u64, u64);

impl Probes {
    fn check_instance(&self, id: Uuid) -> Result<(), StatusCode> {
        if self.id != id || self.shutdown.is_cancelled() {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    }

    async fn snapshot(
        &self,
        id: Uuid,
    ) -> Result<(Arc<tokio::sync::RwLock<NetworkStatus>>, Versions), StatusCode>
    {
        self.check_instance(id)?;
        if self.policy.is_none()
            || rustls::crypto::CryptoProvider::get_default().is_none()
            || !self.dns.permits_background_egress()
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let status = self.global.lock().await.network_status.clone();
        let versions = status.read().await.decision_versions();
        Ok((status, versions))
    }

    fn context(
        &self,
        (config_version, policy_version, network_version, _): Versions,
    ) -> Context {
        Context {
            schema_version: 1,
            instance_id: self.id,
            config_version,
            policy_version,
            network_version,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Options {
    #[serde(flatten)]
    context: Context,
    targets: [&'static str; 2],
    services: DiagnosticTargets,
    proxies: Vec<String>,
    truncated: bool,
    groups: Vec<String>,
    groups_truncated: bool,
    chains: Vec<String>,
    chains_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain: Option<chain::Chain>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selector: Option<selector::Selector>,
}

pub(super) fn valid_name(name: &str) -> bool {
    name.len() <= 256
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
}

fn eligible(name: &str, proxy: &AnyOutboundHandler) -> bool {
    valid_name(name)
        && name == proxy.name()
        && proxy.support_dialer().is_none()
        && proxy.try_as_group_handler().is_none()
        && proxy.supports_isolated_probe()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Choices {
    instance_id: Uuid,
    group: Option<String>,
    chain: Option<String>,
}

async fn options(
    State(state): State<Arc<Probes>>,
    Query(instance): Query<Choices>,
) -> Result<Json<Options>, StatusCode> {
    let (status, versions) = state.snapshot(instance.instance_id).await?;
    let (groups, groups_truncated) = state
        .manager
        .probe_names(MAX_CHOICES, selector::manual)
        .await;
    let (chains, chains_truncated) = state
        .manager
        .probe_names(MAX_CHOICES, chain::configured)
        .await;
    let (proxies, truncated, selector, chain) = if let Some(name) = instance.chain {
        if instance.group.is_some() {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let (plan, _) = budget::step(chain::Plan::read(&state, &name)).await;
        let plan = plan.ok_or(StatusCode::GATEWAY_TIMEOUT)??;
        (plan.names(), plan.truncated, None, Some(plan.chain))
    } else if let Some(group) = instance.group {
        let (scope, _) = budget::step(selector::Scope::read(&state, &group)).await;
        let scope = scope.ok_or(StatusCode::GATEWAY_TIMEOUT)??;
        (scope.names(), scope.truncated, Some(scope.selector), None)
    } else {
        let (proxies, truncated) =
            state.manager.probe_names(MAX_CHOICES, eligible).await;
        (proxies, truncated, None, None)
    };
    state.check_instance(instance.instance_id)?;
    if status.read().await.decision_versions() != versions {
        return Err(StatusCode::CONFLICT);
    }
    Ok(Json(Options {
        context: state.context(versions),
        targets: TARGETS,
        services: state
            .policy
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
            .services
            .clone(),
        proxies,
        truncated,
        groups,
        groups_truncated,
        selector,
        chains,
        chains_truncated,
        chain,
    }))
}

async fn cancel(
    State(state): State<Arc<Probes>>,
    Path(id): Path<Uuid>,
    Query(instance): Query<Instance>,
) -> Result<StatusCode, StatusCode> {
    state.check_instance(instance.instance_id)?;
    state.gate.cancel(id);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Selection {
    instance_id: Uuid,
    request_id: Uuid,
    config_version: u64,
    policy_version: u64,
    network_version: u64,
    target: String,
    service_id: Option<String>,
    proxies: Vec<String>,
    selector: Option<selector::Selector>,
    chain: Option<chain::Chain>,
}

impl Selection {
    fn target<'a>(
        &self,
        policy: Option<&'a ProbePolicy>,
    ) -> Result<(&'a str, Option<&'a Service>), StatusCode> {
        if self.request_id.is_nil()
            || (self.selector.is_some() && self.chain.is_some())
            || self.proxies.len() > MAX_PROXIES
            || self
                .proxies
                .iter()
                .enumerate()
                .any(|(i, n)| self.proxies[..i].contains(n))
        {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        if let Some(id) = &self.service_id {
            let service = policy
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
                .services
                .0
                .iter()
                .find(|service| &service.id == id && service.host == self.target)
                .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
            if !service.allow_direct
                && (self.proxies.is_empty()
                    || self
                        .selector
                        .as_ref()
                        .is_some_and(selector::Selector::uses_direct))
            {
                return Err(StatusCode::UNPROCESSABLE_ENTITY);
            }
            return Ok((&service.host, Some(service)));
        }
        TARGETS
            .into_iter()
            .find(|&host| host == self.target)
            .map(|host| (host, None))
            .ok_or(StatusCode::UNPROCESSABLE_ENTITY)
    }

    async fn recheck(&self, state: &Probes) -> Result<(), StatusCode> {
        if let Some(selector) = &self.selector {
            selector.validate(state).await?;
        }
        if let Some(chain) = &self.chain {
            chain.validate(state).await?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    #[serde(flatten)]
    context: Context,
    request_id: Uuid,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_id: Option<String>,
    started_at_ms: i64,
    elapsed_ms: u64,
    #[serde(flatten)]
    measurements: transport::Measurements,
    #[serde(skip_serializing_if = "Option::is_none")]
    selector: Option<selector::Selector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain: Option<chain::Chain>,
}

// Only a validated in-process switch verification can use DIRECT as
// the baseline for a single current member. Never accepted from the wire.
#[cfg(feature = "mcp")]
#[derive(Clone)]
pub(in crate::app::api) struct DirectBaseline;

#[cfg(feature = "mcp")]
#[derive(Clone, Default)]
pub(in crate::app::api) struct ExitCheck(
    std::sync::Arc<std::sync::Mutex<[Option<std::net::IpAddr>; 2]>>,
);
#[cfg(feature = "mcp")]
impl ExitCheck {
    fn record(&self, proxy: bool, ip: std::net::IpAddr) {
        if let Ok(mut pair) = self.0.lock() {
            pair[usize::from(proxy)] = Some(ip);
        }
    }
    pub(in crate::app::api) fn comparison(&self) -> Option<bool> {
        let [a, b] = *self.0.lock().ok()?;
        Some(a? == b?)
    }
}
async fn compare(
    #[cfg(feature = "mcp")] exit: Option<axum::Extension<ExitCheck>>,
    #[cfg(feature = "mcp")] baseline: Option<axum::Extension<DirectBaseline>>,
    State(state): State<Arc<Probes>>,
    body: Result<Json<Selection>, JsonRejection>,
) -> Result<Json<Report>, StatusCode> {
    // Never reflect untrusted target strings, credentials or rejection details.
    let Json(request) = body.map_err(|err| err.status())?;
    state.check_instance(request.instance_id)?;
    let (target, service) = request.target(state.policy.as_ref())?;
    let lease = state.gate.enter(request.request_id)?;
    lease
        .run(&state.shutdown, async {
            let (status, versions) = state.snapshot(request.instance_id).await?;
            if (versions.0, versions.1, versions.2)
                != (
                    request.config_version,
                    request.policy_version,
                    request.network_version,
                )
            {
                return Err(StatusCode::CONFLICT);
            }
            let mut tail = Vec::new();
            let nodes = if let Some(chain) = &request.chain {
                let plan = chain.validate(&state).await?;
                let nodes = plan.resolve(&request.proxies, target)?;
                tail = plan.tail;
                nodes
            } else if let Some(selector) = &request.selector {
                let scope = selector.validate(&state).await?;
                #[cfg(feature = "mcp")]
                let direct = baseline.is_some() && service.is_none();
                #[cfg(not(feature = "mcp"))]
                let direct = false;
                scope.resolve(&request.proxies, direct)?
            } else {
                let mut nodes = Vec::with_capacity(request.proxies.len());
                for name in &request.proxies {
                    let proxy = state
                        .manager
                        .get_outbound(name)
                        .await
                        .filter(|h| eligible(name, h))
                        .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
                    nodes.push(proxy);
                }
                nodes
            };
            let round =
                transport::Round::new(&state, status, versions, target, service)
                    .await?;
            #[cfg(feature = "mcp")]
            let round = {
                let mut active = round;
                if let Some(axum::Extension(check)) = exit {
                    if target != "www.cloudflare.com"
                        || service.is_some()
                        || nodes.len() != 1
                        || request.chain.is_some()
                        || request.selector.is_some()
                    {
                        return Err(StatusCode::UNPROCESSABLE_ENTITY);
                    }
                    active.local_destination = true;
                    active.exit = Some(check);
                }
                active
            };
            let start = Instant::now();
            let started_at_ms = chrono::Utc::now().timestamp_millis();
            lease.started();
            let measurements = round.measure(nodes, &tail, &request).await?;
            Ok(Json(Report {
                context: state.context(versions),
                request_id: request.request_id,
                target: target.to_owned(),
                service_id: request.service_id,
                started_at_ms,
                elapsed_ms: start.elapsed().as_millis() as u64,
                measurements,
                selector: request.selector,
                chain: request.chain,
            }))
        })
        .await
}
