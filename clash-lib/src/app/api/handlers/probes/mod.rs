//! Explicit, bounded comparisons. No worker, target URL, user traffic replay,
//! selector change, or delay-history write is required by these routes.
mod budget;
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
    proxy::AnyOutboundHandler,
};

const TARGETS: [&str; 2] = ["www.gstatic.com", "www.cloudflare.com"];
const MAX_PROXIES: usize = 3;
const MAX_CHOICES: usize = 128;

#[derive(Clone, Copy)]
pub(crate) struct ProbePolicy {
    mark: Option<u32>,
    local_destination: bool,
}

impl ProbePolicy {
    /// Never replace a user's DNS route with system DNS or advance a nested
    /// auto group merely to run a diagnostic.
    pub(crate) fn new(
        cfg: &dns::Config,
        mark: Option<u32>,
        local_destination: bool,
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
struct Options {
    #[serde(flatten)]
    context: Context,
    targets: [&'static str; 2],
    proxies: Vec<String>,
    truncated: bool,
}

fn eligible(name: &str, proxy: &AnyOutboundHandler) -> bool {
    name.len() <= 256
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
        && name == proxy.name()
        && proxy.support_dialer().is_none()
        && proxy.try_as_group_handler().is_none()
        && proxy.supports_isolated_probe()
}

async fn options(
    State(state): State<Arc<Probes>>,
    Query(instance): Query<Instance>,
) -> Result<Json<Options>, StatusCode> {
    let (_, versions) = state.snapshot(instance.instance_id).await?;
    let (proxies, truncated) =
        state.manager.probe_names(MAX_CHOICES, eligible).await;
    Ok(Json(Options {
        context: state.context(versions),
        targets: TARGETS,
        proxies,
        truncated,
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
    proxies: Vec<String>,
}

impl Selection {
    fn target(&self) -> Result<&'static str, StatusCode> {
        if self.request_id.is_nil()
            || self.proxies.len() > MAX_PROXIES
            || self
                .proxies
                .iter()
                .enumerate()
                .any(|(i, n)| self.proxies[..i].contains(n))
        {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        TARGETS
            .into_iter()
            .find(|&host| host == self.target)
            .ok_or(StatusCode::UNPROCESSABLE_ENTITY)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    #[serde(flatten)]
    context: Context,
    request_id: Uuid,
    target: &'static str,
    started_at_ms: i64,
    elapsed_ms: u64,
    dns: transport::Step,
    direct: transport::Step,
    proxies: Vec<transport::Step>,
}

async fn compare(
    State(state): State<Arc<Probes>>,
    body: Result<Json<Selection>, JsonRejection>,
) -> Result<Json<Report>, StatusCode> {
    // Never reflect untrusted target strings, credentials or rejection details.
    let Json(request) = body.map_err(|err| err.status())?;
    state.check_instance(request.instance_id)?;
    let target = request.target()?;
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
            let round =
                transport::Round::new(&state, status, versions, target).await?;
            let start = Instant::now();
            let started_at_ms = chrono::Utc::now().timestamp_millis();
            lease.started();
            let (dns, direct, proxies) = round.measure(nodes).await?;
            Ok(Json(Report {
                context: state.context(versions),
                request_id: request.request_id,
                target,
                started_at_ms,
                elapsed_ms: start.elapsed().as_millis() as u64,
                dns,
                direct,
                proxies,
            }))
        })
        .await
}
