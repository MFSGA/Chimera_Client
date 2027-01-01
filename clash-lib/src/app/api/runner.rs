use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Router, ServiceExt, middleware,
    response::Redirect,
    routing::{get, post},
};

use http::{HeaderValue, Method, header};
use tokio::sync::{Mutex, broadcast::Sender, oneshot, watch};
use tower::{Layer, ServiceBuilder, util::MapRequestLayer};
use tower_http::{
    cors::{AllowOrigin, Any, CorsLayer},
    services::ServeDir,
    trace::TraceLayer,
};
use tracing::{debug, error, info, warn};

use crate::{
    GlobalState,
    app::{
        api::{AppState, handlers, ipc, middlewares, websocket},
        dispatcher::{self, StatisticsManager},
        dns::{ThreadSafeDNSResolver, config::DNSListenAddr},
        inbound::manager::InboundManager,
        logging::LogEvent,
        outbound::manager::ThreadSafeOutboundManager,
        profile::ThreadSafeCacheFile,
        router::ThreadSafeRouter,
    },
    config::internal::config::Controller,
    runner::Runner,
};

/// During reload the old API listener is joined before its replacement is
/// bound. On some OSes the address can remain briefly unavailable; retry
/// only EADDRINUSE and retain the original error on a persistent conflict.
async fn bind_api_tcp_after_shutdown(
    addr: &str,
    ipv6_enabled: bool,
) -> io::Result<tokio::net::TcpListener> {
    const MAX_RETRIES: u32 = 5;
    let addresses = tokio::net::lookup_host(addr).await?;
    let addresses = filter_api_bind_addresses(addresses, ipv6_enabled);
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!(
                "API address `{addr}` has no IPv4 addresses while global IPv6 is disabled"
            ),
        ));
    }

    let mut last_error = None;
    for address in addresses {
        for attempt in 0..=MAX_RETRIES {
            match tokio::net::TcpListener::bind(address).await {
                Ok(listener) => return Ok(listener),
                Err(error)
                    if error.kind() == io::ErrorKind::AddrInUse
                        && attempt < MAX_RETRIES =>
                {
                    tokio::time::sleep(Duration::from_millis(25 * (1 << attempt)))
                        .await;
                }
                Err(error) => {
                    last_error = Some(error);
                    break;
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("API address `{addr}` did not resolve to a bindable address"),
        )
    }))
}

fn filter_api_bind_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
    ipv6_enabled: bool,
) -> Vec<SocketAddr> {
    addresses
        .into_iter()
        .filter(|address| ipv6_enabled || address.is_ipv4())
        .collect()
}

pub struct ApiRunner {
    #[cfg(feature = "tun")]
    tun_runtime: crate::proxy::tun::runner::TunRuntime,
    controller_cfg: Controller,
    probe_policy: Option<super::ProbePolicy>,
    log_source: Sender<LogEvent>,
    inbound_manager: Arc<InboundManager>,
    dispatcher: Arc<dispatcher::Dispatcher>,
    global_state: Arc<Mutex<GlobalState>>,
    dns_resolver: ThreadSafeDNSResolver,
    control_plane_dns_resolver: ThreadSafeDNSResolver,
    outbound_manager: ThreadSafeOutboundManager,
    statistics_manager: Arc<StatisticsManager>,
    cache_store: ThreadSafeCacheFile,
    router: ThreadSafeRouter,
    cwd: String,

    cancellation_token: tokio_util::sync::CancellationToken,
    dns_listen_addr: DNSListenAddr,
    dns_enabled: bool,
    ipv6_allowed: bool,
    task:
        std::sync::Mutex<Option<tokio::task::JoinHandle<Result<(), crate::Error>>>>,
    /// A one-shot readiness result for the first run of this listener. The
    /// sender is consumed by `run_async`, while the receiver is awaited by the
    /// startup/reload coordinator before reporting success.
    ready_tx: std::sync::Mutex<Option<oneshot::Sender<Result<(), String>>>>,
    ready_rx: Mutex<Option<oneshot::Receiver<Result<(), String>>>>,
    // Like the DNS listener, a reload candidate binds before it can serve.
    publication: watch::Sender<bool>,
}

#[derive(Clone)]
pub(super) struct ApiReadySignal {
    state: Arc<std::sync::Mutex<ApiReadyState>>,
    publication: watch::Receiver<bool>,
}

struct ApiReadyState {
    remaining: usize,
    sender: Option<oneshot::Sender<Result<(), String>>>,
}

impl ApiReadySignal {
    pub(super) fn new(
        sender: Option<oneshot::Sender<Result<(), String>>>,
        remaining: usize,
        publication: watch::Receiver<bool>,
    ) -> Self {
        Self {
            publication,
            state: Arc::new(std::sync::Mutex::new(ApiReadyState {
                remaining,
                sender,
            })),
        }
    }

    // The listener's outer select cancels this wait on rollback or shutdown.
    // No request middleware, lock or per-connection task is needed for staging.
    pub(super) async fn ready_to_serve(&self) -> crate::Result<()> {
        self.ready();
        let mut published = self.publication.clone();
        published.wait_for(|ready| *ready).await.map_err(|_| {
            crate::Error::Operation("API listener retired before publication".into())
        })?;
        Ok(())
    }

    fn ready(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.sender.is_none() || state.remaining == 0 {
            return;
        }
        state.remaining -= 1;
        if state.remaining == 0
            && let Some(sender) = state.sender.take()
        {
            let _ = sender.send(Ok(()));
        }
    }

    pub(super) fn fail(&self, message: impl Into<String>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(sender) = state.sender.take() {
            let _ = sender.send(Err(message.into()));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiServerSecurityFailure {
    MissingSecret,
    MissingCorsOrigins,
}

fn validate_api_server_security(
    listener_addr: SocketAddr,
    has_secret: bool,
    valid_cors_origin_count: usize,
) -> Result<(), ApiServerSecurityFailure> {
    if listener_addr.ip().is_loopback() {
        return Ok(());
    }
    if !has_secret {
        return Err(ApiServerSecurityFailure::MissingSecret);
    }
    if valid_cors_origin_count == 0 {
        return Err(ApiServerSecurityFailure::MissingCorsOrigins);
    }
    Ok(())
}

pub(super) fn build_cors_layer(
    configured_origins: Option<&[String]>,
) -> (CorsLayer, usize) {
    let mut allow_any_origin = false;
    let mut valid_origins = Vec::new();

    for value in configured_origins.unwrap_or_default() {
        if value == "*" {
            allow_any_origin = true;
            continue;
        }

        if value == "null" {
            valid_origins.push(HeaderValue::from_static("null"));
            continue;
        }

        let uri = match value.parse::<http::Uri>() {
            Ok(uri) => uri,
            Err(err) => {
                warn!("ignored invalid CORS origin '{}': {}", value, err);
                continue;
            }
        };
        let (Some(scheme), Some(authority)) = (uri.scheme(), uri.authority()) else {
            warn!(
                "ignored invalid CORS origin '{}': expected scheme://authority",
                value
            );
            continue;
        };
        if uri.path() != "/" || uri.query().is_some() {
            warn!(
                "ignored invalid CORS origin '{}': paths and queries are not allowed",
                value
            );
            continue;
        }

        let normalized = format!("{scheme}://{authority}");
        match normalized.parse::<HeaderValue>() {
            Ok(origin) => valid_origins.push(origin),
            Err(err) => warn!("ignored invalid CORS origin '{}': {}", value, err),
        }
    }

    let valid_origin_count = valid_origins.len() + usize::from(allow_any_origin);
    let cors = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);

    if allow_any_origin {
        (
            cors.allow_private_network(true).allow_origin(Any),
            valid_origin_count,
        )
    } else if valid_origins.is_empty() {
        (cors, 0)
    } else {
        (
            cors.allow_private_network(true)
                .allow_origin(AllowOrigin::from(valid_origins)),
            valid_origin_count,
        )
    }
}

pub(super) fn add_shared_http_layers(
    router: Router<Arc<AppState>>,
    app_state: Arc<AppState>,
    cors: CorsLayer,
) -> Router {
    router
        .layer(middleware::from_fn(
            middlewares::fix_json_content_type::fix_content_type,
        ))
        .route_layer(cors)
        .with_state(app_state)
        .layer(ServiceBuilder::new().layer(
            TraceLayer::new_for_http().make_span_with(
                |request: &http::Request<axum::body::Body>| {
                    tracing::debug_span!(
                        "http_request",
                        method = %request.method(),
                        path = %request.uri().path()
                    )
                },
            ),
        ))
}

impl ApiRunner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        controller_cfg: Controller,
        log_source: Sender<LogEvent>,
        inbound_manager: Arc<InboundManager>,
        dispatcher: Arc<dispatcher::Dispatcher>,
        global_state: Arc<Mutex<GlobalState>>,
        dns_resolver: ThreadSafeDNSResolver,
        control_plane_dns_resolver: ThreadSafeDNSResolver,
        outbound_manager: ThreadSafeOutboundManager,
        statistics_manager: Arc<StatisticsManager>,
        cache_store: ThreadSafeCacheFile,
        router: ThreadSafeRouter,
        cwd: String,
        cancellation_token: Option<tokio_util::sync::CancellationToken>,
        dns_listen_addr: DNSListenAddr,
        dns_enabled: bool,
        ipv6_allowed: bool,
    ) -> Self {
        let (ready_tx, ready_rx) = oneshot::channel();
        Self {
            #[cfg(feature = "tun")]
            tun_runtime: Default::default(),
            controller_cfg,
            probe_policy: None,
            log_source,
            inbound_manager,
            dispatcher,
            global_state,
            dns_resolver,
            control_plane_dns_resolver,
            outbound_manager,
            statistics_manager,
            cache_store,
            router,
            cwd,
            cancellation_token: cancellation_token.unwrap_or_default(),
            dns_listen_addr,
            dns_enabled,
            ipv6_allowed,
            task: std::sync::Mutex::new(None),
            ready_tx: std::sync::Mutex::new(Some(ready_tx)),
            ready_rx: Mutex::new(Some(ready_rx)),
            publication: watch::channel(true).0,
        }
    }

    pub(crate) fn with_probe_policy(
        mut self,
        policy: Option<super::ProbePolicy>,
    ) -> Self {
        self.probe_policy = policy;
        self
    }

    #[cfg(feature = "tun")]
    pub(crate) fn with_tun_runtime(
        mut self,
        runtime: crate::proxy::tun::runner::TunRuntime,
    ) -> Self {
        self.tun_runtime = runtime;
        self
    }

    /// Call before starting a candidate. Only binding and validation can run
    /// until the runtime has committed both the data plane and its version.
    pub(crate) fn pause_publication(&self) {
        self.publication.send_replace(false);
    }

    pub(crate) fn publish(&self) {
        self.publication.send_replace(true);
    }

    /// Wait until the API listener has completed its bind and security checks.
    ///
    /// Binding happens inside the background task, so merely calling
    /// `run_async` cannot tell a caller whether the configured endpoint is
    /// usable. Returning the bind error here prevents startup and reload code
    /// from acknowledging a listener that failed immediately.
    pub async fn wait_ready(&self) -> Result<(), crate::Error> {
        let receiver = self.ready_rx.lock().await.take();
        match receiver {
            Some(receiver) => match tokio::time::timeout(
                crate::app::runtime_state::COMPONENT_READINESS_TIMEOUT,
                receiver,
            )
            .await
            {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(message))) => Err(crate::Error::Operation(message)),
                Ok(Err(_)) => Err(crate::Error::Operation(
                    "API server exited before becoming ready".to_owned(),
                )),
                Err(_) => Err(crate::Error::Operation(
                    "API server readiness timed out after 30 seconds".to_owned(),
                )),
            },
            None => Err(crate::Error::Operation(
                "API server readiness was already consumed".to_owned(),
            )),
        }
    }

    pub(crate) fn is_configured(&self) -> bool {
        self.controller_cfg.external_controller.is_some()
            || self.controller_cfg.external_controller_ipc.is_some()
    }

    pub(crate) fn task_finished(&self) -> bool {
        self.task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }
}

impl Runner for ApiRunner {
    fn run_async(&self) {
        let inbound_manager = self.inbound_manager.clone();
        let dispatcher = self.dispatcher.clone();
        let global_state = self.global_state.clone();
        #[cfg(feature = "tun")]
        let tun_runtime = self.tun_runtime.clone();
        let dns_resolver = self.dns_resolver.clone();
        let control_plane_dns_resolver = self.control_plane_dns_resolver.clone();
        let outbound_manager = self.outbound_manager.clone();
        let statistics_manager = self.statistics_manager.clone();
        let cache_store = self.cache_store.clone();
        let controller_cfg = self.controller_cfg.clone();
        let probe_policy = self.probe_policy.clone();
        let router = self.router.clone();
        let cwd = self.cwd.clone();
        let dns_listen_addr = self.dns_listen_addr.clone();
        let dns_enabled = self.dns_enabled;
        let ipv6_allowed = self.ipv6_allowed;
        let controller_listener_ipv6 = Arc::new(AtomicBool::new(false));
        let controller_listener_ipv6_for_routes = controller_listener_ipv6.clone();
        let patch_lock = Arc::new(Mutex::new(()));
        let patch_lock_for_routes = patch_lock.clone();
        let cancellation_token = self.cancellation_token.clone();
        let ready_tx = self
            .ready_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();

        let ipc_addr = controller_cfg.external_controller_ipc;
        let tcp_addr = controller_cfg.external_controller;
        let endpoint_count =
            tcp_addr.is_some() as usize + ipc_addr.is_some() as usize;
        let ready_signal = ApiReadySignal::new(
            ready_tx,
            endpoint_count.max(1),
            self.publication.subscribe(),
        );

        let (cors, valid_cors_origin_count) =
            build_cors_layer(controller_cfg.cors_allow_origins.as_deref());
        if valid_cors_origin_count == 0 {
            debug!(
                "cross-origin browser access to the API is disabled; configure \
                 cors-allow-origins to enable it"
            );
        }

        let app_state = Arc::new(AppState {
            log_source_tx: self.log_source.clone(),
            statistics_manager: statistics_manager.clone(),
        });

        let handle = tokio::spawn(async move {
            info!("Starting API server");
            // One identity per controller lifetime, shared by its HTTP and IPC routes.
            let instance_id = uuid::Uuid::new_v4();
            #[cfg(feature = "mcp")]
            let operations = super::mcp::operations::routes(
                outbound_manager.clone(),
                router.clone(),
                cache_store.clone(),
            );
            #[cfg(feature = "mcp")]
            let inventory = super::mcp::inventory::routes(
                outbound_manager.clone(),
                router.clone(),
                statistics_manager.clone(),
                instance_id,
            );
            #[cfg(feature = "mcp")]
            let rule_revision = router.rule_revision;
            let rule_routes = handlers::rule::routes(router.clone());
            let router = Router::new()
                .route("/", get(handlers::hello::handle))
                .route(
                    "/capabilities",
                    get(move || handlers::capabilities::get(instance_id)),
                )
                .route("/traffic", get(handlers::traffic::handle))
                .route("/user-stats", get(handlers::user_stats::handle))
                .route("/version", get(handlers::version::handle))
                .route(
                    "/logs",
                    get(handlers::logs::handle)
                        .layer(axum::Extension(cancellation_token.clone())),
                )
                .route("/memory", get(handlers::memory::handle))
                .route("/restart", post(handlers::restart::handle))
                .nest(
                    "/ws",
                    websocket::routes(app_state.clone(), cancellation_token.clone()),
                )
                .nest(
                    "/connections",
                    handlers::connection::routes(statistics_manager.clone()),
                )
                .nest(
                    "/configs",
                    handlers::config::routes(
                        inbound_manager.clone(),
                        outbound_manager.clone(),
                        dispatcher.clone(),
                        global_state.clone(),
                        #[cfg(feature = "tun")]
                        tun_runtime.clone(),
                        dns_resolver.clone(),
                        control_plane_dns_resolver.clone(),
                        dns_listen_addr,
                        dns_enabled,
                        ipv6_allowed,
                        controller_listener_ipv6_for_routes,
                        patch_lock_for_routes,
                    ),
                )
                .nest(
                    "/proxies",
                    handlers::proxy::routes(outbound_manager.clone(), cache_store),
                )
                .nest(
                    "/providers/proxies",
                    handlers::provider::routes(outbound_manager.clone()),
                )
                .nest(
                    "/providers/rules",
                    handlers::provider::rule_routes(router.clone()),
                )
                .nest(
                    "/group",
                    handlers::group::routes(outbound_manager.clone(), instance_id),
                )
                .merge(handlers::probes::routes(
                    instance_id,
                    global_state.clone(),
                    dns_resolver.clone(),
                    outbound_manager.clone(),
                    cancellation_token.clone(),
                    controller_cfg.secret.as_deref(),
                    probe_policy,
                ))
                .merge(handlers::diagnostics::routes(
                    instance_id,
                    statistics_manager.clone(),
                    global_state.clone(),
                    dns_resolver.clone(),
                    router.rule_plan_summary(),
                    #[cfg(feature = "tun")]
                    tun_runtime,
                ))
                .nest("/flows", handlers::flows::routes(statistics_manager))
                .nest("/dns", handlers::dns::routes(dns_resolver.clone()))
                .nest("/network", handlers::network::routes(global_state.clone()))
                .nest(
                    "/runtime",
                    handlers::network::status_routes(global_state.clone()),
                )
                .nest("/rules", rule_routes.clone())
                .nest("/rules/", rule_routes);
            #[cfg(feature = "mcp")]
            let log_source = app_state.log_source_tx.clone();
            #[cfg(feature = "mcp")]
            let mcp_api = router
                .clone()
                .with_state(app_state.clone())
                .merge(inventory)
                .merge(super::mcp::history::routes(
                    instance_id,
                    app_state.statistics_manager.clone(),
                    global_state.clone(),
                ))
                .merge(operations)
                .merge(super::mcp::versions::routes(
                    global_state.clone(),
                    rule_revision,
                ))
                .merge(super::mcp::privacy::routes(
                    dns_resolver.clone(),
                    global_state.clone(),
                ));
            let mut router = add_shared_http_layers(router, app_state.clone(), cors);

            if let Some(external_ui) = controller_cfg.external_ui.clone() {
                router = router
                    .route("/ui", get(|| async { Redirect::to("/ui/") }))
                    .nest_service(
                        "/ui/",
                        ServeDir::new(PathBuf::from(&cwd).join(external_ui)),
                    );
            } else {
                #[cfg(feature = "dashboard")]
                {
                    use super::embedded_dashboard;
                    router = router
                        .route("/ui", get(|| async { Redirect::to("/ui/") }))
                        .route("/ui/", get(embedded_dashboard::serve_index))
                        .route("/ui/{*path}", get(embedded_dashboard::serve_asset));
                }
            }

            if endpoint_count == 0 {
                ready_signal.ready();
            }

            // Handle TCP listening
            let tcp_fut = if let Some(bind_addr) = tcp_addr {
                let bind_addr = if bind_addr.starts_with(':') {
                    info!(
                        "TCP API Server address not supplied, listening on `localhost`"
                    );
                    format!("127.0.0.1{bind_addr}")
                } else {
                    bind_addr
                };
                let auth_secret = controller_cfg.secret.clone().unwrap_or_default();
                let router_clone = router.clone().route_layer(
                    middlewares::auth::AuthMiddlewareLayer::new(auth_secret),
                );
                #[cfg(feature = "mcp")]
                let router_clone = if controller_cfg.mcp {
                    match super::mcp::attach(
                        router_clone,
                        mcp_api,
                        &cwd,
                        controller_cfg.secret.clone(),
                        cancellation_token.child_token(),
                        Some(&log_source),
                    ) {
                        Ok(routes) => routes,
                        Err(e) => {
                            ready_signal
                                .fail(format!("MCP initialization failed: {e}"));
                            return Err(crate::Error::Io(e));
                        }
                    }
                } else {
                    router_clone
                };
                let router_clone = MapRequestLayer::new(
                    middlewares::websocket_uri_rewrite::rewrite_websocket_uri,
                )
                .layer(router_clone);
                let tcp_ready_signal = ready_signal.clone();
                let controller_listener_ipv6 = controller_listener_ipv6.clone();
                let patch_lock = patch_lock.clone();
                let dns_resolver = dns_resolver.clone();
                Some(async move {
                    info!("Starting API server on TCP address {bind_addr}");
                    let patch_guard = patch_lock.lock().await;
                    let global_ipv6_enabled = dns_resolver.ipv6();
                    let listener = match bind_api_tcp_after_shutdown(
                        &bind_addr,
                        global_ipv6_enabled,
                    )
                    .await
                    {
                        Ok(listener) => listener,
                        Err(err) => {
                            tcp_ready_signal.fail(format!(
                                "failed to bind API server on {bind_addr}: {err}"
                            ));
                            return Err(crate::Error::Io(err));
                        }
                    };
                    // TCP related security checks
                    let has_secret = controller_cfg
                        .secret
                        .as_deref()
                        .is_some_and(|secret| !secret.is_empty());
                    let security_result = match listener.local_addr() {
                        Ok(addr) => {
                            match validate_api_server_security(
                                addr,
                                has_secret,
                                valid_cors_origin_count,
                            ) {
                                Ok(()) => Ok(()),
                                Err(ApiServerSecurityFailure::MissingSecret) => {
                                    error!(
                                        "API server is listening on a non-loopback address \
                                     without a secret. This is insecure!"
                                    );
                                    error!(
                                        "Please set a secret in the configuration to secure \
                                     the API server."
                                    );
                                    Err(crate::Error::Operation(
                                    "API server is listening on a non-loopback address \
                                     without a secret. This is insecure!"
                                        .to_string(),
                                ))
                                }
                                Err(
                                    ApiServerSecurityFailure::MissingCorsOrigins,
                                ) => {
                                    error!(
                                        "API server is listening on a non-loopback address \
                                     without any valid CORS origins. This is insecure!"
                                    );
                                    error!(
                                        "Please configure at least one valid \
                                     cors-allow-origins entry."
                                    );
                                    Err(crate::Error::Operation(
                                    "API server is listening on a non-loopback address \
                                     without any valid CORS origins"
                                        .to_string(),
                                ))
                                }
                            }
                        }
                        Err(err) => Err(crate::Error::Io(err)),
                    };
                    if let Err(err) = security_result {
                        tcp_ready_signal.fail(err.to_string());
                        return Err(err);
                    }
                    let actual_ipv6 =
                        listener.local_addr().map_err(crate::Error::Io)?.is_ipv6();
                    controller_listener_ipv6.store(actual_ipv6, Ordering::Relaxed);
                    drop(patch_guard);
                    tcp_ready_signal.ready_to_serve().await?;
                    axum::serve(
                        listener,
                        router_clone
                            .into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .await
                    .map_err(|x| {
                        error!("TCP API server error: {}", x);
                        crate::Error::Operation(format!("API server error: {x}"))
                    })
                })
            } else {
                None
            };

            // Handle IPC listening. Readiness is reported only after the
            // platform listener has actually been created/bound.
            let ipc_fut =
                ipc_addr.as_ref().map(|ipc_path| {
                    let ipc_path = ipc_path.clone();
                    let ipc_ready_signal = ready_signal.clone();
                    async move {
                        ipc::serve_ipc(router, &ipc_path, ipc_ready_signal).await
                    }
                });

            let result = match (tcp_fut, ipc_fut) {
                (Some(tcp), Some(ipc)) => {
                    tokio::select! {
                        _ = cancellation_token.cancelled() => {
                            debug!("API server shutdown signal received");
                            Ok(())
                        }
                        result = tcp => result,
                        result = ipc => result,
                    }
                }
                (Some(tcp), None) => {
                    tokio::select! {
                        _ = cancellation_token.cancelled() => {
                            debug!("API server shutdown signal received");
                            Ok(())
                        }
                        result = tcp => result,
                    }
                }
                (None, Some(ipc)) => {
                    tokio::select! {
                        _ = cancellation_token.cancelled() => {
                            debug!("API server shutdown signal received");
                            Ok(())
                        }
                        result = ipc => result,
                    }
                }
                (None, None) => {
                    cancellation_token.cancelled().await;
                    debug!("API server shutdown signal received");
                    Ok(())
                }
            };

            if let Err(err) = &result {
                ready_signal.fail(format!(
                    "API server exited before all listeners became ready: {err}"
                ));
                error!("API server task exited with error: {}", err);
            }

            result
        });

        let mut task = self.task.lock().unwrap();
        *task = Some(handle);
    }

    fn shutdown(&self) {
        info!("Shutting down API server");
        self.cancellation_token.cancel();
    }

    fn join(&self) -> futures::future::BoxFuture<'_, Result<(), crate::Error>> {
        let handle = self.task.lock().unwrap().take();
        Box::pin(async move {
            match handle {
                Some(handle) => handle.await.map_err(|err| {
                    crate::Error::Operation(format!("api runner join error: {err}"))
                })?,
                None => Ok(()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, routing::get};
    use http::{Request, header};
    use tower::ServiceExt as _;

    async fn call_with_cors(
        configured_origins: Option<&[String]>,
        request: Request<Body>,
    ) -> http::Response<Body> {
        let (cors, _) = build_cors_layer(configured_origins);
        Router::new()
            .route("/", get(|| async { "ok" }))
            .layer(cors)
            .oneshot(request)
            .await
            .expect("CORS test router should respond")
    }

    #[tokio::test]
    async fn cors_is_disabled_without_explicit_origins() {
        let request = Request::builder()
            .uri("/")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .expect("request should build");

        let response = call_with_cors(None, request).await;

        assert!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
    }

    #[tokio::test]
    async fn configured_origin_enables_cors_and_private_network_access() {
        let origins = vec!["https://dashboard.example".to_owned()];
        let request = Request::builder()
            .method(Method::OPTIONS)
            .uri("/")
            .header(header::ORIGIN, "https://dashboard.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .header("access-control-request-private-network", "true")
            .body(Body::empty())
            .expect("request should build");

        let response = call_with_cors(Some(&origins), request).await;

        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .expect("configured origin should be allowed"),
            "https://dashboard.example"
        );
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-private-network")
                .expect("private network access should be explicitly allowed"),
            "true"
        );
    }

    #[test]
    fn invalid_origins_do_not_count_as_configured() {
        let origins = vec!["https://example.com/path".to_owned()];
        let (_, valid_origin_count) = build_cors_layer(Some(&origins));

        assert_eq!(valid_origin_count, 0);
    }

    #[test]
    fn non_loopback_api_listener_requires_secret_and_valid_cors() {
        let external_addr = "192.0.2.1:13456"
            .parse()
            .expect("test address should parse");
        assert_eq!(
            validate_api_server_security(external_addr, false, 1),
            Err(ApiServerSecurityFailure::MissingSecret)
        );
        assert_eq!(
            validate_api_server_security(external_addr, true, 0),
            Err(ApiServerSecurityFailure::MissingCorsOrigins)
        );
        assert_eq!(validate_api_server_security(external_addr, true, 1), Ok(()));

        let loopback_addr = "127.0.0.1:13456"
            .parse()
            .expect("loopback test address should parse");
        assert_eq!(
            validate_api_server_security(loopback_addr, false, 0),
            Ok(())
        );
    }

    #[test]
    fn ipv4_only_controller_bind_filters_ipv6_hostname_results() {
        let ipv4 = "127.0.0.1:9090"
            .parse::<SocketAddr>()
            .expect("test IPv4 address should parse");
        let ipv6 = "[::1]:9090"
            .parse::<SocketAddr>()
            .expect("test IPv6 address should parse");

        assert_eq!(
            super::filter_api_bind_addresses([ipv6, ipv4], false),
            vec![ipv4]
        );
        assert_eq!(
            super::filter_api_bind_addresses([ipv6, ipv4], true),
            vec![ipv6, ipv4]
        );
    }

    #[tokio::test]
    async fn api_listener_rebinds_after_old_address_is_released() {
        let old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = old.local_addr().unwrap();
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(85)).await;
            drop(old);
        });
        let new_listener =
            super::bind_api_tcp_after_shutdown(&addr.to_string(), true)
                .await
                .expect("API listener should rebind once old socket closes");
        assert_eq!(new_listener.local_addr().unwrap(), addr);
        release.await.unwrap();
    }

    #[tokio::test]
    async fn bound_http_and_ipc_wait_for_the_same_committed_generation() {
        let (ready_tx, mut ready_rx) = oneshot::channel();
        let (publish, publication) = watch::channel(false);
        let ready = ApiReadySignal::new(Some(ready_tx), 2, publication);
        let http = ready.ready_to_serve();
        let ipc = ready.ready_to_serve();
        tokio::pin!(http, ipc);
        assert!(futures::poll!(&mut http).is_pending());
        assert!(ready_rx.try_recv().is_err());
        assert!(futures::poll!(&mut ipc).is_pending());
        assert_eq!(ready_rx.try_recv(), Ok(Ok(())));
        publish.send_replace(true);
        http.await.unwrap();
        ipc.await.unwrap();
        // A late wakeup cannot miss a commit.
        ready.ready_to_serve().await.unwrap();
    }

    #[tokio::test]
    async fn abandoned_candidate_does_not_start_serving() {
        let (ready_tx, mut ready_rx) = oneshot::channel();
        let (publish, publication) = watch::channel(false);
        let ready = ApiReadySignal::new(Some(ready_tx), 1, publication);
        let pending = ready.ready_to_serve();
        tokio::pin!(pending);
        assert!(futures::poll!(&mut pending).is_pending());
        assert_eq!(ready_rx.try_recv(), Ok(Ok(())));
        drop(publish);
        assert!(pending.await.is_err());
    }

    #[tokio::test]
    async fn readiness_waits_for_all_configured_endpoints() {
        let (ready_tx, mut ready_rx) = oneshot::channel();
        let ready = ApiReadySignal::new(Some(ready_tx), 2, watch::channel(true).1);

        ready.ready();
        assert!(ready_rx.try_recv().is_err());

        ready.ready();
        assert_eq!(ready_rx.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn readiness_failure_wins_before_all_endpoints_are_ready() {
        let (ready_tx, ready_rx) = oneshot::channel();
        let ready = ApiReadySignal::new(Some(ready_tx), 2, watch::channel(true).1);

        ready.ready();
        ready.fail("ipc bind failed");

        assert_eq!(ready_rx.await.unwrap(), Err("ipc bind failed".to_owned()));
    }
}
