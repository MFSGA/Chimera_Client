use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{
    Json, Router,
    extract::{Query, State},
    response::IntoResponse,
    routing::get,
};

use http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::error;

use crate::{
    GlobalState,
    app::{
        api::AppState,
        dispatcher,
        dns::{ThreadSafeDNSResolver, config::DNSListenAddr},
        inbound::manager::{InboundEndpoint, InboundManager, Ports},
        outbound::manager::{OutboundValidationResult, ThreadSafeOutboundManager},
        runtime_state::TunStatus,
    },
    config::{
        def,
        internal::{
            InternalConfig,
            config::BindAddress,
            proxy::{
                OutboundGroupProtocol, OutboundProxy, PROXY_DIRECT, PROXY_GLOBAL,
                PROXY_REJECT,
            },
        },
    },
};

#[derive(Serialize)]
struct DnsListenInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    udp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    doh: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    doh3: Option<String>,
}

#[derive(Clone)]
struct ConfigState {
    #[cfg(feature = "tun")]
    tun_runtime: crate::proxy::tun::runner::TunRuntime,
    inbound_manager: Arc<InboundManager>,
    outbound_manager: ThreadSafeOutboundManager,
    dispatcher: Arc<dispatcher::Dispatcher>,
    global_state: Arc<Mutex<GlobalState>>,
    dns_resolver: ThreadSafeDNSResolver,
    control_plane_dns_resolver: ThreadSafeDNSResolver,
    dns_listen_addr: DNSListenAddr,
    dns_enabled: bool,
    ipv6_allowed: bool,
    controller_listener_ipv6: Arc<AtomicBool>,
    patch_lock: Arc<Mutex<()>>,
}

#[allow(clippy::too_many_arguments)]
pub fn routes(
    inbound_manager: Arc<InboundManager>,
    outbound_manager: ThreadSafeOutboundManager,
    dispatcher: Arc<dispatcher::Dispatcher>,
    global_state: Arc<Mutex<GlobalState>>,
    #[cfg(feature = "tun")] tun_runtime: crate::proxy::tun::runner::TunRuntime,
    dns_resolver: ThreadSafeDNSResolver,
    control_plane_dns_resolver: ThreadSafeDNSResolver,
    dns_listen_addr: DNSListenAddr,
    dns_enabled: bool,
    ipv6_allowed: bool,
    controller_listener_ipv6: Arc<AtomicBool>,
    patch_lock: Arc<Mutex<()>>,
) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/",
            get(get_configs).put(update_configs).patch(patch_configs),
        )
        .route("/validate", axum::routing::post(validate_config))
        .route(
            "/mode",
            get(get_mode).put(put_mode).delete(clear_mode_override),
        )
        .with_state(ConfigState {
            #[cfg(feature = "tun")]
            tun_runtime,
            inbound_manager,
            outbound_manager,
            dispatcher,
            global_state,
            dns_resolver,
            control_plane_dns_resolver,
            dns_listen_addr,
            dns_enabled,
            ipv6_allowed,
            controller_listener_ipv6,
            patch_lock,
        })
}

async fn get_configs(State(state): State<ConfigState>) -> impl IntoResponse {
    let run_mode = state.dispatcher.get_mode().await;
    let inbound_manager = state.inbound_manager.clone();

    let ports = inbound_manager.get_ports().await;
    let allow_lan = inbound_manager.get_allow_lan().await;
    let listeners = inbound_manager.get_listeners().await;
    let bind_address = inbound_manager.get_bind_address().await.0.to_string();

    let lan_ips = if allow_lan {
        use network_interface::{NetworkInterface, NetworkInterfaceConfig};
        Some({
            let mut ips = NetworkInterface::show()
                .unwrap_or_default()
                .into_iter()
                .flat_map(|iface| {
                    iface.addr.into_iter().filter_map(|addr| match addr {
                        network_interface::Addr::V4(v4)
                            if !v4.ip.is_loopback() && !v4.ip.is_link_local() =>
                        {
                            Some(v4.ip.to_string())
                        }
                        _ => None,
                    })
                })
                .collect::<Vec<_>>();
            ips.sort();
            ips.dedup();
            ips
        })
    } else {
        None
    };

    let dns_listen = if state.dns_enabled {
        let addr = &state.dns_listen_addr;
        Some(DnsListenInfo {
            udp: addr.udp.map(|a| a.to_string()),
            tcp: addr.tcp.map(|a| a.to_string()),
            doh: addr.doh.as_ref().map(|c| c.addr.to_string()),
            dot: addr.dot.as_ref().map(|c| c.addr.to_string()),
            doh3: addr.doh3.as_ref().map(|c| c.addr.to_string()),
        })
    } else {
        None
    };

    let log_level = state.global_state.lock().await.log_level;
    axum::response::Json(GetConfigResponse {
        port: ports.port,
        socks_port: ports.socks_port,
        redir_port: ports.redir_port,
        tproxy_port: ports.tproxy_port,
        mixed_port: ports.mixed_port,
        bind_address: Some(bind_address),
        mode: Some(run_mode),
        log_level: Some(log_level),
        #[cfg(feature = "tun")]
        tun: state.tun_runtime.snapshot(),
        #[cfg(not(feature = "tun"))]
        tun: TunStatus::default(),
        ipv6: Some(state.dns_resolver.ipv6()),
        allow_lan: Some(allow_lan),
        listeners: Some(listeners),
        lan_ips,
        dns_listen,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ModeView {
    configured_mode: def::RunMode,
    effective_mode: def::RunMode,
    override_mode: Option<def::RunMode>,
}

#[derive(Deserialize)]
struct ModeRequest {
    mode: def::RunMode,
}

async fn get_mode(State(state): State<ConfigState>) -> Json<ModeView> {
    Json(ModeView {
        configured_mode: state.dispatcher.configured_mode(),
        effective_mode: state.dispatcher.get_mode().await,
        override_mode: state.dispatcher.mode_override().await,
    })
}

/// Internal precondition for a human-reviewed runtime change. Never read from HTTP headers.
#[cfg(feature = "mcp")]
#[derive(Clone)]
pub(in crate::app::api) struct ExpectedSettings(
    pub(in crate::app::api) serde_json::Value,
);

async fn put_mode(
    State(state): State<ConfigState>,
    #[cfg(feature = "mcp")] expected: Option<axum::Extension<ExpectedSettings>>,
    Json(request): Json<ModeRequest>,
) -> Result<Json<ModeView>, StatusCode> {
    change_mode(
        state,
        Some(request.mode),
        #[cfg(feature = "mcp")]
        expected,
    )
    .await
}

async fn clear_mode_override(
    State(state): State<ConfigState>,
    #[cfg(feature = "mcp")] expected: Option<axum::Extension<ExpectedSettings>>,
) -> Result<Json<ModeView>, StatusCode> {
    change_mode(
        state,
        None,
        #[cfg(feature = "mcp")]
        expected,
    )
    .await
}

async fn change_mode(
    state: ConfigState,
    mode: Option<def::RunMode>,
    #[cfg(feature = "mcp")] expected: Option<axum::Extension<ExpectedSettings>>,
) -> Result<Json<ModeView>, StatusCode> {
    let _guard = state.patch_lock.lock().await;
    #[cfg(feature = "mcp")]
    if let Some(axum::Extension(ExpectedSettings(before))) = expected {
        let current = get_mode(State(state.clone())).await.0;
        if serde_json::to_value(current).ok().as_ref() != Some(&before) {
            return Err(StatusCode::CONFLICT);
        }
    }
    if let Some(value) = mode {
        state.dispatcher.set_mode(value).await;
    } else {
        state.dispatcher.clear_mode_override().await;
    }
    Ok(get_mode(State(state.clone())).await)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct ValidateConfigRequest {
    payload: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ValidationIssue {
    code: &'static str,
    node: Option<String>,
    field_path: Option<String>,
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ValidateConfigResponse {
    valid: bool,
    validation_scope: &'static str,
    errors: Vec<ValidationIssue>,
    outbounds: Vec<OutboundValidationResult>,
}

async fn validate_config(
    State(state): State<ConfigState>,
    Json(request): Json<ValidateConfigRequest>,
) -> Json<ValidateConfigResponse> {
    let definition = match parse_config_definition(&request.payload) {
        Ok(definition) => definition,
        Err(issue) => return invalid_config_response(issue),
    };

    let internal: InternalConfig = match definition.try_into() {
        Ok(config) => config,
        Err(error) => {
            return invalid_config_response(config_issue(
                "config_conversion",
                &error,
            ));
        }
    };
    let internal = match internal.validate() {
        Ok(config) => config,
        Err(error) => {
            return invalid_config_response(config_issue(
                "config_validation",
                &error,
            ));
        }
    };

    let groups: Vec<_> = internal
        .proxy_groups
        .values()
        .filter_map(|group| match group {
            OutboundProxy::ProxyGroup(group) => Some(group.clone()),
            OutboundProxy::ProxyServer(_) => None,
        })
        .collect();
    let provider_names: HashSet<_> =
        internal.proxy_providers.keys().cloned().collect();
    let declared_plain_names: HashSet<_> = internal
        .proxies
        .values()
        .filter_map(|proxy| match proxy {
            OutboundProxy::ProxyServer(outbound) => Some(outbound.name().to_owned()),
            OutboundProxy::ProxyGroup(_) => None,
        })
        .collect();
    let mut outbound_connectors = Vec::new();
    for proxy in internal.proxies.values() {
        if let OutboundProxy::ProxyServer(outbound) = proxy
            && let Some(connector) = outbound.connect_via()
        {
            outbound_connectors
                .push((outbound.name().to_owned(), connector.to_owned()));
        }
    }
    let outbounds = internal
        .proxies
        .into_values()
        .filter_map(|proxy| match proxy {
            OutboundProxy::ProxyServer(outbound)
                if outbound.name() != "DIRECT" && outbound.name() != "REJECT" =>
            {
                Some(outbound)
            }
            _ => None,
        })
        .collect();
    let mut outbounds = state.outbound_manager.validate_plain_outbounds(outbounds);
    outbounds.sort_by(|left, right| left.name.cmp(&right.name));
    let valid_plain_names = outbounds
        .iter()
        .filter(|outbound| outbound.valid)
        .map(|outbound| outbound.name.clone())
        .collect::<HashSet<_>>();
    let mut errors = outbounds
        .iter_mut()
        .filter_map(outbound_issue)
        .collect::<Vec<_>>();
    if declared_plain_names.contains(PROXY_GLOBAL) {
        errors.push(ValidationIssue {
            code: "proxy_name_reserved",
            node: Some(PROXY_GLOBAL.to_owned()),
            field_path: Some(format!("proxies.{PROXY_GLOBAL}.name")),
            message: format!("proxy name `{PROXY_GLOBAL}` is reserved"),
        });
    }
    let available_connector_names: HashSet<_> = valid_plain_names
        .iter()
        .cloned()
        .chain(groups.iter().map(|group| group.name().to_owned()))
        .chain([
            PROXY_DIRECT.to_owned(),
            PROXY_REJECT.to_owned(),
            PROXY_GLOBAL.to_owned(),
        ])
        .collect();
    errors.extend(outbound_connectors.into_iter().filter_map(
        |(node, connector)| {
            (!available_connector_names.contains(&connector)).then(|| {
                ValidationIssue {
                    code: "outbound_connector_reference",
                    node: Some(node.clone()),
                    field_path: Some(format!("proxies.{node}.dialer-proxy")),
                    message: format!("connector {connector} not found"),
                }
            })
        },
    ));
    errors.extend(validate_proxy_groups(
        &groups,
        &declared_plain_names,
        &valid_plain_names,
        &provider_names,
    ));

    Json(ValidateConfigResponse {
        valid: errors.is_empty(),
        validation_scope: "offline-config-outbound-connector-and-group-validation",
        errors,
        outbounds,
    })
}

// Both outbounds[].error and errors[].message are serialized. Never return
// the lower-level connector diagnostic, which can contain credentials.
fn outbound_issue(
    outbound: &mut OutboundValidationResult,
) -> Option<ValidationIssue> {
    let message = outbound.error.as_mut()?;
    let details = message.to_ascii_lowercase();
    *message = if details.contains("dns server") {
        "invalid DNS server"
    } else if details.contains("uuid") {
        "invalid UUID"
    } else if details.contains("reality") {
        "invalid REALITY configuration"
    } else if details.contains("private key") || details.contains("public key") {
        "invalid key material"
    } else if details.contains("password") || details.contains("credential") {
        "invalid credentials"
    } else if details.contains("tls") {
        "invalid TLS configuration"
    } else {
        "outbound validation failed"
    }
    .to_owned();
    Some(ValidationIssue {
        code: "outbound_conversion",
        node: Some(outbound.name.clone()),
        field_path: None,
        message: message.clone(),
    })
}

fn validate_proxy_groups(
    groups: &[OutboundGroupProtocol],
    declared_plain_names: &HashSet<String>,
    valid_plain_names: &HashSet<String>,
    provider_names: &HashSet<String>,
) -> Vec<ValidationIssue> {
    let group_names: HashSet<_> =
        groups.iter().map(|group| group.name().to_owned()).collect();
    let mut issues = Vec::new();

    for group in groups {
        let name = group.name();
        if matches!(name, PROXY_DIRECT | PROXY_REJECT | PROXY_GLOBAL) {
            issues.push(ValidationIssue {
                code: "proxy_group_name",
                node: Some(name.to_owned()),
                field_path: Some(format!("proxy-groups.{name}.name")),
                message: format!("proxy group name `{name}` is reserved"),
            });
        }
        if declared_plain_names.contains(name) {
            issues.push(ValidationIssue {
                code: "proxy_group_name",
                node: Some(name.to_owned()),
                field_path: Some(format!("proxy-groups.{name}.name")),
                message: format!(
                    "proxy group name `{name}` duplicates a proxy name"
                ),
            });
        }

        let proxies = group.proxies().map_or(&[][..], Vec::as_slice);
        let providers = group.use_providers().map_or(&[][..], Vec::as_slice);
        if proxies.is_empty() && providers.is_empty() {
            issues.push(ValidationIssue {
                code: "proxy_group_empty",
                node: Some(name.to_owned()),
                field_path: Some(format!("proxy-groups.{name}")),
                message: format!("proxy group {name} has no proxies or providers"),
            });
        }

        if let OutboundGroupProtocol::Smart(smart) = group
            && let Err(error) = smart.validate()
        {
            issues.push(ValidationIssue {
                code: "proxy_group_config",
                node: Some(name.to_owned()),
                field_path: Some(format!("proxy-groups.{name}")),
                message: error.to_string(),
            });
        }

        for (index, proxy_name) in proxies.iter().enumerate() {
            if !valid_plain_names.contains(proxy_name)
                && !matches!(proxy_name.as_str(), PROXY_DIRECT | PROXY_REJECT)
                && !group_names.contains(proxy_name)
            {
                issues.push(ValidationIssue {
                    code: "proxy_group_reference",
                    node: Some(name.to_owned()),
                    field_path: Some(format!(
                        "proxy-groups.{name}.proxies[{index}]"
                    )),
                    message: format!("proxy {proxy_name} not found"),
                });
            }
        }

        for (index, provider_name) in providers.iter().enumerate() {
            if !provider_names.contains(provider_name) {
                issues.push(ValidationIssue {
                    code: "proxy_provider_reference",
                    node: Some(name.to_owned()),
                    field_path: Some(format!("proxy-groups.{name}.use[{index}]")),
                    message: format!("provider {provider_name} not found"),
                });
            }
        }
    }

    if let Err(error) =
        crate::app::outbound::manager::OutboundManager::validate_proxy_group_dependencies(
            groups,
        )
    {
        issues.push(ValidationIssue {
            code: "proxy_group_graph",
            node: None,
            field_path: Some("proxy-groups".to_owned()),
            message: error.to_string(),
        });
    }

    issues.sort_by(|left, right| {
        left.node
            .cmp(&right.node)
            .then_with(|| left.field_path.cmp(&right.field_path))
            .then_with(|| left.code.cmp(right.code))
    });
    issues
}

fn config_issue(code: &'static str, error: &crate::Error) -> ValidationIssue {
    // Conversion errors can include complete URIs and DNS selectors. Return
    // only known field labels, never a fragment copied from the diagnostic.
    let details = error.to_string().to_ascii_lowercase();
    let field = [
        (
            "proxy-server-nameserver-policy",
            "dns.proxy-server-nameserver-policy",
        ),
        ("nameserver-policy", "dns.nameserver-policy"),
        ("default-nameserver", "dns.default-nameserver"),
        ("proxy-server-nameserver", "dns.proxy-server-nameserver"),
        ("dns nameserver", "dns.nameserver"),
        ("dns listen", "dns.listen"),
        ("dns.listen", "dns.listen"),
        ("dns.fallback-filter", "dns.fallback-filter"),
        ("dns.fallback-lazy-query", "dns.fallback-lazy-query"),
        ("dns.", "dns"),
        ("tun.", "tun"),
    ]
    .into_iter()
    .find_map(|(pattern, field)| details.contains(pattern).then_some(field));
    let message = if code == "privacy_field" {
        "unsupported or misspelled DNS or TUN privacy setting"
    } else if details.contains("invalid domain") {
        "invalid domain selector"
    } else if details.contains("invalid interface") {
        "invalid network interface"
    } else if details.contains("unsupported scheme") {
        "unsupported upstream scheme"
    } else {
        "invalid configuration"
    };
    ValidationIssue {
        code,
        node: None,
        field_path: field.map(str::to_owned),
        message: message.to_owned(),
    }
}

fn parse_config_definition(payload: &str) -> Result<def::Config, ValidationIssue> {
    let mut value: serde_yaml::Value =
        serde_yaml::from_str(payload).map_err(|error| ValidationIssue {
            code: "yaml_syntax",
            node: None,
            field_path: None,
            message: error.location().map_or_else(
                || "invalid YAML syntax".to_owned(),
                |loc| {
                    format!(
                        "invalid YAML syntax at line {}, column {}",
                        loc.line(),
                        loc.column()
                    )
                },
            ),
        })?;
    def::apply_yaml_merges(&mut value).map_err(|_| ValidationIssue {
        code: "yaml_merge",
        node: None,
        field_path: None,
        message: "invalid YAML merge or anchor".to_owned(),
    })?;
    def::Config::validate_privacy_fields(&value)
        .map_err(|error| config_issue("privacy_field", &error))?;
    if let Some((field, message)) = def::Config::disabled_protocol(&value) {
        return Err(ValidationIssue {
            code: "config_deserialization",
            node: node_for_config_path(&value, &field),
            field_path: Some(field),
            message,
        });
    }
    let parsed: def::Config = serde_path_to_error::deserialize(value.clone())
        .map_err(|error| {
            let path = error.path().to_string();
            // Map entries can be private host names, selectors or provider IDs.
            // Keep schema paths and proxy indices for clients that highlight fields.
            let field = match path.split('.').next() {
                Some(section @ ("hosts" | "proxy-providers" | "rule-providers")) => {
                    section
                }
                Some("dns") if path.starts_with("dns.fallback-filter.") => {
                    path.as_str()
                }
                Some("dns" | "tun") => path
                    .match_indices('.')
                    .nth(1)
                    .map_or(path.as_str(), |(index, _)| &path[..index]),
                _ => path.as_str(),
            };
            let detail = error.inner().to_string();
            let kind = [
                "unknown field",
                "unknown variant",
                "missing field",
                "duplicate field",
                "invalid type",
            ]
            .into_iter()
            .find(|kind| detail.starts_with(kind))
            .unwrap_or("invalid value");
            ValidationIssue {
                code: "config_deserialization",
                node: node_for_config_path(&value, &path),
                field_path: (!field.is_empty()).then(|| field.to_owned()),
                message: kind.to_owned(),
            }
        })?;
    #[cfg(feature = "plugin")]
    for (index, proxy) in parsed.proxy.iter().flatten().enumerate() {
        if let crate::config::internal::proxy::OutboundProxyProtocol::Plugin(plugin) =
            proxy
            && !parsed
                .plugins
                .as_ref()
                .is_some_and(|plugins| plugins.contains_key(&plugin.plugin))
        {
            return Err(ValidationIssue {
                code: "config_deserialization",
                node: Some(plugin.name.clone()),
                field_path: Some(format!("proxies[{index}].type")),
                message: "unknown variant".into(),
            });
        }
    }
    Ok(parsed)
}

fn invalid_config_response(issue: ValidationIssue) -> Json<ValidateConfigResponse> {
    Json(ValidateConfigResponse {
        valid: false,
        validation_scope: "offline-config-outbound-connector-and-group-validation",
        errors: vec![issue],
        outbounds: Vec::new(),
    })
}

fn node_for_config_path(value: &serde_yaml::Value, path: &str) -> Option<String> {
    let index = path
        .strip_prefix("proxies[")?
        .split_once(']')?
        .0
        .parse::<usize>()
        .ok()?;
    value
        .get("proxies")?
        .as_sequence()?
        .get(index)?
        .get("name")?
        .as_str()
        .map(str::to_owned)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct UpdateConfigRequest {
    path: Option<String>,
    payload: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct UploadConfigQuery {
    force: Option<bool>,
}

async fn update_configs(
    _q: Query<UploadConfigQuery>,
    State(state): State<ConfigState>,
    Json(req): Json<UpdateConfigRequest>,
) -> impl IntoResponse {
    let (reload_tx, cwd, config_path) = {
        let g = state.global_state.lock().await;
        (g.reload_tx.clone(), g.cwd.clone(), g.config_path.clone())
    };

    let cfg = match (req.path.as_deref(), req.payload) {
        (_, Some(payload)) => crate::Config::Str(payload),
        (Some(path), None) if !path.is_empty() => {
            let mut path = path.to_string();
            if !PathBuf::from(&path).is_absolute() {
                path = PathBuf::from(&cwd).join(path).to_string_lossy().to_string();
            }
            if !PathBuf::from(&path).exists() {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("config file {path} not found"),
                )
                    .into_response();
            }
            if PathBuf::from(&path).is_dir() {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("config path {path} is a directory"),
                )
                    .into_response();
            }
            crate::Config::File(path)
        }
        _ => match config_path {
            Some(path) => crate::Config::File(path),
            None => {
                return (StatusCode::BAD_REQUEST, "no path or payload provided")
                    .into_response();
            }
        },
    };

    let (done, wait) = tokio::sync::oneshot::channel();
    match reload_tx.send((cfg, done)).await {
        Ok(_) => match wait.await {
            Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
            Ok(Err(_)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "configuration reload failed",
            )
                .into_response(),
            Err(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "config reload task terminated unexpectedly",
            )
                .into_response(),
        },
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not signal config reload",
        )
            .into_response(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct GetConfigResponse {
    tun: TunStatus,
    port: Option<u16>,
    socks_port: Option<u16>,
    redir_port: Option<u16>,
    tproxy_port: Option<u16>,
    mixed_port: Option<u16>,
    bind_address: Option<String>,
    mode: Option<def::RunMode>,
    log_level: Option<def::LogLevel>,
    ipv6: Option<bool>,
    allow_lan: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listeners: Option<Vec<InboundEndpoint>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lan_ips: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_listen: Option<DnsListenInfo>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct PatchConfigRequest {
    port: Option<u16>,
    socks_port: Option<u16>,
    redir_port: Option<u16>,
    tproxy_port: Option<u16>,
    mixed_port: Option<u16>,
    bind_address: Option<String>,
    mode: Option<def::RunMode>,
    log_level: Option<def::LogLevel>,
    ipv6: Option<bool>,
    allow_lan: Option<bool>,
}

impl PatchConfigRequest {
    fn rebuild_listeners(&self) -> bool {
        self.port.is_some()
            || self.socks_port.is_some()
            || self.redir_port.is_some()
            || self.tproxy_port.is_some()
            || self.mixed_port.is_some()
            || self.bind_address.is_some()
    }
}

fn validate_ipv6_update(
    requested: Option<bool>,
    allowed: bool,
    current_ipv6: bool,
    listener_ipv6: bool,
    dns_listener_ipv6: bool,
    controller_listener_ipv6: bool,
) -> Result<(), &'static str> {
    if requested == Some(true) && !allowed {
        Err("IPv6 cannot be enabled while TUN is IPv4-only")
    } else if !requested.unwrap_or(current_ipv6)
        && (listener_ipv6 || dns_listener_ipv6 || controller_listener_ipv6)
    {
        Err(
            "cannot disable IPv6 while IPv6 listeners are active; reload with IPv4 listener addresses",
        )
    } else {
        Ok(())
    }
}

async fn patch_configs(
    State(state): State<ConfigState>,
    #[cfg(feature = "mcp")] expected: Option<axum::Extension<ExpectedSettings>>,
    Json(payload): Json<PatchConfigRequest>,
) -> impl IntoResponse {
    // Serialize PATCH requests with each other and with TCP listener setup;
    // otherwise a startup PATCH can disable IPv6 after the bind policy was
    // read but before the IPv6 listener address is recorded.
    let _patch_guard = state.patch_lock.lock().await;
    #[cfg(feature = "mcp")]
    if let Some(axum::Extension(ExpectedSettings(before))) = expected
        && before["ipv6"].as_bool() != Some(state.dns_resolver.ipv6())
    {
        return StatusCode::CONFLICT.into_response();
    }
    let requested_bind_address = match payload.bind_address.as_deref() {
        Some(bind_address) => match bind_address.parse::<BindAddress>() {
            Ok(bind_address) => Some(bind_address),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("invalid bind address: {bind_address}"),
                )
                    .into_response();
            }
        },
        None => None,
    };
    let inbound_manager = state.inbound_manager.clone();
    let current_listeners = inbound_manager.snapshot_options().await;
    let listener_ipv6 = requested_bind_address
        .map(|address| address.0.is_ipv6())
        .unwrap_or_else(|| {
            current_listeners
                .iter()
                .any(|listener| listener.common_opts().listen.0.is_ipv6())
        });
    let dns_listener_ipv6 = state.dns_enabled
        && [
            state.dns_listen_addr.udp,
            state.dns_listen_addr.tcp,
            state.dns_listen_addr.doh.as_ref().map(|value| value.addr),
            state.dns_listen_addr.dot.as_ref().map(|value| value.addr),
            state.dns_listen_addr.doh3.as_ref().map(|value| value.addr),
        ]
        .into_iter()
        .flatten()
        .any(|address| address.is_ipv6());
    if (payload.ipv6.is_some() || requested_bind_address.is_some())
        && let Err(message) = validate_ipv6_update(
            payload.ipv6,
            state.ipv6_allowed,
            state.dns_resolver.ipv6(),
            listener_ipv6,
            dns_listener_ipv6,
            state.controller_listener_ipv6.load(Ordering::Relaxed),
        )
    {
        return (StatusCode::BAD_REQUEST, message).into_response();
    }

    let listener_snapshot = if payload.rebuild_listeners() {
        Some(current_listeners)
    } else {
        None
    };
    let mut need_restart = false;
    if let Some(bind_address) = requested_bind_address {
        inbound_manager.set_bind_address(bind_address).await;
        need_restart = true;
    }

    if payload.rebuild_listeners() {
        let ports = Ports {
            port: payload.port,
            socks_port: payload.socks_port,
            redir_port: payload.redir_port,
            tproxy_port: payload.tproxy_port,
            mixed_port: payload.mixed_port,
        };
        let changed = inbound_manager.change_ports(ports).await;
        need_restart |= changed;
    }

    // Restrict existing listeners immediately. Only widen access after all
    // requested ports have bound, so a failed PATCH cannot open a listener.
    if payload.allow_lan == Some(false) {
        inbound_manager.set_allow_lan(false).await;
    }

    if need_restart && let Err(err) = inbound_manager.restart().await {
        error!("failed to apply inbound config patch: {err}");
        if let Some(snapshot) = listener_snapshot {
            inbound_manager.restore_options(snapshot).await;
            if let Err(restore_err) = inbound_manager.restart().await {
                error!(
                    "failed to restore inbound listeners after patch failure: {restore_err}"
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(
                        "failed to apply inbound configuration: {err}; failed to restore previous listeners: {restore_err}"
                    ),
                )
                    .into_response();
            }
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to apply inbound configuration: {err}"),
        )
            .into_response();
    }

    if payload.allow_lan == Some(true) {
        inbound_manager.set_allow_lan(true).await;
    }

    if let Some(mode) = payload.mode {
        state.dispatcher.set_mode(mode).await;
    }

    if let Some(log_level) = payload.log_level {
        let mut global_state = state.global_state.lock().await;
        global_state.log_level = log_level;
    }

    if let Some(ipv6) = payload.ipv6 {
        state.dns_resolver.set_ipv6(ipv6);
        state.control_plane_dns_resolver.set_ipv6(ipv6);
    }

    StatusCode::ACCEPTED.into_response()
}

#[cfg(test)]
mod tests {
    use super::{
        node_for_config_path, parse_config_definition, validate_ipv6_update,
    };

    #[test]
    fn blocks_enabling_ipv6_for_ipv4_only_tun() {
        assert!(
            validate_ipv6_update(Some(true), false, false, false, false, false)
                .is_err()
        );
        assert!(
            validate_ipv6_update(Some(false), false, false, false, false, false)
                .is_ok()
        );
        assert!(
            validate_ipv6_update(None, false, false, false, false, false).is_ok()
        );
        assert!(
            validate_ipv6_update(Some(true), true, false, false, false, false)
                .is_ok()
        );
    }

    #[test]
    fn blocks_disabling_ipv6_with_ipv6_listener() {
        assert!(
            validate_ipv6_update(Some(false), true, true, true, false, false)
                .is_err()
        );
        assert!(
            validate_ipv6_update(Some(false), true, true, false, false, true)
                .is_err(),
            "the API controller's IPv6 bind cannot be retained after disabling IPv6"
        );
        assert!(
            validate_ipv6_update(Some(false), true, true, false, false, false)
                .is_ok(),
            "a v4 bind address allows an atomic IPv6 disable"
        );
        assert!(
            validate_ipv6_update(Some(false), true, true, false, true, false)
                .is_err(),
            "a running IPv6 DNS listener cannot be retained after disabling IPv6"
        );
    }

    #[test]
    fn client_capability_validation_path_identifies_outbound_name() {
        let value: serde_yaml::Value = serde_yaml::from_str(
            "proxies:\n  - name: edge-a\n    type: vless\n    uuid: invalid\n",
        )
        .unwrap();

        assert_eq!(
            node_for_config_path(&value, "proxies[0].uuid"),
            Some("edge-a".to_owned())
        );
    }

    #[test]
    fn client_capability_validation_reports_field_and_node() {
        let error = match parse_config_definition(
            "proxies:\n  - name: edge-a\n    type: not-supported\n",
        ) {
            Ok(_) => panic!("unsupported outbound type should fail deserialization"),
            Err(error) => error,
        };

        assert_eq!(error.node.as_deref(), Some("edge-a"));
        assert_eq!(error.field_path.as_deref(), Some("proxies[0].type"));
        assert_eq!(error.code, "config_deserialization");
        assert!(!error.message.is_empty());
    }

    #[cfg(not(feature = "onion"))]
    #[test]
    fn disabled_tor_reports_the_cargo_feature_after_yaml_merge() {
        let payload = "template: &node {type: tor, password: private-value}\nproxies: [{name: edge, <<: *node}]";
        let issue = parse_config_definition(payload).err().unwrap();
        assert_eq!(issue.field_path.as_deref(), Some("proxies[0].type"));
        assert_eq!(issue.node.as_deref(), Some("edge"));
        assert_eq!(issue.message, "tor requires the 'onion' feature");
        let error = crate::Config::Str(payload.into())
            .try_parse()
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(&issue.message));
        assert!(!error.contains("private-value"));
    }

    #[test]
    fn validation_checks_dns_and_tun_privacy_after_yaml_merge() {
        for payload in [
            "dns: {enable: false, fallback-lazy-query: true}",
            "tun: {enable: false, dns-mode: private-value}",
            "tun: {dns-hijak: private-value}",
            "template: &p {nameserver-polcy: private-value}\ndns: {<<: *p}",
            "dns: {listen: {tpc: private-value}}",
            "dns: {listen: {doh: {ca-ky: private-value}}}",
            "dns: {fallback-filter: {geoip-cod: private-value}}",
            "dns: {fallback-filter: {geosite: [private-value]}}",
        ] {
            assert!(payload.parse::<crate::config::def::Config>().is_err());
            let issue = parse_config_definition(payload)
                .err()
                .expect("validation must enforce runtime privacy checks");
            assert_eq!(issue.code, "privacy_field");
            assert!(!issue.message.contains("private-value"));
        }
        assert!(parse_config_definition("dns: {vendor-extension: true}").is_ok());
    }

    #[test]
    fn validation_reports_yaml_location_and_merge_failure_without_values() {
        for (payload, code) in [
            ("secret: private-value\ndns: [", "yaml_syntax"),
            ("dns: {<<: private-value}", "yaml_merge"),
        ] {
            let issue = parse_config_definition(payload).err().unwrap();
            assert_eq!(issue.code, code);
            assert!(!issue.message.contains("private-value"));
            if code == "yaml_syntax" {
                assert!(issue.message.contains("line"));
                assert!(issue.message.contains("column"));
            }
        }
    }

    #[test]
    fn validation_redacts_conversion_and_both_outbound_error_fields() {
        let error = crate::Error::InvalidConfig(
            "DNS nameserver-policy invalid domain selector: private-value"
                .to_owned(),
        );
        for code in ["config_conversion", "config_validation"] {
            let issue = super::config_issue(code, &error);
            assert_eq!(issue.code, code);
            assert_eq!(issue.field_path.as_deref(), Some("dns.nameserver-policy"));
            assert!(!issue.message.contains("private-value"));
        }
        let mut outbound = super::OutboundValidationResult {
            name: "edge-a".to_owned(),
            protocol: "vless".to_owned(),
            valid: false,
            error: Some("invalid UUID: private-value".to_owned()),
        };
        let issue = super::outbound_issue(&mut outbound).unwrap();
        assert_eq!(issue.code, "outbound_conversion");
        assert_eq!(issue.node.as_deref(), Some("edge-a"));
        assert_eq!(issue.message, "invalid UUID");
        assert_eq!(outbound.error.as_deref(), Some(issue.message.as_str()));
    }

    #[test]
    fn validation_hides_rejected_scalars_and_private_policy_keys() {
        for (payload, path) in [
            ("dns: {nameserver: private-value}", "dns.nameserver"),
            ("hosts: {private-value.example: [bad]}", "hosts"),
            (
                "dns: {fallback-filter: {geoip: private-value}}",
                "dns.fallback-filter.geoip",
            ),
            (
                "dns: {resolver-profiles: {private-value: {servers: [bad], unknown: true}}}",
                "dns.resolver-profiles",
            ),
            (
                "dns: {nameserver-policy: {private-value.example: {bad: true}}}",
                "dns.nameserver-policy",
            ),
            (
                "proxies: [{name: edge-a, type: private-value}]",
                "proxies[0].type",
            ),
        ] {
            let issue = parse_config_definition(payload)
                .err()
                .expect("invalid field type");
            assert_eq!(issue.code, "config_deserialization");
            assert_eq!(issue.field_path.as_deref(), Some(path));
            let response = super::invalid_config_response(issue);
            assert!(
                !serde_json::to_string(&response.0)
                    .unwrap()
                    .contains("private-value")
            );
        }
    }
}
