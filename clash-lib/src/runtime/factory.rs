use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
};

use tracing::{debug, info, warn};

use super::components::{FakeIpRuntimeSettings, RuntimeComponents};
#[cfg(feature = "tun")]
use super::network::RuntimeNetworkConfig;
use crate::{
    Error, Result,
    app::{
        self,
        dispatcher::{Dispatcher, StatisticsManager},
        dns::{
            self, ThreadSafeDNSResolver, config::DNSListenAddr,
            resolver::SystemResolver,
        },
        inbound::manager::InboundManager,
        outbound::manager::OutboundManager,
        profile,
        router::{Router, RouterProviderInitOptions},
    },
    common::{
        auth,
        geodata::{self, DEFAULT_GEOSITE_DOWNLOAD_URL, GeoDataLookup},
        http::new_http_client,
        mmdb::{
            self, DEFAULT_ASN_MMDB_DOWNLOAD_URL, DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL,
            MmdbLookup,
        },
    },
    config::{
        def,
        internal::{
            InternalConfig,
            proxy::{OutboundGroupProtocol, OutboundProxy},
        },
    },
};
#[cfg(feature = "tun")]
use crate::{
    app::net::init_net_config, install_default_socket_protector, proxy::tun,
};

/// Geo-data constructors may download or remove cached files during
/// construction. These filesystem and network side effects are still rejected
/// for a protected candidate until they have deferred post-commit support.
#[cfg(target_os = "macos")]
fn validate_protected_candidate_geo_data(
    cwd: &std::path::Path,
    config: &InternalConfig,
    activate_network: bool,
) -> Result<()> {
    if !activate_network
        && config.tun.enable
        && config.dns.enable
        && config.dns.enhance_mode == def::DNSMode::FakeIp
    {
        // Geo-data constructors otherwise download immediately when the
        // local file is absent or force=true; corrupted MMDB data is removed
        // and downloaded again. These side effects are forbidden before a
        // candidate DNS policy commits. Validate without mutating the cache.
        for (kind, file, download_url, is_mmdb) in [
            (
                "mmdb",
                config.general.mmdb.as_ref(),
                config.general.mmdb_download_url.as_ref(),
                true,
            ),
            (
                "asn-mmdb",
                config.general.asn_mmdb.as_ref(),
                config.general.asn_mmdb_download_url.as_ref(),
                true,
            ),
            (
                "geosite",
                config.general.geosite.as_ref(),
                config.general.geosite_download_url.as_ref(),
                false,
            ),
        ] {
            let Some(file) = file else {
                continue;
            };
            let path = cwd.join(file);
            let usable = path.is_file()
                && !download_url.is_some_and(|url| url.contains("force=true"))
                && (!is_mmdb || maxminddb::Reader::open_readfile(&path).is_ok());
            if !usable {
                return Err(Error::InvalidConfig(format!(
                    "macOS TUN + Fake-IP candidate {kind} needs a valid cached file before DNS publication; uncommitted download or corrupt-file refresh is not allowed"
                )));
            }
        }
    }
    Ok(())
}

/// Complete GeoSite DNS policy registration atomically after geodata loads.
/// Existing DNS lookups reject ordinary fallback until this succeeds.
fn install_dns_geosite_policy(
    codes: &[String],
    geodata: Option<&GeoDataLookup>,
    handle: &Arc<
        OnceLock<
            std::collections::HashMap<
                String,
                crate::app::router::rules::geodata::GeoSiteMatcher,
            >,
        >,
    >,
) -> Result<()> {
    if codes.is_empty() {
        return Ok(());
    }
    let geodata = geodata.ok_or_else(|| {
        Error::InvalidConfig(
            "dns.nameserver-policy geosite matcher requires configured GeoSite data"
                .to_owned(),
        )
    })?;
    let mut prepared = std::collections::HashMap::new();
    for code in codes {
        // Compile all country codes and regexes before publishing readiness.
        let matcher = crate::app::router::rules::geodata::GeoSiteMatcher::new(
            code.clone(),
            "dns-nameserver-policy".to_owned(),
            Some(geodata),
        )?;
        prepared.insert(code.clone(), matcher);
    }
    handle.set(prepared).map_err(|_| {
        Error::InvalidConfig(
            "GeoSite DNS policy data was initialized more than once".to_owned(),
        )
    })?;
    Ok(())
}

pub(super) async fn create_components(
    cwd: PathBuf,
    config: InternalConfig,
    activate_network: bool,
) -> Result<RuntimeComponents> {
    create_components_with_cache_store(cwd, config, activate_network, None).await
}

pub(super) async fn create_components_with_cache_store(
    cwd: PathBuf,
    config: InternalConfig,
    activate_network: bool,
    inherited_cache_store: Option<profile::ThreadSafeCacheFile>,
) -> Result<RuntimeComponents> {
    #[cfg(target_os = "macos")]
    validate_protected_candidate_geo_data(&cwd, &config, activate_network)?;
    let ipv6_allowed = !config.tun.enable || config.tun.gateway_v6.is_some();
    #[cfg(feature = "tun")]
    let network_config = RuntimeNetworkConfig {
        tun_enabled: config.tun.enable,
        tun_so_mark: config.tun.so_mark,
        interface: config.general.interface.clone(),
    };
    #[cfg(feature = "tun")]
    if activate_network && network_config.uses_global_state() {
        if config.tun.enable {
            debug!("tun enabled, initializing default outbound interface");
        } else if config.general.interface.is_some() {
            debug!(
                "general interface configured, initializing default outbound \
                 interface"
            );
        }
        init_net_config(
            config.tun.enable,
            config.tun.so_mark,
            config.general.interface.as_ref(),
        )
        .await?;
        install_default_socket_protector();
    }
    #[cfg(not(feature = "tun"))]
    let _ = activate_network;

    let cancellation_token = tokio_util::sync::CancellationToken::new();
    let network_path_source = crate::proxy::utils::NetworkPathSource::default();

    debug!("initializing cache store");
    let store_fake_ip = config.dns.store_fake_ip;
    let fake_ip_settings = FakeIpRuntimeSettings::from_dns(&config.dns);
    let cache_store = match inherited_cache_store {
        Some(cache_store) => {
            cache_store.for_reload_candidate(config.profile.store_selected)
        }
        None => profile::ThreadSafeCacheFile::new_with_fake_ip_persistence(
            cwd.join("cache.db").as_path().to_str().unwrap(),
            config.profile.store_selected,
            store_fake_ip,
        ),
    };

    let system_resolver = Arc::new(
        SystemResolver::new_with_ipv6(config.general.ipv6, config.dns.dns_ipv6)
            .map_err(|x| Error::DNSError(x.to_string()))?,
    );

    debug!("initializing bootstrap outbounds");
    let outbound_context = crate::app::outbound::manager::OutboundContext {
        cwd: cwd.to_string_lossy().into_owned(),
        #[cfg(feature = "plugin")]
        plugins: crate::proxy::plugin::load(&config.plugins, &cwd).await?,
    };
    let plain_outbounds = OutboundManager::load_plain_with_context(
        config
            .proxies
            .into_values()
            .filter_map(|x| match x {
                OutboundProxy::ProxyServer(s) => Some(s),
                _ => None,
            })
            .collect(),
        &outbound_context,
    );

    // Create a shared outbound registry seeded with plain outbounds.
    // After OutboundManager is initialized it will be extended with all
    // handlers (plain + proxy groups + provider proxies), so DNS clients
    // and the HTTP client can use any of them for bootstrap traffic.
    let outbound_registry: crate::proxy::utils::OutboundHandlerRegistry =
        Arc::new(tokio::sync::RwLock::new(
            plain_outbounds
                .iter()
                .map(|x| (x.name().to_string(), x.clone()))
                .collect(),
        ));

    let control_plane_dns_resolver = build_auxiliary_dns_resolver(
        config
            .dns
            .proxy_server_nameserver
            .clone()
            .unwrap_or_else(|| config.dns.nameserver.clone()),
        config.dns.default_nameserver.clone(),
        config.general.ipv6,
        config.general.routing_mask,
        cache_store.clone(),
        outbound_registry.clone(),
        AuxiliaryDnsNetworkContext {
            system_resolver: system_resolver.clone(),
            network_path_source: network_path_source.clone(),
        },
    )
    .await?;
    let client = new_http_client(
        control_plane_dns_resolver.clone(),
        Some(outbound_registry.clone()),
    )
    .map_err(|x| Error::DNSError(x.to_string()))?;

    debug!("initializing dns resolver");
    // Clone the dns.listen for the DNS Server later before we consume the config
    // TODO: we should separate the DNS resolver and DNS server config here
    let dns_listen = config.dns.listen.clone();
    let dns_enable = config.dns.enable;
    let proxy_resolve_local = config
        .experimental
        .as_ref()
        .is_some_and(|exp| exp.proxy_resolve_local);
    let probe_policy = app::api::ProbePolicy::new(
        &config.dns,
        config.general.routing_mask,
        proxy_resolve_local,
        config.diagnostic_targets.clone(),
    );
    // Apply the same privacy contract to new nodes from proxy providers.
    let protect_provider_dns = config.tun.enable
        && dns_enable
        && config.dns.enhance_mode == crate::config::def::DNSMode::FakeIp;
    let staged_protected_dns =
        cfg!(target_os = "macos") && !activate_network && protect_provider_dns;
    let managed_dns_proxy_bridge = cfg!(target_os = "macos")
        && config.tun.enable
        && config.tun.dns_hijack
        && dns_enable;

    // Load both MMDBs after OutboundManager so their downloads can use
    // the fully populated outbound registry.
    let country_mmdb_file = config.general.mmdb;
    let country_mmdb_download_url = config.general.mmdb_download_url;

    // Create a shared pending handle that the DNS resolver's GeoIPFilter holds.
    // It starts empty and is populated once the MMDB is loaded below.
    let pending_country_mmdb: Option<dns::PendingMmdb> = country_mmdb_file
        .as_ref()
        .map(|_| Arc::new(OnceLock::new()));

    let rule_dispatch = if config.dns.respect_rules {
        Some(dns::RuleDispatch::new())
    } else {
        None
    };

    // DNS is built before GeoSite is loaded. Keep the matcher readiness
    // handle shared so policy lookup cannot fall through to public DNS.
    let geosite_policy_matchers = config.dns.geosite_policy_matchers.clone();
    let rule_set_policy_registry = config.dns.rule_set_policy_registry.clone();
    let rule_set_policy_names: Vec<String> = if dns_enable {
        config
            .dns
            .nameserver_policy
            .keys()
            .filter_map(|key| key.strip_prefix("rule-set:").map(str::to_owned))
            .collect()
    } else {
        Vec::new()
    };
    let geosite_policy_codes: Vec<String> = if dns_enable {
        config
            .dns
            .nameserver_policy
            .keys()
            .filter_map(|key| key.strip_prefix("geosite:").map(str::to_owned))
            .collect()
    } else {
        Vec::new()
    };

    // GeoSite downloads that depend on named egress must wait for the full
    // outbound registry, including dialer chains and provider-backed groups.
    let geosite_url = config
        .general
        .geosite_download_url
        .as_deref()
        .unwrap_or(DEFAULT_GEOSITE_DOWNLOAD_URL);
    let geosite_cached = config.general.geosite.as_ref().is_some_and(|file| {
        cwd.join(file).is_file() && !geosite_url.contains("force=true")
    });
    let download_needs_outbounds = geosite_url.contains("_clash_outbound=")
        || config
            .dns
            .proxy_server_nameserver
            .as_ref()
            .unwrap_or(&config.dns.nameserver)
            .iter()
            .chain(&config.dns.default_nameserver)
            .any(|server| server.proxy.is_some());
    let bootstrap_geosite = !geosite_policy_codes.is_empty()
        && (geosite_cached || !download_needs_outbounds);

    let dns_resolver = dns::resolver::new_with_network_path_source(
        config.dns,
        Some(cache_store.clone()),
        pending_country_mmdb.clone(),
        outbound_registry.clone(),
        rule_dispatch.clone(),
        Some(network_path_source.clone()),
    )
    .await?;

    // The coordinator's later pause happens after create_components returns:
    // provider constructors and file health checks can already dispatch
    // requests during construction. Protect newly built candidate DNS owners
    // before any other component can use them. The coordinator publishes
    // them only after all replacement listeners are ready.
    if staged_protected_dns {
        control_plane_dns_resolver.pause_publication();
        dns_resolver.pause_publication();
    }

    // An uncached HTTP subscription can be the first ordinary DNS query.
    // Publish policy inputs before constructing any such proxy provider.
    let mut rule_providers = config.rule_providers;
    let dns_rule_sets =
        Router::prepare_dns_rule_sets(&mut rule_providers, &rule_set_policy_names)
            .await?;
    if !dns_rule_sets.is_empty() {
        rule_set_policy_registry
            .set(dns_rule_sets.clone())
            .map_err(|_| {
                Error::InvalidConfig(
                    "DNS rule-set registry was initialized twice".to_owned(),
                )
            })?;
    }
    let load_geosite = async || -> Result<Option<GeoDataLookup>> {
        debug!("initializing geosite");
        let geodata = if let Some(file) = &config.general.geosite {
            Some(Arc::new(
                geodata::GeoData::new(
                    cwd.join(file),
                    geosite_url.to_owned(),
                    client.clone(),
                )
                .await?,
            ) as GeoDataLookup)
        } else {
            debug!("geosite not set, skipping");
            None
        };
        install_dns_geosite_policy(
            &geosite_policy_codes,
            geodata.as_ref(),
            &geosite_policy_matchers,
        )?;
        Ok(geodata)
    };
    let mut early_geodata = if bootstrap_geosite {
        Some(load_geosite().await?)
    } else {
        None
    };

    // A named GeoSite download may depend on a group that is independent
    // of the uncached subscriptions. Register their handles first so those
    // subscriptions can wait for GeoSite without blocking group creation.
    let wait_for_geosite = !staged_protected_dns
        && !geosite_policy_codes.is_empty()
        && !bootstrap_geosite
        && config.proxy_providers.values().any(|provider| {
            matches!(
                provider,
                crate::config::internal::proxy::OutboundProxyProviderDef::Http(_)
            )
        });
    debug!("initializing outbound manager");
    let mut smart_names = Vec::new();
    let mut outbound_manager = OutboundManager::new_with_network_path_source(
        plain_outbounds,
        config
            .proxy_groups
            .into_values()
            .filter_map(|x| match x {
                OutboundProxy::ProxyGroup(g) => {
                    if let OutboundGroupProtocol::Smart(smart) = &g {
                        smart_names.push(smart.name.clone());
                    }
                    Some(g)
                }
                _ => None,
            })
            .collect(),
        config.proxy_providers,
        config.proxy_names,
        dns_resolver.clone(),
        cache_store.clone(),
        outbound_context,
        config.general.routing_mask,
        outbound_registry.clone(),
        network_path_source.clone(),
        protect_provider_dns,
        staged_protected_dns || wait_for_geosite,
    )
    .await?;
    if wait_for_geosite {
        outbound_manager
            .initialize_providers_for_geosite(false)
            .await?;
        early_geodata = Some(load_geosite().await?);
        outbound_manager
            .initialize_providers_for_geosite(true)
            .await?;
    }
    let outbound_manager = Arc::new(outbound_manager);

    if let Some(rd) = &rule_dispatch
        && rd
            .outbound_manager
            .set(Arc::downgrade(&outbound_manager))
            .is_err()
    {
        warn!(
            "RuleDispatch outbound_manager OnceLock was already set — this is \
             unexpected and indicates a double-initialization bug"
        );
    }

    debug!("initializing mmdb");
    let country_mmdb = if let Some(ref mmdb_file) = country_mmdb_file {
        let mmdb = Arc::new(
            mmdb::Mmdb::new(
                cwd.join(mmdb_file),
                country_mmdb_download_url
                    .unwrap_or(DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL.to_string()),
                client.clone(),
            )
            .await?,
        ) as MmdbLookup;
        // Populate the shared handle so the DNS resolver's GeoIPFilter can use
        // it. Any inflight DNS fallback-IP filtering that ran before this point
        // will have been permissive (MMDB absent = pass-through), which is the
        // safe default during startup.
        if let Some(pending) = &pending_country_mmdb
            && pending.set(mmdb.clone()).is_err()
        {
            warn!(
                "country MMDB OnceLock was already set — this is unexpected and \
                 indicates a double-initialization bug"
            );
        }
        Some(mmdb)
    } else {
        debug!("country mmdb not set, skipping");
        None
    };

    let geodata = match early_geodata {
        Some(geodata) => geodata,
        None => load_geosite().await?,
    };

    debug!("initializing country asn mmdb");
    let asn_mmdb = if let Some(asn_mmdb_name) = config.general.asn_mmdb {
        Some(Arc::new(
            mmdb::Mmdb::new(
                cwd.join(&asn_mmdb_name),
                config
                    .general
                    .asn_mmdb_download_url
                    .unwrap_or(DEFAULT_ASN_MMDB_DOWNLOAD_URL.to_string()),
                client.clone(),
            )
            .await?,
        ) as MmdbLookup)
    } else {
        debug!("ASN mmdb not found and not configured for download, skipping");
        None
    };

    debug!("initializing router");
    let router = Arc::new(
        Router::new_with_provider_initialization_and_dns_rule_sets(
            config.rules,
            rule_providers,
            dns_resolver.clone(),
            RouterProviderInitOptions {
                country_mmdb,
                asn_mmdb,
                geodata,
                cwd: cwd.to_string_lossy().to_string(),
                defer_http_providers: staged_protected_dns,
            },
            dns_rule_sets,
        )
        .await?,
    );

    if let Some(rd) = &rule_dispatch
        && rd.router.set(Arc::downgrade(&router)).is_err()
    {
        warn!(
            "RuleDispatch router OnceLock was already set — this is unexpected and \
             indicates a double-initialization bug"
        );
    }

    // Once DNS RuleSet registry and rule dispatch are published, other
    // providers may start background fetches without a startup-only DNS race.
    router.start_other_rule_provider_initialization(&rule_set_policy_names);

    let tcp_buffer_size = config
        .experimental
        .as_ref()
        .and_then(|exp| exp.tcp_buffer_size);
    app::dispatcher::set_closed_flows_cap(
        config
            .experimental
            .as_ref()
            .and_then(|exp| exp.closed_flows_cap),
    );
    let statistics_manager = StatisticsManager::new();

    debug!("initializing dispatcher");
    let dispatcher = Dispatcher::new_with_process_mode(
        outbound_manager,
        router,
        dns_resolver.clone(),
        config.general.mode,
        config.general.find_process_mode,
        statistics_manager.clone(),
        tcp_buffer_size,
        proxy_resolve_local,
    );
    #[cfg(feature = "mcp")]
    let dispatcher = {
        let mut dispatcher = dispatcher;
        dispatcher.capture_dials = config.general.controller.mcp;
        dispatcher
    };
    let dispatcher = Arc::new(dispatcher);

    debug!("initializing authenticator");
    let authenticator = Arc::new(auth::PlainAuthenticator::new(config.users));

    debug!("initializing inbound manager");
    let inbound_manager = Arc::new(
        InboundManager::new(
            dispatcher.clone(),
            authenticator,
            config.listeners,
            Some(cancellation_token.child_token()),
        )
        .await,
    );
    // if !config.inbound_providers.is_empty() {
    // debug!("loading inbound providers");
    // inbound_manager
    // .load_inbound_providers(
    // cwd.to_string_lossy().to_string(),
    // config.inbound_providers,
    // dns_resolver.clone(),
    // )
    // .await;
    // }

    #[cfg(feature = "tun")]
    debug!("initializing tun runner");
    #[cfg(feature = "tun")]
    let tun_runner = Arc::new(tun::TunRunner::new(
        config.tun,
        dispatcher.clone(),
        dns_resolver.clone(),
        Some(cancellation_token.child_token()),
    )?);

    debug!("initializing dns listener");
    let dns_listener = Arc::new(dns::DnsRunner::new_with_dns_proxy_bridge(
        dns_enable,
        dns_listen.clone(),
        dns_resolver.clone(),
        &cwd,
        Some(cancellation_token.child_token()),
        managed_dns_proxy_bridge,
    ));

    info!("all components initialized");
    let smart = crate::proxy::group::smart::learning::Memory::new(
        &outbound_registry,
        &smart_names,
        &cwd,
        config.profile.store_smart_stats,
    )
    .await;
    Ok(RuntimeComponents {
        smart,
        cache_store,
        store_fake_ip,
        fake_ip_settings,
        dns_resolver,
        control_plane_dns_resolver,
        dispatcher,
        statistics_manager,
        inbound_manager,
        #[cfg(feature = "tun")]
        tun_runner,
        dns_listener,
        dns_listen,
        probe_policy,
        dns_enabled: dns_enable,
        ipv6_allowed,
        #[cfg(feature = "tun")]
        network_config,
    })
}

struct AuxiliaryDnsNetworkContext {
    system_resolver: Arc<SystemResolver>,
    network_path_source: crate::proxy::utils::NetworkPathSource,
}

async fn build_auxiliary_dns_resolver(
    nameserver: Vec<dns::config::NameServer>,
    default_nameserver: Vec<dns::config::NameServer>,
    ipv6: bool,
    fw_mark: Option<u32>,
    cache_store: profile::ThreadSafeCacheFile,
    outbounds: crate::proxy::utils::OutboundHandlerRegistry,
    network_context: AuxiliaryDnsNetworkContext,
) -> Result<ThreadSafeDNSResolver> {
    let effective_nameserver = if nameserver.is_empty() {
        default_nameserver.clone()
    } else {
        nameserver
    };

    if effective_nameserver.is_empty() {
        return Ok(network_context.system_resolver);
    }

    let cfg = dns::Config {
        enable: true,
        global_ipv6: ipv6,
        dns_ipv6: ipv6,
        ipv6,
        nameserver: effective_nameserver,
        proxy_server_nameserver: None,
        proxy_server_nameserver_policy: Vec::new(),
        direct_nameserver: None,
        direct_nameserver_follow_policy: false,
        fallback: Vec::new(),
        fallback_filter: Default::default(),
        listen: DNSListenAddr::default(),
        enhance_mode: def::DNSMode::Normal,
        default_nameserver,
        fake_ip_range: "198.18.0.1/16"
            .parse()
            .expect("static fake-ip-range must parse"),
        fake_ip_range6: None,
        tun_reserved_ips: Vec::new(),
        fake_ip_filter: Vec::new(),
        fake_ip_ttl: 1,
        fake_ip_filter_mode: def::FakeIpFilterMode::Blacklist,
        service_discovery_mode: def::DnsServiceDiscoveryMode::Legacy,
        store_fake_ip: false,
        store_smart_stats: false,
        hosts: None,
        nameserver_policy: indexmap::IndexMap::new(),
        rule_set_policy_registry: Arc::new(OnceLock::new()),
        geosite_policy_matchers: Arc::new(OnceLock::new()),
        edns_client_subnet: None,
        fw_mark,
        respect_rules: false,
        compiled_policy: Default::default(),
    };

    dns::resolver::new_with_network_path_source(
        cfg,
        Some(cache_store),
        None,
        outbounds,
        None,
        Some(network_context.network_path_source),
    )
    .await
}

#[cfg(test)]
mod geosite_dns_policy_tests {
    use super::*;
    use crate::common::geodata::{
        MockGeoDataLookupTrait,
        geodata_proto::{Domain, GeoSite, domain},
    };

    #[test]
    fn validation_rejects_missing_or_invalid_geosite_without_publishing() {
        let handle = Arc::new(OnceLock::new());
        let absent =
            install_dns_geosite_policy(&["private".to_owned()], None, &handle)
                .expect_err("enabled GeoSite policy without data must fail startup");
        assert!(
            absent
                .to_string()
                .contains("requires configured GeoSite data")
        );
        assert!(handle.get().is_none());

        let mut mock = MockGeoDataLookupTrait::new();
        mock.expect_get().returning(|country| {
            (country == "private").then(|| GeoSite {
                country_code: "private".to_owned(),
                domain: vec![Domain {
                    r#type: domain::Type::Full as i32,
                    value: "proxy.example.com".to_owned(),
                    attribute: vec![],
                }],
            })
        });
        let loader: GeoDataLookup = Arc::new(mock);
        let invalid = install_dns_geosite_policy(
            &["private".to_owned(), "unknown".to_owned()],
            Some(&loader),
            &handle,
        )
        .expect_err(
            "a missing second GeoSite category must reject the entire install",
        );
        assert!(invalid.to_string().contains("unknown not found"));
        assert!(
            handle.get().is_none(),
            "failed preflight must not publish partial data"
        );
        install_dns_geosite_policy(&["private".to_owned()], Some(&loader), &handle)
            .expect("valid GeoSite matcher should publish data");
        assert!(handle.get().is_some());
        assert!(
            install_dns_geosite_policy(&[], None, &Arc::new(OnceLock::new()))
                .is_ok()
        );
    }

    #[test]
    fn malformed_geosite_regex_fails_before_registration() {
        let mut mock = MockGeoDataLookupTrait::new();
        mock.expect_get().returning(|code| {
            (code == "invalid").then(|| GeoSite {
                country_code: "invalid".to_owned(),
                domain: vec![Domain {
                    r#type: domain::Type::Regex as i32,
                    value: "[unclosed".to_owned(),
                    attribute: vec![],
                }],
            })
        });
        let loader: GeoDataLookup = Arc::new(mock);
        let handle = Arc::new(OnceLock::new());
        let error = install_dns_geosite_policy(
            &["invalid".to_owned()],
            Some(&loader),
            &handle,
        )
        .expect_err("invalid GeoSite regex must fail closed at startup");
        assert!(error.to_string().contains("invalid geosite regex"));
        assert!(handle.get().is_none());
    }
}
