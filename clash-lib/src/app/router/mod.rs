mod compiled;
mod execution;
#[cfg(test)]
mod rule_interface_tests;
pub(crate) mod rules;
pub(crate) mod udp;

use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

pub(crate) use compiled::RulePlanSummary;
pub use rules::RuleMatcher;
use tracing::{error, info};

use crate::{
    Session,
    app::{
        dns::ThreadSafeDNSResolver,
        remote_content_manager::providers::{
            ProviderVehicleType, file_vehicle, http_vehicle,
            rule_provider::{
                RuleProviderImpl, RuleSetBehavior, ThreadSafeRuleProvider,
            },
        },
        router::rules::{
            composite::CompositeRule, domain::Domain, domain_keyword::DomainKeyword,
            domain_regex::DomainRegex, domain_suffix::DomainSuffix, final_::Final,
            ipcidr::IpCidr, network::NetworkRule, port::PortRule,
            process::ProcessRule, ruleset::RuleSet,
        },
    },
    common::{geodata::GeoDataLookup, mmdb::MmdbLookup},
    config::internal::{config::RuleProviderDef, rule::RuleType},
};

/// Keep optional routing constraints attached to the matched rule without
/// changing every concrete matcher or the composite rule implementation.
struct InterfaceRule {
    inner: Box<dyn RuleMatcher>,
    interface: String,
}

impl std::fmt::Display for InterfaceRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{},interface={}", self.inner, self.interface)
    }
}

impl RuleMatcher for InterfaceRule {
    fn target(&self) -> &str {
        self.inner.target()
    }

    fn payload(&self) -> String {
        self.inner.payload()
    }

    fn apply(&self, sess: &Session) -> bool {
        self.inner.apply(sess)
    }

    fn type_name(&self) -> &str {
        self.inner.type_name()
    }

    fn should_resolve_ip(&self) -> bool {
        self.inner.should_resolve_ip()
    }

    fn should_resolve_ip_for_session(&self, sess: &Session) -> bool {
        self.inner.should_resolve_ip_for_session(sess)
    }

    fn evaluate_for_route(
        &self,
        sess: &Session,
        allow_ip_resolution: bool,
    ) -> Option<bool> {
        self.inner.evaluate_for_route(sess, allow_ip_resolution)
    }

    fn evaluate_for_route_with_process(
        &self,
        sess: &mut Session,
        allow_ip_resolution: bool,
        find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        self.inner.evaluate_for_route_with_process(
            sess,
            allow_ip_resolution,
            find_process,
        )
    }

    fn interface(&self) -> Option<&str> {
        Some(&self.interface)
    }
}

pub struct Router {
    #[cfg(feature = "mcp")]
    pub(crate) rule_revision: u64,
    execution: execution::RuleExecution,
    udp_prefix: udp::StaticPrefix,
    rule_providers: HashMap<String, ThreadSafeRuleProvider>,
    deferred_rule_providers: Vec<ThreadSafeRuleProvider>,
}

pub type ThreadSafeRouter = Arc<Router>;

/// A runtime publishes this pair with its Dispatcher. A flow keeps the
/// original rule indices, explanation and outbound registry together across
/// reload. Group membership within that registry remains live.
pub(crate) struct RoutingSnapshot {
    pub(crate) router: ThreadSafeRouter,
    pub(crate) outbound_manager:
        crate::app::outbound::manager::ThreadSafeOutboundManager,
}

pub(crate) struct RouterProviderInitOptions {
    pub(crate) country_mmdb: Option<MmdbLookup>,
    pub(crate) asn_mmdb: Option<MmdbLookup>,
    pub(crate) geodata: Option<GeoDataLookup>,
    pub(crate) cwd: String,
    pub(crate) defer_http_providers: bool,
}

/// A rule's interface is a hard egress constraint. Failure must never silently
/// fall back to a system/default interface, even during DNS rule dispatch.
pub async fn apply_rule_interface(
    sess: &mut Session,
    rule: Option<&dyn RuleMatcher>,
) -> Result<(), crate::Error> {
    let Some(interface) = rule.and_then(RuleMatcher::interface) else {
        return Ok(());
    };

    #[cfg(feature = "tun")]
    {
        let requested = crate::app::net::Interface::Name(interface.to_owned());
        let iface =
            crate::app::net::resolve_outbound_interface(Some(&requested)).await?;
        sess.iface = Some(iface.ok_or_else(|| {
            crate::Error::InvalidConfig(format!(
                "rule-selected interface `{interface}` is unavailable"
            ))
        })?);
        Ok(())
    }

    #[cfg(not(feature = "tun"))]
    {
        let _ = sess;
        Err(crate::Error::InvalidConfig(format!(
            "rule-selected interface `{interface}` requires the `tun` feature"
        )))
    }
}

#[derive(serde::Serialize)]
pub struct RuleSnapshot {
    #[serde(rename = "type")]
    pub type_name: String,
    pub proxy: String,
    pub payload: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

#[cfg(feature = "mcp")]
pub(crate) enum RoutePreview<'a> {
    Matched(usize, &'a dyn RuleMatcher),
    Incomplete(usize, &'static str),
    Implicit,
}

impl Router {
    pub async fn new(
        rules: Vec<RuleType>,
        rule_providers: HashMap<String, RuleProviderDef>,
        dns_resolver: ThreadSafeDNSResolver,
        country_mmdb: Option<MmdbLookup>,
        asn_mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        cwd: String,
    ) -> Result<Self, crate::Error> {
        Self::new_with_provider_initialization(
            rules,
            rule_providers,
            dns_resolver,
            RouterProviderInitOptions {
                country_mmdb,
                asn_mmdb,
                geodata,
                cwd,
                defer_http_providers: false,
            },
        )
        .await
    }

    pub(crate) async fn new_with_provider_initialization(
        rules: Vec<RuleType>,
        rule_providers: HashMap<String, RuleProviderDef>,
        dns_resolver: ThreadSafeDNSResolver,
        options: RouterProviderInitOptions,
    ) -> Result<Self, crate::Error> {
        Self::new_with_provider_initialization_and_dns_rule_sets(
            rules,
            rule_providers,
            dns_resolver,
            options,
            HashMap::new(),
        )
        .await
    }

    /// Construct only the inline domain providers needed during DNS bootstrap.
    /// Keep the configured spelling on the provider for routing, and index the
    /// DNS registry by the normalized selector. Both use the same instance.
    pub(crate) async fn prepare_dns_rule_sets(
        rule_providers: &mut HashMap<String, RuleProviderDef>,
        required_dns_rule_sets: &[String],
    ) -> Result<HashMap<String, ThreadSafeRuleProvider>, crate::Error> {
        let mut prepared = HashMap::new();
        for requested in required_dns_rule_sets {
            let mut matches = rule_providers
                .keys()
                .filter(|name| name.eq_ignore_ascii_case(requested));
            let Some(name) = matches.next().cloned() else {
                return Err(crate::Error::InvalidConfig(
                    "DNS nameserver-policy references a missing RuleSet provider"
                        .to_owned(),
                ));
            };
            if matches.next().is_some() {
                return Err(crate::Error::InvalidConfig(
                    "DNS nameserver-policy RuleSet provider name is ambiguous"
                        .to_owned(),
                ));
            }
            let inline = match rule_providers.remove(&name) {
                Some(RuleProviderDef::Inline(inline))
                    if inline.behavior == RuleSetBehavior::Domain =>
                {
                    inline
                }
                _ => {
                    return Err(crate::Error::InvalidConfig(
                        "DNS nameserver-policy RuleSet requires an inline domain provider"
                            .to_owned(),
                    ));
                }
            };
            let provider: ThreadSafeRuleProvider = Arc::new(RuleProviderImpl::new(
                name.clone(),
                inline.behavior,
                Default::default(),
                None,
                None,
                None,
                None,
                Some(inline.inline_rules),
            ));
            provider.initialize().await.map_err(|_| {
                crate::Error::InvalidConfig(format!(
                    "DNS nameserver-policy RuleSet provider {name} failed initialization"
                ))
            })?;
            prepared.insert(requested.clone(), provider);
        }
        Ok(prepared)
    }

    pub(crate) async fn new_with_provider_initialization_and_dns_rule_sets(
        rules: Vec<RuleType>,
        rule_providers: HashMap<String, RuleProviderDef>,
        dns_resolver: ThreadSafeDNSResolver,
        options: RouterProviderInitOptions,
        prepared_dns_rule_sets: HashMap<String, ThreadSafeRuleProvider>,
    ) -> Result<Self, crate::Error> {
        let RouterProviderInitOptions {
            country_mmdb,
            asn_mmdb,
            geodata,
            cwd,
            defer_http_providers,
        } = options;
        let mut rule_provider_registry = HashMap::new();
        let deferred_rule_providers = Self::load_rule_providers(
            rule_providers,
            &mut rule_provider_registry,
            dns_resolver.clone(),
            country_mmdb.clone(),
            geodata.clone(),
            cwd,
            defer_http_providers,
            prepared_dns_rule_sets,
        )
        .await?;

        #[cfg(feature = "mcp")]
        let rule_revision = RuleType::revision(&rules);
        let udp_prefix = udp::StaticPrefix::compile(&rules);
        let compiled = compiled::CompiledRuleSet::compile(&rules);
        let rules = rules
            .into_iter()
            .map(|r| {
                map_rule_type(
                    r,
                    country_mmdb.clone(),
                    geodata.clone(),
                    Some(&rule_provider_registry),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            #[cfg(feature = "mcp")]
            rule_revision,
            udp_prefix,
            execution: execution::RuleExecution::from_compiled(
                rules,
                compiled,
                dns_resolver,
                country_mmdb,
                asn_mmdb,
            ),
            rule_providers: rule_provider_registry,
            deferred_rule_providers,
        })
    }

    /// Build a router with inline domain providers ready for DNS policy use.
    /// Other rule providers retain their normal asynchronous initialization.
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_dns_rule_sets(
        rules: Vec<RuleType>,
        mut rule_providers: HashMap<String, RuleProviderDef>,
        dns_resolver: ThreadSafeDNSResolver,
        country_mmdb: Option<MmdbLookup>,
        asn_mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        cwd: String,
        required_dns_rule_sets: &[String],
    ) -> Result<Self, crate::Error> {
        let prepared =
            Self::prepare_dns_rule_sets(&mut rule_providers, required_dns_rule_sets)
                .await?;
        Self::new_with_provider_initialization_and_dns_rule_sets(
            rules,
            rule_providers,
            dns_resolver,
            RouterProviderInitOptions {
                country_mmdb,
                asn_mmdb,
                geodata,
                cwd,
                defer_http_providers: false,
            },
            prepared,
        )
        .await
    }

    pub(crate) fn activate_deferred_providers_after_commit(&self) {
        for provider in &self.deferred_rule_providers {
            let provider = provider.clone();
            tokio::spawn(async move {
                if provider.activate_after_commit().await.is_err() {
                    error!(
                        provider = provider.name(),
                        "deferred rule provider initialization failed after bounded retries; provider remains registered (details withheld)"
                    );
                }
            });
        }
    }

    pub(crate) fn start_other_rule_provider_initialization(
        &self,
        required_dns_rule_sets: &[String],
    ) {
        if required_dns_rule_sets.is_empty() {
            return;
        }
        let mut excluded = required_dns_rule_sets.to_vec();
        excluded.extend(
            self.deferred_rule_providers
                .iter()
                .map(|provider| provider.name().to_owned()),
        );
        Self::spawn_background_rule_provider_initializers(
            &self.rule_providers,
            &excluded,
        );
    }

    fn spawn_background_rule_provider_initializers(
        providers: &HashMap<String, ThreadSafeRuleProvider>,
        excluded_names: &[String],
    ) {
        for (name, provider) in providers.iter() {
            if excluded_names
                .iter()
                .any(|excluded| excluded.eq_ignore_ascii_case(name))
            {
                continue;
            }
            let provider = provider.clone();
            tokio::spawn(async move {
                info!("initializing rule provider {}", provider.name());
                match provider.initialize().await {
                    Ok(()) => info!("rule provider {} initialized", provider.name()),
                    Err(err) => error!(
                        "failed to initialize rule provider {}: {}",
                        provider.name(),
                        err
                    ),
                }
            });
        }
    }

    pub fn get_rule_providers(&self) -> &HashMap<String, ThreadSafeRuleProvider> {
        &self.rule_providers
    }

    pub(crate) fn rule_plan_summary(&self) -> RulePlanSummary {
        self.execution.compiled.summary
    }

    #[cfg(feature = "mcp")]
    pub(crate) fn preview_route(&self, session: &mut Session) -> RoutePreview<'_> {
        self.execution.preview(session)
    }

    #[cfg(feature = "mcp")]
    pub(crate) fn rule_types(&self) -> impl ExactSizeIterator<Item = &str> {
        self.execution.rule_types()
    }

    pub fn get_all_rules(&self) -> Vec<RuleSnapshot> {
        self.execution.snapshots()
    }

    pub async fn match_route(
        &self,
        sess: &mut Session,
    ) -> (&str, Option<&Box<dyn RuleMatcher>>) {
        self.execution.match_route(sess).await
    }

    pub(crate) async fn match_route_with_process(
        &self,
        sess: &mut Session,
        find_process: &mut (dyn FnMut(&mut Session) + Send),
    ) -> (&str, Option<&Box<dyn RuleMatcher>>) {
        self.execution
            .match_route_with_process(sess, find_process)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn load_rule_providers(
        rule_providers: HashMap<String, RuleProviderDef>,
        rule_provider_registry: &mut HashMap<String, ThreadSafeRuleProvider>,
        resolver: ThreadSafeDNSResolver,
        mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        cwd: String,
        defer_http_providers: bool,
        prepared_dns_rule_sets: HashMap<String, ThreadSafeRuleProvider>,
    ) -> Result<Vec<ThreadSafeRuleProvider>, crate::Error> {
        for (name, provider) in rule_providers.into_iter() {
            match provider {
                RuleProviderDef::Http(http) => {
                    let vehicle = http_vehicle::Vehicle::new(
                        http.url.parse::<hyper::Uri>().map_err(|err| {
                            crate::Error::InvalidConfig(format!(
                                "invalid rule provider URL {}: {err}",
                                http.url
                            ))
                        })?,
                        http.path,
                        Some(cwd.clone()),
                        resolver.clone(),
                    );
                    let provider = RuleProviderImpl::new(
                        name.clone(),
                        http.behavior,
                        http.format.unwrap_or_default(),
                        Some(Duration::from_secs(http.interval)),
                        Some(Arc::new(vehicle)),
                        mmdb.clone(),
                        geodata.clone(),
                        http.inline_rules,
                    );
                    rule_provider_registry.insert(name, Arc::new(provider));
                }
                RuleProviderDef::File(file) => {
                    let path = PathBuf::from(cwd.clone()).join(&file.path);
                    let path = path.to_str().ok_or_else(|| {
                        crate::Error::InvalidConfig(format!(
                            "rule provider path is not valid UTF-8: {}",
                            path.display()
                        ))
                    })?;
                    let vehicle = file_vehicle::Vehicle::new(path);
                    let provider = RuleProviderImpl::new(
                        name.clone(),
                        file.behavior,
                        file.format.unwrap_or_default(),
                        Some(Duration::from_secs(file.interval.unwrap_or_default())),
                        Some(Arc::new(vehicle)),
                        mmdb.clone(),
                        geodata.clone(),
                        file.inline_rules,
                    );
                    rule_provider_registry.insert(name, Arc::new(provider));
                }
                RuleProviderDef::Inline(inline) => {
                    let provider = RuleProviderImpl::new(
                        name.clone(),
                        inline.behavior,
                        Default::default(),
                        None,
                        None,
                        mmdb.clone(),
                        geodata.clone(),
                        Some(inline.inline_rules),
                    );
                    rule_provider_registry.insert(name, Arc::new(provider));
                }
            }
        }

        let mut deferred = Vec::new();
        for provider in rule_provider_registry.values() {
            if defer_http_providers
                && provider.vehicle_type() == ProviderVehicleType::Http
            {
                provider
                    .prepare_candidate_from_cache()
                    .await
                    .map_err(|error| {
                        crate::Error::Operation(format!(
                            "failed to prepare cached HTTP rule provider {}: {error}",
                            provider.name()
                        ))
                    })?;
                deferred.push(provider.clone());
            }
        }

        if prepared_dns_rule_sets.is_empty() {
            let deferred_names = deferred
                .iter()
                .map(|provider: &ThreadSafeRuleProvider| provider.name().to_owned())
                .collect::<Vec<_>>();
            Self::spawn_background_rule_provider_initializers(
                rule_provider_registry,
                &deferred_names,
            );
        } else {
            for provider in prepared_dns_rule_sets.into_values() {
                rule_provider_registry.insert(provider.name().to_owned(), provider);
            }
        }

        Ok(deferred)
    }
}

pub fn map_rule_type(
    rule_type: RuleType,
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
    rule_provider_registry: Option<&HashMap<String, ThreadSafeRuleProvider>>,
) -> Result<Box<dyn RuleMatcher>, crate::Error> {
    match rule_type {
        RuleType::WithInterface { rule, interface } => {
            let inner = map_rule_type(*rule, mmdb, geodata, rule_provider_registry)?;
            Ok(Box::new(InterfaceRule { inner, interface }))
        }
        RuleType::Domain { domain, target } => {
            Ok(Box::new(Domain { domain, target }) as Box<dyn RuleMatcher>)
        }
        RuleType::DomainSuffix {
            domain_suffix,
            target,
        } => Ok(Box::new(DomainSuffix {
            suffix: domain_suffix,
            target,
        })),
        RuleType::DomainKeyword {
            domain_keyword,
            target,
        } => Ok(Box::new(DomainKeyword {
            keyword: domain_keyword,
            target,
        })),
        RuleType::DomainRegex { regex, target } => {
            Ok(Box::new(DomainRegex { regex, target }))
        }
        RuleType::GeoIP {
            target,
            country_code,
            no_resolve,
        } => Ok(Box::new(rules::geoip::GeoIP {
            target,
            country_code,
            no_resolve,
            mmdb: mmdb.clone(),
        })),
        RuleType::GeoSite {
            target,
            country_code,
        } => Ok(Box::new(rules::geodata::GeoSiteMatcher::new(
            country_code,
            target,
            geodata.as_ref(),
        )?)),
        RuleType::IpCidr {
            ipnet,
            target,
            no_resolve,
            ..
        } => Ok(Box::new(IpCidr {
            ipnet,
            target,
            match_source: false,
            no_resolve,
        })),
        RuleType::SrcCidr { ipnet, target } => Ok(Box::new(IpCidr {
            ipnet,
            target,
            match_source: true,
            no_resolve: true,
        })),
        RuleType::SrcPort { port, target } => Ok(Box::new(PortRule {
            port,
            target,
            source: true,
        })),
        RuleType::DstPort { port, target } => Ok(Box::new(PortRule {
            port,
            target,
            source: false,
        })),
        RuleType::ProcessName {
            process_name,
            target,
        } => Ok(Box::new(ProcessRule {
            value: process_name,
            target,
            name_only: true,
        })),
        RuleType::ProcessPath {
            process_path,
            target,
        } => Ok(Box::new(ProcessRule {
            value: process_path,
            target,
            name_only: false,
        })),
        RuleType::Network { network, target } => {
            Ok(Box::new(NetworkRule { network, target }))
        }
        RuleType::RuleSet {
            rule_set,
            target,
            no_resolve,
        } => match rule_provider_registry {
            Some(rule_provider_registry) => Ok(Box::new(RuleSet::new(
                rule_set.clone(),
                target,
                rule_provider_registry
                    .get(&rule_set)
                    .ok_or_else(|| {
                        crate::Error::InvalidConfig(format!(
                            "rule provider {} not found",
                            rule_set
                        ))
                    })?
                    .clone(),
                no_resolve,
            ))),
            None => Err(crate::Error::InvalidConfig(
                "rule-set cannot be nested inside another rule-set".to_owned(),
            )),
        },

        RuleType::Composite {
            operator,
            expression,
            target,
        } => Ok(Box::new(CompositeRule::new(
            &operator,
            &expression,
            &target,
            mmdb,
            geodata,
            rule_provider_registry,
        )?)),
        RuleType::Match { target } => Ok(Box::new(Final { target })),
    }
}
