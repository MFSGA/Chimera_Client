use std::{
    collections::HashMap,
    fmt::Display,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use erased_serde::Serialize as ESerialize;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tracing::{debug, trace};

use super::ip_set::IpRangeSet;
use crate::{
    Error,
    app::{
        remote_content_manager::providers::{
            Provider, ProviderType, ProviderVehicleType, ThreadSafeProviderVehicle,
            fetcher::{CacheCommitAccepted, CacheCommitRollback, Fetcher},
            initialize_provider_with_retry,
        },
        router::{RuleMatcher, map_rule_type},
    },
    common::{
        errors::map_io_error, geodata::GeoDataLookup, mmdb::MmdbLookup,
        succinct_set, trie,
    },
    config::internal::rule::RuleType,
    session::Session,
};

#[derive(Serialize, Deserialize, Debug, Clone)]
struct ProviderScheme {
    pub payload: Vec<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetFormat {
    #[default]
    Yaml,
    Text,
    Mrs,
}

impl Display for RuleSetFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleSetFormat::Yaml => write!(f, "yaml"),
            RuleSetFormat::Text => write!(f, "text"),
            RuleSetFormat::Mrs => write!(f, "mrs"),
        }
    }
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetBehavior {
    /// Rule contents will be built into a DomainSet
    Domain,
    /// Rule contents will be built into a compact IP interval set
    Ipcidr,
    /// Classical line based rules
    Classical,
}

impl Display for RuleSetBehavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleSetBehavior::Domain => write!(f, "Domain"),
            RuleSetBehavior::Ipcidr => write!(f, "IPCIDR"),
            RuleSetBehavior::Classical => write!(f, "Classical"),
        }
    }
}

pub enum RuleContent {
    // the left will converted into a right
    Domain(succinct_set::DomainSet),
    Ipcidr(Box<IpRangeSet>),
    Classical(Vec<Box<dyn RuleMatcher>>),
}

impl RuleContent {
    fn evaluate_for_session(
        &self,
        sess: &Session,
        allow_ip_resolution: bool,
    ) -> Option<bool> {
        match self {
            Self::Domain(set) => Some(set.has(&sess.destination.host())),
            Self::Ipcidr(ranges) => {
                let ip = sess.resolved_ip.or(sess.destination.ip());
                if allow_ip_resolution
                    && sess.destination.is_domain()
                    && ip.is_none()
                {
                    None
                } else {
                    Some(ip.is_some_and(|ip| ranges.contains(ip)))
                }
            }
            Self::Classical(rules) => {
                for rule in rules.iter() {
                    match rule.evaluate_for_route(sess, allow_ip_resolution) {
                        Some(true) => return Some(true),
                        Some(false) => {}
                        None => return None,
                    }
                }
                Some(false)
            }
        }
    }

    fn evaluate_for_session_with_process(
        &self,
        sess: &mut Session,
        allow_ip_resolution: bool,
        find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        match self {
            Self::Domain(_) | Self::Ipcidr(_) => {
                self.evaluate_for_session(sess, allow_ip_resolution)
            }
            Self::Classical(rules) => {
                for rule in rules {
                    match rule.evaluate_for_route_with_process(
                        sess,
                        allow_ip_resolution,
                        find_process,
                    ) {
                        Some(true) => return Some(true),
                        Some(false) => {}
                        None => return None,
                    }
                }
                Some(false)
            }
        }
    }
}

struct Inner {
    content: Arc<RuleContent>,
}

async fn publish_content(
    inner: &tokio::sync::RwLock<Inner>,
    routing_snapshot: &ArcSwap<RuleContent>,
    content: RuleContent,
) {
    let content = Arc::new(content);
    let mut inner = inner.write().await;
    inner.content = Arc::clone(&content);
    let previous = routing_snapshot.swap(content);
    drop(inner);
    drop(previous);
}

#[async_trait]
pub trait RuleProvider: Provider {
    fn search(&self, sess: &Session) -> bool;

    fn evaluate_for_session_with_process(
        &self,
        sess: &mut Session,
        allow_ip_resolution: bool,
        _find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        self.evaluate_for_session(sess, allow_ip_resolution)
    }

    fn should_resolve_ip(&self) -> bool {
        self.behavior() != RuleSetBehavior::Domain
    }

    fn should_resolve_ip_for_session(&self, sess: &Session) -> bool {
        self.should_resolve_ip()
            && sess.destination.is_domain()
            && sess.resolved_ip.is_none()
    }

    /// Evaluate a route and return `None` when an IP lookup is needed first.
    /// Providers with refreshable contents should override this method to
    /// evaluate demand and matching against one published snapshot.
    fn evaluate_for_session(
        &self,
        sess: &Session,
        allow_ip_resolution: bool,
    ) -> Option<bool> {
        if allow_ip_resolution && self.should_resolve_ip_for_session(sess) {
            None
        } else {
            Some(self.search(sess))
        }
    }

    /// DNS privacy requires a tri-state match: matched, unmatched, or unsafe
    /// (not initialized / wrong provider behavior). Do not reuse `search()`:
    /// its boolean result cannot represent an unsafe DNS state, and it reads
    /// the last published route snapshot during refresh.
    async fn match_dns_domain(&self, _domain: &str) -> anyhow::Result<bool> {
        Err(Error::InvalidConfig(
            "DNS rule-set provider does not support safe domain matching".to_owned(),
        )
        .into())
    }
    fn behavior(&self) -> RuleSetBehavior;
    fn format(&self) -> RuleSetFormat;
    /// Returns up to `limit` rules as strings. Only Classical providers return
    /// non-empty results; Domain/IPCIDR data structures don't support
    /// enumeration.
    async fn list_rules(&self, limit: usize) -> Vec<String> {
        let _ = limit;
        vec![]
    }
}

pub type ThreadSafeRuleProvider = Arc<dyn RuleProvider + Send + Sync>;

type RuleUpdater = Box<
    dyn Fn(RuleContent) -> BoxFuture<'static, anyhow::Result<()>>
        + Send
        + Sync
        + 'static,
>;
type RuleParser =
    Box<dyn Fn(&[u8]) -> anyhow::Result<RuleContent> + Send + Sync + 'static>;

pub struct RuleProviderImpl {
    name: String,
    fetcher: Option<Fetcher<RuleUpdater, RuleParser>>,
    inner: Arc<tokio::sync::RwLock<Inner>>,
    routing_snapshot: Arc<ArcSwap<RuleContent>>,
    behavior: RuleSetBehavior,
    format: RuleSetFormat,
    inline_rules: Option<Vec<String>>,
    initialized: AtomicBool,

    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
}

impl RuleProviderImpl {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        behavior: RuleSetBehavior,
        format: RuleSetFormat,
        // InlineRuleProvider doesn't have an interval and vehicle
        interval: Option<Duration>,
        vehicle: Option<ThreadSafeProviderVehicle>,
        mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        inline_rules: Option<Vec<String>>,
    ) -> Self {
        let initial_content = Arc::new(match behavior {
            RuleSetBehavior::Domain => {
                RuleContent::Domain(succinct_set::DomainSet::default())
            }
            RuleSetBehavior::Ipcidr => RuleContent::Ipcidr(Box::default()),
            RuleSetBehavior::Classical => RuleContent::Classical(vec![]),
        });
        let inner = Arc::new(tokio::sync::RwLock::new(Inner {
            content: Arc::clone(&initial_content),
        }));
        let routing_snapshot = Arc::new(ArcSwap::from(initial_content));

        let n_parser = name.clone(); // Clone name specifically for the parser closure
        let current_behavior = behavior;
        let current_format = format;
        let inline_rules_clone = inline_rules.clone();
        let mmdb_clone = mmdb.clone();
        let geodata_clone = geodata.clone();
        let parser: RuleParser =
            Box::new(move |input: &[u8]| -> anyhow::Result<RuleContent> {
                match current_format {
                    RuleSetFormat::Yaml => {
                        let scheme: ProviderScheme = serde_yaml::from_slice(input)
                            .map_err(|x| {
                            Error::InvalidConfig(format!(
                                "rule provider parse error (yaml) {n_parser}: {x}"
                            ))
                        })?;

                        // Fn: we need to clone the values anyway to avoid moving
                        // `inline_rules` from the "Environment"
                        let mut payload =
                            inline_rules_clone.clone().unwrap_or_default();
                        payload.extend(scheme.payload);

                        // For Yaml, we still need to convert Vec<String> to
                        // RuleContent
                        make_rules(
                            current_behavior,
                            payload,
                            mmdb_clone.clone(),
                            geodata_clone.clone(),
                        )
                        .map_err(anyhow::Error::new)
                    }
                    RuleSetFormat::Text => {
                        let text = std::str::from_utf8(input).map_err(|e| {
                            Error::InvalidConfig(format!(
                                "invalid utf-8 in text rule provider {n_parser}: \
                                 {e}"
                            ))
                        })?;

                        let mut payload: Vec<String> = text
                            .lines()
                            .map(str::trim)
                            .filter(|line| {
                                !line.is_empty()
                                    && !line.starts_with('#')
                                    && !line.starts_with("//")
                            })
                            .map(String::from)
                            .collect();

                        if let Some(inline) = inline_rules_clone.clone() {
                            payload.extend(inline);
                        }

                        // For Text, we also convert Vec<String> to RuleContent
                        make_rules(
                            current_behavior,
                            payload,
                            mmdb_clone.clone(),
                            geodata_clone.clone(),
                        )
                        .map_err(anyhow::Error::new)
                    }
                    RuleSetFormat::Mrs => {
                        if matches!(current_behavior, RuleSetBehavior::Classical) {
                            return Err(anyhow::Error::new(Error::InvalidConfig(
                                format!(
                                    "MRS format is not supported for classical \
                                     behavior in rule provider {n_parser}"
                                ),
                            )));
                        }
                        // Parse MRS format using the updated function signature.
                        // It directly returns the required RuleContent.
                        super::mrs::rules_mrs_parse(input, current_behavior)
                    }
                }
            });

        let fetcher = if let Some(interval) = interval
            && let Some(vehicle) = vehicle
        {
            // The fetcher serializes updates through the commit hooks. Keep
            // parsed rules private until the final rename succeeds, or until
            // an existing cache is validated for an unpublished runtime.
            let pending = Arc::new(tokio::sync::Mutex::new(None));
            let staged = pending.clone();
            let updater: RuleUpdater = Box::new(move |input| {
                let staged = staged.clone();
                Box::pin(async move {
                    *staged.lock().await = Some(input);
                    Ok(())
                })
            });
            let rejected = pending.clone();
            let rollback: CacheCommitRollback = Arc::new(move || {
                let rejected = rejected.clone();
                Box::pin(async move {
                    rejected.lock().await.take();
                    Ok(())
                })
            });
            let published = inner.clone();
            let snapshot = routing_snapshot.clone();
            let provider_name = name.clone();
            let publish: CacheCommitAccepted = Arc::new(move || {
                let pending = pending.clone();
                let inner = published.clone();
                let snapshot = snapshot.clone();
                let name = provider_name.clone();
                Box::pin(async move {
                    let content = pending.lock().await.take();
                    if let Some(content) = content {
                        publish_content(&inner, &snapshot, content).await;
                        trace!("updated rules for provider: {}", name);
                    }
                })
            });
            Some(
                Fetcher::new(name.clone(), interval, vehicle, parser, Some(updater))
                    .with_cache_commit_hooks(rollback, publish.clone(), publish),
            )
        } else {
            None
        };

        Self {
            name,
            fetcher,
            inner,
            routing_snapshot,
            behavior,
            format,
            inline_rules,
            initialized: AtomicBool::new(false),

            mmdb,
            geodata,
        }
    }
}

#[async_trait]
impl RuleProvider for RuleProviderImpl {
    async fn match_dns_domain(&self, domain: &str) -> anyhow::Result<bool> {
        if self.behavior != RuleSetBehavior::Domain {
            return Err(Error::InvalidConfig(
                "DNS rule-set requires a domain-behavior provider".to_owned(),
            )
            .into());
        }
        if !self.initialized.load(Ordering::Acquire) {
            return Err(Error::DNSError(
                "DNS rule-set provider is not initialized; refusing public fallback"
                    .to_owned(),
            )
            .into());
        }
        // DNS policy matching waits for a refresh to finish so it evaluates
        // the current content rather than the prior routing snapshot.
        let inner = tokio::time::timeout(
            Duration::from_secs(5),
            self.inner.read(),
        )
        .await
        .map_err(|_| {
            Error::DNSError(
                "DNS rule-set refresh read lock timed out; refusing public fallback".to_owned(),
            )
        })?;
        let RuleContent::Domain(domains) = inner.content.as_ref() else {
            return Err(Error::DNSError(
                "DNS rule-set provider has invalid domain content".to_owned(),
            )
            .into());
        };
        Ok(domains.has(domain))
    }

    fn search(&self, sess: &Session) -> bool {
        let content = self.routing_snapshot.load();

        match &**content {
            RuleContent::Domain(set) => set.has(&sess.destination.host()),
            RuleContent::Ipcidr(ranges) => sess
                .resolved_ip
                .or(sess.destination.ip())
                .is_some_and(|ip| ranges.contains(ip)),
            RuleContent::Classical(rules) => {
                for rule in rules.iter() {
                    if rule.apply(sess) {
                        return true;
                    }
                }
                false
            }
        }
    }

    fn evaluate_for_session(
        &self,
        sess: &Session,
        allow_ip_resolution: bool,
    ) -> Option<bool> {
        let content = self.routing_snapshot.load();
        content.evaluate_for_session(sess, allow_ip_resolution)
    }

    fn evaluate_for_session_with_process(
        &self,
        sess: &mut Session,
        allow_ip_resolution: bool,
        find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        let content = self.routing_snapshot.load();
        content.evaluate_for_session_with_process(
            sess,
            allow_ip_resolution,
            find_process,
        )
    }

    fn should_resolve_ip(&self) -> bool {
        match &**self.routing_snapshot.load() {
            RuleContent::Domain(_) => false,
            RuleContent::Ipcidr(_) => true,
            RuleContent::Classical(rules) => {
                rules.iter().any(|rule| rule.should_resolve_ip())
            }
        }
    }

    fn should_resolve_ip_for_session(&self, sess: &Session) -> bool {
        if !sess.destination.is_domain() || sess.resolved_ip.is_some() {
            return false;
        }
        match &**self.routing_snapshot.load() {
            RuleContent::Domain(_) => false,
            RuleContent::Ipcidr(_) => true,
            RuleContent::Classical(rules) => {
                for rule in rules.iter() {
                    if rule.should_resolve_ip_for_session(sess) {
                        return true;
                    }
                    if rule.apply(sess) {
                        return false;
                    }
                }
                false
            }
        }
    }

    fn behavior(&self) -> RuleSetBehavior {
        self.behavior
    }

    fn format(&self) -> RuleSetFormat {
        self.format
    }

    async fn list_rules(&self, limit: usize) -> Vec<String> {
        let inner = self.inner.read().await;
        match inner.content.as_ref() {
            RuleContent::Classical(rules) => rules
                .iter()
                .take(limit)
                .map(|r| format!("{},{}", r.type_name(), r.payload()))
                .collect(),
            _ => vec![],
        }
    }
}

#[async_trait]
impl Provider for RuleProviderImpl {
    fn name(&self) -> &str {
        &self.name
    }

    fn vehicle_type(&self) -> ProviderVehicleType {
        if let Some(fetcher) = &self.fetcher {
            fetcher.vehicle_type()
        } else {
            ProviderVehicleType::Inline
        }
    }

    fn typ(&self) -> ProviderType {
        ProviderType::Rule
    }

    async fn initialize(&self) -> std::io::Result<()> {
        debug!("initializing rule provider {}", self.name());

        if let Some(fetcher) = &self.fetcher {
            trace!("initializing rule provider {} with fetcher", self.name());
            fetcher.initial().await.map_err(map_io_error)?;
            fetcher.start_polling().await;
        } else {
            trace!("initializing inline rule provider {}", self.name());
            let rules = make_rules(
                self.behavior,
                self.inline_rules.clone().unwrap_or_default(),
                self.mmdb.clone(),
                self.geodata.clone(),
            );

            match rules {
                Ok(content) => {
                    publish_content(
                        self.inner.as_ref(),
                        self.routing_snapshot.as_ref(),
                        content,
                    )
                    .await;
                }
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "failed to initialize inline rule provider {}: {}",
                            self.name(),
                            e
                        ),
                    ));
                }
            }
        }
        self.initialized.store(true, Ordering::Release);
        Ok(())
    }

    async fn prepare_candidate_from_cache(&self) -> std::io::Result<bool> {
        let Some(fetcher) = &self.fetcher else {
            return Ok(false);
        };
        fetcher
            .prepare_candidate_from_cache()
            .await
            .map_err(map_io_error)
    }

    async fn activate_after_commit(&self) -> std::io::Result<()> {
        let result = initialize_provider_with_retry(self).await;
        if result.is_err()
            && let Some(fetcher) = &self.fetcher
        {
            // The provider remains registered after bounded bootstrap
            // retries; a configured refresh interval may retry again.
            fetcher.start_polling().await;
        }
        result
    }

    async fn update(&self) -> std::io::Result<()> {
        if let Some(fetcher) = &self.fetcher {
            let same = fetcher.update().await.map_err(map_io_error)?;
            debug!("rule provider {} updated. same? {}", self.name(), same);
        } else {
            trace!("no fetcher for rule provider {}", self.name());
        }

        Ok(())
    }

    async fn as_map(&self) -> HashMap<String, Box<dyn ESerialize + Send>> {
        let mut m: HashMap<String, Box<dyn ESerialize + Send>> = HashMap::new();

        m.insert("name".to_owned(), Box::new(self.name().to_string()));
        m.insert("type".to_owned(), Box::new(self.typ().to_string()));
        m.insert(
            "vehicleType".to_owned(),
            Box::new(self.vehicle_type().to_string()),
        );

        if let Some(fetcher) = &self.fetcher {
            m.insert("updatedAt".to_owned(), Box::new(fetcher.updated_at().await));
        }

        m.insert("behavior".to_owned(), Box::new(self.behavior().to_string()));
        m.insert("format".to_owned(), Box::new(self.format().to_string()));

        m
    }
}

// --- make_rules is needed for Yaml and Text formats ---
fn make_rules(
    behavior: RuleSetBehavior,
    rules: Vec<String>, // Input is Vec<String> for Yaml/Text
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
) -> Result<RuleContent, Error> {
    match behavior {
        RuleSetBehavior::Domain => {
            let s = make_domain_rules(rules)?;
            Ok(RuleContent::Domain(s.into()))
        }
        RuleSetBehavior::Ipcidr => {
            Ok(RuleContent::Ipcidr(Box::new(make_ip_cidr_rules(rules)?)))
        }
        RuleSetBehavior::Classical => Ok(RuleContent::Classical(
            make_classical_rules(rules, mmdb, geodata)?,
        )),
    }
}

fn make_domain_rules(rules: Vec<String>) -> Result<trie::StringTrie<bool>, Error> {
    let mut trie = trie::StringTrie::new();
    for rule in rules {
        // DomainSet::has receives DNS wire names in lowercase ASCII. Store
        // selectors in the same form so uppercase and U-label payloads cannot
        // be accepted as rules that silently never match.
        let normalized =
            crate::app::dns::config::normalize_dns_domain_pattern(&rule)
                .ok_or_else(|| {
                    Error::InvalidConfig(
                        "rule provider contains an invalid domain selector"
                            .to_owned(),
                    )
                })?;
        trie.insert(&normalized, Arc::new(true));
    }
    Ok(trie)
}

fn make_ip_cidr_rules(rules: Vec<String>) -> Result<IpRangeSet, Error> {
    Ok(IpRangeSet::from_nets(
        rules.into_iter().filter_map(|rule| rule.parse().ok()),
    ))
}

#[cfg(test)]
#[test]
#[ignore = "manual release benchmark"]
fn bench_route036_provider() {
    use std::{hint::black_box, time::Instant};
    for stride in [1u32, 2] {
        let rules = (0..16384)
            .map(|i| {
                format!(
                    "{}/24",
                    std::net::Ipv4Addr::from(0x0a000000 + i * 256 * stride)
                )
            })
            .collect();
        let start = Instant::now();
        let set = make_ip_cidr_rules(rules).unwrap();
        eprintln!(
            "BENCH provider-build-{stride} {}",
            start.elapsed().as_nanos()
        );
        let start = Instant::now();
        for i in 0..200000u32 {
            let ip = std::net::Ipv4Addr::from(
                0x0a000000 + (i.wrapping_mul(7919) % 8388608),
            );
            black_box(set.contains(black_box(ip.into())));
        }
        eprintln!(
            "BENCH provider-{stride} {}",
            start.elapsed().as_secs_f64() * 1e9 / 200000.0
        );
    }
}

fn make_classical_rules(
    rules: Vec<String>,
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
) -> Result<Vec<Box<dyn RuleMatcher>>, Error> {
    let mut rv = vec![];
    for rule in rules {
        let parts = rule.split(',').map(str::trim).collect::<Vec<&str>>();

        // the rule inside RULE-SET is slightly different from the rule in
        // config the target is always empty as it's held in the
        // RULE-SET container let's parse it manually
        let rule_type = match parts.as_slice() {
            [proto, payload] => RuleType::new(proto, payload, "", None),
            [proto, payload, params @ ..] => {
                RuleType::new(proto, payload, "", Some(params.to_vec()))
            }
            _ => Err(Error::InvalidConfig(format!("invalid rule line: {rule}"))),
        }?;

        // Classical provider entries contain match conditions, not egress
        // decisions. A nested interface constraint cannot be propagated to
        // the surrounding RULE-SET and must not be silently discarded.
        if matches!(rule_type, RuleType::WithInterface { .. }) {
            return Err(Error::InvalidConfig(
                "interface= is not supported inside classical rule providers; put it on the outer RULE-SET rule"
                    .to_owned(),
            ));
        }

        let rule_matcher =
            map_rule_type(rule_type, mmdb.clone(), geodata.clone(), None)?;
        rv.push(rule_matcher);
    }
    Ok(rv)
}

#[cfg(test)]
mod tests {
    use crate::{
        app::remote_content_manager::providers::{
            MockProviderVehicle, Provider, ProviderVehicleType,
            rule_provider::{
                RuleProviderImpl, RuleSetBehavior, RuleSetFormat,
                provider::RuleProvider,
            },
        },
        common::{geodata::MockGeoDataLookupTrait, mmdb::MockMmdbLookupTrait},
        session::{Session, SocksAddr},
    };
    use std::{path::Path, sync::Arc, time::Duration};
    use tokio_test::assert_ok;

    async fn assert_failed_cache_rename_keeps_rules(initial: bool) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.txt");
        let saved = dir.path().join("previous.txt");
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(path.to_string_lossy().into_owned());
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        vehicle
            .expect_read()
            .times(2)
            .returning(|| Ok(b"next.example".to_vec()));
        let provider = RuleProviderImpl::new(
            "domain".to_owned(),
            RuleSetBehavior::Domain,
            RuleSetFormat::Text,
            Some(Duration::ZERO),
            Some(Arc::new(vehicle)),
            None,
            None,
            None,
        );
        let session = |domain: &str| Session {
            destination: SocksAddr::Domain(domain.to_owned(), 443),
            ..Default::default()
        };
        if !initial {
            std::fs::write(&path, "old.example").unwrap();
            provider.initialize().await.unwrap();
            assert!(provider.search(&session("old.example")));
        }
        let refresh = || {
            if initial {
                provider.initialize()
            } else {
                provider.update()
            }
        };

        // The mock read is immediately ready. On this current-thread runtime,
        // the commit worker cannot run until we yield after staging.
        let mut attempt = refresh();
        assert!(futures::poll!(&mut attempt).is_pending());
        if !initial {
            std::fs::rename(&path, &saved).unwrap();
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            if initial { 1 } else { 2 }
        );
        std::fs::create_dir(&path).unwrap();
        assert!(attempt.await.is_err(), "final cache rename must fail");
        assert!(!provider.search(&session("next.example")));
        assert_eq!(provider.search(&session("old.example")), !initial);
        if !initial {
            assert!(provider.match_dns_domain("old.example").await.unwrap());
            assert!(!provider.match_dns_domain("next.example").await.unwrap());
        }

        std::fs::remove_dir(&path).unwrap();
        if !initial {
            std::fs::rename(&saved, &path).unwrap();
        }
        refresh().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"next.example");
        assert!(provider.search(&session("next.example")));
        assert!(!provider.search(&session("old.example")));
        assert!(provider.match_dns_domain("next.example").await.unwrap());
    }

    #[tokio::test]
    async fn failed_initial_cache_rename_keeps_rules_unpublished() {
        assert_failed_cache_rename_keeps_rules(true).await;
    }

    #[tokio::test]
    async fn failed_refresh_cache_rename_keeps_rules_and_allows_retry() {
        assert_failed_cache_rename_keeps_rules(false).await;
    }

    #[test]
    fn classical_provider_rejects_unenforceable_interface_constraint() {
        let result = super::make_classical_rules(
            vec!["DOMAIN-SUFFIX,example.com,interface=en0".to_string()],
            None,
            None,
        );
        let error = match result {
            Err(err) => err,
            Ok(_) => panic!("provider interface constraint was silently ignored"),
        };
        assert!(error.to_string().contains("interface="));
    }

    #[tokio::test]
    async fn route_search_uses_last_published_rules_during_refresh_lock() {
        let provider = RuleProviderImpl::new(
            "route-domain".to_owned(),
            RuleSetBehavior::Domain,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec!["+.google.com".to_owned()]),
        );
        provider
            .initialize()
            .await
            .expect("inline provider initialization");

        let session = Session {
            destination: SocksAddr::Domain("www.google.com".to_owned(), 443),
            ..Default::default()
        };
        assert!(provider.search(&session));
        assert_eq!(provider.evaluate_for_session(&session, true), Some(true));

        let refresh_guard = provider.inner.write().await;
        assert!(
            provider.search(&session),
            "route matching must keep using the last published rules while refresh is writing",
        );
        assert_eq!(
            provider.evaluate_for_session(&session, true),
            Some(true),
            "route evaluation must use the published snapshot without waiting for the refresh lock",
        );
        drop(refresh_guard);

        let refreshed_content = super::make_rules(
            RuleSetBehavior::Domain,
            vec!["+.private.example".to_owned()],
            None,
            None,
        )
        .expect("refreshed domain rules");
        super::publish_content(
            provider.inner.as_ref(),
            provider.routing_snapshot.as_ref(),
            refreshed_content,
        )
        .await;
        assert!(!provider.search(&session));
        assert_eq!(provider.evaluate_for_session(&session, true), Some(false));
        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("app.private.example".to_owned(), 443),
            ..Default::default()
        }));
    }

    #[tokio::test]
    async fn process_lookup_tracks_classical_rule_refreshes_and_short_circuits() {
        let provider = RuleProviderImpl::new(
            "classical".to_owned(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec![
                "DOMAIN,example.com".to_owned(),
                "PROCESS-NAME,browser".to_owned(),
            ]),
        );
        provider.initialize().await.unwrap();

        let mut session = Session {
            destination: SocksAddr::Domain("example.com".to_owned(), 443),
            ..Default::default()
        };
        let lookups = std::sync::atomic::AtomicUsize::new(0);
        let mut find_process = |sess: &mut Session| {
            lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            sess.process_name = Some("browser".to_owned());
        };
        assert_eq!(
            provider.evaluate_for_session_with_process(
                &mut session,
                false,
                &mut find_process,
            ),
            Some(true)
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 0);

        let process_rules = super::make_rules(
            RuleSetBehavior::Classical,
            vec!["PROCESS-NAME,browser".to_owned()],
            None,
            None,
        )
        .unwrap();
        super::publish_content(
            provider.inner.as_ref(),
            provider.routing_snapshot.as_ref(),
            process_rules,
        )
        .await;
        session.process_name = None;
        assert_eq!(
            provider.evaluate_for_session_with_process(
                &mut session,
                false,
                &mut find_process,
            ),
            Some(true)
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 1);

        let domain_rules = super::make_rules(
            RuleSetBehavior::Classical,
            vec!["DOMAIN,example.com".to_owned()],
            None,
            None,
        )
        .unwrap();
        super::publish_content(
            provider.inner.as_ref(),
            provider.routing_snapshot.as_ref(),
            domain_rules,
        )
        .await;
        session.process_name = None;
        assert_eq!(
            provider.evaluate_for_session_with_process(
                &mut session,
                false,
                &mut find_process,
            ),
            Some(true)
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dns_domain_match_rejects_uninitialized_and_waits_for_refresh_lock() {
        let provider = RuleProviderImpl::new(
            "private-domain".to_owned(),
            RuleSetBehavior::Domain,
            RuleSetFormat::Yaml,
            None,
            None,
            None,
            None,
            Some(vec!["+.private.example".to_owned()]),
        );
        let error = provider
            .match_dns_domain("app.private.example")
            .await
            .expect_err("uninitialized provider must never be treated as no match");
        assert!(error.to_string().contains("not initialized"));

        provider
            .initialize()
            .await
            .expect("inline provider initialization");
        assert!(
            provider
                .match_dns_domain("app.private.example")
                .await
                .unwrap()
        );
        assert!(
            !provider
                .match_dns_domain("unrelated.example")
                .await
                .unwrap()
        );

        // Simulate a provider refresh holding the writer lock. DNS waits for
        // the update; the route-specific test above verifies that routing can
        // continue using its prior snapshot during this interval.
        let guard = provider.inner.write().await;
        let read = provider.match_dns_domain("app.private.example");
        tokio::pin!(read);
        assert!(
            tokio::time::timeout(Duration::from_millis(15), &mut read)
                .await
                .is_err(),
            "DNS matcher must wait for provider refresh, not report no-match"
        );
        drop(guard);
        assert!(read.await.unwrap());
    }

    #[tokio::test]
    async fn dns_domain_match_normalizes_case_and_idna_domain_rules() {
        let provider = RuleProviderImpl::new(
            "private-domain".to_owned(),
            RuleSetBehavior::Domain,
            RuleSetFormat::Yaml,
            None,
            None,
            None,
            None,
            Some(vec![
                "PRIVATE.EXAMPLE".to_owned(),
                "bücher.example".to_owned(),
            ]),
        );
        provider
            .initialize()
            .await
            .expect("valid inline domain rules should initialize");

        assert!(
            provider.match_dns_domain("private.example").await.unwrap(),
            "ASCII case variants must match the same DNS name"
        );
        assert!(
            provider
                .match_dns_domain("xn--bcher-kva.example")
                .await
                .unwrap(),
            "Unicode rules must match their canonical IDNA wire name"
        );
    }

    #[tokio::test]
    async fn test_inline_provider() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();

        let provider = RuleProviderImpl::new(
            "test".to_string(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Text,
            None,
            None,
            Some(Arc::new(mock_mmdb)),
            Some(Arc::new(mock_geodata)),
            Some(vec!["DOMAIN-SUFFIX, google.com".to_owned()]),
        );

        assert_ok!(provider.initialize().await);

        let sess = Session {
            destination: SocksAddr::Domain("test.google.com".to_owned(), 443),
            ..Default::default()
        };
        assert!(provider.search(&sess));
    }

    #[tokio::test]
    async fn ipcidr_provider_matches_resolved_ip_without_zero_address_fallback() {
        let provider = RuleProviderImpl::new(
            "ipcidr".to_string(),
            RuleSetBehavior::Ipcidr,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec!["0.0.0.0/32".to_string(), "192.0.2.0/24".to_string()]),
        );
        provider.initialize().await.unwrap();

        let unresolved = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            ..Default::default()
        };
        assert!(!provider.search(&unresolved));
        assert!(provider.should_resolve_ip_for_session(&unresolved));

        let resolved = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            resolved_ip: Some("192.0.2.53".parse().unwrap()),
            ..Default::default()
        };
        assert!(provider.search(&resolved));

        let zero = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            resolved_ip: Some("0.0.0.0".parse().unwrap()),
            ..Default::default()
        };
        assert!(provider.search(&zero));
    }

    #[tokio::test]
    async fn classical_provider_ip_demand_is_lazy_and_honors_no_resolve() {
        let provider = RuleProviderImpl::new(
            "classical".to_string(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec![
                "DOMAIN,known.example".to_string(),
                "IP-CIDR,192.0.2.0/24".to_string(),
            ]),
        );
        provider.initialize().await.unwrap();
        assert!(provider.should_resolve_ip());

        let known_domain = Session {
            destination: SocksAddr::Domain("known.example".to_string(), 443),
            ..Default::default()
        };
        assert!(!provider.should_resolve_ip_for_session(&known_domain));
        assert_eq!(
            provider.evaluate_for_session(&known_domain, true),
            Some(true)
        );

        let other_domain = Session {
            destination: SocksAddr::Domain("other.example".to_string(), 443),
            ..Default::default()
        };
        assert!(provider.should_resolve_ip_for_session(&other_domain));
        assert_eq!(provider.evaluate_for_session(&other_domain, true), None);

        let resolved_other = Session {
            destination: SocksAddr::Domain("other.example".to_string(), 443),
            resolved_ip: Some("192.0.2.53".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            provider.evaluate_for_session(&resolved_other, true),
            Some(true)
        );

        let no_resolve_provider = RuleProviderImpl::new(
            "no-resolve".to_string(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec!["IP-CIDR,192.0.2.0/24,no-resolve".to_string()]),
        );
        no_resolve_provider.initialize().await.unwrap();
        assert!(!no_resolve_provider.should_resolve_ip());
        assert!(!no_resolve_provider.should_resolve_ip_for_session(&other_domain));
    }

    #[tokio::test]
    async fn route_evaluation_detects_ip_demand_after_provider_refresh() {
        let provider = RuleProviderImpl::new(
            "classical".to_string(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec!["DOMAIN,known.example".to_string()]),
        );
        provider.initialize().await.unwrap();

        let known_domain = Session {
            destination: SocksAddr::Domain("known.example".to_string(), 443),
            ..Default::default()
        };
        assert!(!provider.should_resolve_ip_for_session(&known_domain));

        let refreshed_content = super::make_rules(
            RuleSetBehavior::Classical,
            vec!["IP-CIDR,192.0.2.0/24".to_string()],
            None,
            None,
        )
        .expect("refreshed classical rules");
        super::publish_content(
            provider.inner.as_ref(),
            provider.routing_snapshot.as_ref(),
            refreshed_content,
        )
        .await;

        assert_eq!(provider.evaluate_for_session(&known_domain, true), None);

        let resolved = Session {
            resolved_ip: Some("192.0.2.8".parse().unwrap()),
            ..known_domain
        };
        assert_eq!(provider.evaluate_for_session(&resolved, true), Some(true));
    }

    #[tokio::test]
    async fn test_file_provider_with_inline_rules() {
        let mock_mmdb = MockMmdbLookupTrait::new();
        let mock_geodata = MockGeoDataLookupTrait::new();
        let mut mock_vehicle = MockProviderVehicle::new();

        let mock_file = std::env::temp_dir().join(format!(
            "{}-{}",
            "mock_provider_vehicle",
            uuid::Uuid::new_v4()
        ));
        if Path::new(mock_file.to_str().unwrap()).exists() {
            std::fs::remove_file(&mock_file).unwrap();
        }
        std::fs::write(&mock_file, "twitter.com").unwrap();

        mock_vehicle
            .expect_path()
            .return_const(mock_file.to_str().unwrap().to_owned());
        mock_vehicle
            .expect_read()
            .returning(|| Ok("twitter.com".into()));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let provider = RuleProviderImpl::new(
            "test".to_string(),
            RuleSetBehavior::Domain,
            RuleSetFormat::Text,
            Some(Duration::from_secs(5)),
            Some(Arc::new(mock_vehicle)),
            Some(Arc::new(mock_mmdb)),
            Some(Arc::new(mock_geodata)),
            Some(vec!["+.google.com".to_owned()]),
        );

        assert_ok!(provider.initialize().await);

        assert!(provider.search(&Session {
            destination: SocksAddr::Domain("test.google.com".to_owned(), 443),
            ..Default::default()
        }));
    }
}
