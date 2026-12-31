//! Runtime rule evaluation, separate from router and provider construction.
//!
//! `RuleExecution` owns the ordered matchers and the metadata services they
//! may request. Keeping this boundary independent lets the matching strategy
//! evolve without coupling it to rule-provider initialization.

use tracing::{info, trace};

use super::{
    RuleMatcher, RuleSnapshot,
    compiled::{CompiledRuleSet, Decision},
};
use crate::{Session, app::dns::ThreadSafeDNSResolver, common::mmdb::MmdbLookup};

const MATCH: &str = "MATCH";

pub(super) struct RuleExecution {
    rules: Box<[Box<dyn RuleMatcher>]>,
    pub(super) compiled: CompiledRuleSet,
    dns_resolver: ThreadSafeDNSResolver,
    // Kept aligned with clash-rs matcher flow.
    country_mmdb: Option<MmdbLookup>,
    asn_mmdb: Option<MmdbLookup>,
}

impl RuleExecution {
    #[cfg(test)]
    fn new(
        rules: Vec<Box<dyn RuleMatcher>>,
        dns_resolver: ThreadSafeDNSResolver,
        country_mmdb: Option<MmdbLookup>,
        asn_mmdb: Option<MmdbLookup>,
    ) -> Self {
        let compiled = CompiledRuleSet::linear(rules.len());
        Self::from_compiled(rules, compiled, dns_resolver, country_mmdb, asn_mmdb)
    }

    pub(super) fn from_compiled(
        rules: Vec<Box<dyn RuleMatcher>>,
        compiled: CompiledRuleSet,
        dns_resolver: ThreadSafeDNSResolver,
        country_mmdb: Option<MmdbLookup>,
        asn_mmdb: Option<MmdbLookup>,
    ) -> Self {
        debug_assert_eq!(rules.len(), compiled.summary.rule_count);
        Self {
            rules: rules.into_boxed_slice(),
            compiled,
            dns_resolver,
            country_mmdb,
            asn_mmdb,
        }
    }

    #[cfg(feature = "mcp")]
    pub(super) fn rule_types(&self) -> impl ExactSizeIterator<Item = &str> {
        self.rules.iter().map(|rule| rule.type_name())
    }

    pub(super) fn snapshots(&self) -> Vec<RuleSnapshot> {
        self.rules
            .iter()
            .map(|rule| RuleSnapshot {
                type_name: rule.type_name().to_string(),
                proxy: rule.target().to_string(),
                payload: rule.payload(),
                interface: rule.interface().map(str::to_owned),
            })
            .collect()
    }

    // Use the dispatcher's compiled ordering but stop at missing evidence.
    // Do not run the live DNS, process lookup or route logging paths.
    #[cfg(feature = "mcp")]
    pub(super) fn preview(&self, sess: &mut Session) -> super::RoutePreview<'_> {
        use super::RoutePreview;
        let geo_ip = self.populate_route_geo(sess);
        let hit = self.compiled.domain_hit(sess);
        let stop = hit.unwrap_or(self.rules.len());
        for slot in &self.compiled.slots {
            let i = slot.rule_index;
            if i >= stop {
                break;
            }
            let mut process = false;
            let matched =
                slot.evaluate(&self.rules, sess, true, geo_ip, &mut |_| {
                    process = true
                });
            if process {
                return RoutePreview::Incomplete(i, "process_required");
            }
            match matched {
                Decision::NeedIp => {
                    return RoutePreview::Incomplete(i, "ip_required");
                }
                Decision::Hit(i) => {
                    return RoutePreview::Matched(i, self.rules[i].as_ref());
                }
                Decision::Miss => {}
            }
        }
        hit.map_or(RoutePreview::Implicit, |i| {
            RoutePreview::Matched(i, self.rules[i].as_ref())
        })
    }

    pub(super) async fn match_route(
        &self,
        sess: &mut Session,
    ) -> (&str, Option<&Box<dyn RuleMatcher>>) {
        let mut no_process_lookup = |_sess: &mut Session| {};
        self.match_route_with_process(sess, &mut no_process_lookup)
            .await
    }

    pub(super) async fn match_route_with_process(
        &self,
        sess: &mut Session,
        find_process: &mut (dyn FnMut(&mut Session) + Send),
    ) -> (&str, Option<&Box<dyn RuleMatcher>>) {
        let index = self.match_index_with_process(sess, find_process).await;
        self.route_at(index, sess).await
    }

    pub(super) async fn match_index_with_process(
        &self,
        sess: &mut Session,
        find_process: &mut (dyn FnMut(&mut Session) + Send),
    ) -> Option<usize> {
        if self.rules.is_empty() {
            return None;
        }
        // As in clash-rs 624b4265 match_entries, enrich once for the
        // initial address or when lazy DNS supplies it. A missing MMDB row
        // must not repeat the lookup for every unrelated predicate.
        let mut geo_ip = self.populate_route_geo(sess);
        let mut ip_resolution_attempted = sess.resolved_ip.is_some();

        // The minimum indexed match proves that only earlier, non-indexed
        // predicates can still win. Evaluate those in order, including lazy
        // DNS and process lookups. A miss skips only trie-owned predicates.
        let hit = self.compiled.domain_hit(sess);
        let stop = hit.unwrap_or(self.rules.len());
        for slot in &self.compiled.slots {
            let index = slot.rule_index;
            if index >= stop {
                break;
            }
            let mut matched = slot.evaluate(
                &self.rules,
                sess,
                !ip_resolution_attempted,
                geo_ip,
                find_process,
            );
            if matches!(matched, Decision::NeedIp) {
                if !ip_resolution_attempted
                    && let Some(domain) = sess.destination.domain()
                {
                    ip_resolution_attempted = true;
                    if let Ok(Some(ip)) =
                        self.dns_resolver.resolve(domain, false).await
                    {
                        sess.resolved_ip = Some(ip);
                        geo_ip = self.populate_route_geo(sess);
                    }
                }
                matched =
                    slot.evaluate(&self.rules, sess, false, geo_ip, find_process);
            }

            if let Decision::Hit(index) = matched {
                return Some(index);
            }
        }
        hit
    }

    // Only reuse a lookup (including a miss) performed for this address
    // in this evaluation. Caller-supplied country metadata has no provenance.
    fn populate_route_geo(&self, sess: &mut Session) -> Option<std::net::IpAddr> {
        let lookup = sess.country.is_none() && self.country_mmdb.is_some();
        self.populate_geo(sess);
        if lookup {
            sess.resolved_ip.or(sess.destination.ip())
        } else {
            None
        }
    }

    pub(super) fn populate_geo(&self, sess: &mut Session) {
        if let Some(ip) = sess.resolved_ip.or(sess.destination.ip()) {
            Self::populate_geo_for_ip(ip, &self.country_mmdb, &self.asn_mmdb, sess);
        }
    }

    pub(super) async fn route_at(
        &self,
        index: Option<usize>,
        sess: &Session,
    ) -> (&str, Option<&Box<dyn RuleMatcher>>) {
        let Some(index) = index else {
            return (MATCH, None);
        };
        let rule = &self.rules[index];
        let process = sess.process_name.as_deref().unwrap_or("<unknown>");
        if let Some(host) = sess.destination.domain()
            && self.dns_resolver.fake_ip_enabled()
        {
            match self.dns_resolver.fake_ip_for_host(host).await {
                Some(fake_ip) => info!(
                    "matched {} process={} fake_ip={} reused=true to target {}[{}]",
                    &sess,
                    process,
                    fake_ip,
                    rule.target(),
                    rule.type_name()
                ),
                None => info!(
                    "matched {} process={} fake_ip=<none> reused=false to target {}[{}]",
                    &sess,
                    process,
                    rule.target(),
                    rule.type_name()
                ),
            }
        } else {
            info!(
                "matched {} process={} to target {}[{}]",
                &sess,
                process,
                rule.target(),
                rule.type_name()
            );
        }
        (rule.target(), Some(rule))
    }

    /// Look up country code and ASN for an IP address.
    fn populate_geo_for_ip(
        ip: std::net::IpAddr,
        country_mmdb: &Option<MmdbLookup>,
        asn_mmdb: &Option<MmdbLookup>,
        sess: &mut Session,
    ) {
        if sess.country.is_some() && sess.asn.is_some() {
            return;
        }

        if sess.country.is_none()
            && let Some(country_mmdb) = country_mmdb
        {
            match country_mmdb.lookup_country(ip) {
                Ok(country) => {
                    trace!("country for {} is {:?}", ip, country.country_code);
                    sess.country = Some(country.country_code);
                }
                Err(e) => {
                    trace!("failed to lookup country for {}: {}", ip, e);
                }
            }
        }

        if sess.asn.is_none()
            && let Some(asn_mmdb) = asn_mmdb
        {
            if let Ok(country) = asn_mmdb.lookup_country(ip) {
                sess.asn = Some(country.country_code);
                return;
            }

            match asn_mmdb.lookup_asn(ip) {
                Ok(asn) => {
                    trace!("asn for {} is {:?}", ip, asn);
                    sess.asn = Some(asn.asn_name);
                }
                Err(e) => {
                    trace!("failed to lookup ASN for {}: {}", ip, e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::{
            dns::MockClashResolver,
            remote_content_manager::providers::{
                Provider,
                rule_provider::{
                    RuleProviderImpl, RuleSetBehavior, RuleSetFormat,
                    ThreadSafeRuleProvider,
                },
            },
            router::rules::{
                composite::CompositeRule, domain::Domain, ipcidr::IpCidr,
                process::ProcessRule, ruleset::RuleSet,
            },
        },
        session::{Network, SocksAddr},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn earlier_matching_rule_skips_process_lookup() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_fake_ip_enabled()
            .times(1)
            .return_const(false);
        let execution = RuleExecution::new(
            vec![
                Box::new(Domain {
                    domain: "example.com".to_string(),
                    target: "DIRECT".to_string(),
                }),
                Box::new(ProcessRule {
                    value: "browser".to_string(),
                    target: "PROXY".to_string(),
                    name_only: true,
                }),
            ],
            Arc::new(resolver),
            None,
            None,
        );
        let mut session = Session {
            destination: SocksAddr::Domain("example.com".to_string(), 443),
            ..Default::default()
        };
        let lookups = std::sync::atomic::AtomicUsize::new(0);
        let mut find_process = |_sess: &mut Session| {
            lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        };

        let (target, matched_rule) = execution
            .match_route_with_process(&mut session, &mut find_process)
            .await;

        assert_eq!(target, "DIRECT");
        assert_eq!(matched_rule.unwrap().type_name(), "Domain");
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn composite_match_resolves_only_when_ip_child_is_reached() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .with(
                mockall::predicate::eq("example.test"),
                mockall::predicate::eq(false),
            )
            .times(1)
            .returning(|_, _| Ok(Some("192.0.2.8".parse().unwrap())));
        resolver
            .expect_fake_ip_enabled()
            .times(1)
            .return_const(false);

        let composite = CompositeRule::new(
            "AND",
            "((NETWORK,TCP),(IP-CIDR,192.0.2.0/24))",
            "PROXY",
            None,
            None,
            None,
        )
        .unwrap();
        let execution = RuleExecution::new(
            vec![Box::new(composite)],
            Arc::new(resolver),
            None,
            None,
        );

        let mut udp = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            network: Network::Udp,
            ..Default::default()
        };
        assert_eq!(execution.match_route(&mut udp).await.0, MATCH);

        let mut tcp = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            network: Network::Tcp,
            ..Default::default()
        };
        assert_eq!(execution.match_route(&mut tcp).await.0, "PROXY");
        assert_eq!(tcp.resolved_ip, Some("192.0.2.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn composite_or_resolves_ip_child_after_domain_miss() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .with(
                mockall::predicate::eq("example.test"),
                mockall::predicate::eq(false),
            )
            .times(1)
            .returning(|_, _| Ok(Some("192.0.2.8".parse().unwrap())));
        resolver
            .expect_fake_ip_enabled()
            .times(1)
            .return_const(false);

        let composite = CompositeRule::new(
            "OR",
            "((DOMAIN,other.test),(IP-CIDR,192.0.2.0/24))",
            "PROXY",
            None,
            None,
            None,
        )
        .unwrap();
        let execution = RuleExecution::new(
            vec![Box::new(composite)],
            Arc::new(resolver),
            None,
            None,
        );
        let mut session = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            network: Network::Tcp,
            ..Default::default()
        };

        assert_eq!(execution.match_route(&mut session).await.0, "PROXY");
        assert_eq!(session.resolved_ip, Some("192.0.2.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn composite_not_inverts_ip_match_after_resolution() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .with(
                mockall::predicate::eq("example.test"),
                mockall::predicate::eq(false),
            )
            .times(1)
            .returning(|_, _| Ok(Some("198.51.100.8".parse().unwrap())));
        resolver
            .expect_fake_ip_enabled()
            .times(1)
            .return_const(false);

        let composite = CompositeRule::new(
            "NOT",
            "((IP-CIDR,192.0.2.0/24))",
            "PROXY",
            None,
            None,
            None,
        )
        .unwrap();
        let execution = RuleExecution::new(
            vec![Box::new(composite)],
            Arc::new(resolver),
            None,
            None,
        );
        let mut session = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            network: Network::Tcp,
            ..Default::default()
        };

        assert_eq!(execution.match_route(&mut session).await.0, "PROXY");
        assert_eq!(session.resolved_ip, Some("198.51.100.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn failed_ip_resolution_is_not_retried_for_each_ip_rule() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .with(
                mockall::predicate::eq("example.test"),
                mockall::predicate::eq(false),
            )
            .times(1)
            .returning(|_, _| Ok(None));

        let rules: Vec<Box<dyn RuleMatcher>> = ["192.0.2.0/24", "198.51.100.0/24"]
            .into_iter()
            .map(|cidr| {
                Box::new(IpCidr {
                    ipnet: cidr.parse().unwrap(),
                    target: "PROXY".to_string(),
                    match_source: false,
                    no_resolve: false,
                }) as Box<dyn RuleMatcher>
            })
            .collect();
        let execution = RuleExecution::new(rules, Arc::new(resolver), None, None);
        let mut session = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            network: Network::Tcp,
            ..Default::default()
        };

        assert_eq!(execution.match_route(&mut session).await.0, MATCH);
        assert_eq!(session.resolved_ip, None);
    }

    #[tokio::test]
    async fn rule_set_ip_match_resolves_before_evaluating_provider_snapshot() {
        let provider = RuleProviderImpl::new(
            "ipcidr".to_string(),
            RuleSetBehavior::Ipcidr,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec!["192.0.2.0/24".to_string()]),
        );
        provider.initialize().await.unwrap();
        let provider: ThreadSafeRuleProvider = Arc::new(provider);
        let rule =
            RuleSet::new("ipcidr".to_string(), "PROXY".to_string(), provider, false);

        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .with(
                mockall::predicate::eq("example.test"),
                mockall::predicate::eq(false),
            )
            .times(1)
            .returning(|_, _| Ok(Some("192.0.2.8".parse().unwrap())));
        resolver
            .expect_fake_ip_enabled()
            .times(1)
            .return_const(false);

        let execution =
            RuleExecution::new(vec![Box::new(rule)], Arc::new(resolver), None, None);
        let mut session = Session {
            destination: SocksAddr::Domain("example.test".to_string(), 443),
            network: Network::Tcp,
            ..Default::default()
        };

        assert_eq!(execution.match_route(&mut session).await.0, "PROXY");
        assert_eq!(session.resolved_ip, Some("192.0.2.8".parse().unwrap()));
    }
}
