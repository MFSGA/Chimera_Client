//! Runtime rule evaluation, separate from router and provider construction.
//!
//! `RuleExecution` owns the ordered matchers and the metadata services they
//! may request. Keeping this boundary independent lets the matching strategy
//! evolve without coupling it to rule-provider initialization.

use tracing::{info, trace};

use super::{RuleMatcher, RuleSnapshot};
use crate::{Session, app::dns::ThreadSafeDNSResolver, common::mmdb::MmdbLookup};

const MATCH: &str = "MATCH";

pub(super) struct RuleExecution {
    rules: Vec<Box<dyn RuleMatcher>>,
    dns_resolver: ThreadSafeDNSResolver,
    // Kept aligned with clash-rs matcher flow.
    country_mmdb: Option<MmdbLookup>,
    asn_mmdb: Option<MmdbLookup>,
}

impl RuleExecution {
    pub(super) fn new(
        rules: Vec<Box<dyn RuleMatcher>>,
        dns_resolver: ThreadSafeDNSResolver,
        country_mmdb: Option<MmdbLookup>,
        asn_mmdb: Option<MmdbLookup>,
    ) -> Self {
        Self {
            rules,
            dns_resolver,
            country_mmdb,
            asn_mmdb,
        }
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

    pub(super) async fn match_route(
        &self,
        sess: &mut Session,
    ) -> (&str, Option<&Box<dyn RuleMatcher>>) {
        let mut sess_resolved = sess.resolved_ip.is_some();

        for rule in &self.rules {
            if sess.destination.is_domain()
                && rule.should_resolve_ip()
                && !sess_resolved
                && let Ok(Some(ip)) = self
                    .dns_resolver
                    .resolve(sess.destination.domain().unwrap(), false)
                    .await
            {
                sess.resolved_ip = Some(ip);
                sess_resolved = true;
            }

            if let Some(ip) = sess.resolved_ip.or(sess.destination.ip()) {
                Self::populate_geo_for_ip(
                    ip,
                    &self.country_mmdb,
                    &self.asn_mmdb,
                    sess,
                );
            }

            if rule.apply(sess) {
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
                return (rule.target(), Some(rule));
            }
        }

        (MATCH, None)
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
