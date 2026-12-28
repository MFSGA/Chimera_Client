//! Per-inbound UDP route cache adapted from clash-rs 624b4265,
//! app/dispatcher/dispatcher_impl.rs (Apache-2.0). Cache the index in a
//! single immutable router, never its selected member, path, or socket.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::Duration,
};

use tokio::time::Instant;

use super::{Router, RuleMatcher, RuleType};
use crate::session::{Network, Session, SocksAddr};

const ROUTE_CACHE_MAX: usize = 1024;
const ROUTE_CACHE_TTL: Duration = Duration::from_secs(10);

/// A hit depends on *all* preceding misses. Stop at the first dynamic
/// matcher, even if a later rule would be cacheable by itself.
#[derive(Default)]
pub(super) struct StaticPrefix {
    with_ip: usize,
    without_ip: usize,
}

impl StaticPrefix {
    pub(super) fn compile(rules: &[RuleType]) -> Self {
        let mut prefix = Self::default();
        for (index, rule) in rules.iter().enumerate() {
            let rule = super::compiled::predicate(rule);
            let needs_ip = match rule {
                RuleType::Domain { .. }
                | RuleType::DomainSuffix { .. }
                | RuleType::DomainKeyword { .. }
                | RuleType::DomainRegex { .. }
                | RuleType::SrcCidr { .. }
                | RuleType::SrcPort { .. }
                | RuleType::DstPort { .. }
                | RuleType::Network { .. }
                | RuleType::Match { .. } => false,
                RuleType::IpCidr { no_resolve, .. } => !no_resolve,
                // Providers, process lookup, GeoIP, composites and future
                // matchers must see current external data on every packet.
                _ => break,
            };
            if !needs_ip && prefix.without_ip == index {
                prefix.without_ip += 1;
            }
            prefix.with_ip += 1;
            if matches!(rule, RuleType::Match { .. }) {
                break;
            }
        }
        prefix
    }

    fn len_for(&self, sess: &Session) -> usize {
        if sess.resolved_ip.is_none() && sess.destination.is_domain() {
            self.without_ip
        } else {
            self.with_ip
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct RouteKey {
    pub(crate) src_addr: SocketAddr,
    pub(crate) dst_addr: SocksAddr,
    pub(crate) inbound_user: Option<String>,
}

/// The dispatcher's socket epoch can change before NetworkStatus is updated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct RouteVersions {
    pub(crate) mode: u64,
    pub(crate) sockets: u64,
    pub(crate) decision: (u64, u64, u64, u64),
}

struct CachedRoute {
    versions: RouteVersions,
    dest: SocksAddr,
    resolved_ip: Option<IpAddr>,
    rule: usize,
    created: Instant,
}

impl CachedRoute {
    fn expired(&self) -> bool {
        self.created.elapsed() >= ROUTE_CACHE_TTL
    }
}

#[derive(Default)]
struct RouteCache(HashMap<RouteKey, CachedRoute>);

impl RouteCache {
    fn get(
        &mut self,
        key: &RouteKey,
        versions: RouteVersions,
        sess: &Session,
    ) -> Option<usize> {
        let route = self.0.get(key)?;
        if route.versions != versions
            || route.dest != sess.destination
            || route.resolved_ip != sess.resolved_ip
            || route.expired()
        {
            self.0.remove(key);
            return None;
        }
        Some(route.rule)
    }

    fn insert(&mut self, key: RouteKey, route: CachedRoute) {
        if self.0.len() >= ROUTE_CACHE_MAX && !self.0.contains_key(&key) {
            self.0.retain(|_, r| !r.expired());
            if self.0.len() >= ROUTE_CACHE_MAX {
                self.0.clear();
            }
        }
        self.0.insert(key, route);
    }
}

pub(crate) struct UdpRoutes<'a> {
    router: &'a Router,
    cache: Mutex<RouteCache>,
}

impl<'a> UdpRoutes<'a> {
    pub(crate) fn new(router: &'a Router) -> Self {
        Self {
            router,
            cache: Mutex::default(),
        }
    }

    /// Called only in rule mode, after reverse lookup. The caller still applies
    /// the interface and captures Smart/selector membership after every hit.
    pub(crate) async fn match_route(
        &self,
        sess: &mut Session,
        original_dest: &SocksAddr,
        versions: RouteVersions,
        find_process: &mut (dyn FnMut(&mut Session) + Send),
    ) -> (&'a str, Option<&'a Box<dyn RuleMatcher>>, Option<usize>) {
        let index = self
            .match_index(sess, original_dest, versions, find_process)
            .await;
        let (name, rule) = self.router.execution.route_at(index, sess).await;
        (name, rule, index)
    }

    async fn match_index(
        &self,
        sess: &mut Session,
        original_dest: &SocksAddr,
        versions: RouteVersions,
        find_process: &mut (dyn FnMut(&mut Session) + Send),
    ) -> Option<usize> {
        let execution = &self.router.execution;
        let prefix = self.router.udp_prefix.len_for(sess);
        // Avoid allocation and hashing on the common MATCH-only path.
        if prefix <= 1 || sess.network != Network::Udp {
            return execution.match_index_with_process(sess, find_process).await;
        }
        let key = RouteKey {
            src_addr: sess.source,
            dst_addr: original_dest.clone(),
            inbound_user: sess.inbound_user.clone(),
        };
        let cached = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key, versions, sess);
        if let Some(index) = cached {
            execution.populate_geo(sess);
            return Some(index);
        }

        let index = execution.match_index_with_process(sess, find_process).await;
        if let Some(rule) = index.filter(|i| *i < prefix) {
            let route = CachedRoute {
                versions,
                dest: sess.destination.clone(),
                resolved_ip: sess.resolved_ip,
                rule,
                created: Instant::now(),
            };
            self.cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key, route);
        }
        index
    }
}

#[cfg(test)]
mod tests;
