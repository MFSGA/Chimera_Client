//! Ordinary DNS answer caches and their network/Provider epoch boundaries.

use std::{
    net,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use hickory_proto::{op, rr};

use super::EnhancedResolver;

/// RFC 2308 negative answer, bounded by the authoritative SOA lifetime.
#[derive(Clone)]
pub(super) struct NegativeEntry {
    response: op::Message,
    inserted: Instant,
    expires: Instant,
}

/// Bounded cache for ordinary DNS answers to hostnames that previously
/// belonged to a proxy Provider. Unlike Hickory's Question-only cache, each
/// entry carries the ownership generation that authorized its insertion.
#[derive(Clone)]
pub(super) struct ProviderEpochCacheEntry {
    pub(super) generation: u64,
    response: op::Message,
    inserted: Instant,
    expires: Instant,
}

pub(super) const PROVIDER_EPOCH_CACHE_CAPACITY: usize = 1024;
pub(super) const PROVIDER_EPOCH_CACHE_MAX_TTL: u32 = 86_400;

/// Cache storage is owned by one resolver and shares its lifecycle.
pub(super) struct ResolverCache {
    pub(super) lru_cache: Option<hickory_resolver::ResponseCache>,
    pub(super) network_positive_cache:
        Mutex<Option<(u64, hickory_resolver::ResponseCache)>>,
    pub(super) negative_cache:
        Mutex<lru_time_cache::LruCache<String, NegativeEntry>>,
    pub(super) provider_epoch_cache:
        Mutex<lru_time_cache::LruCache<String, ProviderEpochCacheEntry>>,
    /// Incremented under the epoch cache lock during network resets.
    pub(super) provider_epoch_network_generation: AtomicU64,
}

impl ResolverCache {
    pub(super) fn new(lru_cache: Option<hickory_resolver::ResponseCache>) -> Self {
        Self {
            lru_cache,
            network_positive_cache: Mutex::new(None),
            negative_cache: Mutex::new(lru_time_cache::LruCache::with_capacity(
                1024,
            )),
            provider_epoch_cache: Mutex::new(
                lru_time_cache::LruCache::with_capacity(
                    PROVIDER_EPOCH_CACHE_CAPACITY,
                ),
            ),
            provider_epoch_network_generation: AtomicU64::new(0),
        }
    }

    /// Advance the network epoch and clear dependent caches atomically with
    /// respect to cache commits. The lock order matches the query path.
    pub(super) fn reset_for_network(&self) {
        let mut entries = self
            .provider_epoch_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.provider_epoch_network_generation.fetch_add(1, Relaxed);
        *self
            .network_positive_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        self.negative_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        entries.clear();
    }

    pub(super) fn negative_cache_key(query: &op::Query) -> String {
        format!(
            "{}|{}|{}",
            query.name().to_ascii().to_ascii_lowercase(),
            query.query_class(),
            query.query_type()
        )
    }

    pub(super) fn negative_ttl(
        query: &op::Query,
        message: &op::Message,
    ) -> Option<u32> {
        if !matches!(
            message.metadata.response_code,
            op::ResponseCode::NXDomain | op::ResponseCode::NoError
        ) || !message.answers.is_empty()
            || message.metadata.truncation
            || message.edns.is_some()
            || message.signature.is_some()
        {
            return None;
        }
        // The SOA must belong to an ancestor zone of QNAME, not be an
        // unrelated authority record included in a response.
        message
            .authorities
            .iter()
            .filter_map(|record| {
                if !record.name.zone_of(query.name())
                    || record.dns_class != query.query_class()
                {
                    return None;
                }
                match &record.data {
                    rr::RData::SOA(soa) => {
                        let ttl = record.ttl.min(soa.minimum);
                        (ttl > 0).then_some(ttl)
                    }
                    _ => None,
                }
            })
            .min()
    }

    pub(super) fn cached_negative(
        &self,
        query: &op::Query,
        request: &op::Message,
        now: Instant,
    ) -> Option<op::Message> {
        let key = Self::negative_cache_key(query);
        let mut entries = self
            .negative_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = entries.get(&key)?.clone();
        if now >= entry.expires {
            entries.remove(&key);
            return None;
        }
        let elapsed =
            u32::try_from(now.saturating_duration_since(entry.inserted).as_secs())
                .unwrap_or(u32::MAX);
        let mut response = entry.response;
        for record in response
            .answers
            .iter_mut()
            .chain(response.authorities.iter_mut())
            .chain(response.additionals.iter_mut())
        {
            record.decrement_ttl(elapsed);
        }
        response.metadata.id = request.metadata.id;
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.checking_disabled = request.metadata.checking_disabled;
        response.queries = request.queries.clone();
        Some(response)
    }

    pub(super) fn cache_negative(
        &self,
        query: &op::Query,
        response: &op::Message,
        now: Instant,
    ) {
        let Some(ttl) = Self::negative_ttl(query, response) else {
            return;
        };
        let mut response = response.clone();
        // The SOA TTL in a cached negative response cannot exceed
        // min(SOA RR TTL, SOA.MINIMUM), per RFC 2308.
        for record in &mut response.authorities {
            if matches!(record.data, rr::RData::SOA(_)) {
                record.ttl = record.ttl.min(ttl);
            }
        }
        let mut entries = self
            .negative_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.insert(
            Self::negative_cache_key(query),
            NegativeEntry {
                response,
                inserted: now,
                expires: now + Duration::from_secs(u64::from(ttl)),
            },
        );
    }

    pub(super) fn cached_provider_epoch_response(
        &self,
        query: &op::Query,
        request: &op::Message,
        generation: u64,
        now: Instant,
    ) -> Option<op::Message> {
        // Callers must have independently confirmed that the QNAME is not a
        // live Provider endpoint, and must revalidate its generation after
        // fetching the candidate. Generation zero is reserved for ordinary
        // negative answers after the first network reset; these entries are
        // cleared on each reset under the cache commit lock.
        // No cache lock is held across an await.
        let key = Self::negative_cache_key(query);
        let mut entries = self
            .provider_epoch_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = entries.get(&key)?.clone();
        if entry.generation != generation {
            // A lagging reader must not evict a newer generation's entry.
            return None;
        }
        if now >= entry.expires {
            entries.remove(&key);
            return None;
        }
        let elapsed =
            u32::try_from(now.saturating_duration_since(entry.inserted).as_secs())
                .unwrap_or(u32::MAX);
        let mut response = entry.response;
        for record in response
            .answers
            .iter_mut()
            .chain(response.authorities.iter_mut())
            .chain(response.additionals.iter_mut())
        {
            record.decrement_ttl(elapsed);
        }
        response.metadata.id = request.metadata.id;
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.checking_disabled = request.metadata.checking_disabled;
        response.queries = request.queries.clone();
        Some(response)
    }

    #[cfg(test)]
    pub(super) fn cache_provider_epoch_response(
        &self,
        query: &op::Query,
        response: &op::Message,
        generation: u64,
        now: Instant,
    ) {
        self.cache_provider_epoch_response_for_network(
            query, response, generation, now, None,
        );
    }

    pub(super) fn cache_provider_epoch_response_for_network(
        &self,
        query: &op::Query,
        response: &op::Message,
        generation: u64,
        now: Instant,
        network_generation: Option<u64>,
    ) {
        if (generation == 0
            && (network_generation.is_none_or(|epoch| epoch == 0)
                || Self::negative_ttl(query, response).is_none()))
            || response.metadata.message_type != op::MessageType::Response
            || response.metadata.authentic_data
            || response.edns.is_some()
            || response.signature.is_some()
        {
            return;
        }
        // Reuse the RFC 2308 negative TTL rules and the positive-cache
        // eligibility gates. A zero-TTL/unsigned/DNSSEC/EDNS variant must
        // never be promoted into the epoch cache by this optimization.
        let negative_ttl = Self::negative_ttl(query, response);
        let ttl = if let Some(ttl) = negative_ttl {
            ttl
        } else {
            if !Self::cache_safe_response(query, response)
                || (query.query_type() == rr::RecordType::TXT
                    && query.name().to_ascii().starts_with("_acme-challenge."))
            {
                return;
            }
            let ips = EnhancedResolver::ip_list_of_message(response);
            if !ips.is_empty() && ips.iter().all(net::IpAddr::is_unspecified) {
                return;
            }
            let Some(ttl) = response.all_sections().map(|record| record.ttl).min()
            else {
                return;
            };
            ttl
        }
        .min(PROVIDER_EPOCH_CACHE_MAX_TTL);
        if ttl == 0 {
            return;
        }
        let mut cached = response.clone();
        if negative_ttl.is_some() {
            // Negative replies use min(SOA TTL, SOA.MINIMUM) per RFC 2308.
            for record in &mut cached.authorities {
                if matches!(record.data, rr::RData::SOA(_)) {
                    record.ttl = record.ttl.min(ttl);
                }
            }
        } else {
            // Match the default Hickory maximum positive TTL: do not
            // advertise a longer lifetime than the cache retains.
            for record in cached
                .answers
                .iter_mut()
                .chain(cached.authorities.iter_mut())
                .chain(cached.additionals.iter_mut())
            {
                record.ttl = record.ttl.min(PROVIDER_EPOCH_CACHE_MAX_TTL);
            }
        }
        let key = Self::negative_cache_key(query);
        let mut entries = self
            .provider_epoch_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Reset takes the same cache lock before advancing this generation
        // and clearing entries. A pre-reset writer cannot insert afterwards.
        if network_generation.is_some_and(|expected| {
            self.provider_epoch_network_generation.load(Relaxed) != expected
        }) {
            return;
        }
        // A query which began in an older Provider generation can complete
        // after a newer query has cached its answer. Do not let an obsolete
        // writer replace that answer (even though readers would fail closed).
        if entries
            .peek(&key)
            .is_some_and(|existing| existing.generation > generation)
        {
            return;
        }
        entries.insert(
            key,
            ProviderEpochCacheEntry {
                generation,
                response: cached,
                inserted: now,
                expires: now + Duration::from_secs(u64::from(ttl)),
            },
        );
    }

    // DNS responses can vary with EDNS, DNSSEC or per-query options, while
    // Hickory's ResponseCache uses only the Question as its key. Restrict
    // caching to ordinary, unsigned queries until those variants have
    // distinct cache keys.
    pub(super) fn cache_safe_request(message: &op::Message) -> bool {
        message.queries.len() == 1
            && message.metadata.message_type == op::MessageType::Query
            && message.metadata.op_code == op::OpCode::Query
            && message.metadata.recursion_desired
            && !message.metadata.checking_disabled
            && !message.metadata.authentic_data
            && message.edns.is_none()
            && message.signature.is_none()
    }

    pub(super) fn cache_safe_response(
        query: &op::Query,
        message: &op::Message,
    ) -> bool {
        message.metadata.response_code == op::ResponseCode::NoError
            && EnhancedResolver::has_positive_answer_for_query(query, message)
            && message.all_sections().all(|record| record.ttl > 0)
            && !message.metadata.truncation
            && !message.metadata.authentic_data
            && message.edns.is_none()
            && message.signature.is_none()
    }
}
