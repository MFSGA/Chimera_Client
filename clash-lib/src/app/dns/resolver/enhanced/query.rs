//! DNS query classification, cache selection, upstream dispatch, and reply checks.

#[cfg(test)]
use super::{
    CacheCandidateKind, INTERNAL_HANDOFF_TEST_PAUSE, PUBLIC_CACHE_WRITE_TEST_PAUSE,
    PUBLIC_HANDOFF_TEST_PAUSE, PUBLIC_RETURN_TEST_PAUSE,
};
use super::{EnhancedResolver, ResolverCache};
use anyhow::anyhow;
use hickory_proto::{op, rr};
use std::{net, sync::atomic::Ordering::Relaxed, time::Instant};
use tracing::{debug, instrument, trace, warn};

impl EnhancedResolver {
    async fn reject_mixed_proxy_node_questions(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<()> {
        // A provider can register a node after the preflight but before the
        // first-question upstream decision. When a dedicated node DNS pool
        // exists, reject all multi-question packets: they cannot be safely
        // classified atomically against the mutable provider registry.
        // The dedicated bootstrap transport resolver also selects policy by
        // the first QNAME, despite not having a proxy_resolver pool.
        // Standard single-question DNS and ordinary deployments without
        // either dedicated node resolver retain their existing behavior.
        if message.queries.len() > 1
            && (self.proxy_resolver.is_some() || self.proxy_node_resolver)
        {
            return Err(anyhow!(
                "multi-question DNS packet is unsupported with dedicated node DNS"
            ));
        }
        Ok(())
    }

    // Recheck after a public cache hit: provider registration may occur after
    // the initial registry lookup but before the cached answer is returned.
    #[cfg(test)]
    pub(super) async fn revalidate_public_cache_hit(
        &self,
        message: &op::Message,
        cached: op::Message,
    ) -> anyhow::Result<op::Message> {
        let domain = Self::domain_name_of_message(message);
        let generation = match domain {
            Some(ref domain) => self.provider_domain_generation(domain).await,
            None => 0,
        };
        self.revalidate_public_cache_hit_with_generation(message, cached, generation)
            .await
    }

    pub(super) async fn revalidate_public_cache_hit_with_generation(
        &self,
        message: &op::Message,
        cached: op::Message,
        selected_generation: u64,
    ) -> anyhow::Result<op::Message> {
        // A provider can register and disappear after a public cache entry
        // was selected. Checking current ownership alone misses this ABA.
        if let Some(domain) = Self::domain_name_of_message(message)
            && self.provider_domain_generation(&domain).await != selected_generation
        {
            return Err(anyhow!(
                "proxy provider DNS ownership changed during public cache hit"
            ));
        }
        if self.proxy_resolver.is_some()
            && let Some(domain) = Self::domain_name_of_message(message)
            && self.is_registered_provider_domain(&domain).await
        {
            // A provider can be removed and re-added while this dedicated
            // lookup is in flight. Cache reclassification must enforce the
            // same generation check as the regular node-query path.
            let generation = self.provider_domain_generation(&domain).await;
            let result = self
                .exchange_no_cache_with_policy(message, false, true)
                .await;
            if self.provider_domain_generation(&domain).await != generation
                || !self.is_registered_provider_domain(&domain).await
            {
                return Err(anyhow!(
                    "proxy provider DNS ownership changed during cached query"
                ));
            }
            return result;
        }
        // Static endpoints do not have a mutable provider generation, but
        // they still must never return a public cache candidate.
        if self.proxy_resolver.is_some()
            && let Some(domain) = Self::domain_name_of_message(message)
            && self
                .proxy_server_domains
                .as_ref()
                .is_some_and(|static_domains| {
                    static_domains
                        .search(&domain.to_ascii_lowercase())
                        .is_some()
                })
        {
            return self
                .exchange_no_cache_with_policy(message, false, false)
                .await;
        }
        Ok(cached)
    }

    #[instrument(skip_all, level = "trace")]
    pub(super) async fn exchange_inner(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        let q = message
            .queries
            .first()
            .ok_or_else(|| anyhow!("invalid query"))?;

        if self
            .transport_resets_in_progress
            .load(std::sync::atomic::Ordering::SeqCst)
            != 0
        {
            return Err(anyhow!("DNS transport reset in progress"));
        }
        if self
            .transport_reset_failed
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(anyhow!(
                "DNS transport reset failed; retry reset before querying"
            ));
        }
        self.reject_mixed_proxy_node_questions(message).await?;

        // Capture before classifying: a registry update anywhere during a node
        // lookup invalidates the response, including remove/re-add ABA.
        let provider_generation =
            self.provider_domain_generation(&q.name().to_ascii()).await;
        let network_generation_at_entry =
            self.cache.provider_epoch_network_generation.load(Relaxed);

        // Provider refreshes can introduce a node hostname previously cached
        // from ordinary DNS. Isolate all record types, including TXT/SRV,
        // from the generic cache and DNS upstream.
        let provider_node_query = self.proxy_resolver.is_some()
            && self
                .is_registered_provider_domain(&q.name().to_ascii())
                .await;
        let static_node_query = self.proxy_resolver.is_some()
            && self
                .proxy_server_domains
                .as_ref()
                .is_some_and(|static_domains| {
                    Self::domain_name_of_message(message).is_some_and(|domain| {
                        // Match the normalized, trailing-dot-free QNAME used
                        // by the actual node DNS dispatch path. Otherwise
                        // a static node can be misclassified as ordinary DNS
                        // during cache bypass and final network-epoch checks.
                        static_domains
                            .search(&domain.to_ascii_lowercase())
                            .is_some()
                    })
                });

        trace!(q = q.to_string(), "start");
        // A prior Provider ownership transition invalidates *all* public
        // cache entries for this QNAME. Hickory's cache has no per-key purge
        // API or ownership provenance; continuing to read it after an ABA
        // would resurrect answers cached before the Provider was registered.
        // Keep ordinary never-owned domains cached; former node domains may
        // still resolve publicly after removal, but without shared caching.
        // Hickory's positive ResponseCache has no public clear API or network
        // epoch in its key. After a transport reset, never consult the old
        // cache: doing so can return an address learned on the prior network.
        // Fail closed on cache reuse until the resolver is reconstructed.
        let public_cache_eligible = !provider_node_query
            && !static_node_query
            && provider_generation == 0
            && network_generation_at_entry == 0;
        // The same bounded cache also holds safe negative answers for
        // never-owned domains after a network reset. Before the first reset,
        // ordinary negative answers continue using the legacy cache. A new
        // negative answer must take precedence over an older positive entry;
        // positive commits explicitly evict the corresponding negative.
        if !provider_node_query
            && !static_node_query
            && (provider_generation != 0 || network_generation_at_entry != 0)
            && ResolverCache::cache_safe_request(message)
            && self.cache.lru_cache.is_some()
            && let Some(cached) = self.cache.cached_provider_epoch_response(
                q,
                message,
                provider_generation,
                Instant::now(),
            )
        {
            trace!(q = q.to_string(), "provider epoch DNS cache hit");
            #[cfg(test)]
            Self::pause_selected_cache_candidate_for_test(
                if cached.metadata.response_code == op::ResponseCode::NXDomain {
                    CacheCandidateKind::Negative
                } else {
                    CacheCandidateKind::Positive
                },
            )
            .await;
            let reply = self
                .revalidate_public_cache_hit_with_generation(
                    message,
                    cached,
                    provider_generation,
                )
                .await?;
            if self.cache.provider_epoch_network_generation.load(Relaxed)
                != network_generation_at_entry
            {
                return Err(anyhow!(
                    "network path changed during former-provider DNS cache delivery"
                ));
            }
            return Ok(reply);
        }
        // The legacy Hickory cache is unversioned. New network epochs use a
        // separate cache that is replaced lazily under the reset commit lock.
        if !provider_node_query
            && !static_node_query
            && provider_generation == 0
            && network_generation_at_entry != 0
            && ResolverCache::cache_safe_request(message)
            && self.cache.lru_cache.is_some()
        {
            let cached = {
                let candidate = self
                    .cache
                    .network_positive_cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                candidate
                    .as_ref()
                    .filter(|(epoch, _)| *epoch == network_generation_at_entry)
                    .and_then(|(_, cache)| cache.get(q, Instant::now()))
                    .and_then(Result::ok)
            };
            if let Some(mut cached) = cached {
                #[cfg(test)]
                Self::pause_selected_cache_candidate_for_test(
                    CacheCandidateKind::Positive,
                )
                .await;
                cached.metadata.id = message.metadata.id;
                cached.metadata.recursion_desired =
                    message.metadata.recursion_desired;
                cached.metadata.checking_disabled =
                    message.metadata.checking_disabled;
                cached.queries = message.queries.clone();
                let answer = self
                    .revalidate_public_cache_hit_with_generation(
                        message,
                        cached,
                        provider_generation,
                    )
                    .await?;
                if self.cache.provider_epoch_network_generation.load(Relaxed)
                    != network_generation_at_entry
                {
                    return Err(anyhow!(
                        "network path changed during positive DNS cache hit"
                    ));
                }
                return Ok(answer);
            }
        }
        if public_cache_eligible
            && ResolverCache::cache_safe_request(message)
            && let Some(lru) = &self.cache.lru_cache
            && let Some(Ok(mut cached)) = lru.get(q, Instant::now()).map(|c| {
                c.inspect_err(|x| warn!("failed to get cached message: {}", x))
            })
        {
            trace!(q = q.to_string(), "cache hit for DNS query");
            // Keep the already aged Answer, Authority and Additional sections,
            // RCODE and response flags. Only transaction-specific fields are
            // taken from the current request.
            cached.metadata.id = message.metadata.id;
            cached.metadata.recursion_desired = message.metadata.recursion_desired;
            cached.metadata.checking_disabled = message.metadata.checking_disabled;
            cached.queries = message.queries.clone();
            #[cfg(test)]
            Self::pause_selected_cache_candidate_for_test(
                CacheCandidateKind::Positive,
            )
            .await;
            return self
                .revalidate_public_cache_hit_with_generation(
                    message,
                    cached,
                    provider_generation,
                )
                .await;
        }
        if public_cache_eligible
            && ResolverCache::cache_safe_request(message)
            && self.cache.lru_cache.is_some()
            && let Some(cached) =
                self.cache.cached_negative(q, message, Instant::now())
        {
            trace!(q = q.to_string(), "negative DNS cache hit");
            #[cfg(test)]
            Self::pause_selected_cache_candidate_for_test(
                CacheCandidateKind::Negative,
            )
            .await;
            return self
                .revalidate_public_cache_hit_with_generation(
                    message,
                    cached,
                    provider_generation,
                )
                .await;
        }
        trace!(q = q.to_string(), "querying resolver");
        #[cfg(test)]
        if let Ok(pause) = PUBLIC_HANDOFF_TEST_PAUSE.try_with(Clone::clone) {
            pause.selected.wait().await;
            pause.resume.wait().await;
        }
        // The internal no-cache path takes its own generation snapshot.
        // A provider can register and unregister between the entry snapshot
        // and that second snapshot (ABA), otherwise laundering an obsolete
        // public lookup into the shared cache. Reject before dispatch.
        if !provider_node_query
            && !static_node_query
            && self.proxy_resolver.is_some()
            && self.provider_domain_generation(&q.name().to_ascii()).await
                != provider_generation
        {
            return Err(anyhow!(
                "proxy provider DNS ownership changed before public query dispatch"
            ));
        }
        let mut internal_used_dedicated_node_dns = false;
        let res = self
            .exchange_no_cache_with_policy_and_generation(
                message,
                !provider_node_query && !static_node_query,
                provider_node_query,
                Some(provider_generation),
                Some(&mut internal_used_dedicated_node_dns),
            )
            .await
            .map(|mut r| {
                if let Some(edns) = r.edns.as_mut() {
                    // Remove only padding options, keep everything else
                    edns.options_mut().remove(rr::rdata::opt::EdnsCode::Padding);
                }
                r
            });
        #[cfg(test)]
        if let Ok(pause) = PUBLIC_RETURN_TEST_PAUSE.try_with(Clone::clone) {
            pause.selected.wait().await;
            pause.resume.wait().await;
        }
        // Active provider/static proxy endpoints are network-path scoped as
        // well as provider-generation scoped. Even a still-registered node
        // must not return an old transport's address after a reset.
        if self.cache.provider_epoch_network_generation.load(Relaxed)
            != network_generation_at_entry
        {
            return Err(anyhow!(
                "network path changed during dedicated proxy node DNS query"
            ));
        }

        // Revalidate public results after the internal cache commit too: an
        // ownership transition can occur after the internal generation guard
        // is released but before exchange hands the answer to its caller.
        if !provider_node_query
            && !static_node_query
            && self.proxy_resolver.is_some()
            && self.provider_domain_generation(&q.name().to_ascii()).await
                != provider_generation
        {
            // A newly registered node may already have been reclassified by
            // the internal resolver. Never return the possibly public result;
            // resolve through the dedicated node pool with a fresh ownership
            // snapshot instead. A completed ABA with no owner fails closed.
            let domain = q.name().to_ascii();
            if !self.is_registered_provider_domain(&domain).await {
                return Err(anyhow!(
                    "proxy provider DNS ownership changed before public answer return"
                ));
            }
            let generation = self.provider_domain_generation(&domain).await;
            // The internal query may already have reclassified the in-flight
            // public request through the dedicated node pool. Its provenance
            // is explicit; do not send a second bootstrap DNS query.
            let node_result = if internal_used_dedicated_node_dns {
                res
            } else {
                self.exchange_no_cache_with_policy_and_generation(
                    message,
                    false,
                    true,
                    Some(generation),
                    None,
                )
                .await
            };
            if self.provider_domain_generation(&domain).await != generation
                || !self.is_registered_provider_domain(&domain).await
            {
                return Err(anyhow!(
                    "proxy provider DNS ownership changed during return reclassification"
                ));
            }
            if self.cache.provider_epoch_network_generation.load(Relaxed)
                != network_generation_at_entry
            {
                return Err(anyhow!(
                    "network path changed during proxy node DNS reclassification"
                ));
            }
            return node_result;
        }
        // A provider may be removed while its dedicated DNS request is in
        // flight. Do not return an answer for a node that is no longer owned
        // by the provider registry. Fail closed rather than silently retrying
        // through public DNS after a node-specific lookup.
        if provider_node_query
            && (self.provider_domain_generation(&q.name().to_ascii()).await
                != provider_generation
                || !self
                    .is_registered_provider_domain(&q.name().to_ascii())
                    .await)
        {
            return Err(anyhow!(
                "proxy provider DNS ownership changed during query"
            ));
        }
        trace!(q = q.to_string(), "query completed");
        res
    }

    #[cfg(test)]
    pub(super) async fn exchange_no_cache(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        self.exchange_no_cache_with_policy(message, true, false)
            .await
    }

    pub(super) async fn exchange_no_cache_with_policy(
        &self,
        message: &op::Message,
        populate_shared_cache: bool,
        provider_node_snapshot: bool,
    ) -> anyhow::Result<op::Message> {
        self.exchange_no_cache_with_policy_and_generation(
            message,
            populate_shared_cache,
            provider_node_snapshot,
            None,
            None,
        )
        .await
    }

    async fn exchange_no_cache_with_policy_and_generation(
        &self,
        message: &op::Message,
        populate_shared_cache: bool,
        provider_node_snapshot: bool,
        entry_generation: Option<u64>,
        mut dedicated_source: Option<&mut bool>,
    ) -> anyhow::Result<op::Message> {
        // This internal entry point can be called without the public exchange
        // preflight. Never select a bootstrap policy from only the first QNAME.
        self.reject_mixed_proxy_node_questions(message).await?;
        let q = message
            .queries
            .first()
            .ok_or_else(|| anyhow!("invalid query"))?;

        let query_network_generation =
            self.cache.provider_epoch_network_generation.load(Relaxed);
        #[cfg(test)]
        if let Ok(pause) = INTERNAL_HANDOFF_TEST_PAUSE.try_with(Clone::clone) {
            pause.selected.wait().await;
            pause.resume.wait().await;
        }
        // Carry the entry snapshot across the async internal handoff. A
        // fresh snapshot here alone would miss an ABA between these calls.
        if let (Some(expected), Some(domain)) =
            (entry_generation, Self::domain_name_of_message(message))
            && self.provider_domain_generation(&domain).await != expected
        {
            return Err(anyhow!(
                "proxy provider DNS ownership changed during internal handoff"
            ));
        }
        // A provider may register and unregister the same hostname while a
        // public lookup is in flight. Checking current ownership alone misses
        // this ABA transition and can return/cache an obsolete public answer.
        let public_generation =
            if self.proxy_resolver.is_some() && !provider_node_snapshot {
                if let Some(expected) = entry_generation {
                    Some(expected)
                } else if let Some(domain) = Self::domain_name_of_message(message) {
                    Some(self.provider_domain_generation(&domain).await)
                } else {
                    None
                }
            } else {
                None
            };
        let mut used_dedicated_node_dns = false;
        let rv = if EnhancedResolver::is_ip_request(q) {
            self.ip_exchange_with_provider_snapshot_and_source(
                message,
                provider_node_snapshot,
                &mut used_dedicated_node_dns,
            )
            .await
        } else if self.proxy_resolver.is_some()
            && let Some(domain) = EnhancedResolver::domain_name_of_message(message)
            && (provider_node_snapshot
                || self.is_registered_provider_domain(&domain).await
                || self.proxy_server_domains.as_ref().is_some_and(
                    |static_domains| {
                        static_domains
                            .search(&domain.to_ascii_lowercase())
                            .is_some()
                    },
                ))
        {
            // Static and dynamic proxy endpoints must both use dedicated
            // bootstrap DNS for TXT/SRV and other non-address questions.
            // Never let a static endpoint's QNAME escape to generic DNS.
            used_dedicated_node_dns = true;
            if let Some(clients) = self.proxy_server_nameserver_policy_for(&domain) {
                self.batch_exchange_if_transport_usable(clients, message)
                    .await
            } else {
                self.batch_exchange_if_transport_usable(
                    self.proxy_resolver.as_ref().expect("checked above"),
                    message,
                )
                .await
            }
        } else if self.proxy_node_resolver {
            // Non-address bootstrap questions must honor the same dedicated
            // node policy as A/AAAA. Never route them via generic DNS policy.
            if let Some(domain) = EnhancedResolver::domain_name_of_message(message) {
                if let Some(clients) =
                    self.proxy_server_nameserver_policy_for(&domain)
                {
                    self.batch_exchange_if_transport_usable(clients, message)
                        .await
                } else {
                    self.batch_exchange_if_transport_usable(&self.main, message)
                        .await
                }
            } else {
                self.batch_exchange_if_transport_usable(&self.main, message)
                    .await
            }
        } else if let Some(matched) = self.policy.match_policy(message).await? {
            self.batch_exchange_if_transport_usable(matched, message)
                .await
        } else {
            self.batch_exchange_if_transport_usable(&self.main, message)
                .await
        };

        // A dedicated proxy endpoint must not be dialed at an unspecified
        // address such as 0.0.0.0 or ::, even if an upstream returned it as
        // a syntactically successful DNS answer. Do not switch to generic
        // DNS: that could expose a protected proxy hostname. Keep ordinary
        // DNS blocklist responses unchanged for legacy configurations.
        if (used_dedicated_node_dns || self.proxy_node_resolver)
            && EnhancedResolver::is_ip_request(q)
            && let Ok(answer) = &rv
            && EnhancedResolver::ip_list_of_message(answer)
                .iter()
                .any(|ip| ip.is_unspecified())
        {
            return Err(anyhow!(
                "unusable proxy node DNS address; refusing bootstrap"
            ));
        }

        if let Some(source) = dedicated_source.as_deref_mut() {
            *source = used_dedicated_node_dns;
        }
        if !used_dedicated_node_dns
            && public_generation.is_some_and(|generation| generation != 0)
            && self.cache.provider_epoch_network_generation.load(Relaxed)
                != query_network_generation
        {
            return Err(anyhow!(
                "network path changed during former-provider public DNS lookup"
            ));
        }

        // Provider registration can happen while a public DNS request is in
        // flight. A response from that request is no longer authorized for
        // the newly protected hostname: discard it and retry via the
        // dedicated bootstrap resolver. Do not populate shared caches with
        // the obsolete public response.
        if !used_dedicated_node_dns
            && self.proxy_resolver.is_some()
            && let Some(domain) = Self::domain_name_of_message(message)
            && self.is_registered_provider_domain(&domain).await
        {
            let dedicated_result =
                Box::pin(self.exchange_no_cache_with_policy(message, false, true))
                    .await;
            if let Some(source) = dedicated_source {
                *source = true;
            }
            return dedicated_result;
        }

        if !used_dedicated_node_dns
            && let (Some(generation), Some(domain)) =
                (public_generation, Self::domain_name_of_message(message))
            && self.provider_domain_generation(&domain).await != generation
        {
            return Err(anyhow!(
                "proxy provider DNS ownership changed during public query"
            ));
        }

        #[cfg(test)]
        if let Ok(pause) = PUBLIC_CACHE_WRITE_TEST_PAUSE.try_with(Clone::clone) {
            pause.selected.wait().await;
            pause.resume.wait().await;
        }

        // Hold the generation read guard through both positive and negative
        // cache writes. Provider updates take the corresponding write guard
        // before committing a new ownership generation, so a late ABA cannot
        // slip between validation and insertion. No await while held.
        let generation_guard = if public_generation.is_some() {
            Some(self.provider_domain_generations.read().await)
        } else {
            None
        };
        if let (Some(expected), Some(generations), Some(domain)) = (
            public_generation,
            generation_guard.as_ref(),
            Self::domain_name_of_message(message),
        ) && *generations
            .get(&domain.trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or(&0)
            != expected
        {
            return Err(anyhow!(
                "proxy provider DNS ownership changed before cache commit"
            ));
        }

        if self.cache.provider_epoch_network_generation.load(Relaxed)
            != query_network_generation
        {
            return Err(anyhow!(
                "network path changed before former-provider DNS cache commit"
            ));
        }

        // The bounded, generation-tagged cache serves former Provider names
        // and, after the first network reset, SOA-validated ordinary negative
        // answers. Positive ordinary answers use network_positive_cache.
        // Keep the existing pre-reset legacy negative cache unchanged.
        if populate_shared_cache
            && !used_dedicated_node_dns
            && ResolverCache::cache_safe_request(message)
            && self.cache.lru_cache.is_some()
            && let Ok(msg) = &rv
            && (public_generation.is_some_and(|generation| generation != 0)
                || (query_network_generation != 0
                    && ResolverCache::negative_ttl(q, msg).is_some()))
        {
            self.cache.cache_provider_epoch_response_for_network(
                q,
                msg,
                public_generation.unwrap_or(0),
                Instant::now(),
                Some(query_network_generation),
            );
        }

        // Live provider ownership can change after the initial cache bypass
        // decision. Never insert a dedicated node answer into shared generic
        // DNS caches, even if the domain has since been removed.
        // Responses for a name ever owned by a proxy Provider cannot be
        // safely entered in a cache keyed only by DNS Question; later ABA
        // changes have no way to revoke those entries. With a dedicated
        // resolver pool, a nonzero per-domain generation marks that history.
        let populate_shared_cache = populate_shared_cache
            && !used_dedicated_node_dns
            && public_generation.is_none_or(|generation| generation == 0)
            // Never repopulate an unversioned cache after a network reset:
            // a later query could otherwise confuse old and new entries.
            && query_network_generation == 0;

        // The unversioned caches must not accept an old-network response
        // between the epoch check and insertion. Reset holds this same lock
        // while advancing the epoch and clearing negative entries.
        let mut network_commit_guard = self
            .cache
            .provider_epoch_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.cache.provider_epoch_network_generation.load(Relaxed)
            != query_network_generation
        {
            return Err(anyhow!(
                "network path changed before public DNS cache commit"
            ));
        }
        if populate_shared_cache
            && let Ok(msg) = &rv
            && ResolverCache::cache_safe_request(message)
            && self.cache.lru_cache.is_some()
        {
            self.cache.cache_negative(q, msg, Instant::now());
        }

        if populate_shared_cache
            && let Ok(msg) = &rv
            && ResolverCache::cache_safe_request(message)
            && ResolverCache::cache_safe_response(q, msg)
            && let Some(lru) = &self.cache.lru_cache
            && !(q.query_type() == rr::RecordType::TXT
                && q.name().to_ascii().starts_with("_acme-challenge."))
            && {
                let ips = EnhancedResolver::ip_list_of_message(msg);
                ips.is_empty() || ips.iter().any(|ip| !ip.is_unspecified())
            }
        {
            // A subsequent real positive answer invalidates a previously
            // observed negative for the same Question. Otherwise an older
            // NXDOMAIN could reappear after the positive TTL expires.
            self.cache
                .negative_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&ResolverCache::negative_cache_key(q));
            lru.insert(q.clone(), Ok(msg.clone()), Instant::now());
        }

        if query_network_generation != 0
            && !used_dedicated_node_dns
            && public_generation.is_none_or(|generation| generation == 0)
            && ResolverCache::cache_safe_request(message)
            && self.cache.lru_cache.is_some()
            && let Ok(msg) = &rv
            && ResolverCache::cache_safe_response(q, msg)
            && !(q.query_type() == rr::RecordType::TXT
                && q.name().to_ascii().starts_with("_acme-challenge."))
            && {
                let ips = EnhancedResolver::ip_list_of_message(msg);
                ips.is_empty() || ips.iter().any(|ip| !ip.is_unspecified())
            }
        {
            // After a reset, normal negative entries share the generation-
            // tagged cache with former Provider domains. Invalidate only a
            // normal (generation zero) negative on a fresh positive answer.
            // Hold the same commit lock across invalidation and insertion so
            // a network reset cannot interleave and resurrect old NXDOMAIN.
            let negative_key = ResolverCache::negative_cache_key(q);
            if network_commit_guard
                .peek(&negative_key)
                .is_some_and(|entry| entry.generation == 0)
            {
                network_commit_guard.remove(&negative_key);
            }
            let mut cache = self
                .cache
                .network_positive_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if cache
                .as_ref()
                .is_none_or(|(epoch, _)| *epoch != query_network_generation)
            {
                *cache = Some((
                    query_network_generation,
                    hickory_resolver::ResponseCache::new(
                        4096,
                        hickory_resolver::TtlConfig::default(),
                    ),
                ));
            }
            if let Some((_, entries)) = cache.as_ref() {
                entries.insert(q.clone(), Ok(msg.clone()), Instant::now());
            }
        }
        drop(network_commit_guard);
        if self.cache.provider_epoch_network_generation.load(Relaxed)
            != query_network_generation
        {
            return Err(anyhow!(
                "network path changed during former-provider DNS query"
            ));
        }

        rv
    }

    pub(super) async fn provider_domain_generation(&self, domain: &str) -> u64 {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        *self
            .provider_domain_generations
            .read()
            .await
            .get(&domain)
            .unwrap_or(&0)
    }

    pub(super) async fn is_registered_provider_domain(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.provider_proxy_server_domains
            .read()
            .await
            .values()
            .any(|domains| domains.contains(&domain))
    }

    #[cfg(test)]
    pub(super) async fn ip_exchange(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        self.ip_exchange_with_provider_snapshot(message, false)
            .await
    }

    #[cfg(test)]
    pub(super) async fn ip_exchange_with_provider_snapshot(
        &self,
        message: &op::Message,
        provider_node_snapshot: bool,
    ) -> anyhow::Result<op::Message> {
        let mut used_dedicated_node_dns = false;
        self.ip_exchange_with_provider_snapshot_and_source(
            message,
            provider_node_snapshot,
            &mut used_dedicated_node_dns,
        )
        .await
    }

    #[instrument(skip_all, level = "trace")]
    async fn ip_exchange_with_provider_snapshot_and_source(
        &self,
        message: &op::Message,
        provider_node_snapshot: bool,
        used_dedicated_node_dns: &mut bool,
    ) -> anyhow::Result<op::Message> {
        self.reject_mixed_proxy_node_questions(message).await?;
        if self.proxy_node_resolver {
            // This resolver is the transport's dedicated proxy node DNS
            // bootstrap context. It must not go through generic main DNS.
            if let Some(domain) = EnhancedResolver::domain_name_of_message(message)
                && let Some(clients) =
                    self.proxy_server_nameserver_policy_for(&domain)
            {
                return self.exchange_node_addresses(clients, message).await;
            }
            return self.exchange_node_addresses(&self.main, message).await;
        }

        // Static proxy node domains do not change within this resolver and
        // retain their historical shared-cache behavior. Dynamic provider
        // domains can be added/removed between awaits, so only those require
        // a cache-isolated answer role.
        let live_provider_domain = if self.proxy_resolver.is_none() {
            // Most ordinary DNS queries have no configured dedicated node
            // pool. They must never acquire the provider registry lock.
            false
        } else if provider_node_snapshot {
            true
        } else if let Some(domain) =
            EnhancedResolver::domain_name_of_message(message)
        {
            self.is_registered_provider_domain(&domain).await
        } else {
            false
        };
        if let Some(proxy_resolver) = &self.proxy_resolver
            && let Some(domain) = EnhancedResolver::domain_name_of_message(message)
            && (live_provider_domain
                || self.proxy_server_domains.as_ref().is_some_and(
                    |static_domains| {
                        static_domains
                            .search(&domain.to_ascii_lowercase())
                            .is_some()
                    },
                ))
        {
            *used_dedicated_node_dns = true;
            debug!(
                "using proxy-server-nameserver for proxy server domain: {}",
                domain
            );
            if let Some(clients) = self.proxy_server_nameserver_policy_for(&domain) {
                debug!(
                    "using proxy-server-nameserver-policy for proxy domain: {}",
                    domain
                );
                return self.exchange_node_addresses(clients, message).await;
            }
            return self.exchange_node_addresses(proxy_resolver, message).await;
        }

        if let Some(matched) = self.policy.match_policy(message).await? {
            return self
                .batch_exchange_if_transport_usable(matched, message)
                .await;
        }

        if self.should_only_query_fallback(message) {
            return self
                .batch_exchange_if_transport_usable(
                    self.fallback.as_ref().unwrap(),
                    message,
                )
                .await;
        }

        let main_query =
            self.batch_exchange_if_transport_usable(&self.main, message);

        if self.fallback.is_none() {
            return main_query.await;
        }

        let fallback_query = self.batch_exchange_if_transport_usable(
            self.fallback.as_ref().unwrap(),
            message,
        );

        let main_result = main_query.await;
        if let Ok(main_response) = &main_result {
            let query = message
                .queries
                .first()
                .ok_or_else(|| anyhow!("invalid query"))?;
            let ip_list =
                Self::ip_list_of_message_for_type(main_response, query.query_type());
            // Any blocked address of the requested family requires fallback.
            if !ip_list.is_empty()
                && ip_list.iter().all(|ip| !self.should_ip_fallback(ip))
            {
                return main_result;
            }
        }

        fallback_query.await.map_err(|fallback_error| match main_result {
            Err(main_error) => anyhow!(
                "main DNS upstreams failed: {main_error}; fallback DNS upstreams failed: {fallback_error}"
            ),
            Ok(main_response) => anyhow!(
                "main DNS returned {} with no acceptable IP; fallback DNS upstreams failed: {fallback_error}",
                main_response.metadata.response_code
            ),
        })
    }

    fn should_only_query_fallback(&self, message: &op::Message) -> bool {
        if let (Some(_), Some(fallback_domain_filters)) =
            (&self.fallback, &self.fallback_domain_filters)
            && let Some(domain) = EnhancedResolver::domain_name_of_message(message)
        {
            for f in fallback_domain_filters.iter() {
                if f.apply(domain.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    fn should_ip_fallback(&self, ip: &net::IpAddr) -> bool {
        if let Some(filers) = &self.fallback_ip_filters {
            for f in filers.iter() {
                if f.apply(ip) {
                    return true;
                }
            }
        }
        false
    }

    // helpers
    pub(super) fn is_ip_request(q: &op::Query) -> bool {
        q.query_class() == rr::DNSClass::IN
            && (q.query_type() == rr::RecordType::A
                || q.query_type() == rr::RecordType::AAAA)
    }

    pub(super) fn domain_name_of_message(m: &op::Message) -> Option<String> {
        m.queries
            .first()
            .map(|x| x.name().to_ascii().trim_end_matches('.').to_owned())
    }

    pub(super) fn sanitize_proxy_node_answer(
        request: &op::Message,
        response: &mut op::Message,
    ) -> anyhow::Result<()> {
        let Some(query) = request.queries.first() else {
            return Err(anyhow!("invalid proxy node DNS question"));
        };
        if !Self::is_ip_request(query) {
            return Ok(());
        }
        let normalized = |name: &rr::Name| {
            name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
        };
        if let Some(echo) = response.queries.first()
            && (normalized(echo.name()) != normalized(query.name())
                || echo.query_type() != query.query_type()
                || echo.query_class() != query.query_class()
                || response.queries.len() != 1)
        {
            return Err(anyhow!("proxy node DNS response question mismatch"));
        }
        let had_address = response.answers.iter().any(|record| {
            matches!(record.data, rr::RData::A(_) | rr::RData::AAAA(_))
        });
        if response.metadata.response_code != op::ResponseCode::NoError {
            if had_address {
                return Err(anyhow!(
                    "unexpected address in negative proxy node DNS answer"
                ));
            }
            return Ok(());
        }
        let mut owner = normalized(query.name());
        let mut visited = std::collections::HashSet::new();
        let mut links = Vec::new();
        const MAX_CNAME_DEPTH: usize = 16;

        // A valid CNAME owner has one canonical target. Follow the chain
        // independent of RR order, reject loops/ambiguous target branches
        // and stop after a bounded depth even for hostile DNS responses.
        for depth in 0..=MAX_CNAME_DEPTH {
            if !visited.insert(owner.clone()) {
                return Err(anyhow!("proxy node DNS CNAME loop"));
            }
            let mut next: Option<String> = None;
            for record in &response.answers {
                if record.dns_class == query.query_class()
                    && normalized(&record.name) == owner
                    && let rr::RData::CNAME(target) = &record.data
                {
                    let destination = normalized(&target.0);
                    if destination.is_empty() {
                        // A DNS CNAME to "." is sometimes used as a
                        // sinkhole, not a usable proxy server endpoint.
                        return Err(anyhow!("invalid proxy node DNS CNAME target"));
                    }
                    if next.as_ref().is_some_and(|value| value != &destination) {
                        return Err(anyhow!(
                            "ambiguous proxy node DNS CNAME target"
                        ));
                    }
                    next = Some(destination);
                }
            }
            let Some(destination) = next else {
                break;
            };
            if depth == MAX_CNAME_DEPTH {
                return Err(anyhow!("proxy node DNS CNAME chain too deep"));
            }
            links.push((owner, destination.clone()));
            owner = destination;
        }

        let requested_type = query.query_type();
        let keep_answer = |record: &rr::Record| match &record.data {
            rr::RData::A(_) | rr::RData::AAAA(_) => {
                record.dns_class == query.query_class()
                    && record.record_type() == requested_type
                    && normalized(&record.name) == owner
            }
            rr::RData::CNAME(target) => {
                let source = normalized(&record.name);
                let destination = normalized(&target.0);
                record.dns_class == query.query_class()
                    && links
                        .iter()
                        .any(|(from, to)| from == &source && to == &destination)
            }
            _ => true,
        };
        // Keep authentication metadata intact. As with SRV glue, never
        // remove records from an answer that may be authenticated.
        let protected = |message: &op::Message| {
            message.metadata.authentic_data
                || message.metadata.checking_disabled
                || message.signature.is_some()
                || message
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.flags().dnssec_ok)
                || message
                    .all_sections()
                    .any(|record| record.record_type() == rr::RecordType::RRSIG)
        };
        if protected(request) || protected(response) {
            if !response.answers.iter().all(keep_answer) {
                return Err(anyhow!(
                    "cannot rewrite protected proxy node DNS answer"
                ));
            }
        } else {
            response.answers.retain(keep_answer);
        }

        if response.answers.iter().any(|record| match &record.data {
            rr::RData::A(ip) => ip.0.is_unspecified(),
            rr::RData::AAAA(ip) => ip.0.is_unspecified(),
            _ => false,
        }) {
            return Err(anyhow!(
                "unusable proxy node DNS address; refusing bootstrap"
            ));
        }
        let has_valid_ip = Self::has_positive_answer_for_query(query, response);
        if !links.is_empty() && !has_valid_ip {
            // A CNAME without its terminal A/AAAA must not enter the static
            // node positive cache as a nominally successful reply.
            return Err(anyhow!("proxy node DNS CNAME target unresolved"));
        }
        if had_address && !has_valid_ip {
            return Err(anyhow!("proxy node DNS answer owner mismatch"));
        }
        Ok(())
    }

    pub(super) fn has_positive_answer_for_query(
        query: &op::Query,
        response: &op::Message,
    ) -> bool {
        // A/AAAA queries need a matching address RR. An AAAA-only reply to
        // A must not win the upstream race or suppress fallback to a healthy
        // answer. Other DNS record types keep their existing semantics.
        if Self::is_ip_request(query) {
            response
                .answers
                .iter()
                .any(|answer| answer.record_type() == query.query_type())
        } else {
            !response.answers.is_empty()
        }
    }

    pub(super) fn ip_list_of_message_for_type(
        message: &op::Message,
        record_type: rr::RecordType,
    ) -> Vec<net::IpAddr> {
        message
            .answers
            .iter()
            .filter(|record| record.dns_class == rr::DNSClass::IN)
            .filter_map(|record| match (record_type, &record.data) {
                (rr::RecordType::A, rr::RData::A(v4)) => Some(net::IpAddr::V4(**v4)),
                (rr::RecordType::AAAA, rr::RData::AAAA(v6)) => {
                    Some(net::IpAddr::V6(**v6))
                }
                _ => None,
            })
            .collect()
    }

    pub(crate) fn ip_list_of_message(m: &op::Message) -> Vec<net::IpAddr> {
        m.answers
            .iter()
            .filter(|r| {
                r.record_type() == rr::RecordType::A
                    || r.record_type() == rr::RecordType::AAAA
            })
            .map(|r| match &r.data {
                rr::RData::A(v4) => net::IpAddr::V4(**v4),
                rr::RData::AAAA(v6) => net::IpAddr::V6(**v6),
                _ => unreachable!("should be only A/AAAA"),
            })
            .collect()
    }
}
