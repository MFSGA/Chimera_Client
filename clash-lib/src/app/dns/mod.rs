use async_trait::async_trait;

use std::fmt::Debug;

use hickory_proto::op;
use std::sync::Arc;

#[cfg(test)]
use mockall::automock;

pub(crate) mod bootstrap;
#[allow(dead_code)]
pub(crate) mod bootstrap_dialer;
#[allow(dead_code)]
pub(crate) mod bootstrap_socket;
pub(crate) mod bootstrap_topology;
// This preparatory observation API has no production consumer while
// policy-rules remain gated and provider provenance is unauthenticated.
#[allow(dead_code)]
pub(crate) mod bootstrap_provider;
pub mod config;
mod dhcp;
mod dns_client;
pub mod execution;
pub(crate) mod fakeip;
mod filters;
pub mod health;
mod helper;
pub mod isolation;
pub mod plan;
pub mod policy;
pub mod resolver;
mod rule_dispatch;
mod runtime;
mod server;
#[cfg(test)]
pub(crate) mod test_support;

pub use config::{Config, EdnsClientSubnet};
pub use health::{
    DnsGroupHealth, DnsHealthSnapshot, DnsHealthStatus, DnsUpstreamHealth,
};

pub use filters::PendingMmdb;
pub use rule_dispatch::{PendingOutboundManager, PendingRouter, RuleDispatch};

pub use resolver::{EnhancedResolver, SystemResolver, new as new_resolver};

pub use server::DnsRunner;
// Controller DNS queries also use Fake-IP policy when TUN is not compiled.
#[cfg(feature = "tun")]
pub(crate) use server::dns_error_response;
pub use server::exchange_with_resolver;

#[async_trait]
pub trait Client: Sync + Send + Debug {
    /// used to identify the client for logging
    fn id(&self) -> String;
    /// Configuration evidence only. No addresses or exchange contents.
    #[cfg(feature = "mcp")]
    fn privacy_profile(&self) -> health::PrivacyProfile {
        Default::default()
    }
    async fn exchange(&self, msg: &op::Message) -> anyhow::Result<op::Message>;

    /// Preserve normal resolution semantics while returning available physical path evidence.
    #[cfg(feature = "mcp")]
    async fn exchange_observed(
        &self,
        msg: &op::Message,
    ) -> anyhow::Result<(op::Message, Vec<crate::app::flow::NetworkPathId>)> {
        Ok((self.exchange(msg).await?, Vec::new()))
    }

    /// S04b-n strict-only capability. Return the physical socket IDs reported
    /// by the connection that carried *this response*, not a planned path.
    /// Other clients fail closed; the regular exchange method is unchanged.
    async fn exchange_with_socket_paths(
        &self,
        _: &op::Message,
    ) -> anyhow::Result<(op::Message, Vec<crate::app::flow::NetworkPathId>)> {
        anyhow::bail!("DNS client cannot report physical socket path evidence")
    }

    /// Drop any network-bound transport so the next query reconnects on the
    /// currently active network. Returns the number of live transports reset.
    async fn reset_transport(&self) -> anyhow::Result<u32> {
        Ok(0)
    }

    /// A batch-level timeout can cancel an in-flight exchange before it has
    /// returned. Observed clients account for that cancellation explicitly.
    fn mark_query_timeout(&self) {}
}

type ThreadSafeDNSClient = Arc<dyn Client>;

pub enum ResolverKind {
    Clash,
    System,
}

pub type ThreadSafeDNSResolver = Arc<dyn ClashResolver>;

/// A implementation of "anti-poisoning" Resolver
/// it can hold multiple clients in different protocols
/// each client can also hold a "default_resolver"
/// in case they need to resolve DoH in domain names etc.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ClashResolver: Sync + Send {
    async fn resolve(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::IpAddr>>;
    async fn resolve_all(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Vec<std::net::IpAddr>> {
        Ok(self.resolve(host, enhanced).await?.into_iter().collect())
    }
    async fn resolve_v4(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::Ipv4Addr>>;
    async fn resolve_v6(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::Ipv6Addr>>;

    async fn cached_for(&self, ip: std::net::IpAddr) -> Option<String>;

    /// Used for DNS Server
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message>;

    /// Only used for look up fake IP
    async fn reverse_lookup(&self, ip: std::net::IpAddr) -> Option<String>;
    async fn is_fake_ip(&self, ip: std::net::IpAddr) -> bool;
    async fn fake_ip_for_host(&self, host: &str) -> Option<std::net::IpAddr>;
    fn fake_ip_enabled(&self) -> bool;
    /// TTL for locally synthesized Fake-IP A/AAAA DNS answers, in seconds.
    /// Mihomo's default and minimum are one second.
    fn fake_ip_ttl(&self) -> u32 {
        1
    }
    fn fake_ip_v6_enabled(&self) -> bool {
        false
    }

    /// Whether SRV queries for Fake-IP domains may be forwarded with unsafe
    /// address additionals removed. Other service-discovery types retain the
    /// existing Fake-IP privacy behavior.
    fn safe_srv_enabled(&self) -> bool {
        false
    }

    /// Whether this hostname should receive synthetic DNS answers in fake-IP
    /// mode. Implementations with a fake-IP filter can override this to keep
    /// explicitly skipped hostnames on real DNS answers.
    async fn should_fake_ip(&self, _host: &str) -> bool {
        self.fake_ip_enabled()
    }

    /// Optional resolver used for the final DNS lookup of DIRECT outbounds.
    /// Routing/classification continues to use the primary resolver.
    fn direct_resolver(&self) -> Option<ThreadSafeDNSResolver> {
        None
    }

    /// Refresh the exact proxy endpoint hostnames belonging to a provider.
    /// The default keeps external/legacy resolver implementations compatible.
    /// EnhancedResolver uses this to select dedicated node DNS for provider
    /// endpoints before newly fetched nodes become connectable.
    async fn replace_proxy_provider_dns_domains(
        &self,
        _provider: &str,
        _domains: Vec<String>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn ipv6(&self) -> bool;
    fn set_ipv6(&self, enable: bool);

    /// Whether the DNS section itself permits AAAA responses. The effective
    /// response policy must also honor the root-level global IPv6 setting.
    fn dns_ipv6(&self) -> bool {
        self.ipv6()
    }

    /// Synchronously invalidate managed transports before an asynchronous reset
    /// can be cancelled. Legacy/system resolvers have no managed state.
    fn invalidate_transports(&self) {}

    /// Withhold DNS answers and outbound lookups from a prepared but
    /// uncommitted runtime. Legacy/system implementations keep their default
    /// behavior; enhanced resolvers enforce an internal publication gate.
    /// Background probes can dial an IP literal without invoking DNS. The
    /// runtime still needs a synchronous publication/retirement gate before
    /// these probes reach a socket. Legacy resolver implementations keep
    /// the original probe behavior.
    fn permits_background_egress(&self) -> bool {
        true
    }

    fn pause_publication(&self) {}

    /// Make a prepared DNS owner active after the runtime swap commits.
    fn publish(&self) {}

    /// Permanently revoke access to this resolver when a replacement runtime
    /// becomes active. Unlike a transient transport invalidation, retirement
    /// must not be undone by a later network reset. Legacy implementations
    /// fall back to their existing invalidation contract.
    fn retire(&self) {
        self.invalidate_transports();
    }

    /// Drop all live upstream transports owned by this resolver. The resolver
    /// remains usable and reconnects lazily on the next query.
    async fn reset_transports(&self) -> anyhow::Result<u32> {
        Ok(0)
    }

    fn kind(&self) -> ResolverKind;

    /// Passive observations of real upstream exchanges. System DNS has no
    /// managed upstreams and returns None.
    fn dns_health_snapshot(&self) -> Option<DnsHealthSnapshot> {
        None
    }

    /// Overall passive health, or Disabled when the resolver has no tracker.
    fn dns_health_status(&self) -> DnsHealthStatus {
        self.dns_health_snapshot()
            .map_or(DnsHealthStatus::Disabled, |snapshot| snapshot.status)
    }
}

/// IP literals bypass DNS, but must still respect the global IPv6 policy.
fn checked_ip_literal(
    host: &str,
    ipv6: bool,
) -> anyhow::Result<Option<std::net::IpAddr>> {
    let ip = host.parse::<std::net::IpAddr>().ok();
    if !ipv6 && ip.is_some_and(|ip| ip.is_ipv6()) {
        return Err(crate::Error::DNSError(format!(
            "IPv6 is disabled; cannot resolve IPv6 literal `{host}`"
        ))
        .into());
    }
    Ok(ip)
}
