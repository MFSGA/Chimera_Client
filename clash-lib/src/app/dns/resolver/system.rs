use std::{net::IpAddr, sync::atomic::AtomicBool};

use crate::{
    Error,
    app::dns::{ClashResolver, ResolverKind, checked_ip_literal},
};
use async_trait::async_trait;
use hickory_proto::rr::RecordType;
use rand::seq::IteratorRandom;
use tracing::debug;

/// libc getaddrinfo normally handles system lookups. Static glibc uses
/// Hickory to avoid loading NSS modules into a statically linked executable.
pub struct SystemResolver {
    #[cfg(all(target_feature = "crt-static", target_env = "gnu"))]
    inner: hickory_resolver::TokioResolver,
    ipv6: AtomicBool,
    dns_ipv6: bool,
    // System lookups can bypass managed DNS transports, so staged control
    // plane owners must also reject lookups until the runtime publishes.
    published: AtomicBool,
    retired: AtomicBool,
}

impl SystemResolver {
    pub fn new(ipv6: bool) -> anyhow::Result<Self> {
        Self::new_with_ipv6(ipv6, ipv6)
    }

    pub fn new_with_ipv6(global_ipv6: bool, dns_ipv6: bool) -> anyhow::Result<Self> {
        debug!(
            "creating system resolver with global_ipv6={} dns_ipv6={}",
            global_ipv6, dns_ipv6
        );
        Ok(Self {
            #[cfg(all(target_feature = "crt-static", target_env = "gnu"))]
            inner: hickory_resolver::TokioResolver::builder_tokio()?.build()?,
            ipv6: AtomicBool::new(global_ipv6),
            dns_ipv6,
            published: AtomicBool::new(true),
            retired: AtomicBool::new(false),
        })
    }

    fn ensure_published(&self) -> anyhow::Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.retired.load(SeqCst) {
            anyhow::bail!("system DNS resolver permanently retired");
        }
        if !self.published.load(SeqCst) {
            anyhow::bail!("system DNS resolver not yet published");
        }
        Ok(())
    }

    #[cfg(not(all(target_feature = "crt-static", target_env = "gnu")))]
    async fn lookup(
        &self,
        host: &str,
        _: Option<RecordType>,
    ) -> anyhow::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host(format!("{host}:0"))
            .await?
            .map(|addr| addr.ip())
            .collect())
    }

    #[cfg(all(target_feature = "crt-static", target_env = "gnu"))]
    async fn lookup(
        &self,
        host: &str,
        kind: Option<RecordType>,
    ) -> anyhow::Result<Vec<IpAddr>> {
        if let Some(kind) = kind {
            let reply = self.inner.lookup(host, kind).await?;
            return Ok(reply
                .answers()
                .iter()
                .filter_map(|record| record.data.ip_addr())
                .collect());
        }
        Ok(self.inner.lookup_ip(host).await?.iter().collect())
    }

    async fn addresses(
        &self,
        host: &str,
        kind: Option<RecordType>,
    ) -> anyhow::Result<Vec<IpAddr>> {
        self.ensure_published()?;
        if kind == Some(RecordType::AAAA) && !self.ipv6() {
            return Err(Error::DNSError("IPv6 is disabled".into()).into());
        }
        if let Some(ip) = checked_ip_literal(host, self.ipv6())? {
            return Ok(vec![ip]);
        }

        let mut addresses = match self.lookup(host, kind).await {
            Err(error) if kind.is_none() && !self.ipv6() => {
                return Err(Error::DNSError(format!(
                    "IPv6 is disabled; IPv4 lookup for hostname `{host}` failed: {error}"
                ))
                .into());
            }
            result => result?,
        };
        self.ensure_published()?;
        // Family-specific callers filter their own answers and may return
        // None. The general lookup reports a missing IPv4 address explicitly.
        if kind.is_none() && !self.ipv6() {
            addresses.retain(IpAddr::is_ipv4);
            if addresses.is_empty() {
                return Err(Error::DNSError(format!(
                    "IPv6 is disabled and hostname `{host}` has no IPv4 address"
                ))
                .into());
            }
        }
        Ok(addresses)
    }
}

#[async_trait]
impl ClashResolver for SystemResolver {
    async fn resolve(&self, host: &str, _: bool) -> anyhow::Result<Option<IpAddr>> {
        Ok(self
            .addresses(host, None)
            .await?
            .into_iter()
            .choose(&mut rand::rng()))
    }

    async fn resolve_all(&self, host: &str, _: bool) -> anyhow::Result<Vec<IpAddr>> {
        let mut addresses = self.addresses(host, None).await?;
        addresses.sort_unstable();
        addresses.dedup();
        Ok(addresses)
    }

    async fn resolve_v4(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Option<std::net::Ipv4Addr>> {
        Ok(self
            .addresses(host, Some(RecordType::A))
            .await?
            .into_iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(ip) => Some(ip),
                _ => None,
            })
            .choose(&mut rand::rng()))
    }

    async fn resolve_v6(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Option<std::net::Ipv6Addr>> {
        Ok(self
            .addresses(host, Some(RecordType::AAAA))
            .await?
            .into_iter()
            .filter_map(|ip| match ip {
                IpAddr::V6(ip) => Some(ip),
                _ => None,
            })
            .choose(&mut rand::rng()))
    }

    async fn cached_for(&self, _: IpAddr) -> Option<String> {
        None
    }

    async fn exchange(
        &self,
        _: &hickory_proto::op::Message,
    ) -> anyhow::Result<hickory_proto::op::Message> {
        Err(anyhow::anyhow!(
            "system resolver does not support advanced dns features, please enable \
             the dns server in your config"
        ))
    }

    fn permits_background_egress(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        !self.retired.load(SeqCst) && self.published.load(SeqCst)
    }

    fn pause_publication(&self) {
        self.published
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    fn publish(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        if !self.retired.load(SeqCst) {
            self.published.store(true, SeqCst);
        }
    }

    fn retire(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        self.retired.store(true, SeqCst);
        self.published.store(false, SeqCst);
    }

    fn ipv6(&self) -> bool {
        self.ipv6.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_ipv6(&self, val: bool) {
        self.ipv6.store(val, std::sync::atomic::Ordering::Relaxed);
    }

    fn dns_ipv6(&self) -> bool {
        self.dns_ipv6
    }

    fn kind(&self) -> ResolverKind {
        ResolverKind::System
    }

    fn fake_ip_enabled(&self) -> bool {
        false
    }

    async fn is_fake_ip(&self, _: IpAddr) -> bool {
        false
    }

    async fn reverse_lookup(&self, _: IpAddr) -> Option<String> {
        None
    }

    async fn fake_ip_for_host(&self, _: &str) -> Option<IpAddr> {
        None
    }
}

#[cfg(test)]
mod tests {
    use crate::app::dns::{ClashResolver, resolver::SystemResolver};
    use std::net::IpAddr;

    #[tokio::test]
    async fn staged_system_resolver_must_not_bypass_publication_with_ip_literals() {
        let resolver = SystemResolver::new(false).unwrap();
        assert!(resolver.permits_background_egress());
        resolver.pause_publication();
        assert!(!resolver.permits_background_egress());
        assert!(
            resolver.resolve("127.0.0.1", false).await.is_err(),
            "staged system resolver must not return literal addresses"
        );
        assert!(resolver.resolve_all("127.0.0.1", false).await.is_err());
        assert!(resolver.resolve_v4("127.0.0.1", false).await.is_err());
        resolver.publish();
        assert!(resolver.permits_background_egress());
        assert_eq!(
            resolver.resolve("127.0.0.1", false).await.unwrap(),
            Some("127.0.0.1".parse().unwrap())
        );
        resolver.retire();
        resolver.publish();
        assert!(!resolver.permits_background_egress());
        assert!(
            resolver.resolve("127.0.0.1", false).await.is_err(),
            "retired system resolver must never re-open after late publish"
        );
    }

    #[tokio::test]
    async fn test_system_resolver_default_config() {
        let resolver = SystemResolver::new(false).unwrap();
        let response = resolver.resolve("localhost", false).await.unwrap().unwrap();
        assert!(response.is_ipv4());
        let all = resolver.resolve_all("localhost", false).await.unwrap();
        assert!(all.contains(&response));
        assert!(all.iter().all(IpAddr::is_ipv4));
        assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[tokio::test]
    async fn system_literal_lookups_respect_family_and_publication() {
        let resolver = SystemResolver::new(true).unwrap();
        assert_eq!(resolver.resolve_v4("::1", false).await.unwrap(), None);
        assert_eq!(resolver.resolve_v6("127.0.0.1", false).await.unwrap(), None);
        assert_eq!(
            resolver.resolve_all("::1", false).await.unwrap(),
            vec![IpAddr::from(std::net::Ipv6Addr::LOCALHOST)]
        );
        resolver.retire();
        assert!(resolver.resolve_v6("::1", false).await.is_err());
        assert!(resolver.resolve_all("::1", false).await.is_err());
    }

    #[tokio::test]
    async fn ipv6_literal_is_rejected_when_disabled() {
        let resolver = SystemResolver::new(false).unwrap();
        assert!(resolver.resolve_all("2001:db8::1", false).await.is_err());
        assert!(resolver.resolve_v4("2001:db8::1", false).await.is_err());
        assert!(resolver.resolve_v6("2001:db8::1", false).await.is_err());
        let error = resolver
            .resolve("2001:db8::1", false)
            .await
            .expect_err("IPv6 literal must not bypass the global setting");
        assert!(error.to_string().contains("IPv6 is disabled"));
    }

    #[tokio::test]
    async fn global_ipv6_can_resolve_literals_when_dns_aaaa_is_disabled() {
        let resolver = SystemResolver::new_with_ipv6(true, false).unwrap();
        assert!(resolver.ipv6());
        assert!(!resolver.dns_ipv6());
        assert_eq!(
            resolver.resolve("2001:db8::1", false).await.unwrap(),
            Some("2001:db8::1".parse().unwrap())
        );
    }
}
