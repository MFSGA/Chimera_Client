//! Runtime Fake-IP mappings shared by active and replacement resolvers.
use super::ThreadSafeCacheFile;
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub(crate) fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// Result of trying to assign one address in a Fake-IP pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AssignmentResult {
    /// The address was assigned to the requested host.
    Assigned,
    /// The address is still occupied; `retry_at` is its next known reuse time.
    Occupied { retry_at: Option<Instant> },
}

// IPv4 keeps the original, unprefixed cache keys. ':' is not a DNS name character.
pub(super) fn host_key(host: &str, ipv6: bool) -> String {
    if ipv6 {
        format!("::chimera-fake-ip-v6::{host}")
    } else {
        host.to_owned()
    }
}

pub(crate) struct FakeIpStore {
    cache: ThreadSafeCacheFile,
    persistent: bool,
}

impl FakeIpStore {
    pub(crate) fn with_persistence(
        cache: ThreadSafeCacheFile,
        persistent: bool,
    ) -> Self {
        Self { cache, persistent }
    }

    #[cfg(test)]
    pub(crate) fn new(cache: ThreadSafeCacheFile) -> Self {
        Self::with_persistence(cache, true)
    }

    #[cfg(test)]
    pub(crate) fn in_memory() -> Self {
        Self::with_persistence(ThreadSafeCacheFile::in_memory(), false)
    }

    pub(crate) async fn get_by_host(
        &self,
        host: &str,
        family: IpFamily,
    ) -> Option<IpAddr> {
        self.cache.store.read().await.address_for(host, family)
    }

    pub(crate) async fn get_by_ip(&self, ip: IpAddr) -> Option<String> {
        let cache = self.cache.store.read().await;
        let host = cache.fake_ip_ip_to_host.get(&ip.to_string())?;
        (cache.address_for(host, IpFamily::of(ip)) == Some(ip)).then(|| host.clone())
    }

    pub(crate) async fn get_by_host_and_renew_lease(
        &self,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> Option<IpAddr> {
        let mut cache = self.cache.store.write().await;
        let ip = cache.address_for(host, family)?;
        let key = ip.to_string();
        if cache.fake_ip_ip_to_host.get(&key)?.as_str() != host {
            return None;
        }
        cache.renew_fake_ip_lease(
            &key,
            lease_duration,
            self.cache.fake_ip_write_mode(self.persistent),
        );
        Some(ip)
    }

    pub(crate) async fn unexpired_mappings(&self) -> Vec<IpAddr> {
        if !self.persistent {
            return Vec::new();
        }
        let include_disk = !self.cache.persisted_fake_ip_state_loaded();
        self.cache
            .store
            .read()
            .await
            .unexpired_fake_ip_mappings(include_disk)
    }

    #[cfg(test)]
    pub(crate) async fn put_by_ip(&self, ip: IpAddr, host: &str) {
        let mut cache = self.cache.store.write().await;
        cache.set_fake_ip_mapping_in(
            &ip.to_string(),
            &host_key(host, ip.is_ipv6()),
            host,
            ip.is_ipv6(),
            self.cache.fake_ip_write_mode(self.persistent),
        );
        self.cache.invalidate_fake_ip_exhaustion();
    }

    pub(crate) async fn try_assign(
        &self,
        ip: IpAddr,
        host: &str,
        lease_duration: Duration,
    ) -> AssignmentResult {
        let mut cache = self.cache.store.write().await;
        let mode = self.cache.fake_ip_write_mode(self.persistent);
        let result = cache.try_assign_fake_ip(ip, host, mode, lease_duration);
        if result == AssignmentResult::Assigned {
            self.cache.invalidate_fake_ip_exhaustion();
        }
        result
    }

    pub(crate) fn availability_generation(&self) -> u64 {
        self.cache.fake_ip_availability_generation()
    }

    pub(crate) async fn del_by_host(&self, host: &str, family: IpFamily) {
        self.cache
            .delete_fake_ip_by_host_family(
                host,
                family == IpFamily::V6,
                self.persistent,
            )
            .await;
    }
}
