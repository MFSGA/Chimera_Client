use std::{net::IpAddr, time::Duration};

use crate::app::profile::ThreadSafeCacheFile;

use super::{AssignmentResult, IpFamily};

pub struct FileStore {
    cache: ThreadSafeCacheFile,
    persistent: bool,
}

impl FileStore {
    #[cfg(test)]
    pub fn new(store: ThreadSafeCacheFile) -> Self {
        Self::with_persistence(store, true)
    }

    pub(crate) fn with_persistence(
        cache: ThreadSafeCacheFile,
        persistent: bool,
    ) -> Self {
        Self { cache, persistent }
    }

    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self::with_persistence(ThreadSafeCacheFile::in_memory(), false)
    }

    fn host_key(host: &str, family: IpFamily) -> String {
        match family {
            IpFamily::V4 => host.to_owned(),
            // ':' cannot occur in a DNS hostname, so this namespace cannot
            // collide with an IPv4 fake-IP mapping from older cache files.
            IpFamily::V6 => format!("::chimera-fake-ip-v6::{host}"),
        }
    }

    pub(super) async fn get_by_host(
        &self,
        host: &str,
        family: IpFamily,
    ) -> Option<IpAddr> {
        self.cache
            .get_fake_ip_by_host_key(&Self::host_key(host, family))
            .await
            .and_then(|ip| ip.parse().ok())
            .filter(|ip| IpFamily::of(*ip) == family)
    }

    pub(super) async fn get_by_host_and_renew_lease(
        &self,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> Option<IpAddr> {
        self.cache
            .get_fake_ip_by_host_and_renew_lease(
                &Self::host_key(host, family),
                host,
                family == IpFamily::V6,
                self.persistent,
                lease_duration,
            )
            .await
            .and_then(|ip| ip.parse().ok())
    }

    pub(super) async fn unexpired_mappings(&self) -> Vec<IpAddr> {
        if !self.persistent {
            Vec::new()
        } else {
            let include_unloaded_persisted =
                !self.cache.persisted_fake_ip_state_loaded();
            self.cache
                .unexpired_fake_ip_mappings(include_unloaded_persisted)
                .await
        }
    }

    pub(crate) async fn get_by_ip(&self, ip: IpAddr) -> Option<String> {
        let host = self.cache.get_fake_host_by_ip(&ip.to_string()).await?;
        (self.get_by_host(&host, IpFamily::of(ip)).await == Some(ip)).then_some(host)
    }

    #[cfg(test)]
    pub(super) async fn put_by_ip(&self, ip: IpAddr, host: &str) {
        let family = IpFamily::of(ip);
        self.cache
            .set_fake_ip_mapping_with_persistence(
                &ip.to_string(),
                &Self::host_key(host, family),
                host,
                family == IpFamily::V6,
                self.persistent,
            )
            .await;
    }

    pub(crate) async fn try_assign(
        &self,
        ip: IpAddr,
        host: &str,
        lease_duration: Duration,
    ) -> AssignmentResult {
        let family = IpFamily::of(ip);
        self.cache
            .try_assign_fake_ip_with_retry_at(
                &ip.to_string(),
                &Self::host_key(host, family),
                host,
                family == IpFamily::V6,
                self.persistent,
                lease_duration,
            )
            .await
    }

    pub(super) fn availability_generation(&self) -> u64 {
        self.cache.fake_ip_availability_generation()
    }

    pub(super) async fn del_by_host(&self, host: &str, family: IpFamily) {
        self.cache
            .delete_fake_ip_by_host_family(
                host,
                family == IpFamily::V6,
                self.persistent,
            )
            .await;
    }
}
