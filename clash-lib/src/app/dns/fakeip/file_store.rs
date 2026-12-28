use std::{net::IpAddr, time::Duration};

use async_trait::async_trait;

use crate::app::profile::ThreadSafeCacheFile;

use super::{AssignmentResult, IpFamily, Store};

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

    fn host_key(host: &str, family: IpFamily) -> String {
        match family {
            IpFamily::V4 => host.to_owned(),
            // ':' cannot occur in a DNS hostname, so this namespace cannot
            // collide with an IPv4 fake-IP mapping from older cache files.
            IpFamily::V6 => format!("::chimera-fake-ip-v6::{host}"),
        }
    }
}

#[async_trait]
impl Store for FileStore {
    async fn get_by_host(
        &mut self,
        host: &str,
        family: IpFamily,
    ) -> Option<std::net::IpAddr> {
        self.cache
            .get_fake_ip_by_host_key(&Self::host_key(host, family), self.persistent)
            .await
            .and_then(|ip| ip.parse().ok())
            .filter(|ip| IpFamily::of(*ip) == family)
    }

    async fn get_by_host_and_renew_lease(
        &mut self,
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

    async fn unexpired_mappings(&mut self) -> Vec<IpAddr> {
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

    #[cfg(test)]
    async fn pub_by_host(
        &mut self,
        host: &str,
        family: IpFamily,
        ip: std::net::IpAddr,
    ) {
        self.cache
            .set_host_to_ip(&Self::host_key(host, family), &ip.to_string())
            .await;
    }

    async fn get_by_ip(&mut self, ip: std::net::IpAddr) -> Option<String> {
        let host = self
            .cache
            .get_fake_host_by_ip(&ip.to_string(), self.persistent)
            .await?;
        (self.get_by_host(&host, IpFamily::of(ip)).await == Some(ip)).then_some(host)
    }

    #[cfg(test)]
    async fn put_by_ip(&mut self, ip: std::net::IpAddr, host: &str) {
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

    async fn try_assign(
        &mut self,
        ip: std::net::IpAddr,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> bool {
        matches!(
            self.try_assign_with_retry_at(ip, host, family, lease_duration)
                .await,
            AssignmentResult::Assigned
        )
    }

    async fn try_assign_with_retry_at(
        &mut self,
        ip: std::net::IpAddr,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> AssignmentResult {
        if IpFamily::of(ip) != family {
            return AssignmentResult::Occupied { retry_at: None };
        }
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

    async fn availability_generation(&mut self) -> Option<u64> {
        Some(self.cache.fake_ip_availability_generation())
    }

    async fn del_by_host(&mut self, host: &str, family: IpFamily) {
        self.cache
            .delete_fake_ip_by_host_family(
                host,
                family == IpFamily::V6,
                self.persistent,
            )
            .await;
    }

    async fn exist(&mut self, ip: std::net::IpAddr) -> bool {
        self.get_by_ip(ip).await.is_some()
    }

    async fn copy_to(&self, #[allow(unused)] store: &mut Box<dyn Store>) {
        // NO-OP
    }
}
