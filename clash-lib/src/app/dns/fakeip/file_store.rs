use std::{net::IpAddr, time::Duration};

use async_trait::async_trait;

use crate::app::profile::ThreadSafeCacheFile;

use super::{IpFamily, Store};

pub struct FileStore(ThreadSafeCacheFile);

impl FileStore {
    pub fn new(store: ThreadSafeCacheFile) -> Self {
        Self(store)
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
        self.0
            .get_fake_ip_by_host_key(&Self::host_key(host, family))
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
        self.0
            .get_fake_ip_by_host_and_renew_lease(
                &Self::host_key(host, family),
                host,
                family == IpFamily::V6,
                lease_duration,
            )
            .await
            .and_then(|ip| ip.parse().ok())
    }

    #[cfg(test)]
    async fn pub_by_host(
        &mut self,
        host: &str,
        family: IpFamily,
        ip: std::net::IpAddr,
    ) {
        self.0
            .set_host_to_ip(&Self::host_key(host, family), &ip.to_string())
            .await;
    }

    async fn get_by_ip(&mut self, ip: std::net::IpAddr) -> Option<String> {
        let host = self.0.get_fake_host_by_ip(&ip.to_string()).await?;
        (self.get_by_host(&host, IpFamily::of(ip)).await == Some(ip)).then_some(host)
    }

    #[cfg(test)]
    async fn put_by_ip(&mut self, ip: std::net::IpAddr, host: &str) {
        let family = IpFamily::of(ip);
        self.0
            .set_fake_ip_mapping(
                &ip.to_string(),
                &Self::host_key(host, family),
                host,
                family == IpFamily::V6,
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
        if IpFamily::of(ip) != family {
            return false;
        }
        self.0
            .try_assign_fake_ip(
                &ip.to_string(),
                &Self::host_key(host, family),
                host,
                family == IpFamily::V6,
                lease_duration,
            )
            .await
    }

    async fn del_by_host(&mut self, host: &str, family: IpFamily) {
        self.0
            .delete_fake_ip_by_host_family(host, family == IpFamily::V6)
            .await;
    }

    async fn exist(&mut self, ip: std::net::IpAddr) -> bool {
        self.get_by_ip(ip).await.is_some()
    }

    async fn copy_to(&self, #[allow(unused)] store: &mut Box<dyn Store>) {
        // NO-OP
    }
}
