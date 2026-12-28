use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;

use super::{AssignmentResult, IpFamily, Store};

pub struct InMemStore {
    itoh: HashMap<IpAddr, String>,
    htoi: HashMap<(String, IpFamily), IpAddr>,
    leases: HashMap<IpAddr, Option<Instant>>,
    assign_attempt_counter: Option<Arc<AtomicUsize>>,
    availability_generation: u64,
}

impl InMemStore {
    /// Creates a bidirectional mapping store with an initial allocation hint.
    /// Mappings are not evicted; `FakeDns` bounds growth by its address pool.
    pub fn new(initial_capacity: usize) -> Self {
        Self {
            itoh: HashMap::with_capacity(initial_capacity),
            htoi: HashMap::with_capacity(initial_capacity),
            leases: HashMap::with_capacity(initial_capacity),
            assign_attempt_counter: None,
            availability_generation: 0,
        }
    }

    #[cfg(test)]
    pub fn with_assign_attempt_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
        self.assign_attempt_counter = Some(counter);
        self
    }

    /// Insert or update a bidirectional mapping `host <-> ip`, ensuring that
    /// any old conflicting associations for either the host or the IP are
    /// purged.
    fn insert_pair(&mut self, host: &str, family: IpFamily, ip: IpAddr) {
        if let Some(old_host) = self.itoh.remove(&ip)
            && old_host != host
        {
            self.htoi.remove(&(old_host, family));
        }
        let key = (host.to_string(), family);
        if let Some(old_ip) = self.htoi.remove(&key)
            && old_ip != ip
        {
            self.itoh.remove(&old_ip);
        }
        self.itoh.insert(ip, host.to_string());
        self.htoi.insert(key, ip);
        self.availability_generation = self.availability_generation.wrapping_add(1);
    }

    fn renew_lease(
        &mut self,
        ip: IpAddr,
        lease_duration: Duration,
    ) -> Option<Instant> {
        let now = Instant::now();
        let requested_deadline = now.checked_add(lease_duration);
        let deadline = match self.leases.get(&ip).copied() {
            Some(None) => None,
            Some(Some(existing)) => {
                requested_deadline.map(|requested| existing.max(requested))
            }
            None => requested_deadline,
        };
        self.leases.insert(ip, deadline);
        deadline
    }
}

#[async_trait]
impl Store for InMemStore {
    async fn get_by_host(&mut self, host: &str, family: IpFamily) -> Option<IpAddr> {
        let key = (host.to_string(), family);
        let ip = *self.htoi.get(&key)?;
        // Cross-check: if itoh doesn't map this IP back to the same host,
        // the entry is stale. Treat it as a miss and clean up.
        if self.itoh.get(&ip).map(|h| h.as_str()) != Some(host)
            || IpFamily::of(ip) != family
        {
            self.htoi.remove(&key);
            return None;
        }
        Some(ip)
    }

    async fn get_by_host_and_renew_lease(
        &mut self,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> Option<IpAddr> {
        let ip = self.get_by_host(host, family).await?;
        self.renew_lease(ip, lease_duration);
        Some(ip)
    }

    async fn unexpired_mappings(&mut self) -> Vec<IpAddr> {
        let now = Instant::now();
        self.itoh
            .iter()
            .filter_map(|(ip, host)| {
                let is_consistent = self
                    .htoi
                    .get(&(host.clone(), IpFamily::of(*ip)))
                    .is_some_and(|mapped_ip| mapped_ip == ip);
                let lease_is_active = match self.leases.get(ip).copied() {
                    Some(Some(expires_at)) => expires_at > now,
                    Some(None) | None => true,
                };
                (is_consistent && lease_is_active).then_some(*ip)
            })
            .collect()
    }

    #[cfg(test)]
    async fn pub_by_host(&mut self, host: &str, family: IpFamily, ip: IpAddr) {
        self.insert_pair(host, family, ip);
    }

    async fn get_by_ip(&mut self, ip: IpAddr) -> Option<String> {
        let host = self.itoh.get(&ip)?;
        // Cross-check: if htoi doesn't map this host back to the same IP,
        // the entry is stale.
        if self.htoi.get(&(host.clone(), IpFamily::of(ip))).copied() != Some(ip) {
            self.itoh.remove(&ip);
            self.availability_generation =
                self.availability_generation.wrapping_add(1);
            return None;
        }
        Some(host.clone())
    }

    #[cfg(test)]
    async fn put_by_ip(&mut self, ip: IpAddr, host: &str) {
        self.insert_pair(host, IpFamily::of(ip), ip);
    }

    async fn try_assign(
        &mut self,
        ip: IpAddr,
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
        ip: IpAddr,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> AssignmentResult {
        if let Some(counter) = &self.assign_attempt_counter {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        let key = (host.to_string(), family);
        let current_host = self.itoh.get(&ip).map(String::as_str);
        let current_ip = self.htoi.get(&key).copied();

        if current_host == Some(host) && current_ip == Some(ip) {
            self.renew_lease(ip, lease_duration);
            return AssignmentResult::Assigned;
        }

        let ip_is_referenced = current_host.is_some() || current_ip == Some(ip);
        let now = Instant::now();
        match self.leases.get(&ip).copied() {
            Some(None) => {
                return AssignmentResult::Occupied { retry_at: None };
            }
            Some(Some(expires_at)) if expires_at > now => {
                return AssignmentResult::Occupied {
                    retry_at: Some(expires_at),
                };
            }
            None if ip_is_referenced => {
                return AssignmentResult::Occupied {
                    retry_at: self.renew_lease(ip, lease_duration),
                };
            }
            _ => {}
        }

        self.insert_pair(host, family, ip);
        self.renew_lease(ip, lease_duration);
        AssignmentResult::Assigned
    }

    async fn availability_generation(&mut self) -> Option<u64> {
        Some(self.availability_generation)
    }

    async fn del_by_host(&mut self, host: &str, family: IpFamily) {
        if let Some(ip) = self.htoi.remove(&(host.to_string(), family))
            && self.itoh.get(&ip).map(String::as_str) == Some(host)
        {
            self.itoh.remove(&ip);
            self.availability_generation =
                self.availability_generation.wrapping_add(1);
        }
    }

    async fn exist(&mut self, ip: IpAddr) -> bool {
        // An IP exists only if both forward and reverse mappings agree.
        self.itoh.get(&ip).is_some_and(|host| {
            self.htoi.get(&(host.clone(), IpFamily::of(ip))).copied() == Some(ip)
        })
    }

    async fn copy_to(&self, #[allow(unused)] store: &mut Box<dyn Store>) {
        // TODO: copy
        // NOTE: use file based persistence store
    }
}

#[cfg(test)]
mod tests {
    use std::{net::IpAddr, time::Duration};

    use super::{InMemStore, IpFamily, Store};

    #[tokio::test]
    async fn reassigning_host_removes_old_ip_mapping() {
        let mut store = InMemStore::new(8);
        let first: IpAddr = "198.18.0.2".parse().unwrap();
        let second: IpAddr = "198.18.0.3".parse().unwrap();

        store.put_by_ip(first, "example.com").await;
        store.put_by_ip(second, "example.com").await;

        assert_eq!(
            store.get_by_host("example.com", IpFamily::V4).await,
            Some(second)
        );
        assert_eq!(store.get_by_ip(first).await, None);
        assert_eq!(
            store.get_by_ip(second).await.as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test]
    async fn reassigning_ip_removes_old_host_mapping() {
        let mut store = InMemStore::new(8);
        let ip: IpAddr = "198.18.0.2".parse().unwrap();

        store.pub_by_host("old.example", IpFamily::V4, ip).await;
        store.pub_by_host("new.example", IpFamily::V4, ip).await;

        assert_eq!(store.get_by_host("old.example", IpFamily::V4).await, None);
        assert_eq!(
            store.get_by_host("new.example", IpFamily::V4).await,
            Some(ip)
        );
        assert_eq!(store.get_by_ip(ip).await.as_deref(), Some("new.example"));
    }

    #[tokio::test]
    async fn shorter_renewal_does_not_shorten_existing_ip_lease() {
        let mut store = InMemStore::new(1);
        let ip: IpAddr = "198.18.0.2".parse().unwrap();

        assert!(
            store
                .try_assign(
                    ip,
                    "first.example",
                    IpFamily::V4,
                    Duration::from_millis(300),
                )
                .await
        );
        assert_eq!(
            store
                .get_by_host_and_renew_lease(
                    "first.example",
                    IpFamily::V4,
                    Duration::from_millis(20),
                )
                .await,
            Some(ip)
        );

        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(
            !store
                .try_assign(
                    ip,
                    "second.example",
                    IpFamily::V4,
                    Duration::from_millis(20),
                )
                .await,
            "a lower configured TTL must not revoke an earlier longer answer"
        );

        tokio::time::sleep(Duration::from_millis(160)).await;
        assert!(
            store
                .try_assign(
                    ip,
                    "second.example",
                    IpFamily::V4,
                    Duration::from_millis(20),
                )
                .await
        );
    }
}
