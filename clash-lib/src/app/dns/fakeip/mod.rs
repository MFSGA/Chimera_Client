use std::{
    collections::HashSet,
    net,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{Error, common::trie, config::def::FakeIpFilterMode};

use async_trait::async_trait;
use byteorder::{BigEndian, ByteOrder};
use tokio::sync::RwLock;
use tracing::info;

mod file_store;
#[cfg(test)]
mod mem_store;

pub use file_store::FileStore;
#[cfg(test)]
pub use mem_store::InMemStore;

pub struct Opts {
    pub ipnet: ipnet::IpNet,
    pub skipped_hostnames: Option<trie::StringTrie<bool>>,
    pub store: Box<dyn Store>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    fn of(ip: net::IpAddr) -> Self {
        match ip {
            net::IpAddr::V4(_) => Self::V4,
            net::IpAddr::V6(_) => Self::V6,
        }
    }
}

/// Result of trying to assign one address in a Fake-IP pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignmentResult {
    /// The address was assigned to the requested host.
    Assigned,
    /// The address is still occupied; `retry_at` is its next known reuse time.
    Occupied { retry_at: Option<Instant> },
}

#[async_trait]
pub trait Store: Sync + Send {
    async fn get_by_host(
        &mut self,
        host: &str,
        family: IpFamily,
    ) -> Option<net::IpAddr>;
    async fn get_by_host_and_renew_lease(
        &mut self,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> Option<net::IpAddr>;
    async fn unexpired_mappings(&mut self) -> Vec<net::IpAddr>;
    #[cfg(test)]
    async fn pub_by_host(&mut self, host: &str, family: IpFamily, ip: net::IpAddr);
    async fn get_by_ip(&mut self, ip: net::IpAddr) -> Option<String>;
    #[cfg(test)]
    async fn put_by_ip(&mut self, ip: net::IpAddr, host: &str);
    async fn try_assign(
        &mut self,
        ip: net::IpAddr,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> bool;
    /// Assign an address and report when a busy address may become reusable.
    /// The default treats a failed legacy assignment as immediately retryable,
    /// so stores without lease deadlines cannot cache pool exhaustion.
    async fn try_assign_with_retry_at(
        &mut self,
        ip: net::IpAddr,
        host: &str,
        family: IpFamily,
        lease_duration: Duration,
    ) -> AssignmentResult {
        if self.try_assign(ip, host, family, lease_duration).await {
            AssignmentResult::Assigned
        } else {
            AssignmentResult::Occupied {
                retry_at: Some(Instant::now()),
            }
        }
    }
    /// A generation that changes when stored mappings may free or occupy slots.
    /// Returning `None` disables saturation caching for custom stores.
    async fn availability_generation(&mut self) -> Option<u64> {
        None
    }
    async fn del_by_host(&mut self, host: &str, family: IpFamily);
    async fn exist(&mut self, ip: net::IpAddr) -> bool;
    async fn copy_to(&self, store: &mut Box<dyn Store>);
}

pub type ThreadSafeFakeDns = Arc<RwLock<FakeDns>>;

pub struct FakeDns {
    range: PoolRange,
    #[allow(dead_code)]
    gateway: u32,
    cursor: u32,
    reserved_ips: Vec<net::IpAddr>,
    lease_duration: Duration,
    skipped_hostnames: Option<trie::StringTrie<bool>>,
    filter_mode: FakeIpFilterMode,
    ipnet: ipnet::IpNet,
    store: Box<dyn Store>,
    pool_exhaustion: Option<PoolExhaustion>,
}

#[derive(Clone, Copy)]
struct PoolExhaustion {
    generation: u64,
    retry_at: Option<Instant>,
}

#[derive(Clone, Copy)]
enum PoolRange {
    V4 { first: u32, capacity: u32 },
    V6 { first: u128, capacity: u32 },
}

impl FakeDns {
    /// Maximum supported number of fake-IP addresses in a configured range.
    /// The default /16 fits, while in-memory mappings remain bounded.
    const MAX_CAPACITY: u32 = 65_533;

    fn validated_range(
        ipnet: &ipnet::IpNet,
        expected_family: IpFamily,
    ) -> Result<(PoolRange, u32), Error> {
        match (ipnet, expected_family) {
            (ipnet::IpNet::V4(_), IpFamily::V6) => {
                return Err(Error::InvalidConfig(
                    "fake-ip-range6 must be an IPv6 subnet".to_string(),
                ));
            }
            (ipnet::IpNet::V6(_), IpFamily::V4) => {
                return Err(Error::InvalidConfig(
                    "fake-ip-range must be an IPv4 subnet".to_string(),
                ));
            }
            _ => {}
        }

        match ipnet {
            ipnet::IpNet::V4(network) => {
                if network.prefix_len() > 30 {
                    return Err(Error::InvalidConfig(
                        "fake-ip-range must contain a network address, a gateway, at \
                         least one allocatable address, and a broadcast address"
                            .to_string(),
                    ));
                }

                let network_addr = Self::ip_to_uint(&network.network());
                let broadcast = Self::ip_to_uint(&network.broadcast());
                let capacity = broadcast - (network_addr + 2);
                if capacity > Self::MAX_CAPACITY {
                    return Err(Error::InvalidConfig(format!(
                        "fake-ip-range capacity {capacity} exceeds the supported limit {}",
                        Self::MAX_CAPACITY
                    )));
                }
                Ok((
                    PoolRange::V4 {
                        first: network_addr + 2,
                        capacity,
                    },
                    network_addr + 1,
                ))
            }
            ipnet::IpNet::V6(network) => {
                let network_address = network.network();
                if network_address.is_unspecified()
                    || network_address.is_loopback()
                    || network_address.is_multicast()
                    || network_address.is_unicast_link_local()
                {
                    return Err(Error::InvalidConfig(
                        "fake-ip-range6 must be a non-reserved IPv6 subnet"
                            .to_string(),
                    ));
                }
                let host_bits = 128 - network.prefix_len();
                if host_bits == 0 {
                    return Err(Error::InvalidConfig(
                        "fake-ip-range6 must contain at least one allocatable address"
                            .to_string(),
                    ));
                }

                let address_count = if host_bits == 128 {
                    u128::MAX
                } else {
                    1_u128 << host_bits
                };
                let capacity = address_count
                    .saturating_sub(1)
                    .min(Self::MAX_CAPACITY as u128)
                    as u32;
                let first =
                    u128::from(network_address).checked_add(1).ok_or_else(|| {
                        Error::InvalidConfig(
                            "fake-ip-range6 has no allocatable addresses"
                                .to_string(),
                        )
                    })?;
                if capacity == 0 {
                    return Err(Error::InvalidConfig(
                        "fake-ip-range6 must contain at least one allocatable address"
                            .to_string(),
                    ));
                }
                Ok((PoolRange::V6 { first, capacity }, 0))
            }
        }
    }

    pub fn new(opt: Opts) -> Result<Self, Error> {
        Self::new_for_family(opt, IpFamily::V4)
    }

    #[cfg(test)]
    pub(crate) fn new_v6(opt: Opts) -> Result<Self, Error> {
        Self::new_for_family(opt, IpFamily::V6)
    }

    fn new_for_family(opt: Opts, expected_family: IpFamily) -> Result<Self, Error> {
        let (range, gateway) = Self::validated_range(&opt.ipnet, expected_family)?;

        Ok(Self {
            range,
            gateway,
            cursor: 0,
            reserved_ips: Vec::new(),
            lease_duration: Duration::from_secs(2),
            skipped_hostnames: opt.skipped_hostnames,
            filter_mode: FakeIpFilterMode::Blacklist,
            ipnet: opt.ipnet,
            store: opt.store,
            pool_exhaustion: None,
        })
    }

    pub(crate) fn validate_reserved_ips(
        ipnet: ipnet::IpNet,
        expected_family: IpFamily,
        reserved_ips: &[net::IpAddr],
    ) -> Result<(), Error> {
        let (range, _) = Self::validated_range(&ipnet, expected_family)?;
        let capacity = match range {
            PoolRange::V4 { capacity, .. } | PoolRange::V6 { capacity, .. } => {
                capacity
            }
        };
        let reserved = reserved_ips.iter().copied().collect::<HashSet<_>>();
        if !(0..capacity).any(|offset| {
            let ip = Self::ip_at(range, offset);
            Self::in_range(range, ip) && !reserved.contains(&ip)
        }) {
            return Err(Error::InvalidConfig(format!(
                "fake-ip range {ipnet} has no allocatable addresses after TUN reservations"
            )));
        }
        Ok(())
    }

    pub fn with_reserved_ips(
        mut self,
        reserved_ips: Vec<net::IpAddr>,
    ) -> Result<Self, Error> {
        Self::validate_reserved_ips(self.ipnet, self.family(), &reserved_ips)?;
        self.reserved_ips = reserved_ips;
        Ok(self)
    }

    pub fn with_fake_ip_ttl(mut self, ttl_secs: u32) -> Self {
        self.lease_duration = Duration::from_secs(u64::from(ttl_secs.max(1)))
            .saturating_add(Duration::from_secs(1));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_reuse_after(mut self, duration: Duration) -> Self {
        self.lease_duration = duration;
        self
    }

    pub async fn lookup(&mut self, host: &str) -> Result<net::IpAddr, Error> {
        // DNS names are case-insensitive. Use one stable key even when a
        // resolver sends different casing on separate queries.
        let host = host.to_ascii_lowercase();
        let family = self.family();
        if let Some(ip) = self
            .store
            .get_by_host_and_renew_lease(&host, family, self.lease_duration)
            .await
        {
            if !self.is_allocatable(ip) {
                self.store.del_by_host(&host, family).await;
            } else {
                info!(
                    host = %host,
                    fake_ip = %ip,
                    range = %self.ipnet,
                    reused = true,
                    "fake-ip mapping reused"
                );
                return Ok(ip);
            }
        }

        let ip = self.get(&host).await?;
        info!(
            host = %host,
            fake_ip = %ip,
            range = %self.ipnet,
            reused = false,
            "fake-ip mapping allocated"
        );
        Ok(ip)
    }

    pub async fn validate_unexpired_mappings(&mut self) -> Result<(), Error> {
        for ip in self.store.unexpired_mappings().await {
            if IpFamily::of(ip) == self.family() && !self.is_allocatable(ip) {
                return Err(Error::InvalidConfig(
                    "DNS Fake-IP cache contains an unexpired or legacy mapping outside the current pool or inside a reserved address; keep the previous pool settings until its TTL/lease expires, or clear client DNS caches and remove the stale cache entry before restarting"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }

    pub async fn lookup_existing(&mut self, host: &str) -> Option<net::IpAddr> {
        let host = host.to_ascii_lowercase();
        let family = self.family();
        let ip = self.store.get_by_host(&host, family).await?;
        if self.is_allocatable(ip)
            && self.store.get_by_ip(ip).await.as_deref() == Some(host.as_str())
        {
            return Some(ip);
        }
        self.store.del_by_host(&host, family).await;
        None
    }

    pub async fn reverse_lookup(&mut self, ip: net::IpAddr) -> Option<String> {
        if !self.is_allocatable(ip) {
            None
        } else {
            self.store
                .get_by_ip(ip)
                .await
                .map(|host| host.to_ascii_lowercase())
        }
    }

    pub fn with_filter_mode(mut self, filter_mode: FakeIpFilterMode) -> Self {
        self.filter_mode = filter_mode;
        self
    }

    pub fn should_skip(&self, domain: &str) -> bool {
        let matched = self
            .skipped_hostnames
            .as_ref()
            .is_some_and(|host| host.search(&domain.to_ascii_lowercase()).is_some());
        // Mihomo blacklist: matching entries use real DNS.
        // Mihomo whitelist: only matching entries receive Fake-IP.
        match self.filter_mode {
            FakeIpFilterMode::Blacklist => matched,
            FakeIpFilterMode::Whitelist => !matched,
        }
    }

    #[allow(dead_code)]
    pub async fn exist(&mut self, ip: net::IpAddr) -> bool {
        if !self.is_allocatable(ip) {
            false
        } else {
            self.store.exist(ip).await
        }
    }

    pub async fn is_fake_ip(&mut self, ip: net::IpAddr) -> bool {
        // Only IPs that are both within the fake-IP range *and* have actually
        // been allocated in the store should be treated as fake IPs.  This
        // prevents directed-broadcast addresses (e.g. 198.18.0.255 for the
        // /24 TUN subnet) that fall inside the wider fake-IP /16 range from
        // triggering a failed reverse-lookup in the dispatcher.
        self.is_allocatable(ip) && self.store.exist(ip).await
    }

    fn is_allocatable(&self, ip: net::IpAddr) -> bool {
        !self.reserved_ips.contains(&ip) && Self::in_range(self.range, ip)
    }

    fn in_range(range: PoolRange, ip: net::IpAddr) -> bool {
        match (range, ip) {
            (PoolRange::V4 { first, capacity }, net::IpAddr::V4(ip)) => {
                if ip.is_broadcast() || ip.is_multicast() {
                    return false;
                }
                let ip = Self::ip_to_uint(&ip);
                ip >= first && ip < first + capacity
            }
            (PoolRange::V6 { first, capacity }, net::IpAddr::V6(ip)) => {
                if ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                {
                    return false;
                }
                let ip = u128::from(ip);
                ip >= first && ip - first < capacity as u128
            }
            _ => false,
        }
    }

    fn family(&self) -> IpFamily {
        match self.range {
            PoolRange::V4 { .. } => IpFamily::V4,
            PoolRange::V6 { .. } => IpFamily::V6,
        }
    }

    #[allow(dead_code)]
    pub fn gateway(&self) -> net::Ipv4Addr {
        net::Ipv4Addr::from(self.gateway)
    }

    #[allow(dead_code)]
    pub fn ipnet(&self) -> ipnet::IpNet {
        self.ipnet
    }

    #[allow(dead_code)]
    pub async fn copy_from(&mut self, src: &Self) {
        src.store.copy_to(&mut self.store).await;
    }

    async fn get(&mut self, host: &str) -> Result<net::IpAddr, Error> {
        if let Some(cached) = self.pool_exhaustion {
            let generation = self.store.availability_generation().await;
            let lease_is_still_active = cached
                .retry_at
                .is_none_or(|retry_at| Instant::now() < retry_at);
            if generation == Some(cached.generation) && lease_is_still_active {
                return Err(Error::DNSError(format!(
                    "fake-ip pool has no reusable addresses for range {}",
                    self.ipnet
                )));
            }
            self.pool_exhaustion = None;
        }

        let generation_before_scan = self.store.availability_generation().await;
        let capacity = match self.range {
            PoolRange::V4 { capacity, .. } | PoolRange::V6 { capacity, .. } => {
                capacity
            }
        };
        let mut next_retry_at: Option<Instant> = None;
        for _ in 0..capacity {
            let ip = self.next_ip(capacity);
            if !self.is_allocatable(ip) {
                continue;
            }
            match self
                .store
                .try_assign_with_retry_at(
                    ip,
                    host,
                    self.family(),
                    self.lease_duration,
                )
                .await
            {
                AssignmentResult::Assigned => {
                    self.pool_exhaustion = None;
                    return Ok(ip);
                }
                AssignmentResult::Occupied {
                    retry_at: Some(retry_at),
                } => {
                    next_retry_at = Some(
                        next_retry_at
                            .map_or(retry_at, |earliest| earliest.min(retry_at)),
                    );
                }
                AssignmentResult::Occupied { retry_at: None } => {}
            }
        }

        let generation_after_scan = self.store.availability_generation().await;
        if let (Some(before), Some(after)) =
            (generation_before_scan, generation_after_scan)
            && before == after
        {
            self.pool_exhaustion = Some(PoolExhaustion {
                generation: after,
                retry_at: next_retry_at,
            });
        }

        Err(Error::DNSError(format!(
            "fake-ip pool has no reusable addresses for range {}",
            self.ipnet
        )))
    }

    fn next_ip(&mut self, capacity: u32) -> net::IpAddr {
        let ip = Self::ip_at(self.range, self.cursor);
        self.cursor = (self.cursor + 1) % capacity;
        ip
    }

    fn ip_at(range: PoolRange, cursor: u32) -> net::IpAddr {
        match range {
            PoolRange::V4 { first, .. } => {
                net::IpAddr::V4(net::Ipv4Addr::from(first + cursor))
            }
            PoolRange::V6 { first, .. } => {
                net::IpAddr::V6(net::Ipv6Addr::from(first + cursor as u128))
            }
        }
    }

    fn ip_to_uint(ip: &net::Ipv4Addr) -> u32 {
        BigEndian::read_u32(&ip.octets())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;

    use crate::{
        app::dns::fakeip::{FileStore, mem_store::InMemStore},
        app::profile::ThreadSafeCacheFile,
        common::trie,
    };

    use super::{FakeDns, IpFamily, Opts, Store};

    struct GenerationOnlyStore(InMemStore);

    #[async_trait]
    impl Store for GenerationOnlyStore {
        async fn get_by_host(
            &mut self,
            host: &str,
            family: IpFamily,
        ) -> Option<net::IpAddr> {
            self.0.get_by_host(host, family).await
        }

        async fn get_by_host_and_renew_lease(
            &mut self,
            host: &str,
            family: IpFamily,
            lease_duration: Duration,
        ) -> Option<net::IpAddr> {
            self.0
                .get_by_host_and_renew_lease(host, family, lease_duration)
                .await
        }

        async fn unexpired_mappings(&mut self) -> Vec<net::IpAddr> {
            self.0.unexpired_mappings().await
        }

        async fn pub_by_host(
            &mut self,
            host: &str,
            family: IpFamily,
            ip: net::IpAddr,
        ) {
            self.0.pub_by_host(host, family, ip).await;
        }

        async fn get_by_ip(&mut self, ip: net::IpAddr) -> Option<String> {
            self.0.get_by_ip(ip).await
        }

        async fn put_by_ip(&mut self, ip: net::IpAddr, host: &str) {
            self.0.put_by_ip(ip, host).await;
        }

        async fn try_assign(
            &mut self,
            ip: net::IpAddr,
            host: &str,
            family: IpFamily,
            lease_duration: Duration,
        ) -> bool {
            self.0.try_assign(ip, host, family, lease_duration).await
        }

        async fn availability_generation(&mut self) -> Option<u64> {
            self.0.availability_generation().await
        }

        async fn del_by_host(&mut self, host: &str, family: IpFamily) {
            self.0.del_by_host(host, family).await;
        }

        async fn exist(&mut self, ip: net::IpAddr) -> bool {
            self.0.exist(ip).await
        }

        async fn copy_to(&self, store: &mut Box<dyn Store>) {
            self.0.copy_to(store).await;
        }
    }

    #[tokio::test]
    async fn test_inmem_basic() {
        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let store = Box::new(InMemStore::new(10));
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        let first = pool.lookup("foo.com").await.unwrap();
        let last = pool.lookup("bar.com").await.unwrap();

        let bar = pool.reverse_lookup(last).await;

        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(
            pool.lookup("foo.com").await.unwrap(),
            net::IpAddr::from([192, 168, 0, 2])
        );
        assert_eq!(last, net::IpAddr::from([192, 168, 0, 3]));
        assert!(bar.is_some());
        assert_eq!(bar, Some("bar.com".into()));
        assert_eq!(pool.gateway(), net::IpAddr::from([192, 168, 0, 1]));
        assert_eq!(pool.ipnet().to_string(), ipnet.to_string());
        assert!(pool.exist(net::IpAddr::from([192, 168, 0, 3])).await);
        assert!(!pool.exist(net::IpAddr::from([192, 168, 0, 4])).await);
        assert!(!pool.exist("::1".parse().unwrap()).await);
    }

    #[test]
    fn fake_ip_ttl_adds_a_reuse_safety_margin() {
        let opts = || Opts {
            ipnet: "198.18.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(InMemStore::new(1)),
        };

        let configured = FakeDns::new(opts()).unwrap().with_fake_ip_ttl(29);
        assert_eq!(configured.lease_duration, Duration::from_secs(30));

        let minimum = FakeDns::new(opts()).unwrap().with_fake_ip_ttl(0);
        assert_eq!(minimum.lease_duration, Duration::from_secs(2));
    }

    #[tokio::test]
    async fn fake_ip_host_mapping_is_case_insensitive() {
        let mut pool = FakeDns::new(Opts {
            ipnet: "192.168.0.0/29".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(InMemStore::new(10)),
        })
        .unwrap();

        let ip = pool.lookup("ExAmPlE.CoM").await.unwrap();

        assert_eq!(pool.lookup("example.com").await.unwrap(), ip);
        assert_eq!(pool.lookup_existing("EXAMPLE.COM").await, Some(ip));
        assert_eq!(
            pool.reverse_lookup(ip).await.as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test]
    async fn test_allocates_every_usable_address_without_gateway_or_broadcast() {
        let store = Box::new(InMemStore::new(10));
        let mut pool = FakeDns::new(Opts {
            ipnet: "192.168.0.0/29".parse().unwrap(),
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        let mut allocated = Vec::new();
        for index in 0..5 {
            allocated.push(pool.lookup(&format!("{index}.example")).await.unwrap());
        }

        assert_eq!(
            allocated,
            [
                "192.168.0.2",
                "192.168.0.3",
                "192.168.0.4",
                "192.168.0.5",
                "192.168.0.6"
            ]
            .map(|ip| ip.parse::<net::IpAddr>().unwrap())
        );
    }

    #[tokio::test]
    async fn test_30_pool_allocates_its_single_usable_address() {
        let store = Box::new(InMemStore::new(10));
        let mut pool = FakeDns::new(Opts {
            ipnet: "192.168.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        assert_eq!(
            pool.lookup("example.com").await.unwrap(),
            "192.168.0.2".parse::<net::IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn reserved_tun_addresses_are_never_allocated_as_fake_ips() {
        let mut pool = FakeDns::new(Opts {
            ipnet: "192.168.0.0/29".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(InMemStore::new(10)),
        })
        .unwrap()
        .with_reserved_ips(
            ["192.168.0.2", "192.168.0.3"]
                .map(|ip| ip.parse::<net::IpAddr>().unwrap())
                .to_vec(),
        )
        .unwrap();

        assert_eq!(
            pool.lookup("example.com").await.unwrap(),
            "192.168.0.4".parse::<net::IpAddr>().unwrap()
        );
        assert!(!pool.is_fake_ip("192.168.0.2".parse().unwrap()).await);
        assert!(!pool.is_fake_ip("192.168.0.3".parse().unwrap()).await);
    }

    #[tokio::test]
    async fn unexpired_persisted_mapping_that_is_now_reserved_fails_validation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        std::fs::write(
            &path,
            "ip_to_host:\n  192.168.0.2: reserved.example\nhost_to_ip:\n  reserved.example: 192.168.0.2\nfake_ip_lease_until_ms:\n  192.168.0.2: 4102444800000\n",
        )
        .unwrap();
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let mut pool = FakeDns::new(Opts {
            ipnet: "192.168.0.0/29".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache)),
        })
        .unwrap()
        .with_reserved_ips(vec!["192.168.0.2".parse().unwrap()])
        .unwrap();

        let error = pool.validate_unexpired_mappings().await.expect_err(
            "a live lease cannot be reinterpreted as a reserved address",
        );
        assert!(
            error
                .to_string()
                .contains("current pool or inside a reserved address")
        );
    }

    #[test]
    fn test_rejects_unsupported_ranges() {
        for ipnet in [
            "192.168.0.0/31",
            "192.168.0.1/32",
            "192.168.0.0/15",
            "fd00::/128",
        ] {
            let result = FakeDns::new(Opts {
                ipnet: ipnet.parse().unwrap(),
                skipped_hostnames: None,
                store: Box::new(InMemStore::new(10)),
            });
            assert!(result.is_err(), "{ipnet} must be rejected");
        }
    }

    #[test]
    fn test_rejects_reserved_ipv6_fake_ip_ranges() {
        for ipnet in ["::/64", "::1/128", "fe80::/64", "ff00::/8"] {
            let result = FakeDns::new_v6(Opts {
                ipnet: ipnet.parse().unwrap(),
                skipped_hostnames: None,
                store: Box::new(InMemStore::new(10)),
            });
            assert!(result.is_err(), "{ipnet} must be rejected");
        }
    }

    #[tokio::test]
    async fn ipv6_pool_allocates_and_reverse_looks_up_hosts() {
        let mut pool = FakeDns::new_v6(Opts {
            ipnet: "fd00::/126".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(InMemStore::new(10)),
        })
        .unwrap();

        let first = pool.lookup("example.com").await.unwrap();
        let second = pool.lookup("other.example").await.unwrap();

        assert_eq!(first, "fd00::1".parse::<net::IpAddr>().unwrap());
        assert_eq!(second, "fd00::2".parse::<net::IpAddr>().unwrap());
        assert_eq!(pool.lookup("example.com").await.unwrap(), first);
        assert!(pool.is_fake_ip(first).await);
        assert_eq!(
            pool.reverse_lookup(first).await.as_deref(),
            Some("example.com")
        );
        assert!(!pool.is_fake_ip("fd00::3".parse().unwrap()).await);
    }

    #[tokio::test]
    async fn file_store_keeps_ipv4_and_ipv6_mappings_for_the_same_host() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let mut ipv4 = FakeDns::new(Opts {
            ipnet: "198.18.0.0/16".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache.clone())),
        })
        .unwrap();
        let mut ipv6 = FakeDns::new_v6(Opts {
            ipnet: "fd00::/96".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache.clone())),
        })
        .unwrap();

        let ipv4_address = ipv4.lookup("example.com").await.unwrap();
        let ipv6_address = ipv6.lookup("example.com").await.unwrap();

        assert_eq!(ipv4_address, "198.18.0.2".parse::<net::IpAddr>().unwrap());
        assert_eq!(ipv6_address, "fd00::1".parse::<net::IpAddr>().unwrap());
        assert_ne!(ipv4_address, ipv6_address);
        assert_eq!(ipv4.lookup("example.com").await.unwrap(), ipv4_address);
        assert_eq!(ipv6.lookup("example.com").await.unwrap(), ipv6_address);
        assert_eq!(
            ipv4.reverse_lookup(ipv4_address).await.as_deref(),
            Some("example.com")
        );
        assert_eq!(
            ipv6.reverse_lookup(ipv6_address).await.as_deref(),
            Some("example.com")
        );

        let mut restored_ipv4 = FakeDns::new(Opts {
            ipnet: "198.18.0.0/16".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache.clone())),
        })
        .unwrap();
        let mut restored_ipv6 = FakeDns::new_v6(Opts {
            ipnet: "fd00::/96".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache.clone())),
        })
        .unwrap();

        assert_eq!(
            restored_ipv4.lookup_existing("example.com").await,
            Some(ipv4_address)
        );
        assert_eq!(
            restored_ipv6.lookup_existing("example.com").await,
            Some(ipv6_address)
        );

        let mut changed_ipv4_range = FakeDns::new(Opts {
            ipnet: "198.19.0.0/16".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache.clone())),
        })
        .unwrap();
        assert_eq!(
            changed_ipv4_range.lookup_existing("example.com").await,
            None
        );
        assert_eq!(
            restored_ipv6.lookup_existing("example.com").await,
            Some(ipv6_address),
            "cleaning the IPv4 cache entry must preserve its IPv6 counterpart"
        );
    }

    #[tokio::test]
    async fn full_pool_recycles_the_oldest_mapping_and_keeps_newer_mappings() {
        let store = Box::new(InMemStore::new(2));

        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap()
        .with_reuse_after(Duration::from_millis(30));

        let foo = pool.lookup("foo.com").await.unwrap();
        let bar = pool.lookup("bar.com").await.unwrap();

        for i in 0..3 {
            pool.lookup(&format!("{}.com", i)).await.unwrap();
        }

        tokio::time::sleep(Duration::from_millis(40)).await;

        let baz = pool.lookup("baz.com").await.unwrap();

        assert_eq!(baz, foo);
        assert_eq!(pool.lookup_existing("foo.com").await, None);
        assert_eq!(pool.reverse_lookup(foo).await.as_deref(), Some("baz.com"));
        assert_eq!(pool.lookup("bar.com").await.unwrap(), bar);

        tokio::time::sleep(Duration::from_millis(40)).await;

        let qux = pool.lookup("qux.com").await.unwrap();
        assert_eq!(qux, bar);
        assert_eq!(pool.lookup_existing("bar.com").await, None);
    }

    #[tokio::test]
    async fn single_address_pool_fails_closed_until_fake_ip_ttl_expires() {
        let mut pool = FakeDns::new(Opts {
            ipnet: "198.18.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(InMemStore::new(1)),
        })
        .unwrap()
        .with_reuse_after(Duration::from_millis(40));

        let ip = pool.lookup("first.example").await.unwrap();
        assert!(pool.lookup("second.example").await.is_err());
        assert_eq!(
            pool.reverse_lookup(ip).await.as_deref(),
            Some("first.example"),
            "an active answer must keep its original reverse mapping"
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(pool.lookup("second.example").await.unwrap(), ip);
        assert_eq!(pool.lookup_existing("first.example").await, None);
        assert_eq!(
            pool.reverse_lookup(ip).await.as_deref(),
            Some("second.example")
        );
    }

    #[tokio::test]
    async fn full_fake_ip_pool_skips_rescans_until_a_lease_expires() {
        let assign_attempts = Arc::new(AtomicUsize::new(0));
        let store =
            InMemStore::new(1).with_assign_attempt_counter(assign_attempts.clone());
        let mut pool = FakeDns::new(Opts {
            ipnet: "198.18.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(store),
        })
        .unwrap()
        .with_reuse_after(Duration::from_secs(1));

        let ip = pool.lookup("first.example").await.unwrap();
        assert_eq!(assign_attempts.load(Ordering::Relaxed), 1);

        assert!(pool.lookup("unmapped-1.example").await.is_err());
        assert_eq!(assign_attempts.load(Ordering::Relaxed), 2);

        for attempt in 2..=4 {
            assert!(
                pool.lookup(&format!("unmapped-{attempt}.example"))
                    .await
                    .is_err()
            );
            assert_eq!(
                assign_attempts.load(Ordering::Relaxed),
                2,
                "repeated misses should not rescan a pool before its earliest lease expires"
            );
        }

        tokio::time::sleep(Duration::from_millis(1_050)).await;
        assert_eq!(pool.lookup("after-expiry.example").await.unwrap(), ip);
        assert_eq!(assign_attempts.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn legacy_store_with_generation_does_not_cache_unknown_lease_deadlines() {
        let assign_attempts = Arc::new(AtomicUsize::new(0));
        let store = GenerationOnlyStore(
            InMemStore::new(1).with_assign_attempt_counter(assign_attempts.clone()),
        );
        let mut pool = FakeDns::new(Opts {
            ipnet: "198.18.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(store),
        })
        .unwrap()
        .with_reuse_after(Duration::from_secs(60));

        pool.lookup("first.example").await.unwrap();
        assert!(pool.lookup("second.example").await.is_err());
        assert_eq!(assign_attempts.load(Ordering::Relaxed), 2);

        assert!(pool.lookup("third.example").await.is_err());
        assert_eq!(
            assign_attempts.load(Ordering::Relaxed),
            3,
            "a store using the legacy assignment default must rescan rather than cache unknown lease deadlines"
        );
    }

    #[tokio::test]
    async fn shared_cache_mutation_invalidates_exhaustion_but_keeps_active_lease() {
        let temp_dir = tempfile::tempdir().unwrap();
        let cache_path = temp_dir.path().join("fake-ip-cache.yaml");
        let cache = ThreadSafeCacheFile::new(cache_path.to_str().unwrap(), false);
        let reload_cache = cache.for_reload_candidate(false);
        let ipnet = "198.18.0.0/30".parse().unwrap();
        let mut active_pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store: Box::new(FileStore::with_persistence(cache.clone(), false)),
        })
        .unwrap()
        .with_reuse_after(Duration::from_secs(60));
        let mut reload_candidate = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store: Box::new(FileStore::with_persistence(reload_cache, false)),
        })
        .unwrap()
        .with_reuse_after(Duration::from_secs(60));

        let ip = active_pool.lookup("first.example").await.unwrap();
        assert!(active_pool.lookup("blocked.example").await.is_err());
        let cached_generation = active_pool.pool_exhaustion.unwrap().generation;

        reload_candidate
            .store
            .del_by_host("first.example", IpFamily::V4)
            .await;
        let shared_generation = cache.fake_ip_availability_generation();
        assert_ne!(shared_generation, cached_generation);
        assert!(
            active_pool.lookup("second.example").await.is_err(),
            "removing a cache entry must not bypass its active Fake-IP TTL lease"
        );
        assert_eq!(
            active_pool.pool_exhaustion.unwrap().generation,
            shared_generation,
            "the active pool must rescan and cache the updated shared-store generation"
        );
        assert_eq!(active_pool.reverse_lookup(ip).await, None);
    }

    #[tokio::test]
    async fn repeated_fake_ip_answer_renews_the_reuse_lease() {
        let mut pool = FakeDns::new(Opts {
            ipnet: "198.18.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(InMemStore::new(1)),
        })
        .unwrap()
        .with_reuse_after(Duration::from_millis(70));

        let ip = pool.lookup("first.example").await.unwrap();
        tokio::time::sleep(Duration::from_millis(45)).await;
        assert_eq!(pool.lookup("first.example").await.unwrap(), ip);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(pool.lookup("second.example").await.is_err());

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(pool.lookup("second.example").await.unwrap(), ip);
    }

    #[tokio::test]
    async fn file_store_lease_survives_resolver_recreation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let mut first = FakeDns::new(Opts {
            ipnet: "198.18.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache.clone())),
        })
        .unwrap()
        .with_reuse_after(Duration::from_millis(50));
        let ip = first.lookup("first.example").await.unwrap();
        drop(first);

        let mut reloaded = FakeDns::new(Opts {
            ipnet: "198.18.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache)),
        })
        .unwrap()
        .with_reuse_after(Duration::from_millis(50));
        assert!(reloaded.lookup("second.example").await.is_err());
        assert_eq!(
            reloaded.reverse_lookup(ip).await.as_deref(),
            Some("first.example")
        );

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(reloaded.lookup("second.example").await.unwrap(), ip);
    }

    #[tokio::test]
    async fn file_store_shorter_renewal_does_not_shorten_existing_lease() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let mut store = FileStore::new(cache);
        let ip: net::IpAddr = "198.18.0.2".parse().unwrap();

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

    #[tokio::test]
    async fn persisted_mapping_without_runtime_lease_gets_a_ttl_grace_period() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        std::fs::write(
            &path,
            "ip_to_host:\n  198.18.0.2: first.example\nhost_to_ip:\n  first.example: 198.18.0.2\n",
        )
        .unwrap();
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let mut pool = FakeDns::new(Opts {
            ipnet: "198.18.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache)),
        })
        .unwrap()
        .with_reuse_after(Duration::from_millis(40));

        assert!(pool.lookup("second.example").await.is_err());
        assert_eq!(
            pool.reverse_lookup("198.18.0.2".parse().unwrap())
                .await
                .as_deref(),
            Some("first.example")
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            pool.lookup("second.example").await.unwrap(),
            "198.18.0.2".parse::<net::IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn file_store_reassignment_removes_stale_host_to_ip_entry() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let ip: net::IpAddr = "198.18.0.2".parse().unwrap();
        let mut store = FileStore::new(cache.clone());

        store.put_by_ip(ip, "old.example").await;
        store.pub_by_host("old.example", IpFamily::V4, ip).await;
        store.put_by_ip(ip, "new.example").await;
        store.pub_by_host("new.example", IpFamily::V4, ip).await;

        assert_eq!(cache.get_fake_ip("old.example").await, None);
        assert_eq!(
            cache.get_fake_ip(&ip.to_string()).await.as_deref(),
            Some("new.example")
        );
    }

    #[tokio::test]
    async fn file_store_host_reassignment_removes_old_ip_to_host_entry() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let old_ip: net::IpAddr = "198.18.0.2".parse().unwrap();
        let new_ip: net::IpAddr = "198.18.0.3".parse().unwrap();
        let mut store = FileStore::new(cache.clone());

        store.put_by_ip(old_ip, "example.com").await;
        store.pub_by_host("example.com", IpFamily::V4, old_ip).await;
        store.put_by_ip(new_ip, "example.com").await;
        store.pub_by_host("example.com", IpFamily::V4, new_ip).await;

        assert_eq!(cache.get_fake_ip(&old_ip.to_string()).await, None);
        assert_eq!(
            cache.get_fake_ip(&new_ip.to_string()).await.as_deref(),
            Some("example.com")
        );
        assert_eq!(
            cache.get_fake_ip("example.com").await.as_deref(),
            Some("198.18.0.3")
        );
    }

    #[tokio::test]
    async fn file_store_reverse_lookup_rejects_one_sided_persisted_mapping() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let ip: net::IpAddr = "198.18.0.2".parse().unwrap();
        cache.set_ip_to_host(&ip.to_string(), "stale.example").await;
        let mut pool = FakeDns::new(Opts {
            ipnet: "198.18.0.0/16".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache)),
        })
        .unwrap();

        assert_eq!(pool.reverse_lookup(ip).await, None);
    }

    #[tokio::test]
    async fn file_store_reverse_lookup_handles_numeric_hostname_key_collisions() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        let numeric_host_ip: net::IpAddr = "198.18.0.2".parse().unwrap();
        let colliding_cache_key: net::IpAddr = "198.18.0.3".parse().unwrap();
        let mut store = FileStore::new(cache);

        store.put_by_ip(numeric_host_ip, "198.18.0.3").await;
        store
            .pub_by_host("198.18.0.3", IpFamily::V4, numeric_host_ip)
            .await;
        store.put_by_ip(colliding_cache_key, "other.example").await;
        store
            .pub_by_host("other.example", IpFamily::V4, colliding_cache_key)
            .await;

        assert_eq!(
            store.get_by_host("198.18.0.3", IpFamily::V4).await,
            Some(numeric_host_ip)
        );
        assert_eq!(
            store.get_by_ip(numeric_host_ip).await.as_deref(),
            Some("198.18.0.3")
        );
    }

    #[test]
    fn whitelist_only_generates_fake_ip_for_matching_hosts() {
        use crate::config::def::FakeIpFilterMode;
        let mut patterns = trie::StringTrie::new();
        patterns.insert("*.protected.example", Arc::new(true));
        let pool = FakeDns::new(Opts {
            ipnet: "192.168.0.0/30".parse().unwrap(),
            skipped_hostnames: Some(patterns),
            store: Box::new(InMemStore::new(10)),
        })
        .unwrap()
        .with_filter_mode(FakeIpFilterMode::Whitelist);

        // Mihomo's skipper inverts the match only in whitelist mode.
        assert!(!pool.should_skip("api.protected.example"));
        assert!(!pool.should_skip("API.PROTECTED.EXAMPLE"));
        assert!(pool.should_skip("unlisted.example"));

        let empty = FakeDns::new(Opts {
            ipnet: "192.168.0.0/30".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(InMemStore::new(10)),
        })
        .unwrap()
        .with_filter_mode(FakeIpFilterMode::Whitelist);
        assert!(
            empty.should_skip("any.example"),
            "empty whitelist must not generate Fake-IP"
        );
    }

    #[tokio::test]
    async fn test_pool_skip() {
        let store = Box::new(InMemStore::new(10));

        let ipnet = "192.168.0.0/30".parse::<ipnet::IpNet>().unwrap();
        let mut tree = trie::StringTrie::new();
        tree.insert("example.com", Arc::new(false));

        let pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: Some(tree),
            store,
        })
        .unwrap();

        assert!(pool.should_skip("example.com"));
        assert!(pool.should_skip("EXAMPLE.COM"));
        assert!(!pool.should_skip("foo.com"));
    }

    #[tokio::test]
    async fn persisted_mapping_outside_current_range_is_replaced() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = crate::app::profile::ThreadSafeCacheFile::new(
            path.to_str().unwrap(),
            false,
        );
        cache.set_host_to_ip("stale.example", "203.0.113.7").await;
        cache.set_ip_to_host("203.0.113.7", "stale.example").await;
        let mut pool = FakeDns::new(Opts {
            ipnet: "192.168.0.0/29".parse().unwrap(),
            skipped_hostnames: None,
            store: Box::new(FileStore::new(cache)),
        })
        .unwrap();

        assert_eq!(pool.lookup_existing("stale.example").await, None);
        let replacement = pool.lookup("stale.example").await.unwrap();

        assert_eq!(replacement, "192.168.0.2".parse::<net::IpAddr>().unwrap());
        assert_eq!(
            pool.reverse_lookup("203.0.113.7".parse().unwrap()).await,
            None
        );
    }

    #[tokio::test]
    #[ignore = "copy not implemented"]
    async fn test_pool_clone() {
        let store = Box::new(InMemStore::new(2));

        let ipnet = "192.168.0.0/24".parse::<ipnet::IpNet>().unwrap();
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        let first = pool.lookup("foo.com").await.unwrap();
        let last = pool.lookup("bar.com").await.unwrap();
        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(last, net::IpAddr::from([192, 168, 0, 3]));

        let store = Box::new(InMemStore::new(2));

        let mut new_pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        new_pool.copy_from(&pool).await;

        assert!(new_pool.reverse_lookup(first).await.is_some());
        assert!(new_pool.reverse_lookup(last).await.is_some());
    }

    #[tokio::test]
    async fn test_is_fake_ip_excludes_broadcast_and_unallocated() {
        let store = Box::new(InMemStore::new(10));

        // Use 198.18.0.0/16 (the default fake-ip-range) to mirror the real
        // production setup described in the bug report, where the TUN gateway
        // is 198.18.0.1/24 and its subnet broadcast 198.18.0.255 fell inside
        // the wider /16 fake-ip range.
        let ipnet = "198.18.0.0/16".parse::<ipnet::IpNet>().unwrap();
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        // Allocate one real fake IP.
        let allocated = pool.lookup("foo.com").await.unwrap();
        assert!(
            pool.is_fake_ip(allocated).await,
            "allocated IP must be fake"
        );

        // Directed broadcast for the /24 TUN subnet (198.18.0.0/24) – never
        // allocated, yet it falls inside the /16 range.
        let directed_broadcast: net::IpAddr = "198.18.0.255".parse().unwrap();
        assert!(
            !pool.is_fake_ip(directed_broadcast).await,
            "directed broadcast must not be treated as a fake IP"
        );

        // Global broadcast must never be a fake IP.
        let global_broadcast: net::IpAddr = "255.255.255.255".parse().unwrap();
        assert!(
            !pool.is_fake_ip(global_broadcast).await,
            "255.255.255.255 must not be a fake IP"
        );

        // A multicast address must never be a fake IP.
        let multicast: net::IpAddr = "224.0.0.1".parse().unwrap();
        assert!(
            !pool.is_fake_ip(multicast).await,
            "multicast must not be a fake IP"
        );

        // An IP in the range that was never allocated must not be fake.
        let unallocated: net::IpAddr = "198.18.1.1".parse().unwrap();
        assert!(
            !pool.is_fake_ip(unallocated).await,
            "unallocated in-range IP must not be treated as a fake IP"
        );
    }
}
