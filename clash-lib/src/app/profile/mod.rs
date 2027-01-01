pub(crate) mod fake_ip;
use fake_ip::{AssignmentResult, IpFamily, host_key as fake_ip_host_key};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tracing::{error, trace, warn};

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
struct Db {
    selected: HashMap<String, String>,
    ip_to_host: HashMap<String, String>,
    host_to_ip: HashMap<String, String>,
    fake_ip_lease_until_ms: HashMap<String, u64>,
    smart_policy_priority: HashMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FakeIpWriteMode {
    MemoryOnly,
    Persist,
    ClearStale,
}

#[derive(Clone)]
pub struct ThreadSafeCacheFile {
    store: Arc<tokio::sync::RwLock<CacheFile>>,
    store_selected: bool,
    flush_enabled: Arc<AtomicBool>,
    flush_started: Arc<AtomicBool>,
    fake_ip_persistence_enabled: Arc<AtomicBool>,
    persisted_fake_ip_state_loaded: Arc<AtomicBool>,
    fake_ip_availability_generation: Arc<AtomicU64>,
    runtime_active: Arc<AtomicBool>,
    path: Arc<String>,
}

impl ThreadSafeCacheFile {
    pub fn new(path: &str, store_selected: bool) -> Self {
        // This public constructor has always loaded existing mappings even
        // when background writes are disabled.
        let cache = Self::load(path, store_selected, true);
        cache.configure_flush(false);
        cache
    }

    pub(crate) fn new_with_fake_ip_persistence(
        path: &str,
        store_selected: bool,
        store_fake_ip: bool,
    ) -> Self {
        let cache = Self::load(path, store_selected, store_fake_ip);
        cache.configure_flush(store_fake_ip);
        cache
    }

    fn load(
        path: &str,
        store_selected: bool,
        load_persisted_fake_ips: bool,
    ) -> Self {
        Self::from_cache(
            path,
            store_selected,
            load_persisted_fake_ips,
            CacheFile::new(path, load_persisted_fake_ips),
        )
    }

    #[cfg(test)]
    pub(crate) fn in_memory() -> Self {
        Self::from_cache("", false, false, CacheFile::default())
    }

    fn from_cache(
        path: &str,
        store_selected: bool,
        load_persisted_fake_ips: bool,
        store: CacheFile,
    ) -> Self {
        Self {
            store: Arc::new(tokio::sync::RwLock::new(store)),
            store_selected,
            flush_enabled: Arc::new(AtomicBool::new(false)),
            flush_started: Arc::new(AtomicBool::new(false)),
            fake_ip_persistence_enabled: Arc::new(AtomicBool::new(
                load_persisted_fake_ips,
            )),
            persisted_fake_ip_state_loaded: Arc::new(AtomicBool::new(
                load_persisted_fake_ips,
            )),
            fake_ip_availability_generation: Arc::new(AtomicU64::new(0)),
            runtime_active: Arc::new(AtomicBool::new(true)),
            path: Arc::new(path.to_string()),
        }
    }

    pub(crate) fn for_reload_candidate(&self, store_selected: bool) -> Self {
        Self {
            store_selected,
            runtime_active: Arc::new(AtomicBool::new(false)),
            ..self.clone()
        }
    }

    fn invalidate_fake_ip_exhaustion(&self) {
        self.fake_ip_availability_generation
            .fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn fake_ip_availability_generation(&self) -> u64 {
        self.fake_ip_availability_generation.load(Ordering::Acquire)
    }

    pub(crate) async fn activate_reload_candidate(&self, store_fake_ip: bool) {
        if store_fake_ip {
            self.store.write().await.persist_fake_ip_state();
        }
        self.fake_ip_persistence_enabled
            .store(store_fake_ip, Ordering::Release);
        self.configure_flush(store_fake_ip);
        self.runtime_active.store(true, Ordering::Release);
    }

    pub(crate) fn fake_ip_persistence_enabled(&self) -> bool {
        self.fake_ip_persistence_enabled.load(Ordering::Acquire)
    }

    pub(crate) fn persisted_fake_ip_state_loaded(&self) -> bool {
        self.persisted_fake_ip_state_loaded.load(Ordering::Acquire)
    }

    fn fake_ip_write_mode(&self, requested: bool) -> FakeIpWriteMode {
        let active = self.runtime_active.load(Ordering::Acquire);
        let enabled = self.fake_ip_persistence_enabled();
        match (active, enabled, requested) {
            (true, true, true) => FakeIpWriteMode::Persist,
            (true, false, _) => FakeIpWriteMode::ClearStale,
            _ => FakeIpWriteMode::MemoryOnly,
        }
    }

    fn configure_flush(&self, store_fake_ip: bool) {
        let enabled = self.store_selected || store_fake_ip;
        self.flush_enabled.store(enabled, Ordering::Release);
        if !enabled || self.flush_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let store_weak = Arc::downgrade(&self.store);
        let flush_enabled = self.flush_enabled.clone();
        let path = self.path.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
                let Some(store) = store_weak.upgrade() else {
                    break;
                };
                if !flush_enabled.load(Ordering::Acquire) {
                    continue;
                }
                let r = store.read().await;
                let db = r.db.clone();
                drop(r);

                let s = match serde_yaml::to_string(&db) {
                    Ok(s) => s,
                    Err(e) => {
                        error!("failed to serialize cache file: {}", e);
                        continue;
                    }
                };

                match tokio::fs::write(&*path, s).await {
                    Err(e) => {
                        error!("failed to write cache file: {}", e);
                    }
                    _ => {
                        trace!("cache file flushed to {}", path);
                    }
                }
            }
        });
    }

    pub async fn set_selected(&self, group: &str, server: &str) {
        if self.store_selected && self.runtime_active.load(Ordering::Acquire) {
            self.store.write().await.set_selected(group, server);
        }
    }

    pub async fn get_selected(&self, group: &str) -> Option<String> {
        if self.store_selected {
            self.store.read().await.db.selected.get(group).cloned()
        } else {
            None
        }
    }

    pub async fn set_ip_to_host(&self, ip: &str, host: &str) {
        self.store.write().await.set_ip_to_host(ip, host);
    }

    pub async fn set_fake_ip_mapping(
        &self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
    ) {
        let mut store = self.store.write().await;
        store.set_fake_ip_mapping(ip, host_key, host, ipv6);
        self.invalidate_fake_ip_exhaustion();
    }

    pub async fn set_host_to_ip(&self, host: &str, ip: &str) {
        self.store.write().await.set_host_to_ip(host, ip);
    }

    pub async fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.store.read().await.get_fake_ip(ip_or_host)
    }

    pub async fn delete_fake_ip_by_host(&self, host: &str) {
        let mut store = self.store.write().await;
        store.delete_fake_ip_by_host(host);
        self.invalidate_fake_ip_exhaustion();
    }

    pub async fn delete_fake_ip_by_host_family(
        &self,
        host: &str,
        ipv6: bool,
        _persistent: bool,
    ) {
        // Even a volatile owner must clear conflicting disk entries. A
        // candidate must leave the previous owner's disk state alone.
        let active = self.runtime_active.load(Ordering::Acquire);
        let mut store = self.store.write().await;
        store.delete_fake_ip_by_host_family(host, ipv6, active);
        self.invalidate_fake_ip_exhaustion();
    }
}

#[derive(Default)]
struct CacheFile {
    db: Db,
    // Canonical in-process mappings shared by active and candidate resolvers.
    fake_ip_ip_to_host: HashMap<String, String>,
    fake_ip_host_to_ip: HashMap<String, String>,
    // Monotonic in-process deadlines mirror the serialized wall-clock leases.
    // Legacy mappings without a lease receive one full TTL of quarantine.
    fake_ip_leases: HashMap<String, Option<Instant>>,
}

impl CacheFile {
    pub fn new(path: &str, load_persisted_fake_ips: bool) -> Self {
        let db = match std::fs::read_to_string(path) {
            Ok(s) => match serde_yaml::from_str(&s) {
                Ok(db) => db,
                Err(e) => {
                    error!(
                        "failed to parse cache file: {}, initializing a new one",
                        e
                    );
                    Db::default()
                }
            },
            Err(e) => {
                warn!("failed to read cache file: {}, initializing a new one", e);
                Db::default()
            }
        };

        if !load_persisted_fake_ips {
            return Self {
                db,
                ..Self::default()
            };
        }
        let wall_now = wall_clock_millis();
        let monotonic_now = Instant::now();
        let fake_ip_leases = db
            .fake_ip_lease_until_ms
            .iter()
            .map(|(ip, deadline)| {
                let remaining =
                    Duration::from_millis(deadline.saturating_sub(wall_now));
                (ip.clone(), monotonic_now.checked_add(remaining))
            })
            .collect();
        Self {
            fake_ip_ip_to_host: db.ip_to_host.clone(),
            fake_ip_host_to_ip: db.host_to_ip.clone(),
            fake_ip_leases,
            db,
        }
    }

    pub fn set_selected(&mut self, group: &str, server: &str) {
        self.db
            .selected
            .insert(group.to_string(), server.to_string());
    }

    pub fn set_ip_to_host(&mut self, ip: &str, host: &str) {
        self.db.ip_to_host.insert(ip.to_string(), host.to_string());
    }

    pub fn set_fake_ip_mapping(
        &mut self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
    ) {
        self.set_fake_ip_mapping_in(
            ip,
            host_key,
            host,
            ipv6,
            FakeIpWriteMode::Persist,
        );
    }

    fn address_for(&self, host: &str, family: IpFamily) -> Option<IpAddr> {
        let key = fake_ip_host_key(host, family == IpFamily::V6);
        let ip = self.fake_ip_host_to_ip.get(&key)?.parse().ok()?;
        (IpFamily::of(ip) == family).then_some(ip)
    }

    fn unexpired_fake_ip_mappings(
        &self,
        include_unloaded_persisted: bool,
    ) -> Vec<IpAddr> {
        // Only a consistent forward/reverse pair can reserve an address.
        let checked = |ip: &str, host: &str, forward: &HashMap<String, String>| {
            let address = ip.parse::<IpAddr>().ok()?;
            let key = fake_ip_host_key(host, address.is_ipv6());
            (forward.get(&key)? == ip).then_some(address)
        };
        let now = Instant::now();
        let mut live = Vec::new();
        for (ip, host) in &self.fake_ip_ip_to_host {
            // Unknown legacy deadlines stay protected.
            if matches!(self.fake_ip_leases.get(ip), Some(Some(expiry)) if *expiry <= now)
            {
                continue;
            }
            live.extend(checked(ip, host, &self.fake_ip_host_to_ip));
        }
        if include_unloaded_persisted {
            let wall_now = wall_clock_millis();
            for (ip, host) in &self.db.ip_to_host {
                if self
                    .db
                    .fake_ip_lease_until_ms
                    .get(ip)
                    .is_some_and(|end| *end <= wall_now)
                {
                    continue;
                }
                live.extend(checked(ip, host, &self.db.host_to_ip));
            }
        }
        live
    }

    fn set_fake_ip_mapping_in(
        &mut self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        mode: FakeIpWriteMode,
    ) {
        Self::update_fake_ip_mapping(
            ip,
            host_key,
            host,
            ipv6,
            &mut self.fake_ip_ip_to_host,
            &mut self.fake_ip_host_to_ip,
        );
        match mode {
            FakeIpWriteMode::MemoryOnly => (),
            FakeIpWriteMode::Persist => Self::update_fake_ip_mapping(
                ip,
                host_key,
                host,
                ipv6,
                &mut self.db.ip_to_host,
                &mut self.db.host_to_ip,
            ),
            FakeIpWriteMode::ClearStale => Self::remove_fake_ip_mapping_conflicts(
                ip,
                host_key,
                host,
                &mut self.db.ip_to_host,
                &mut self.db.host_to_ip,
            ),
        }
    }

    fn remove_fake_ip_mapping_conflicts(
        ip: &str,
        host_key: &str,
        host: &str,
        ip_to_host: &mut HashMap<String, String>,
        host_to_ip: &mut HashMap<String, String>,
    ) {
        if let Some(previous_ip) = host_to_ip.remove(host_key)
            && ip_to_host.get(&previous_ip).map(String::as_str) == Some(host)
        {
            ip_to_host.remove(&previous_ip);
        }

        ip_to_host.remove(ip);
        host_to_ip.retain(|_, mapped_ip| mapped_ip != ip);
    }

    fn persist_fake_ip_state(&mut self) {
        for (key, ip) in &self.fake_ip_host_to_ip {
            let Some(host) = self.fake_ip_ip_to_host.get(ip) else {
                continue;
            };
            let Ok(address) = ip.parse::<IpAddr>() else {
                continue;
            };
            if *key != fake_ip_host_key(host, address.is_ipv6()) {
                continue;
            }
            Self::update_fake_ip_mapping(
                ip,
                key,
                host,
                address.is_ipv6(),
                &mut self.db.ip_to_host,
                &mut self.db.host_to_ip,
            );
        }

        let now = Instant::now();
        let wall_now = wall_clock_millis();
        for (ip, deadline) in &self.fake_ip_leases {
            let wall_deadline = match deadline {
                Some(deadline) => {
                    let remaining_ms =
                        deadline.saturating_duration_since(now).as_millis();
                    wall_now.saturating_add(
                        u64::try_from(remaining_ms).unwrap_or(u64::MAX),
                    )
                }
                None => u64::MAX,
            };
            self.db
                .fake_ip_lease_until_ms
                .entry(ip.clone())
                .and_modify(|stored| *stored = (*stored).max(wall_deadline))
                .or_insert(wall_deadline);
        }
    }

    fn update_fake_ip_mapping(
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        ip_to_host: &mut HashMap<String, String>,
        host_to_ip: &mut HashMap<String, String>,
    ) {
        if let Some(previous_host) = ip_to_host.remove(ip)
            && previous_host != host
        {
            let previous_host_key = fake_ip_host_key(&previous_host, ipv6);
            if host_to_ip
                .get(&previous_host_key)
                .is_some_and(|previous_ip| previous_ip == ip)
            {
                host_to_ip.remove(&previous_host_key);
            }
        }
        if let Some(previous_ip) = host_to_ip.remove(host_key)
            && previous_ip != ip
            && previous_ip
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_ipv6() == ipv6)
            && ip_to_host
                .get(&previous_ip)
                .is_some_and(|previous_host| previous_host == host)
        {
            ip_to_host.remove(&previous_ip);
        }
        ip_to_host.insert(ip.to_string(), host.to_string());
        host_to_ip.insert(host_key.to_string(), ip.to_string());
    }

    pub fn set_host_to_ip(&mut self, host: &str, ip: &str) {
        self.fake_ip_host_to_ip
            .insert(host.to_owned(), ip.to_owned());
        self.db.host_to_ip.insert(host.to_owned(), ip.to_owned());
    }

    pub fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.db
            .ip_to_host
            .get(ip_or_host)
            .or_else(|| self.db.host_to_ip.get(ip_or_host))
            .cloned()
    }

    fn try_assign_fake_ip(
        &mut self,
        ip: IpAddr,
        host: &str,
        write_mode: FakeIpWriteMode,
        lease_duration: Duration,
    ) -> AssignmentResult {
        let ip_key = ip.to_string();
        let current_host = self.fake_ip_ip_to_host.get(&ip_key);
        let current_ip = self.address_for(host, IpFamily::of(ip));
        if current_host.is_some_and(|h| h == host) && current_ip == Some(ip) {
            self.renew_fake_ip_lease(&ip_key, lease_duration, write_mode);
            return AssignmentResult::Assigned;
        }

        let ip_is_referenced = current_host.is_some() || current_ip == Some(ip);
        let now = Instant::now();
        match self.fake_ip_leases.get(&ip_key).copied() {
            Some(None) => {
                return AssignmentResult::Occupied { retry_at: None };
            }
            Some(Some(expires_at)) if expires_at > now => {
                return AssignmentResult::Occupied {
                    retry_at: Some(expires_at),
                };
            }
            None if ip_is_referenced => {
                let retry_at =
                    self.renew_fake_ip_lease(&ip_key, lease_duration, write_mode);
                return AssignmentResult::Occupied { retry_at };
            }
            _ => {}
        }

        self.set_fake_ip_mapping_in(
            &ip_key,
            &fake_ip_host_key(host, ip.is_ipv6()),
            host,
            ip.is_ipv6(),
            write_mode,
        );
        self.renew_fake_ip_lease(&ip_key, lease_duration, write_mode);
        AssignmentResult::Assigned
    }

    fn renew_fake_ip_lease(
        &mut self,
        ip: &str,
        lease_duration: Duration,
        mode: FakeIpWriteMode,
    ) -> Option<Instant> {
        let now = Instant::now();
        let requested_monotonic_deadline = now.checked_add(lease_duration);
        let monotonic_deadline = match self.fake_ip_leases.get(ip).copied() {
            Some(None) => None,
            Some(Some(existing)) => {
                requested_monotonic_deadline.map(|requested| existing.max(requested))
            }
            None => requested_monotonic_deadline,
        };
        self.fake_ip_leases
            .insert(ip.to_owned(), monotonic_deadline);
        if mode == FakeIpWriteMode::Persist {
            let lease_ms =
                u64::try_from(lease_duration.as_millis()).unwrap_or(u64::MAX);
            let requested_wall_deadline =
                wall_clock_millis().saturating_add(lease_ms);
            let wall_deadline = self
                .db
                .fake_ip_lease_until_ms
                .get(ip)
                .copied()
                .unwrap_or_default()
                .max(requested_wall_deadline);
            self.db
                .fake_ip_lease_until_ms
                .insert(ip.to_owned(), wall_deadline);
        }
        monotonic_deadline
    }

    pub fn delete_fake_ip_by_host(&mut self, host: &str) {
        self.delete_fake_ip_by_host_family(host, false, true);
        self.delete_fake_ip_by_host_family(host, true, true);
    }

    pub fn delete_fake_ip_by_host_family(
        &mut self,
        host: &str,
        ipv6: bool,
        active: bool,
    ) {
        let host_key = fake_ip_host_key(host, ipv6);

        Self::delete_fake_ip_mapping(
            &host_key,
            host,
            ipv6,
            &mut self.fake_ip_ip_to_host,
            &mut self.fake_ip_host_to_ip,
        );
        if active {
            Self::delete_fake_ip_mapping(
                &host_key,
                host,
                ipv6,
                &mut self.db.ip_to_host,
                &mut self.db.host_to_ip,
            );
        }
    }

    fn delete_fake_ip_mapping(
        host_key: &str,
        host: &str,
        ipv6: bool,
        ip_to_host: &mut HashMap<String, String>,
        host_to_ip: &mut HashMap<String, String>,
    ) {
        let mapped_ip = host_to_ip.remove(host_key);
        if let Some(ip) = mapped_ip.as_deref()
            && ip_to_host.get(ip).map(String::as_str) == Some(host)
        {
            ip_to_host.remove(ip);
        }

        // The forward entry has already been removed. Also drop any
        // orphaned reverse entries for this host in the same family.
        ip_to_host.retain(|ip, mapped_host| {
            mapped_host != host
                || !ip
                    .parse::<IpAddr>()
                    .is_ok_and(|address| address.is_ipv6() == ipv6)
        });
    }
}

fn wall_clock_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::fake_ip::FakeIpStore;
    use super::*;

    #[test]
    fn enabling_persistence_only_copies_consistent_mapping_pairs() {
        let mut cache = CacheFile::default();
        let ip = "198.18.0.2";
        cache
            .fake_ip_ip_to_host
            .insert(ip.into(), "owner.example".into());
        cache
            .fake_ip_host_to_ip
            .insert("stale.example".into(), ip.into());
        cache.persist_fake_ip_state();
        assert!(cache.db.host_to_ip.is_empty());
        assert!(cache.db.ip_to_host.is_empty());

        cache
            .fake_ip_host_to_ip
            .insert("owner.example".into(), ip.into());
        cache.persist_fake_ip_state();
        assert_eq!(cache.db.ip_to_host[ip], "owner.example");
        assert_eq!(cache.db.host_to_ip["owner.example"], ip);
        assert!(!cache.db.host_to_ip.contains_key("stale.example"));
    }

    #[tokio::test(start_paused = true)]
    async fn fake_ip_only_flushes_at_startup_and_after_reload() {
        let dir = tempfile::tempdir().unwrap();
        let mut cases = Vec::new();
        for reload in [false, true] {
            let path = dir.path().join(if reload { "reload" } else { "startup" });
            let cache = ThreadSafeCacheFile::new_with_fake_ip_persistence(
                path.to_str().unwrap(),
                false,
                !reload,
            );
            let store = FakeIpStore::with_persistence(cache.clone(), !reload);
            assert_eq!(
                store
                    .try_assign(
                        "198.18.0.2".parse().unwrap(),
                        "a.example",
                        Duration::from_secs(60)
                    )
                    .await,
                AssignmentResult::Assigned
            );
            let active = if reload {
                let candidate = cache.for_reload_candidate(false);
                assert!(!cache.flush_started.load(Ordering::Acquire));
                candidate.activate_reload_candidate(true).await;
                candidate
            } else {
                cache
            };
            active.set_selected("group", "node").await;
            cases.push((path, active));
        }

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::time::resume();
        for (path, active) in cases {
            // The timer is virtual, but the filesystem write is asynchronous.
            let db: Db = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if let Ok(bytes) = tokio::fs::read(&path).await
                        && !bytes.is_empty()
                        && let Ok(db) = serde_yaml::from_slice::<Db>(&bytes)
                    {
                        break db;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("Fake-IP persistence must not depend on store-selected");
            assert!(db.selected.is_empty());
            assert_eq!(db.ip_to_host["198.18.0.2"], "a.example");
            assert_eq!(db.host_to_ip["a.example"], "198.18.0.2");
            assert!(db.fake_ip_lease_until_ms["198.18.0.2"] > wall_clock_millis());
            drop(active);
        }
    }

    #[tokio::test]
    async fn background_flush_does_not_keep_cache_alive() {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let path = temp.path().join("cache.yaml");
        let cache = ThreadSafeCacheFile::new(
            path.to_str().expect("cache path must be utf-8"),
            true,
        );
        let weak = Arc::downgrade(&cache.store);

        drop(cache);

        assert!(
            weak.upgrade().is_none(),
            "background cache flush task must not pin obsolete runtime state"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_flush_exits_when_reloaded_cache_is_dropped() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.yaml");
        let cache = ThreadSafeCacheFile::new(path.to_str().unwrap(), true);
        let candidate = cache.for_reload_candidate(false);
        candidate.activate_reload_candidate(false).await;
        let task_flag = Arc::downgrade(&cache.flush_enabled);
        drop(cache);
        drop(candidate);

        // Let the writer start its timer, then pass one flush interval.
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(11)).await;
        tokio::task::yield_now().await;
        assert!(
            task_flag.upgrade().is_none(),
            "disabled writer is still alive"
        );
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn reload_candidate_does_not_persist_selection_before_activation() {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let path = temp.path().join("cache.yaml");
        let active = ThreadSafeCacheFile::new(
            path.to_str().expect("cache path must be utf-8"),
            false,
        );
        let candidate = active.for_reload_candidate(true);

        candidate
            .set_selected("proxy-group", "candidate-node")
            .await;
        assert_eq!(
            candidate.get_selected("proxy-group").await,
            None,
            "an uncommitted candidate must not change shared selected-proxy state"
        );

        candidate.activate_reload_candidate(false).await;
        candidate.set_selected("proxy-group", "active-node").await;
        assert_eq!(
            candidate.get_selected("proxy-group").await.as_deref(),
            Some("active-node")
        );
    }

    #[tokio::test]
    async fn fake_ip_lease_deadline_survives_cache_reload() {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let original_path = temp.path().join("original-cache.yaml");
        let restored_path = temp.path().join("restored-cache.yaml");
        let original = ThreadSafeCacheFile::new(
            original_path.to_str().expect("cache path must be utf-8"),
            false,
        );
        let ip = "198.18.0.2".parse().unwrap();
        let store = FakeIpStore::new(original.clone());
        assert_eq!(
            store
                .try_assign(ip, "first.example", Duration::from_secs(30))
                .await,
            AssignmentResult::Assigned
        );

        let serialized = {
            let cache = original.store.read().await;
            serde_yaml::to_string(&cache.db).expect("cache should serialize")
        };
        std::fs::write(&restored_path, serialized)
            .expect("persisted cache fixture should be writable");
        let restored = ThreadSafeCacheFile::new(
            restored_path.to_str().expect("cache path must be utf-8"),
            false,
        );

        let restored = FakeIpStore::new(restored);
        assert!(
            matches!(
                restored
                    .try_assign(ip, "second.example", Duration::from_secs(30))
                    .await,
                AssignmentResult::Occupied { retry_at: Some(_) }
            ),
            "restart must preserve an unexpired fake-IP lease"
        );
        assert_eq!(
            restored.get_by_ip(ip).await.as_deref(),
            Some("first.example")
        );
    }

    #[tokio::test]
    async fn volatile_reassignment_removes_stale_persisted_mapping() {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let path = temp.path().join("cache.yaml");
        let cache = ThreadSafeCacheFile::new(
            path.to_str().expect("cache path must be utf-8"),
            false,
        );
        let ip = "198.18.0.2";

        cache
            .set_fake_ip_mapping(ip, "old.example", "old.example", false)
            .await;
        assert_eq!(cache.get_fake_ip(ip).await.as_deref(), Some("old.example"));

        cache.activate_reload_candidate(false).await;
        let store = FakeIpStore::with_persistence(cache.clone(), false);
        store.put_by_ip(ip.parse().unwrap(), "new.example").await;

        assert_eq!(
            cache.get_fake_ip(ip).await,
            None,
            "volatile owner must not be written to the persistent cache"
        );
        assert_eq!(
            cache.get_fake_ip("old.example").await,
            None,
            "the old persistent owner must not survive an IP reassignment"
        );
        assert_eq!(
            store.get_by_ip(ip.parse().unwrap()).await.as_deref(),
            Some("new.example"),
            "the active volatile mapping must remain available in memory"
        );
    }

    #[tokio::test]
    async fn ephemeral_runtime_does_not_load_persisted_fake_ip_mappings() {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let path = temp.path().join("cache.yaml");
        std::fs::write(
            &path,
            "ip_to_host:\n  198.18.0.2: old.example\nhost_to_ip:\n  old.example: 198.18.0.2\nfake_ip_lease_until_ms:\n  198.18.0.2: 4102444800000\n",
        )
        .expect("cache fixture should be writable");
        let cache = ThreadSafeCacheFile::new_with_fake_ip_persistence(
            path.to_str().expect("cache path must be utf-8"),
            false,
            false,
        );

        let store = FakeIpStore::with_persistence(cache, false);
        let ip = "198.18.0.2".parse().unwrap();
        assert_eq!(
            store.get_by_host("old.example", IpFamily::V4).await,
            None,
            "store_fake_ip=false must not expose a persisted mapping after process startup"
        );
        assert_eq!(
            store.get_by_ip(ip).await,
            None,
            "the reverse index should follow the same non-persistent setting"
        );
        assert_eq!(
            store
                .try_assign(ip, "new.example", Duration::from_secs(60))
                .await,
            AssignmentResult::Assigned,
            "an ignored persisted mapping must not leave behind a hidden address-pool lease"
        );
    }
}
