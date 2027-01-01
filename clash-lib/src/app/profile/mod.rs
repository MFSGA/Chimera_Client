use crate::app::dns::fakeip::AssignmentResult;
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

#[derive(Clone, Copy)]
struct FakeIpWriteMode {
    persistent: bool,
    clear_stale: bool,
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
        let store = Arc::new(tokio::sync::RwLock::new(CacheFile::new(
            path,
            load_persisted_fake_ips,
        )));
        Self {
            store,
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

    pub(crate) fn fake_ip_write_mode(
        &self,
        requested_persistent: bool,
    ) -> (bool, bool) {
        let active = self.runtime_active.load(Ordering::Acquire);
        let persistence_enabled = self.fake_ip_persistence_enabled();
        (
            active && requested_persistent && persistence_enabled,
            active && !persistence_enabled,
        )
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
        self.fake_ip_availability_generation
            .fetch_add(1, Ordering::AcqRel);
    }

    #[cfg(test)]
    pub(crate) async fn set_fake_ip_mapping_with_persistence(
        &self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        persistent: bool,
    ) {
        let (persist, clear_stale) = self.fake_ip_write_mode(persistent);
        let mut store = self.store.write().await;
        store.set_fake_ip_mapping_in(ip, host_key, host, ipv6, persist, clear_stale);
        self.fake_ip_availability_generation
            .fetch_add(1, Ordering::AcqRel);
    }

    pub async fn set_host_to_ip(&self, host: &str, ip: &str) {
        self.store.write().await.set_host_to_ip(host, ip);
    }

    pub async fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.store.read().await.get_fake_ip(ip_or_host)
    }

    pub(crate) async fn get_fake_ip_by_host_key(
        &self,
        host_key: &str,
        persistent: bool,
    ) -> Option<String> {
        self.store
            .read()
            .await
            .get_fake_ip_by_host_key(host_key, persistent)
    }

    pub(crate) async fn unexpired_fake_ip_mappings(
        &self,
        include_unloaded_persisted: bool,
    ) -> Vec<IpAddr> {
        self.store
            .read()
            .await
            .unexpired_fake_ip_mappings(include_unloaded_persisted)
    }

    pub(crate) async fn get_fake_ip_by_host_and_renew_lease(
        &self,
        host_key: &str,
        host: &str,
        ipv6: bool,
        persistent: bool,
        lease_duration: Duration,
    ) -> Option<String> {
        let (persist, _) = self.fake_ip_write_mode(persistent);
        self.store
            .write()
            .await
            .get_fake_ip_by_host_and_renew_lease(
                host_key,
                host,
                ipv6,
                persist,
                lease_duration,
            )
            .map(|ip| ip.to_string())
    }

    #[cfg(test)]
    pub(crate) async fn try_assign_fake_ip(
        &self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        persistent: bool,
        lease_duration: Duration,
    ) -> bool {
        matches!(
            self.try_assign_fake_ip_with_retry_at(
                ip,
                host_key,
                host,
                ipv6,
                persistent,
                lease_duration,
            )
            .await,
            AssignmentResult::Assigned
        )
    }

    pub(crate) async fn try_assign_fake_ip_with_retry_at(
        &self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        persistent: bool,
        lease_duration: Duration,
    ) -> AssignmentResult {
        let (persist, clear_stale) = self.fake_ip_write_mode(persistent);
        let mut store = self.store.write().await;
        let result = store.try_assign_fake_ip_with_retry_at(
            ip,
            host_key,
            host,
            ipv6,
            FakeIpWriteMode {
                persistent: persist,
                clear_stale,
            },
            lease_duration,
        );
        if matches!(result, AssignmentResult::Assigned) {
            self.fake_ip_availability_generation
                .fetch_add(1, Ordering::AcqRel);
        }
        result
    }

    pub(crate) async fn get_fake_host_by_ip(
        &self,
        ip: &str,
        persistent: bool,
    ) -> Option<String> {
        self.store.read().await.get_fake_host_by_ip(ip, persistent)
    }

    pub async fn delete_fake_ip_by_host(&self, host: &str) {
        let mut store = self.store.write().await;
        store.delete_fake_ip_by_host(host);
        self.fake_ip_availability_generation
            .fetch_add(1, Ordering::AcqRel);
    }

    pub async fn delete_fake_ip_by_host_family(
        &self,
        host: &str,
        ipv6: bool,
        persistent: bool,
    ) {
        let active = self.runtime_active.load(Ordering::Acquire);
        let mut store = self.store.write().await;
        store.delete_fake_ip_by_host_family(
            host,
            ipv6,
            active && persistent && self.fake_ip_persistence_enabled(),
            active,
        );
        self.fake_ip_availability_generation
            .fetch_add(1, Ordering::AcqRel);
    }
}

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

        let wall_now = wall_clock_millis();
        let monotonic_now = Instant::now();
        let fake_ip_ip_to_host = if load_persisted_fake_ips {
            db.ip_to_host.clone()
        } else {
            HashMap::new()
        };
        let fake_ip_host_to_ip = if load_persisted_fake_ips {
            db.host_to_ip.clone()
        } else {
            HashMap::new()
        };
        let fake_ip_leases = if load_persisted_fake_ips {
            db.fake_ip_lease_until_ms
                .iter()
                .map(|(ip, expires_at_ms)| {
                    let remaining_ms = expires_at_ms.saturating_sub(wall_now);
                    (
                        ip.clone(),
                        monotonic_now
                            .checked_add(Duration::from_millis(remaining_ms)),
                    )
                })
                .collect()
        } else {
            HashMap::new()
        };

        Self {
            db,
            fake_ip_ip_to_host,
            fake_ip_host_to_ip,
            fake_ip_leases,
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
        self.set_fake_ip_mapping_in(ip, host_key, host, ipv6, true, false);
    }

    fn fake_ip_maps(&self) -> (&HashMap<String, String>, &HashMap<String, String>) {
        (&self.fake_ip_ip_to_host, &self.fake_ip_host_to_ip)
    }

    fn unexpired_fake_ip_mappings(
        &self,
        include_unloaded_persisted: bool,
    ) -> Vec<IpAddr> {
        let now = Instant::now();
        let mut mappings: Vec<_> = self
            .fake_ip_ip_to_host
            .iter()
            .filter_map(|(ip, host)| {
                let address = ip.parse::<IpAddr>().ok()?;
                let host_key = if address.is_ipv6() {
                    format!("::chimera-fake-ip-v6::{host}")
                } else {
                    host.clone()
                };
                let mapping_is_consistent = self
                    .fake_ip_host_to_ip
                    .get(&host_key)
                    .is_some_and(|mapped_ip| mapped_ip == ip);
                let lease_is_active = match self.fake_ip_leases.get(ip).copied() {
                    Some(Some(expires_at)) => expires_at > now,
                    Some(None) | None => true,
                };
                (mapping_is_consistent && lease_is_active).then_some(address)
            })
            .collect();

        if include_unloaded_persisted {
            let wall_now = wall_clock_millis();
            mappings.extend(self.db.ip_to_host.iter().filter_map(|(ip, host)| {
                let address = ip.parse::<IpAddr>().ok()?;
                let host_key = if address.is_ipv6() {
                    format!("::chimera-fake-ip-v6::{host}")
                } else {
                    host.clone()
                };
                let mapping_is_consistent = self
                    .db
                    .host_to_ip
                    .get(&host_key)
                    .is_some_and(|mapped_ip| mapped_ip == ip);
                let lease_is_active = self
                    .db
                    .fake_ip_lease_until_ms
                    .get(ip)
                    .is_none_or(|expires_at_ms| *expires_at_ms > wall_now);
                (mapping_is_consistent && lease_is_active).then_some(address)
            }));
        }

        mappings
    }

    fn set_fake_ip_mapping_in(
        &mut self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        persistent: bool,
        clear_stale: bool,
    ) {
        Self::update_fake_ip_mapping(
            ip,
            host_key,
            host,
            ipv6,
            &mut self.fake_ip_ip_to_host,
            &mut self.fake_ip_host_to_ip,
        );
        if persistent {
            Self::update_fake_ip_mapping(
                ip,
                host_key,
                host,
                ipv6,
                &mut self.db.ip_to_host,
                &mut self.db.host_to_ip,
            );
        } else if clear_stale {
            Self::remove_fake_ip_mapping_conflicts(
                ip,
                host_key,
                host,
                &mut self.db.ip_to_host,
                &mut self.db.host_to_ip,
            );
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
        let mappings: Vec<_> = self
            .fake_ip_host_to_ip
            .iter()
            .filter_map(|(host_key, ip)| {
                let host = self.fake_ip_ip_to_host.get(ip)?;
                let address = ip.parse::<IpAddr>().ok()?;
                (address.is_ipv6() == host_key.starts_with("::chimera-fake-ip-v6::"))
                    .then(|| {
                        (
                            ip.clone(),
                            host_key.clone(),
                            host.clone(),
                            address.is_ipv6(),
                        )
                    })
            })
            .collect();

        for (ip, host_key, host, ipv6) in mappings {
            Self::update_fake_ip_mapping(
                &ip,
                &host_key,
                &host,
                ipv6,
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
            let previous_host_key = if ipv6 {
                format!("::chimera-fake-ip-v6::{previous_host}")
            } else {
                previous_host
            };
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
        self.set_host_to_ip_in(host, ip, true);
    }

    fn set_host_to_ip_in(&mut self, host: &str, ip: &str, persistent: bool) {
        self.fake_ip_host_to_ip
            .insert(host.to_string(), ip.to_string());
        if persistent {
            self.db.host_to_ip.insert(host.to_string(), ip.to_string());
        }
    }

    pub fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.db
            .ip_to_host
            .get(ip_or_host)
            .or_else(|| self.db.host_to_ip.get(ip_or_host))
            .cloned()
    }

    fn get_fake_ip_by_host_key(
        &self,
        host_key: &str,
        _persistent: bool,
    ) -> Option<String> {
        self.fake_ip_maps().1.get(host_key).cloned()
    }

    fn get_fake_host_by_ip(&self, ip: &str, _persistent: bool) -> Option<String> {
        self.fake_ip_maps().0.get(ip).cloned()
    }

    fn get_fake_ip_by_host_and_renew_lease(
        &mut self,
        host_key: &str,
        host: &str,
        ipv6: bool,
        persistent: bool,
        lease_duration: Duration,
    ) -> Option<IpAddr> {
        let (ip_to_host, host_to_ip) = self.fake_ip_maps();
        let ip = host_to_ip.get(host_key)?.parse::<IpAddr>().ok()?;
        if ip.is_ipv6() != ipv6
            || ip_to_host.get(&ip.to_string()).map(String::as_str) != Some(host)
        {
            return None;
        }
        self.renew_fake_ip_lease(&ip.to_string(), lease_duration, persistent);
        Some(ip)
    }

    fn try_assign_fake_ip_with_retry_at(
        &mut self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        write_mode: FakeIpWriteMode,
        lease_duration: Duration,
    ) -> AssignmentResult {
        let parsed_ip = match ip.parse::<IpAddr>() {
            Ok(parsed_ip) if parsed_ip.is_ipv6() == ipv6 => parsed_ip,
            _ => return AssignmentResult::Occupied { retry_at: None },
        };
        let ip_key = parsed_ip.to_string();
        let (ip_to_host, host_to_ip) = self.fake_ip_maps();
        let current_host = ip_to_host.get(&ip_key).cloned();
        let current_ip = host_to_ip
            .get(host_key)
            .and_then(|value| value.parse::<IpAddr>().ok());

        if current_host.as_deref() == Some(host) && current_ip == Some(parsed_ip) {
            self.renew_fake_ip_lease(&ip_key, lease_duration, write_mode.persistent);
            return AssignmentResult::Assigned;
        }

        let ip_is_referenced =
            current_host.is_some() || current_ip == Some(parsed_ip);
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
                let retry_at = self.renew_fake_ip_lease(
                    &ip_key,
                    lease_duration,
                    write_mode.persistent,
                );
                return AssignmentResult::Occupied { retry_at };
            }
            _ => {}
        }

        self.set_fake_ip_mapping_in(
            &ip_key,
            host_key,
            host,
            ipv6,
            write_mode.persistent,
            write_mode.clear_stale,
        );
        self.renew_fake_ip_lease(&ip_key, lease_duration, write_mode.persistent);
        AssignmentResult::Assigned
    }

    fn renew_fake_ip_lease(
        &mut self,
        ip: &str,
        lease_duration: Duration,
        persistent: bool,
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
        if persistent {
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
        self.delete_fake_ip_by_host_family(host, false, true, true);
        self.delete_fake_ip_by_host_family(host, true, true, true);
    }

    pub fn delete_fake_ip_by_host_family(
        &mut self,
        host: &str,
        ipv6: bool,
        persistent: bool,
        active: bool,
    ) {
        let host_key = if ipv6 {
            format!("::chimera-fake-ip-v6::{host}")
        } else {
            host.to_owned()
        };

        Self::delete_fake_ip_mapping(
            &host_key,
            host,
            ipv6,
            &mut self.fake_ip_ip_to_host,
            &mut self.fake_ip_host_to_ip,
        );
        if persistent || active {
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

        let stale_ips: Vec<_> = ip_to_host
            .iter()
            .filter(|(ip, mapped_host)| {
                mapped_host.as_str() == host
                    && ip
                        .parse::<IpAddr>()
                        .is_ok_and(|address| address.is_ipv6() == ipv6)
            })
            .map(|(ip, _)| ip.clone())
            .collect();
        for ip in stale_ips {
            ip_to_host.remove(&ip);
            if host_to_ip.get(host_key).map(String::as_str) == Some(ip.as_str()) {
                host_to_ip.remove(host_key);
            }
        }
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
    use super::*;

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
            assert!(
                cache
                    .try_assign_fake_ip(
                        "198.18.0.2",
                        "a.example",
                        "a.example",
                        false,
                        !reload,
                        Duration::from_secs(60),
                    )
                    .await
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
        let ip = "198.18.0.2";
        assert!(
            original
                .try_assign_fake_ip(
                    ip,
                    "first.example",
                    "first.example",
                    false,
                    true,
                    Duration::from_secs(30),
                )
                .await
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

        assert!(
            !restored
                .try_assign_fake_ip(
                    ip,
                    "second.example",
                    "second.example",
                    false,
                    true,
                    Duration::from_secs(30),
                )
                .await,
            "restart must preserve an unexpired fake-IP lease"
        );
        assert_eq!(
            restored.get_fake_host_by_ip(ip, true).await.as_deref(),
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
        cache
            .set_fake_ip_mapping_with_persistence(
                ip,
                "new.example",
                "new.example",
                false,
                false,
            )
            .await;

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
            cache.get_fake_host_by_ip(ip, false).await.as_deref(),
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

        assert_eq!(
            cache.get_fake_ip_by_host_key("old.example", false).await,
            None,
            "store_fake_ip=false must not expose a persisted mapping after process startup"
        );
        assert_eq!(
            cache.get_fake_host_by_ip("198.18.0.2", false).await,
            None,
            "the reverse index should follow the same non-persistent setting"
        );
        assert!(
            cache
                .try_assign_fake_ip(
                    "198.18.0.2",
                    "new.example",
                    "new.example",
                    false,
                    false,
                    Duration::from_secs(60),
                )
                .await,
            "an ignored persisted mapping must not leave behind a hidden address-pool lease"
        );
    }
}
