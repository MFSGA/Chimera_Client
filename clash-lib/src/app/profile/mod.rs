use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::{error, trace, warn};

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Db {
    #[serde(default)]
    selected: HashMap<String, String>,
    #[serde(default)]
    ip_to_host: HashMap<String, String>,
    #[serde(default)]
    host_to_ip: HashMap<String, String>,
    #[serde(default)]
    fake_ip_lease_until_ms: HashMap<String, u64>,
    // todo: implement smart stats persistence in the future
    // #[serde(default)]
    // smart_stats: HashMap<String, crate::proxy::group::smart::state::SmartStateData>,
    #[serde(default)]
    smart_policy_priority: HashMap<String, String>,
}

#[derive(Clone)]
pub struct ThreadSafeCacheFile(Arc<tokio::sync::RwLock<CacheFile>>);

impl ThreadSafeCacheFile {
    pub fn new(path: &str, store_selected: bool) -> Self {
        let store = Arc::new(tokio::sync::RwLock::new(CacheFile::new(
            path,
            store_selected,
        )));

        let path = path.to_string();
        let store_weak = Arc::downgrade(&store);

        if store_selected {
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
                    let Some(store) = store_weak.upgrade() else {
                        break;
                    };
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

                    match tokio::fs::write(&path, s).await {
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

        Self(store)
    }

    pub async fn set_selected(&self, group: &str, server: &str) {
        let mut g = self.0.write().await;
        if g.store_selected() {
            g.set_selected(group, server);
        }
    }

    pub async fn get_selected(&self, group: &str) -> Option<String> {
        let g = self.0.read().await;
        if g.store_selected() {
            g.db.selected.get(group).cloned()
        } else {
            None
        }
    }

    pub async fn set_ip_to_host(&self, ip: &str, host: &str) {
        self.0.write().await.set_ip_to_host(ip, host);
    }

    pub async fn set_fake_ip_mapping(
        &self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
    ) {
        self.0
            .write()
            .await
            .set_fake_ip_mapping(ip, host_key, host, ipv6);
    }

    pub async fn set_host_to_ip(&self, host: &str, ip: &str) {
        self.0.write().await.set_host_to_ip(host, ip);
    }

    pub async fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.0.read().await.get_fake_ip(ip_or_host)
    }

    pub(crate) async fn get_fake_ip_by_host_key(
        &self,
        host_key: &str,
    ) -> Option<String> {
        self.0.read().await.db.host_to_ip.get(host_key).cloned()
    }

    pub(crate) async fn get_fake_ip_by_host_and_renew_lease(
        &self,
        host_key: &str,
        host: &str,
        ipv6: bool,
        lease_duration: Duration,
    ) -> Option<String> {
        self.0
            .write()
            .await
            .get_fake_ip_by_host_and_renew_lease(
                host_key,
                host,
                ipv6,
                lease_duration,
            )
            .map(|ip| ip.to_string())
    }

    pub(crate) async fn try_assign_fake_ip(
        &self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        lease_duration: Duration,
    ) -> bool {
        self.0.write().await.try_assign_fake_ip(
            ip,
            host_key,
            host,
            ipv6,
            lease_duration,
        )
    }

    pub(crate) async fn get_fake_host_by_ip(&self, ip: &str) -> Option<String> {
        self.0.read().await.db.ip_to_host.get(ip).cloned()
    }

    pub async fn delete_fake_ip_by_host(&self, host: &str) {
        self.0.write().await.delete_fake_ip_by_host(host);
    }

    pub async fn delete_fake_ip_by_host_family(&self, host: &str, ipv6: bool) {
        self.0
            .write()
            .await
            .delete_fake_ip_by_host_family(host, ipv6);
    }
}

struct CacheFile {
    db: Db,
    // Monotonic in-process deadlines mirror the serialized wall-clock leases.
    // Legacy mappings without a lease receive one full TTL of quarantine.
    fake_ip_leases: HashMap<String, Option<Instant>>,

    store_selected: bool,
}

impl CacheFile {
    pub fn new(path: &str, store_selected: bool) -> Self {
        let db = match std::fs::read_to_string(path) {
            Ok(s) => match serde_yaml::from_str(&s) {
                Ok(db) => db,
                Err(e) => {
                    error!(
                        "failed to parse cache file: {}, initializing a new one",
                        e
                    );
                    Db {
                        selected: HashMap::new(),
                        ip_to_host: HashMap::new(),
                        host_to_ip: HashMap::new(),
                        fake_ip_lease_until_ms: HashMap::new(),
                        // smart_stats: HashMap::new(),
                        smart_policy_priority: HashMap::new(),
                    }
                }
            },
            Err(e) => {
                warn!("failed to read cache file: {}, initializing a new one", e);
                Db {
                    selected: HashMap::new(),
                    ip_to_host: HashMap::new(),
                    host_to_ip: HashMap::new(),
                    fake_ip_lease_until_ms: HashMap::new(),
                    // smart_stats: HashMap::new(),
                    smart_policy_priority: HashMap::new(),
                }
            }
        };

        let wall_now = wall_clock_millis();
        let monotonic_now = Instant::now();
        let fake_ip_leases = db
            .fake_ip_lease_until_ms
            .iter()
            .map(|(ip, expires_at_ms)| {
                let remaining_ms = expires_at_ms.saturating_sub(wall_now);
                (
                    ip.clone(),
                    monotonic_now.checked_add(Duration::from_millis(remaining_ms)),
                )
            })
            .collect();

        Self {
            db,
            fake_ip_leases,
            store_selected,
        }
    }

    pub fn store_selected(&self) -> bool {
        self.store_selected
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
        if let Some(previous_host) = self.db.ip_to_host.remove(ip)
            && previous_host != host
        {
            let previous_host_key = if ipv6 {
                format!("::chimera-fake-ip-v6::{previous_host}")
            } else {
                previous_host
            };
            if self
                .db
                .host_to_ip
                .get(&previous_host_key)
                .is_some_and(|previous_ip| previous_ip == ip)
            {
                self.db.host_to_ip.remove(&previous_host_key);
            }
        }
        if let Some(previous_ip) = self.db.host_to_ip.remove(host_key)
            && previous_ip != ip
            && previous_ip
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_ipv6() == ipv6)
            && self
                .db
                .ip_to_host
                .get(&previous_ip)
                .is_some_and(|previous_host| previous_host == host)
        {
            self.db.ip_to_host.remove(&previous_ip);
        }
        self.db.ip_to_host.insert(ip.to_string(), host.to_string());
        self.db
            .host_to_ip
            .insert(host_key.to_string(), ip.to_string());
    }

    pub fn set_host_to_ip(&mut self, host: &str, ip: &str) {
        self.db.host_to_ip.insert(host.to_string(), ip.to_string());
    }

    pub fn get_fake_ip(&self, ip_or_host: &str) -> Option<String> {
        self.db
            .ip_to_host
            .get(ip_or_host)
            .or_else(|| self.db.host_to_ip.get(ip_or_host))
            .cloned()
    }

    fn get_fake_ip_by_host_and_renew_lease(
        &mut self,
        host_key: &str,
        host: &str,
        ipv6: bool,
        lease_duration: Duration,
    ) -> Option<IpAddr> {
        let ip = self.db.host_to_ip.get(host_key)?.parse::<IpAddr>().ok()?;
        if ip.is_ipv6() != ipv6
            || self.db.ip_to_host.get(&ip.to_string()).map(String::as_str)
                != Some(host)
        {
            return None;
        }
        self.renew_fake_ip_lease(&ip.to_string(), lease_duration);
        Some(ip)
    }

    fn try_assign_fake_ip(
        &mut self,
        ip: &str,
        host_key: &str,
        host: &str,
        ipv6: bool,
        lease_duration: Duration,
    ) -> bool {
        let parsed_ip = match ip.parse::<IpAddr>() {
            Ok(parsed_ip) if parsed_ip.is_ipv6() == ipv6 => parsed_ip,
            _ => return false,
        };
        let ip_key = parsed_ip.to_string();
        let current_host = self.db.ip_to_host.get(&ip_key).map(String::as_str);
        let current_ip = self
            .db
            .host_to_ip
            .get(host_key)
            .and_then(|value| value.parse::<IpAddr>().ok());

        if current_host == Some(host) && current_ip == Some(parsed_ip) {
            self.renew_fake_ip_lease(&ip_key, lease_duration);
            return true;
        }

        let ip_is_referenced =
            current_host.is_some() || current_ip == Some(parsed_ip);
        let now = Instant::now();
        match self.fake_ip_leases.get(&ip_key).copied() {
            Some(None) => return false,
            Some(Some(expires_at)) if expires_at > now => return false,
            None if ip_is_referenced => {
                self.renew_fake_ip_lease(&ip_key, lease_duration);
                return false;
            }
            _ => {}
        }

        self.set_fake_ip_mapping(&ip_key, host_key, host, ipv6);
        self.renew_fake_ip_lease(&ip_key, lease_duration);
        true
    }

    fn renew_fake_ip_lease(&mut self, ip: &str, lease_duration: Duration) {
        let monotonic_deadline = Instant::now().checked_add(lease_duration);
        let lease_ms = u64::try_from(lease_duration.as_millis()).unwrap_or(u64::MAX);
        let wall_deadline = wall_clock_millis().saturating_add(lease_ms);
        self.fake_ip_leases
            .insert(ip.to_owned(), monotonic_deadline);
        self.db
            .fake_ip_lease_until_ms
            .insert(ip.to_owned(), wall_deadline);
    }

    pub fn delete_fake_ip_by_host(&mut self, host: &str) {
        self.db.host_to_ip.remove(host);
        self.db
            .ip_to_host
            .retain(|_, mapped_host| mapped_host != host);
    }

    pub fn delete_fake_ip_by_host_family(&mut self, host: &str, ipv6: bool) {
        let host_key = if ipv6 {
            format!("::chimera-fake-ip-v6::{host}")
        } else {
            host.to_owned()
        };
        self.db.host_to_ip.remove(&host_key);
        self.db.ip_to_host.retain(|ip, mapped_host| {
            if mapped_host != host {
                return true;
            }
            ip.parse::<std::net::IpAddr>()
                .map(|address| address.is_ipv6() != ipv6)
                .unwrap_or(true)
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
    use super::*;

    #[tokio::test]
    async fn background_flush_does_not_keep_cache_alive() {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let path = temp.path().join("cache.yaml");
        let cache = ThreadSafeCacheFile::new(
            path.to_str().expect("cache path must be utf-8"),
            true,
        );
        let weak = Arc::downgrade(&cache.0);

        drop(cache);

        assert!(
            weak.upgrade().is_none(),
            "background cache flush task must not pin obsolete runtime state"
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
                    Duration::from_secs(30),
                )
                .await
        );

        let serialized = {
            let cache = original.0.read().await;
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
                    Duration::from_secs(30),
                )
                .await,
            "restart must preserve an unexpired fake-IP lease"
        );
        assert_eq!(
            restored.get_fake_host_by_ip(ip).await.as_deref(),
            Some("first.example")
        );
    }
}
