//! Idle AnyTLS sessions, kept for later requests.

use std::{
    sync::{Arc, Mutex, MutexGuard, Once, PoisonError, Weak},
    time::Duration,
};

use tokio::time::Instant;

use super::session::Session;
use crate::session::Session as ProxySession;

/// As in anytls-go, for values that are missing or too small.
const DEFAULT_INTERVAL: Duration = Duration::from_secs(30);
const MIN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct PoolOptions {
    pub check_interval: Option<Duration>,
    pub idle_timeout: Option<Duration>,
    /// Idle sessions to keep even after the timeout.
    pub min_idle: usize,
}

/// How a connection leaves this host. Only sessions with the same route can
/// replace each other.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Route {
    iface: Option<(String, u32)>,
    so_mark: Option<u32>,
}

impl From<&ProxySession> for Route {
    fn from(sess: &ProxySession) -> Self {
        Self {
            iface: sess.iface.as_ref().map(|i| (i.name.clone(), i.index)),
            #[cfg(target_os = "linux")]
            so_mark: sess.so_mark,
            #[cfg(not(target_os = "linux"))]
            so_mark: None,
        }
    }
}

struct IdleSession {
    session: Arc<Session>,
    route: Route,
    since: Instant,
}

pub(super) struct SessionPool {
    check_interval: Duration,
    idle_timeout: Duration,
    min_idle: usize,
    idle: Mutex<Vec<IdleSession>>,
    cleaner: Once,
}

impl SessionPool {
    pub(super) fn new(opts: PoolOptions) -> Self {
        let or_default = |value: Option<Duration>| {
            value
                .filter(|v| *v > MIN_INTERVAL)
                .unwrap_or(DEFAULT_INTERVAL)
        };
        Self {
            check_interval: or_default(opts.check_interval),
            idle_timeout: or_default(opts.idle_timeout),
            min_idle: opts.min_idle,
            idle: Default::default(),
            cleaner: Once::new(),
        }
    }

    fn idle(&self) -> MutexGuard<'_, Vec<IdleSession>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn empty(&self) -> Self {
        Self {
            check_interval: self.check_interval,
            idle_timeout: self.idle_timeout,
            min_idle: self.min_idle,
            idle: Default::default(),
            cleaner: Once::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.idle().len()
    }

    /// Takes the newest session for `route`.
    pub(super) fn take(&self, route: &Route) -> Option<Arc<Session>> {
        let mut idle = self.idle();
        idle.retain(|i| !i.session.is_closed());
        let (newest, _) = idle
            .iter()
            .enumerate()
            .filter(|(_, i)| i.route == *route)
            .max_by_key(|(_, i)| i.session.seq)?;
        Some(idle.swap_remove(newest).session)
    }

    pub(super) fn put(self: &Arc<Self>, session: Arc<Session>, route: Route) {
        if !session.is_reusable() {
            return;
        }
        self.idle().push(IdleSession {
            session,
            route,
            since: Instant::now(),
        });
        self.cleaner.call_once(|| {
            tokio::spawn(Self::clean_regularly(
                Arc::downgrade(self),
                self.check_interval,
            ));
        });
    }

    async fn clean_regularly(pool: Weak<Self>, interval: Duration) {
        loop {
            tokio::time::sleep(interval).await;
            let Some(pool) = pool.upgrade() else { return };
            pool.clean();
        }
    }

    /// Closes the sessions idle for too long, the oldest first.
    fn clean(&self) {
        let mut idle = self.idle();
        idle.retain(|i| !i.session.is_closed());
        idle.sort_by_key(|i| std::cmp::Reverse(i.session.seq));
        let mut kept = 0;
        idle.retain(|i| {
            let keep = i.since.elapsed() < self.idle_timeout || kept < self.min_idle;
            kept += usize::from(keep);
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{super::session::tests::connected, *};

    fn route(so_mark: u32) -> Route {
        Route {
            iface: None,
            so_mark: Some(so_mark),
        }
    }

    #[tokio::test]
    async fn takes_the_newest_open_session_of_the_route() -> anyhow::Result<()> {
        let pool = Arc::new(SessionPool::new(PoolOptions::default()));
        let (old, _old_server) = connected().await?;
        let (new, _new_server) = connected().await?;
        let (other, _other_server) = connected().await?;
        let (dead, dead_server) = connected().await?;
        let newest = new.seq;
        pool.put(new, route(1));
        pool.put(old, route(1));
        pool.put(other, route(2));
        pool.put(dead.clone(), route(1));
        drop(dead_server);
        dead.closed().await;

        assert_eq!(pool.take(&route(1)).map(|s| s.seq), Some(newest));
        assert_eq!(pool.len(), 2);
        assert!(pool.take(&route(3)).is_none());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn closes_the_oldest_idle_sessions() -> anyhow::Result<()> {
        let pool = Arc::new(SessionPool::new(PoolOptions {
            check_interval: Some(Duration::from_secs(10)),
            idle_timeout: Some(Duration::from_secs(15)),
            min_idle: 1,
        }));
        let (old, _old_server) = connected().await?;
        let (new, _new_server) = connected().await?;
        let newest = new.seq;
        pool.put(old, route(1));
        pool.put(new, route(1));

        tokio::time::sleep(Duration::from_secs(11)).await;
        assert_eq!(pool.len(), 2);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.take(&route(1)).map(|s| s.seq), Some(newest));
        Ok(())
    }
}
