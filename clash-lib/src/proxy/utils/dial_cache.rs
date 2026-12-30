use std::{
    future::Future,
    sync::{Mutex, MutexGuard},
};

use crate::{app::net::OutboundInterface, common::singleflight::SingleFlight};

type BindingKey = Option<(u32, String)>;

fn binding_key(iface: Option<&OutboundInterface>) -> BindingKey {
    iface.map(|i| (i.index, i.name.clone()))
}

/// One connection per outbound interface. Callers that need the same one share
/// a dial, and its failure. No lock is held while dialing.
pub struct DialCache<T, E = String> {
    conns: Mutex<std::collections::HashMap<BindingKey, T>>,
    dials: SingleFlight<BindingKey, Result<T, E>>,
}

impl<T, E> Default for DialCache<T, E> {
    fn default() -> Self {
        Self {
            conns: Default::default(),
            dials: Default::default(),
        }
    }
}

impl<T: Clone, E: Clone> DialCache<T, E> {
    fn lock(&self) -> MutexGuard<'_, std::collections::HashMap<BindingKey, T>> {
        self.conns.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The last connection through `iface`, which may be dead by now.
    pub fn get(&self, iface: Option<&OutboundInterface>) -> Option<T> {
        self.lock().get(&binding_key(iface)).cloned()
    }

    /// Returns the live connection through `iface`, or else joins the dial in
    /// flight for it, starting one if there is none. `retire` closes what the
    /// new connection replaces.
    pub async fn get_or_dial<F, Fut>(
        &self,
        iface: Option<&OutboundInterface>,
        is_alive: impl Fn(&T) -> bool,
        retire: impl Fn(T),
        dial: F,
    ) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let live = || self.get(iface).filter(|c| is_alive(c));
        if let Some(c) = live() {
            return Ok(c);
        }
        self.dials
            .work(binding_key(iface), || async {
                // A dial that finished just before this one started may have
                // cached a connection already.
                if let Some(c) = live() {
                    return Ok(c);
                }
                let value = dial().await?;
                let retired = self.lock().insert(binding_key(iface), value.clone());
                retired.into_iter().for_each(&retire);
                Ok(value)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };

    use tokio::sync::Notify;

    use super::*;

    type Conn = Arc<AtomicBool>; // alive flag

    #[derive(Default)]
    struct Fixture {
        conns: DialCache<Conn>,
        runs: AtomicUsize,
    }

    impl Fixture {
        fn new() -> Self {
            Self::default()
        }

        async fn get(
            &self,
            gate: Option<&Notify>,
            result: Result<(), &str>,
        ) -> Result<Conn, String> {
            self.conns
                .get_or_dial(
                    None,
                    |c| c.load(SeqCst),
                    |_| {},
                    || async {
                        self.runs.fetch_add(1, SeqCst);
                        if let Some(gate) = gate {
                            gate.notified().await;
                        }
                        result
                            .map(|_| Arc::new(AtomicBool::new(true)))
                            .map_err(str::to_owned)
                    },
                )
                .await
        }
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_dial() {
        let f = Fixture::new();
        let gate = Notify::new();
        let (a, b, c, _) = tokio::join!(
            f.get(Some(&gate), Ok(())),
            f.get(Some(&gate), Ok(())),
            f.get(Some(&gate), Ok(())),
            async {
                tokio::task::yield_now().await;
                gate.notify_one();
            }
        );
        assert_eq!(f.runs.load(SeqCst), 1);
        let (a, b, c) = (a.unwrap(), b.unwrap(), c.unwrap());
        assert!(Arc::ptr_eq(&a, &b) && Arc::ptr_eq(&b, &c));
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_failure() {
        let f = Fixture::new();
        let gate = Notify::new();
        let (a, b, _) = tokio::join!(
            f.get(Some(&gate), Err("boom")),
            f.get(Some(&gate), Err("boom")),
            async {
                tokio::task::yield_now().await;
                gate.notify_one();
            }
        );
        assert_eq!(f.runs.load(SeqCst), 1);
        assert_eq!(a.unwrap_err(), "boom");
        assert_eq!(b.unwrap_err(), "boom");
    }

    #[tokio::test]
    async fn live_cached_connection_skips_the_dial() {
        let f = Fixture::new();
        let first = f.get(None, Ok(())).await.unwrap();
        // A pending dial would hang this call if it were joined.
        let gate = Notify::new();
        let again = f.get(Some(&gate), Ok(())).await.unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(f.runs.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn dead_cached_connection_is_redialed() {
        let f = Fixture::new();
        let first = f.get(None, Ok(())).await.unwrap();
        first.store(false, SeqCst);
        let second = f.get(None, Ok(())).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(f.runs.load(SeqCst), 2);
    }
}
