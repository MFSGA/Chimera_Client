use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    io::ErrorKind,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

use futures::{StreamExt, stream::FuturesUnordered};
use tokio::sync::{Mutex, Notify, watch};

use crate::{config::internal::proxy::HealthCheckProbe, proxy::AnyOutboundHandler};

use super::ProxyManager;

type Members = Arc<Vec<AnyOutboundHandler>>;

const IDLE: u8 = 0;
const WATCHING: u8 = 1;
const REQUESTED: u8 = 2;

struct Schedule {
    members: watch::Sender<Members>,
    pending: AtomicBool,
    needs_verification: AtomicBool,
    recovered: OnceLock<watch::Sender<()>>,
    // Like meow-rs group::DialFailureTracker, coalesce demand into a
    // single wake. The state is authoritative even across cancelled waits.
    partial: AtomicU8,
    partial_wake: Notify,
    wake: Notify,
    checking: Mutex<()>,
}

// Subscribe only to schedulers actually encountered by this sweep. A watch
// receiver does not retain the child task or its member list. When the round
// is replaced or succeeds, all of its subscriptions are dropped.
type Children = HashMap<usize, watch::Receiver<()>>;

struct Sweep {
    parent: usize,
    demand: bool,
    children: RefCell<Children>,
}

tokio::task_local! {
    static SWEEP: Sweep;
}

impl Sweep {
    fn observe(&self, child: &Schedule) {
        let key = std::ptr::from_ref(child).addr();
        if key == self.parent {
            return;
        }
        self.children.borrow_mut().entry(key).or_insert_with(|| {
            let receiver = child.subscribe_recovery();
            // A failed Smart parent can reject a connection before the
            // child is selected. Forward only a new demand, never a timer.
            if self.demand && child.needs_verification.load(Ordering::Acquire) {
                child.request();
            }
            receiver
        });
    }

    async fn child_recovered(children: &mut Children) {
        let mut events: FuturesUnordered<_> = std::mem::take(children)
            .into_values()
            .map(|mut rx| async move { rx.changed().await })
            .collect();
        while let Some(event) = events.next().await {
            if event.is_ok() {
                return;
            }
        }
        // Closing every subscription is not evidence of recovery.
        std::future::pending().await
    }
}

#[derive(Clone)]
struct ProbeConfig {
    url: String,
    probe: HealthCheckProbe,
    minimum_bytes: usize,
    minimum_events: usize,
    maximum_first_byte: std::time::Duration,
    expected_echo: String,
    timeout: Option<std::time::Duration>,
    proxy_manager: ProxyManager,
}

pub struct HealthCheck {
    interval: u64,
    lazy: bool,
    config: ProbeConfig,
    inner: Arc<Schedule>,
    task_handle: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for HealthCheck {
    fn drop(&mut self) {
        if let Some(handle) = self
            .task_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            handle.abort();
        }
    }
}

impl HealthCheck {
    pub fn new(
        proxies: Vec<AnyOutboundHandler>,
        url: String,
        interval: u64,
        lazy: bool,
        proxy_manager: ProxyManager,
    ) -> Self {
        Self {
            interval,
            lazy,
            config: ProbeConfig {
                url,
                probe: HealthCheckProbe::Http,
                minimum_bytes: 0,
                minimum_events: 0,
                maximum_first_byte: Duration::ZERO,
                expected_echo: String::new(),
                timeout: None,
                proxy_manager,
            },
            inner: Arc::new(Schedule {
                members: watch::channel(Arc::new(proxies)).0,
                pending: AtomicBool::new(false),
                needs_verification: AtomicBool::new(false),
                recovered: OnceLock::new(),
                partial: AtomicU8::new(IDLE),
                partial_wake: Notify::new(),
                wake: Notify::new(),
                checking: Mutex::new(()),
            }),
            task_handle: std::sync::Mutex::new(None),
        }
    }

    /// Register accepted provider endpoints before a revision becomes visible.
    /// A privacy-mode refresh may not silently publish new hostnames while the
    /// resolver still routes them through ordinary nameserver/fallback.
    pub(crate) async fn replace_provider_dns_domains(
        &self,
        provider: &str,
        proxies: &[AnyOutboundHandler],
    ) -> anyhow::Result<()> {
        self.config
            .proxy_manager
            .replace_provider_dns_domains(provider, proxies)
            .await
    }

    pub fn with_probe(
        mut self,
        probe: HealthCheckProbe,
        minimum_bytes: usize,
        minimum_events: usize,
        maximum_first_byte: std::time::Duration,
        expected_echo: String,
        timeout: Option<std::time::Duration>,
    ) -> Self {
        self.config.probe = probe;
        self.config.minimum_bytes = minimum_bytes;
        self.config.minimum_events = minimum_events;
        self.config.maximum_first_byte = maximum_first_byte;
        self.config.expected_echo = expected_echo;
        self.config.timeout = timeout;
        self
    }

    /// Start at most one scheduler. Zero interval leaves manual checks enabled.
    pub async fn kick_off(&self) {
        self.start();
    }

    pub(super) fn start(&self) {
        if !self.auto() {
            return;
        }
        let mut handle = self
            .task_handle
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if handle.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        *handle = Some(tokio::spawn(self.inner.clone().run(
            self.config.clone(),
            Duration::from_secs(self.interval),
            self.lazy,
        )));
    }

    /// Only real use of an automatic lazy provider requests a check. A probe
    /// through a nested group must not wake all of that group's providers.
    pub async fn touch(&self) {
        if !self.auto() {
            return;
        }
        if super::probing() {
            let _ = SWEEP.try_with(|sweep| sweep.observe(&self.inner));
        } else if self.lazy || self.inner.needs_verification.load(Ordering::Acquire)
        {
            self.inner.request();
        }
    }

    pub(crate) fn request_smart_recovery(&self) {
        if self.inner.partial.load(Ordering::Acquire) == WATCHING
            && self
                .inner
                .partial
                .compare_exchange(
                    WATCHING,
                    REQUESTED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            self.inner.partial_wake.notify_one();
        }
    }

    // Publication may race with the worker checking the DNS owner. Notify
    // even then. A wake alone cannot create demand for an idle lazy provider.
    pub(super) fn resume(&self) {
        if self.auto() {
            self.inner.wake.notify_one();
        }
    }

    /// Explicit checks also work with interval zero and never arm the timer.
    pub async fn check(&self) {
        let mut members = self.inner.members.subscribe();
        self.inner
            .check_once(&self.config, &mut members, false)
            .await;
    }

    pub async fn update(&self, proxies: Vec<AnyOutboundHandler>) {
        // Reset the timer and detach the previous sweep, but preserve an
        // unresolved outage. A replacement can have the same name and still
        // be excluded by Smart until it actually passes a check.
        self.inner.members.send_replace(Arc::new(proxies));
    }

    pub fn auto(&self) -> bool {
        self.interval != 0
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Reachable,
    Partial(VecDeque<usize>),
    AllFailed,
    Inconclusive,
}

// Only a completed sweep in which every dial failed shortens the interval.
// Remember the delay, not an unbounded retry counter.
fn next_delay(interval: Duration, previous: Option<Duration>) -> Duration {
    previous
        .map_or(Duration::from_secs(10), |d| d.saturating_mul(2))
        .min(interval)
}

enum Round {
    Finished(Outcome),
    Superseded,
    NoMembers,
    Blocked,
}

impl Schedule {
    fn subscribe_recovery(&self) -> watch::Receiver<()> {
        self.recovered
            .get_or_init(|| watch::channel(()).0)
            .subscribe()
    }

    async fn manual_recovery(&self) {
        // Subscribe before checking to cover a concurrent successful check.
        let mut recovery = self.subscribe_recovery();
        if self.needs_verification.load(Ordering::Acquire) {
            let _ = recovery.changed().await;
        }
    }

    fn request(&self) {
        if !self.pending.load(Ordering::Acquire)
            && !self.pending.swap(true, Ordering::AcqRel)
        {
            self.wake.notify_one();
        }
    }

    async fn wait_for_use(&self) {
        while !self.pending.load(Ordering::Acquire) {
            self.wake.notified().await;
        }
    }

    async fn check_once(
        &self,
        config: &ProbeConfig,
        members: &mut watch::Receiver<Members>,
        allow_partial: bool,
    ) -> Round {
        // Serialize explicit and background checks. Member publication and
        // traffic never wait on a network operation.
        let _guard = self.checking.lock().await;
        // A newer full sweep (including a manual check) owns recovery.
        self.partial.store(IDLE, Ordering::Release);
        let current = members.borrow_and_update().clone();
        if current.is_empty() {
            return Round::NoMembers;
        }
        // Literal IP destinations bypass resolver lookups, so check the DNS
        // owner before every round, including manual and post-commit checks.
        if !config.proxy_manager.permits_background_egress() {
            return Round::Blocked;
        }
        // A failure can be visible to Smart before the last healthy member
        // finishes. Start collecting demand before publishing any results.
        if allow_partial && current.len() > 1 {
            self.partial.store(WATCHING, Ordering::Release);
        }
        let result = tokio::select! {
            biased;
            _ = members.changed() => Round::Superseded,
            result = config.run_check(&current) => result,
        };
        if !matches!(result, Round::Finished(Outcome::Partial(_))) {
            self.partial.store(IDLE, Ordering::Release);
        }
        if let Round::Finished(outcome) = &result {
            // Serialize publication against update(), including manual checks.
            let published = self.members.borrow();
            if !Arc::ptr_eq(&current, &published) {
                self.partial.store(IDLE, Ordering::Release);
                return Round::Superseded;
            }
            // A dial can return e.g. PermissionDenied and be excluded by
            // Smart. Keep accepting demand at the normal interval even
            // though only AllFailed qualifies for an accelerated retry.
            let reachable =
                matches!(outcome, Outcome::Reachable | Outcome::Partial(_));
            let was_pending =
                self.needs_verification.swap(!reachable, Ordering::AcqRel);
            if was_pending
                && reachable
                && let Some(signal) = self.recovered.get()
            {
                signal.send_replace(());
            }
        }
        result
    }

    // This is a branch of the existing worker, never a second probe task.
    // A partial outage does not move the next regular sweep or mark a parent
    // recovered. Only this provider's affected members can be reconsidered.
    async fn recheck_partial(
        &self,
        config: &ProbeConfig,
        current: &Members,
        interval: Duration,
        missed: &mut VecDeque<usize>,
    ) {
        let mut delay = next_delay(interval, None);
        let target = Some(config.url.clone());
        while !missed.is_empty() && delay < interval {
            let started = tokio::time::Instant::now();
            while self.partial.load(Ordering::Acquire) == WATCHING {
                self.partial_wake.notified().await;
            }
            if self.partial.load(Ordering::Acquire) != REQUESTED {
                break;
            }
            let remaining = delay.saturating_sub(started.elapsed());
            if !remaining.is_zero() {
                tokio::time::sleep(remaining).await;
            }
            let _guard = self.checking.lock().await;
            if self.partial.load(Ordering::Acquire) != REQUESTED
                || !Arc::ptr_eq(current, &self.members.borrow())
            {
                break;
            }
            // A small serial sample bounds load even for streaming probes.
            for _ in 0..missed.len().min(4) {
                let Some(index) = missed.pop_front() else {
                    break;
                };
                let Some(proxy) = current.get(index) else {
                    break;
                };
                if !config.proxy_manager.permits_background_egress() {
                    missed.clear();
                    break;
                }
                let Some(manager) = config
                    .proxy_manager
                    .for_recheck(proxy.name(), &target)
                    .await
                else {
                    continue;
                };
                if let Err(error) =
                    config.check_member(&manager, proxy.clone()).await
                    && retryable(&error)
                {
                    missed.push_back(index);
                }
            }
            delay = next_delay(interval, Some(delay));
            self.partial.store(WATCHING, Ordering::Release);
        }
        self.partial.store(IDLE, Ordering::Release);
        // Leave the original timer and pending lazy demand intact.
        std::future::pending().await
    }

    async fn run(
        self: Arc<Self>,
        config: ProbeConfig,
        interval: Duration,
        lazy: bool,
    ) {
        let mut members = self.members.subscribe();
        let mut due = !lazy;
        let mut retry = None;
        let mut expedited = false;
        loop {
            if !due {
                self.wait_for_use().await;
            }
            // Uses arriving during the sweep belong to the next round.
            let demand = self.pending.swap(false, Ordering::AcqRel);
            due = true;
            if members.has_changed().unwrap_or(true) {
                retry = None;
            }
            let sweep = Sweep {
                parent: Arc::as_ptr(&self).addr(),
                // On first use the real connection already reaches the
                // child. Forward demand only if the parent was blocked.
                demand: demand && self.needs_verification.load(Ordering::Acquire),
                children: RefCell::default(),
            };
            let (round, children) = SWEEP
                .scope(sweep, async {
                    let round = self
                        .check_once(
                            &config,
                            &mut members,
                            next_delay(interval, None) < interval,
                        )
                        .await;
                    (round, SWEEP.with(|s| s.children.take()))
                })
                .await;
            // A scheduled round can trigger one immediate verification.
            // If that also fails, staggered child recoveries must not each
            // bypass the backoff and launch another full sweep.
            let verification = std::mem::take(&mut expedited);
            match round {
                Round::Finished(outcome) => {
                    retry = (outcome == Outcome::AllFailed)
                        .then(|| next_delay(interval, retry));
                    let mut partial = match outcome {
                        Outcome::Partial(indices) => indices,
                        _ => VecDeque::new(),
                    };
                    let mut children = if retry.is_some() && !verification {
                        children
                    } else {
                        drop(children);
                        Children::new()
                    };
                    loop {
                        let snapshot = members.borrow().clone();
                        tokio::select! {
                            biased;
                            _ = members.changed() => {
                                retry = None;
                                due = !lazy;
                            }
                            _ = self.manual_recovery(), if retry.is_some() => {
                                // A successful manual check cancels the early
                                // retry, including any pending child events.
                                retry = None;
                                children.clear();
                                continue;
                            }
                            _ = Sweep::child_recovered(&mut children), if !children.is_empty() => {
                                expedited = true;
                            }
                            _ = async {
                                tokio::time::sleep(retry.unwrap_or(interval)).await;
                                if lazy { self.wait_for_use().await; }
                            } => {}
                            // The original deadline and revision still own
                            // this work. Dropping it cancels an unfinished dial.
                            _ = self.recheck_partial(
                                &config, &snapshot, interval, &mut partial
                            ), if !partial.is_empty() => {}
                        }
                        self.partial.store(IDLE, Ordering::Release);
                        break;
                    }
                }
                Round::Superseded => retry = None,
                Round::NoMembers => {
                    retry = None;
                    // Initial provider fetch may complete after first use.
                    let _ = members.changed().await;
                }
                Round::Blocked => {
                    retry = None;
                    // Retain the request while the owner is unpublished.
                    // A busy provider must not wake the worker on every dial.
                    if demand {
                        self.pending.store(true, Ordering::Release);
                    }
                    tokio::select! {
                        _ = self.wake.notified() => {}
                        _ = members.changed() => {}
                        _ = tokio::time::sleep(interval) => {}
                    }
                }
            }
        }
    }
}

// Bound a newly active subscription's burst. Each future is owned by the
// current round, so replacing the member list drops unfinished probes too.
const MAX_IN_FLIGHT: usize = 32;

fn retryable(error: &std::io::Error) -> bool {
    !crate::proxy::utils::has_local_dial_error(error)
        && !matches!(
            error.kind(),
            ErrorKind::InvalidInput
                | ErrorKind::Unsupported
                | ErrorKind::PermissionDenied
                | ErrorKind::Interrupted
        )
}

impl ProbeConfig {
    async fn run_check(&self, proxies: &[AnyOutboundHandler]) -> Round {
        let limit = match self.probe {
            HealthCheckProbe::Http | HealthCheckProbe::Download => MAX_IN_FLIGHT,
            HealthCheckProbe::Sse | HealthCheckProbe::Websocket => 1,
        };
        let mut checks = FuturesUnordered::new();
        let mut members = proxies.iter().enumerate();
        let mut missed = VecDeque::new();
        let mut successes = 0;
        let mut failures = 0;
        let mut last_error = None;
        loop {
            while checks.len() < limit
                && let Some((index, proxy)) = members.next()
            {
                if !self.proxy_manager.permits_background_egress() {
                    return Round::Blocked;
                }
                checks.push(async move {
                    (
                        index,
                        self.check_member(&self.proxy_manager, proxy.clone()).await,
                    )
                });
            }
            match checks.next().await {
                Some((_, Ok(()))) => successes += 1,
                Some((index, Err(error))) => {
                    // A local dial, configuration or publication failure
                    // does not establish that the member was unreachable.
                    if retryable(&error) {
                        failures += 1;
                        if missed.len() < MAX_IN_FLIGHT {
                            missed.push_back(index);
                        }
                    }
                    last_error = Some(error.kind());
                }
                None => break,
            }
        }
        let total = proxies.len();
        if let Some(kind) = last_error {
            // One summary per sweep, including neither URLs nor member names.
            tracing::warn!(
                ?kind,
                successes,
                failures,
                total,
                "provider health check incomplete"
            );
        }
        Round::Finished(if successes > 0 && !missed.is_empty() {
            Outcome::Partial(missed)
        } else if successes > 0 {
            Outcome::Reachable
        } else if failures == total && total > 0 {
            Outcome::AllFailed
        } else {
            Outcome::Inconclusive
        })
    }

    async fn check_member(
        &self,
        manager: &ProxyManager,
        proxy: AnyOutboundHandler,
    ) -> std::io::Result<()> {
        let url = &self.url;
        let timeout = self.timeout;
        let result = match self.probe {
            HealthCheckProbe::Http => manager.url_test(proxy, url, timeout).await,
            #[cfg(feature = "extended-health-check")]
            HealthCheckProbe::Download => {
                manager
                    .download_test(proxy, url, timeout, self.minimum_bytes)
                    .await
            }
            #[cfg(feature = "extended-health-check")]
            HealthCheckProbe::Sse => {
                manager
                    .sse_test(
                        proxy,
                        url,
                        timeout,
                        self.minimum_events,
                        self.maximum_first_byte,
                    )
                    .await
            }
            #[cfg(all(feature = "extended-health-check", feature = "ws"))]
            HealthCheckProbe::Websocket => {
                manager
                    .websocket_test(proxy, url, timeout, &self.expected_echo)
                    .await
            }
            #[cfg(not(feature = "extended-health-check"))]
            HealthCheckProbe::Sse | HealthCheckProbe::Download => {
                return Err(ErrorKind::Unsupported.into());
            }
            #[cfg(not(all(feature = "extended-health-check", feature = "ws")))]
            HealthCheckProbe::Websocket => return Err(ErrorKind::Unsupported.into()),
        };
        result.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use async_trait::async_trait;
    use tokio::time::advance;

    use super::*;
    use crate::{
        app::{
            dispatcher::{BoxedChainedDatagram, BoxedChainedStream},
            dns::{SystemResolver, ThreadSafeDNSResolver},
        },
        proxy::{DialWithConnector, OutboundHandler, OutboundType},
        session::Session,
    };

    #[derive(Debug, Default)]
    struct CountProbe {
        name: Option<&'static str>,
        calls: AtomicUsize,
        healthy: AtomicBool,
        failure: Option<ErrorKind>,
        errno: Option<i32>,
        hold: bool,
        stall_after_first: bool,
        active: tokio::sync::Mutex<()>,
    }

    impl CountProbe {
        fn calls(&self) -> usize {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl DialWithConnector for CountProbe {}

    #[async_trait]
    impl OutboundHandler for CountProbe {
        fn name(&self) -> &str {
            self.name.unwrap_or("counted")
        }

        fn proto(&self) -> OutboundType {
            OutboundType::Direct
        }

        async fn connect_stream(
            &self,
            _: &Session,
            _: ThreadSafeDNSResolver,
        ) -> io::Result<BoxedChainedStream> {
            let _guard = self.active.lock().await;
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.hold || (self.stall_after_first && self.calls() > 1) {
                std::future::pending::<()>().await;
            }
            if self.healthy.load(Ordering::Relaxed) {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let (stream, mut server) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    let mut request = [0; 1024];
                    if server.read(&mut request).await.unwrap_or(0) > 0 {
                        let _ = server
                            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                            .await;
                    }
                });
                return Ok(Box::new(
                    crate::app::dispatcher::ChainedStreamWrapper::new(stream),
                ));
            }
            if let Some(errno) = self.errno {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Err(io::Error::new(
                self.failure.unwrap_or(ErrorKind::Other),
                "synthetic health probe",
            ))
        }

        async fn connect_datagram(
            &self,
            _: &Session,
            _: ThreadSafeDNSResolver,
        ) -> io::Result<BoxedChainedDatagram> {
            unreachable!("only TCP probes are expected")
        }
    }

    fn fixture(
        lazy: bool,
        interval: u64,
        proxy: Arc<CountProbe>,
    ) -> (HealthCheck, ThreadSafeDNSResolver) {
        let dns: ThreadSafeDNSResolver =
            Arc::new(SystemResolver::new(false).unwrap());
        let health = HealthCheck::new(
            vec![proxy],
            "http://127.0.0.1/health".to_owned(),
            interval,
            lazy,
            ProxyManager::new(dns.clone(), None),
        );
        (health, dns)
    }

    // Let both the scheduler and any per-node tasks settle without advancing
    // Tokio's paused clock.
    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    use crate::app::remote_content_manager::providers::proxy_provider::{
        ThreadSafeProxyProvider, plain_provider::PlainProvider,
    };

    fn nested(leaf: Arc<CountProbe>) -> (HealthCheck, ThreadSafeProxyProvider) {
        use crate::proxy::group::smart;

        let (child, _) = fixture(true, 90, leaf.clone());
        let manager = child.config.proxy_manager.clone();
        let provider: ThreadSafeProxyProvider = Arc::new(tokio::sync::RwLock::new(
            PlainProvider::new("child".into(), vec![leaf], child).unwrap(),
        ));
        let group = Arc::new(smart::Handler::new(
            smart::HandlerOptions {
                name: "child".into(),
                ..Default::default()
            },
            0,
            vec![provider.clone()],
            manager.clone(),
        ));
        let parent = HealthCheck::new(
            vec![group],
            "http://127.0.0.1/parent".into(),
            90,
            true,
            manager,
        );
        (parent, provider)
    }

    #[tokio::test(start_paused = true)]
    async fn child_recovery_rechecks_only_a_failed_parent_and_does_not_assume_success()
     {
        let leaf = Arc::new(CountProbe::default());
        let (parent, child) = nested(leaf.clone());
        let manager = &parent.config.proxy_manager;
        parent.kick_off().await;
        child.read().await.touch().await;
        settle().await;
        parent.touch().await;
        settle().await;
        assert!(!manager.alive("child").await);
        assert_eq!(manager.delay_history("child").await.len(), 1);
        // Manual success is real evidence for the child only. Fail the
        // parent's path again before the woken worker is polled.
        leaf.healthy.store(true, Ordering::Relaxed);
        child.read().await.healthcheck().await;
        leaf.healthy.store(false, Ordering::Relaxed);
        settle().await;
        assert_eq!(manager.delay_history("child").await.len(), 2);
        assert!(!manager.alive("child").await);
        // A second positive round is not another recovery transition.
        leaf.healthy.store(true, Ordering::Relaxed);
        child.read().await.healthcheck().await;
        settle().await;
        assert_eq!(manager.delay_history("child").await.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_recoveries_cannot_skip_the_same_parents_backoff_twice() {
        let leaf = Arc::new(CountProbe::default());
        let (parent, child) = nested(leaf.clone());
        let manager = &parent.config.proxy_manager;
        parent.kick_off().await;
        child.read().await.touch().await;
        settle().await;
        parent.touch().await;
        settle().await;
        for _ in 0..5 {
            leaf.healthy.store(true, Ordering::Relaxed);
            child.read().await.healthcheck().await;
            leaf.healthy.store(false, Ordering::Relaxed);
            settle().await;
            child.read().await.healthcheck().await;
            settle().await;
        }
        assert_eq!(manager.delay_history("child").await.len(), 2);
        parent.touch().await;
        advance(Duration::from_secs(19)).await;
        settle().await;
        assert_eq!(manager.delay_history("child").await.len(), 2);
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(manager.delay_history("child").await.len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn same_name_refresh_preserves_recovery_until_the_next_real_demand() {
        let old = Arc::new(CountProbe::default());
        let (child, _) = fixture(true, 90, old.clone());
        child.kick_off().await;
        child.touch().await;
        settle().await;
        let fixed = Arc::new(CountProbe::default());
        fixed.healthy.store(true, Ordering::Relaxed);
        child.update(vec![fixed.clone()]).await;
        settle().await;
        advance(Duration::from_secs(180)).await;
        settle().await;
        assert!(!child.config.proxy_manager.alive("counted").await);
        assert_eq!(fixed.calls(), 0);

        let sweep = Sweep {
            parent: 0,
            demand: true,
            children: RefCell::default(),
        };
        sweep.observe(&child.inner);
        settle().await;
        assert_eq!(old.calls(), 1);
        assert_eq!(fixed.calls(), 1);
        assert!(child.config.proxy_manager.alive("counted").await);
        assert!(
            sweep
                .children
                .borrow()
                .values()
                .any(|rx| matches!(rx.has_changed(), Ok(true)))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn manual_success_restores_the_automatic_interval_and_retry_delay() {
        let proxy = Arc::new(CountProbe::default());
        let (health, _) = fixture(false, 90, proxy.clone());
        health.kick_off().await;
        settle().await;
        advance(Duration::from_secs(1)).await;
        proxy.healthy.store(true, Ordering::Relaxed);
        health.check().await;
        settle().await;
        proxy.healthy.store(false, Ordering::Relaxed);
        advance(Duration::from_secs(89)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(proxy.calls(), 3);
        advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(proxy.calls(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn denied_child_dial_recovers_on_demand_at_normal_interval() {
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::Unsupported,
            ErrorKind::InvalidInput,
        ] {
            let leaf = Arc::new(CountProbe {
                failure: Some(kind),
                ..Default::default()
            });
            let (parent, child) = nested(leaf.clone());
            let manager = &parent.config.proxy_manager;
            parent.kick_off().await;
            child.read().await.touch().await;
            settle().await;
            parent.touch().await;
            settle().await;
            assert!(!manager.alive("counted").await);
            assert!(!manager.alive("child").await);

            // Only the parent saw a definite routing failure. New demand
            // must reach the child without shortening its 90s interval.
            leaf.healthy.store(true, Ordering::Relaxed);
            parent.touch().await;
            advance(Duration::from_secs(10)).await;
            settle().await;
            advance(Duration::from_secs(79)).await;
            settle().await;
            assert_eq!(leaf.calls(), 1, "{kind:?}");
            advance(Duration::from_secs(1)).await;
            settle().await;
            settle().await;
            assert!(manager.alive("child").await, "{kind:?}");
            assert_eq!(leaf.calls(), 3, "{kind:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_lazy_parent_forwards_new_demand_then_verifies_recovered_child() {
        let leaf = Arc::new(CountProbe::default());
        let (parent, child) = nested(leaf.clone());
        let manager = &parent.config.proxy_manager;
        parent.kick_off().await;
        child.read().await.touch().await;
        settle().await;
        parent.touch().await;
        settle().await;
        assert!(!manager.alive("child").await);
        advance(Duration::from_secs(120)).await;
        settle().await;
        assert_eq!(leaf.calls(), 1);
        leaf.healthy.store(true, Ordering::Relaxed);
        for _ in 0..100 {
            parent.touch().await;
        }
        settle().await;
        settle().await;
        assert!(manager.alive("child").await);
        assert_eq!(leaf.calls(), 3); // initial failure, child and parent verification
        advance(Duration::from_secs(300)).await;
        settle().await;
        assert_eq!(leaf.calls(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn child_recovery_cannot_probe_a_replaced_or_unused_parent() {
        let leaf = Arc::new(CountProbe::default());
        let (parent, child) = nested(leaf.clone());
        parent.kick_off().await;
        child.read().await.touch().await;
        settle().await;
        leaf.healthy.store(true, Ordering::Relaxed);
        child.read().await.healthcheck().await;
        settle().await;
        assert_eq!(leaf.calls(), 2);
        leaf.healthy.store(false, Ordering::Relaxed);
        child.read().await.healthcheck().await;
        parent.touch().await;
        settle().await;
        let replacement = Arc::new(CountProbe::default());
        parent.update(vec![replacement.clone()]).await;
        leaf.healthy.store(true, Ordering::Relaxed);
        child.read().await.healthcheck().await;
        settle().await;
        assert_eq!(replacement.calls(), 0);
    }

    #[tokio::test]
    async fn invalid_target_does_not_accelerate_or_create_a_failed_sample() {
        let proxy = Arc::new(CountProbe::default());
        let (mut health, _) = fixture(false, 90, proxy.clone());
        health.config.url = "not a valid URL".into();
        let mut members = health.inner.members.subscribe();
        assert!(matches!(
            health
                .inner
                .check_once(&health.config, &mut members, false)
                .await,
            Round::Finished(Outcome::Inconclusive)
        ));
        assert_eq!(proxy.calls(), 0);
        assert!(
            health
                .config
                .proxy_manager
                .delay_history("counted")
                .await
                .is_empty()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_dead_retries_back_off_to_interval_and_reset_on_success() {
        let proxy = Arc::new(CountProbe::default());
        let (health, _) = fixture(false, 45, proxy.clone());
        health.kick_off().await;
        settle().await;
        for (i, wait) in [10, 20, 40, 45, 45].into_iter().enumerate() {
            advance(Duration::from_secs(wait - 1)).await;
            settle().await;
            assert_eq!(proxy.calls(), i + 1);
            if i == 4 {
                proxy.healthy.store(true, Ordering::Relaxed);
            }
            advance(Duration::from_secs(1)).await;
            settle().await;
            assert_eq!(proxy.calls(), i + 2);
        }
        assert!(health.config.proxy_manager.alive("counted").await);
        proxy.healthy.store(false, Ordering::Relaxed);
        advance(Duration::from_secs(44)).await;
        settle().await;
        assert_eq!(proxy.calls(), 6);
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(proxy.calls(), 7);
        advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(proxy.calls(), 8);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_lazy_requires_new_demand_and_coalesces_bursts() {
        let proxy = Arc::new(CountProbe::default());
        let (health, _) = fixture(true, 300, proxy.clone());
        health.kick_off().await;
        health.touch().await;
        settle().await;
        for _ in 0..100 {
            health.touch().await;
        }
        advance(Duration::from_secs(9)).await;
        settle().await;
        assert_eq!(proxy.calls(), 1);
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
        advance(Duration::from_secs(900)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
        health.touch().await;
        settle().await;
        assert_eq!(proxy.calls(), 3);
    }

    async fn mixed_smart(
        interval: u64,
    ) -> (
        crate::proxy::group::smart::Handler,
        Arc<CountProbe>,
        Arc<CountProbe>,
        ProxyManager,
    ) {
        use crate::proxy::group::smart;

        let bad = Arc::new(CountProbe::default());
        let good = Arc::new(CountProbe {
            name: Some("other"),
            healthy: AtomicBool::new(true),
            ..Default::default()
        });
        let (health, _) = fixture(false, interval, bad.clone());
        let manager = health.config.proxy_manager.clone();
        let members: Vec<AnyOutboundHandler> = vec![bad.clone(), good.clone()];
        health.update(members.clone()).await;
        let provider: ThreadSafeProxyProvider = Arc::new(tokio::sync::RwLock::new(
            PlainProvider::new("pool".into(), members, health).unwrap(),
        ));
        let smart = smart::Handler::new(
            Default::default(),
            0,
            vec![provider],
            manager.clone(),
        );
        settle().await;
        (smart, bad, good, manager)
    }

    #[cfg(any(unix, windows))]
    #[tokio::test(start_paused = true)]
    async fn local_dial_errors_preserve_health_and_skip_smart_rechecks() {
        #[cfg(unix)]
        let errors = [libc::EADDRNOTAVAIL, libc::EADDRINUSE, libc::EMFILE];
        #[cfg(windows)]
        let errors = [10049, 10048, 10024];
        for errno in errors {
            let proxy = Arc::new(CountProbe {
                errno: Some(errno),
                ..Default::default()
            });
            let good = Arc::new(CountProbe {
                name: Some("other"),
                healthy: AtomicBool::new(true),
                ..Default::default()
            });
            let (health, _) = fixture(false, 90, proxy.clone());
            health.update(vec![proxy.clone(), good.clone()]).await;
            let manager = &health.config.proxy_manager;
            let url = &health.config.url;
            let delay = Duration::from_millis(14);
            manager
                .report_delay_for_url("counted", url, true, Some(delay))
                .await;
            let error = manager
                .url_test(proxy.clone(), url, None)
                .await
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(errno));
            assert_eq!(manager.last_delay("counted").await, Some(delay));
            health.kick_off().await;
            settle().await;
            health.request_smart_recovery();
            advance(Duration::from_secs(10)).await;
            settle().await;
            assert_eq!((proxy.calls(), good.calls()), (2, 1));
            assert!(manager.alive("counted").await);
            assert_eq!(manager.delay_history("counted").await.len(), 1);

            proxy.healthy.store(true, Ordering::Relaxed);
            advance(Duration::from_secs(80)).await;
            settle().await;
            assert_eq!((proxy.calls(), good.calls()), (3, 2));
            assert_eq!(manager.delay_history("counted").await.len(), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn local_pressure_does_not_recover_or_accelerate_an_offline_provider() {
        let proxy = Arc::new(CountProbe {
            failure: Some(ErrorKind::OutOfMemory),
            ..Default::default()
        });
        let (health, _) = fixture(false, 90, proxy.clone());
        let manager = &health.config.proxy_manager;
        manager
            .report_delay_for_url(
                "counted",
                &health.config.url,
                false,
                Some(Duration::ZERO),
            )
            .await;
        health.kick_off().await;
        settle().await;
        health.touch().await;
        advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(proxy.calls(), 1);
        assert!(!manager.alive("counted").await);
        assert_eq!(manager.delay_history("counted").await.len(), 1);
        proxy.healthy.store(true, Ordering::Relaxed);
        advance(Duration::from_secs(80)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
        assert!(manager.alive("counted").await);
    }

    #[tokio::test(start_paused = true)]
    async fn synthetic_address_policy_and_remote_refusal_still_mark_the_member_down()
    {
        for kind in [ErrorKind::AddrNotAvailable, ErrorKind::ConnectionRefused] {
            let proxy = Arc::new(CountProbe {
                failure: Some(kind),
                ..Default::default()
            });
            let (health, _) = fixture(false, 90, proxy.clone());
            let manager = &health.config.proxy_manager;
            health.kick_off().await;
            settle().await;
            assert!(!manager.alive("counted").await);
            proxy.healthy.store(true, Ordering::Relaxed);
            advance(Duration::from_secs(10)).await;
            settle().await;
            assert!(manager.alive("counted").await);
            assert_eq!(proxy.calls(), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn smart_demand_recovers_only_failed_members_without_delaying_full_checks()
    {
        use crate::proxy::group::GroupProxyAPIResponse;
        let (smart, bad, good, manager) = mixed_smart(90).await;
        let counts = || (bad.calls(), good.calls());
        assert_eq!(counts(), (1, 1));
        assert!(!manager.alive("counted").await);
        let session = Session::default();
        let dial =
            async || smart.select_proxy_for_connection(&session).await.unwrap();
        for _ in 0..100 {
            assert_eq!(dial().await.name(), "other");
        }
        advance(Duration::from_secs(9)).await;
        settle().await;
        assert_eq!(counts(), (1, 1));
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(counts(), (2, 1));
        bad.healthy.store(true, Ordering::Relaxed);
        dial().await;
        advance(Duration::from_secs(19)).await;
        settle().await;
        assert_eq!(counts(), (2, 1));
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(counts(), (3, 1));
        assert!(manager.alive("counted").await);
        dial().await;
        advance(Duration::from_secs(59)).await;
        settle().await;
        assert_eq!(counts(), (3, 1));
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(counts(), (4, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn previews_nested_probes_and_ordinary_use_do_not_arm_partial_recovery() {
        use crate::proxy::group::GroupProxyAPIResponse;
        let (smart, bad, good, manager) = mixed_smart(90).await;
        let session = Session::default();
        for _ in 0..3 {
            smart.decision(session.network, Some(&session)).await;
            smart.get_active_proxy().await;
            super::super::PROBING
                .scope((), smart.select_proxy_for_connection(&session))
                .await
                .unwrap();
        }
        advance(Duration::from_secs(12)).await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (1, 1));
        bad.healthy.store(true, Ordering::Relaxed);
        smart.select_proxy_for_connection(&session).await.unwrap();
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (2, 1));
        assert!(manager.alive("counted").await);
        let (disabled, bad, good, _) = mixed_smart(0).await;
        disabled
            .select_proxy_for_connection(&session)
            .await
            .unwrap();
        advance(Duration::from_secs(400)).await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn smart_recheck_honors_overrides_newer_results_and_manual_checks() {
        use crate::proxy::group::GroupProxyAPIResponse;
        for explicit in [true, false] {
            let (smart, bad, good, manager) = mixed_smart(90).await;
            smart
                .select_proxy_for_connection(&Session::default())
                .await
                .unwrap();
            if explicit {
                manager.report_alive("counted", false).await;
            } else {
                manager
                    .report_delay_for_url(
                        "counted",
                        "http://127.0.0.1/health",
                        true,
                        Some(Duration::ZERO),
                    )
                    .await;
            }
            advance(Duration::from_secs(11)).await;
            settle().await;
            assert_eq!((bad.calls(), good.calls()), (1, 1));
            assert_eq!(manager.alive("counted").await, !explicit);
        }
        let bad = Arc::new(CountProbe::default());
        let good = Arc::new(CountProbe {
            name: Some("other"),
            healthy: AtomicBool::new(true),
            ..Default::default()
        });
        let (health, _) = fixture(false, 90, bad.clone());
        health.update(vec![good.clone(), bad.clone()]).await;
        health.start();
        settle().await;
        health.touch().await;
        advance(Duration::from_secs(11)).await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (1, 1));
        health.check().await;
        health.request_smart_recovery();
        advance(Duration::from_secs(30)).await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn smart_use_while_another_member_is_still_being_checked_is_not_lost() {
        let bad = Arc::new(CountProbe::default());
        let good = Arc::new(CountProbe {
            name: Some("other"),
            healthy: AtomicBool::new(true),
            ..Default::default()
        });
        let guard = good.active.lock().await;
        let (health, _) = fixture(true, 90, bad.clone());
        health.update(vec![bad.clone(), good.clone()]).await;
        health.start();
        health.touch().await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (1, 0));
        // The failed member has published. A real connection can already
        // observe the failure, even though the full sweep hasn't returned.
        assert!(!health.config.proxy_manager.alive(bad.name()).await);
        health.request_smart_recovery();
        health.touch().await;
        drop(guard);
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (1, 1));
        advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (2, 1));
        // One demand cannot buy multiple attempts.
        advance(Duration::from_secs(25)).await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (2, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn late_smart_recheck_cannot_overwrite_a_newer_check_or_health_override() {
        for explicit in [false, true] {
            let bad = Arc::new(CountProbe {
                stall_after_first: true,
                ..Default::default()
            });
            let good = Arc::new(CountProbe {
                name: Some("other"),
                healthy: AtomicBool::new(true),
                ..Default::default()
            });
            let (health, _) = fixture(false, 90, bad.clone());
            health.update(vec![good.clone(), bad.clone()]).await;
            health.start();
            settle().await;
            let manager = &health.config.proxy_manager;
            let url = &health.config.url;
            health.request_smart_recovery();
            advance(Duration::from_secs(11)).await;
            settle().await;
            assert_eq!((bad.calls(), good.calls()), (2, 1));
            assert!(bad.active.try_lock().is_err());
            if explicit {
                manager.report_alive(bad.name(), true).await;
            } else {
                manager
                    .report_delay_for_url(
                        bad.name(),
                        url,
                        true,
                        Some(Duration::from_millis(17)),
                    )
                    .await;
            }
            let before = manager.delay_history_for_url(bad.name(), url).await.len();
            advance(Duration::from_secs(6)).await;
            settle().await;
            assert!(bad.active.try_lock().is_ok());
            assert!(manager.alive(bad.name()).await);
            assert_eq!(
                manager.delay_history_for_url(bad.name(), url).await.len(),
                before
            );
            health.request_smart_recovery();
            advance(Duration::from_secs(21)).await;
            settle().await;
            assert_eq!(bad.calls(), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn partial_round_has_a_shared_budget_and_excludes_configuration_failures()
    {
        let good = Arc::new(CountProbe {
            healthy: AtomicBool::new(true),
            ..Default::default()
        });
        let denied = Arc::new(CountProbe {
            name: Some("denied"),
            failure: Some(ErrorKind::PermissionDenied),
            ..Default::default()
        });
        let failed = ["a", "b", "c", "d", "e", "f"].map(|name| {
            Arc::new(CountProbe {
                name: Some(name),
                ..Default::default()
            })
        });
        let (health, _) = fixture(false, 90, good.clone());
        let mut members: Vec<AnyOutboundHandler> =
            vec![good.clone(), denied.clone()];
        for member in &failed {
            members.push(member.clone());
        }
        health.update(members).await;
        health.start();
        settle().await;
        health.request_smart_recovery();
        advance(Duration::from_secs(11)).await;
        settle().await;
        let calls = || failed.iter().map(|node| node.calls()).sum::<usize>();
        assert_eq!(calls(), 10);
        advance(Duration::from_secs(21)).await;
        settle().await;
        assert_eq!(calls(), 10);
        health.request_smart_recovery();
        settle().await;
        assert_eq!(calls(), 14);
        assert!(failed.iter().all(|node| node.calls() >= 2));
        assert_eq!((good.calls(), denied.calls()), (1, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn partial_recovery_is_cancelled_with_the_provider_revision() {
        let bad = Arc::new(CountProbe {
            stall_after_first: true,
            ..Default::default()
        });
        let good = Arc::new(CountProbe {
            name: Some("other"),
            healthy: AtomicBool::new(true),
            ..Default::default()
        });
        let (health, _) = fixture(true, 90, bad.clone());
        health.update(vec![good.clone(), bad.clone()]).await;
        health.start();
        health.touch().await;
        settle().await;
        health.touch().await;
        health.request_smart_recovery();
        advance(Duration::from_secs(11)).await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (2, 1));
        assert!(bad.active.try_lock().is_err());
        health.update(vec![good.clone()]).await;
        settle().await;
        assert!(bad.active.try_lock().is_ok());
        assert_eq!((bad.calls(), good.calls()), (2, 2));
        advance(Duration::from_secs(100)).await;
        settle().await;
        assert_eq!((bad.calls(), good.calls()), (2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_partial_success_or_small_interval_keeps_normal_cadence() {
        let proxy = Arc::new(CountProbe::default());
        let ok = Arc::new(CountProbe::default());
        ok.healthy.store(true, Ordering::Relaxed);
        let (health, _) = fixture(false, 90, proxy.clone());
        health.update(vec![ok.clone(), proxy.clone()]).await;
        health.kick_off().await;
        settle().await;
        advance(Duration::from_secs(11)).await;
        settle().await;
        assert_eq!((ok.calls(), proxy.calls()), (1, 1));
        advance(Duration::from_secs(79)).await;
        settle().await;
        assert_eq!((ok.calls(), proxy.calls()), (2, 2));
        drop(health);
        let (short, _) = fixture(false, 3, proxy.clone());
        short.kick_off().await;
        settle().await;
        advance(Duration::from_secs(3)).await;
        settle().await;
        assert_eq!(proxy.calls(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn replacing_members_resets_the_failure_streak() {
        let first = Arc::new(CountProbe::default());
        let (health, _) = fixture(false, 90, first.clone());
        health.kick_off().await;
        settle().await;
        advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(first.calls(), 2);
        let second = Arc::new(CountProbe::default());
        health.update(vec![second.clone()]).await;
        settle().await;
        advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(second.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_first_use_bursts_and_return_after_idle() {
        let proxy = Arc::new(CountProbe::default());
        proxy.healthy.store(true, Ordering::Relaxed);
        let (health, _) = fixture(true, 30, proxy.clone());
        health.kick_off().await;
        settle().await;
        advance(Duration::from_secs(300)).await;
        settle().await;
        assert_eq!(proxy.calls(), 0);
        for _ in 0..100 {
            health.touch().await;
        }
        settle().await;
        assert_eq!(proxy.calls(), 1);
        for _ in 0..29 {
            advance(Duration::from_secs(1)).await;
            health.touch().await;
            settle().await;
        }
        assert_eq!(proxy.calls(), 1);
        advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
        advance(Duration::from_secs(90)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
        health.touch().await;
        settle().await;
        assert_eq!(proxy.calls(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_start_is_idempotent_and_touch_does_not_accelerate_it() {
        let proxy = Arc::new(CountProbe::default());
        proxy.healthy.store(true, Ordering::Relaxed);
        let (health, _) = fixture(false, 30, proxy.clone());
        health.kick_off().await;
        health.kick_off().await;
        settle().await;
        health.touch().await;
        settle().await;
        assert_eq!(proxy.calls(), 1);
        advance(Duration::from_secs(30)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_checks_are_manual_only() {
        let proxy = Arc::new(CountProbe::default());
        let (health, _) = fixture(false, 0, proxy.clone());
        health.kick_off().await;
        health.touch().await;
        health.update(vec![proxy.clone()]).await;
        settle().await;
        assert_eq!(proxy.calls(), 0);
        health.check().await;
        assert_eq!(proxy.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_cancels_obsolete_probe_and_drop_cancels_replacement() {
        let old = Arc::new(CountProbe {
            hold: true,
            ..Default::default()
        });
        let new = Arc::new(CountProbe {
            hold: true,
            ..Default::default()
        });
        let (health, _) = fixture(true, 30, old.clone());
        health.touch().await;
        health.kick_off().await;
        settle().await;
        assert_eq!(old.calls(), 1);
        assert!(old.active.try_lock().is_err());
        health.update(vec![new.clone()]).await;
        settle().await;
        assert!(old.active.try_lock().is_ok());
        assert_eq!(new.calls(), 1);
        assert!(new.active.try_lock().is_err());
        drop(health);
        settle().await;
        assert!(new.active.try_lock().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_refresh_uses_only_the_latest_members_on_demand() {
        let old = Arc::new(CountProbe::default());
        let new = Arc::new(CountProbe::default());
        let (health, _) = fixture(true, 30, old.clone());
        health.kick_off().await;
        settle().await;
        health.update(vec![new.clone()]).await;
        settle().await;
        assert_eq!(new.calls(), 0);
        health.touch().await;
        settle().await;
        assert_eq!(old.calls(), 0);
        assert_eq!(new.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn publication_resumes_eager_and_pending_checks_but_not_idle_providers() {
        for (lazy, used) in [(false, false), (true, false), (true, true)] {
            let proxy = Arc::new(CountProbe::default());
            let (health, dns) = fixture(lazy, 300, proxy.clone());
            dns.pause_publication();
            health.kick_off().await;
            if used {
                health.touch().await;
            }
            settle().await;
            assert_eq!(proxy.calls(), 0);
            dns.publish();
            health.resume();
            settle().await;
            assert_eq!(proxy.calls(), usize::from(!lazy || used));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unpublished_manual_checks_and_retired_schedules_are_suppressed() {
        let proxy = Arc::new(CountProbe::default());
        let (health, dns) = fixture(false, 30, proxy.clone());
        dns.pause_publication();
        health.check().await;
        assert_eq!(proxy.calls(), 0);
        dns.publish();
        health.kick_off().await;
        settle().await;
        assert_eq!(proxy.calls(), 1);
        dns.retire();
        advance(Duration::from_secs(30)).await;
        settle().await;
        dns.publish();
        health.resume();
        health.check().await;
        settle().await;
        assert_eq!(proxy.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn nested_health_probe_is_not_user_traffic() {
        let proxy = Arc::new(CountProbe::default());
        let (health, _) = fixture(true, 30, proxy.clone());
        health.kick_off().await;
        super::super::PROBING.scope((), health.touch()).await;
        settle().await;
        advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(proxy.calls(), 0);
        health.touch().await;
        settle().await;
        assert_eq!(proxy.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn first_use_survives_empty_provider_startup() {
        let proxy = Arc::new(CountProbe::default());
        let (health, _) = fixture(true, 300, proxy.clone());
        health.update(vec![]).await;
        health.kick_off().await;
        health.touch().await;
        settle().await;
        assert_eq!(proxy.calls(), 0);
        health.update(vec![proxy.clone()]).await;
        settle().await;
        assert_eq!(proxy.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn traffic_during_a_probe_arms_only_one_follow_up() {
        let proxy = Arc::new(CountProbe::default());
        let (health, _) = fixture(true, 30, proxy.clone());
        let blocked_dial = proxy.active.lock().await;
        health.kick_off().await;
        health.touch().await;
        settle().await;
        for _ in 0..10 {
            health.touch().await;
            tokio::task::yield_now().await;
        }
        drop(blocked_dial);
        settle().await;
        assert_eq!(proxy.calls(), 1);
        advance(Duration::from_secs(30)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
        advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(proxy.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn large_provider_bounds_parallel_dials_and_cancels_obsolete_members() {
        let members = (0..MAX_IN_FLIGHT + 3)
            .map(|_| {
                Arc::new(CountProbe {
                    hold: true,
                    ..Default::default()
                })
            })
            .collect::<Vec<_>>();
        let (health, _) = fixture(true, 60, members[0].clone());
        health
            .update(
                members
                    .iter()
                    .map(|m| m.clone() as AnyOutboundHandler)
                    .collect(),
            )
            .await;
        health.kick_off().await;
        health.touch().await;
        settle().await;
        let total = || members.iter().map(|m| m.calls()).sum::<usize>();
        assert_eq!(total(), MAX_IN_FLIGHT);
        advance(Duration::from_secs(6)).await;
        settle().await;
        assert_eq!(total(), members.len());
        let manager = &health.config.proxy_manager;
        assert!(!manager.alive("counted").await);
        // The controller keeps at most 20 observations per target.
        assert_eq!(
            manager.delay_history("counted").await.len(),
            super::super::MAX_DELAY_HISTORY_PER_TARGET
        );
        health.update(vec![]).await;
        settle().await;
        assert!(members.iter().all(|m| m.active.try_lock().is_ok()));
    }

    #[tokio::test]
    async fn dropping_healthcheck_releases_periodic_task_state() {
        let resolver: ThreadSafeDNSResolver = Arc::new(
            SystemResolver::new(false).expect("system resolver should initialize"),
        );
        let manager = ProxyManager::new(resolver, None);
        let health = HealthCheck::new(
            Vec::new(),
            "http://127.0.0.1/health".to_owned(),
            3600,
            false,
            manager,
        );
        let weak = Arc::downgrade(&health.inner);

        health.kick_off().await;
        assert!(weak.upgrade().is_some());
        drop(health);

        for _ in 0..32 {
            if weak.upgrade().is_none() {
                return;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            weak.upgrade().is_none(),
            "periodic healthcheck task must not pin obsolete provider state"
        );
    }
}
