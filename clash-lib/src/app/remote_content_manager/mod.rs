use std::{
    collections::{HashMap, VecDeque},
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use chrono::{DateTime, Utc};
#[cfg(all(feature = "extended-health-check", feature = "ws"))]
use futures::SinkExt;
use futures::{FutureExt, StreamExt, stream::FuturesOrdered};
#[cfg(feature = "extended-health-check")]
use http_body_util::BodyExt;
use http_body_util::Empty;
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use tokio::sync::RwLock;
use tokio_util::task::AbortOnDropHandle;
use tracing::warn;

#[cfg(all(feature = "extended-health-check", feature = "ws"))]
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(all(feature = "extended-health-check", feature = "ws"))]
use tokio_tungstenite::{client_async, tungstenite::Message};

#[cfg(feature = "tun")]
use crate::app::net::configured_outbound_interface;
#[cfg(feature = "tls")]
use crate::common::tls::GLOBAL_ROOT_STORE;
use crate::common::utils::serialize_duration;
use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::{
        AnyOutboundHandler,
        group::smart::policy::{Candidate, ProbeSet, Quality},
    },
    session::{Network, Session, SocksAddr, Type},
};

const MAX_DELAY_HISTORY_TARGETS: usize = 16;
const MAX_DELAY_HISTORY_PER_TARGET: usize = 20;

fn sanitize_delay_history_url(value: &str) -> String {
    let Ok(mut url) = url::Url::parse(value) else {
        return "<invalid-url>".to_owned();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_fragment(None);
    if url.query().is_some() {
        let redacted_query = url
            .query_pairs()
            .map(|(name, _)| format!("{name}=[redacted]"))
            .collect::<Vec<_>>()
            .join("&");
        url.set_query(Some(&redacted_query));
    }
    url.to_string()
}

pub mod healthcheck;
pub mod providers;

tokio::task_local! {
    static PROBING: ();
}

// A parent group's health check is not user traffic for a nested lazy group.
pub(crate) fn probing() -> bool {
    PROBING.try_with(|_| ()).is_ok()
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TrafficStats {
    /// Total bytes uploaded in this session
    pub bytes_uploaded: u64,
    /// Total bytes downloaded in this session
    pub bytes_downloaded: u64,
    /// Duration of the connection
    pub connection_duration: Duration,
    /// Average throughput in bytes per second
    pub average_throughput: f64,
    /// Peak throughput observed
    pub peak_throughput: f64,
    /// Frequency of requests per second
    pub request_frequency: f64,
    /// Whether traffic flows both ways significantly
    pub is_bidirectional: bool,
}

#[derive(Default)]
struct ProxyState {
    revision: u64,
    alive: AtomicBool,
    explicit_alive: Option<bool>,
    latest_quality: Quality,
    delay_history: HashMap<Option<String>, TargetHistory>,
}

#[derive(Default)]
struct TargetHistory {
    revision: u64,
    records: VecDeque<DelayHistory>,
    quality: Quality,
}

#[derive(Clone, Serialize)]
pub struct DelayHistory {
    time: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(serialize_with = "serialize_duration")]
    delay: Duration,
}

#[derive(Default)]
struct ProbeRegistry {
    network: AtomicU64,
    states: RwLock<HashMap<String, ProxyState>>,
}

/// ProxyManager is the latency registry.
#[derive(Clone)]
pub struct ProxyManager {
    // Set only on the short-lived handle for a single speculative recheck.
    recheck_revision: Option<NonZeroU64>,
    probes: Arc<ProbeRegistry>,
    dns_resolver: ThreadSafeDNSResolver,
    fw_mark: Option<u32>,
}

impl ProxyManager {
    pub fn new(dns_resolver: ThreadSafeDNSResolver, fw_mark: Option<u32>) -> Self {
        Self {
            dns_resolver,
            recheck_revision: None,
            probes: Default::default(),
            fw_mark,
        }
    }

    /// A candidate DNS policy must not start probes over an IP literal or
    /// DIRECT outbound merely because no hostname lookup is necessary.
    pub(crate) fn permits_background_egress(&self) -> bool {
        self.dns_resolver.permits_background_egress()
    }

    pub(crate) async fn replace_provider_dns_domains(
        &self,
        provider: &str,
        proxies: &[AnyOutboundHandler],
    ) -> anyhow::Result<()> {
        let domains = proxies
            .iter()
            .filter_map(|proxy| proxy.server_name().map(str::to_owned))
            .collect();
        self.dns_resolver
            .replace_proxy_provider_dns_domains(provider, domains)
            .await
    }

    pub async fn alive(&self, name: &str) -> bool {
        self.probes
            .states
            .read()
            .await
            .get(name)
            .map(|state| state.alive.load(Ordering::Relaxed))
            .unwrap_or(true)
    }

    pub(crate) async fn alive_and_last_delay(
        &self,
        name: &str,
    ) -> (bool, Option<Duration>) {
        self.probes
            .states
            .read()
            .await
            .get(name)
            .map_or((true, None), |state| {
                let latest = state
                    .delay_history
                    .values()
                    .filter_map(|history| history.records.back())
                    .max_by_key(|history| history.time);
                (
                    state.alive.load(Ordering::Relaxed),
                    latest.map(|history| history.delay),
                )
            })
    }

    pub(crate) async fn invalidate_smart_probes(&self) {
        // Serialize with a probe publishing its result. No subscription scan.
        let _gate = self.probes.states.write().await;
        self.probes.network.fetch_add(1, Ordering::AcqRel);
    }

    fn smart_candidate<'a>(
        name: &'a str,
        state: Option<&ProxyState>,
        target: &Option<String>,
        now: tokio::time::Instant,
        network: u64,
    ) -> Candidate<'a> {
        let (observed, adjusted_delay, penalty) = state
            .and_then(|s| match target {
                Some(_) => s.delay_history.get(target).map(|h| &h.quality),
                None => Some(&s.latest_quality),
            })
            .map_or((None, None, 0), |quality| quality.score_on(network, now));
        Candidate {
            name,
            alive: state.is_none_or(|s| {
                s.explicit_alive
                    .or(observed)
                    .unwrap_or_else(|| s.alive.load(Ordering::Relaxed))
            }),
            adjusted_delay,
            penalty: u32::from(penalty),
            penalty_source: None,
        }
    }

    // A live UDP association needs just its member's health, with the
    // same target, expiry and explicit overrides as a fresh selection.
    pub(crate) async fn smart_member_alive(
        &self,
        name: &str,
        target: &Option<String>,
    ) -> bool {
        let states = self.probes.states.read().await;
        Self::smart_candidate(
            name,
            states.get(name),
            target,
            tokio::time::Instant::now(),
            self.probes.network.load(Ordering::Acquire),
        )
        .alive
    }

    // One read lock for the group. Configured targets never borrow latency
    // from a different URL. Without a target use the last probe's own score.
    pub(crate) async fn smart_candidates<'a>(
        &self,
        proxies: &'a [AnyOutboundHandler],
        target: &Option<String>,
    ) -> ProbeSet<'a> {
        let states = self.probes.states.read().await;
        let now = tokio::time::Instant::now();
        let network = self.probes.network.load(Ordering::Acquire);
        proxies
            .iter()
            .map(|proxy| {
                let name = proxy.name();
                Self::smart_candidate(name, states.get(name), target, now, network)
            })
            .collect()
    }

    // Recovery may only recheck a failure for the provider's own URL.
    // A newer successful check or explicit liveness override takes precedence.
    async fn for_recheck(
        &self,
        name: &str,
        target: &Option<String>,
    ) -> Option<Self> {
        let states = self.probes.states.read().await;
        let state = states.get(name)?;
        let history = state.delay_history.get(target)?;
        if state.explicit_alive.is_some()
            || history.quality.score(tokio::time::Instant::now()).0 != Some(false)
        {
            return None;
        }
        Some(Self {
            recheck_revision: Some(NonZeroU64::new(history.revision)?),
            ..self.clone()
        })
    }

    pub async fn report_alive(&self, name: &str, alive: bool) {
        let mut states = self.probes.states.write().await;
        let state = states.entry(name.to_owned()).or_default();
        state.alive.store(alive, Ordering::Relaxed);
        state.explicit_alive = Some(alive);
    }

    pub async fn delay_history(&self, name: &str) -> Vec<DelayHistory> {
        let mut history: Vec<_> = self
            .probes
            .states
            .read()
            .await
            .get(name)
            .map(|state| {
                state
                    .delay_history
                    .values()
                    .flat_map(|history| history.records.iter().cloned())
                    .collect()
            })
            .unwrap_or_default();
        history.sort_by_key(|record| record.time);
        history
    }

    pub async fn delay_history_for_url(
        &self,
        name: &str,
        url: &str,
    ) -> Vec<DelayHistory> {
        self.probes
            .states
            .read()
            .await
            .get(name)
            .and_then(|state| state.delay_history.get(&Some(url.to_owned())))
            .map(|history| history.records.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub async fn last_delay(&self, name: &str) -> Option<Duration> {
        let (alive, delay) = self.alive_and_last_delay(name).await;
        if alive { delay } else { None }
    }

    pub async fn report_delay(
        &self,
        name: &str,
        alive: bool,
        delay: Option<Duration>,
    ) {
        self.report_delay_for_target(name, None, alive, delay, None)
            .await;
    }

    pub async fn report_delay_for_url(
        &self,
        name: &str,
        url: &str,
        alive: bool,
        delay: Option<Duration>,
    ) {
        self.report_delay_for_target(name, Some(url.to_owned()), alive, delay, None)
            .await;
    }

    async fn report_delay_for_target(
        &self,
        name: &str,
        url: Option<String>,
        alive: bool,
        delay: Option<Duration>,
        expected: Option<u64>,
    ) -> bool {
        let mut states = self.probes.states.write().await;
        let network = self.probes.network.load(Ordering::Acquire);
        if expected.is_some_and(|epoch| epoch != network) {
            return false;
        }
        let state = states.entry(name.to_owned()).or_default();
        // An API delay check need not take the provider's sweep mutex.
        // Check again under the publication lock, including after eviction.
        if let Some(expected) = self.recheck_revision
            && (state.explicit_alive.is_some()
                || state
                    .delay_history
                    .get(&url)
                    .is_none_or(|h| h.revision != expected.get()))
        {
            return false;
        }
        state.alive.store(alive, Ordering::Relaxed);

        state.explicit_alive = None;
        state.revision = state.revision.wrapping_add(1).max(1);
        let history = state.delay_history.entry(url.clone()).or_default();
        history.revision = state.revision;
        history.quality.observe_on(
            network,
            alive,
            delay,
            tokio::time::Instant::now(),
        );
        state.latest_quality = history.quality;
        if let Some(delay) = delay {
            history.records.push_back(DelayHistory {
                time: Utc::now(),
                url: url.as_deref().map(sanitize_delay_history_url),
                delay,
            });
            if history.records.len() > MAX_DELAY_HISTORY_PER_TARGET {
                history.records.pop_front();
            }
        }
        if state.delay_history.len() > MAX_DELAY_HISTORY_TARGETS {
            let oldest = state
                .delay_history
                .iter()
                .filter(|(key, _)| *key != &url)
                .min_by_key(|(_, entry)| {
                    entry.records.back().map(|record| record.time)
                })
                .map(|(key, _)| key.clone());
            if let Some(key) = oldest {
                state.delay_history.remove(&key);
            }
        }
        true
    }

    pub async fn check(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Option<Duration>,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        let mut futs = vec![];
        for outbound in outbounds {
            let outbound = outbound.clone();
            let url = url.to_owned();
            let manager = self.clone();
            futs.push(tokio::spawn(async move {
                manager
                    .url_test(outbound, &url, timeout)
                    .await
                    .inspect_err(|e| {
                        warn!(kind = ?e.kind(), "health check failed");
                    })
            }));
        }

        let futs: FuturesOrdered<_> =
            futs.into_iter().map(AbortOnDropHandle::new).collect();
        let joined: Vec<_> = futs.collect().await;

        let mut results = vec![];
        for res in joined {
            match res {
                Ok(r) => results.push(r),
                Err(e) => results.push(Err(std::io::Error::other(e.to_string()))),
            }
        }
        results
    }

    #[cfg(feature = "extended-health-check")]
    pub async fn check_download(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Option<Duration>,
        minimum_bytes: usize,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        let mut tasks = Vec::new();
        for outbound in outbounds {
            let outbound = outbound.clone();
            let url = url.to_owned();
            let manager = self.clone();
            tasks.push(tokio::spawn(async move {
                manager
                    .download_test(outbound, &url, timeout, minimum_bytes)
                    .await
                    .inspect_err(|error| {
                        warn!(kind = ?error.kind(), "download health check failed");
                    })
            }));
        }

        let joined: Vec<_> = tasks
            .into_iter()
            .map(AbortOnDropHandle::new)
            .collect::<FuturesOrdered<_>>()
            .collect()
            .await;
        joined
            .into_iter()
            .map(|result| {
                result.unwrap_or_else(|error| {
                    Err(std::io::Error::other(error.to_string()))
                })
            })
            .collect()
    }

    pub async fn url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
    ) -> std::io::Result<(Duration, Duration)> {
        self.url_test_inner(outbound, url, timeout, None, None)
            .await
    }

    #[cfg(feature = "extended-health-check")]
    pub async fn download_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
        minimum_bytes: usize,
    ) -> std::io::Result<(Duration, Duration)> {
        self.url_test_inner(outbound, url, timeout, Some(minimum_bytes), None)
            .await
    }

    #[cfg(feature = "extended-health-check")]
    pub async fn sse_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
        minimum_events: usize,
        maximum_first_byte: Duration,
    ) -> std::io::Result<(Duration, Duration)> {
        self.url_test_inner(
            outbound,
            url,
            timeout,
            None,
            Some((minimum_events, maximum_first_byte)),
        )
        .await
    }

    #[cfg(all(feature = "extended-health-check", feature = "ws"))]
    pub async fn websocket_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
        expected_echo: &str,
    ) -> std::io::Result<(Duration, Duration)> {
        let timeout = timeout.unwrap_or(Duration::from_secs(5));
        let uri: http::Uri = url.parse().map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
        })?;
        let host = uri
            .host()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "url has no host",
                )
            })?
            .to_owned();
        match uri.scheme_str() {
            Some("ws") => {}
            Some("wss") if cfg!(feature = "tls") => {}
            Some("wss") => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "wss healthcheck requires tls feature",
                ));
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "websocket healthcheck requires ws or wss URL",
                ));
            }
        }
        let probe = self.measure_websocket(
            &outbound,
            url,
            &uri,
            host,
            timeout,
            expected_echo,
        );
        self.record_probe(outbound.name(), url, probe).await
    }

    #[cfg(all(feature = "extended-health-check", feature = "ws"))]
    async fn measure_websocket(
        &self,
        outbound: &AnyOutboundHandler,
        url: &str,
        uri: &http::Uri,
        host: String,
        timeout: Duration,
        expected_echo: &str,
    ) -> std::io::Result<(Duration, Duration)> {
        let port = uri.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("wss") {
                443
            } else {
                80
            }
        });

        #[cfg(feature = "tun")]
        let iface = configured_outbound_interface().await;
        #[cfg(not(feature = "tun"))]
        let iface = None;
        let sess = Session {
            network: Network::Tcp,
            typ: Type::Tunnel,
            destination: SocksAddr::Domain(host.clone(), port),
            so_mark: self.fw_mark,
            iface,
            ..Default::default()
        };

        let connect_started = tokio::time::Instant::now();
        let stream = tokio::time::timeout(
            timeout,
            outbound.connect_stream(&sess, self.dns_resolver.clone()),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "websocket healthcheck connect timeout",
            )
        })??;
        let connect_delay = connect_started.elapsed();
        let probe_started = tokio::time::Instant::now();

        let result = match uri.scheme_str() {
            Some("ws") => tokio::time::timeout(
                timeout,
                websocket_echo(stream, url, expected_echo),
            )
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "websocket healthcheck echo timeout",
                )
            })?,
            #[cfg(feature = "tls")]
            Some("wss") => {
                let tls_config = rustls::ClientConfig::builder()
                    .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                    .with_no_client_auth();
                let connector =
                    tokio_rustls::TlsConnector::from(Arc::new(tls_config));
                let tls_stream = tokio::time::timeout(
                    timeout,
                    connector.connect(
                        host.try_into().map_err(|_| {
                            std::io::Error::other("invalid WebSocket SNI host")
                        })?,
                        stream,
                    ),
                )
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "websocket healthcheck TLS timeout",
                    )
                })?
                .map_err(std::io::Error::other)?;
                tokio::time::timeout(
                    timeout,
                    websocket_echo(tls_stream, url, expected_echo),
                )
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "websocket healthcheck echo timeout",
                    )
                })?
            }
            #[cfg(not(feature = "tls"))]
            Some("wss") => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "wss healthcheck requires tls feature",
            )),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "websocket healthcheck requires ws or wss URL",
            )),
        };

        let probe_delay = probe_started.elapsed();
        result.map(|_| (probe_delay, connect_delay + probe_delay))
    }

    // Only completed network attempts count. Invalid input is rejected before
    // this point and dropping the future never manufactures a failure.
    async fn record_probe(
        &self,
        name: &str,
        url: &str,
        probe: impl Future<Output = std::io::Result<(Duration, Duration)>>,
    ) -> std::io::Result<(Duration, Duration)> {
        if !self.permits_background_egress() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "probe owner is not active",
            ));
        }
        let network = self.probes.network.load(Ordering::Acquire);
        let result = PROBING.scope((), probe).await;
        // Surface the original error to the caller, without overwriting a
        // previous result, manual override or an in-flight recheck revision.
        if result
            .as_ref()
            .is_err_and(crate::proxy::utils::has_local_dial_error)
        {
            return result;
        }
        let delay = result.as_ref().map_or(Duration::ZERO, |(delay, _)| *delay);
        if !self
            .report_delay_for_target(
                name,
                Some(url.to_owned()),
                result.is_ok(),
                Some(delay),
                Some(network),
            )
            .await
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "probe superseded by a newer observation",
            ));
        }
        result
    }

    async fn url_test_inner(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
        minimum_bytes: Option<usize>,
        sse: Option<(usize, Duration)>,
    ) -> std::io::Result<(Duration, Duration)> {
        let uri: http::Uri = url.parse().map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
        })?;
        let host = uri
            .host()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "url has no host",
                )
            })?
            .to_owned();
        match uri.scheme_str() {
            Some("http") => {}
            Some("https") if cfg!(feature = "tls") => {}
            Some("https") => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "https requires tls feature",
                ));
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "unsupported scheme",
                ));
            }
        }
        let probe =
            self.measure_http(&outbound, uri, host, timeout, minimum_bytes, sse);
        self.record_probe(outbound.name(), url, probe).await
    }

    async fn measure_http(
        &self,
        outbound: &AnyOutboundHandler,
        uri: http::Uri,
        host: String,
        timeout: Option<Duration>,
        minimum_bytes: Option<usize>,
        sse: Option<(usize, Duration)>,
    ) -> std::io::Result<(Duration, Duration)> {
        #[cfg(not(feature = "extended-health-check"))]
        let _ = (minimum_bytes, sse);

        let timeout = timeout.unwrap_or(Duration::from_secs(5));
        #[cfg(feature = "tun")]
        let default_outbound_interface = configured_outbound_interface().await;
        #[cfg(not(feature = "tun"))]
        let default_outbound_interface = None;

        let port = uri.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            }
        });

        let sess = Session {
            network: Network::Tcp,
            typ: Type::Tunnel,
            destination: SocksAddr::Domain(host.clone(), port),
            so_mark: self.fw_mark,
            iface: default_outbound_interface,
            ..Default::default()
        };

        let connect_started = tokio::time::Instant::now();
        let stream = tokio::time::timeout(
            timeout,
            outbound.connect_stream(&sess, self.dns_resolver.clone()),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "urltest timeout")
        })??;
        let connect_delay = connect_started.elapsed();

        let req = Request::get(uri.clone())
            .header(hyper::header::HOST, host.as_str())
            .header("Connection", "Close")
            .version(hyper::Version::HTTP_11)
            .body(Empty::<Bytes>::new())
            .map_err(std::io::Error::other)?;

        #[allow(unused_mut)]
        let mut tls_handshake_delay = Duration::default();

        let request_started = tokio::time::Instant::now();
        let request_result = match uri.scheme() {
            Some(scheme) if scheme == &http::uri::Scheme::HTTP => {
                let io = TokioIo::new(stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(std::io::Error::other)?;
                tokio::task::spawn(async move {
                    let _ = conn.await;
                });
                tokio::time::timeout(timeout, sender.send_request(req).boxed())
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "urltest request timeout",
                        )
                    })?
                    .map_err(std::io::Error::other)
            }
            #[cfg(feature = "tls")]
            Some(scheme) if scheme == &http::uri::Scheme::HTTPS => {
                let tls_config = rustls::ClientConfig::builder()
                    .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                    .with_no_client_auth();
                let connector = tokio_rustls::TlsConnector::from(
                    std::sync::Arc::new(tls_config),
                );
                let tls_started = tokio::time::Instant::now();
                let tls_stream = tokio::time::timeout(
                    timeout,
                    connector.connect(
                        host.try_into().map_err(|_| {
                            std::io::Error::other("invalid SNI host")
                        })?,
                        stream,
                    ),
                )
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "urltest tls timeout",
                    )
                })?
                .map_err(std::io::Error::other)?;
                tls_handshake_delay = tls_started.elapsed();

                let io = TokioIo::new(tls_stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(std::io::Error::other)?;
                tokio::task::spawn(async move {
                    let _ = conn.await;
                });
                tokio::time::timeout(timeout, sender.send_request(req).boxed())
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "urltest request timeout",
                        )
                    })?
                    .map_err(std::io::Error::other)
            }
            #[cfg(not(feature = "tls"))]
            Some(scheme) if scheme == &http::uri::Scheme::HTTPS => {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "https requires tls feature",
                ))
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unsupported scheme",
            )),
        };
        let probe_result = match request_result {
            Ok(response) if !response.status().is_success() => {
                Err(std::io::Error::other(format!(
                    "healthcheck returned HTTP {}",
                    response.status()
                )))
            }
            #[cfg(feature = "extended-health-check")]
            Ok(mut response) if sse.is_some() => {
                let (minimum_events, maximum_first_byte) = sse.unwrap();
                tokio::time::timeout(timeout, async {
                    let first = tokio::time::timeout(
                        maximum_first_byte,
                        response.body_mut().frame(),
                    )
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "healthcheck SSE first byte timeout",
                        )
                    })?;

                    let mut buffer = Vec::new();
                    let mut events = 0usize;
                    let mut frame = first;
                    loop {
                        match frame {
                            Some(frame) => {
                                let frame = frame.map_err(std::io::Error::other)?;
                                if let Some(data) = frame.data_ref() {
                                    buffer.extend_from_slice(data);
                                    events += drain_sse_events(&mut buffer);
                                    if events >= minimum_events {
                                        return Ok(());
                                    }
                                }
                            }
                            None => {
                                return Err(std::io::Error::other(format!(
                                    "healthcheck SSE ended after {events} events; \
                                     expected at least {minimum_events}"
                                )));
                            }
                        }
                        frame = response.body_mut().frame().await;
                    }
                })
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "healthcheck SSE timeout",
                    )
                })?
            }
            #[cfg(feature = "extended-health-check")]
            Ok(mut response) if minimum_bytes.is_some() => {
                let minimum_bytes = minimum_bytes.unwrap_or_default();
                tokio::time::timeout(timeout, async {
                    let mut received = 0usize;
                    while let Some(frame) = response.body_mut().frame().await {
                        let frame = frame.map_err(std::io::Error::other)?;
                        if let Some(data) = frame.data_ref() {
                            received = received.saturating_add(data.len());
                            if received >= minimum_bytes {
                                return Ok(());
                            }
                        }
                    }
                    Err(std::io::Error::other(format!(
                        "healthcheck download ended after {received} bytes; \
                         expected at least {minimum_bytes}"
                    )))
                })
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "healthcheck download timeout",
                    )
                })?
            }
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
        let request_delay = request_started.elapsed();

        probe_result.map(|_| {
            (
                request_delay,
                connect_delay + tls_handshake_delay + request_delay,
            )
        })
    }

    // pub fn dns_resolver(&self) -> ThreadSafeDNSResolver {
    //     self.dns_resolver.clone()
    // }

    // pub fn fw_mark(&self) -> Option<u32> {
    //     self.fw_mark
    // }
}

#[cfg(feature = "extended-health-check")]
fn drain_sse_events(buffer: &mut Vec<u8>) -> usize {
    let mut count = 0;
    loop {
        let lf = buffer
            .windows(2)
            .position(|window| window == b"\n\n")
            .map(|position| (position, 2));
        let crlf = buffer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|position| (position, 4));
        let delimiter = match (lf, crlf) {
            (Some(left), Some(right)) => {
                Some(if left.0 < right.0 { left } else { right })
            }
            (left, right) => left.or(right),
        };
        let Some((position, length)) = delimiter else {
            break;
        };
        buffer.drain(..position + length);
        count += 1;
    }
    count
}

#[cfg(all(feature = "extended-health-check", feature = "ws"))]
async fn websocket_echo<S>(
    stream: S,
    url: &str,
    expected_echo: &str,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut websocket, response) = client_async(url, stream)
        .await
        .map_err(std::io::Error::other)?;
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(std::io::Error::other(format!(
            "websocket healthcheck returned HTTP {}",
            response.status()
        )));
    }

    websocket
        .send(Message::Text(expected_echo.to_owned().into()))
        .await
        .map_err(std::io::Error::other)?;
    while let Some(message) = websocket.next().await {
        match message.map_err(std::io::Error::other)? {
            Message::Text(text) if text.as_str() == expected_echo => return Ok(()),
            Message::Binary(data) if data.as_ref() == expected_echo.as_bytes() => {
                return Ok(());
            }
            Message::Close(_) => {
                return Err(std::io::Error::other(
                    "websocket healthcheck closed before echo",
                ));
            }
            _ => {}
        }
    }
    Err(std::io::Error::other(
        "websocket healthcheck ended before echo",
    ))
}

#[cfg(all(test, feature = "extended-health-check"))]
mod tests {
    use std::{sync::Arc, time::Duration};

    use httpmock::{Method::GET, MockServer};

    use super::ProxyManager;
    use crate::{
        app::dns::SystemResolver,
        config::internal::proxy::PROXY_DIRECT,
        proxy::{AnyOutboundHandler, direct},
    };

    fn direct_manager() -> (ProxyManager, AnyOutboundHandler) {
        let resolver = Arc::new(SystemResolver::new(false).unwrap());
        let manager = ProxyManager::new(resolver, None);
        let outbound = Arc::new(direct::Handler::new(PROXY_DIRECT));
        (manager, outbound)
    }

    #[tokio::test]
    async fn speculative_recheck_requires_the_same_failed_target_revision() {
        let (manager, _) = direct_manager();
        let url = "http://probe.example/";
        let target = Some(url.to_owned());
        let delay = Duration::from_millis(3);
        let latest_failure =
            || manager.report_delay_for_url(PROXY_DIRECT, url, false, None);
        latest_failure().await;
        let recheck = manager.for_recheck(PROXY_DIRECT, &target).await.unwrap();
        let late = recheck
            .record_probe(PROXY_DIRECT, url, async {
                latest_failure().await;
                Ok((delay, delay))
            })
            .await;
        assert_eq!(late.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
        assert!(!manager.smart_member_alive(PROXY_DIRECT, &target).await);
        let recheck = manager.for_recheck(PROXY_DIRECT, &target).await.unwrap();
        recheck
            .record_probe(PROXY_DIRECT, url, async {
                manager
                    .report_delay_for_url(
                        PROXY_DIRECT,
                        "http://other.example/",
                        false,
                        None,
                    )
                    .await;
                Ok((delay, delay))
            })
            .await
            .unwrap();
        assert!(manager.smart_member_alive(PROXY_DIRECT, &target).await);
        assert_eq!(
            manager.delay_history_for_url(PROXY_DIRECT, url).await.len(),
            1
        );
        assert!(manager.for_recheck(PROXY_DIRECT, &target).await.is_none());
    }

    #[tokio::test]
    async fn probes_cannot_publish_to_a_new_network_or_blend_delays_across_it() {
        let (manager, proxy) = direct_manager();
        let url = "http://probe.example/";
        let target = Some(url.to_owned());
        let samples = [proxy];
        manager
            .report_delay_for_url(
                PROXY_DIRECT,
                url,
                true,
                Some(Duration::from_millis(400)),
            )
            .await;
        let result = manager
            .record_probe(PROXY_DIRECT, url, async {
                manager.invalidate_smart_probes().await;
                Err(std::io::ErrorKind::ConnectionRefused.into())
            })
            .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
        assert!(manager.alive(PROXY_DIRECT).await);
        let first = manager.smart_candidates(&samples, &target).await;
        assert_eq!(first.members[0].adjusted_delay, None);
        assert_eq!(manager.delay_history(PROXY_DIRECT).await.len(), 1);
        let fresh = Duration::from_millis(7);
        manager
            .report_delay_for_url(PROXY_DIRECT, url, true, Some(fresh))
            .await;
        let after = manager.smart_candidates(&samples, &target).await;
        assert_eq!(after.members[0].adjusted_delay, Some(fresh));
        manager
            .report_delay_for_url(PROXY_DIRECT, url, false, None)
            .await;
        let result = manager
            .record_probe(PROXY_DIRECT, url, async {
                manager.invalidate_smart_probes().await;
                Ok((fresh, fresh))
            })
            .await;
        assert!(result.is_err());
        assert!(!manager.smart_member_alive(PROXY_DIRECT, &target).await);
        manager
            .report_delay_for_url(PROXY_DIRECT, url, true, Some(fresh))
            .await;
        assert!(manager.smart_member_alive(PROXY_DIRECT, &target).await);
    }

    #[tokio::test]
    async fn client_capability_delay_history_is_scoped_by_url() {
        let (manager, _) = direct_manager();
        manager
            .report_delay_for_url(
                "proxy",
                "https://one.example/generate_204",
                true,
                Some(Duration::from_millis(40)),
            )
            .await;
        manager
            .report_delay_for_url(
                "proxy",
                "https://two.example/generate_204",
                true,
                Some(Duration::from_millis(90)),
            )
            .await;

        let first = manager
            .delay_history_for_url("proxy", "https://one.example/generate_204")
            .await;
        let second = manager
            .delay_history_for_url("proxy", "https://two.example/generate_204")
            .await;
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert_eq!(manager.delay_history("proxy").await.len(), 2);
        assert_eq!(
            serde_json::to_value(&first[0]).unwrap()["url"],
            "https://one.example/generate_204"
        );
    }

    #[tokio::test]
    async fn client_capability_delay_history_redacts_url_credentials() {
        let (manager, _) = direct_manager();
        let target = "https://user:password@one.example/check?access_token=secret&region=west#fragment-secret";
        manager
            .report_delay_for_url(
                "proxy",
                target,
                true,
                Some(Duration::from_millis(40)),
            )
            .await;

        let history = manager.delay_history("proxy").await;
        let serialized = serde_json::to_value(&history[0]).unwrap();
        assert_eq!(
            serialized["url"],
            "https://one.example/check?access_token=[redacted]&region=[redacted]"
        );
        assert!(!serialized.to_string().contains("password"));
        assert!(!serialized.to_string().contains("secret"));
        assert_eq!(
            manager.delay_history_for_url("proxy", target).await.len(),
            1
        );
    }

    #[tokio::test]
    async fn download_probe_requires_minimum_response_bytes() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/download");
            then.status(200).body(vec![b'x'; 64]);
        });
        let (manager, outbound) = direct_manager();

        manager
            .download_test(
                outbound,
                &server.url("/download"),
                Some(Duration::from_secs(2)),
                64,
            )
            .await
            .unwrap();

        assert!(manager.alive(PROXY_DIRECT).await);
    }

    #[tokio::test]
    async fn short_download_marks_proxy_unhealthy() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/short");
            then.status(200).body(vec![b'x'; 16]);
        });
        let (manager, outbound) = direct_manager();

        let error = manager
            .download_test(
                outbound,
                &server.url("/short"),
                Some(Duration::from_secs(2)),
                64,
            )
            .await
            .unwrap_err();

        assert!(error.to_string().contains("expected at least 64"));
        assert!(!manager.alive(PROXY_DIRECT).await);
    }

    #[tokio::test]
    async fn sse_probe_requires_complete_events() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/events");
            then.status(200).body("data: first\n\ndata: second\n\n");
        });
        let (manager, outbound) = direct_manager();

        manager
            .sse_test(
                outbound,
                &server.url("/events"),
                Some(Duration::from_secs(2)),
                2,
                Duration::from_secs(1),
            )
            .await
            .unwrap();

        assert!(manager.alive(PROXY_DIRECT).await);
    }

    #[test]
    fn parses_lf_and_crlf_sse_event_boundaries() {
        let mut buffer = b"data: one\r\n\r\ndata: two\n\npartial".to_vec();
        assert_eq!(super::drain_sse_events(&mut buffer), 2);
        assert_eq!(buffer, b"partial");
    }

    #[cfg(feature = "ws")]
    #[tokio::test]
    async fn websocket_probe_requires_matching_echo() {
        use futures::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = accept_async(stream).await.unwrap();
            if let Some(message) = websocket.next().await {
                websocket.send(message.unwrap()).await.unwrap();
            }
        });
        let (manager, outbound) = direct_manager();

        manager
            .websocket_test(
                outbound,
                &format!("ws://{address}/echo"),
                Some(Duration::from_secs(2)),
                "chimera-health",
            )
            .await
            .unwrap();

        server.await.unwrap();
        assert!(manager.alive(PROXY_DIRECT).await);
    }
}
