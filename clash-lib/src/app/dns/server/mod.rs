use futures::FutureExt;
use hickory_proto::op::Message;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use tokio::sync::{Mutex, oneshot, watch};

use chimera_dns::DNSListenAddr;

use tracing::{error, info, instrument};

use crate::runner::Runner;

use super::ThreadSafeDNSResolver;

mod handler;
#[cfg(feature = "tun")]
pub(crate) use handler::dns_error_response;
pub use handler::exchange_with_resolver;

static DEFAULT_DNS_SERVER_TTL: u32 = 60;
const MACOS_DNS_PROXY_BRIDGE_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1053));

struct DnsMessageExchanger {
    resolver: ThreadSafeDNSResolver,
    publication: watch::Receiver<bool>,
    cancellation_token: tokio_util::sync::CancellationToken,
}

impl chimera_dns::DnsMessageExchanger for DnsMessageExchanger {
    fn ipv6(&self) -> bool {
        self.resolver.ipv6() && self.resolver.dns_ipv6()
    }

    async fn wait_for_publication(&self) -> Result<(), chimera_dns::DNSError> {
        // Candidate listeners must be bound to prove readiness, but must not
        // expose a new policy until the whole data plane has committed. Hold
        // queries instead of returning SERVFAIL (which could trigger external
        // system-resolver fallback). Failed reload cancels this wait.
        let mut publication = self.publication.clone();
        while !*publication.borrow_and_update() {
            tokio::select! {
                _ = self.cancellation_token.cancelled() => {
                    return Err(chimera_dns::DNSError::ListenerCancelled);
                }
                changed = publication.changed() => {
                    if changed.is_err() {
                        return Err(chimera_dns::DNSError::ListenerCancelled);
                    }
                }
            }
        }
        // A failed candidate can be cancelled before a late publication
        // notification is observed. Never start an upstream exchange for it.
        if self.cancellation_token.is_cancelled() {
            return Err(chimera_dns::DNSError::ListenerCancelled);
        }
        Ok(())
    }

    #[instrument(skip(self))]
    async fn exchange(
        &self,
        message: &Message,
    ) -> Result<Message, chimera_dns::DNSError> {
        self.wait_for_publication().await?;
        exchange_until_cancelled(
            &self.cancellation_token,
            exchange_with_resolver(&self.resolver, message, true),
        )
        .await
    }
}

// Dropping the exchange future on cancellation prevents a discarded DNS
// candidate from continuing to drive an in-flight resolver operation. This
// does not retract packets already sent by the upstream transport.
async fn exchange_until_cancelled<F>(
    token: &tokio_util::sync::CancellationToken,
    exchange: F,
) -> Result<Message, chimera_dns::DNSError>
where
    F: std::future::Future<Output = Result<Message, chimera_dns::DNSError>>,
{
    tokio::select! {
        biased;
        _ = token.cancelled() => Err(chimera_dns::DNSError::ListenerCancelled),
        result = exchange => result,
    }
}

pub struct DnsRunner {
    enable: bool,
    listener: DNSListenAddr,
    managed_dns_proxy_bridge: bool,
    bridge_listener: Option<DNSListenAddr>,
    resolver: ThreadSafeDNSResolver,
    cwd: std::path::PathBuf,
    publication: watch::Sender<bool>,

    cancellation_token: tokio_util::sync::CancellationToken,
    task:
        std::sync::Mutex<Option<tokio::task::JoinHandle<Result<(), crate::Error>>>>,
    ready_tx: std::sync::Mutex<Option<oneshot::Sender<Result<(), String>>>>,
    ready_rx: Mutex<Option<oneshot::Receiver<Result<(), String>>>>,
}

impl DnsRunner {
    pub fn new(
        enable: bool,
        listen: DNSListenAddr,
        resolver: ThreadSafeDNSResolver,
        cwd: &std::path::Path,
        cancellation_token: Option<tokio_util::sync::CancellationToken>,
    ) -> Self {
        Self::new_with_dns_proxy_bridge(
            enable,
            listen,
            resolver,
            cwd,
            cancellation_token,
            false,
        )
    }

    pub(crate) fn new_with_dns_proxy_bridge(
        enable: bool,
        listen: DNSListenAddr,
        resolver: ThreadSafeDNSResolver,
        cwd: &std::path::Path,
        cancellation_token: Option<tokio_util::sync::CancellationToken>,
        managed_dns_proxy_bridge: bool,
    ) -> Self {
        let (ready_tx, ready_rx) = oneshot::channel();
        let bridge_listener = managed_dns_proxy_bridge
            .then(|| managed_bridge_listener(&listen))
            .flatten();
        Self {
            enable,
            listener: listen,
            managed_dns_proxy_bridge,
            bridge_listener,
            resolver,
            cwd: cwd.to_path_buf(),
            publication: watch::channel(true).0,
            cancellation_token: cancellation_token.unwrap_or_default(),
            task: std::sync::Mutex::new(None),
            ready_tx: std::sync::Mutex::new(Some(ready_tx)),
            ready_rx: Mutex::new(Some(ready_rx)),
        }
    }

    pub(crate) fn fresh(
        &self,
        cancellation_token: tokio_util::sync::CancellationToken,
    ) -> Self {
        Self::new_with_dns_proxy_bridge(
            self.enable,
            self.listener.clone(),
            self.resolver.clone(),
            &self.cwd,
            Some(cancellation_token),
            self.managed_dns_proxy_bridge,
        )
    }

    pub async fn wait_ready(&self) -> Result<(), crate::Error> {
        let receiver = self.ready_rx.lock().await.take();
        match receiver {
            Some(receiver) => match tokio::time::timeout(
                crate::app::runtime_state::COMPONENT_READINESS_TIMEOUT,
                receiver,
            )
            .await
            {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(message))) => Err(crate::Error::Operation(message)),
                Ok(Err(_)) => Err(crate::Error::Operation(
                    "DNS listener exited before becoming ready".to_owned(),
                )),
                Err(_) => Err(crate::Error::Operation(
                    "DNS listener readiness timed out after 30 seconds".to_owned(),
                )),
            },
            None => Err(crate::Error::Operation(
                "DNS listener readiness was already consumed".to_owned(),
            )),
        }
    }

    /// A candidate can bind its DNS socket during readiness checks, but must
    /// not answer with the candidate policy until the runtime swap commits.
    pub(crate) fn pause_publication(&self) {
        self.publication.send_replace(false);
    }

    pub(crate) fn publish(&self) {
        self.publication.send_replace(true);
    }

    pub(crate) fn is_configured(&self) -> bool {
        self.enable
            && (has_listener(&self.listener) || self.bridge_listener.is_some())
    }

    pub(crate) fn task_finished(&self) -> bool {
        self.task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }
}

impl Runner for DnsRunner {
    fn run_async(&self) {
        let mut ready_tx = self.ready_tx.lock().unwrap().take();
        if !self.enable {
            info!("dns listener is disabled, skipping");
            if let Some(sender) = ready_tx.take() {
                let _ = sender.send(Ok(()));
            }
            return;
        }
        let mut listen_configs = Vec::new();
        if has_listener(&self.listener) {
            listen_configs.push(self.listener.clone());
        }
        if let Some(bridge_listener) = &self.bridge_listener {
            listen_configs.push(bridge_listener.clone());
        }
        if listen_configs.is_empty() {
            info!(
                "dns listener is not configured; internal resolver remains available"
            );
            if let Some(sender) = ready_tx.take() {
                let _ = sender.send(Ok(()));
            }
            return;
        }

        let resolver = self.resolver.clone();
        let cwd = self.cwd.clone();
        let cancellation_token = self.cancellation_token.clone();
        let publication = self.publication.subscribe();

        let handle = tokio::spawn(async move {
            let mut runners = Vec::with_capacity(listen_configs.len());
            for listen in listen_configs {
                let exchanger = DnsMessageExchanger {
                    resolver: resolver.clone(),
                    publication: publication.clone(),
                    cancellation_token: cancellation_token.clone(),
                };
                let listener_shutdown = cancellation_token.clone().cancelled_owned();
                match chimera_dns::get_dns_listener_with_shutdown(
                    listen,
                    exchanger,
                    &cwd,
                    listener_shutdown,
                )
                .await
                {
                    Some(runner) => {
                        let cancellation_token = cancellation_token.clone();
                        let runner: futures::future::BoxFuture<
                            'static,
                            Result<(), chimera_dns::DNSError>,
                        > = Box::pin(async move {
                            let result = runner.await;
                            cancellation_token.cancel();
                            result
                        });
                        runners.push(runner);
                    }
                    None => {
                        let message = "dns listener: no listener started or one or more configured listeners failed to start";
                        error!("{}", message);
                        cancellation_token.cancel();
                        let _ = futures::future::join_all(runners).await;
                        if let Some(sender) = ready_tx.take() {
                            let _ = sender.send(Err(message.to_owned()));
                        }
                        return Err(crate::Error::Operation(message.to_owned()));
                    }
                }
            }

            if let Some(sender) = ready_tx.take() {
                let _ = sender.send(Ok(()));
            }
            let results = futures::future::join_all(runners).await;
            if let Some(err) = results.into_iter().find_map(Result::err) {
                error!("dns listener error: {}", err);
                Err(crate::Error::DNSError(err.to_string()))
            } else {
                if cancellation_token.is_cancelled() {
                    info!("dns listener is closed");
                }
                Ok(())
            }
        });

        let mut task = self.task.lock().unwrap();
        *task = Some(handle);
    }

    fn shutdown(&self) {
        info!("Shutting down DNS server");
        self.cancellation_token.cancel();
    }

    fn join(&self) -> futures::future::BoxFuture<'_, Result<(), crate::Error>> {
        let handle = self.task.lock().unwrap().take();
        async move {
            if let Some(handle) = handle {
                handle.await.map_err(|err| {
                    crate::Error::Operation(format!(
                        "dns listener join error: {err}"
                    ))
                })??;
            }

            Ok(())
        }
        .boxed()
    }
}

fn has_listener(listen: &DNSListenAddr) -> bool {
    listen.udp.is_some()
        || listen.tcp.is_some()
        || listen.doh.is_some()
        || listen.dot.is_some()
        || listen.doh3.is_some()
}

fn listener_covers_dns_proxy_bridge(listen: Option<SocketAddr>) -> bool {
    listen.is_some_and(|listen| {
        listen.port() == MACOS_DNS_PROXY_BRIDGE_ADDR.port()
            && match listen {
                SocketAddr::V4(address) => {
                    address.ip().is_unspecified()
                        || *address.ip() == Ipv4Addr::LOCALHOST
                }
                SocketAddr::V6(_) => false,
            }
    })
}

fn managed_bridge_listener(existing: &DNSListenAddr) -> Option<DNSListenAddr> {
    let udp = (!listener_covers_dns_proxy_bridge(existing.udp))
        .then_some(MACOS_DNS_PROXY_BRIDGE_ADDR);
    let tcp = (!listener_covers_dns_proxy_bridge(existing.tcp))
        .then_some(MACOS_DNS_PROXY_BRIDGE_ADDR);
    (udp.is_some() || tcp.is_some()).then_some(DNSListenAddr {
        udp,
        tcp,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        sync::Arc,
    };

    use super::*;
    use crate::app::dns::{SystemResolver, ThreadSafeDNSResolver};

    #[test]
    fn managed_bridge_adds_local_udp_and_tcp_when_dns_has_no_listeners() {
        let bridge = managed_bridge_listener(&DNSListenAddr::default())
            .expect("managed DNS proxy bridge should add listeners");
        let expected = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1053));

        assert_eq!(bridge.udp, Some(expected));
        assert_eq!(bridge.tcp, Some(expected));
    }

    #[test]
    fn managed_bridge_reuses_matching_user_listener_and_adds_missing_transport() {
        let expected = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1053));
        let existing = DNSListenAddr {
            udp: Some(expected),
            ..Default::default()
        };

        let bridge = managed_bridge_listener(&existing)
            .expect("TCP side of managed DNS proxy bridge should be added");
        assert_eq!(bridge.udp, None);
        assert_eq!(bridge.tcp, Some(expected));
    }

    #[test]
    fn managed_bridge_avoids_binding_against_matching_ipv4_wildcard_listener() {
        let wildcard =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1053));
        let existing = DNSListenAddr {
            udp: Some(wildcard),
            tcp: Some(wildcard),
            ..Default::default()
        };

        assert!(managed_bridge_listener(&existing).is_none());
    }

    #[tokio::test]
    async fn staged_dns_listener_waits_for_commit_without_querying_upstream() {
        use hickory_proto::{
            op::{Message, Query},
            rr::{Name, RecordType},
        };
        let mut resolver = crate::app::dns::MockClashResolver::new();
        resolver.expect_ipv6().return_const(false);
        resolver.expect_fake_ip_enabled().return_const(false);
        resolver.expect_fake_ip_v6_enabled().return_const(false);
        resolver
            .expect_exchange()
            .once()
            .returning(|message| Ok(message.clone()));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let temp = tempfile::tempdir().unwrap();
        let runner = DnsRunner::new(
            false,
            DNSListenAddr::default(),
            resolver.clone(),
            temp.path(),
            None,
        );
        runner.pause_publication();
        let exchanger = DnsMessageExchanger {
            resolver,
            publication: runner.publication.subscribe(),
            cancellation_token: runner.cancellation_token.clone(),
        };
        let mut message = Message::query();
        message.add_query(Query::query(
            Name::from_ascii("staged.example.").unwrap(),
            RecordType::A,
        ));
        let task = tokio::spawn(async move {
            chimera_dns::DnsMessageExchanger::exchange(&exchanger, &message).await
        });
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "staged listener returned an early DNS answer"
        );
        runner.publish();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .is_ok()
        );
    }

    #[tokio::test]
    async fn cancelled_staged_dns_listener_never_queries_upstream() {
        use hickory_proto::{
            op::{Message, Query},
            rr::{Name, RecordType},
        };
        let mut resolver = crate::app::dns::MockClashResolver::new();
        resolver.expect_exchange().never();
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let temp = tempfile::tempdir().unwrap();
        let token = tokio_util::sync::CancellationToken::new();
        let runner = DnsRunner::new(
            false,
            DNSListenAddr::default(),
            resolver.clone(),
            temp.path(),
            Some(token.clone()),
        );
        runner.pause_publication();
        let exchanger = DnsMessageExchanger {
            resolver,
            publication: runner.publication.subscribe(),
            cancellation_token: runner.cancellation_token.clone(),
        };
        let mut message = Message::query();
        message.add_query(Query::query(
            Name::from_ascii("staged.example.").unwrap(),
            RecordType::A,
        ));
        let task = tokio::spawn(async move {
            chimera_dns::DnsMessageExchanger::exchange(&exchanger, &message).await
        });
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        token.cancel();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn cancelled_candidate_must_not_query_upstream_even_if_published_later() {
        use hickory_proto::{
            op::{Message, Query},
            rr::{Name, RecordType},
        };
        let mut resolver = crate::app::dns::MockClashResolver::new();
        resolver.expect_ipv6().return_const(false);
        resolver.expect_fake_ip_enabled().return_const(false);
        resolver.expect_fake_ip_v6_enabled().return_const(false);
        resolver.expect_exchange().never();
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let temp = tempfile::tempdir().unwrap();
        let token = tokio_util::sync::CancellationToken::new();
        let runner = DnsRunner::new(
            false,
            DNSListenAddr::default(),
            resolver.clone(),
            temp.path(),
            Some(token.clone()),
        );
        runner.pause_publication();
        token.cancel();
        // A late publication must not revive a discarded candidate.
        runner.publish();
        let exchanger = DnsMessageExchanger {
            resolver,
            publication: runner.publication.subscribe(),
            cancellation_token: token,
        };
        let mut message = Message::query();
        message.add_query(Query::query(
            Name::from_ascii("cancelled.invalid.").unwrap(),
            RecordType::A,
        ));
        assert!(
            chimera_dns::DnsMessageExchanger::exchange(&exchanger, &message)
                .await
                .is_err(),
            "cancelled candidate must not perform DNS exchange after late publication"
        );
    }

    #[tokio::test]
    async fn cancellation_drops_in_flight_dns_exchange_without_answer() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct DropWitness(std::sync::Arc<AtomicBool>);
        impl Drop for DropWitness {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let token = tokio_util::sync::CancellationToken::new();
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let dropped = std::sync::Arc::new(AtomicBool::new(false));
        let started = entered.notified();
        tokio::pin!(started);
        started.as_mut().enable();

        let exchange = {
            let entered = entered.clone();
            let dropped = dropped.clone();
            async move {
                let _witness = DropWitness(dropped);
                entered.notify_one();
                std::future::pending::<Result<Message, chimera_dns::DNSError>>()
                    .await
            }
        };
        let cancellation = token.clone();
        let task = tokio::spawn(async move {
            exchange_until_cancelled(&cancellation, exchange).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), started)
            .await
            .expect("upstream exchange started");
        assert!(!task.is_finished(), "exchange must be in flight");
        token.cancel();
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("cancelled exchange must finish")
            .expect("exchange task must not panic");
        assert!(
            matches!(result, Err(chimera_dns::DNSError::ListenerCancelled)),
            "cancelled exchange must not return DNS answer"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "upstream future must be dropped"
        );
    }

    #[tokio::test]
    async fn cancelled_exchange_must_win_over_simultaneously_ready_answer() {
        // A completed upstream future and cancellation can both be ready in
        // the same scheduler turn. A discarded candidate must never deliver
        // that answer to a DNS client, regardless of poll order.
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        let polled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let witness = polled.clone();
        let result = exchange_until_cancelled(&token, async move {
            witness.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(Message::query())
        })
        .await;
        assert!(
            matches!(result, Err(chimera_dns::DNSError::ListenerCancelled)),
            "cancelled candidate delivered a ready DNS answer"
        );
        assert!(
            !polled.load(std::sync::atomic::Ordering::SeqCst),
            "already-cancelled candidate polled its upstream exchange"
        );
    }

    #[tokio::test]
    async fn ready_unpublished_dns_listener_blocks_then_publishes_udp_and_tcp() {
        check_publication(hickory_proto::rr::RecordType::A).await;
    }

    #[tokio::test]
    async fn local_aaaa_reply_waits_for_publication_over_udp_and_tcp() {
        check_publication(hickory_proto::rr::RecordType::AAAA).await;
    }

    async fn check_publication(record_type: hickory_proto::rr::RecordType) {
        use hickory_proto::{
            op::{Message, Query},
            rr::{Name, RecordType},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // This is an actual loopback listener test: readiness must mean both
        // sockets are bound, not merely that a runner task was scheduled.
        let (reserved_tcp, reserved_udp, addr) =
            super::super::test_support::reserve_loopback_tcp_udp_sockets()
                .await
                .expect("reserve loopback DNS port");
        drop(reserved_tcp);
        drop(reserved_udp);

        let mut mock = crate::app::dns::MockClashResolver::new();
        mock.expect_ipv6().return_const(false);
        mock.expect_fake_ip_enabled().return_const(false);
        mock.expect_fake_ip_v6_enabled().return_const(false);
        mock.expect_exchange()
            .times(if record_type == RecordType::A { 2 } else { 0 })
            .returning(|message| Ok(message.clone()));
        let resolver: ThreadSafeDNSResolver = Arc::new(mock);
        let temp = tempfile::tempdir().expect("temp dir");
        let runner = DnsRunner::new(
            true,
            DNSListenAddr {
                udp: Some(addr),
                tcp: Some(addr),
                ..Default::default()
            },
            resolver,
            temp.path(),
            None,
        );
        runner.pause_publication();
        runner.run_async();
        runner.wait_ready().await.expect("both DNS listeners ready");

        let mut request = Message::query();
        request.add_query(Query::query(
            Name::from_ascii("unpublished.invalid.").unwrap(),
            record_type,
        ));
        let packet = request.to_vec().unwrap();

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("UDP probe socket");
        udp.send_to(&packet, addr)
            .await
            .expect("send UDP DNS query");
        let mut tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("TCP listener bound at readiness");
        tcp.write_all(&(packet.len() as u16).to_be_bytes())
            .await
            .expect("TCP length prefix");
        tcp.write_all(&packet).await.expect("TCP DNS query");

        let mut udp_buf = [0_u8; 512];
        let mut tcp_buf = [0_u8; 2];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                udp.recv(&mut udp_buf),
            )
            .await
            .is_err(),
            "unpublished UDP DNS answered before commit"
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                tcp.read_exact(&mut tcp_buf),
            )
            .await
            .is_err(),
            "unpublished TCP DNS answered before commit"
        );

        // Publication must release both already queued queries, rather than
        // requiring clients to retry after the runtime commits.
        runner.publish();
        let (udp_len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            udp.recv_from(&mut udp_buf),
        )
        .await
        .expect("queued UDP query must resume on publication")
        .expect("UDP DNS response");
        let udp_answer =
            Message::from_vec(&udp_buf[..udp_len]).expect("valid UDP DNS response");
        assert_eq!(udp_answer.id, request.id);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tcp.read_exact(&mut tcp_buf),
        )
        .await
        .expect("queued TCP query must resume on publication")
        .expect("TCP DNS length prefix");
        let tcp_len = u16::from_be_bytes(tcp_buf) as usize;
        let mut tcp_answer_buf = vec![0; tcp_len];
        tcp.read_exact(&mut tcp_answer_buf)
            .await
            .expect("TCP DNS response");
        let tcp_answer =
            Message::from_vec(&tcp_answer_buf).expect("valid TCP DNS response");
        assert_eq!(tcp_answer.id, request.id);

        runner.shutdown();
        runner.join().await.expect("cancel published DNS listener");
        drop(tcp);
        drop(udp);
        let rebound_tcp = tokio::net::TcpListener::bind(addr)
            .await
            .expect("cancelled TCP listener must release port");
        let rebound_udp = tokio::net::UdpSocket::bind(addr)
            .await
            .expect("cancelled UDP listener must release port");
        drop(rebound_tcp);
        drop(rebound_udp);
    }

    #[tokio::test]
    async fn cancelled_unpublished_listener_releases_both_sockets_without_upstream()
    {
        let (tcp, udp, addr) =
            super::super::test_support::reserve_loopback_tcp_udp_sockets()
                .await
                .expect("reserve loopback DNS port");
        drop(tcp);
        drop(udp);
        let mut mock = crate::app::dns::MockClashResolver::new();
        mock.expect_ipv6().return_const(false);
        mock.expect_fake_ip_enabled().return_const(false);
        mock.expect_fake_ip_v6_enabled().return_const(false);
        mock.expect_exchange().times(0);
        let resolver: ThreadSafeDNSResolver = Arc::new(mock);
        let temp = tempfile::tempdir().expect("temp dir");
        let runner = DnsRunner::new(
            true,
            DNSListenAddr {
                udp: Some(addr),
                tcp: Some(addr),
                ..Default::default()
            },
            resolver,
            temp.path(),
            None,
        );
        runner.pause_publication();
        runner.run_async();
        runner.wait_ready().await.expect("both DNS sockets ready");
        use hickory_proto::{
            op::{Message, Query},
            rr::{Name, RecordType},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut request = Message::query();
        request.add_query(Query::query(
            Name::from_ascii("discarded.invalid.").unwrap(),
            RecordType::A,
        ));
        let packet = request.to_vec().unwrap();
        let udp_client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_client.send_to(&packet, addr).await.unwrap();
        let mut tcp_client = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp_client
            .write_all(&(packet.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp_client.write_all(&packet).await.unwrap();
        let mut udp_buf = [0_u8; 512];
        let mut tcp_buf = [0_u8; 2];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                udp_client.recv(&mut udp_buf)
            )
            .await
            .is_err()
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                tcp_client.read_exact(&mut tcp_buf)
            )
            .await
            .is_err()
        );
        // Simulate the stale publication notification after failed reload.
        // Even with the gate open, a discarded candidate must never resolve.
        runner.shutdown();
        runner.publish();
        runner.join().await.expect("cancel candidate");
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                udp_client.recv(&mut udp_buf)
            )
            .await
            .is_err(),
            "discarded candidate answered queued UDP query"
        );
        // EOF, reset or an idle socket are all fine. No length prefix
        // (including a SERVFAIL reply) may reach a discarded TCP client.
        if let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            tcp_client.read(&mut tcp_buf),
        )
        .await
        {
            assert_eq!(n, 0, "discarded candidate answered queued TCP query");
        }
        drop(tcp_client);
        drop(udp_client);
        let rebound_tcp = tokio::net::TcpListener::bind(addr)
            .await
            .expect("discarded TCP socket released");
        let rebound_udp = tokio::net::UdpSocket::bind(addr)
            .await
            .expect("discarded UDP socket released");
        drop(rebound_tcp);
        drop(rebound_udp);
    }

    #[tokio::test]
    async fn dns_bind_failure_is_reported_by_readiness_and_join() {
        let (tcp, udp, addr) =
            super::super::test_support::reserve_loopback_tcp_udp_sockets()
                .await
                .expect("failed to reserve matching TCP and UDP DNS ports");
        drop(udp);
        let resolver: ThreadSafeDNSResolver = Arc::new(
            SystemResolver::new(false).expect("system resolver should initialize"),
        );
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let runner = DnsRunner::new(
            true,
            DNSListenAddr {
                udp: Some(addr),
                tcp: Some(addr),
                ..Default::default()
            },
            resolver,
            temp.path(),
            None,
        );

        runner.run_async();
        let ready_err = runner
            .wait_ready()
            .await
            .expect_err("DNS readiness must fail when every listener is occupied");
        assert!(ready_err.to_string().contains("no listener started"));

        let join_err = runner
            .join()
            .await
            .expect_err("DNS task error must remain observable through join");
        assert!(join_err.to_string().contains("no listener started"));

        drop(tcp);
        tokio::net::UdpSocket::bind(addr).await.expect(
            "partially started UDP listener must be released before join returns",
        );
    }

    #[tokio::test]
    async fn dns_listener_join_waits_until_udp_socket_is_released() {
        let reservation = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("failed to reserve loopback DNS port");
        let addr = reservation
            .local_addr()
            .expect("failed to read loopback DNS port");
        drop(reservation);

        let resolver: ThreadSafeDNSResolver = Arc::new(
            SystemResolver::new(false).expect("system resolver should initialize"),
        );
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let runner = DnsRunner::new(
            true,
            DNSListenAddr {
                udp: Some(addr),
                ..Default::default()
            },
            resolver,
            temp.path(),
            None,
        );

        runner.run_async();
        runner
            .wait_ready()
            .await
            .expect("DNS listener should become ready");
        runner.shutdown();
        runner
            .join()
            .await
            .expect("DNS listener join should wait for graceful shutdown");

        tokio::net::UdpSocket::bind(addr)
            .await
            .expect("DNS UDP port should be reusable after join returns");
    }
}
