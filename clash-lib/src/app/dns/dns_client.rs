use super::{
    ClashResolver, Client, EdnsClientSubnet, RuleDispatch,
    runtime::{DnsPathUse, DnsRuntimeProvider, SharedDnsPathUse},
};
use std::{
    fmt::{Debug, Display, Formatter},
    net::{self, IpAddr},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;

use hickory_net::{
    DnsHandle, client, tcp::TcpClientStream, udp::UdpClientStream, xfer::FirstAnswer,
};
#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
use hickory_net::{h2::HttpsClientStream, tls::tls_client_connect};
use hickory_proto::{
    op::{self, DnsRequest, DnsRequestOptions, Message},
    rr::{
        RecordType,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    },
};
#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    sync::{Mutex, RwLock},
    task::JoinHandle,
};
use tracing::{debug, info, instrument, trace, warn};

#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
use crate::common::tls::{self, GLOBAL_ROOT_STORE};
use crate::{
    Error,
    app::{
        dns::{self},
        net::OutboundInterface,
    },
    dns::{ThreadSafeDNSClient, dhcp::DhcpClient},
    proxy::{OutboundHandler, utils::NetworkPathSource},
};
use anyhow::anyhow;

#[derive(Clone, Debug, PartialEq)]
pub enum DNSNetMode {
    Udp,
    Tcp,
    DoT,
    DoH,
    Dhcp,
}

impl Display for DNSNetMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp => write!(f, "UDP"),
            Self::Tcp => write!(f, "TCP"),
            Self::DoT => write!(f, "DoT"),
            Self::DoH => write!(f, "DoH"),
            Self::Dhcp => write!(f, "DHCP"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::{
            dispatcher::{BoxedChainedDatagram, BoxedChainedStream},
            dns::MockClashResolver,
        },
        proxy::{self, DialWithConnector, OutboundHandler, OutboundType},
        session::Session,
    };
    use hickory_proto::{
        op,
        rr::{self, Name, rdata::opt::EdnsOption},
    };
    use std::{net::Ipv4Addr, str::FromStr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug)]
    struct ResolverProbeOutbound;

    #[async_trait]
    impl DialWithConnector for ResolverProbeOutbound {}

    #[async_trait]
    impl OutboundHandler for ResolverProbeOutbound {
        fn name(&self) -> &str {
            "resolver-probe"
        }

        fn proto(&self) -> OutboundType {
            OutboundType::Direct
        }

        async fn connect_stream(
            &self,
            _sess: &Session,
            resolver: Arc<dyn ClashResolver>,
        ) -> std::io::Result<BoxedChainedStream> {
            resolver
                .resolve("proxy.example", false)
                .await
                .map_err(std::io::Error::other)?;
            Err(std::io::Error::other("resolver probe complete"))
        }

        async fn connect_datagram(
            &self,
            _sess: &Session,
            _resolver: Arc<dyn ClashResolver>,
        ) -> std::io::Result<BoxedChainedDatagram> {
            Err(std::io::Error::other("not used by resolver probe"))
        }
    }

    #[tokio::test]
    async fn dns_transport_uses_explicit_outbound_resolver() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .with(
                mockall::predicate::eq("proxy.example"),
                mockall::predicate::eq(false),
            )
            .once()
            .returning(|_, _| Ok(Some(net::IpAddr::from([203, 0, 113, 7]))));

        let cfg = DnsConfig::Tcp(
            "203.0.113.53:53".parse().unwrap(),
            None,
            Arc::new(ResolverProbeOutbound),
            None,
        );

        let result = dns_stream_builder(
            &cfg,
            Some(Arc::new(resolver)),
            None,
            None,
            None,
            None,
            Arc::new(Mutex::new(DnsPathUse::default())),
        )
        .await;
        assert!(result.is_err());
    }

    fn client_with_ecs(ecs: Option<EdnsClientSubnet>) -> DnsClient {
        let proxy = Arc::new(proxy::direct::Handler::new("test-proxy"));
        let addr = net::SocketAddr::new(net::IpAddr::from([127, 0, 0, 1]), 53);
        DnsClient {
            inner: Arc::new(RwLock::new(Inner {
                c: None,
                bg_handle: None,
                selected_path: None,
            })),
            cfg: RwLock::new(DnsConfig::Udp(addr, None, proxy.clone(), None)),
            proxy,
            bootstrap_resolver: None,
            outbound_resolver: None,
            refresh_address_on_rebuild: AtomicBool::new(false),
            host: url::Host::Domain("example.org".to_string()),
            port: 53,
            net: DNSNetMode::Udp,
            iface: None,
            ecs,
            rule_dispatch: None,
            network_path_source: None,
            #[cfg(test)]
            tls_root_store: None,
        }
    }

    #[tokio::test]
    async fn truncated_udp_response_retries_over_tcp() -> anyhow::Result<()> {
        let (tcp_listener, udp_socket, addr) =
            super::super::test_support::reserve_loopback_tcp_udp_sockets().await?;

        let udp_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 2048];
            let (length, peer) = udp_socket.recv_from(&mut buffer).await?;
            let request = Message::from_vec(&buffer[..length])?;
            let mut response =
                Message::response(request.metadata.id, request.metadata.op_code);
            response.metadata.truncation = true;
            response.add_query(request.queries[0].clone());
            udp_socket.send_to(&response.to_vec()?, peer).await?;
            anyhow::Ok(())
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await?;
            let mut length = [0_u8; 2];
            stream.read_exact(&mut length).await?;
            let mut buffer = vec![0_u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut buffer).await?;
            let request = Message::from_vec(&buffer)?;
            let query = request.queries[0].clone();
            let mut response =
                Message::response(request.metadata.id, request.metadata.op_code);
            response.add_query(query.clone());
            response.add_answer(rr::Record::from_rdata(
                query.name().clone(),
                60,
                rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 53))),
            ));
            let response = response.to_vec()?;
            stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await?;
            stream.write_all(&response).await?;
            anyhow::Ok(())
        });

        let mut client = client_with_ecs(None);
        client.host = url::Host::Ipv4(Ipv4Addr::LOCALHOST);
        client.port = addr.port();
        client.cfg =
            RwLock::new(DnsConfig::Udp(addr, None, client.proxy.clone(), None));

        let response = client.exchange(&build_message(RecordType::A)).await?;

        assert!(!response.metadata.truncation);
        assert_eq!(
            response.answers[0].data,
            rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 53)))
        );
        udp_task.await??;
        tcp_task.await??;
        Ok(())
    }

    #[derive(Debug)]
    struct S04boTaggedDnsOutbound {
        udp_path: crate::app::flow::NetworkPathId,
        tcp_path: crate::app::flow::NetworkPathId,
        udp_calls: Arc<std::sync::atomic::AtomicUsize>,
        tcp_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl DialWithConnector for S04boTaggedDnsOutbound {}

    #[async_trait]
    impl OutboundHandler for S04boTaggedDnsOutbound {
        fn name(&self) -> &str {
            "s04bo-tagged"
        }
        fn proto(&self) -> OutboundType {
            OutboundType::Socks5
        }
        async fn connect_stream(
            &self,
            _: &Session,
            _: Arc<dyn ClashResolver>,
        ) -> std::io::Result<BoxedChainedStream> {
            self.tcp_calls.fetch_add(1, Ordering::SeqCst);
            let (stream, mut dns) = tokio::io::duplex(16_384);
            tokio::spawn(async move {
                let mut length = [0u8; 2];
                dns.read_exact(&mut length).await?;
                let mut wire = vec![0u8; u16::from_be_bytes(length) as usize];
                dns.read_exact(&mut wire).await?;
                let query =
                    Message::from_vec(&wire).map_err(std::io::Error::other)?;
                let mut response =
                    Message::response(query.metadata.id, query.metadata.op_code);
                response.add_queries(query.queries.iter().cloned());
                let bytes = response.to_vec().map_err(std::io::Error::other)?;
                dns.write_all(&(bytes.len() as u16).to_be_bytes()).await?;
                dns.write_all(&bytes).await?;
                Ok::<_, std::io::Error>(())
            });
            Ok(Box::new(
                crate::app::dispatcher::ChainedStreamWrapper::new_with_network_path_ids(
                    stream, vec![self.tcp_path.clone()],
                ),
            ))
        }
        async fn connect_datagram(
            &self,
            _: &Session,
            _: Arc<dyn ClashResolver>,
        ) -> std::io::Result<BoxedChainedDatagram> {
            self.udp_calls.fetch_add(1, Ordering::SeqCst);
            let (send, receive) = tokio::sync::mpsc::unbounded_channel();
            Ok(Box::new(
                crate::app::dispatcher::ChainedDatagramWrapper::new_with_network_path_ids(
                    S04boTruncatingUdp { send, receive }, vec![self.udp_path.clone()],
                ),
            ))
        }
    }

    struct S04boTruncatingUdp {
        send: tokio::sync::mpsc::UnboundedSender<crate::proxy::datagram::UdpPacket>,
        receive:
            tokio::sync::mpsc::UnboundedReceiver<crate::proxy::datagram::UdpPacket>,
    }

    impl futures::Stream for S04boTruncatingUdp {
        type Item = crate::proxy::datagram::UdpPacket;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.receive.poll_recv(cx)
        }
    }

    impl futures::Sink<crate::proxy::datagram::UdpPacket> for S04boTruncatingUdp {
        type Error = std::io::Error;
        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn start_send(
            self: std::pin::Pin<&mut Self>,
            packet: crate::proxy::datagram::UdpPacket,
        ) -> Result<(), Self::Error> {
            let request =
                Message::from_vec(&packet.data).map_err(std::io::Error::other)?;
            let mut answer =
                Message::response(request.metadata.id, request.metadata.op_code);
            answer.metadata.truncation = true;
            answer.add_queries(request.queries.iter().cloned());
            self.send
                .send(crate::proxy::datagram::UdpPacket {
                    data: answer.to_vec().map_err(std::io::Error::other)?,
                    src_addr: packet.dst_addr,
                    dst_addr: packet.src_addr,
                    inbound_user: None,
                })
                .map_err(std::io::Error::other)
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn s04bo_udp_truncation_uses_final_tcp_socket_path_not_udp_path() {
        use crate::app::flow::{AddressFamily, InterfaceId, NetworkPathId};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let path = |name: &str, generation: u64| NetworkPathId {
            interface: InterfaceId {
                name: name.to_owned(),
                index: 17,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("192.0.2.77".parse().unwrap()),
            network_generation: generation,
        };
        let udp = path("udp0", 7);
        let tcp = path("tcp0", 8);
        let udp_calls = Arc::new(AtomicUsize::new(0));
        let tcp_calls = Arc::new(AtomicUsize::new(0));
        let handler: Arc<dyn OutboundHandler> = Arc::new(S04boTaggedDnsOutbound {
            udp_path: udp.clone(),
            tcp_path: tcp.clone(),
            udp_calls: udp_calls.clone(),
            tcp_calls: tcp_calls.clone(),
        });
        let mut client = client_with_ecs(None);
        let server = "192.0.2.53:53".parse().unwrap();
        client.proxy = handler.clone();
        client.cfg = RwLock::new(DnsConfig::Udp(server, None, handler, None));
        let (reply, paths) = tokio::time::timeout(
            Duration::from_secs(3),
            client.exchange_with_socket_paths(&build_message(RecordType::A)),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!reply.metadata.truncation);
        assert_eq!(paths, vec![tcp.clone()]);
        assert!(!paths.contains(&udp));
        assert_eq!(udp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 1);
        #[cfg(feature = "mcp")]
        {
            use crate::app::dns::health::{DnsHealthTracker, observe_clients};
            let tracker = Arc::new(DnsHealthTracker::default());
            let observed = observe_clients(vec![Arc::new(client)], "main", &tracker);
            tokio::time::timeout(
                Duration::from_secs(3),
                observed[0].exchange(&build_message(RecordType::A)),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                tracker.snapshot().groups[0].upstreams[0].socket.as_ref(),
                Some(&tcp)
            );
        }
    }

    #[derive(Debug)]
    struct S04bzControlledDnsOutbound {
        paths: Vec<crate::app::flow::NetworkPathId>,
        started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    }

    #[async_trait]
    impl DialWithConnector for S04bzControlledDnsOutbound {}

    #[async_trait]
    impl OutboundHandler for S04bzControlledDnsOutbound {
        fn name(&self) -> &str {
            "s04bz-controlled"
        }
        fn proto(&self) -> OutboundType {
            OutboundType::Socks5
        }
        async fn connect_stream(
            &self,
            _: &Session,
            _: Arc<dyn ClashResolver>,
        ) -> std::io::Result<BoxedChainedStream> {
            let (stream, mut peer) = tokio::io::duplex(16_384);
            let started = self.started.lock().unwrap().take();
            let release = self.release.lock().unwrap().take();
            tokio::spawn(async move {
                let mut length = [0u8; 2];
                peer.read_exact(&mut length).await?;
                let mut wire = vec![0u8; u16::from_be_bytes(length) as usize];
                peer.read_exact(&mut wire).await?;
                let request =
                    Message::from_vec(&wire).map_err(std::io::Error::other)?;
                if let Some(started) = started {
                    let _ = started.send(());
                }
                if let Some(release) = release {
                    let _ = release.await;
                }
                let mut response =
                    Message::response(request.metadata.id, request.metadata.op_code);
                response.add_queries(request.queries.iter().cloned());
                let bytes = response.to_vec().map_err(std::io::Error::other)?;
                peer.write_all(&(bytes.len() as u16).to_be_bytes()).await?;
                peer.write_all(&bytes).await?;
                Ok::<_, std::io::Error>(())
            });
            Ok(Box::new(
                crate::app::dispatcher::ChainedStreamWrapper::new_with_network_path_ids(
                    stream, self.paths.clone(),
                ),
            ))
        }
        async fn connect_datagram(
            &self,
            _: &Session,
            _: Arc<dyn ClashResolver>,
        ) -> std::io::Result<BoxedChainedDatagram> {
            let (send, receive) = tokio::sync::mpsc::unbounded_channel();
            Ok(Box::new(
                crate::app::dispatcher::ChainedDatagramWrapper::new_with_network_path_ids(
                    S04boTruncatingUdp { send, receive }, self.paths.clone(),
                ),
            ))
        }
    }

    async fn s04bz_setup(
        udp_fallback: bool,
        reported_generation_offset: u64,
    ) -> (
        DnsClient,
        crate::proxy::utils::NetworkPathSource,
        crate::proxy::utils::SharedNetworkStatus,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
        crate::app::flow::NetworkPathId,
    ) {
        use crate::app::{
            flow::{AddressFamily, InterfaceId},
            network::{NetworkSnapshot, NetworkStatus},
        };
        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        status.observed(&NetworkSnapshot::default());
        let generation = status.path_planning_snapshot().unwrap().0;
        let status = Arc::new(RwLock::new(status));
        let source = NetworkPathSource::default();
        source.attach(status.clone()).await;
        let physical = crate::app::flow::NetworkPathId {
            interface: InterfaceId {
                name: "s04bz-nic".into(),
                index: 7,
            },
            family: AddressFamily::Ipv4,
            source_address: Some("192.0.2.77".parse().unwrap()),
            network_generation: generation + reported_generation_offset,
        };
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let outbound: Arc<dyn OutboundHandler> =
            Arc::new(S04bzControlledDnsOutbound {
                paths: vec![physical.clone()],
                started: std::sync::Mutex::new(Some(started_tx)),
                release: std::sync::Mutex::new(Some(release_rx)),
            });
        let mut client = client_with_ecs(None);
        let server = "192.0.2.53:53".parse().unwrap();
        client.net = if udp_fallback {
            DNSNetMode::Udp
        } else {
            DNSNetMode::Tcp
        };
        client.proxy = outbound.clone();
        client.cfg = RwLock::new(if udp_fallback {
            DnsConfig::Udp(server, None, outbound, None)
        } else {
            DnsConfig::Tcp(server, None, outbound, None)
        });
        client.network_path_source = Some(source.clone());
        (client, source, status, started_rx, release_tx, physical)
    }

    #[tokio::test]
    async fn s04bz_tcp_and_udp_to_tcp_reject_network_switch_before_dns_response() {
        use crate::app::network::NetworkSnapshot;
        for udp_fallback in [false, true] {
            for switched in [false, true] {
                let (client, _source, status, started, release, physical) =
                    s04bz_setup(udp_fallback, 0).await;
                let task = tokio::spawn(async move {
                    client
                        .exchange_with_socket_paths(&build_message(RecordType::A))
                        .await
                });
                tokio::time::timeout(Duration::from_secs(3), started)
                    .await
                    .unwrap()
                    .unwrap();
                if switched {
                    status.write().await.observed(&NetworkSnapshot {
                        path_candidates_truncated: 1,
                        ..Default::default()
                    });
                }
                release.send(()).unwrap();
                let result = tokio::time::timeout(Duration::from_secs(3), task)
                    .await
                    .unwrap()
                    .unwrap();
                if switched {
                    let err = result.expect_err(
                        "network switch must invalidate DNS response evidence",
                    );
                    assert!(err.to_string().contains("generation changed"), "{err}");
                } else {
                    let (response, paths) = result.unwrap();
                    assert!(!response.metadata.truncation);
                    assert_eq!(paths, vec![physical]);
                }
            }
        }
    }

    #[tokio::test]
    async fn s04bz_rejects_dns_socket_ids_from_old_epoch_without_network_switch() {
        for udp_fallback in [false, true] {
            let (client, _source, _status, started, release, _physical) =
                s04bz_setup(udp_fallback, 1).await;
            let task = tokio::spawn(async move {
                client
                    .exchange_with_socket_paths(&build_message(RecordType::A))
                    .await
            });
            if udp_fallback {
                // The truncated UDP reply already has a stale physical path.
                // Fail closed *before* starting the TCP fallback connection.
                assert!(
                    tokio::time::timeout(Duration::from_secs(3), started)
                        .await
                        .unwrap()
                        .is_err()
                );
                drop(release);
            } else {
                tokio::time::timeout(Duration::from_secs(3), started)
                    .await
                    .unwrap()
                    .unwrap();
                release.send(()).unwrap();
            }
            let err = tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .expect_err("socket path from the wrong epoch must not be accepted");
            assert!(err.to_string().contains("generation changed"), "{err}");
        }
    }

    #[tokio::test]
    async fn s04bz_network_observer_aba_replacement_invalidates_socket_proof() {
        let (client, source, status, started, release, _physical) =
            s04bz_setup(false, 0).await;
        let task = tokio::spawn(async move {
            client
                .exchange_with_socket_paths(&build_message(RecordType::A))
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), started)
            .await
            .unwrap()
            .unwrap();
        // Same generation, but a different attached runtime observer. The
        // old socket evidence must not be re-attributed to the new instance.
        let mut replacement = crate::app::network::NetworkStatus::default();
        replacement.set_automatic_supported_for_test(true);
        replacement.observed(&crate::app::network::NetworkSnapshot::default());
        assert_eq!(
            replacement.path_planning_snapshot().unwrap().0,
            status.write().await.path_planning_snapshot().unwrap().0
        );
        source.attach(Arc::new(RwLock::new(replacement))).await;
        release.send(()).unwrap();
        let err = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .expect_err("observer ABA replacement must invalidate proof");
        assert!(err.to_string().contains("generation changed"), "{err}");
    }

    #[tokio::test]
    async fn dns_response_reports_the_selected_network_path() {
        use crate::app::{
            flow::{AddressFamily, InterfaceId, InterfaceKind, NetworkPathId},
            network::{
                BindingStatus, DefaultRouteEvidence, NetworkSnapshot, NetworkStatus,
                PathCandidateObservation,
            },
        };

        let mut status = NetworkStatus::default();
        status.set_automatic_supported_for_test(true);
        let snapshot = NetworkSnapshot {
            path_candidates: vec![PathCandidateObservation {
                interface: InterfaceId {
                    name: "wifi0".to_owned(),
                    index: 4,
                },
                interface_kind: InterfaceKind::Wifi,
                family: AddressFamily::Ipv4,
                source_address: "192.0.2.10".parse().unwrap(),
                scope_id: None,
                gateway: Some("192.0.2.1".parse().unwrap()),
                default_route: DefaultRouteEvidence::PrimaryDefaultRoute,
                binding: BindingStatus::Verified,
                binding_error: None,
            }],
            ..Default::default()
        };
        status.observed(&snapshot);
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let reporter = status.traffic_reporter(tx);
        let source = NetworkPathSource::default();
        source.attach(Arc::new(RwLock::new(status))).await;
        source.attach_traffic_reporter(reporter).await;

        let mut client = client_with_ecs(None);
        client.network_path_source = Some(source);
        let selected_path = Arc::new(Mutex::new(DnsPathUse {
            path_id: Some(NetworkPathId {
                interface: InterfaceId {
                    name: "wifi0".to_owned(),
                    index: 4,
                },
                family: AddressFamily::Ipv4,
                source_address: Some("192.0.2.10".parse().unwrap()),
                network_generation: 1,
            }),
            endpoint: Some("1.1.1.1:53".parse().unwrap()),
            socket_paths: Vec::new(),
        }));
        client.inner.write().await.selected_path = Some(selected_path.clone());

        client
            .report_path_response(&Message::query(), &selected_path)
            .await;
        assert!(rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn refresh_upstream_address_uses_bootstrap_resolver() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .with(
                mockall::predicate::eq("example.org"),
                mockall::predicate::eq(false),
            )
            .once()
            .returning(|_, _| Ok(Some(net::IpAddr::from([203, 0, 113, 10]))));

        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(Arc::new(resolver));

        assert!(client.refresh_upstream_address().await.unwrap());
        assert_eq!(
            client.cfg.read().await.addr(),
            net::SocketAddr::from(([203, 0, 113, 10], 53))
        );
    }

    #[tokio::test]
    async fn network_reset_bootstrap_timeout_fails_before_transport_rebuild() {
        // A network-path reset must not dial the previous upstream address or
        // fall back to the system resolver when managed bootstrap times out.
        let mut bootstrap = MockClashResolver::new();
        bootstrap
            .expect_reset_transports()
            .once()
            .returning(|| Ok(0));
        bootstrap
            .expect_resolve()
            .with(
                mockall::predicate::eq("example.org"),
                mockall::predicate::eq(false),
            )
            .once()
            .returning(|_, _| Err(anyhow::anyhow!("managed bootstrap timeout")));
        let mut outbound = MockClashResolver::new();
        outbound
            .expect_reset_transports()
            .once()
            .returning(|| Ok(0));
        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(Arc::new(bootstrap));
        client.outbound_resolver = Some(Arc::new(outbound));
        let original_address = client.cfg.read().await.addr();

        client.reset_transport().await.unwrap();
        let error = match client.rebuild_with_retries().await {
            Ok(_) => panic!("network reset must fail closed on bootstrap timeout"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("managed bootstrap timeout"), "{error}");
        assert_eq!(client.cfg.read().await.addr(), original_address);
        assert!(client.inner.read().await.c.is_none());
        assert!(client.refresh_address_on_rebuild.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn reset_transport_aborts_background_and_marks_address_refresh() {
        let client = client_with_ecs(None);
        client.inner.write().await.bg_handle =
            Some(tokio::spawn(std::future::pending::<()>()));

        let reset = client.reset_transport().await.unwrap();

        assert_eq!(reset, 1);
        let inner = client.inner.read().await;
        assert!(inner.c.is_none());
        assert!(inner.bg_handle.is_none());
        assert!(client.refresh_address_on_rebuild.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn reset_transport_includes_bootstrap_resolver() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_reset_transports()
            .once()
            .returning(|| Ok(3));
        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(Arc::new(resolver));

        assert_eq!(client.reset_transport().await.unwrap(), 4);
        assert!(client.refresh_address_on_rebuild.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn reset_transport_resets_distinct_managed_outbound_resolver() {
        // After a network-path change, a distinct transport resolver must
        // release its old upstream sockets, not just the bootstrap resolver.
        let mut bootstrap = MockClashResolver::new();
        bootstrap
            .expect_reset_transports()
            .once()
            .returning(|| Ok(2));
        let mut outbound = MockClashResolver::new();
        outbound
            .expect_reset_transports()
            .once()
            .returning(|| Ok(4));
        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(Arc::new(bootstrap));
        client.outbound_resolver = Some(Arc::new(outbound));

        assert_eq!(client.reset_transport().await.unwrap(), 7);
        assert!(client.inner.read().await.c.is_none());
        assert!(client.refresh_address_on_rebuild.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn reset_transport_clears_distinct_outbound_even_if_bootstrap_reset_fails()
    {
        // A bootstrap reset error must not skip cleanup of a separate
        // managed transport resolver or reactivate the old DNS stream.
        let mut bootstrap = MockClashResolver::new();
        bootstrap
            .expect_reset_transports()
            .once()
            .returning(|| Err(anyhow::anyhow!("bootstrap reset unavailable")));
        let mut outbound = MockClashResolver::new();
        outbound
            .expect_reset_transports()
            .once()
            .returning(|| Ok(2));
        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(Arc::new(bootstrap));
        client.outbound_resolver = Some(Arc::new(outbound));
        client.inner.write().await.bg_handle =
            Some(tokio::spawn(std::future::pending::<()>()));

        let error = client.reset_transport().await.unwrap_err().to_string();
        assert!(error.contains("bootstrap reset unavailable"), "{error}");
        let inner = client.inner.read().await;
        assert!(inner.c.is_none());
        assert!(inner.bg_handle.is_none());
        assert!(client.refresh_address_on_rebuild.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn reset_transport_reports_both_managed_resolver_failures() {
        // Both managed reset attempts run even when the first fails; losing
        // the outbound error would hide a network-path cleanup failure.
        let mut bootstrap = MockClashResolver::new();
        bootstrap
            .expect_reset_transports()
            .once()
            .returning(|| Err(anyhow::anyhow!("bootstrap reset timeout")));
        let mut outbound = MockClashResolver::new();
        outbound
            .expect_reset_transports()
            .once()
            .returning(|| Err(anyhow::anyhow!("outbound transport reset error")));
        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(Arc::new(bootstrap));
        client.outbound_resolver = Some(Arc::new(outbound));

        let error = client.reset_transport().await.unwrap_err().to_string();
        assert!(error.contains("bootstrap reset timeout"), "{error}");
        assert!(error.contains("outbound transport reset error"), "{error}");
        assert!(client.inner.read().await.c.is_none());
        assert!(client.refresh_address_on_rebuild.load(Ordering::Acquire));
    }

    struct StalledBootstrapReset;

    #[async_trait]
    impl ClashResolver for StalledBootstrapReset {
        async fn resolve(
            &self,
            _host: &str,
            _enhanced: bool,
        ) -> anyhow::Result<Option<net::IpAddr>> {
            unreachable!("DNS lookup not needed in reset test")
        }

        async fn resolve_v4(
            &self,
            _host: &str,
            _enhanced: bool,
        ) -> anyhow::Result<Option<net::Ipv4Addr>> {
            unreachable!("IPv4 lookup not needed in reset test")
        }

        async fn resolve_v6(
            &self,
            _host: &str,
            _enhanced: bool,
        ) -> anyhow::Result<Option<net::Ipv6Addr>> {
            unreachable!("IPv6 lookup not needed in reset test")
        }

        async fn cached_for(&self, _ip: net::IpAddr) -> Option<String> {
            None
        }

        async fn exchange(&self, _message: &Message) -> anyhow::Result<Message> {
            unreachable!("DNS exchange not needed in reset test")
        }

        async fn reverse_lookup(&self, _ip: net::IpAddr) -> Option<String> {
            None
        }

        async fn is_fake_ip(&self, _ip: net::IpAddr) -> bool {
            false
        }

        async fn fake_ip_for_host(&self, _host: &str) -> Option<net::IpAddr> {
            None
        }

        fn fake_ip_enabled(&self) -> bool {
            false
        }

        fn ipv6(&self) -> bool {
            false
        }

        fn set_ipv6(&self, _enable: bool) {}

        async fn reset_transports(&self) -> anyhow::Result<u32> {
            std::future::pending().await
        }

        fn kind(&self) -> crate::app::dns::ResolverKind {
            crate::app::dns::ResolverKind::Clash
        }
    }

    #[tokio::test]
    async fn stalled_bootstrap_reset_cannot_prevent_outbound_reset_attempt() {
        // EnhancedResolver bounds each client's reset to five seconds. A
        // stalled bootstrap must not keep a *different* managed outbound
        // resolver from receiving its own reset before that deadline.
        let called = Arc::new(AtomicBool::new(false));
        let observed = called.clone();
        let mut outbound = MockClashResolver::new();
        outbound
            .expect_reset_transports()
            .times(0..=1)
            .returning(move || {
                observed.store(true, Ordering::SeqCst);
                Ok(1)
            });
        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(Arc::new(StalledBootstrapReset));
        client.outbound_resolver = Some(Arc::new(outbound));

        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                client.reset_transport(),
            )
            .await
            .is_err()
        );
        assert!(
            called.load(Ordering::SeqCst),
            "outbound resolver reset was skipped while bootstrap hung"
        );
        assert!(client.inner.read().await.c.is_none());
        assert!(client.refresh_address_on_rebuild.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn reset_transport_does_not_reset_shared_resolver_twice() {
        // The normal node-DNS configuration uses the same managed resolver
        // for bootstrap and transport, which must receive only one reset.
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_reset_transports()
            .once()
            .returning(|| Ok(3));
        let shared: Arc<dyn ClashResolver> = Arc::new(resolver);
        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(shared.clone());
        client.outbound_resolver = Some(shared);

        assert_eq!(client.reset_transport().await.unwrap(), 4);
    }

    #[tokio::test]
    async fn reset_transport_releases_own_state_when_bootstrap_reset_fails() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_reset_transports()
            .once()
            .returning(|| Err(anyhow::anyhow!("bootstrap reset failed")));
        let mut client = client_with_ecs(None);
        client.bootstrap_resolver = Some(Arc::new(resolver));
        client.inner.write().await.bg_handle =
            Some(tokio::spawn(std::future::pending::<()>()));
        assert!(client.reset_transport().await.is_err());
        assert!(client.inner.read().await.bg_handle.is_none());
        assert!(client.refresh_address_on_rebuild.load(Ordering::Acquire));
    }

    fn build_message(record_type: RecordType) -> Message {
        let mut msg = Message::new(
            0,
            hickory_proto::op::MessageType::Query,
            hickory_proto::op::OpCode::Query,
        );
        let mut query = op::Query::new();
        query.set_name(Name::from_ascii("example.org").expect("valid name"));
        query.set_query_type(record_type);
        msg.add_query(query);
        msg
    }

    #[test]
    fn apply_edns_client_subnet_adds_ipv4_option() {
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: None,
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::A);

        client.apply_edns_client_subnet(&mut msg);

        let edns = msg.edns.as_ref().expect("edns should exist");
        let option = edns
            .option(EdnsCode::Subnet)
            .expect("subnet option missing");
        match option {
            EdnsOption::Subnet(subnet) => {
                assert_eq!(subnet.addr(), net::IpAddr::from([1, 2, 3, 0]));
                assert_eq!(subnet.source_prefix(), 24);
                assert_eq!(subnet.scope_prefix(), 0);
            }
            _ => panic!("unexpected edns option"),
        }
    }

    #[test]
    fn apply_edns_client_subnet_prefers_ipv6_for_aaaa() {
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: Some("2001:db8::/48".parse().unwrap()),
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::AAAA);

        client.apply_edns_client_subnet(&mut msg);

        let edns = msg.edns.as_ref().expect("edns should exist");
        let option = edns
            .option(EdnsCode::Subnet)
            .expect("subnet option missing");
        match option {
            EdnsOption::Subnet(subnet) => {
                assert_eq!(
                    subnet.addr(),
                    net::IpAddr::from_str("2001:db8::").unwrap()
                );
                assert_eq!(subnet.source_prefix(), 48);
                assert_eq!(subnet.scope_prefix(), 0);
            }
            _ => panic!("unexpected edns option"),
        }
    }

    #[test]
    fn apply_edns_client_subnet_respects_existing_option() {
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: None,
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::A);

        let mut edns = hickory_proto::op::Edns::new();
        {
            let opts = edns.options_mut();
            opts.insert(EdnsOption::Subnet(ClientSubnet::new(
                net::IpAddr::from([9, 8, 7, 0]),
                24,
                24,
            )));
        }
        msg.set_edns(edns);

        client.apply_edns_client_subnet(&mut msg);

        let edns = msg.edns.as_ref().expect("edns should remain");
        let option = edns
            .option(EdnsCode::Subnet)
            .expect("subnet option missing");
        match option {
            EdnsOption::Subnet(subnet) => {
                assert_eq!(subnet.addr(), net::IpAddr::from([9, 8, 7, 0]));
                assert_eq!(subnet.source_prefix(), 24);
                assert_eq!(subnet.scope_prefix(), 0);
            }
            _ => panic!("unexpected edns option"),
        }
    }

    #[test]
    fn apply_edns_client_subnet_normalizes_existing_option_without_config() {
        let client = client_with_ecs(None);
        let mut msg = build_message(RecordType::A);

        let mut edns = hickory_proto::op::Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                net::IpAddr::from([9, 8, 7, 0]),
                24,
                24,
            )));
        msg.set_edns(edns);

        client.apply_edns_client_subnet(&mut msg);

        let option = msg
            .edns
            .as_ref()
            .and_then(|edns| edns.option(EdnsCode::Subnet))
            .expect("subnet option should remain");
        match option {
            EdnsOption::Subnet(subnet) => {
                assert_eq!(subnet.addr(), net::IpAddr::from([9, 8, 7, 0]));
                assert_eq!(subnet.source_prefix(), 24);
                assert_eq!(subnet.scope_prefix(), 0);
            }
            _ => panic!("unexpected edns option"),
        }
    }
}

impl FromStr for DNSNetMode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "UDP" => Ok(Self::Udp),
            "TCP" => Ok(Self::Tcp),
            "DoH" => Ok(Self::DoH),
            "DoT" => Ok(Self::DoT),
            "DHCP" => Ok(Self::Dhcp),
            _ => Err(Error::DNSError("unsupported protocol".into())),
        }
    }
}

#[derive(Clone)]
pub struct Opts {
    pub father: Option<Arc<dyn ClashResolver>>,
    pub outbound_resolver: Option<Arc<dyn ClashResolver>>,
    pub host: url::Host<String>,
    pub port: u16,
    pub net: DNSNetMode,
    pub iface: Option<OutboundInterface>,
    pub proxy: Arc<dyn OutboundHandler>,
    pub ecs: Option<EdnsClientSubnet>,
    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
    pub doh_path: Option<String>,
    pub fw_mark: Option<u32>,
    /// When set, upstream dials consult the rule engine. Only populated for
    /// `nameserver`, `fallback`, and `nameserver-policy` clients when
    /// `dns.respect-rules` is true; bootstrap clients (`default-nameserver`,
    /// `proxy-server-nameserver`) leave this `None`.
    pub rule_dispatch: Option<Arc<RuleDispatch>>,
    /// Shared live network status used for DIRECT DNS socket path selection.
    pub network_path_source: Option<NetworkPathSource>,
}

type FwMark = Option<u32>;

#[derive(Clone)]
enum DnsConfig {
    Udp(
        net::SocketAddr,
        Option<OutboundInterface>,
        Arc<dyn OutboundHandler>,
        FwMark,
    ),
    Tcp(
        net::SocketAddr,
        Option<OutboundInterface>,
        Arc<dyn OutboundHandler>,
        FwMark,
    ),
    Tls(
        net::SocketAddr,
        url::Host<String>,
        Option<OutboundInterface>,
        Arc<dyn OutboundHandler>,
        #[cfg(any(feature = "aws-lc-rs", feature = "ring"))] FwMark,
    ),
    Https(
        net::SocketAddr,
        url::Host<String>,
        Option<OutboundInterface>,
        Arc<dyn OutboundHandler>,
        #[cfg(any(feature = "aws-lc-rs", feature = "ring"))] String,
        #[cfg(any(feature = "aws-lc-rs", feature = "ring"))] FwMark,
    ),
}

impl DnsConfig {
    fn addr(&self) -> net::SocketAddr {
        match self {
            Self::Udp(addr, ..)
            | Self::Tcp(addr, ..)
            | Self::Tls(addr, ..)
            | Self::Https(addr, ..) => *addr,
        }
    }

    fn set_ip(&mut self, ip: IpAddr) {
        match self {
            Self::Udp(addr, ..)
            | Self::Tcp(addr, ..)
            | Self::Tls(addr, ..)
            | Self::Https(addr, ..) => addr.set_ip(ip),
        }
    }
}

impl Display for DnsConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self {
            DnsConfig::Udp(addr, iface, proxy, _) => {
                write!(f, "UDP: {}:{} ", addr.ip(), addr.port())?;
                if let Some(iface) = iface {
                    write!(f, "bind: {iface} ")?;
                }
                write!(f, "via proxy: {}", proxy.name())?;
                Ok(())
            }
            DnsConfig::Tcp(addr, iface, proxy, _) => {
                write!(f, "TCP: {}:{} ", addr.ip(), addr.port())?;
                if let Some(iface) = iface {
                    write!(f, "bind: {iface} ")?;
                }
                write!(f, "via proxy: {}", proxy.name())?;
                Ok(())
            }
            DnsConfig::Tls(addr, host, iface, proxy, ..) => {
                write!(f, "TLS: {}:{} ", addr.ip(), addr.port())?;
                if let Some(iface) = iface {
                    write!(f, "bind: {iface} ")?;
                }
                write!(f, "host: {host}")?;
                write!(f, "via proxy: {}", proxy.name())
            }
            DnsConfig::Https(addr, host, iface, proxy, ..) => {
                write!(f, "HTTPS: {}:{} ", addr.ip(), addr.port())?;
                if let Some(iface) = iface {
                    write!(f, "bind: {iface} ")?;
                }
                write!(f, "host: {host}")?;
                write!(f, "via proxy: {}", proxy.name())
            }
        }
    }
}

struct Inner {
    c: Option<client::Client<DnsRuntimeProvider>>,
    bg_handle: Option<JoinHandle<()>>,
    selected_path: Option<SharedDnsPathUse>,
}

/// DnsClient
pub struct DnsClient {
    inner: Arc<RwLock<Inner>>,

    cfg: RwLock<DnsConfig>,
    proxy: Arc<dyn OutboundHandler>,
    bootstrap_resolver: Option<Arc<dyn ClashResolver>>,
    outbound_resolver: Option<Arc<dyn ClashResolver>>,
    refresh_address_on_rebuild: AtomicBool,

    // debug purpose
    host: url::Host<String>,
    port: u16,
    net: DNSNetMode,
    iface: Option<OutboundInterface>,
    ecs: Option<EdnsClientSubnet>,
    rule_dispatch: Option<Arc<RuleDispatch>>,
    network_path_source: Option<NetworkPathSource>,
    #[cfg(test)]
    tls_root_store: Option<Arc<rustls::RootCertStore>>,
}

impl DnsClient {
    async fn build_stream(
        &self,
    ) -> Result<
        (
            client::Client<DnsRuntimeProvider>,
            JoinHandle<()>,
            SharedDnsPathUse,
        ),
        Error,
    > {
        let cfg = self.cfg.read().await.clone();
        #[cfg(feature = "tun")]
        let cfg = {
            let mut cfg = cfg;
            let iface = match &mut cfg {
                DnsConfig::Udp(_, iface, ..)
                | DnsConfig::Tcp(_, iface, ..)
                | DnsConfig::Tls(_, _, iface, ..)
                | DnsConfig::Https(_, _, iface, ..) => iface,
            };
            if let Some(saved) = iface {
                *iface = crate::app::net::resolve_outbound_interface(Some(
                    &crate::app::net::Interface::Name(saved.name.clone()),
                ))
                .await?;
            }
            cfg
        };
        let selected_path = Arc::new(Mutex::new(DnsPathUse::default()));
        let (client, background) = dns_stream_builder(
            &cfg,
            self.outbound_resolver.clone(),
            self.rule_dispatch.as_ref().map(|_| self.host.clone()),
            self.rule_dispatch.clone(),
            self.network_path_source.clone(),
            #[cfg(test)]
            self.tls_root_store.clone(),
            selected_path.clone(),
        )
        .await?;
        Ok((client, background, selected_path))
    }

    async fn report_path_response(
        &self,
        response: &Message,
        selected_path: &SharedDnsPathUse,
    ) {
        let DnsPathUse {
            path_id, endpoint, ..
        } = selected_path.lock().await.clone();
        let Some(path_id) = path_id else {
            return;
        };
        let Some(destination) = endpoint else {
            return;
        };
        let Some(source) = self.network_path_source.as_ref() else {
            return;
        };
        let Some(reporter) = source.traffic_reporter().await else {
            return;
        };
        let bytes = response.to_vec().map_or(1, |message| message.len());
        reporter
            .capture_scoped(
                crate::app::runtime_state::TrafficKind::Dns,
                Some(path_id),
                Some(destination.into()),
            )
            .received(bytes);
    }

    async fn refresh_upstream_address(&self) -> anyhow::Result<bool> {
        let url::Host::Domain(domain) = &self.host else {
            return Ok(false);
        };
        let Some(resolver) = &self.bootstrap_resolver else {
            return Ok(false);
        };
        let Some(ip) = resolver.resolve(domain, false).await? else {
            return Err(Error::DNSError(format!(
                "unable to refresh DNS upstream address for {domain}"
            ))
            .into());
        };

        let mut cfg = self.cfg.write().await;
        let old_addr = cfg.addr();
        if old_addr.ip() == ip {
            debug!(
                upstream = %self.id(),
                address = %old_addr,
                "DNS upstream address refresh returned the current address"
            );
            return Ok(false);
        }

        cfg.set_ip(ip);
        info!(
            upstream = %self.id(),
            old_address = %old_addr,
            new_address = %cfg.addr(),
            "refreshed DNS upstream address after connection failures"
        );
        Ok(true)
    }

    async fn rebuild_current_address(
        &self,
        address_refreshed: bool,
    ) -> Result<
        (
            client::Client<DnsRuntimeProvider>,
            JoinHandle<()>,
            SharedDnsPathUse,
        ),
        Error,
    > {
        const MAX_RETRIES: u32 = 3;
        const RETRY_DELAY: Duration = Duration::from_millis(200);

        for attempt in 0..=MAX_RETRIES {
            match self.build_stream().await {
                Ok(result) => {
                    if attempt > 0 {
                        info!(
                            upstream = %self.id(),
                            address_refreshed,
                            attempt = attempt + 1,
                            max_attempts = MAX_RETRIES + 1,
                            "dns client rebuild succeeded"
                        );
                    }
                    return Ok(result);
                }
                Err(err) if attempt < MAX_RETRIES => {
                    warn!(
                        upstream = %self.id(),
                        address_refreshed,
                        attempt = attempt + 1,
                        max_attempts = MAX_RETRIES + 1,
                        retry_delay_ms = RETRY_DELAY.as_millis(),
                        error = %err,
                        "dns client rebuild failed, retrying"
                    );
                    tokio::time::sleep(RETRY_DELAY).await;
                }
                Err(err) => return Err(err),
            }
        }

        unreachable!()
    }

    /// Rebuild the DNS stream with retries, waiting between attempts.
    /// Network transitions can briefly make outbound sockets unavailable; a
    /// short retry loop avoids permanently failing the resolver on a transient
    /// rebuild error.
    async fn rebuild_with_retries(
        &self,
    ) -> anyhow::Result<(
        client::Client<DnsRuntimeProvider>,
        JoinHandle<()>,
        SharedDnsPathUse,
    )> {
        if self
            .refresh_address_on_rebuild
            .swap(false, Ordering::AcqRel)
            && let Err(error) = self.refresh_upstream_address().await
        {
            self.refresh_address_on_rebuild
                .store(true, Ordering::Release);
            return Err(error);
        }

        let err = match self.rebuild_current_address(false).await {
            Ok(result) => return Ok(result),
            Err(err) => err,
        };
        warn!(
            upstream = %self.id(),
            error = %err,
            "dns client rebuild attempts exhausted, refreshing upstream address"
        );
        if !self.refresh_upstream_address().await? {
            return Err(err.into());
        }

        self.rebuild_current_address(true).await.map_err(Into::into)
    }

    pub async fn new_client(opts: Opts) -> anyhow::Result<ThreadSafeDNSClient> {
        Self::new_client_inner(
            opts,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn new_client_with_tls_root_store(
        opts: Opts,
        tls_root_store: Arc<rustls::RootCertStore>,
    ) -> anyhow::Result<ThreadSafeDNSClient> {
        Self::new_client_inner(opts, Some(tls_root_store)).await
    }

    async fn new_client_inner(
        opts: Opts,
        #[cfg(test)] tls_root_store: Option<Arc<rustls::RootCertStore>>,
    ) -> anyhow::Result<ThreadSafeDNSClient> {
        // TODO: use proxy to connect?

        if matches!(opts.net, DNSNetMode::Dhcp) {
            let host = opts.host.to_string();
            return Ok(Arc::new(
                DhcpClient::new(
                    &host,
                    opts.fw_mark,
                    opts.network_path_source.clone(),
                )
                .await?,
            ));
        }

        let mut ip: Option<IpAddr> = None;
        let need_resolve = match &opts.host {
            url::Host::Domain(v) => Some(v),
            url::Host::Ipv4(v) => {
                ip = Some(net::IpAddr::V4(*v));
                None
            }
            url::Host::Ipv6(v) => {
                ip = Some(net::IpAddr::V6(*v));
                None
            }
        };

        let resolved_ip = match need_resolve {
            Some(domain) => match opts.father.as_ref() {
                Some(father) => match father.resolve(domain, false).await? {
                    Some(ip) => Some(ip),
                    _ => {
                        return Err(Error::InvalidConfig(format!(
                            "can't resolve default DNS: {}",
                            domain
                        ))
                        .into());
                    }
                },
                _ => {
                    return Err(Error::DNSError(format!(
                        "unable to resolve DNS hostname {} without a default \
                         resolver",
                        domain
                    ))
                    .into());
                }
            },
            None => None,
        };
        let ip = ip.or(resolved_ip).ok_or_else(|| {
            anyhow!(
                "invalid DNS host: {}, unable to parse as IP and no default \
                 resolver",
                opts.host
            )
        })?;
        match opts.net {
            DNSNetMode::Udp => {
                let cfg = DnsConfig::Udp(
                    net::SocketAddr::new(ip, opts.port),
                    opts.iface.clone(),
                    opts.proxy.clone(),
                    opts.fw_mark,
                );
                Ok(Arc::new(Self {
                    inner: Arc::new(RwLock::new(Inner {
                        c: None,
                        bg_handle: None,
                        selected_path: None,
                    })),
                    cfg: RwLock::new(cfg),
                    proxy: opts.proxy,
                    bootstrap_resolver: opts.father,
                    outbound_resolver: opts.outbound_resolver,
                    refresh_address_on_rebuild: AtomicBool::new(false),
                    host: opts.host,
                    port: opts.port,
                    net: opts.net,
                    iface: opts.iface,
                    ecs: opts.ecs.clone(),
                    rule_dispatch: opts.rule_dispatch.clone(),
                    network_path_source: opts.network_path_source.clone(),
                    #[cfg(test)]
                    tls_root_store: tls_root_store.clone(),
                }))
            }
            DNSNetMode::Tcp => {
                let cfg = DnsConfig::Tcp(
                    net::SocketAddr::new(ip, opts.port),
                    opts.iface.clone(),
                    opts.proxy.clone(),
                    opts.fw_mark,
                );
                Ok(Arc::new(Self {
                    inner: Arc::new(RwLock::new(Inner {
                        c: None,
                        bg_handle: None,
                        selected_path: None,
                    })),

                    cfg: RwLock::new(cfg),
                    proxy: opts.proxy,
                    bootstrap_resolver: opts.father,
                    outbound_resolver: opts.outbound_resolver,
                    refresh_address_on_rebuild: AtomicBool::new(false),
                    host: opts.host,
                    port: opts.port,
                    net: opts.net,
                    iface: opts.iface,
                    ecs: opts.ecs.clone(),
                    rule_dispatch: opts.rule_dispatch.clone(),
                    network_path_source: opts.network_path_source.clone(),
                    #[cfg(test)]
                    tls_root_store: tls_root_store.clone(),
                }))
            }
            DNSNetMode::DoT => {
                let cfg = DnsConfig::Tls(
                    net::SocketAddr::new(ip, opts.port),
                    opts.host.clone(),
                    opts.iface.clone(),
                    opts.proxy.clone(),
                    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
                    opts.fw_mark,
                );
                Ok(Arc::new(Self {
                    inner: Arc::new(RwLock::new(Inner {
                        c: None,
                        bg_handle: None,
                        selected_path: None,
                    })),
                    cfg: RwLock::new(cfg),
                    proxy: opts.proxy,
                    bootstrap_resolver: opts.father,
                    outbound_resolver: opts.outbound_resolver,
                    refresh_address_on_rebuild: AtomicBool::new(false),
                    host: opts.host,
                    port: opts.port,
                    net: opts.net,
                    iface: opts.iface,
                    ecs: opts.ecs.clone(),
                    rule_dispatch: opts.rule_dispatch.clone(),
                    network_path_source: opts.network_path_source.clone(),
                    #[cfg(test)]
                    tls_root_store: tls_root_store.clone(),
                }))
            }
            DNSNetMode::DoH => {
                let cfg = DnsConfig::Https(
                    net::SocketAddr::new(ip, opts.port),
                    opts.host.clone(),
                    opts.iface.clone(),
                    opts.proxy.clone(),
                    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
                    opts.doh_path.unwrap_or_else(|| "/dns-query".to_owned()),
                    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
                    opts.fw_mark,
                );
                Ok(Arc::new(Self {
                    inner: Arc::new(RwLock::new(Inner {
                        c: None,
                        bg_handle: None,
                        selected_path: None,
                    })),

                    cfg: RwLock::new(cfg),
                    proxy: opts.proxy,
                    bootstrap_resolver: opts.father,
                    outbound_resolver: opts.outbound_resolver,
                    refresh_address_on_rebuild: AtomicBool::new(false),
                    host: opts.host,
                    port: opts.port,
                    net: opts.net,
                    iface: opts.iface,
                    ecs: opts.ecs.clone(),
                    rule_dispatch: opts.rule_dispatch.clone(),
                    network_path_source: opts.network_path_source.clone(),
                    #[cfg(test)]
                    tls_root_store: tls_root_store.clone(),
                }))
            }
            DNSNetMode::Dhcp => unreachable!("."),
        }
    }

    fn apply_edns_client_subnet(&self, message: &mut Message) {
        if let Some(EdnsOption::Subnet(existing)) = message
            .edns
            .as_ref()
            .and_then(|edns| edns.option(EdnsCode::Subnet))
        {
            let corrected =
                ClientSubnet::new(existing.addr(), existing.source_prefix(), 0);
            if let Some(edns) = message.edns.as_mut() {
                edns.options_mut().remove(EdnsCode::Subnet);
                edns.options_mut().insert(EdnsOption::Subnet(corrected));
            }
            return;
        }

        let Some(ecs) = &self.ecs else {
            return;
        };

        if ecs.ipv4.is_none() && ecs.ipv6.is_none() {
            return;
        }

        let prefer_ipv6 = matches!(
            message.queries.first().map(|q| q.query_type()),
            Some(RecordType::AAAA)
        );

        let candidate = if prefer_ipv6 {
            ecs.ipv6
                .map(|ipv6| (net::IpAddr::from(ipv6.network()), ipv6.prefix_len()))
                .or_else(|| {
                    ecs.ipv4.map(|ipv4| {
                        (net::IpAddr::from(ipv4.network()), ipv4.prefix_len())
                    })
                })
        } else {
            ecs.ipv4
                .map(|ipv4| (net::IpAddr::from(ipv4.network()), ipv4.prefix_len()))
                .or_else(|| {
                    ecs.ipv6.map(|ipv6| {
                        (net::IpAddr::from(ipv6.network()), ipv6.prefix_len())
                    })
                })
        };

        let Some((addr, prefix)) = candidate else {
            return;
        };

        let edns = message
            .edns
            .get_or_insert_with(hickory_proto::op::Edns::new);

        let options = edns.options_mut();
        options.remove(EdnsCode::Subnet);
        options.insert(EdnsOption::Subnet(ClientSubnet::new(addr, prefix, 0)));
    }
}

impl Debug for DnsClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsClient")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("net", &self.net)
            .field("iface", &self.iface)
            .field("proxy", &self.proxy.name())
            .finish()
    }
}

#[async_trait]
impl Client for DnsClient {
    #[cfg(feature = "mcp")]
    fn privacy_profile(&self) -> super::health::PrivacyProfile {
        // SharedOutboundHandler::proto() is a placeholder, even for named proxies.
        // A missing named proxy can fall back to direct at dial time.
        let route = if self.rule_dispatch.is_some() {
            "rules"
        } else if self.proxy.name() == crate::config::internal::proxy::PROXY_DIRECT {
            "direct"
        } else {
            "named_outbound"
        };
        let transport = match self.net {
            DNSNetMode::Udp => "udp",
            DNSNetMode::Tcp => "tcp",
            DNSNetMode::DoH => "doh",
            DNSNetMode::DoT => "dot",
            DNSNetMode::Dhcp => "dhcp",
        };
        super::health::PrivacyProfile {
            transport: Some(transport),
            route: Some(route),
            ecs: self
                .ecs
                .as_ref()
                .is_some_and(|e| e.ipv4.is_some() || e.ipv6.is_some()),
        }
    }

    fn id(&self) -> String {
        format!("{}#{}:{}", self.net, self.host, self.port)
    }

    async fn reset_transport(&self) -> anyhow::Result<u32> {
        self.refresh_address_on_rebuild
            .store(true, Ordering::Release);

        let mut inner = self.inner.write().await;
        inner.c.take();
        inner.selected_path.take();
        if let Some(background) = inner.bg_handle.take() {
            background.abort();
        }
        drop(inner);
        // Bootstrap and outbound DNS can use different managed resolvers.
        // Clear both after a path change so a rebuilt transport never relies
        // on an outbound resolver that still holds sockets from the old path.
        // The normal node-DNS setup shares one resolver: reset it only once.
        // Reset independent managed resolvers concurrently. The outer DNS
        // reset has a bounded deadline; awaiting a stalled bootstrap first
        // must not prevent the outbound resolver from being cleared at all.
        let (bootstrap_reset, outbound_reset) = tokio::join!(
            async {
                if let Some(resolver) = &self.bootstrap_resolver {
                    Some(resolver.reset_transports().await)
                } else {
                    None
                }
            },
            async {
                if let Some(resolver) = &self.outbound_resolver
                    && self
                        .bootstrap_resolver
                        .as_ref()
                        .is_none_or(|bootstrap| !Arc::ptr_eq(bootstrap, resolver))
                {
                    Some(resolver.reset_transports().await)
                } else {
                    None
                }
            },
        );
        let mut reset = 1_u32;
        let mut errors = Vec::new();
        if let Some(result) = bootstrap_reset {
            match result {
                Ok(count) => reset = reset.saturating_add(count),
                Err(error) => {
                    errors.push(format!("bootstrap resolver reset: {error}"))
                }
            }
        }
        if let Some(result) = outbound_reset {
            match result {
                Ok(count) => reset = reset.saturating_add(count),
                Err(error) => {
                    errors.push(format!("outbound resolver reset: {error}"))
                }
            }
        }
        if !errors.is_empty() {
            return Err(anyhow!(errors.join("; ")));
        }
        Ok(reset)
    }

    #[instrument(skip(msg), level = "trace")]
    async fn exchange(&self, msg: &Message) -> anyhow::Result<Message> {
        Ok(self
            .exchange_with_observed_socket_paths(msg, false)
            .await?
            .0)
    }

    #[cfg(feature = "mcp")]
    async fn exchange_observed(
        &self,
        msg: &Message,
    ) -> anyhow::Result<(Message, Vec<crate::app::flow::NetworkPathId>)> {
        self.exchange_with_observed_socket_paths(msg, false).await
    }

    async fn exchange_with_socket_paths(
        &self,
        msg: &Message,
    ) -> anyhow::Result<(Message, Vec<crate::app::flow::NetworkPathId>)> {
        self.exchange_with_observed_socket_paths(msg, true).await
    }
}

impl DnsClient {
    /// Strict-only: lock in both the attached observer identity and its
    /// network epoch *before* opening a DNS connection. Each reported socket
    /// identity must match this epoch, even across UDP-to-TCP fallback.
    /// Non-strict legacy exchange intentionally does not impose this rule.
    async fn strict_query_epoch(
        &self,
        require_socket_path: bool,
    ) -> anyhow::Result<Option<(u64, crate::proxy::utils::SharedNetworkStatus)>>
    {
        if !require_socket_path {
            return Ok(None);
        }
        let Some(source) = self.network_path_source.as_ref() else {
            // Strict manager-leased transports independently verify before
            // and after I/O when the wire client has no local path source.
            return Ok(None);
        };
        let (generation, _, _, status, _) =
            source.snapshot().await.ok_or_else(|| {
                anyhow!("strict DNS network observer unavailable before query")
            })?;
        Ok(Some((generation, status)))
    }

    async fn response_socket_paths(
        &self,
        selected_path: &SharedDnsPathUse,
        epoch: &Option<(u64, crate::proxy::utils::SharedNetworkStatus)>,
    ) -> anyhow::Result<Vec<crate::app::flow::NetworkPathId>> {
        let observed = selected_path.lock().await.clone();
        if let Some((planned_generation, planned_status)) = epoch {
            let (current_generation, _, _, current_status, _) = self
                .network_path_source
                .as_ref()
                .expect("strict query epoch requires path source")
                .snapshot()
                .await
                .ok_or_else(|| {
                    anyhow!("strict DNS network observer unavailable after response")
                })?;
            if current_generation != *planned_generation
                || !Arc::ptr_eq(&current_status, planned_status)
                || observed
                    .path_id
                    .as_ref()
                    .is_some_and(|id| id.network_generation != *planned_generation)
                || observed
                    .socket_paths
                    .iter()
                    .any(|id| id.network_generation != *planned_generation)
            {
                anyhow::bail!(
                    "strict DNS socket path generation changed during query"
                );
            }
        }
        Ok(observed.socket_paths)
    }

    /// The selected-path holder is unique per freshly constructed strict DNS
    /// client. On UDP truncation use the *fallback TCP* connection's evidence.
    /// Normal shared clients still use exchange() without epoch enforcement.
    async fn exchange_with_observed_socket_paths(
        &self,
        msg: &Message,
        require_socket_path: bool,
    ) -> anyhow::Result<(Message, Vec<crate::app::flow::NetworkPathId>)> {
        let epoch = self.strict_query_epoch(require_socket_path).await?;
        let need_initialize = {
            let inner = self.inner.read().await;
            inner.c.is_none()
                || inner.bg_handle.as_ref().is_none_or(|bg| bg.is_finished())
        };
        if need_initialize {
            let mut inner = self.inner.write().await;

            match &inner.bg_handle {
                Some(bg) => {
                    if bg.is_finished() {
                        warn!(
                            "dns client background task is finished, likely \
                             connection closed, restarting a new one"
                        );
                        let (client, bg, selected_path) =
                            self.rebuild_with_retries().await?;
                        inner.c.replace(client);
                        inner.bg_handle.replace(bg);
                        inner.selected_path.replace(selected_path);
                    } else {
                        trace!(
                            "dns client background task is still running, reusing \
                             existing connection"
                        );
                    }
                }
                _ => {
                    // initializing client
                    info!("initializing dns client: {}", self.cfg.read().await);
                    let (client, bg, selected_path) =
                        self.rebuild_with_retries().await?;
                    inner.c.replace(client);
                    inner.bg_handle.replace(bg);
                    inner.selected_path.replace(selected_path);
                }
            }
        }

        let mut outbound = msg.clone();
        self.apply_edns_client_subnet(&mut outbound);

        if outbound.metadata.id == 0 {
            outbound.metadata.id = rand::random::<u16>();
        }

        let (client, selected_path) = {
            let inner = self.inner.read().await;
            let client = inner.c.as_ref().ok_or_else(|| {
                Error::DNSError(
                    "DNS transport reset during query initialization; retry query"
                        .to_owned(),
                )
            })?;
            let selected_path = inner.selected_path.as_ref().ok_or_else(|| {
                Error::DNSError(
                    "DNS path state reset during query initialization; retry query"
                        .to_owned(),
                )
            })?;
            (client.clone(), selected_path.clone())
        };
        let response = client
            .send(DnsRequest::new(
                outbound.clone(),
                DnsRequestOptions::default(),
            ))
            .first_answer()
            .await
            .map_err(|x| Error::DNSError(x.to_string()))
            .map(|x: op::DnsResponse| x.into_message())?;

        if !response.metadata.truncation {
            let socket_paths =
                self.response_socket_paths(&selected_path, &epoch).await?;
            self.report_path_response(&response, &selected_path).await;
            return Ok((response, socket_paths));
        }

        // Do not count a stale truncated UDP reply as healthy or initiate
        // TCP fallback after its observed network generation has changed.
        let socket_paths =
            self.response_socket_paths(&selected_path, &epoch).await?;
        self.report_path_response(&response, &selected_path).await;

        let cfg = self.cfg.read().await.clone();
        let DnsConfig::Udp(addr, iface, proxy, fw_mark) = cfg else {
            return Ok((response, socket_paths));
        };
        warn!(
            upstream = %self.id(),
            "UDP DNS response was truncated; retrying over TCP"
        );

        let tcp_cfg = DnsConfig::Tcp(addr, iface, proxy, fw_mark);
        let tcp_selected_path = Arc::new(Mutex::new(DnsPathUse::default()));
        let (tcp_client, tcp_background) = dns_stream_builder(
            &tcp_cfg,
            self.outbound_resolver.clone(),
            self.rule_dispatch.as_ref().map(|_| self.host.clone()),
            self.rule_dispatch.clone(),
            self.network_path_source.clone(),
            #[cfg(test)]
            self.tls_root_store.clone(),
            tcp_selected_path.clone(),
        )
        .await
        .map_err(|error| Error::DNSError(error.to_string()))?;
        let tcp_result = tcp_client
            .send(DnsRequest::new(outbound, DnsRequestOptions::default()))
            .first_answer()
            .await;
        tcp_background.abort();
        let tcp_response: op::DnsResponse =
            tcp_result.map_err(|error| Error::DNSError(error.to_string()))?;
        let tcp_response = tcp_response.into_message();
        let socket_paths = self
            .response_socket_paths(&tcp_selected_path, &epoch)
            .await?;
        self.report_path_response(&tcp_response, &tcp_selected_path)
            .await;
        if tcp_response.metadata.truncation {
            return Err(anyhow!(
                "DNS upstream returned a truncated response over TCP"
            ));
        }
        Ok((tcp_response, socket_paths))
    }
}

async fn dns_stream_builder(
    cfg: &DnsConfig,
    outbound_resolver: Option<Arc<dyn ClashResolver>>,
    route_host: Option<url::Host<String>>,
    rule_dispatch: Option<Arc<RuleDispatch>>,
    network_path_source: Option<NetworkPathSource>,
    #[cfg(test)] _tls_root_store: Option<Arc<rustls::RootCertStore>>,
    selected_path: SharedDnsPathUse,
) -> Result<(client::Client<DnsRuntimeProvider>, JoinHandle<()>), Error> {
    let dns_resolver: Arc<dyn ClashResolver> = match outbound_resolver {
        Some(resolver) => resolver,
        None => Arc::new(dns::SystemResolver::new(false)?),
    };
    match cfg {
        DnsConfig::Udp(addr, iface, proxy, fw_mark) => {
            let stream = UdpClientStream::builder(
                *addr,
                DnsRuntimeProvider::new(
                    proxy.clone(),
                    dns_resolver,
                    iface.clone(),
                    *fw_mark,
                    rule_dispatch.clone(),
                    network_path_source.clone(),
                    selected_path.clone(),
                )
                .with_upstream_host(route_host.clone()),
            )
            .with_timeout(Some(Duration::from_secs(5)))
            .build();

            let (x, y) = client::Client::<DnsRuntimeProvider>::from_sender(stream);
            Ok((x, tokio::spawn(y)))
        }
        DnsConfig::Tcp(addr, iface, proxy, fw_mark) => {
            let (stream_future, sender) = TcpClientStream::new(
                *addr,
                None,
                Some(Duration::from_secs(5)),
                DnsRuntimeProvider::new(
                    proxy.clone(),
                    dns_resolver,
                    iface.clone(),
                    *fw_mark,
                    rule_dispatch.clone(),
                    network_path_source.clone(),
                    selected_path.clone(),
                )
                .with_upstream_host(route_host.clone()),
            );

            let stream = stream_future
                .await
                .map_err(|x| Error::DNSError(x.to_string()))?;
            let (x, y) = client::Client::<DnsRuntimeProvider>::new(stream, sender);
            Ok((x, tokio::spawn(y)))
        }
        #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
        DnsConfig::Tls(addr, host, iface, proxy, fw_mark) => {
            #[cfg(test)]
            let tls_root_store =
                _tls_root_store.unwrap_or_else(|| GLOBAL_ROOT_STORE.clone());
            #[cfg(not(test))]
            let tls_root_store = GLOBAL_ROOT_STORE.clone();
            let mut tls_config = ClientConfig::builder()
                .with_root_certificates(tls_root_store)
                .with_no_client_auth();
            tls_config.alpn_protocols = vec!["dot".into(), "h2".into()];

            let addr = *addr;
            let host = host.clone();
            let iface = iface.clone();
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|e| Error::DNSError(e.to_string()))?;
            let (stream_future, sender) = tls_client_connect(
                addr,
                server_name,
                Arc::new(tls_config),
                DnsRuntimeProvider::new(
                    proxy.clone(),
                    dns_resolver,
                    iface.clone(),
                    *fw_mark,
                    rule_dispatch.clone(),
                    network_path_source.clone(),
                    selected_path.clone(),
                )
                .with_upstream_host(route_host.clone()),
            );

            let stream = stream_future
                .await
                .map_err(|x| Error::DNSError(x.to_string()))?;
            let (x, y) = client::Client::<DnsRuntimeProvider>::with_timeout(
                stream,
                sender,
                Duration::from_secs(5),
            );
            Ok((x, tokio::spawn(y)))
        }
        #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
        DnsConfig::Https(addr, host, iface, proxy, path, fw_mark) => {
            #[cfg(test)]
            let tls_root_store =
                _tls_root_store.unwrap_or_else(|| GLOBAL_ROOT_STORE.clone());
            #[cfg(not(test))]
            let tls_root_store = GLOBAL_ROOT_STORE.clone();
            let mut tls_config = ClientConfig::builder()
                .with_root_certificates(tls_root_store)
                .with_no_client_auth();
            tls_config.alpn_protocols = vec!["h2".into()];

            let host_ip = match host {
                url::Host::Ipv4(ip) => Some(IpAddr::V4(*ip)),
                url::Host::Ipv6(ip) => Some(IpAddr::V6(*ip)),
                _ => None,
            };
            if host_ip == Some(addr.ip()) {
                tls_config.dangerous().set_certificate_verifier(Arc::new(
                    tls::NoHostnameTlsVerifier::new(),
                ));
            }
            let stream = HttpsClientStream::builder(
                Arc::new(tls_config),
                DnsRuntimeProvider::new(
                    proxy.clone(),
                    dns_resolver,
                    iface.clone(),
                    *fw_mark,
                    rule_dispatch.clone(),
                    network_path_source.clone(),
                    selected_path.clone(),
                )
                .with_upstream_host(route_host.clone()),
            )
            .build(*addr, host.to_string().into(), path.clone().into())
            .await
            .map_err(|x| Error::DNSError(x.to_string()))?;

            let (x, y) = client::Client::<DnsRuntimeProvider>::from_sender(stream);
            Ok((x, tokio::spawn(y)))
        }
        #[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
        DnsConfig::Tls(..) | DnsConfig::Https(..) => Err(Error::InvalidConfig(
            "encrypted DNS requires the `aws-lc-rs` or `ring` feature".to_owned(),
        )),
    }
}

#[cfg(test)]
mod dns_comparisons {
    use super::*;
    use crate::{
        Session,
        app::{
            dispatcher::{BoxedChainedDatagram, BoxedChainedStream},
            dns::MockClashResolver,
            outbound::manager::OutboundManager,
            profile::ThreadSafeCacheFile,
            router::Router,
        },
        proxy::{AnyOutboundHandler, DialWithConnector, OutboundType},
    };
    use std::{collections::HashMap, io};
    type Observed = (&'static str, Option<String>, Option<IpAddr>, Option<IpAddr>);
    #[derive(Debug)]
    struct Recorder(&'static str, tokio::sync::mpsc::UnboundedSender<Observed>);
    impl Recorder {
        fn stop(&self, s: &Session) -> io::Error {
            self.1
                .send((
                    self.0,
                    s.iface.as_ref().map(|i| i.name.clone()),
                    s.destination.ip(),
                    s.resolved_ip,
                ))
                .unwrap();
            io::Error::other("recorded locally")
        }
    }
    #[async_trait]
    impl DialWithConnector for Recorder {}
    #[async_trait]
    impl OutboundHandler for Recorder {
        fn name(&self) -> &str {
            self.0
        }
        fn proto(&self) -> OutboundType {
            OutboundType::Socks5
        }
        async fn connect_stream(
            &self,
            s: &Session,
            _: Arc<dyn ClashResolver>,
        ) -> io::Result<BoxedChainedStream> {
            Err(self.stop(s))
        }
        async fn connect_datagram(
            &self,
            s: &Session,
            _: Arc<dyn ClashResolver>,
        ) -> io::Result<BoxedChainedDatagram> {
            Err(self.stop(s))
        }
    }

    async fn dial(net: DNSNetMode, rules: &[&str]) -> Observed {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().to_string_lossy().to_string();
        let cache = ThreadSafeCacheFile::new(
            tmp.path().join("cache.db").to_str().unwrap(),
            false,
        );
        let mut bootstrap = MockClashResolver::new();
        bootstrap
            .expect_resolve()
            .with(
                mockall::predicate::eq("dns.example.test"),
                mockall::predicate::eq(false),
            )
            .returning(|_, _| Ok(Some("192.0.2.53".parse().unwrap())));
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(false);
        resolver.expect_resolve().never();
        let resolver = Arc::new(resolver);
        let router = Arc::new(
            Router::new(
                rules.iter().map(|s| s.parse().unwrap()).collect(),
                HashMap::new(),
                resolver.clone(),
                None,
                None,
                None,
                cwd.clone(),
            )
            .await
            .unwrap(),
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let handlers: Vec<AnyOutboundHandler> = ["HIT", "MISS"]
            .into_iter()
            .map(|k| Arc::new(Recorder(k, tx.clone())) as AnyOutboundHandler)
            .collect();
        let m = Arc::new(
            OutboundManager::new(
                handlers,
                vec![],
                HashMap::new(),
                vec![],
                resolver.clone(),
                cache,
                cwd,
                None,
                Arc::new(RwLock::new(HashMap::new())),
            )
            .await
            .unwrap(),
        );
        let d = RuleDispatch::new();
        d.router.set(Arc::downgrade(&router)).unwrap();
        d.outbound_manager.set(Arc::downgrade(&m)).unwrap();
        let client = DnsClient::new_client(Opts {
            father: Some(Arc::new(bootstrap)),
            outbound_resolver: Some(resolver),
            host: url::Host::Domain("dns.example.test".into()),
            port: 53,
            net: net.clone(),
            iface: None,
            proxy: Arc::new(Recorder("STATIC", tx)),
            ecs: None,
            #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
            doh_path: None,
            fw_mark: None,
            rule_dispatch: Some(d),
            network_path_source: None,
        })
        .await
        .unwrap();
        let mut msg = Message::new(123, op::MessageType::Query, op::OpCode::Query);
        let mut q = op::Query::new();
        q.set_name(
            hickory_proto::rr::Name::from_ascii("query.example.test").unwrap(),
        );
        q.set_query_type(RecordType::A);
        msg.add_query(q);
        let value = tokio::select! {
            signal=rx.recv()=>signal.unwrap(),
            result=client.exchange(&msg)=>rx.try_recv().unwrap_or_else(|_|panic!("missing outbound for {net} {rules:?} {result:?}")),
            _=tokio::time::sleep(Duration::from_secs(4))=>panic!("no dial from {net} {rules:?}"),
        };
        value
    }

    #[tokio::test]
    async fn respect_rules_routes_dns_upstream_hostname_without_second_lookup() {
        #[cfg(feature = "aws-lc-rs")]
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        #[cfg(all(not(feature = "aws-lc-rs"), feature = "ring"))]
        let _ = rustls::crypto::ring::default_provider().install_default();
        for net in [
            DNSNetMode::Tcp,
            DNSNetMode::Udp,
            #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
            DNSNetMode::DoT,
            #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
            DNSNetMode::DoH,
        ] {
            let result =
                dial(net, &["DOMAIN,dns.example.test,HIT", "MATCH,MISS"]).await;
            assert_eq!(result.0, "HIT");
            assert_eq!(result.3, Some("192.0.2.53".parse().unwrap()));
        }

        let result =
            dial(DNSNetMode::Tcp, &["IP-CIDR,192.0.2.0/24,HIT", "MATCH,MISS"]).await;
        assert_eq!(result.0, "HIT");
        assert_eq!(result.3, Some("192.0.2.53".parse().unwrap()));
    }
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn respect_rules_preserves_the_rule_selected_interface_for_dns_dials() {
        let interface = crate::app::net::get_outbound_interface()
            .expect("test environment must expose a usable outbound interface");
        let rule = format!("MATCH,HIT,interface={}", interface.name);
        for net in [DNSNetMode::Tcp, DNSNetMode::Udp] {
            let result = dial(net, &[&rule]).await;
            assert_eq!(result.0, "HIT");
            assert_eq!(result.1.as_deref(), Some(interface.name.as_str()));
        }
    }
}
