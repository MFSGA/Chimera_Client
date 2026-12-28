#[cfg(feature = "tun")]
use std::sync::atomic::Ordering;
use std::{io, net::IpAddr, sync::Arc};

use http::StatusCode;
use rustls::{ClientConfig, crypto::CryptoProvider, pki_types::ServerName};
use serde::Serialize;
use tokio::sync::RwLock;
use tokio_rustls::TlsConnector;

use super::{NetworkStatus, Probes, ThreadSafeDNSResolver, Versions, budget};
#[cfg(feature = "tun")]
use crate::app::net::{self, OutboundInterface};
use crate::{
    common::tls::GLOBAL_ROOT_STORE,
    proxy::{
        AnyOutboundHandler,
        utils::{DirectConnector, NetworkPathSource},
    },
    session::{Network, Session, SocksAddr, Type},
};

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Outcome {
    Resolved,
    NoAddress,
    Blocked,
    Failed,
    Verified,
    Skipped,
    Refused,
    Unreachable,
    DialFailed,
    TlsFailed,
    TimedOut,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(super) struct Step {
    status: Outcome,
    elapsed_ms: u64,
}

pub(super) struct Round<'a> {
    state: &'a Probes,
    status: Arc<RwLock<NetworkStatus>>,
    versions: Versions,
    resolver: ThreadSafeDNSResolver,
    target: &'static str,
    session: Session,
    local_destination: bool,
    connector: DirectConnector,
    tls: TlsConnector,
}

#[cfg(feature = "tun")]
fn probe_interface(
    tun_enabled: bool,
    unavailable: bool,
    default: Option<&OutboundInterface>,
) -> Result<Option<OutboundInterface>, StatusCode> {
    if unavailable {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    // TUN sockets apply the configured interface or choose the physical
    // default for each address family. Pinning the IPv4 default here would
    // override macOS's IPv6 route, including for proxy endpoint dials.
    // Outside TUN the path planner needs the user's explicit constraint.
    Ok(if tun_enabled { None } else { default.cloned() })
}

impl<'a> Round<'a> {
    pub(super) async fn new(
        state: &'a Probes,
        status: Arc<RwLock<NetworkStatus>>,
        versions: Versions,
        target: &'static str,
    ) -> Result<Self, StatusCode> {
        let policy = state.policy.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let provider =
            CryptoProvider::get_default().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .with_root_certificates(GLOBAL_ROOT_STORE.clone())
            .with_no_client_auth();
        // Each path must prove its own handshake, not reuse another path's ticket.
        config.resumption = rustls::client::Resumption::disabled();
        let resolver = state
            .dns
            .direct_resolver()
            .unwrap_or_else(|| state.dns.clone());
        // Use the runtime's path policy and socket protections, but never attach
        // a traffic reporter or pass through the proxy latency registry.
        let source = NetworkPathSource::default();
        source.attach(status.clone()).await;
        let session = Session {
            typ: Type::Tunnel,
            network: Network::Tcp,
            so_mark: policy.mark,
            #[cfg(feature = "tun")]
            iface: probe_interface(
                net::TUN_ENABLED.load(Ordering::Acquire),
                net::OUTBOUND_INTERFACE_UNAVAILABLE.load(Ordering::Acquire),
                net::DEFAULT_OUTBOUND_INTERFACE.read().await.as_ref(),
            )?,
            destination: SocksAddr::Domain(target.to_owned(), 443),
            ..Default::default()
        };
        Ok(Self {
            state,
            status,
            versions,
            resolver,
            target,
            session,
            local_destination: policy.local_destination,
            connector: DirectConnector::with_path_source(source),
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    async fn check(&self) -> Result<(), StatusCode> {
        #[cfg(feature = "tun")]
        if net::OUTBOUND_INTERFACE_UNAVAILABLE.load(Ordering::Acquire) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if self.state.shutdown.is_cancelled()
            || !self.resolver.permits_background_egress()
            || !self.state.dns.permits_background_egress()
            || self.status.read().await.decision_versions() != self.versions
        {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    }

    pub(super) async fn measure(
        &self,
        nodes: Vec<AnyOutboundHandler>,
    ) -> Result<(Step, Step, Vec<Step>), StatusCode> {
        self.check().await?;
        let (dns, ip) = resolve(&self.resolver, &self.state.dns, self.target).await;
        // Match proxy-resolve-local when a safe answer exists. As in the
        // dispatcher, a failed lookup leaves the original domain for proxies.
        let mut jobs = Vec::with_capacity(nodes.len() + 1);
        jobs.push(self.path(None, ip));
        for node in nodes {
            jobs.push(self.path(Some(node), ip));
        }
        let mut paths = budget::paths(jobs).await?;
        self.check().await?;
        let direct = paths.remove(0);
        Ok((dns, direct, paths))
    }

    async fn path(
        &self,
        proxy: Option<AnyOutboundHandler>,
        ip: Option<IpAddr>,
    ) -> Result<Step, StatusCode> {
        self.check().await?;
        let mut sess = self.session.clone();
        let (handler, resolver) = match (proxy, ip) {
            (Some(node), _) => {
                if self.local_destination
                    && let Some(addr) = ip
                {
                    sess.destination = SocksAddr::Ip((addr, 443).into());
                }
                (node, self.state.dns.clone())
            }
            (None, Some(addr)) => {
                sess.destination = SocksAddr::Ip((addr, 443).into());
                (
                    Arc::new(crate::proxy::direct::Handler::new("DIRECT"))
                        as AnyOutboundHandler,
                    self.resolver.clone(),
                )
            }
            (None, None) => {
                return Ok(Step {
                    status: Outcome::Skipped,
                    elapsed_ms: 0,
                });
            }
        };
        let (outcome, elapsed_ms) = budget::step(async {
            // Only pool-free handlers are eligible. Do not enter the
            // manager's global pool retirement gate for diagnostic traffic.
            self.check().await?;
            let stream = match handler
                .connect_stream_with_connector(&sess, resolver, &self.connector)
                .await
            {
                Ok(stream) => stream,
                Err(error) => return Ok::<_, StatusCode>(dial_error(&error)),
            };
            self.check().await?;
            Ok(verify(&self.tls, self.target, stream).await)
        })
        .await;
        Ok(Step {
            status: outcome.transpose()?.unwrap_or(Outcome::TimedOut),
            elapsed_ms,
        })
    }
}

fn public_unicast(ip: IpAddr) -> bool {
    ip.is_global()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(_) => true,
            // Exclude mapped, local translation and other special-use prefixes.
            IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
        }
}

async fn resolve(
    resolver: &ThreadSafeDNSResolver,
    main: &ThreadSafeDNSResolver,
    host: &str,
) -> (Step, Option<IpAddr>) {
    let (value, elapsed_ms) = budget::step(async {
        match resolver.resolve(host, false).await {
            Ok(Some(ip)) if public_unicast(ip) && !main.is_fake_ip(ip).await => {
                (Outcome::Resolved, Some(ip))
            }
            Ok(Some(_)) => (Outcome::Blocked, None),
            Ok(None) => (Outcome::NoAddress, None),
            Err(_) => (Outcome::Failed, None),
        }
    })
    .await;
    let (status, ip) = value.unwrap_or((Outcome::TimedOut, None));
    (Step { status, elapsed_ms }, ip)
}

fn dial_error(err: &io::Error) -> Outcome {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => Outcome::Refused,
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable => {
            Outcome::Unreachable
        }
        io::ErrorKind::TimedOut => Outcome::TimedOut,
        _ => Outcome::DialFailed,
    }
}

// The TLS ClientHello also drives transports with deferred handshakes. A
// successful connect_stream alone cannot establish target reachability.
async fn verify(
    tls: &TlsConnector,
    target: &'static str,
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
) -> Outcome {
    let Ok(name) = ServerName::try_from(target) else {
        return Outcome::TlsFailed;
    };
    match tls.connect(name, stream).await {
        Ok(_) => Outcome::Verified,
        Err(_) => Outcome::TlsFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "tun")]
    #[test]
    fn tun_defers_family_selection_and_unavailable_interfaces_fail_closed() {
        let v4 = OutboundInterface {
            name: "en0".into(),
            index: 2,
            addr_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            netmask_v4: None,
            broadcast_v4: None,
            addr_v6: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        };
        // The socket can now choose a different physical interface for IPv6.
        assert!(probe_interface(true, false, Some(&v4)).unwrap().is_none());
        let pinned = probe_interface(false, false, Some(&v4)).unwrap().unwrap();
        assert_eq!(pinned.name, "en0");
        assert!(probe_interface(false, false, None).unwrap().is_none());
        for tun in [false, true] {
            assert_eq!(
                probe_interface(tun, true, Some(&v4)).unwrap_err(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
    }

    #[test]
    fn only_public_unicast_can_be_a_direct_target() {
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "100.64.2.3",
            "169.254.169.254",
            "172.16.12.1",
            "192.168.1.1",
            "198.18.0.1",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::12",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "64:ff9b::7f00:1",
        ] {
            assert!(!public_unicast(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_unicast("1.1.1.1".parse().unwrap()));
        assert!(public_unicast("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn resolver_uses_real_addresses_and_rejects_configured_fake_ranges() {
        for (fake, expected) in
            [(true, Outcome::Blocked), (false, Outcome::Resolved)]
        {
            let mut dns = crate::app::dns::MockClashResolver::new();
            let ip: IpAddr = "1.1.1.1".parse().unwrap();
            dns.expect_resolve()
                .withf(|host, enhanced| host == "example.test" && !*enhanced)
                .times(1)
                .return_once(move |_, _| Ok(Some(ip)));
            dns.expect_is_fake_ip().times(1).return_once(move |_| fake);
            let resolver: ThreadSafeDNSResolver = Arc::new(dns);
            let (step, answer) = resolve(&resolver, &resolver, "example.test").await;
            assert_eq!(step.status, expected);
            assert_eq!(answer, (!fake).then_some(ip));
        }
    }

    #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
    #[tokio::test]
    async fn tls_requires_a_trusted_certificate_for_the_requested_host() {
        use rustls::{RootCertStore, ServerConfig, pki_types::PrivateKeyDer};
        use tokio::io::AsyncReadExt;
        use tokio_rustls::TlsAcceptor;

        crate::setup_default_crypto_provider();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["target.test".into()]).unwrap();
        let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
        let server = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        let accept = TlsAcceptor::from(Arc::new(server));
        for (trust, host, expected) in [
            (true, "target.test", Outcome::Verified),
            (true, "other.test", Outcome::TlsFailed),
            (false, "target.test", Outcome::TlsFailed),
        ] {
            let mut roots = RootCertStore::empty();
            if trust {
                roots.add(cert.der().clone()).unwrap();
            }
            let config = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let tls = TlsConnector::from(Arc::new(config));
            let (a, b) = tokio::io::duplex(16384);
            let server = async {
                if let Ok(mut stream) = accept.accept(a).await {
                    // The client drops the TLS stream without sending an HTTP request.
                    let mut payload = Vec::new();
                    let _ = stream.read_to_end(&mut payload).await;
                    assert!(payload.is_empty());
                }
            };
            let (_, result) = tokio::join!(server, verify(&tls, host, b));
            assert_eq!(result, expected);
        }
    }
}
