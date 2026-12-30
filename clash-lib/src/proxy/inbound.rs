use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use async_trait::async_trait;
use tokio::sync::oneshot;

pub(crate) fn is_inbound_client_allowed(
    allow_lan: bool,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
) -> bool {
    allow_lan || peer_addr.ip().to_canonical() == local_addr.ip().to_canonical()
}

/// Shared allow-lan policy lets a runtime config update change access without
/// closing listeners that may still have accepted connections or be in TCP
/// `TIME_WAIT`.
#[derive(Clone, Debug)]
pub(crate) struct AllowLanState(Arc<AtomicBool>);

impl AllowLanState {
    pub(crate) fn new(allow_lan: bool) -> Self {
        Self(Arc::new(AtomicBool::new(allow_lan)))
    }

    pub(crate) fn enabled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn set(&self, allow_lan: bool) {
        self.0.store(allow_lan, Ordering::Relaxed);
    }

    /// UDP sockets bound to a wildcard may not report the packet's destination IP.
    pub(crate) fn permits_datagram(
        &self,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> bool {
        self.permits(peer, local)
            || (local.ip().is_unspecified()
                && peer.ip().to_canonical().is_loopback())
    }

    pub(crate) fn permits(
        &self,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> bool {
        is_inbound_client_allowed(self.enabled(), peer_addr, local_addr)
    }
}

pub(crate) type InboundReady = oneshot::Sender<Result<(), String>>;

pub(crate) fn report_listener_ready<T>(
    ready: InboundReady,
    result: std::io::Result<T>,
) -> std::io::Result<T> {
    match result {
        Ok(value) => {
            let _ = ready.send(Ok(()));
            Ok(value)
        }
        Err(err) => {
            let _ = ready.send(Err(err.to_string()));
            Err(err)
        }
    }
}

#[async_trait]
pub trait InboundHandlerTrait: Sync + Send {
    /// support tcp or not
    fn handle_tcp(&self) -> bool;
    /// support udp or not
    fn handle_udp(&self) -> bool;
    async fn listen_tcp(&self, ready: InboundReady) -> std::io::Result<()>;
    async fn listen_udp(&self, ready: InboundReady) -> std::io::Result<()>;
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::is_inbound_client_allowed;

    #[test]
    fn allow_lan_accepts_a_different_client_address() {
        assert!(is_inbound_client_allowed(
            true,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 50000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 7891),
        ));
    }

    #[test]
    fn disabled_lan_rejects_a_different_client_address() {
        assert!(!is_inbound_client_allowed(
            false,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 50000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 7891),
        ));
    }

    #[test]
    fn disabled_lan_keeps_same_host_access() {
        assert!(is_inbound_client_allowed(
            false,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7891),
        ));
    }

    #[test]
    fn ipv4_mapped_ipv6_addresses_are_compared_canonically() {
        assert!(is_inbound_client_allowed(
            false,
            SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 50000,),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7891),
        ));
        assert!(!is_inbound_client_allowed(
            false,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 50000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7891),
        ));
    }
}
