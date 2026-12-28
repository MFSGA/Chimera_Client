#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "windows",
    all(feature = "tun", target_os = "windows")
))]
use std::net::IpAddr;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::net::SocketAddrV6;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use socket2::TcpKeepalive;

use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;
#[cfg(all(feature = "tun", target_os = "windows"))]
use tracing::warn;
use tracing::{debug, error, instrument, trace};

#[cfg(feature = "tun")]
use crate::app::net::DEFAULT_OUTBOUND_INTERFACE;
use crate::app::net::OutboundInterface;
#[cfg(all(feature = "tun", any(target_os = "linux", target_os = "windows")))]
use crate::app::net::TUN_ENABLED;
#[cfg(all(feature = "tun", any(target_os = "linux", target_os = "windows")))]
use crate::app::net::{get_interface_by_name, route_for_destination};
#[cfg(all(feature = "tun", target_os = "windows"))]
use crate::app::net::{
    windows_fallback_outbound_interface, windows_tun_interface_index,
};
#[cfg(all(feature = "tun", any(target_os = "linux", target_os = "windows")))]
use crate::common::errors::new_io_error;
#[cfg(not(target_os = "android"))]
use crate::proxy::utils::platform::maybe_protect_socket_for_destination;
use crate::proxy::utils::platform::{
    maybe_protect_socket, must_bind_socket_on_interface,
};

/// Verify that this process can bind a temporary UDP socket to one reported
/// source address and its interface. The socket is never connected or used to
/// send packets.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn probe_outbound_path_binding(
    interface_name: &str,
    interface_index: u32,
    source_address: IpAddr,
) -> io::Result<()> {
    let family = match source_address {
        IpAddr::V4(_) => socket2::Domain::IPV4,
        IpAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(
        family,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let interface = OutboundInterface {
        name: interface_name.to_owned(),
        addr_v4: match source_address {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        },
        netmask_v4: None,
        broadcast_v4: None,
        addr_v6: match source_address {
            IpAddr::V4(_) => None,
            IpAddr::V6(address) => Some(address),
        },
        netmask_v6: None,
        broadcast_v6: None,
        index: interface_index,
        mac_addr: None,
    };
    must_bind_socket_on_interface(&socket, &interface, family)?;

    let bind_address = match source_address {
        IpAddr::V4(address) => SocketAddr::from((address, 0)),
        IpAddr::V6(address) => SocketAddr::V6(SocketAddrV6::new(
            address,
            0,
            0,
            if address.is_unicast_link_local() {
                interface_index
            } else {
                0
            },
        )),
    };
    socket.bind(&bind_address.into())
}

// todo: support in linux to protect dataflow.
#[allow(unused)]
fn bind_addr_for_iface(
    iface: &OutboundInterface,
    family: socket2::Domain,
) -> Option<SocketAddr> {
    match family {
        socket2::Domain::IPV4 => iface.addr_v4.map(|ip| SocketAddr::from((ip, 0))),
        socket2::Domain::IPV6 => iface.addr_v6.map(|ip| SocketAddr::from((ip, 0))),
        _ => None,
    }
}

fn should_prefer_ipv4_udp_socket(iface: Option<&OutboundInterface>) -> bool {
    iface
        .map(|iface| iface.addr_v4.is_some() && iface.addr_v6.is_none())
        .unwrap_or(false)
}

pub fn apply_tcp_options(s: &TcpStream) -> std::io::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        let sock_ref = socket2::SockRef::from(s);
        sock_ref.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(10))
                .with_interval(Duration::from_secs(1))
                .with_retries(3),
        )?;
    }
    #[cfg(target_os = "windows")]
    {
        let sock_ref = socket2::SockRef::from(s);
        sock_ref.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(10))
                .with_interval(Duration::from_secs(1)),
        )?;
    }
    s.set_nodelay(true)
}

/// Create dualstack socket if it can
/// If failed, fallback to single stack silently
pub fn try_create_dualstack_socket(
    addr: SocketAddr,
    tcp_or_udp: socket2::Type,
) -> std::io::Result<(socket2::Socket, bool)> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let mut dualstack = false;
    let socket = socket2::Socket::new(domain, tcp_or_udp, None)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        if let Err(e) = socket.set_only_v6(false) {
            // If setting dualstack fails, fallback to single stack
            tracing::warn!(
                "dualstack not supported, falling back to ipv6 only: {e}"
            );
        } else {
            dualstack = true;
        }
    };
    Ok((socket, dualstack))
}

pub fn try_create_dualstack_tcplistener(
    addr: SocketAddr,
) -> io::Result<TcpListener> {
    let (socket, _dualstack) =
        try_create_dualstack_socket(addr, socket2::Type::STREAM)?;

    socket.set_nonblocking(true)?;
    // For fast restart avoid Address In Use Error
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;

    let listener = TcpListener::from_std(socket.into())?;
    Ok(listener)
}

/// A runtime reload awaits listener shutdown, but macOS (and some Linux
/// network stacks) may briefly keep the old TCP port unavailable after the
/// listener task completes. Retry only EADDRINUSE, never other bind errors.
/// A genuinely occupied port still fails readiness after a bounded delay.
pub async fn try_create_dualstack_tcplistener_after_shutdown(
    addr: SocketAddr,
) -> io::Result<TcpListener> {
    const MAX_RETRIES: u32 = 5;
    for attempt in 0..=MAX_RETRIES {
        match try_create_dualstack_tcplistener(addr) {
            Err(error)
                if error.kind() == io::ErrorKind::AddrInUse
                    && attempt < MAX_RETRIES =>
            {
                tokio::time::sleep(Duration::from_millis(25 * (1 << attempt))).await;
            }
            result => return result,
        }
    }
    unreachable!("bounded bind retry loop always returns on final attempt")
}

/// Bind the shared DIRECT socket before it is published or used for traffic.
fn bind_udp_wildcard(socket: &socket2::Socket, addr: SocketAddr) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if addr.is_ipv6() {
        // Darwin can assign [::]:0 the port of a live 0.0.0.0 socket.
        // Replies from IPv4 then go to the older IPv4 socket. Let the IPv4
        // allocator choose a free port and hold it through the dual-stack
        // bind. Only the dual-stack socket survives and carries traffic.
        let mut retries = 3;
        loop {
            let guard = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                None,
            )?;
            guard.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
            let port = guard
                .local_addr()?
                .as_socket_ipv4()
                .ok_or_else(|| io::Error::other("expected an IPv4 UDP port"))?
                .port();
            let chosen = socket2::SockAddr::from(SocketAddr::new(addr.ip(), port));
            let result = socket.bind(&chosen);
            drop(guard);
            match result {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && retries > 0 => {
                    // A separate IPv6-only socket can already own this port.
                    retries -= 1;
                }
                other => return other,
            }
        }
    }

    socket.bind(&addr.into())
}

/// Create a dual-stack UDP socket bound to `[::]`, falling back to an IPv4
/// socket bound to `0.0.0.0` if IPv6 is unavailable. The socket can be reused
/// for destinations from different address families.
pub fn new_dual_stack_udp_socket(
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<UdpSocket> {
    let dual_stack = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    let ipv4_only = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));

    let prefer_ipv4 = should_prefer_ipv4_udp_socket(iface);

    let (socket, bind_addr) = if prefer_ipv4 {
        (
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?,
            ipv4_only,
        )
    } else {
        match try_create_dualstack_socket(dual_stack, socket2::Type::DGRAM) {
            Ok((socket, true)) => (socket, dual_stack),
            Ok((_, false)) | Err(_) => (
                socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    None,
                )?,
                ipv4_only,
            ),
        }
    };

    if let Some(iface) = iface {
        let family = socket2::Domain::for_address(bind_addr);
        must_bind_socket_on_interface(&socket, iface, family).inspect_err(|x| {
            error!("failed to bind socket to interface: {}", x);
        })?;
    }

    bind_udp_wildcard(&socket, bind_addr)?;
    trace!(addr = ?bind_addr, iface = ?iface, "dual-stack udp socket bound");

    #[cfg(target_os = "linux")]
    if let Some(so_mark) = so_mark {
        socket.set_mark(so_mark)?;
    }

    #[cfg(target_os = "android")]
    maybe_protect_socket(&socket)?;
    #[cfg(not(target_os = "android"))]
    if iface.is_none() {
        maybe_protect_socket(&socket)?;
    }

    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;

    UdpSocket::from_std(socket.into())
}

#[cfg(feature = "tun")]
fn select_effective_iface<'a>(
    explicit: Option<&'a OutboundInterface>,
    default: &'a Option<OutboundInterface>,
) -> Option<&'a OutboundInterface> {
    explicit.or(default.as_ref())
}

#[cfg(all(feature = "tun", any(target_os = "linux", target_os = "windows")))]
fn should_auto_bind_destination(
    destination: std::net::IpAddr,
    has_effective_iface: bool,
    tun_enabled: bool,
) -> bool {
    tun_enabled && !has_effective_iface && !destination.is_loopback()
}

#[cfg(feature = "tun")]
async fn default_outbound_interface() -> io::Result<Option<OutboundInterface>> {
    let saved = DEFAULT_OUTBOUND_INTERFACE.read().await.clone();
    Ok(saved)
}

#[cfg(all(test, feature = "tun", any(target_os = "linux", target_os = "macos")))]
tokio::task_local! {
    static INTERFACE_LOOKUPS: std::cell::Cell<usize>;
}

#[cfg(feature = "tun")]
async fn effective_interface_for_destination(
    destination: Option<std::net::IpAddr>,
    explicit: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<Option<OutboundInterface>> {
    let loopback = destination.is_some_and(|ip| ip.to_canonical().is_loopback());
    let default_iface = if explicit.is_some() {
        None
    } else if loopback {
        crate::app::net::configured_outbound_interface().await
    } else {
        default_outbound_interface().await?
    };
    #[cfg(target_os = "macos")]
    let default_iface = if !loopback
        && explicit.is_none()
        && destination.is_some_and(|ip| ip.is_ipv6())
    {
        crate::app::net::DEFAULT_OUTBOUND_INTERFACE_V6
            .read()
            .await
            .clone()
            .or(default_iface)
    } else {
        default_iface
    };
    if explicit.is_none()
        && crate::app::net::OUTBOUND_INTERFACE_UNAVAILABLE
            .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "configured outbound interface is unavailable",
        ));
    }
    let effective_iface = select_effective_iface(explicit, &default_iface);
    if loopback && effective_iface.is_none() {
        return Ok(None);
    }
    #[cfg(feature = "tun")]
    let effective_iface = if let Some(iface) = effective_iface {
        #[cfg(all(
            test,
            feature = "tun",
            any(target_os = "linux", target_os = "macos")
        ))]
        let _ = INTERFACE_LOOKUPS.try_with(|count| count.set(count.get() + 1));
        let current = crate::app::net::get_socket_interface(&iface.name, loopback)
            .ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "outbound interface disappeared")
        })?;
        if loopback && iface.index != current.index {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "selected loopback interface changed",
            ));
        }
        Some(current)
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    if effective_iface.is_none()
        && crate::app::net::TUN_ENABLED.load(std::sync::atomic::Ordering::Acquire)
        && !destination.is_some_and(|ip| ip.is_loopback())
    {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "TUN has no physical outbound interface",
        ));
    }

    #[cfg(target_os = "linux")]
    let effective_iface = {
        let mut effective_iface = effective_iface;
        if let Some(destination) = destination
            && should_auto_bind_destination(
                destination,
                effective_iface.is_some(),
                TUN_ENABLED.load(std::sync::atomic::Ordering::Acquire),
            )
        {
            let route = route_for_destination(destination, so_mark)
                .await
                .map_err(new_io_error)?;
            debug!(
                destination = %destination,
                interface = %route.interface_name,
                interface_index = route.interface_index,
                gateway = ?route.gateway,
                preferred_source = ?route.preferred_source,
                table = route.table,
                metric = ?route.metric,
                fwmark = ?so_mark,
                "selected outbound route"
            );
            effective_iface = Some(
                get_interface_by_name(&route.interface_name).ok_or_else(|| {
                    new_io_error(format!(
                        "route interface \"{}\" disappeared before connecting \
                             to {destination}",
                        route.interface_name
                    ))
                })?,
            );
        }
        effective_iface
    };

    #[cfg(target_os = "windows")]
    let effective_iface = {
        let mut effective_iface = effective_iface;
        if let Some(destination) = destination
            && should_auto_bind_destination(
                destination,
                effective_iface.is_some(),
                TUN_ENABLED.load(std::sync::atomic::Ordering::Acquire),
            )
        {
            let tun_interface_index = windows_tun_interface_index().await;
            let selected = match route_for_destination(destination, None).await {
                Ok(route) if tun_interface_index == Some(route.interface_index) => {
                    let fallback = windows_fallback_outbound_interface(destination)
                        .await
                        .ok_or_else(|| {
                            new_io_error(format!(
                                "Windows route for {destination} resolves to the \
                                 Chimera TUN interface (index {}) and no pre-TUN \
                                 fallback interface is available",
                                route.interface_index
                            ))
                        })?;
                    if fallback.index == route.interface_index {
                        return Err(new_io_error(format!(
                            "cached Windows fallback interface for {destination} \
                             is the Chimera TUN interface itself (index {})",
                            route.interface_index
                        )));
                    }
                    warn!(
                        destination = %destination,
                        tun_interface_index = route.interface_index,
                        fallback_interface = %fallback.name,
                        fallback_interface_index = fallback.index,
                        "Windows best route points at TUN; using the pre-TUN fallback interface"
                    );
                    Some(fallback)
                }
                Ok(route) => {
                    debug!(
                        destination = %destination,
                        interface = %route.interface_name,
                        interface_index = route.interface_index,
                        gateway = ?route.gateway,
                        preferred_source = ?route.preferred_source,
                        metric = ?route.metric,
                        "selected Windows outbound route"
                    );
                    if let Some(interface) =
                        get_interface_by_name(&route.interface_name)
                    {
                        Some(interface)
                    } else if let Some(fallback) =
                        windows_fallback_outbound_interface(destination).await
                    {
                        warn!(
                            destination = %destination,
                            route_interface = %route.interface_name,
                            fallback_interface = %fallback.name,
                            fallback_interface_index = fallback.index,
                            "Windows route interface disappeared; using the pre-TUN fallback interface"
                        );
                        Some(fallback)
                    } else if tun_interface_index.is_none() {
                        warn!(
                            destination = %destination,
                            route_interface = %route.interface_name,
                            "Windows route interface disappeared; leaving the socket unbound for system routing"
                        );
                        None
                    } else {
                        return Err(new_io_error(format!(
                            "route interface \"{}\" disappeared before connecting \
                             to {destination}, and no pre-TUN fallback interface is \
                             available",
                            route.interface_name
                        )));
                    }
                }
                Err(error) => {
                    if let Some(fallback) =
                        windows_fallback_outbound_interface(destination).await
                    {
                        warn!(
                            destination = %destination,
                            fallback_interface = %fallback.name,
                            fallback_interface_index = fallback.index,
                            error = %error,
                            "Windows route lookup failed; using the pre-TUN fallback interface"
                        );
                        Some(fallback)
                    } else if tun_interface_index.is_none() {
                        warn!(
                            destination = %destination,
                            error = %error,
                            "Windows route lookup failed before TUN routing; leaving the socket unbound for system routing"
                        );
                        None
                    } else {
                        return Err(new_io_error(error.to_string()));
                    }
                }
            };
            effective_iface = selected;
        }
        effective_iface
    };

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let effective_iface = {
        let _ = destination;
        effective_iface
    };

    Ok(effective_iface)
}

/// Create an outbound TCP socket protected from being routed back into TUN.
///
/// A per-session or configured interface wins. On Linux, automatic mode
/// queries the kernel route for this concrete destination before binding.
pub async fn new_protected_tcp_stream(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<TcpStream> {
    // The common TCP dialer resolves the effective interface immediately
    // before socket creation, including automatic TUN routing and validation.
    new_tcp_stream(
        endpoint,
        iface,
        #[cfg(target_os = "linux")]
        so_mark,
    )
    .await
}

/// Create a protected TCP socket pinned to one observed interface and source
/// address. This is used only after policy selected a concrete NetworkPath.
pub(crate) async fn new_protected_tcp_stream_with_source(
    endpoint: SocketAddr,
    iface: &OutboundInterface,
    source_address: SocketAddr,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<TcpStream> {
    new_tcp_stream_with_source(
        endpoint,
        Some(iface),
        Some(source_address),
        #[cfg(target_os = "linux")]
        so_mark,
    )
    .await
}

/// Create a multi-destination UDP socket protected from TUN re-entry.
/// When IPv6 is disabled, this binds an IPv4-only socket.
pub async fn new_protected_dual_stack_udp_socket(
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ipv6_enabled: bool,
) -> std::io::Result<UdpSocket> {
    if !ipv6_enabled {
        let ipv4_any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        return new_protected_udp_socket(
            None,
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
            Some(ipv4_any),
            false,
        )
        .await;
    }

    #[cfg(feature = "tun")]
    {
        #[cfg(target_os = "macos")]
        let default_iface = effective_interface_for_destination(None, iface).await?;
        #[cfg(not(target_os = "macos"))]
        let default_iface = default_outbound_interface().await?;
        #[cfg(target_os = "windows")]
        let automatic_iface = if select_effective_iface(iface, &default_iface)
            .is_none()
            && windows_tun_interface_index().await.is_some()
        {
            let mut fallback = windows_fallback_outbound_interface(IpAddr::V4(
                Ipv4Addr::UNSPECIFIED,
            ))
            .await;
            if fallback.is_none() {
                fallback = windows_fallback_outbound_interface(IpAddr::V6(
                    Ipv6Addr::UNSPECIFIED,
                ))
                .await;
            }
            if let Some(fallback) = fallback.as_ref() {
                warn!(
                    interface = %fallback.name,
                    interface_index = fallback.index,
                    "pinning multi-destination Windows UDP socket to the pre-TUN fallback interface"
                );
            }
            fallback
        } else {
            None
        };
        #[cfg(target_os = "windows")]
        let effective_iface = select_effective_iface(iface, &default_iface)
            .cloned()
            .or(automatic_iface);
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let effective_iface = select_effective_iface(iface, &default_iface).cloned();
        #[cfg(target_os = "macos")]
        let effective_iface = default_iface;
        new_dual_stack_udp_socket(
            effective_iface.as_ref(),
            #[cfg(target_os = "linux")]
            so_mark,
        )
    }

    #[cfg(not(feature = "tun"))]
    {
        new_dual_stack_udp_socket(
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
        )
    }
}

/// Convert ipv6 mapped ipv4 address back to ipv4. Other address remain
/// unchanged. e.g. ::ffff:127.0.0.1 -> 127.0.0.1
pub trait ToCanonical {
    fn to_canonical(self) -> SocketAddr;
}

impl ToCanonical for SocketAddr {
    fn to_canonical(mut self) -> SocketAddr {
        self.set_ip(self.ip().to_canonical());
        self
    }
}

// #[instrument(skip(so_mark))]
pub async fn new_tcp_stream(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<TcpStream> {
    new_tcp_stream_with_source(
        endpoint,
        iface,
        None,
        #[cfg(target_os = "linux")]
        so_mark,
    )
    .await
}

async fn new_tcp_stream_with_source(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    source_address: Option<SocketAddr>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<TcpStream> {
    #[cfg(feature = "tun")]
    let current_iface = effective_interface_for_destination(
        Some(endpoint.ip()),
        iface,
        #[cfg(target_os = "linux")]
        so_mark,
    )
    .await?;
    #[cfg(feature = "tun")]
    let iface = current_iface.as_ref();
    const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    #[cfg(target_os = "windows")]
    const MAX_RETRY_ATTEMPTS: usize = 3;

    #[cfg(not(target_os = "windows"))]
    {
        let socket = prepare_outbound_tcp_socket(
            endpoint,
            iface,
            source_address,
            #[cfg(target_os = "linux")]
            so_mark,
        )?;
        let stream = timeout(
            TCP_CONNECT_TIMEOUT,
            TcpSocket::from_std_stream(socket.into()).connect(endpoint),
        )
        .await??;
        apply_tcp_options(&stream)?;
        Ok(stream)
    }

    #[cfg(target_os = "windows")]
    {
        let mut last_err = None;

        for attempt in 0..MAX_RETRY_ATTEMPTS {
            let socket = prepare_outbound_tcp_socket(
                endpoint,
                iface,
                source_address,
                #[cfg(target_os = "linux")]
                so_mark,
            )?;

            match timeout(
                TCP_CONNECT_TIMEOUT,
                TcpSocket::from_std_stream(socket.into()).connect(endpoint),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    apply_tcp_options(&stream)?;
                    return Ok(stream);
                }
                Ok(Err(err))
                    if should_retry_tcp_connect(&err)
                        && attempt + 1 < MAX_RETRY_ATTEMPTS =>
                {
                    tracing::warn!(
                        endpoint = %endpoint,
                        attempt = attempt + 1,
                        max_attempts = MAX_RETRY_ATTEMPTS,
                        err = ?err,
                        "tcp connect hit a transient local address conflict; recreating socket and retrying"
                    );
                    last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(
                        25 * (attempt as u64 + 1),
                    ))
                    .await;
                }
                Ok(Err(err)) => return Err(err),
                Err(err) => return Err(err.into()),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            io::Error::other(
                "tcp connect retry loop exited without a captured error",
            )
        }))
    }
}

// Adapted from clash-rs 624b4265 binding_for: automatic TUN defaults
// yield to the local route. An explicit binding is a hard requirement here.
fn check_loopback_binding(
    endpoint: SocketAddr,
    iface: &OutboundInterface,
) -> io::Result<()> {
    let ip = endpoint.ip().to_canonical();
    if !ip.is_loopback() {
        return Ok(());
    }
    let local = if ip.is_ipv4() {
        iface.addr_v4.is_some_and(|addr| addr.is_loopback())
    } else {
        iface.addr_v6.is_some_and(|addr| addr.is_loopback())
    };
    if !local || iface.index == 0 || iface.name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "selected interface cannot carry the loopback destination",
        ));
    }
    Ok(())
}

fn prepare_outbound_tcp_socket(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    source_address: Option<SocketAddr>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
) -> std::io::Result<socket2::Socket> {
    let (socket, family) = match endpoint {
        SocketAddr::V4(_) => (
            socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                None,
            )?,
            socket2::Domain::IPV4,
        ),
        SocketAddr::V6(_) => (
            socket2::Socket::new(
                socket2::Domain::IPV6,
                socket2::Type::STREAM,
                None,
            )?,
            socket2::Domain::IPV6,
        ),
    };
    debug!("created tcp socket");

    if source_address.is_some_and(|source| source.is_ipv4() != endpoint.is_ipv4()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "selected source and endpoint address families differ",
        ));
    }

    if let Some(iface) = iface {
        check_loopback_binding(endpoint, iface)?;
        must_bind_socket_on_interface(&socket, iface, family)?;
        #[cfg(target_os = "windows")]
        if source_address.is_none()
            && let Some(addr) = bind_addr_for_iface(iface, family)
        {
            socket.bind(&addr.into())?;
        }
        trace!(iface = ?iface, "tcp socket prepared for outbound interface");
    }
    if let Some(source_address) = source_address {
        socket.bind(&source_address.into())?;
        trace!(source_address = %source_address, "tcp socket bound to selected source address");
    }
    #[cfg(target_os = "android")]
    maybe_protect_socket(&socket)?;
    #[cfg(not(target_os = "android"))]
    if iface.is_none() {
        maybe_protect_socket_for_destination(&socket, Some(endpoint))?;
    }

    #[cfg(not(target_os = "android"))]
    #[cfg(target_os = "linux")]
    if let Some(so_mark) = so_mark {
        socket.set_mark(so_mark)?;
    }

    socket.set_keepalive(true)?;
    socket.set_tcp_nodelay(true)?;
    socket.set_nonblocking(true)?;

    Ok(socket)
}

#[cfg(target_os = "windows")]
fn should_retry_tcp_connect(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(10048))
}

#[instrument(skip(so_mark))]
pub async fn new_udp_socket(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ipv6_enabled: bool,
    // Optional family hint for the socket.
    // If not provided, the family will be determined based on the source
    // address or interface.
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<UdpSocket> {
    UdpSocket::from_std(new_udp_socket_blocking(
        src,
        iface,
        #[cfg(target_os = "linux")]
        so_mark,
        ipv6_enabled,
        family_hint,
    )?)
}

pub(crate) fn new_udp_socket_blocking(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
    ipv6_enabled: bool,
    // Optional family hint for the socket.
    // If not provided, the family will be determined based on the source
    // address or interface.
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<std::net::UdpSocket> {
    if !ipv6_enabled
        && (family_hint.is_some_and(|addr| addr.is_ipv6())
            || src.is_some_and(|addr| addr.is_ipv6()))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "IPv6 is disabled; cannot create an IPv6 UDP socket",
        ));
    }
    if !ipv6_enabled
        && iface
            .is_some_and(|iface| iface.addr_v4.is_none() && iface.addr_v6.is_some())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "IPv6 is disabled and the selected outbound interface has no IPv4 address",
        ));
    }

    if let (Some(endpoint), Some(iface)) = (family_hint, iface) {
        check_loopback_binding(endpoint, iface)?;
    }

    // Determine the socket family based on the source address or interface
    // logic:
    // - If family_hint is provided, use it.
    // - If src is provided and is IPv6, use IPv6.
    // - If iface is provided and is IPv6, use IPv6.
    // - Otherwise, default to IPv4.
    let (socket, family) = match (family_hint, src, iface) {
        (Some(family_hint), ..) => {
            let domain = socket2::Domain::for_address(family_hint);
            (
                socket2::Socket::new(domain, socket2::Type::DGRAM, None)?,
                domain,
            )
        }
        (None, Some(src), _) if src.is_ipv6() => (
            try_create_dualstack_socket(src, socket2::Type::DGRAM)?.0,
            socket2::Domain::IPV6,
        ),
        (None, _, Some(iface)) if ipv6_enabled && iface.addr_v6.is_some() => (
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?,
            socket2::Domain::IPV6,
        ),
        _ => (
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?,
            socket2::Domain::IPV4,
        ),
    };
    debug!("created udp socket");

    #[cfg(target_os = "android")]
    let _ = family;

    #[cfg(target_os = "android")]
    if let Some(src) = src {
        socket.bind(&src.into())?;
        trace!(src = ?src, "android udp socket bound: {socket:?}");
    }

    #[cfg(not(target_os = "android"))]
    {
        // Interface and source binding are independent guarantees. A selected
        // NIC must not silently suppress the caller's requested source IP.
        if let Some(iface) = iface {
            must_bind_socket_on_interface(&socket, iface, family).inspect_err(
                |error| error!("failed to bind socket to interface: {error}"),
            )?;
            trace!(iface = ?iface, "udp socket bound to outbound interface");
        }

        if let Some(src) = src {
            socket.bind(&src.into())?;
            trace!(src = ?src, "udp socket bound to selected source address");
        } else {
            // Windows requires a bind for local_addr()/QUIC. Preserve the
            // interface-address fallback only when no source was requested.
            #[cfg(target_os = "windows")]
            {
                let bind_addr = iface
                    .and_then(|iface| bind_addr_for_iface(iface, family))
                    .unwrap_or_else(|| match family {
                        socket2::Domain::IPV6 => "[::]:0".parse().unwrap(),
                        _ => "0.0.0.0:0".parse().unwrap(),
                    });
                socket.bind(&socket2::SockAddr::from(bind_addr))?;
                trace!(addr = ?bind_addr, "udp socket bound to default address");
            }
            #[cfg(not(target_os = "windows"))]
            trace!("udp socket not bound to any specific address");
        }
    }

    #[cfg(target_os = "linux")]
    if let Some(so_mark) = so_mark {
        socket.set_mark(so_mark)?;
    }

    #[cfg(target_os = "android")]
    maybe_protect_socket(&socket)?;
    #[cfg(not(target_os = "android"))]
    if iface.is_none() {
        maybe_protect_socket_for_destination(&socket, family_hint)?;
    }

    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;

    Ok(socket.into())
}

/// Create an outbound UDP socket protected from being routed back into TUN.
pub async fn new_protected_udp_socket(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    #[cfg(target_os = "linux")] so_mark: Option<u32>,
    family_hint: Option<std::net::SocketAddr>,
    ipv6_enabled: bool,
) -> std::io::Result<UdpSocket> {
    if !ipv6_enabled
        && (family_hint.is_some_and(|address| address.is_ipv6())
            || src.is_some_and(|address| address.is_ipv6()))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "IPv6 is disabled; cannot create an IPv6 UDP socket",
        ));
    }

    #[cfg(feature = "tun")]
    {
        let effective_iface = effective_interface_for_destination(
            family_hint.map(|address| address.ip()),
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
        )
        .await?;
        return new_udp_socket(
            src,
            effective_iface.as_ref(),
            #[cfg(target_os = "linux")]
            so_mark,
            ipv6_enabled,
            family_hint,
        )
        .await;
    }

    #[cfg(not(feature = "tun"))]
    {
        new_udp_socket(
            src,
            iface,
            #[cfg(target_os = "linux")]
            so_mark,
            ipv6_enabled,
            family_hint,
        )
        .await
    }
}

#[cfg(test)]
pub(crate) fn find_loopback_iface() -> Option<OutboundInterface> {
    use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};

    let iface = NetworkInterface::show().ok()?.into_iter().find(|iface| {
        iface.addr.iter().any(|addr| match addr {
            Addr::V4(v4) => v4.ip.is_loopback(),
            _ => false,
        })
    })?;

    Some(OutboundInterface {
        name: iface.name,
        addr_v4: Some(Ipv4Addr::LOCALHOST),
        addr_v6: Some(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        index: iface.index,
        netmask_v4: None,
        broadcast_v4: None,
        netmask_v6: None,
        broadcast_v6: None,
        mac_addr: None,
    })
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn tcp_listener_retries_only_while_previous_bind_is_active() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let old_listener = super::try_create_dualstack_tcplistener(address).unwrap();
        let actual_address = old_listener.local_addr().unwrap();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(85)).await;
            drop(old_listener);
        });
        let new_listener =
            super::try_create_dualstack_tcplistener_after_shutdown(actual_address)
                .await
                .expect("released TCP port should be reused after a bounded retry");
        assert_eq!(new_listener.local_addr().unwrap(), actual_address);
        release.await.unwrap();
    }

    #[tokio::test]
    async fn ipv6_disabled_rejects_ipv6_udp_socket_hint() {
        let hint: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        #[cfg(target_os = "linux")]
        let result =
            super::new_udp_socket(None, None, None, false, Some(hint)).await;
        #[cfg(not(target_os = "linux"))]
        let result = super::new_udp_socket(None, None, false, Some(hint)).await;

        let error =
            result.expect_err("global IPv6 disable must reject IPv6 sockets");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("IPv6 is disabled"));
    }

    use std::{
        net::{Ipv4Addr, SocketAddr, SocketAddrV6},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use tokio::net::UdpSocket;

    #[cfg(feature = "tun")]
    use super::select_effective_iface;
    #[cfg(all(
        feature = "tun",
        any(target_os = "linux", target_os = "windows")
    ))]
    use super::should_auto_bind_destination;
    use super::{
        find_loopback_iface, new_dual_stack_udp_socket, new_udp_socket,
        should_prefer_ipv4_udp_socket,
    };
    use crate::app::net::OutboundInterface;
    use crate::proxy::utils::{
        SocketProtector, clear_socket_protector, set_socket_protector,
    };

    struct CountingProtector {
        calls: Arc<AtomicUsize>,
    }

    #[tokio::test]
    async fn explicit_physical_binding_cannot_be_skipped_for_loopback() {
        let uplink = OutboundInterface {
            name: "test-uplink".to_owned(),
            index: 53,
            addr_v4: Some(Ipv4Addr::new(192, 0, 2, 4)),
            addr_v6: Some("2001:db8::4".parse().unwrap()),
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        };
        for addr in [
            "127.0.0.1:80",
            "127.1.2.3:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
        ] {
            let endpoint = addr.parse().unwrap();
            let tcp = super::prepare_outbound_tcp_socket(
                endpoint,
                Some(&uplink),
                None,
                #[cfg(target_os = "linux")]
                None,
            );
            assert_eq!(
                tcp.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            let udp = new_udp_socket(
                None,
                Some(&uplink),
                #[cfg(target_os = "linux")]
                None,
                true,
                Some(endpoint),
            )
            .await;
            assert_eq!(
                udp.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", target_os = "macos")))]
    #[tokio::test]
    async fn protected_tcp_dials_validate_the_interface_once_per_socket() {
        let mut iface = find_loopback_iface().expect("missing loopback");
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let endpoint = listener.local_addr().unwrap();
        super::INTERFACE_LOOKUPS
            .scope(std::cell::Cell::new(0), async {
                let plain = super::new_protected_tcp_stream(
                    endpoint,
                    Some(&iface),
                    #[cfg(target_os = "linux")]
                    None,
                )
                .await
                .unwrap();
                let _ = listener.accept().await.unwrap();
                assert_eq!(super::INTERFACE_LOOKUPS.with(std::cell::Cell::get), 1);
                drop(plain);
                let pinned = super::new_protected_tcp_stream_with_source(
                    endpoint,
                    &iface,
                    (Ipv4Addr::LOCALHOST, 0).into(),
                    #[cfg(target_os = "linux")]
                    None,
                )
                .await
                .unwrap();
                let _ = listener.accept().await.unwrap();
                assert_eq!(super::INTERFACE_LOOKUPS.with(std::cell::Cell::get), 2);
                drop(pinned);

                // Reuse of an interface name must not redirect a bound dial.
                let mut stale = iface.clone();
                stale.index = iface.index.wrapping_add(1);
                let error = super::new_protected_tcp_stream(
                    endpoint,
                    Some(&stale),
                    #[cfg(target_os = "linux")]
                    None,
                )
                .await
                .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                assert_eq!(super::INTERFACE_LOOKUPS.with(std::cell::Cell::get), 3);

                // The next dial still refreshes the interface and fails closed.
                iface.name = "__chimera_missing__".to_owned();
                let error = super::new_protected_tcp_stream(
                    endpoint,
                    Some(&iface),
                    #[cfg(target_os = "linux")]
                    None,
                )
                .await
                .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                assert_eq!(super::INTERFACE_LOOKUPS.with(std::cell::Cell::get), 4);
            })
            .await;
    }

    #[cfg(feature = "tun")]
    #[test]
    fn protected_socket_prefers_explicit_interface_over_default() {
        let explicit = OutboundInterface {
            name: "explicit".to_owned(),
            addr_v4: Some(Ipv4Addr::LOCALHOST),
            addr_v6: None,
            index: 1,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        };
        let default = Some(OutboundInterface {
            name: "default".to_owned(),
            addr_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            addr_v6: None,
            index: 2,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        });

        let effective = select_effective_iface(Some(&explicit), &default)
            .expect("explicit interface should win");

        assert_eq!(effective.name, "explicit");
    }

    #[cfg(feature = "tun")]
    #[test]
    fn protected_socket_uses_default_interface_without_explicit_iface() {
        let default = Some(OutboundInterface {
            name: "default".to_owned(),
            addr_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            addr_v6: None,
            index: 2,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        });

        let effective = select_effective_iface(None, &default)
            .expect("default interface should be used");

        assert_eq!(effective.name, "default");
    }

    #[cfg(all(feature = "tun", any(target_os = "linux", target_os = "windows")))]
    #[test]
    fn automatic_interface_binding_requires_runtime_tun() {
        let destination = Ipv4Addr::new(1, 1, 1, 1).into();
        let loopback = Ipv4Addr::LOCALHOST.into();

        assert!(!should_auto_bind_destination(destination, false, false));
        assert!(!should_auto_bind_destination(destination, true, true));
        assert!(!should_auto_bind_destination(loopback, false, true));
        assert!(should_auto_bind_destination(destination, false, true));
    }

    #[test]
    fn dual_stack_udp_prefers_ipv4_for_ipv4_only_interface() {
        let iface = OutboundInterface {
            name: "ipv4-only".to_owned(),
            addr_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            addr_v6: None,
            index: 2,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        };

        assert!(should_prefer_ipv4_udp_socket(Some(&iface)));
        assert!(!should_prefer_ipv4_udp_socket(None));
    }

    impl SocketProtector for CountingProtector {
        fn protect_socket_handle(&self, _handle: usize) -> std::io::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn udp_socket_invokes_socket_protector() {
        let calls = Arc::new(AtomicUsize::new(0));
        set_socket_protector(Arc::new(CountingProtector {
            calls: calls.clone(),
        }));

        let family_hint = Some("127.0.0.1:0".parse().expect("valid socket addr"));

        #[cfg(target_os = "linux")]
        let _socket = new_udp_socket(None, None, None, true, family_hint)
            .await
            .expect("udp socket should be created");

        #[cfg(not(target_os = "linux"))]
        let _socket = new_udp_socket(None, None, true, family_hint)
            .await
            .expect("udp socket should be created");

        clear_socket_protector();
        assert!(calls.load(Ordering::SeqCst) >= 1);
    }

    /// A non-loopback family hint forces the explicit NIC-binding branch,
    /// while the actual packets stay entirely on localhost. This checks
    /// both socket operations without modifying any system route.
    #[tokio::test]
    async fn s04bx_udp_explicit_nic_also_binds_source_and_sends_with_that_source() {
        let Some(iface) = find_loopback_iface() else {
            eprintln!("skipping S04b-x: loopback interface unavailable");
            return;
        };
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        let hint: SocketAddr = "198.51.100.20:53".parse().unwrap();
        let src: SocketAddr = "127.0.0.1:0".parse().unwrap();
        for iteration in 0u8..32 {
            let socket = new_udp_socket(
                Some(src),
                Some(&iface),
                #[cfg(target_os = "linux")]
                None,
                true,
                Some(hint),
            )
            .await;
            #[cfg(target_os = "linux")]
            let socket = match socket {
                Err(error)
                    if error.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    eprintln!(
                        "skipping S04b-x: Linux SO_BINDTODEVICE needs privilege"
                    );
                    return;
                }
                result => result,
            };
            let socket = socket.expect("explicit NIC and source must both bind");
            let selected_source = socket.local_addr().unwrap();
            assert_eq!(selected_source.ip(), src.ip());
            assert_ne!(selected_source.port(), 0);
            socket.send_to(&[iteration], target).await.unwrap();
            let mut packet = [0u8; 8];
            let (length, actual_sender) = tokio::time::timeout(
                Duration::from_secs(2),
                echo.recv_from(&mut packet),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&packet[..length], &[iteration]);
            assert_eq!(
                actual_sender, selected_source,
                "kernel UDP packet source must equal explicitly bound socket address"
            );
            drop(socket);
        }
    }

    /// Platform-specific observed NIC/source test. No packets are sent to
    /// the nonlocal hint; it is only used to select the socket family and
    /// exercise actual IP_BOUND_IF plus bind(source) on macOS.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn s04bx_macos_real_nic_binds_its_current_ipv4_source_without_egress() {
        use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
        let available = NetworkInterface::show().unwrap();
        let selected =
            available
                .iter()
                .filter(|iface| iface.index != 0)
                .find_map(|iface| {
                    iface.addr.iter().find_map(|address| match address {
                        Addr::V4(v4)
                            if !v4.ip.is_loopback()
                                && !v4.ip.is_link_local()
                                && !v4.ip.is_unspecified()
                                && !v4.ip.is_multicast() =>
                        {
                            Some((iface, v4.ip))
                        }
                        _ => None,
                    })
                });
        let Some((iface, observed_ip)) = selected else {
            eprintln!("skipping S04b-x: no configured non-loopback IPv4 NIC");
            return;
        };
        let bound_iface = OutboundInterface {
            name: iface.name.clone(),
            index: iface.index,
            addr_v4: Some(observed_ip),
            addr_v6: None,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        };
        let source = SocketAddr::from((observed_ip, 0));
        let family_hint = "198.51.100.43:53".parse().unwrap();
        let socket = new_udp_socket(
            Some(source),
            Some(&bound_iface),
            true,
            Some(family_hint),
        )
        .await
        .expect("observed interface and observed source should bind together");
        assert_eq!(socket.local_addr().unwrap().ip(), observed_ip);
        assert_ne!(socket.local_addr().unwrap().port(), 0);
        // An actual packet to the documentation-only hint is intentionally
        // NOT sent: this test proves socket configuration, not physical egress.
    }

    #[tokio::test]
    async fn s04bx_invalid_source_must_fail_even_when_nic_binding_succeeds() {
        let Some(iface) = find_loopback_iface() else {
            eprintln!("skipping S04b-x: loopback interface unavailable");
            return;
        };
        let source: SocketAddr = "192.0.2.231:0".parse().unwrap();
        let target: SocketAddr = "198.51.100.20:53".parse().unwrap();
        let result = new_udp_socket(
            Some(source),
            Some(&iface),
            #[cfg(target_os = "linux")]
            None,
            true,
            Some(target),
        )
        .await;
        #[cfg(target_os = "linux")]
        if result
            .as_ref()
            .err()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        {
            eprintln!("skipping S04b-x: Linux SO_BINDTODEVICE needs privilege");
            return;
        }
        let error = result.expect_err(
            "NIC selection must never mask failure to bind nonexistent source IP",
        );
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::AddrNotAvailable
                    | std::io::ErrorKind::PermissionDenied
            ),
            "unexpected selected-source binding failure: {error}"
        );
    }

    /// Darwin can allocate [::]:0 over an existing IPv4 wildcard socket.
    /// The older socket will then receive this session's IPv4 replies.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn dual_stack_udp_keeps_live_ipv4_ports_exclusive() {
        let occupied: Vec<_> = (0..32)
            .map(|_| std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap())
            .collect();
        let ports: Vec<_> = occupied
            .iter()
            .map(|socket| socket.local_addr().unwrap().port())
            .collect();
        // Exercise the real ephemeral allocator with bounded descriptor use.
        // No traffic is sent to a port belonging to another session.
        for _ in 0..4096 {
            let socket = new_dual_stack_udp_socket(None).unwrap();
            let local = socket.local_addr().unwrap();
            assert!(
                !ports.contains(&local.port()),
                "new UDP association overlaps a live IPv4 port at {local}"
            );
        }
    }

    #[tokio::test]
    async fn dual_stack_no_iface_is_bound_and_sends_ipv4_mapped() {
        let sock = new_dual_stack_udp_socket(
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .expect("failed to create dual-stack socket");

        let local = sock.local_addr().expect("local_addr failed");
        assert_ne!(local.port(), 0, "socket must have a non-zero local port");

        // Hosts without IPv6 support fall back to an IPv4-only socket.
        if !local.is_ipv6() {
            return;
        }

        let echo = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64];
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let dst = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            echo_port,
            0,
            0,
        ));
        sock.send_to(b"ping", dst).await.expect("send_to failed");

        let mut buf = vec![0u8; 64];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("timed out")
                .expect("recv_from failed");
        assert_eq!(&buf[..n], b"ping");
    }

    #[tokio::test]
    async fn dual_stack_with_iface_is_bound() {
        let Some(iface) = find_loopback_iface() else {
            eprintln!("skipping: loopback interface not found");
            return;
        };

        let result = new_dual_stack_udp_socket(
            Some(&iface),
            #[cfg(target_os = "linux")]
            None,
        );

        #[cfg(target_os = "linux")]
        if result.is_err() {
            eprintln!("skipping: SO_BINDTODEVICE requires elevated privileges");
            return;
        }

        let sock = result.expect("failed to create dual-stack socket with iface");
        let local = sock.local_addr().expect("local_addr failed");
        assert_ne!(
            local.port(),
            0,
            "socket must have a non-zero local port even when iface is set"
        );
    }
}
