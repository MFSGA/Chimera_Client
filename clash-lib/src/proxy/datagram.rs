mod packet;
use crate::session::SocksAddr;
pub(crate) use packet::{PacketDatagram, PacketIo, check_sent};
use std::fmt::{Debug, Display, Formatter};

#[derive(Clone)]
pub struct UdpPacket {
    pub data: Vec<u8>,
    pub src_addr: SocksAddr,
    pub dst_addr: SocksAddr,
    /// Authenticated user name from SS2022 EIH, propagated to the dispatcher
    /// session for per-user traffic attribution. `None` for all other
    /// protocols.
    pub inbound_user: Option<String>,
}

impl Default for UdpPacket {
    fn default() -> Self {
        Self {
            data: Vec::new(),
            src_addr: SocksAddr::any_ipv4(),
            dst_addr: SocksAddr::any_ipv4(),
            inbound_user: None,
        }
    }
}

impl Debug for UdpPacket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpPacket")
            .field("src_addr", &self.src_addr)
            .field("dst_addr", &self.dst_addr)
            .finish()
    }
}

impl Display for UdpPacket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "UDP Packet from {} to {} with {} bytes",
            self.src_addr,
            self.dst_addr,
            self.data.len()
        )
    }
}

impl UdpPacket {
    pub fn new(data: Vec<u8>, src_addr: SocksAddr, dst_addr: SocksAddr) -> Self {
        Self {
            data,
            src_addr,
            dst_addr,
            inbound_user: None,
        }
    }
}

#[cfg(any(
    feature = "tailscale",
    feature = "shadowquic",
    feature = "naive",
    feature = "plugin",
    feature = "tuic"
))]
mod channel;
#[cfg(any(
    feature = "tailscale",
    feature = "shadowquic",
    feature = "naive",
    feature = "plugin",
    feature = "tuic"
))]
pub use channel::ChannelDatagram;

#[cfg(feature = "vmess")]
mod framed;
#[cfg(feature = "vmess")]
pub(crate) use framed::FramedDatagram;
#[cfg(feature = "vmess")]
mod stream_send;
#[cfg(feature = "vmess")]
use stream_send::StreamSendState;
#[cfg(any(
    feature = "tailscale",
    feature = "shadowquic",
    feature = "naive",
    feature = "plugin",
    feature = "tuic",
    feature = "hysteria",
    feature = "vmess"
))]
#[derive(Debug)]
pub(crate) struct SinkClosed {
    message: String,
    /// The error that closed the sink, kept so its type can still be read.
    source: Option<std::sync::Arc<std::io::Error>>,
}

#[cfg(any(
    feature = "tailscale",
    feature = "shadowquic",
    feature = "naive",
    feature = "plugin",
    feature = "tuic",
    feature = "hysteria",
    feature = "vmess"
))]
impl Display for SinkClosed {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.source {
            Some(source) => write!(f, "{}: {source}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

#[cfg(any(
    feature = "tailscale",
    feature = "shadowquic",
    feature = "naive",
    feature = "plugin",
    feature = "tuic",
    feature = "hysteria",
    feature = "vmess"
))]
impl std::error::Error for SinkClosed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|e| e as _)
    }
}

#[cfg(any(
    feature = "tailscale",
    feature = "shadowquic",
    feature = "naive",
    feature = "plugin",
    feature = "tuic",
    feature = "hysteria"
))]
pub(crate) fn sink_closed(
    kind: std::io::ErrorKind,
    msg: impl Into<String>,
) -> std::io::Error {
    std::io::Error::new(
        kind,
        SinkClosed {
            message: msg.into(),
            source: None,
        },
    )
}

/// A sink closed by `source`, with the same kind.
#[cfg(feature = "vmess")]
pub(crate) fn sink_failed(
    message: &str,
    source: std::sync::Arc<std::io::Error>,
) -> std::io::Error {
    std::io::Error::new(
        source.kind(),
        SinkClosed {
            message: message.to_owned(),
            source: Some(source),
        },
    )
}

/// Whether `e` reports a sink that can never send again (see [`SinkClosed`]).
#[cfg(any(
    feature = "plugin",
    all(
        test,
        any(
            feature = "tuic",
            feature = "shadowquic",
            feature = "naive",
            feature = "vmess",
            feature = "tailscale"
        )
    )
))]
pub(crate) fn is_sink_closed(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<SinkClosed>())
}
