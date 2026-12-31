use std::{
    collections::HashMap,
    fmt::{Debug, Display},
    io,
    sync::Arc,
};

use async_trait::async_trait;
use erased_serde::Serialize as ErasedSerialize;
use futures::{Sink, Stream};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::error;

use crate::{
    app::{
        dispatcher::{BoxedChainedDatagram, BoxedChainedStream},
        dns::ThreadSafeDNSResolver,
    },
    proxy::datagram::UdpPacket,
    session::Session,
};

use downcast_rs::{Downcast, impl_downcast};

#[cfg(feature = "naive")]
pub mod naive;
#[cfg(feature = "plugin")]
pub mod plugin;
#[cfg(feature = "tuic")]
mod quic_offload;
#[cfg(feature = "shadowquic")]
pub mod shadowquic;
#[cfg(feature = "ssh")]
pub mod ssh;
#[cfg(feature = "tailscale")]
pub mod tailscale;
#[cfg(feature = "onion")]
pub mod tor;
#[cfg(feature = "tsubasa")]
pub mod tsubasa;
#[cfg(feature = "tuic")]
pub mod tuic;
#[cfg(feature = "vmess")]
pub mod vmess;
#[cfg(any(feature = "tuic", feature = "naive"))]
mod wind;
/// The plugins one configuration declares, by the proxy type they provide.
#[cfg(feature = "plugin")]
#[derive(Clone, Default)]
pub struct Plugins {
    by_type: Arc<std::collections::HashMap<String, Arc<plugin::LoadedPlugin>>>,
}

pub mod direct;
pub mod reject;

#[cfg(feature = "anytls")]
pub mod anytls;
pub mod converters;
pub mod datagram;
pub mod group;
#[cfg(feature = "http_port")]
pub mod http;
#[cfg(feature = "hysteria")]
pub mod hysteria2;
pub mod inbound;
#[cfg(feature = "mixed_port")]
pub mod mixed;
#[cfg(all(feature = "redir", target_os = "linux"))]
pub mod redir;
#[cfg(feature = "shadowsocks")]
pub mod shadowsocks;
pub mod socks;
#[cfg(all(feature = "tproxy", target_os = "linux"))]
pub mod tproxy;
#[cfg(feature = "trojan")]
pub mod trojan;
#[cfg(feature = "tun")]
pub mod tun;
pub mod tunnel;
pub mod utils;
pub mod vless;
#[cfg(feature = "wireguard")]
pub mod wg;

mod common;
mod options;
mod transport;

use self::{group::GroupProxyAPIResponse, utils::RemoteConnector};

#[allow(unused_imports)]
pub use group::{fallback, relay, selector, urltest};
pub use options::HandlerCommonOptions;

#[cfg(feature = "http_port")]
#[derive(thiserror::Error, Debug)]
pub enum ProxyError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("proxy error: {0}")]
    General(String),
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[allow(dead_code)]
    #[error("socks5 error: {0}")]
    Socks5(String),
}

#[async_trait]
pub trait OutboundHandler: Sync + Send + Unpin + DialWithConnector + Debug {
    /// The name of the outbound handler
    fn name(&self) -> &str;

    /// The server name of the outbound handler, used for
    /// proxy-server-nameserver resolution.
    fn server_name(&self) -> Option<&str> {
        None
    }

    /// The protocol of the outbound handler
    /// only contains Type information, do not rely on the underlying value
    fn proto(&self) -> OutboundType;

    /// Opt in only if a TCP stream can be opened with an isolated connector
    /// without borrowing a production pool or starting a background relay.
    fn supports_isolated_probe(&self) -> bool {
        false
    }

    /// Whether each datagram must use the destination selected at dial time.
    fn single_udp_destination(&self) -> bool {
        false
    }

    /// whether the outbound handler supports UDP
    async fn support_udp(&self) -> bool {
        false
    }

    /// Drop any reusable network-bound connection owned by this handler so
    /// the next request reconnects on the currently active network. Returns
    /// the number of live cached connections invalidated.
    async fn reset_connection_pool(&self) -> io::Result<u32> {
        Ok(0)
    }

    /// connect to remote target via TCP
    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream>;

    /// Connect using an already selected network path when the handler owns a
    /// directly dialed socket. Protocol handlers that do not own that socket
    /// retain their existing connection behavior.
    async fn connect_stream_with_path_selection(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        _selection: &crate::app::flow::DirectPathSelection,
    ) -> io::Result<BoxedChainedStream> {
        self.connect_stream(sess, resolver).await
    }

    /// Connect with a selected path and return a path confirmed by the socket
    /// connector. Handlers without path-aware dialing must not present a
    /// planned candidate as proof of the interface actually used.
    async fn connect_stream_with_path_selection_result(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        selection: &crate::app::flow::DirectPathSelection,
    ) -> io::Result<(BoxedChainedStream, Option<crate::app::flow::NetworkPathId>)>
    {
        let stream = self
            .connect_stream_with_path_selection(sess, resolver, selection)
            .await?;
        let path_id = stream.network_path_ids().first().cloned();
        Ok((stream, path_id))
    }

    async fn connect_stream_with_connector(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
        _connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        error!("tcp relay not supported for {}", self.proto());
        Err(io::Error::other(format!(
            "tcp relay not supported for {}",
            self.proto()
        )))
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram>;

    /// Connect a datagram socket pinned to a selected direct network path.
    /// Handlers that do not own the target socket keep their current behavior.
    async fn connect_datagram_with_path_selection(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        _selection: &crate::app::flow::DirectPathSelection,
    ) -> io::Result<BoxedChainedDatagram> {
        self.connect_datagram(sess, resolver).await
    }

    /// relay related
    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::None
    }

    async fn connect_datagram_with_connector(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
        _connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedDatagram> {
        Err(io::Error::other(format!(
            "udp relay not supported for {}",
            self.proto()
        )))
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        None
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        None
    }
}

#[async_trait]
pub trait DialWithConnector {
    fn support_dialer(&self) -> Option<&str> {
        None
    }

    /// A fixed server address, used only for matching stored Smart samples.
    /// Dynamic and unknown endpoints cannot import earlier measurements.
    fn fixed_endpoint(&self) -> Option<(std::borrow::Cow<'_, str>, u16)> {
        None
    }

    /// register a dialer for the outbound handler
    /// this must be called before the outbound handler is used
    async fn register_connector(&self, _: Arc<dyn RemoteConnector>) {}
}

pub type AnyOutboundHandler = Arc<dyn OutboundHandler>;

pub enum ConnectorType {
    Tcp,
    All,
    None,
}

pub trait ProxyStream: chimera_reality_core::ProxyStream {}
impl<T> ProxyStream for T where T: chimera_reality_core::ProxyStream {}
pub type AnyStream = Box<dyn ProxyStream>;

pub trait ClientStream: Downcast + AsyncRead + AsyncWrite + Send + Unpin {}
impl<T> ClientStream for T where T: Downcast + AsyncRead + AsyncWrite + Send + Unpin {}
impl_downcast!(ClientStream);

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub enum OutboundType {
    Shadowsocks,
    Naive,
    Plugin,
    Vmess,
    Vless,
    Trojan,
    Anytls,
    #[cfg(feature = "wireguard")]
    WireGuard,
    Tor,
    Tuic,
    #[cfg(feature = "tsubasa")]
    Tsubasa,
    Socks5,
    Hysteria2,
    Ssh,
    Tailscale,
    ShadowQuic,

    #[serde(rename = "URLTest")]
    UrlTest,
    Selector,
    Relay,
    LoadBalance,
    Smart,
    Fallback,

    Direct,
    Reject,
}

impl Display for OutboundType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundType::Shadowsocks => write!(f, "Shadowsocks"),
            OutboundType::Naive => f.write_str("Naive"),
            OutboundType::Plugin => f.write_str("Plugin"),
            OutboundType::Vmess => write!(f, "Vmess"),
            OutboundType::Vless => write!(f, "Vless"),
            OutboundType::Trojan => write!(f, "Trojan"),
            OutboundType::Anytls => write!(f, "AnyTLS"),
            #[cfg(feature = "wireguard")]
            OutboundType::WireGuard => write!(f, "WireGuard"),
            OutboundType::Tor => write!(f, "Tor"),
            OutboundType::Tuic => write!(f, "Tuic"),
            #[cfg(feature = "tsubasa")]
            OutboundType::Tsubasa => f.write_str("Tsubasa"),
            OutboundType::Hysteria2 => write!(f, "Hysteria2"),
            OutboundType::Ssh => write!(f, "ssh"),
            OutboundType::Tailscale => write!(f, "Tailscale"),
            OutboundType::ShadowQuic => write!(f, "ShadowQuic"),
            OutboundType::Socks5 => write!(f, "Socks5"),

            OutboundType::UrlTest => write!(f, "URLTest"),
            OutboundType::Selector => write!(f, "Selector"),
            OutboundType::Relay => write!(f, "Relay"),
            OutboundType::LoadBalance => write!(f, "LoadBalance"),
            OutboundType::Smart => write!(f, "Smart"),
            OutboundType::Fallback => write!(f, "Fallback"),

            OutboundType::Direct => write!(f, "Direct"),
            OutboundType::Reject => write!(f, "Reject"),
        }
    }
}

pub trait InboundDatagram<Item>:
    Stream<Item = Item> + Sink<Item, Error = io::Error> + Send + Sync + Unpin + Debug
{
}

impl<T, U> InboundDatagram<U> for T where
    T: Stream<Item = U> + Sink<U, Error = io::Error> + Send + Sync + Unpin + Debug
{
}

pub type AnyInboundDatagram =
    Box<dyn InboundDatagram<UdpPacket, Error = io::Error, Item = UdpPacket>>;

pub trait OutboundDatagram<Item>:
    Stream<Item = Item> + Sink<Item, Error = io::Error> + Send + Sync + Unpin + 'static
{
}

impl<T, U> OutboundDatagram<U> for T where
    T: Stream<Item = U> + Sink<U, Error = io::Error> + Send + Sync + Unpin + 'static
{
}

pub type AnyOutboundDatagram =
    Box<dyn OutboundDatagram<UdpPacket, Item = UdpPacket, Error = io::Error>>;

/// Plain outbound implements this trait to serialize itself for rest API
/// response.
/// The fields a proxy adds to its API entry, depending on its type. Must not
/// contain passwords, UUIDs or keys: `password` and `private_key` only tell
/// that there is one.
#[derive(Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_sni: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alter_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs: Option<&'static str>,
    /// `true` for Shadowsocks, else the name of the plugin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_relay_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_key_set: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<serde_json::Value>,
}

#[async_trait]
pub trait PlainProxyAPIResponse: OutboundHandler {
    /// used in the API responses.
    fn info(&self) -> ProxyInfo {
        ProxyInfo::default()
    }

    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut fields: HashMap<String, Box<dyn ErasedSerialize + Send>> =
            HashMap::new();
        fields.insert("name".into(), Box::new(self.name().to_owned()));
        fields.insert("type".into(), Box::new(self.proto().to_string()));
        if let Ok(serde_json::Value::Object(info)) =
            serde_json::to_value(self.info())
        {
            for (key, value) in info {
                fields.insert(key, Box::new(value));
            }
        }
        fields
    }
}

#[cfg(any(
    feature = "vmess",
    feature = "tuic",
    feature = "tsubasa",
    feature = "ssh",
    feature = "shadowquic",
    feature = "tailscale",
    feature = "onion",
    feature = "naive",
    feature = "plugin"
))]
async fn chained_stream(
    io: AnyStream,
    name: &str,
    paths: impl IntoIterator<Item = crate::app::flow::NetworkPathId>,
) -> BoxedChainedStream {
    use crate::app::dispatcher::{ChainedStream, ChainedStreamWrapper};
    let chained = ChainedStreamWrapper::new_with_network_path_ids(
        io,
        paths.into_iter().collect(),
    );
    chained.append_to_chain(name).await;
    Box::new(chained)
}

#[cfg(any(
    feature = "vmess",
    feature = "tuic",
    feature = "tsubasa",
    feature = "shadowquic",
    feature = "tailscale",
    feature = "naive",
    feature = "plugin"
))]
async fn chained_datagram(
    io: AnyOutboundDatagram,
    name: &str,
    paths: impl IntoIterator<Item = crate::app::flow::NetworkPathId>,
) -> BoxedChainedDatagram {
    use crate::app::dispatcher::{ChainedDatagram, ChainedDatagramWrapper};
    let chained = ChainedDatagramWrapper::new_with_network_path_ids(
        io,
        paths.into_iter().collect(),
    );
    chained.append_to_chain(name).await;
    Box::new(chained)
}
