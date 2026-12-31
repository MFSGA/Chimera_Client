#[cfg(feature = "shadowquic")]
use shadowquic::config::CongestionControl as SQCongestionControl;
use std::{
    collections::HashMap,
    fmt::{Display, Formatter},
};

use serde::Deserialize;
use serde_yaml::Value;

use crate::{Error, common::utils::default_bool_true, config::utils};

pub const PROXY_DIRECT: &str = "DIRECT";
pub const PROXY_REJECT: &str = "REJECT";
pub const PROXY_GLOBAL: &str = "GLOBAL";

#[allow(clippy::large_enum_variant)]
pub enum OutboundProxy {
    ProxyServer(OutboundProxyProtocol),
    ProxyGroup(OutboundGroupProtocol),
}

impl OutboundProxy {
    pub(crate) fn name(&self) -> String {
        match self {
            OutboundProxy::ProxyServer(s) => s.name().to_string(),
            OutboundProxy::ProxyGroup(g) => g.name().to_string(),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type", remote = "Self")]
#[allow(clippy::large_enum_variant)]
pub enum OutboundProxyProtocol {
    #[serde(rename = "direct")]
    Direct(OutboundDirect),
    #[serde(rename = "reject")]
    Reject(OutboundReject),
    #[cfg(feature = "shadowsocks")]
    #[serde(rename = "ss")]
    Ss(OutboundShadowsocks),
    #[serde(rename = "socks5")]
    Socks5(OutboundSocks5),
    #[cfg(feature = "anytls")]
    #[serde(rename = "anytls")]
    Anytls(OutboundAnytls),

    #[serde(rename = "vless")]
    Vless(OutboundVless),
    #[cfg(feature = "wireguard")]
    #[serde(rename = "wireguard")]
    Wireguard(OutboundWireguard),
    #[cfg(feature = "trojan")]
    #[serde(rename = "trojan")]
    Trojan(OutboundTrojan),
    #[cfg(feature = "hysteria")]
    #[serde(rename = "hysteria2")]
    Hysteria2(OutboundHysteria2),
    #[cfg(feature = "vmess")]
    #[serde(rename = "vmess")]
    Vmess(OutboundVmess),
    #[cfg(feature = "tuic")]
    #[serde(rename = "tuic")]
    Tuic(OutboundTuic),
    #[cfg(feature = "tsubasa")]
    #[serde(rename = "tsubasa")]
    Tsubasa(
        #[serde(deserialize_with = "parse_tsubasa")] tsubasa_wire::profiles::Proxy,
    ),
    #[cfg(feature = "ssh")]
    #[serde(rename = "ssh")]
    Ssh(OutboundSsh),
    #[cfg(feature = "shadowquic")]
    #[serde(rename = "shadowquic")]
    ShadowQuic(OutboundShadowQuic),
    #[cfg(feature = "tailscale")]
    #[serde(rename = "tailscale")]
    Tailscale(OutboundTailscale),
    #[cfg(feature = "onion")]
    #[serde(rename = "tor")]
    Tor(OutboundTor),
    #[cfg(feature = "naive")]
    #[serde(rename = "naive")]
    Naive(OutboundNaive),
    #[cfg(feature = "plugin")]
    #[serde(skip)]
    Plugin(OutboundPlugin),
}

#[cfg(feature = "tsubasa")]
fn parse_tsubasa<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<tsubasa_wire::profiles::Proxy, D::Error> {
    use serde::de::Error as _;
    // A deserializer may include a malformed credential in its error.
    let profile = tsubasa_wire::profiles::Proxy::deserialize(de).map_err(|_| {
        D::Error::custom("invalid Tsubasa fields, check the proxy schema")
    })?;
    profile.validate().map_err(D::Error::custom)?;
    Ok(profile)
}

impl<'de> Deserialize<'de> for OutboundProxyProtocol {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[cfg(feature = "plugin")]
        {
            use serde::de::Error as _;
            let value = Value::deserialize(deserializer)?;
            if let Some(typ) = value.get("type").and_then(Value::as_str)
                && !builtin_types().contains(&typ)
            {
                return OutboundPlugin::from_value(value)
                    .map(OutboundProxyProtocol::Plugin)
                    .map_err(D::Error::custom);
            }
            OutboundProxyProtocol::deserialize(value).map_err(D::Error::custom)
        }
        #[cfg(not(feature = "plugin"))]
        OutboundProxyProtocol::deserialize(deserializer)
    }
}

impl serde::Serialize for OutboundProxyProtocol {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            #[cfg(feature = "plugin")]
            OutboundProxyProtocol::Plugin(p) => p.raw.serialize(serializer),
            _ => OutboundProxyProtocol::serialize(self, serializer),
        }
    }
}

// Keep capability reporting and disabled-feature diagnostics in sync.
// Each tuple contains the YAML type, Cargo feature, and build availability.
pub(crate) const OPTIONAL_OUTBOUNDS: &[(&str, &str, bool)] = &[
    ("ss", "shadowsocks", cfg!(feature = "shadowsocks")),
    ("anytls", "anytls", cfg!(feature = "anytls")),
    ("wireguard", "wireguard", cfg!(feature = "wireguard")),
    ("trojan", "trojan", cfg!(feature = "trojan")),
    ("hysteria2", "hysteria", cfg!(feature = "hysteria")),
    ("vmess", "vmess", cfg!(feature = "vmess")),
    ("tuic", "tuic", cfg!(feature = "tuic")),
    ("tsubasa", "tsubasa", cfg!(feature = "tsubasa")),
    ("ssh", "ssh", cfg!(feature = "ssh")),
    ("shadowquic", "shadowquic", cfg!(feature = "shadowquic")),
    ("tailscale", "tailscale", cfg!(feature = "tailscale")),
    ("tor", "onion", cfg!(feature = "onion")),
    ("naive", "naive", cfg!(feature = "naive")),
];

pub(crate) fn disabled_outbound_feature(protocol: &str) -> Option<&'static str> {
    OPTIONAL_OUTBOUNDS
        .iter()
        .find_map(|&(name, feature, enabled)| {
            (!enabled && name == protocol).then_some(feature)
        })
}

/// All reserved protocol names, including features omitted from this build.
#[cfg(feature = "plugin")]
pub fn builtin_types() -> &'static [&'static str] {
    static TYPES: std::sync::LazyLock<Vec<&str>> = std::sync::LazyLock::new(|| {
        ["direct", "reject", "socks5", "vless"]
            .into_iter()
            .chain(OPTIONAL_OUTBOUNDS.iter().map(|entry| entry.0))
            .collect()
    });
    &TYPES
}

#[cfg(feature = "plugin")]
#[derive(Debug, Clone)]
pub struct OutboundPlugin {
    pub name: String,
    /// The plugin serving this proxy: the entry's `type`.
    pub plugin: String,
    pub server: Option<String>,
    pub connect_via: Option<String>,
    pub raw: Value,
}

#[cfg(feature = "plugin")]
impl OutboundPlugin {
    fn from_value(raw: Value) -> Result<Self, String> {
        // Absent or null is `None`; any other non-string is an error.
        let field = |k: &str| match raw.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("field `{k}` must be a string")),
        };
        let name = field("name")?.ok_or("missing field `name`")?;
        let plugin = field("type")?.ok_or("missing field `type`")?;
        Ok(Self {
            name,
            plugin,
            server: field("server")?,
            connect_via: field("dialer-proxy")?.or(field("connect-via")?),
            raw,
        })
    }
}

impl OutboundProxyProtocol {
    pub(crate) fn server_address(&self) -> Option<&str> {
        match self {
            OutboundProxyProtocol::Direct(_) | OutboundProxyProtocol::Reject(_) => {
                None
            }
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(proxy) => Some(&proxy.common_opts.server),
            OutboundProxyProtocol::Socks5(proxy) => Some(&proxy.common_opts.server),
            #[cfg(feature = "anytls")]
            OutboundProxyProtocol::Anytls(proxy) => Some(&proxy.common_opts.server),
            OutboundProxyProtocol::Vless(proxy) => Some(&proxy.common_opts.server),
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(proxy) => {
                Some(&proxy.common_opts.server)
            }
            #[cfg(feature = "trojan")]
            OutboundProxyProtocol::Trojan(proxy) => Some(&proxy.common_opts.server),
            #[cfg(feature = "hysteria")]
            OutboundProxyProtocol::Hysteria2(proxy) => Some(&proxy.server),
            #[cfg(feature = "vmess")]
            OutboundProxyProtocol::Vmess(p) => Some(&p.common_opts.server),
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(p) => Some(&p.common_opts.server),
            #[cfg(feature = "tsubasa")]
            OutboundProxyProtocol::Tsubasa(p) => Some(&p.server),
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(p) => Some(&p.common_opts.server),
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(p) => Some(&p.common_opts.server),
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(_) => None,
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(_) => None,
            #[cfg(feature = "naive")]
            OutboundProxyProtocol::Naive(p) => Some(&p.common_opts.server),
            #[cfg(feature = "plugin")]
            OutboundProxyProtocol::Plugin(p) => p.server.as_deref(),
        }
    }

    pub(crate) fn type_name(&self) -> &str {
        match self {
            OutboundProxyProtocol::Direct(_) => "direct",
            OutboundProxyProtocol::Reject(_) => "reject",
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(_) => "ss",
            OutboundProxyProtocol::Socks5(_) => "socks5",
            #[cfg(feature = "anytls")]
            OutboundProxyProtocol::Anytls(_) => "anytls",
            OutboundProxyProtocol::Vless(_) => "vless",
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(_) => "wireguard",
            #[cfg(feature = "trojan")]
            OutboundProxyProtocol::Trojan(_) => "trojan",
            #[cfg(feature = "hysteria")]
            OutboundProxyProtocol::Hysteria2(_) => "hysteria2",
            #[cfg(feature = "vmess")]
            OutboundProxyProtocol::Vmess(_) => "vmess",
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(_) => "tuic",
            #[cfg(feature = "tsubasa")]
            OutboundProxyProtocol::Tsubasa(_) => "tsubasa",
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(_) => "ssh",
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(_) => "shadowquic",
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(_) => "tailscale",
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(_) => "tor",
            #[cfg(feature = "naive")]
            OutboundProxyProtocol::Naive(_) => "naive",
            #[cfg(feature = "plugin")]
            OutboundProxyProtocol::Plugin(p) => &p.plugin,
        }
    }

    pub(crate) fn name(&self) -> &str {
        match &self {
            OutboundProxyProtocol::Direct(direct) => &direct.name,
            OutboundProxyProtocol::Reject(reject) => &reject.name,
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(ss) => &ss.common_opts.name,
            OutboundProxyProtocol::Socks5(socks5) => &socks5.common_opts.name,
            #[cfg(feature = "anytls")]
            OutboundProxyProtocol::Anytls(anytls) => &anytls.common_opts.name,
            OutboundProxyProtocol::Vless(vless) => &vless.common_opts.name,
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(wireguard) => {
                &wireguard.common_opts.name
            }
            #[cfg(feature = "trojan")]
            OutboundProxyProtocol::Trojan(trojan) => &trojan.common_opts.name,
            #[cfg(feature = "hysteria")]
            OutboundProxyProtocol::Hysteria2(hysteria2) => &hysteria2.name,
            #[cfg(feature = "vmess")]
            OutboundProxyProtocol::Vmess(p) => &p.common_opts.name,
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(p) => &p.common_opts.name,
            #[cfg(feature = "tsubasa")]
            OutboundProxyProtocol::Tsubasa(p) => &p.name,
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(p) => &p.common_opts.name,
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(p) => &p.common_opts.name,
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(p) => &p.name,
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(p) => &p.name,
            #[cfg(feature = "naive")]
            OutboundProxyProtocol::Naive(p) => &p.common_opts.name,
            #[cfg(feature = "plugin")]
            OutboundProxyProtocol::Plugin(p) => &p.name,
        }
    }

    pub(crate) fn connect_via(&self) -> Option<&str> {
        match self {
            OutboundProxyProtocol::Direct(_) | OutboundProxyProtocol::Reject(_) => {
                None
            }
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(outbound) => {
                outbound.common_opts.connect_via.as_deref()
            }
            OutboundProxyProtocol::Socks5(outbound) => {
                outbound.common_opts.connect_via.as_deref()
            }
            #[cfg(feature = "anytls")]
            OutboundProxyProtocol::Anytls(outbound) => {
                outbound.common_opts.connect_via.as_deref()
            }
            OutboundProxyProtocol::Vless(outbound) => {
                outbound.common_opts.connect_via.as_deref()
            }
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(outbound) => {
                outbound.common_opts.connect_via.as_deref()
            }
            #[cfg(feature = "trojan")]
            OutboundProxyProtocol::Trojan(outbound) => {
                outbound.common_opts.connect_via.as_deref()
            }
            #[cfg(feature = "hysteria")]
            OutboundProxyProtocol::Hysteria2(_) => None,
            #[cfg(feature = "vmess")]
            OutboundProxyProtocol::Vmess(p) => p.common_opts.connect_via.as_deref(),
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(p) => p.common_opts.connect_via.as_deref(),
            #[cfg(feature = "tsubasa")]
            OutboundProxyProtocol::Tsubasa(_) => None,
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(p) => p.common_opts.connect_via.as_deref(),
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(p) => {
                p.common_opts.connect_via.as_deref()
            }
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(p) => p.connect_via.as_deref(),
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(p) => p.connect_via.as_deref(),
            #[cfg(feature = "naive")]
            OutboundProxyProtocol::Naive(p) => p.common_opts.connect_via.as_deref(),
            #[cfg(feature = "plugin")]
            OutboundProxyProtocol::Plugin(p) => p.connect_via.as_deref(),
        }
    }
}

#[cfg(feature = "naive")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundNaive {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    #[serde(deserialize_with = "utils::deserialize_text")]
    pub username: String,
    #[serde(deserialize_with = "utils::deserialize_text")]
    pub password: String,
    /// HTTP/2 by default; QUIC when true.
    #[serde(default)]
    pub quic: bool,
    pub concurrency: Option<u32>,
    pub congestion_controller: Option<String>,
    /// File path or inline PEM containing trusted server CA certificates.
    pub ca_cert: Option<String>,
    pub cronet_lib_path: Option<String>,
    /// CONNECT deadline in milliseconds, including engine initialization.
    pub request_timeout: Option<u64>,
    /// UoT v2 requires a compatible server and is opt-in.
    #[serde(default)]
    pub udp: bool,
    /// Recognized so unsupported TLS bypasses/overrides cannot be ignored.
    pub skip_cert_verify: Option<bool>,
    pub sni: Option<String>,
}

#[cfg(feature = "vmess")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundVmess {
    pub alpn: Option<Vec<String>>,
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub uuid: String,
    #[serde(alias = "alterId")]
    pub alter_id: u16,
    pub cipher: Option<String>,
    pub udp: Option<bool>,
    pub tls: Option<bool>,
    pub skip_cert_verify: Option<bool>,
    /// SHA-256 of the server's certificate in hex. It may be self-signed then.
    pub fingerprint: Option<String>,
    #[serde(alias = "servername")]
    pub server_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_network")]
    pub network: Option<String>,
    pub ws_opts: Option<WsOpt>,
    pub h2_opts: Option<H2Opt>,
    pub grpc_opts: Option<GrpcOpt>,
    #[serde(alias = "splithttp-opts")]
    pub xhttp_opts: Option<XhttpOpt>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
}

#[cfg(feature = "onion")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundTor {
    pub name: String,
    #[serde(alias = "dialer-proxy", skip_serializing_if = "Option::is_none")]
    pub connect_via: Option<String>,
    pub interface: Option<String>,
    pub routing_mark: Option<u32>,
}

#[cfg(feature = "tuic")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundTuic {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub uuid: uuid::Uuid,
    #[serde(deserialize_with = "utils::deserialize_text")]
    pub password: String,
    /// override field 'server' dns record
    pub ip: Option<String>,
    pub heartbeat_interval: Option<u64>,
    /// h3
    pub alpn: Option<Vec<String>>,
    pub disable_sni: Option<bool>,
    pub reduce_rtt: Option<bool>,
    /// millis
    pub request_timeout: Option<u64>,
    pub udp_relay_mode: Option<String>,
    pub congestion_controller: Option<String>,
    /// bytes
    pub max_udp_relay_packet_size: Option<u64>,
    pub fast_open: Option<bool>,
    pub skip_cert_verify: Option<bool>,
    pub max_open_stream: Option<u64>,
    pub sni: Option<String>,
    /// millis
    pub gc_interval: Option<u64>,
    /// millis
    pub gc_lifetime: Option<u64>,
    pub send_window: Option<u64>,
    pub receive_window: Option<u64>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
}

#[cfg(feature = "shadowquic")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundShadowQuic {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    /// jls password, must be the same as the server
    #[serde(deserialize_with = "utils::deserialize_text")]
    pub password: String,
    /// jls username, must be the same as the server
    #[serde(deserialize_with = "utils::deserialize_text")]
    pub username: String,
    /// server name, must be the same as the server jls_upstream
    /// domain name
    pub server_name: String,
    /// alpn, default to "h3"
    pub alpn: Option<Vec<String>>,
    /// initial mtu, must be larger than min mtu, at least to be 1200.
    /// 1400 is recommended for high packet loss network. default to be 1300
    pub initial_mtu: Option<u16>,
    /// congestion control, default to "bbr"
    pub congestion_control: Option<SQCongestionControl>, // bbr, new-reno, cubic
    /// set to true to enable zero rtt, default to true
    pub zero_rtt: Option<bool>,
    /// if true, use quic stream to send UDP, otherwise use quic datagram
    /// extension, similar to native UDP in TUIC
    pub over_stream: Option<bool>,
    /// minimum mtu, must be smaller than initial mtu, at least to be 1200.
    /// 1400 is recommended for high packet loss network. default to be 1290
    pub min_mtu: Option<u16>,
    /// keep alive interval in milliseconds
    /// 0 means disable keep alive, should be smaller than 30_000(idle time)
    pub keep_alive_interval: Option<u32>,
    /// Generalized Segmentation Offload for QUIC udp connection, default to
    /// true.
    pub gso: Option<bool>,
    /// MTU discovery for QUIC connection, default to true. If false, will use
    /// initial mtu as fixed mtu. This is useful for network with stable MTU
    /// and high packet loss.
    pub mtu_discovery: Option<bool>,
}

#[cfg(feature = "ssh")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundSsh {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    #[serde(deserialize_with = "utils::deserialize_text")]
    pub username: String,
    #[serde(default, deserialize_with = "utils::deserialize_text")]
    pub password: Option<String>,
    pub private_key: Option<String>,
    #[serde(default, deserialize_with = "utils::deserialize_text")]
    pub private_key_passphrase: Option<String>,
    /// Public keys to accept from the server. Any is accepted if not set.
    pub host_key: Option<Vec<String>>,
    pub host_key_algorithms: Option<Vec<String>>,
    pub totp_opt: Option<TotpOption>,
}

#[cfg(feature = "tailscale")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundTailscale {
    pub name: String,
    #[serde(alias = "dialer-proxy", skip_serializing_if = "Option::is_none")]
    pub connect_via: Option<String>,
    pub state_dir: Option<String>,
    pub auth_key: Option<String>,
    pub hostname: Option<String>,
    pub control_url: Option<String>,
    pub client_name: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
}

#[cfg(feature = "tailscale")]
impl OutboundTailscale {
    /// Resolve a relative `state_dir` against `cwd` so that configs can use
    /// portable relative paths (e.g. `state-dir: "tailscale"`) instead of
    /// platform-specific absolute paths.
    ///
    /// `cwd` is normally the absolute directory containing the config file.
    /// Relative `cwd` values (such as the default `.`) are made absolute
    /// against the process working directory when possible, so the resolved
    /// path does not depend on the working directory at open time.
    ///
    /// Because `state_dir` is a `String`, non-UTF-8 paths are converted
    /// lossily; prefer a UTF-8 working directory to avoid silent corruption.
    pub fn resolve_state_dir(&mut self, cwd: &std::path::Path) {
        if let Some(ref state_dir) = self.state_dir {
            let path = std::path::Path::new(state_dir);
            if path.is_relative() {
                let cwd =
                    std::path::absolute(cwd).unwrap_or_else(|_| cwd.to_path_buf());
                self.state_dir = Some(cwd.join(path).to_string_lossy().into_owned());
            }
        }
    }
}

#[cfg(feature = "ssh")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "kebab-case")]
pub enum TotpOption {
    OtpAuth(String),
    Common(Totp),
}

#[cfg(feature = "ssh")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct Totp {
    pub secret: String,
    pub screw: u8,
    pub step: u64,
    pub digits: usize,
    pub algorithm: totp_rs::Algorithm,
}

impl TryFrom<HashMap<String, Value>> for OutboundProxyProtocol {
    type Error = crate::Error;

    fn try_from(mapping: HashMap<String, Value>) -> Result<Self, Self::Error> {
        if let Some(protocol) = mapping.get("type").and_then(Value::as_str)
            && let Some(feature) = disabled_outbound_feature(protocol)
        {
            return Err(Error::InvalidConfig(format!(
                "{protocol} requires the '{feature}' feature"
            )));
        }
        let name = mapping
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or(Error::InvalidConfig(
                "missing field `name` in outbound proxy protocol".to_owned(),
            ))?
            .to_owned();
        let mut yaml_mapping = serde_yaml::Mapping::new();
        for (key, value) in mapping {
            yaml_mapping.insert(Value::String(key), value);
        }
        serde_yaml::from_value(Value::Mapping(yaml_mapping))
            .map_err(map_serde_error(name))
    }
}

impl Display for OutboundProxyProtocol {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundProxyProtocol::Direct(_) => write!(f, "{PROXY_DIRECT}"),
            OutboundProxyProtocol::Reject(_) => write!(f, "{PROXY_REJECT}"),
            #[cfg(feature = "shadowsocks")]
            OutboundProxyProtocol::Ss(_) => write!(f, "Shadowsocks"),
            OutboundProxyProtocol::Socks5(_) => write!(f, "Socks5"),
            #[cfg(feature = "anytls")]
            OutboundProxyProtocol::Anytls(_) => write!(f, "AnyTLS"),
            OutboundProxyProtocol::Vless(_) => write!(f, "Vless"),
            #[cfg(feature = "wireguard")]
            OutboundProxyProtocol::Wireguard(_) => write!(f, "Wireguard"),
            #[cfg(feature = "trojan")]
            OutboundProxyProtocol::Trojan(_) => write!(f, "Trojan"),
            #[cfg(feature = "hysteria")]
            OutboundProxyProtocol::Hysteria2(_) => write!(f, "Hysteria2"),
            #[cfg(feature = "vmess")]
            OutboundProxyProtocol::Vmess(_) => f.write_str("Vmess"),
            #[cfg(feature = "tuic")]
            OutboundProxyProtocol::Tuic(_) => f.write_str("Tuic"),
            #[cfg(feature = "tsubasa")]
            OutboundProxyProtocol::Tsubasa(_) => f.write_str("Tsubasa"),
            #[cfg(feature = "ssh")]
            OutboundProxyProtocol::Ssh(_) => f.write_str("Ssh"),
            #[cfg(feature = "shadowquic")]
            OutboundProxyProtocol::ShadowQuic(_) => f.write_str("ShadowQuic"),
            #[cfg(feature = "tailscale")]
            OutboundProxyProtocol::Tailscale(_) => f.write_str("Tailscale"),
            #[cfg(feature = "onion")]
            OutboundProxyProtocol::Tor(_) => f.write_str("Tor"),
            #[cfg(feature = "naive")]
            OutboundProxyProtocol::Naive(_) => f.write_str("Naive"),
            #[cfg(feature = "plugin")]
            OutboundProxyProtocol::Plugin(p) => f.write_str(&p.plugin),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundDirect {
    pub name: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundReject {
    pub name: String,
}

#[cfg(feature = "shadowsocks")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundShadowsocks {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_bool_true")]
    pub udp: bool,
    pub plugin: Option<String>,
    pub plugin_opts: Option<HashMap<String, serde_yaml::Value>>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundSocks5 {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub username: Option<String>,
    pub password: Option<String>,
    #[cfg(feature = "tls")]
    #[serde(default = "Default::default")]
    pub tls: bool,
    #[cfg(feature = "tls")]
    pub sni: Option<String>,
    #[cfg(feature = "tls")]
    #[serde(default = "Default::default")]
    pub skip_cert_verify: bool,
    #[serde(default = "default_bool_true")]
    pub udp: bool,
}

#[cfg(feature = "anytls")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundAnytls {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub password: String,
    pub alpn: Option<Vec<String>>,
    pub sni: Option<String>,
    pub skip_cert_verify: Option<bool>,
    pub fingerprint: Option<String>,
    pub client_fingerprint: Option<String>,
    pub udp: Option<bool>,
    pub idle_session_check_interval: Option<u64>,
    pub idle_session_timeout: Option<u64>,
    pub min_idle_session: Option<u64>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls-key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls-cert`.
    pub tls_key: Option<String>,
}

fn deserialize_optional_string_or_integer<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum StringOrInteger {
        String(String),
        Integer(u64),
    }

    Ok(Option::<StringOrInteger>::deserialize(deserializer)?.map(
        |value| match value {
            StringOrInteger::String(value) => value,
            StringOrInteger::Integer(value) => value.to_string(),
        },
    ))
}

fn deserialize_optional_string_or_signed_integer<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum StringOrInteger {
        String(String),
        Integer(i64),
    }

    Ok(Option::<StringOrInteger>::deserialize(deserializer)?.map(
        |value| match value {
            StringOrInteger::String(value) => value,
            StringOrInteger::Integer(value) => value.to_string(),
        },
    ))
}

fn deserialize_optional_string_or_singleton_vec<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        String(String),
        Vec(Vec<String>),
    }

    match Option::<StringOrVec>::deserialize(deserializer)? {
        None => Ok(None),
        Some(StringOrVec::String(value)) => Ok(Some(value)),
        Some(StringOrVec::Vec(values)) => match values.as_slice() {
            [] => Ok(None),
            [value] => Ok(Some(value.clone())),
            _ => Err(serde::de::Error::custom(
                "xhttp host accepts a string or a single-element sequence",
            )),
        },
    }
}

pub fn map_serde_error(
    name: String,
) -> impl FnOnce(serde_yaml::Error) -> crate::Error {
    move |x| {
        if let Some(loc) = x.location() {
            Error::InvalidConfig(format!(
                "invalid config for {} at line {}, column {} while parsing {}",
                name,
                loc.line(),
                loc.column(),
                name
            ))
        } else {
            Error::InvalidConfig(format!("error while parsing  {name}: {x}"))
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct CommonConfigOptions {
    pub name: String,
    pub server: String,
    pub port: u16,
    /// this can be a proxy name or a group name
    /// can't be a name in a proxy provider
    /// only applies to raw proxy, i.e. applying this to a proxy group does
    /// nothing
    #[serde(alias = "dialer-proxy")]
    pub connect_via: Option<String>,
}

#[cfg(any(
    feature = "tuic",
    feature = "shadowquic",
    feature = "naive",
    feature = "tailscale",
    feature = "onion"
))]
pub(crate) fn reject_dialer(
    protocol: &str,
    connect_via: Option<&str>,
) -> Result<(), Error> {
    if connect_via.is_some() {
        return Err(Error::InvalidConfig(format!(
            "{protocol}: connect-via/dialer-proxy is not supported"
        )));
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
#[allow(dead_code)]
pub struct WsOpt {
    pub path: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub max_early_data: Option<i32>,
    pub early_data_header_name: Option<String>,
    pub v2ray_http_upgrade: Option<bool>,
    pub v2ray_http_upgrade_fast_open: Option<bool>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
#[allow(dead_code)]
pub struct H2Opt {
    pub host: Option<Vec<String>>,
    pub path: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
#[allow(dead_code)]
pub struct GrpcOpt {
    pub grpc_service_name: Option<String>,
    pub grpc_user_agent: Option<String>,
    pub ping_interval: Option<u64>,
    pub max_connections: Option<u64>,
    pub min_streams: Option<u64>,
    pub max_streams: Option<u64>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct XhttpDownloadTlsSettings {
    #[serde(alias = "serverName")]
    pub server_name: Option<String>,
    #[serde(alias = "allowInsecure")]
    pub insecure: Option<bool>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct XhttpReuseSettings {
    #[serde(default, deserialize_with = "deserialize_optional_string_or_integer")]
    pub max_concurrency: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string_or_integer")]
    pub max_connections: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string_or_integer")]
    pub c_max_reuse_times: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string_or_integer")]
    pub h_max_request_times: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string_or_integer")]
    pub h_max_reusable_secs: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_string_or_signed_integer"
    )]
    pub h_keep_alive_period: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct XhttpDownloadXhttpSettings {
    pub path: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_string_or_singleton_vec"
    )]
    pub host: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub mode: Option<String>,
    pub reuse_settings: Option<XhttpReuseSettings>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct XhttpExtra {
    pub headers: Option<HashMap<String, String>>,
    #[serde(alias = "downloadSettings")]
    pub download_settings: Option<XhttpDownloadSettings>,
    #[serde(alias = "noGRPCHeader")]
    pub no_grpc_header: Option<bool>,
    #[serde(alias = "scMaxEachPostBytes")]
    pub sc_max_each_post_bytes: Option<usize>,
    #[serde(alias = "scMinPostsIntervalMs")]
    pub sc_min_posts_interval_ms: Option<u64>,
}

fn default_xhttp_network() -> String {
    "xhttp".to_owned()
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct XhttpDownloadSettings {
    #[serde(default, alias = "server")]
    pub address: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default = "default_xhttp_network")]
    pub network: String,
    pub security: Option<String>,
    pub tls: Option<bool>,
    pub alpn: Option<Vec<String>>,
    pub skip_cert_verify: Option<bool>,
    pub name_cert_verify: Option<String>,
    pub fingerprint: Option<String>,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    pub client_fingerprint: Option<String>,
    pub reality_opts: Option<OutboundTrojanRealityOpts>,
    #[serde(alias = "servername", alias = "serverName")]
    pub server_name: Option<String>,
    pub sni: Option<String>,
    pub path: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_string_or_singleton_vec"
    )]
    pub host: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub reuse_settings: Option<XhttpReuseSettings>,
    #[serde(alias = "tlsSettings")]
    pub tls_settings: Option<XhttpDownloadTlsSettings>,
    #[serde(alias = "xhttpSettings")]
    pub xhttp_settings: Option<XhttpDownloadXhttpSettings>,
}

pub type XhttpUploadSettings = XhttpDownloadSettings;

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct XhttpOpt {
    pub path: Option<String>,
    pub mode: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_string_or_singleton_vec"
    )]
    pub host: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    #[serde(alias = "noGRPCHeader")]
    pub no_grpc_header: Option<bool>,
    pub sc_max_each_post_bytes: Option<usize>,
    pub sc_min_posts_interval_ms: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_optional_string_or_integer")]
    pub x_padding_bytes: Option<String>,
    pub x_padding_obfs_mode: Option<bool>,
    pub x_padding_key: Option<String>,
    pub x_padding_header: Option<String>,
    pub x_padding_placement: Option<String>,
    pub x_padding_method: Option<String>,
    pub reuse_settings: Option<XhttpReuseSettings>,
    pub extra: Option<XhttpExtra>,
    #[serde(alias = "uploadSettings")]
    pub upload_settings: Option<XhttpUploadSettings>,
    #[serde(alias = "downloadSettings")]
    pub download_settings: Option<XhttpDownloadSettings>,
    pub download_mode: Option<String>,
    pub upload_mode: Option<String>,
    pub session_placement: Option<String>,
    pub session_key: Option<String>,
    pub session_table: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string_or_integer")]
    pub session_length: Option<String>,
    pub seq_placement: Option<String>,
    pub seq_key: Option<String>,
    pub uplink_http_method: Option<String>,
    pub uplink_data_placement: Option<String>,
    pub uplink_data_key: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string_or_integer")]
    pub uplink_chunk_size: Option<String>,
    pub max_each_post_bytes: Option<usize>,
    pub max_buffered_posts: Option<usize>,
    pub session_ttl: Option<u64>,
}

/// Mihomo smux compatibility placeholder; no stream multiplexing is enabled.
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct SmuxCompat {
    pub enabled: Option<bool>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundVless {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub uuid: String,
    /// Mihomo UDP packet encoding. `xudp` uses VLESS Mux command framing.
    pub packet_encoding: Option<String>,
    /// Mihomo stream multiplexing settings. Parsed but not applied at runtime.
    pub smux: Option<SmuxCompat>,
    /// VLESS native encryption client configuration.
    pub encryption: Option<String>,
    pub udp: Option<bool>,
    pub tls: Option<bool>,
    pub alpn: Option<Vec<String>>,
    pub skip_cert_verify: Option<bool>,
    pub name_cert_verify: Option<String>,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    #[serde(alias = "servername", alias = "serverName")]
    pub server_name: Option<String>,
    pub sni: Option<String>,
    #[serde(default, deserialize_with = "deserialize_network")]
    pub network: Option<String>,
    pub h2_opts: Option<H2Opt>,
    #[serde(alias = "xhttpOpts", alias = "splithttp-opts")]
    pub xhttp_opts: Option<XhttpOpt>,
    #[cfg(feature = "ws")]
    pub ws_opts: Option<WsOpt>,
    pub grpc_opts: Option<GrpcOpt>,
    #[serde(alias = "realityOpts")]
    pub reality_opts: Option<OutboundTrojanRealityOpts>,
    pub flow: Option<String>,
    /// TLS certificate SHA-256 fingerprint pin.
    pub fingerprint: Option<String>,
    /// TLS ClientHello/uTLS-style fingerprint selection.
    pub client_fingerprint: Option<String>,
}

#[cfg(feature = "wireguard")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundWireguard {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub private_key: String,
    pub public_key: String,
    #[serde(alias = "preshared-key")]
    pub pre_shared_key: Option<String>,
    pub mtu: Option<u16>,
    pub udp: Option<bool>,
    pub ip: String,
    pub ipv6: Option<String>,
    pub remote_dns_resolve: Option<bool>,
    pub dns: Option<Vec<String>>,
    pub allowed_ips: Option<Vec<String>>,
    pub reserved_bits: Option<Vec<u8>>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(tag = "type")]
pub enum OutboundGroupProtocol {
    #[serde(rename = "url-test")]
    UrlTest(OutboundGroupUrlTest),
    #[serde(rename = "smart")]
    Smart(OutboundGroupSmart),
    #[serde(rename = "fallback")]
    Fallback(OutboundGroupFallback),
    #[serde(rename = "load-balance")]
    LoadBalance(OutboundGroupLoadBalance),
    #[serde(rename = "relay")]
    Relay(OutboundGroupRelay),
    #[serde(rename = "select")]
    Select(OutboundGroupSelect),
}

/// Only used statically in config parsing.
/// Runtime access is done via the `try_as_group_handler`.
impl OutboundGroupProtocol {
    /// Returns the name of the group.
    pub fn name(&self) -> &str {
        match &self {
            OutboundGroupProtocol::UrlTest(g) => &g.name,
            OutboundGroupProtocol::Fallback(g) => &g.name,
            OutboundGroupProtocol::LoadBalance(g) => &g.name,
            OutboundGroupProtocol::Relay(g) => &g.name,
            OutboundGroupProtocol::Smart(g) => &g.name,
            OutboundGroupProtocol::Select(g) => &g.name,
        }
    }

    /// Returns the proxies in the group, if any.
    pub fn proxies(&self) -> Option<&Vec<String>> {
        match &self {
            OutboundGroupProtocol::Relay(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::Select(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::UrlTest(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::Fallback(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::LoadBalance(g) => g.proxies.as_ref(),
            OutboundGroupProtocol::Smart(g) => g.proxies.as_ref(),
        }
    }

    /// Returns the proxy providers referenced by the group, if any.
    pub fn use_providers(&self) -> Option<&Vec<String>> {
        match self {
            OutboundGroupProtocol::Relay(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::Select(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::UrlTest(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::Fallback(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::LoadBalance(g) => g.use_provider.as_ref(),
            OutboundGroupProtocol::Smart(g) => g.use_provider.as_ref(),
        }
    }
}

/// Conservative Smart baseline. Advanced ML/ASN policies must not be ignored.
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct OutboundGroupSmart {
    pub name: String,
    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,
    pub url: Option<String>,
    pub interval: Option<u64>,
    pub lazy: Option<bool>,
    pub tolerance: Option<u16>,
    pub icon: Option<String>,
    pub udp: Option<bool>,
    pub uselightgbm: Option<bool>,
    pub collectdata: Option<bool>,
    pub prefer_asn: Option<bool>,
    pub policy_priority: Option<String>,
    pub sample_rate: Option<f64>,
}

impl OutboundGroupSmart {
    pub fn validate(&self) -> Result<(), crate::Error> {
        if self.uselightgbm == Some(true)
            || self.collectdata == Some(true)
            || self.prefer_asn == Some(true)
            || self.policy_priority.is_some()
            || self.sample_rate.is_some()
        {
            return Err(crate::Error::InvalidConfig(format!(
                "smart group `{}` requires unsupported ML/ASN/weighted selection options",
                self.name
            )));
        }
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupUrlTest {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,

    pub url: String,
    #[serde(deserialize_with = "utils::deserialize_u64")]
    pub interval: u64,
    pub lazy: Option<bool>,
    pub tolerance: Option<u16>,
    pub icon: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupFallback {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,

    pub url: String,
    #[serde(deserialize_with = "utils::deserialize_u64")]
    pub interval: u64,
    pub lazy: Option<bool>,
    pub icon: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupLoadBalance {
    pub name: String,
    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,
    pub url: String,
    #[serde(deserialize_with = "utils::deserialize_u64")]
    pub interval: u64,
    pub lazy: Option<bool>,
    pub udp: Option<bool>,
    #[serde(default)]
    pub strategy: LoadBalanceStrategy,
    pub icon: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, Default)]
pub enum LoadBalanceStrategy {
    #[default]
    #[serde(rename = "round-robin")]
    RoundRobin,
    #[serde(rename = "consistent-hashing")]
    ConsistentHashing,
    #[serde(rename = "sticky-session")]
    StickySession,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupSelect {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,
    pub udp: Option<bool>,

    pub url: Option<String>,
    pub icon: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct OutboundGroupRelay {
    pub name: String,

    pub proxies: Option<Vec<String>>,
    #[serde(rename = "use")]
    pub use_provider: Option<Vec<String>>,

    pub url: Option<String>,
    pub icon: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
#[serde(rename_all = "kebab-case")]
pub enum OutboundProxyProviderDef {
    Http(OutboundHttpProvider),
    File(OutboundFileProvider),
}

impl OutboundProxyProviderDef {
    pub fn set_name(&mut self, name: String) {
        match self {
            OutboundProxyProviderDef::Http(p) => p.name = name,
            OutboundProxyProviderDef::File(p) => p.name = name,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundHttpProvider {
    #[serde(skip)]
    pub name: String,
    pub url: String,
    pub interval: u64,
    pub path: String,
    pub health_check: HealthCheck,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundFileProvider {
    #[serde(skip)]
    pub name: String,
    pub path: String,
    pub interval: Option<u64>,
    #[serde(default)]
    pub health_check: HealthCheck,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
#[serde(rename_all = "kebab-case")]
pub struct HealthCheck {
    pub enable: Option<bool>,
    pub url: Option<String>,
    pub interval: Option<u64>,
    pub lazy: Option<bool>,
    #[serde(rename = "type", default)]
    pub probe: HealthCheckProbe,
    pub minimum_bytes: Option<usize>,
    pub minimum_events: Option<usize>,
    pub maximum_first_byte_ms: Option<u64>,
    pub expect_echo: Option<String>,
    pub timeout: Option<u64>,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq,
)]
#[serde(rename_all = "kebab-case")]
pub enum HealthCheckProbe {
    #[default]
    Http,
    Download,
    Sse,
    Websocket,
}

#[cfg(feature = "trojan")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundTrojan {
    #[serde(flatten)]
    pub common_opts: CommonConfigOptions,
    pub password: String,
    pub alpn: Option<Vec<String>>,
    pub sni: Option<String>,
    pub skip_cert_verify: Option<bool>,
    pub udp: Option<bool>,
    pub network: Option<String>,
    /// Accepted for Mihomo compatibility; ClientHello impersonation is not implemented.
    pub client_fingerprint: Option<String>,
    pub grpc_opts: Option<GrpcOpt>,
    #[cfg(feature = "ws")]
    pub ws_opts: Option<WsOpt>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundTrojanRealityOpts {
    #[serde(alias = "publicKey")]
    pub public_key: String,
    #[serde(alias = "shortId")]
    pub short_id: Option<String>,
    /// Explicit opt-in for hybrid REALITY X25519MLKEM768; disabled by default
    /// for compatibility with existing REALITY servers.
    #[serde(default, alias = "supportX25519MLKEM768")]
    pub support_x25519mlkem768: bool,
}

#[cfg(feature = "hysteria")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct OutboundHysteria2 {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub ports: Option<String>,
    pub password: String,
    pub obfs: Option<Hysteria2Obfs>,
    pub obfs_password: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub up: Option<u64>,
    pub down: Option<u64>,
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    pub ca: Option<String>,
    pub ca_str: Option<String>,
    pub fingerprint: Option<String>,
    /// Accepted for Mihomo compatibility; ClientHello impersonation is not implemented.
    pub client_fingerprint: Option<String>,
    pub udp_mtu: Option<u32>,
    pub disable_mtu_discovery: Option<bool>,
    pub cwnd: Option<u64>,
    /// Number of authenticated Hysteria2 QUIC connections. Defaults to 1 for
    /// compatibility; use 2 for higher throughput with concurrent TCP streams.
    #[serde(default)]
    pub quic_connections: Option<u8>,
    /// Optional OS UDP receive buffer size in bytes for HY2 endpoint sockets.
    /// On Linux, a direct connection with at least two QUIC connections
    /// requests 1 MiB by default when this field and port hopping are unset.
    #[serde(default)]
    pub udp_recv_buffer_size: Option<usize>,
}

#[cfg(feature = "hysteria")]
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Hysteria2Obfs {
    Salamander,
}

#[cfg(test)]
mod tests {
    use super::{HealthCheck, HealthCheckProbe, OutboundProxyProtocol};
    use std::collections::HashMap;

    #[test]
    fn tsubasa_config_obeys_feature_and_validates_before_dial() {
        let proxy = "{type: tsubasa, name: demo, server: 127.0.0.1, port: 443, password: sample}";
        let parse =
            |s: &str| crate::Config::Str(format!("proxies: [{s}]")).try_parse();
        #[cfg(not(feature = "tsubasa"))]
        {
            let err = parse(proxy).err().expect("disabled outbound").to_string();
            assert!(err.contains("requires the 'tsubasa' feature"), "{err}");
            assert!(!err.contains("sample"));
        }
        #[cfg(feature = "tsubasa")]
        {
            parse(proxy).expect("minimal profile");
            let bad = proxy.replace("sample", "[secret-marker]");
            let err = parse(&bad).err().expect("invalid password type");
            assert!(!err.to_string().contains("secret-marker"));
            for field in [
                "paths: 0",
                "mtu: 2049",
                "dialer-proxy: DIRECT",
                "fec-gen: 3",
            ] {
                assert!(
                    parse(&proxy.replace('}', &format!(", {field}}}"))).is_err(),
                    "{field}"
                );
            }
        }
    }

    #[test]
    fn yaml_compat_converts_dynamic_proxy_mapping() {
        let fields = HashMap::from([
            (
                "type".to_owned(),
                serde_yaml::Value::String("direct".to_owned()),
            ),
            (
                "name".to_owned(),
                serde_yaml::Value::String("yaml-compat-direct".to_owned()),
            ),
        ]);
        let outbound = OutboundProxyProtocol::try_from(fields)
            .expect("dynamic YAML mapping should deserialize");
        assert_eq!(outbound.name(), "yaml-compat-direct");
    }

    #[test]
    fn smart_group_parses_basic_config_but_rejects_unsupported_advanced_options() {
        use super::OutboundGroupProtocol;

        let parsed: OutboundGroupProtocol = serde_yaml::from_str(
            "type: smart\nname: latency-smart\nproxies: [A, B]\nuse: [pool]\ninterval: 120\ntolerance: 30\n",
        )
        .expect("basic Smart YAML should parse");
        let OutboundGroupProtocol::Smart(smart) = parsed else {
            panic!("Smart group must retain its protocol");
        };
        smart
            .validate()
            .expect("basic Smart mode should be supported");
        assert_eq!(
            smart.proxies.as_deref(),
            Some(&["A".to_owned(), "B".to_owned()][..])
        );
        assert_eq!(
            smart.use_provider.as_deref(),
            Some(&["pool".to_owned()][..])
        );
        assert_eq!(smart.interval, Some(120));

        for setting in [
            "uselightgbm: true",
            "collectdata: true",
            "prefer-asn: true",
            "policy-priority: 'premium:1.2'",
            "sample-rate: 0.5",
        ] {
            let yaml =
                format!("type: smart\nname: unsupported\nproxies: [A]\n{setting}\n");
            let parsed: OutboundGroupProtocol =
                serde_yaml::from_str(&yaml).expect("recognized Smart setting");
            let OutboundGroupProtocol::Smart(smart) = parsed else {
                panic!("Smart group");
            };
            assert!(
                smart.validate().is_err(),
                "unsupported option {setting} must not be silently ignored"
            );
        }

        let err = serde_yaml::from_str::<OutboundGroupProtocol>(
            "type: smart\nname: strict\nproxies: [A]\nfuture-ml-setting: true\n",
        )
        .expect_err("unknown smart options must not be ignored");
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn smart_group_reaches_internal_config_from_synthetic_yaml() {
        use super::{OutboundGroupProtocol, OutboundProxy};

        let yaml = r#"
mixed-port: 0
mode: rule
log-level: error
mmdb: null
dns:
  enable: false
tun:
  enable: false
proxies:
  - {name: child, type: direct}
proxy-groups:
  - name: SMART
    type: smart
    proxies: [child]
    tolerance: 25
rules: []
"#;
        let config = crate::Config::Str(yaml.to_owned())
            .try_parse()
            .expect("synthetic Smart config should parse offline");
        let OutboundProxy::ProxyGroup(OutboundGroupProtocol::Smart(smart)) = config
            .proxy_groups
            .get("SMART")
            .expect("Smart group in internal config")
        else {
            panic!("Smart type must reach the runtime config");
        };
        smart
            .validate()
            .expect("basic Smart options should be accepted");
        assert_eq!(smart.tolerance, Some(25));
        assert_eq!(smart.proxies.as_deref(), Some(&["child".to_owned()][..]));
    }

    #[test]
    fn download_health_check_config_parses() {
        let health: HealthCheck = serde_yaml::from_str(
            r#"
enable: true
url: https://probe.example/64k.bin
interval: 300
timeout: 10
type: download
minimum-bytes: 65536
"#,
        )
        .expect("health check config should parse");

        assert_eq!(health.probe, HealthCheckProbe::Download);
        assert_eq!(health.minimum_bytes, Some(65_536));
        assert_eq!(health.timeout, Some(10));
    }

    #[test]
    fn streaming_health_check_configs_parse() {
        let sse: HealthCheck = serde_yaml::from_str(
            "type: sse\nminimum-events: 3\nmaximum-first-byte-ms: 3000",
        )
        .unwrap();
        assert_eq!(sse.probe, HealthCheckProbe::Sse);
        assert_eq!(sse.minimum_events, Some(3));
        assert_eq!(sse.maximum_first_byte_ms, Some(3000));

        let websocket: HealthCheck =
            serde_yaml::from_str("type: websocket\nexpect-echo: chimera-health")
                .unwrap();
        assert_eq!(websocket.probe, HealthCheckProbe::Websocket);
        assert_eq!(websocket.expect_echo.as_deref(), Some("chimera-health"));
    }

    #[test]
    fn outbound_vless_parses_xhttp_opts() {
        let config = r#"
name: xhttp-demo
type: vless
server: 127.0.0.1
port: 3000
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: xhttp
xhttp-opts:
  path: /xhttp/
  mode: split
  no-grpc-header: false
  sc-max-each-post-bytes: 4096
  sc-min-posts-interval-ms: 45
  extra:
    headers:
      X-Test-Extra: enabled
    no-grpc-header: true
    sc-max-each-post-bytes: 2048
    download-settings:
      address: extra-download.example.com
      port: 7443
      network: xhttp
      security: tls
      xhttp-settings:
        path: /extra-download/
  upload-settings:
    address: upload.example.com
    port: 9443
    network: xhttp
    security: tls
    xhttp-settings:
      path: /upload/
  download-settings:
    address: download.example.com
    port: 8443
    network: xhttp
    security: tls
    xhttp-settings:
      path: /download/
  download-mode: stream-down
  upload-mode: packet-up
  session-placement: query
  session-key: auth
  session-table: Base62
  session-length: "10"
  seq-placement: header
  seq-key: X-Seq
  x-padding-bytes: "120-180"
  x-padding-obfs-mode: true
  x-padding-key: pad
  x-padding-header: X-Pad
  x-padding-placement: header
  x-padding-method: tokenish
  uplink-http-method: PUT
  uplink-data-placement: header
  uplink-data-key: X-Payload
  uplink-chunk-size: "128-256"
  max-each-post-bytes: 1000000
  max-buffered-posts: 30
  session-ttl: 30
"#;

        let parsed: OutboundProxyProtocol =
            serde_yaml::from_str(config).expect("xhttp config should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };

        assert_eq!(vless.network.as_deref(), Some("xhttp"));
        let opts = vless.xhttp_opts.expect("xhttp_opts should be present");
        assert_eq!(opts.path.as_deref(), Some("/xhttp/"));
        assert_eq!(opts.no_grpc_header, Some(false));
        assert_eq!(opts.sc_max_each_post_bytes, Some(4096));
        assert_eq!(opts.sc_min_posts_interval_ms, Some(45));
        let extra = opts.extra.expect("xhttp extra should be present");
        assert_eq!(
            extra
                .headers
                .as_ref()
                .and_then(|headers| headers.get("X-Test-Extra")),
            Some(&"enabled".to_owned())
        );
        assert_eq!(extra.no_grpc_header, Some(true));
        assert_eq!(extra.sc_max_each_post_bytes, Some(2048));
        assert_eq!(
            extra
                .download_settings
                .as_ref()
                .map(|settings| settings.address.as_str()),
            Some("extra-download.example.com")
        );
        let upload = opts
            .upload_settings
            .expect("upload_settings should be present");
        assert_eq!(upload.address, "upload.example.com");
        assert_eq!(upload.port, 9443);
        assert_eq!(upload.network, "xhttp");
        assert_eq!(upload.security.as_deref(), Some("tls"));
        assert_eq!(
            upload
                .xhttp_settings
                .and_then(|settings| settings.path)
                .as_deref(),
            Some("/upload/")
        );
        let download = opts
            .download_settings
            .expect("download_settings should be present");
        assert_eq!(download.address, "download.example.com");
        assert_eq!(download.port, 8443);
        assert_eq!(download.network, "xhttp");
        assert_eq!(download.security.as_deref(), Some("tls"));
        assert_eq!(
            download
                .xhttp_settings
                .and_then(|settings| settings.path)
                .as_deref(),
            Some("/download/")
        );
        assert_eq!(opts.mode.as_deref(), Some("split"));
        assert_eq!(opts.download_mode.as_deref(), Some("stream-down"));
        assert_eq!(opts.upload_mode.as_deref(), Some("packet-up"));
        assert_eq!(opts.session_placement.as_deref(), Some("query"));
        assert_eq!(opts.session_key.as_deref(), Some("auth"));
        assert_eq!(opts.session_table.as_deref(), Some("Base62"));
        assert_eq!(opts.session_length.as_deref(), Some("10"));
        assert_eq!(opts.seq_placement.as_deref(), Some("header"));
        assert_eq!(opts.seq_key.as_deref(), Some("X-Seq"));
        assert_eq!(opts.x_padding_bytes.as_deref(), Some("120-180"));
        assert_eq!(opts.x_padding_obfs_mode, Some(true));
        assert_eq!(opts.x_padding_key.as_deref(), Some("pad"));
        assert_eq!(opts.x_padding_header.as_deref(), Some("X-Pad"));
        assert_eq!(opts.x_padding_placement.as_deref(), Some("header"));
        assert_eq!(opts.x_padding_method.as_deref(), Some("tokenish"));
        assert_eq!(opts.uplink_http_method.as_deref(), Some("PUT"));
        assert_eq!(opts.uplink_data_placement.as_deref(), Some("header"));
        assert_eq!(opts.uplink_data_key.as_deref(), Some("X-Payload"));
        assert_eq!(opts.uplink_chunk_size.as_deref(), Some("128-256"));
        assert_eq!(opts.max_each_post_bytes, Some(1_000_000));
        assert_eq!(opts.max_buffered_posts, Some(30));
        assert_eq!(opts.session_ttl, Some(30));
    }

    #[cfg(feature = "ws")]
    #[test]
    fn outbound_vless_parses_ws_http_upgrade_opts() {
        let config = r#"
name: ws-upgrade
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: ws
ws-opts:
  path: /upgrade
  v2ray-http-upgrade: true
  v2ray-http-upgrade-fast-open: true
"#;

        let parsed: OutboundProxyProtocol = serde_yaml::from_str(config)
            .expect("ws http upgrade config should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };
        let ws = vless.ws_opts.expect("ws opts should be present");
        assert_eq!(ws.v2ray_http_upgrade, Some(true));
        assert_eq!(ws.v2ray_http_upgrade_fast_open, Some(true));
    }

    #[test]
    fn outbound_vless_xhttp_parses_reuse_settings() {
        let config = r#"
name: xhttp-reuse
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: xhttp
xhttp-opts:
  reuse-settings:
    max-concurrency: "16-32"
    c-max-reuse-times: 0
    h-max-request-times: "600-900"
    h-max-reusable-secs: "1800-3000"
    h-keep-alive-period: -1
  download-settings:
    address: download.example.com
    port: 443
    network: xhttp
    security: tls
    xhttp-settings:
      reuse-settings:
        max-connections: 4
"#;

        let parsed: OutboundProxyProtocol =
            serde_yaml::from_str(config).expect("xhttp reuse settings should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };
        let opts = vless.xhttp_opts.expect("xhttp opts should be present");
        let reuse = opts
            .reuse_settings
            .expect("uplink reuse settings should be present");
        assert_eq!(reuse.max_concurrency.as_deref(), Some("16-32"));
        assert_eq!(reuse.c_max_reuse_times.as_deref(), Some("0"));
        assert_eq!(reuse.h_max_request_times.as_deref(), Some("600-900"));
        assert_eq!(reuse.h_max_reusable_secs.as_deref(), Some("1800-3000"));
        assert_eq!(reuse.h_keep_alive_period.as_deref(), Some("-1"));

        let download_reuse = opts
            .download_settings
            .and_then(|settings| settings.xhttp_settings)
            .and_then(|settings| settings.reuse_settings)
            .expect("download reuse settings should be present");
        assert_eq!(download_reuse.max_connections.as_deref(), Some("4"));
    }

    #[test]
    fn outbound_vless_xhttp_accepts_integer_session_length() {
        let config = r#"
name: xhttp-session
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: xhttp
xhttp-opts:
  session-table: Base62
  session-length: 10
"#;

        let parsed: OutboundProxyProtocol = serde_yaml::from_str(config)
            .expect("numeric session-length should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };

        assert_eq!(
            vless
                .xhttp_opts
                .and_then(|opts| opts.session_length)
                .as_deref(),
            Some("10")
        );
    }

    #[test]
    fn outbound_vless_xhttp_accepts_integer_padding_bytes() {
        let config = r#"
name: xhttp-padding
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: xhttp
xhttp-opts:
  x-padding-bytes: 256
"#;

        let parsed: OutboundProxyProtocol = serde_yaml::from_str(config)
            .expect("numeric x-padding-bytes should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };

        assert_eq!(
            vless
                .xhttp_opts
                .and_then(|opts| opts.x_padding_bytes)
                .as_deref(),
            Some("256")
        );
    }

    #[test]
    fn outbound_vless_xhttp_accepts_integer_uplink_chunk_size() {
        let config = r#"
name: xhttp-uplink
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: xhttp
xhttp-opts:
  mode: packet-up
  uplink-data-placement: cookie
  uplink-chunk-size: 3072
"#;

        let parsed: OutboundProxyProtocol = serde_yaml::from_str(config)
            .expect("numeric uplink chunk size should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };

        assert_eq!(
            vless
                .xhttp_opts
                .and_then(|opts| opts.uplink_chunk_size)
                .as_deref(),
            Some("3072")
        );
    }

    #[test]
    fn outbound_vless_parses_grpc_opts() {
        let config = r#"
name: grpc-demo
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: grpc
grpc-opts:
  grpc-service-name: grpc-service
  grpc-user-agent: chimera-test/1.0
  ping-interval: 30
  max-connections: 2
  min-streams: 4
"#;

        let parsed: OutboundProxyProtocol =
            serde_yaml::from_str(config).expect("grpc vless config should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };

        assert_eq!(vless.network.as_deref(), Some("grpc"));
        let grpc = vless.grpc_opts.expect("grpc opts should be present");
        assert_eq!(grpc.grpc_service_name.as_deref(), Some("grpc-service"));
        assert_eq!(grpc.grpc_user_agent.as_deref(), Some("chimera-test/1.0"));
        assert_eq!(grpc.ping_interval, Some(30));
        assert_eq!(grpc.max_connections, Some(2));
        assert_eq!(grpc.min_streams, Some(4));
        assert_eq!(grpc.max_streams, None);
    }

    #[test]
    fn outbound_vless_keeps_certificate_and_client_fingerprints_separate() {
        let config = r#"
name: vless-fingerprint
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
fingerprint: 0123456789abcdef
client-fingerprint: chrome
name-cert-verify: verify.example.com
certificate: client-cert.pem
private-key: client-key.pem
alpn:
  - h2
  - http/1.1
"#;

        let parsed: OutboundProxyProtocol = serde_yaml::from_str(config)
            .expect("vless fingerprint config should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };

        assert_eq!(vless.fingerprint.as_deref(), Some("0123456789abcdef"));
        assert_eq!(vless.client_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(
            vless.name_cert_verify.as_deref(),
            Some("verify.example.com")
        );
        assert_eq!(vless.certificate.as_deref(), Some("client-cert.pem"));
        assert_eq!(vless.private_key.as_deref(), Some("client-key.pem"));
        assert_eq!(
            vless.alpn,
            Some(vec!["h2".to_owned(), "http/1.1".to_owned()])
        );
    }

    #[test]
    fn outbound_vless_parses_encryption_field() {
        let config = r#"
name: vless-encryption
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
encryption: mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
"#;

        let parsed: OutboundProxyProtocol = serde_yaml::from_str(config)
            .expect("vless encryption field should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };
        assert_eq!(
            vless.encryption.as_deref(),
            Some(
                "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            )
        );
    }

    #[test]
    fn outbound_vless_xhttp_accepts_scalar_host() {
        let config = r#"
name: xhttp-host
type: vless
server: upload.example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: xhttp
xhttp-opts:
  host: upload-host.example.com
  download-settings:
    address: download.example.com
    port: 443
    network: xhttp
    xhttp-settings:
      host: download-host.example.com
"#;

        let parsed: OutboundProxyProtocol =
            serde_yaml::from_str(config).expect("scalar xhttp host should parse");

        let OutboundProxyProtocol::Vless(vless) = parsed else {
            panic!("expected vless proxy");
        };
        let opts = vless.xhttp_opts.expect("xhttp opts should be present");

        assert_eq!(opts.host.as_deref(), Some("upload-host.example.com"));
        assert_eq!(
            opts.download_settings
                .and_then(|settings| settings.xhttp_settings)
                .and_then(|settings| settings.host),
            Some("download-host.example.com".to_owned())
        );
    }

    #[test]
    fn outbound_vless_xhttp_rejects_multiple_host_values() {
        let config = r#"
name: xhttp-host-list
type: vless
server: upload.example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: xhttp
xhttp-opts:
  host:
    - upload-a.example.com
    - upload-b.example.com
"#;

        let err = serde_yaml::from_str::<OutboundProxyProtocol>(config)
            .expect_err("multiple xhttp host values must be rejected");
        assert!(err.to_string().contains("single-element sequence"));
    }
}

#[cfg(all(test, feature = "wireguard"))]
mod wireguard_tests {
    use super::{
        OutboundProxyProtocol, OutboundProxyProviderDef, OutboundWireguard,
    };

    const PRE_SHARED_KEY: &str = "+JmZErvtDT4ZfQequxWhZSydBV+ItqUcPMHUWY1j2yc=";

    fn wireguard_yaml(pre_shared_key_field: Option<&str>) -> String {
        let pre_shared_key = pre_shared_key_field
            .map(|field| format!("{field}: {PRE_SHARED_KEY}\n"))
            .unwrap_or_default();
        format!(
            r#"
name: wg-test
type: wireguard
server: example.com
port: 51820
private-key: KIlDUePHyYwzjgn18przw/ZwPioJhh2aEyhxb/dtCXI=
public-key: INBZyvB715sA5zatkiX8Jn3Dh5tZZboZ09x4pkr66ig=
{pre_shared_key}ip: 10.0.0.2/32
"#
        )
    }

    #[test]
    fn wireguard_file_provider_accepts_clash_type_tag() {
        let provider: OutboundProxyProviderDef =
            serde_yaml::from_str("type: file\npath: wireguard-proxies.yaml\n")
                .expect("wireguard file provider should parse with type: file");

        assert!(matches!(provider, OutboundProxyProviderDef::File(_)));
    }

    #[test]
    fn wireguard_parses_standard_pre_shared_key() {
        let config: OutboundWireguard =
            serde_yaml::from_str(&wireguard_yaml(Some("pre-shared-key")))
                .expect("should parse with pre-shared-key");
        assert_eq!(config.pre_shared_key.as_deref(), Some(PRE_SHARED_KEY));
    }

    #[test]
    fn wireguard_parses_legacy_preshared_key_alias() {
        let config: OutboundWireguard =
            serde_yaml::from_str(&wireguard_yaml(Some("preshared-key")))
                .expect("should parse with preshared-key legacy alias");
        assert_eq!(config.pre_shared_key.as_deref(), Some(PRE_SHARED_KEY));
    }

    #[test]
    fn wireguard_pre_shared_key_is_optional() {
        let config: OutboundWireguard = serde_yaml::from_str(&wireguard_yaml(None))
            .expect("should parse without pre-shared-key");
        assert!(config.pre_shared_key.is_none());
    }

    #[test]
    fn wireguard_protocol_variant_exposes_name() {
        let config: OutboundProxyProtocol =
            serde_yaml::from_str(&wireguard_yaml(None))
                .expect("should parse wireguard");
        assert_eq!(config.name(), "wg-test");
        assert_eq!(config.to_string(), "Wireguard");
        assert!(matches!(config, OutboundProxyProtocol::Wireguard(_)));
    }
}

#[cfg(all(test, feature = "anytls"))]
mod anytls_tests {
    use super::{OutboundProxyProtocol, OutboundProxyProtocol::Anytls};

    #[test]
    fn test_anytls_deserialize() {
        let yaml = r#"
            name: anytls-test
            type: anytls
            server: example.com
            port: 443
            password: example-password
            sni: sni.example.com
            skip-cert-verify: true
            udp: true
            idle-session-check-interval: 30
            idle-session-timeout: 300
            min-idle-session: 2
        "#;

        let config: OutboundProxyProtocol =
            serde_yaml::from_str(yaml).expect("should parse anytls");

        let Anytls(config) = config else {
            panic!("expected anytls config");
        };

        assert_eq!(config.common_opts.name, "anytls-test");
        assert_eq!(config.common_opts.server, "example.com");
        assert_eq!(config.common_opts.port, 443);
        assert_eq!(config.password, "example-password");
        assert_eq!(config.sni.as_deref(), Some("sni.example.com"));
        assert_eq!(config.skip_cert_verify, Some(true));
        assert_eq!(config.udp, Some(true));
        assert_eq!(config.idle_session_check_interval, Some(30));
        assert_eq!(config.idle_session_timeout, Some(300));
        assert_eq!(config.min_idle_session, Some(2));
    }
}

fn deserialize_network<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let network = <Option<String> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(network.map(|v| {
        if v == "splithttp" {
            "xhttp".to_owned()
        } else {
            v
        }
    }))
}
