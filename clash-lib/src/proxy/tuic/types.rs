//! Clash address/configuration adapters for Wind's TUIC protocol.
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use wind_tuic::quinn::{
    CongestionControl as WindCongestionControl, UdpRelayMode as WindUdpRelayMode,
};

use crate::{app::dns::ThreadSafeDNSResolver, common::errors::ProxyError};

/// The configured TUIC server address, resolved to a socket address just
/// before the Wind outbound is built.
#[derive(Clone)]
pub struct ServerAddr {
    domain: String,
    port: u16,
    ip: Option<IpAddr>,
    sni: Option<String>,
}

impl ServerAddr {
    pub fn new(
        domain: String,
        port: u16,
        ip: Option<IpAddr>,
        sni: Option<String>,
    ) -> Self {
        Self {
            domain,
            port,
            ip,
            sni,
        }
    }

    pub fn server_name(&self) -> &str {
        self.sni.as_deref().unwrap_or(&self.domain)
    }

    pub async fn resolve(
        &self,
        resolver: &ThreadSafeDNSResolver,
    ) -> io::Result<SocketAddr> {
        let ip = if let Some(ip) = self.ip {
            ip
        } else if let Ok(ip) = self
            .domain
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
        {
            ip
        } else {
            resolver
                .resolve(&self.domain, false)
                .await
                .map_err(std::io::Error::other)?
                .ok_or_else(|| ProxyError::Resolve(self.domain.clone()))?
        };
        Ok(SocketAddr::new(ip, self.port))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum UdpRelayMode {
    Native,
    Quic,
}
impl From<&str> for UdpRelayMode {
    #[inline]
    fn from(s: &str) -> Self {
        if s.eq_ignore_ascii_case("native") {
            Self::Native
        } else if s.eq_ignore_ascii_case("quic") {
            Self::Quic
        } else {
            // TODO logging
            Self::Quic
        }
    }
}
impl From<UdpRelayMode> for WindUdpRelayMode {
    fn from(mode: UdpRelayMode) -> Self {
        match mode {
            UdpRelayMode::Native => Self::Native,
            UdpRelayMode::Quic => Self::Quic,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub enum CongestionControl {
    Cubic,
    NewReno,
    #[default]
    Bbr,
    Bbr3,
}
impl From<&str> for CongestionControl {
    #[inline]
    fn from(s: &str) -> Self {
        if s.eq_ignore_ascii_case("cubic") {
            Self::Cubic
        } else if s.eq_ignore_ascii_case("new_reno")
            || s.eq_ignore_ascii_case("newreno")
        {
            Self::NewReno
        } else if s.eq_ignore_ascii_case("bbr") {
            Self::Bbr
        } else if s.eq_ignore_ascii_case("bbr3") {
            Self::Bbr3
        } else {
            tracing::warn!(
                "Unknown congestion controller {s}. Use default controller"
            );
            Self::default()
        }
    }
}
impl From<CongestionControl> for WindCongestionControl {
    fn from(cc: CongestionControl) -> Self {
        match cc {
            CongestionControl::Cubic => Self::Cubic,
            CongestionControl::NewReno => Self::NewReno,
            CongestionControl::Bbr => Self::Bbr,
            CongestionControl::Bbr3 => Self::Bbr3,
        }
    }
}
