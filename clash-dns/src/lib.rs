use std::{future::Future, net::SocketAddr};

use hickory_proto::op::Message;
use serde::Deserialize;

mod handler;

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "ring")))]
mod tls;
mod utils;

pub use handler::{DNSError, get_dns_listener, get_dns_listener_with_shutdown};

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct DoHConfig {
    pub addr: SocketAddr,
    pub ca_cert: DnsServerCert,
    pub ca_key: DnsServerKey,
    pub hostname: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct DoH3Config {
    pub addr: SocketAddr,
    pub ca_cert: DnsServerCert,
    pub ca_key: DnsServerKey,
    pub hostname: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct DoTConfig {
    pub addr: SocketAddr,
    pub ca_cert: DnsServerCert,
    pub ca_key: DnsServerKey,
}

pub type DnsServerKey = Option<String>;
pub type DnsServerCert = Option<String>;

#[derive(Debug, Default, Clone)]
pub struct DNSListenAddr {
    pub udp: Option<SocketAddr>,
    pub tcp: Option<SocketAddr>,
    pub doh: Option<DoHConfig>,
    pub dot: Option<DoTConfig>,
    pub doh3: Option<DoH3Config>,
}

#[cfg_attr(test, mockall::automock)]
pub trait DnsMessageExchanger {
    fn ipv6(&self) -> bool;

    /// Wait before sending a local reply that bypasses resolver exchange.
    /// Standalone DNS listeners are immediately eligible to serve requests.
    fn wait_for_publication(
        &self,
    ) -> impl Future<Output = Result<(), DNSError>> + Send {
        std::future::ready(Ok(()))
    }

    fn exchange(
        &self,
        message: &Message,
    ) -> impl Future<Output = Result<Message, DNSError>> + Send;
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "ring")))]
pub(crate) mod tests {
    use std::sync::OnceLock;

    static CRYPTO_PROVIDER_LOCK: OnceLock<()> = OnceLock::new();

    pub(crate) fn setup_default_crypto_provider() {
        CRYPTO_PROVIDER_LOCK.get_or_init(|| {
            #[cfg(feature = "aws-lc-rs")]
            {
                let _ =
                    rustls::crypto::aws_lc_rs::default_provider().install_default();
            }
            #[cfg(feature = "ring")]
            {
                let _ = rustls::crypto::ring::default_provider().install_default();
            }
        });
    }
}
