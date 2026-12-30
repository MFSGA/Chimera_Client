use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, SocketAddr},
};

use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor, value::MapAccessDeserializer},
};

use super::internal::{
    config::BindAddress,
    listener::{CommonInboundOpts, InboundOpts},
};
use crate::{Error, session::SocksAddr};

// The map and comma-separated forms describe the same listener.
#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Tunnel {
    network: Vec<String>,
    address: String,
    target: String,
    proxy: Option<String>,
}

impl<'de> Deserialize<'de> for Tunnel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TunnelVisitor;
        impl<'de> Visitor<'de> for TunnelVisitor {
            type Value = Tunnel;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a tunnel mapping or network,address,target[,proxy]")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Tunnel, A::Error> {
                Tunnel::deserialize(MapAccessDeserializer::new(map))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Tunnel, E> {
                let parts: Vec<_> = value.split(',').map(str::trim).collect();
                let [network, address, target, rest @ ..] = parts.as_slice() else {
                    return Err(E::invalid_length(parts.len(), &self));
                };
                if rest.len() > 1 {
                    return Err(E::invalid_length(parts.len(), &self));
                }
                Ok(Tunnel {
                    network: network
                        .split('/')
                        .map(|n| n.trim().to_owned())
                        .collect(),
                    address: (*address).to_owned(),
                    target: (*target).to_owned(),
                    proxy: rest.first().map(|name| (*name).to_owned()),
                })
            }
        }
        deserializer.deserialize_any(TunnelVisitor)
    }
}

impl Tunnel {
    pub(super) fn to_listener(
        &self,
        fw_mark: Option<u32>,
        allow_lan: bool,
    ) -> Result<InboundOpts, Error> {
        let addr = self.address.as_str();
        let listen: SocketAddr = if let Some((host, port)) = addr.rsplit_once(':')
            && (host.is_empty()
                || host == "*"
                || host.eq_ignore_ascii_case("localhost"))
        {
            let ip = if host.eq_ignore_ascii_case("localhost") {
                BindAddress::local()
            } else {
                BindAddress::all_v4()
            };
            SocketAddr::new(
                ip.0,
                port.parse().map_err(|_| {
                    Error::InvalidConfig(format!("invalid tunnel port: {port}"))
                })?,
            )
        } else {
            addr.parse().map_err(|_| {
                Error::InvalidConfig(format!(
                    "invalid tunnel listen address: {addr}"
                ))
            })?
        };
        Ok(InboundOpts::Tunnel {
            common_opts: CommonInboundOpts {
                name: format!("tunnel-{}-{listen}", self.network.join("-")),
                listen: BindAddress(listen.ip()),
                port: listen.port(),
                allow_lan,
                fw_mark,
            },
            network: self.network.clone(),
            target: self.target.clone(),
            proxy: self.proxy.clone().filter(|name| !name.is_empty()),
        })
    }
}

pub(super) fn validate_listener(
    listen: SocketAddr,
    network: &mut Vec<String>,
    raw_target: &str,
    ipv6: bool,
    sockets: &mut HashSet<(IpAddr, u16, String)>,
) -> Result<(), Error> {
    if network.is_empty()
        || network.iter().any(|n| !matches!(n.as_str(), "tcp" | "udp"))
    {
        return Err(Error::InvalidConfig(
            "tunnel network must specify tcp, udp, or both".into(),
        ));
    }
    network.sort_unstable();
    network.dedup();
    let target = raw_target.parse::<SocksAddr>().map_err(|_| {
        Error::InvalidConfig(format!("invalid tunnel target: {}", raw_target))
    })?;
    if matches!(&target, SocksAddr::Domain(host, _) if url::Host::parse(host).is_err())
        || target.port() == 0
    {
        return Err(Error::InvalidConfig(format!(
            "invalid tunnel target: {}",
            raw_target
        )));
    }
    for transport in network {
        if !sockets.insert((listen.ip(), listen.port(), transport.clone())) {
            return Err(Error::InvalidConfig(format!(
                "duplicate tunnel listener: {transport} on {}:{}",
                listen.ip(),
                listen.port()
            )));
        }
    }

    if !ipv6 && target.ip().is_some_and(|ip| ip.to_canonical().is_ipv6()) {
        return Err(Error::InvalidConfig(
            "ipv6 is disabled but tunnel target is IPv6".into(),
        ));
    }
    Ok(())
}
