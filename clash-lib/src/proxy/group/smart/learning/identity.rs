//! Opaque, local cache keys. The salt is public to anyone who can read the
//! cache. These prevent plaintext retention, not dictionary matching.
use sha2::{Digest, Sha256};

use super::super::Handler;
use crate::{
    app::{
        flow::InterfaceKind,
        network::{DefaultRouteEvidence, NetworkSnapshot, TunCandidateExclusion},
    },
    proxy::{OutboundHandler, OutboundType},
    session::Network,
};

pub(super) type Salt = [u8; 16];

fn id(h: Sha256) -> u64 {
    let mut prefix = [0; 8];
    prefix.copy_from_slice(&h.finalize()[..8]);
    u64::from_le_bytes(prefix)
}

fn field(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

fn strings(h: &mut Sha256, values: &[String]) {
    h.update((values.len() as u64).to_le_bytes());
    for value in values {
        field(h, value.as_bytes());
    }
}

// Classification is display-only. Mixed defaults and missing OS evidence
// stay unknown. Never guess from an interface name or a private address.
pub(super) fn primary_kind(snapshot: &NetworkSnapshot) -> InterfaceKind {
    let mut kinds = snapshot
        .path_candidates
        .iter()
        .filter(|c| c.default_route == DefaultRouteEvidence::PrimaryDefaultRoute)
        .map(|c| c.interface_kind);
    let Some(kind) = kinds.next() else {
        return InterfaceKind::Unknown;
    };
    if kinds.all(|next| next == kind) {
        kind
    } else {
        InterfaceKind::Unknown
    }
}

pub(super) struct Environment(Sha256);

impl Environment {
    pub(super) fn key(self, salt: Salt) -> u64 {
        id(self.0.chain_update(salt))
    }
}

// Use the existing platform samplers' ordered observations. Never fingerprint
// probe success, diagnostic strings, timestamps, or the generation counter.
pub(super) fn environment(snapshot: &NetworkSnapshot) -> Option<Environment> {
    if !snapshot.has_path()
        || snapshot.path_candidates_truncated != 0
        || snapshot
            .path_candidates
            .iter()
            .any(|c| c.default_route == DefaultRouteEvidence::AmbiguousDefaultRoute)
        || snapshot.dns.starts_with("unavailable:")
    {
        return None;
    }
    let mut h = Sha256::new();
    for path in [&snapshot.ipv4, &snapshot.ipv6] {
        h.update([u8::from(path.is_some())]);
        if let Some(path) = path {
            if path.interface.is_empty() || path.addresses.is_empty() {
                return None;
            }
            field(&mut h, path.interface.as_bytes());
            h.update(path.index.to_le_bytes());
            field(&mut h, path.gateway.as_bytes());
            strings(&mut h, &path.addresses);
        }
    }
    // No gateway evidence, e.g. an ambiguous point-to-point connection.
    if ![&snapshot.ipv4, &snapshot.ipv6]
        .into_iter()
        .flatten()
        .any(|path| {
            path.gateway
                .split('%')
                .next()
                .and_then(|g| g.parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| !ip.is_unspecified())
        })
    {
        return None;
    }
    strings(&mut h, &snapshot.interfaces);
    strings(&mut h, &snapshot.route_signatures);
    field(&mut h, snapshot.dns.as_bytes());
    match &snapshot.tun_candidate_exclusion {
        TunCandidateExclusion::Disabled => h.update([0]),
        #[cfg(any(feature = "tun", test))]
        TunCandidateExclusion::Named(name) => {
            h.update([1]);
            field(&mut h, name.as_bytes());
        }
        #[cfg(any(feature = "tun", test))]
        TunCandidateExclusion::Unidentified => return None,
    }
    Some(Environment(h))
}

#[derive(Clone, Copy)]
pub(in crate::proxy::group::smart) struct Scope {
    pub(super) environment: u64,
    pub(super) lane: u64,
}

impl Scope {
    pub(super) fn new(
        environment: u64,
        handler: &Handler,
        network: Network,
    ) -> Self {
        let mut h = Sha256::new_with_prefix(environment.to_le_bytes());
        h.update([u8::from(network == Network::Udp)]);
        field(&mut h, handler.name().as_bytes());
        field(
            &mut h,
            handler
                .opts
                .common_opts
                .url
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
        );
        Self {
            environment,
            lane: id(h),
        }
    }

    // Only this one short, stack-only digest runs on a new business dial.
    pub(super) fn site(self, bytes: &[u8]) -> u64 {
        id(Sha256::new_with_prefix(self.lane.to_le_bytes()).chain_update(bytes))
    }

    // A dialer or child group can choose a different path with no change in
    // its name. Keep these and unknown endpoint types confined to live lanes.
    pub(super) fn member(self, proxy: &dyn OutboundHandler) -> Option<u64> {
        if proxy.support_dialer().is_some() || proxy.try_as_group_handler().is_some()
        {
            return None;
        }
        let mut h = Sha256::new_with_prefix(self.lane.to_le_bytes());
        field(&mut h, proxy.name().as_bytes());
        field(&mut h, proxy.proto().to_string().as_bytes());
        // A registry indirection can report Direct without being the
        // built-in direct handler. Never persist a dynamic alias by name.
        if !matches!(proxy.proto(), OutboundType::Direct)
            || proxy.name() != crate::config::internal::proxy::PROXY_DIRECT
        {
            let (host, port) = proxy.fixed_endpoint()?;
            if host.is_empty() || port == 0 {
                return None;
            }
            field(&mut h, host.as_bytes());
            h.update(port.to_le_bytes());
        }
        Some(id(h))
    }
}
