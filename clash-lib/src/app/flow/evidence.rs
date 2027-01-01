//! Optional facts for one TCP setup or UDP association dial. No background task,
//! replayed request or additional process lookup. Child tasks do not inherit
//! this scope. Missing evidence must remain unknown.
use std::{
    cell::RefCell,
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    sync::LazyLock,
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};
use serde::Serialize;

use super::{AddressFamily, NetworkPathId};
use crate::{
    config::def::FindProcessMode,
    session::{Session, SocksAddr, Type},
};

tokio::task_local! {
    static DIAL: (Stage,RefCell<Box<AttemptContext>>);
}

// Use the same normalization as EnhancedResolver::lookup_ip for IDNs and
// escaped labels. Avoid allocating a DNS Name on the ordinary ASCII path.
fn logical_key(host: &str) -> Option<u64> {
    if host.len() > 1024 {
        return None;
    }
    if !host.is_ascii() || host.contains('\\') {
        let name = hickory_proto::rr::Name::from_str_relaxed(host).ok()?;
        return Some(name_key(name.iter()));
    }
    Some(name_key(
        host.trim_end_matches('.').split('.').map(str::as_bytes),
    ))
}

// Match the logical name only inside the dial. Keep neither a QNAME nor a
// list of other names (bootstrap, endpoint or internal resolver lookups).
fn name_key<'a>(labels: impl Iterator<Item = &'a [u8]>) -> u64 {
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    let mut hash = KEY.build_hasher();
    for label in labels {
        hash.write_usize(label.len());
        if label.iter().any(u8::is_ascii_uppercase) {
            for b in label {
                hash.write_u8(b.to_ascii_lowercase());
            }
        } else {
            hash.write(label);
        }
    }
    hash.finish()
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Lookup {
    #[default]
    Unobserved,
    Addresses,
    NoData,
    NxDomain,
    ServFail,
    Refused,
    OtherResponse,
    ExchangeFailed,
    Mixed,
    Partial,
}

impl DnsFacts {
    /// A failed family does not invalidate addresses from the other family.
    pub(crate) fn resolution(&self) -> Lookup {
        use Lookup::{Addresses, Mixed, Partial, Unobserved};
        match (self.a, self.aaaa) {
            (a, b) if a == b => a,
            (Unobserved, b) | (b, Unobserved) => b,
            (Addresses, _) | (_, Addresses) => Partial,
            _ => Mixed,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct DnsFacts {
    pub stages: Stages,
    pub a: Lookup,
    pub aaaa: Lookup,
    pub exchanges: u16,
    pub responses: u16,
    pub path: Option<Box<NetworkPathId>>,
    pub incomplete_path: bool,
    pub mixed_paths: bool,
    pub transport: Option<&'static str>,
    pub route: Option<&'static str>,
}

#[derive(Clone, educe::Educe)]
#[educe(Debug)]
pub(crate) struct AttemptContext {
    /// TCP routing start or UDP association dial start. Used only with
    /// monotonic timestamps, including the approval execution interval.
    pub started_at: tokio::time::Instant,
    pub inbound: Type,
    pub process_status: &'static str,
    pub lookup_mode: FindProcessMode,
    #[educe(Debug(ignore))]
    pub process: Option<Box<str>>,
    pub resolved_family: Option<AddressFamily>,
    pub multiple_flow_paths: bool,
    #[educe(Debug(ignore))]
    pub udp_group: Option<u64>,
    #[educe(Debug(ignore))]
    logical: Option<u64>,
    #[educe(Debug(ignore))]
    pub target: DnsFacts,
    #[educe(Debug(ignore))]
    pub other: DnsFacts,
}

// Linux sock2proc reads argv[0], which may be a rewritten process title.
// Never expose this text, even with a grant for executable names.
pub(crate) const EXECUTABLE_PATH_SOURCE: bool =
    cfg!(any(target_os = "macos", target_os = "windows"));

// Match the basename convention of meow-common process_lookup (387a890e).
// Never propagate a filesystem path, a command line or control characters.
pub(crate) fn basename(name: &str) -> Option<&str> {
    if name.len() > 4096
        || name.chars().any(char::is_control)
        || (!EXECUTABLE_PATH_SOURCE && name.chars().any(char::is_whitespace))
    {
        return None;
    }
    let base = name.rsplit(['/', '\\']).next()?.trim();
    (!base.is_empty()
        && base.len() <= 96
        && !matches!(base, "." | "..")
        && base
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-+()".contains(c)))
    .then_some(base)
}

#[derive(Clone, Copy)]
pub(crate) enum Stage {
    Rule,
    ProxyResolution,
    Outbound,
}

#[derive(Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Stages {
    rule: bool,
    proxy_resolution: bool,
    outbound: bool,
}

impl AttemptContext {
    pub(crate) fn start(
        enabled: bool,
        session: &Session,
        mode: FindProcessMode,
    ) -> Option<Box<Self>> {
        enabled.then(|| {
            Box::new(Self {
                started_at: tokio::time::Instant::now(),
                inbound: session.typ,
                process_status: "not_requested",
                lookup_mode: mode,
                process: None,
                resolved_family: None,
                multiple_flow_paths: false,
                udp_group: None,
                logical: match &session.destination {
                    SocksAddr::Domain(host, _) => logical_key(host),
                    _ => None,
                },
                target: Default::default(),
                other: Default::default(),
            })
        })
    }

    // Move the same allocation between stages. The scope does not run
    // during forwarding or in unrelated resolver tasks.
    pub(crate) async fn during<T>(
        facts: &mut Option<Box<Self>>,
        stage: Stage,
        future: impl Future<Output = T>,
    ) -> T {
        let Some(context) = facts.take() else {
            return future.await;
        };
        let mut traced =
            std::pin::pin!(DIAL.scope((stage, RefCell::new(context)), future));
        let result = traced.as_mut().await;
        *facts = traced.take_value().map(|(_, context)| context.into_inner());
        result
    }

    pub(crate) async fn dial<T>(
        mut facts: Option<Box<Self>>,
        session: &Session,
        attempted: bool,
        future: impl Future<Output = T>,
    ) -> (T, Option<Box<Self>>) {
        let result = Self::during(&mut facts, Stage::Outbound, future).await;
        if let Some(f) = &mut facts {
            f.logical = None;
            f.resolved_family = match &session.destination {
                SocksAddr::Ip(addr) => Some(addr.ip()),
                SocksAddr::Domain(_, _) => session.resolved_ip,
            }
            .map(Into::into);
            f.process = session
                .process_name
                .as_deref()
                .and_then(basename)
                .map(Into::into);
            f.process_status = if f.process.is_some() {
                "observed"
            } else if session.process_name.is_some() {
                "redacted"
            } else if f.lookup_mode == FindProcessMode::Off {
                "disabled"
            } else if !attempted {
                "not_requested"
            } else {
                "unavailable"
            };
        }
        (result, facts)
    }

    // The existing public decision may display only the first of several
    // observed paths. That alone is insufficient for a DNS comparison.
    pub(crate) fn opened(
        mut facts: Option<Box<Self>>,
        selected: Option<&NetworkPathId>,
        observed: &[NetworkPathId],
    ) -> Option<Box<Self>> {
        if let Some(f) = &mut facts {
            f.multiple_flow_paths = observed.iter().any(|p| Some(p) != selected);
        }
        facts
    }

    // UDP's public decision records the effective node. Keep a private
    // identity for the requested logical outbound only on association setup.
    pub(crate) fn group_key(requested: &str) -> u64 {
        static GROUP_KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        GROUP_KEY.hash_one(requested)
    }

    pub(crate) fn start_udp(
        enabled: bool,
        session: &Session,
        mode: FindProcessMode,
        requested: &str,
    ) -> Option<Box<Self>> {
        let mut facts = Self::start(enabled, session, mode)?;
        facts.udp_group = Some(Self::group_key(requested));
        Some(facts)
    }

    #[cfg(test)]
    pub(crate) async fn capture<T>(
        enabled: bool,
        session: &Session,
        mode: FindProcessMode,
        attempted: bool,
        future: impl Future<Output = T>,
    ) -> (T, Option<Box<Self>>) {
        Self::dial(
            Self::start(enabled, session, mode),
            session,
            attempted,
            future,
        )
        .await
    }
}

fn observe(request: &Message, update: impl FnOnce(&mut DnsFacts, RecordType)) {
    let _ = DIAL.try_with(|(stage, context)| {
        let [q] = request.queries.as_slice() else {
            return;
        };
        if !matches!(q.query_type(), RecordType::A | RecordType::AAAA) {
            return;
        }
        let mut c = context.borrow_mut();
        let facts = if c
            .logical
            .is_some_and(|key| key == name_key(q.name().iter()))
        {
            &mut c.target
        } else {
            &mut c.other
        };
        match stage {
            Stage::Rule => facts.stages.rule = true,
            Stage::ProxyResolution => facts.stages.proxy_resolution = true,
            Stage::Outbound => facts.stages.outbound = true,
        }
        update(facts, q.query_type());
    });
}

/// The final resolver result can differ from any single upstream response.
pub(crate) fn lookup(request: &Message, code: Option<ResponseCode>, positive: bool) {
    observe(request, |facts, ty| {
        let outcome = match code {
            Some(ResponseCode::NoError) if positive => Lookup::Addresses,
            Some(ResponseCode::NoError) => Lookup::NoData,
            Some(ResponseCode::NXDomain) => Lookup::NxDomain,
            Some(ResponseCode::ServFail) => Lookup::ServFail,
            Some(ResponseCode::Refused) => Lookup::Refused,
            Some(_) => Lookup::OtherResponse,
            None => Lookup::ExchangeFailed,
        };
        let slot = if ty == RecordType::A {
            &mut facts.a
        } else {
            &mut facts.aaaa
        };
        *slot = if *slot == Lookup::Unobserved || *slot == outcome {
            outcome
        } else {
            Lookup::Mixed
        };
    });
}

/// Count participating upstream exchanges separately. Racing resolvers,
/// retries or fallbacks can produce more than one path for the same name.
pub(crate) fn exchange(
    request: &Message,
    responded: bool,
    path: Option<&NetworkPathId>,
    profile: impl FnOnce() -> crate::app::dns::health::PrivacyProfile,
) {
    observe(request, |facts, _| {
        let profile = profile();
        if facts.exchanges == 0 {
            facts.transport = profile.transport;
            facts.route = profile.route;
        } else {
            if facts.transport != profile.transport {
                facts.transport = Some("mixed");
            }
            if facts.route != profile.route {
                facts.route = Some("mixed");
            }
        }
        facts.exchanges = facts.exchanges.saturating_add(1);
        if !responded {
            return;
        }
        facts.responses = facts.responses.saturating_add(1);
        match (facts.path.as_deref(), path) {
            (_, None) => facts.incomplete_path = true,
            (None, Some(path)) => facts.path = Some(Box::new(path.clone())),
            (Some(prev), Some(path)) if prev != path => facts.mixed_paths = true,
            _ => {}
        }
    });
}
