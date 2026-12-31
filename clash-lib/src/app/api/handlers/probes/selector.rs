//! Bind evidence to the exact manual selector and provider content that the
//! user saw. A name in a subscription need not refer to the registry handler.
use std::collections::HashSet;

use http::StatusCode;
use serde::{Deserialize, Serialize};

use super::{AnyOutboundHandler, MAX_CHOICES, Probes, eligible, valid_name};
use crate::proxy::{OutboundType, group::selector::SelectorSnapshot};

/// Opaque to clients. Decimal revisions are encoded as text to preserve
/// all 64 bits in JavaScript. The controller always derives its own copy.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selector {
    pub(super) group: String,
    current: String,
    revision: String,
}

pub(super) struct Scope {
    pub(super) selector: Selector,
    pub(super) members: Vec<AnyOutboundHandler>,
    pub(super) truncated: bool,
}

pub(super) fn manual(name: &str, proxy: &AnyOutboundHandler) -> bool {
    valid_name(name)
        && name == proxy.name()
        && matches!(proxy.proto(), OutboundType::Selector)
}

impl Scope {
    pub(super) async fn read(
        state: &Probes,
        group: &str,
    ) -> Result<Self, StatusCode> {
        if !valid_name(group) {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let control = state
            .manager
            .get_selector_control(group)
            .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        // Keep the revision string within the POST budget even with u64 counters.
        let snapshot = control.inspect(64).await.ok_or(StatusCode::CONFLICT)?;
        Self::from_snapshot(group, snapshot)
    }

    fn from_snapshot(
        group: &str,
        snapshot: SelectorSnapshot,
    ) -> Result<Self, StatusCode> {
        let current = snapshot
            .members
            .get(snapshot.current)
            .ok_or(StatusCode::CONFLICT)?;
        let direct = current.name() == "DIRECT"
            && matches!(current.proto(), OutboundType::Direct);
        if !direct && !eligible(current.name(), current) {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        // Count collisions even with unsupported leaves and nested groups.
        // Selecting by an ambiguous name could otherwise test the wrong node.
        let mut names = HashSet::new();
        let mut duplicates = HashSet::new();
        for node in &snapshot.members {
            if !names.insert(node.name()) {
                duplicates.insert(node.name());
            }
        }
        if duplicates.contains(current.name())
            || (!direct && current.name() == "DIRECT")
        {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let mut members = Vec::new();
        if !direct {
            members.push(current.clone());
        }
        let mut truncated = false;
        for node in &snapshot.members {
            let name = node.name();
            if name == current.name()
                || name == "DIRECT"
                || duplicates.contains(name)
                || !eligible(name, node)
            {
                continue;
            }
            if members.len() >= MAX_CHOICES {
                truncated = true;
                break;
            }
            members.push(node.clone());
        }
        let revision = std::iter::once(snapshot.revision)
            .chain(snapshot.provider_revisions)
            .map(|counter| counter.to_string())
            .collect::<Vec<_>>()
            .join(".");
        Ok(Self {
            selector: Selector {
                group: group.to_owned(),
                current: current.name().to_owned(),
                revision,
            },
            members,
            truncated,
        })
    }

    pub(super) fn names(&self) -> Vec<String> {
        self.members
            .iter()
            .map(|node| node.name().to_owned())
            .collect()
    }

    pub(super) fn resolve(
        &self,
        names: &[String],
        direct_baseline: bool,
    ) -> Result<Vec<AnyOutboundHandler>, StatusCode> {
        let current = &self.selector.current;
        // DIRECT has its own step. A proxy reference must be measured first.
        if names.is_empty()
            || (current != "DIRECT"
                && ((!direct_baseline && names.len() < 2) || &names[0] != current))
        {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        names
            .iter()
            .map(|name| {
                self.members
                    .iter()
                    .find(|node| node.name() == name)
                    .cloned()
                    .ok_or(StatusCode::UNPROCESSABLE_ENTITY)
            })
            .collect()
    }
}

impl Selector {
    pub(super) fn uses_direct(&self) -> bool {
        self.current == "DIRECT"
    }

    pub(super) async fn validate(
        &self,
        state: &Probes,
    ) -> Result<Scope, StatusCode> {
        let scope = Scope::read(state, &self.group)
            .await
            .map_err(|_| StatusCode::CONFLICT)?;
        if scope.selector != *self {
            return Err(StatusCode::CONFLICT);
        }
        Ok(scope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::socks::outbound::{Handler, HandlerOptions};
    use std::sync::Arc;

    fn leaf(name: &str) -> AnyOutboundHandler {
        Arc::new(Handler::new(HandlerOptions {
            name: name.to_owned(),
            common_opts: Default::default(),
            server: "127.0.0.1".into(),
            port: 1234,
            user: None,
            password: None,
            udp: false,
            tls_client: None,
        }))
    }

    fn snapshot(
        current: usize,
        revision: u64,
        members: Vec<AnyOutboundHandler>,
    ) -> SelectorSnapshot {
        SelectorSnapshot {
            revision: 2,
            provider_revisions: vec![1, revision],
            current,
            members,
        }
    }

    #[test]
    fn only_internal_direct_readback_allows_the_current_proxy_alone() {
        let scope = Scope::from_snapshot(
            "group",
            snapshot(1, 3, vec![leaf("a"), leaf("b")]),
        )
        .unwrap();
        assert!(scope.resolve(&["b".into()], false).is_err());
        assert!(scope.resolve(&["a".into()], true).is_err());
        assert_eq!(scope.resolve(&["b".into()], true).unwrap()[0].name(), "b");
    }

    #[test]
    fn duplicate_names_and_provider_replacements_cannot_reuse_a_result() {
        let members = vec![leaf("a"), leaf("b"), leaf("b"), leaf("c")];
        let first =
            Scope::from_snapshot("g", snapshot(0, 1, members.clone())).unwrap();
        assert_eq!(first.names(), ["a", "c"]);
        assert!(first.resolve(&["a".into(), "b".into()], false).is_err());
        assert!(Scope::from_snapshot("g", snapshot(1, 1, members.clone())).is_err());
        let updated = Scope::from_snapshot("g", snapshot(0, 2, members)).unwrap();
        assert_eq!(updated.names(), first.names());
        assert_ne!(updated.selector, first.selector);
    }

    #[test]
    fn a_late_reference_displaces_a_candidate_in_a_bounded_list() {
        let members = (0..=MAX_CHOICES)
            .map(|i| leaf(&i.to_string()))
            .collect::<Vec<_>>();
        let scope = Scope::from_snapshot(
            "g",
            snapshot(MAX_CHOICES, u64::MAX, members.clone()),
        )
        .unwrap();
        assert!(scope.truncated);
        assert_eq!(scope.names().len(), MAX_CHOICES);
        let nodes = scope
            .resolve(&[MAX_CHOICES.to_string(), "0".into()], false)
            .unwrap();
        assert!(Arc::ptr_eq(&nodes[0], &members[MAX_CHOICES]));
        assert!(Arc::ptr_eq(&nodes[1], &members[0]));
    }
}
