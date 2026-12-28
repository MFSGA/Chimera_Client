//! Configured TCP chains only. Do not compose arbitrary hops from controller
//! input, advance a group or write a failure back into the health registry.
use http::StatusCode;
use serde::{Deserialize, Serialize};

use super::{
    AnyOutboundHandler, Probes, eligible,
    selector::{Scope, Selector},
    transport::Step,
    valid_name,
};
use crate::proxy::OutboundType;

const INVALID: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const MAX_HOPS: usize = 4;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Kind {
    Dialer,
    Relay,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Chain {
    name: String,
    kind: Kind,
    hops: Vec<String>,
    revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    selector: Option<Selector>,
}

pub(super) struct Plan {
    pub(super) chain: Chain,
    fronts: Vec<AnyOutboundHandler>,
    pub(super) truncated: bool,
    /// Fixed hops after the selected front, including the final proxy.
    pub(super) tail: Vec<AnyOutboundHandler>,
}

pub(super) fn configured(name: &str, proxy: &AnyOutboundHandler) -> bool {
    valid_name(name)
        && name == proxy.name()
        && (matches!(proxy.proto(), OutboundType::Relay)
            || (proxy.support_dialer().is_some()
                && proxy.supports_isolated_probe()
                && proxy.try_as_group_handler().is_none()))
}

impl Plan {
    pub(super) async fn read(
        state: &Probes,
        name: &str,
    ) -> Result<Self, StatusCode> {
        let owner = state
            .manager
            .get_outbound(name)
            .await
            .filter(|p| configured(name, p))
            .ok_or(INVALID)?;
        let (kind, revision, first, tail) = if let Some(via) = owner.support_dialer()
        {
            let first = state.manager.get_outbound(via).await.ok_or(INVALID)?;
            (Kind::Dialer, "1".to_owned(), first, vec![owner])
        } else {
            let relay = owner
                .try_as_group_handler()
                .and_then(|g| g.as_relay())
                .ok_or(INVALID)?;
            let (revisions, mut hops) =
                relay.inspect(MAX_HOPS).await.ok_or(INVALID)?;
            if hops.len() < 2
                || hops[1..].iter().any(|hop| !eligible(hop.name(), hop))
            {
                return Err(INVALID);
            }
            let revision = revisions
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(".");
            (Kind::Relay, revision, hops.remove(0), hops)
        };
        let mut hops = vec![first.name().to_owned()];
        for hop in &tail {
            if hops.iter().any(|previous| previous == hop.name()) {
                return Err(INVALID);
            }
            hops.push(hop.name().to_owned());
        }

        let (fronts, truncated, selector) =
            if matches!(first.proto(), OutboundType::Selector) {
                let mut scope = Scope::read(state, first.name()).await?;
                if scope.selector.uses_direct()
                    || scope.members.is_empty()
                    || hops.iter().any(|name| name == scope.members[0].name())
                {
                    return Err(INVALID);
                }
                scope
                    .members
                    .retain(|node| !hops.iter().any(|name| name == node.name()));
                (scope.members, scope.truncated, Some(scope.selector))
            } else if eligible(first.name(), &first) {
                (vec![first], false, None)
            } else {
                return Err(INVALID);
            };
        let chain = Chain {
            name: name.to_owned(),
            kind,
            revision,
            hops,
            selector,
        };
        Ok(Self {
            chain,
            fronts,
            tail,
            truncated,
        })
    }

    pub(super) fn names(&self) -> Vec<String> {
        self.fronts
            .iter()
            .map(|node| node.name().to_owned())
            .collect()
    }

    pub(super) fn resolve(
        &self,
        names: &[String],
        target: &str,
    ) -> Result<Vec<AnyOutboundHandler>, StatusCode> {
        // At most two pairs within the original four-path budget. The first
        // member is always the current front, including in manual groups.
        if !(1..=2).contains(&names.len()) || names[0] != self.fronts[0].name() {
            return Err(INVALID);
        }
        let nodes = names
            .iter()
            .map(|name| {
                self.fronts
                    .iter()
                    .find(|node| node.name() == name)
                    .cloned()
                    .ok_or(INVALID)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Never substitute a different URL for a self-target check.
        if nodes.iter().chain(&self.tail).any(|node| {
            node.server_name().is_some_and(|host| {
                host.trim_end_matches('.').eq_ignore_ascii_case(target)
            })
        }) {
            return Err(INVALID);
        }
        Ok(nodes)
    }
}

impl Chain {
    pub(super) async fn validate(&self, state: &Probes) -> Result<Plan, StatusCode> {
        let plan = Plan::read(state, &self.name)
            .await
            .map_err(|_| StatusCode::CONFLICT)?;
        if plan.chain != *self {
            return Err(StatusCode::CONFLICT);
        }
        Ok(plan)
    }
}

// Adapted from meow-rs 058db74f health.rs, diagnose_member / diagnose_chain.
// Classify TLS reachability here. HTTP outcomes remain separate observations.
// Copyright (c) 2026 Max Lv
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum Diagnosis {
    Reached,
    Failed,
    Inconclusive,
    Down,
    Skipped,
}

#[derive(Serialize)]
pub(super) struct Comparison {
    diagnosis: Diagnosis,
    path: Step,
}

pub(super) fn compare(alone: &[Step], chains: Vec<Step>) -> Vec<Comparison> {
    let mut found = chains
        .into_iter()
        .zip(alone)
        .map(|(path, member)| {
            let diagnosis = match (path.verified(), member.verified()) {
                _ if path.was_skipped() || member.was_skipped() => {
                    Diagnosis::Skipped
                }
                (true, _) => Diagnosis::Reached,
                (false, true) => Diagnosis::Failed,
                (false, false) => Diagnosis::Down,
            };
            Comparison { diagnosis, path }
        })
        .collect::<Vec<_>>();
    let reached = found.iter().any(|m| m.diagnosis == Diagnosis::Reached);
    if !reached {
        for member in &mut found {
            if member.diagnosis == Diagnosis::Failed {
                member.diagnosis = Diagnosis::Inconclusive;
            }
        }
    }
    found
}
