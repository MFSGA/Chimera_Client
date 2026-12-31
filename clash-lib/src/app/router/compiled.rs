//! Compiled slots, the 64-rule threshold and the minimum-index ceiling
//! adapt meow-rs 058db74f meow-tunnel/src/{rule_ir,match_engine}.rs.
//! MIT, copyright 2026 Max Lv. Full notice in compiled/domain_index.rs.
mod domain_index;
mod ip_batch;

use std::net::IpAddr;

use ipnet::IpNet;

use super::{RuleMatcher, RuleType};
use crate::session::{Network, Session};

const LINEAR_SCAN_RULE_LIMIT: usize = 64;

/// Counts only. Precomputed on load so a diagnostic read neither walks the
/// rule list nor exposes target, interface, or payload strings.
#[derive(Clone, Copy, Debug, Default, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RulePlanSummary {
    pub(crate) rule_count: usize,
    pub(crate) indexed_domain_rules: usize,
    pub(crate) inline_rules: usize,
    pub(crate) unreachable_rules: usize,
}

pub(super) struct CompiledRuleSet {
    /// Only the non-indexed predicates, in original order.
    pub(super) slots: Box<[CompiledRuleSlot]>,
    domain_index: Option<domain_index::DomainIndex>,
    pub(super) summary: RulePlanSummary,
}

pub(super) struct CompiledRuleSlot {
    pub(super) rule_index: usize,
    op: RuleOp,
}

pub(super) enum Decision {
    NeedIp,
    Miss,
    Hit(usize),
}

enum RuleOp {
    Batch {
        table: Box<ip_batch::IpCidrBatch>,
        src: bool,
        no_resolve: bool,
    },
    Country {
        code: Box<str>,
        no_resolve: bool,
    },
    IpCidr {
        net: IpNet,
        src: bool,
        no_resolve: bool,
    },
    SrcPort(u16),
    DstPort(u16),
    Network(Network),
    Match,
    /// Reuse the full matcher for composite rules, providers, process
    /// attribution, regex and non-indexed domain patterns.
    Matcher,
}

impl CompiledRuleSlot {
    #[inline]
    pub(super) fn evaluate(
        &self,
        rules: &[Box<dyn RuleMatcher>],
        sess: &mut Session,
        allow_ip_resolution: bool,
        geo_ip: Option<IpAddr>,
        find_process: &mut dyn FnMut(&mut Session),
    ) -> Decision {
        let needs_ip = |no_resolve: bool| {
            !no_resolve
                && allow_ip_resolution
                && sess.resolved_ip.is_none()
                && sess.destination.is_domain()
        };
        let matched = match &self.op {
            RuleOp::Match => true,
            RuleOp::SrcPort(port) => sess.source.port() == *port,
            RuleOp::DstPort(port) => sess.destination.port() == *port,
            RuleOp::Network(network) => sess.network == *network,
            RuleOp::IpCidr {
                net,
                src,
                no_resolve,
            } => {
                if *src {
                    net.contains(&sess.source.ip())
                } else {
                    if needs_ip(*no_resolve) {
                        return Decision::NeedIp;
                    }
                    sess.resolved_ip
                        .or(sess.destination.ip())
                        .is_some_and(|ip| net.contains(&ip))
                }
            }
            RuleOp::Batch {
                table,
                src,
                no_resolve,
            } => {
                if needs_ip(*no_resolve) {
                    return Decision::NeedIp;
                }
                let ip = if *src {
                    Some(sess.source.ip())
                } else {
                    sess.resolved_ip.or(sess.destination.ip())
                };
                return ip
                    .and_then(|ip| table.first(ip))
                    .map_or(Decision::Miss, Decision::Hit);
            }
            RuleOp::Country { code, no_resolve }
                if geo_ip.is_some()
                    && geo_ip == sess.resolved_ip.or(sess.destination.ip()) =>
            {
                if needs_ip(*no_resolve) {
                    return Decision::NeedIp;
                }
                sess.country.as_deref() == Some(code.as_ref())
            }
            RuleOp::Country { .. } | RuleOp::Matcher => {
                let Some(hit) = rules[self.rule_index]
                    .evaluate_for_route_with_process(
                        sess,
                        allow_ip_resolution,
                        find_process,
                    )
                else {
                    return Decision::NeedIp;
                };
                hit
            }
        };
        if matched {
            Decision::Hit(self.rule_index)
        } else {
            Decision::Miss
        }
    }
}

impl CompiledRuleSet {
    pub(super) fn compile(rules: &[RuleType]) -> Self {
        let mut summary = RulePlanSummary {
            rule_count: rules.len(),
            ..Default::default()
        };
        let mut index = domain_index::Builder::new();
        let indexed = rules.len() > LINEAR_SCAN_RULE_LIMIT;
        let mut slots = Vec::new();
        let mut next = 0;
        for (rule_index, rule) in rules.iter().enumerate() {
            if rule_index < next {
                continue;
            }
            let op = match predicate(rule) {
                RuleType::Domain { domain, .. }
                    if indexed && index.insert_rule(rule_index, domain, false) =>
                {
                    summary.indexed_domain_rules += 1;
                    continue;
                }
                RuleType::DomainSuffix { domain_suffix, .. }
                    if indexed
                        && index.insert_rule(rule_index, domain_suffix, true) =>
                {
                    summary.indexed_domain_rules += 1;
                    continue;
                }
                RuleType::SrcPort { port, .. } => RuleOp::SrcPort(*port),
                RuleType::DstPort { port, .. } => RuleOp::DstPort(*port),
                RuleType::Network { network, .. } => RuleOp::Network(*network),
                RuleType::IpCidr {
                    ipnet, no_resolve, ..
                } => RuleOp::IpCidr {
                    net: *ipnet,
                    src: false,
                    no_resolve: *no_resolve,
                },
                RuleType::SrcCidr { ipnet, .. } => RuleOp::IpCidr {
                    net: *ipnet,
                    src: true,
                    no_resolve: true,
                },
                RuleType::GeoIP {
                    country_code,
                    no_resolve,
                    ..
                } => RuleOp::Country {
                    code: country_code.as_str().into(),
                    no_resolve: *no_resolve,
                },
                RuleType::Match { .. } => RuleOp::Match,
                _ => RuleOp::Matcher,
            };
            if let RuleOp::IpCidr {
                src, no_resolve, ..
            } = op
                && let Some((table, len)) = ip_batch::IpCidrBatch::compile(
                    rules, rule_index, src, no_resolve,
                )
            {
                // Keep the common first hit as cheap as a single inline rule.
                slots.push(CompiledRuleSlot { rule_index, op });
                slots.push(CompiledRuleSlot {
                    rule_index: rule_index + 1,
                    op: RuleOp::Batch {
                        table,
                        src,
                        no_resolve,
                    },
                });
                next = rule_index + len;
                summary.inline_rules += len;
                continue;
            }
            let terminal = matches!(op, RuleOp::Match);
            if !matches!(op, RuleOp::Matcher | RuleOp::Country { .. }) {
                summary.inline_rules += 1;
            }
            slots.push(CompiledRuleSlot { rule_index, op });
            if terminal {
                // Keep validating and exposing the original tail through
                // /rules. Only the executable plan stops at a terminal MATCH.
                summary.unreachable_rules = rules.len() - rule_index - 1;
                break;
            }
        }
        Self {
            slots: slots.into_boxed_slice(),
            domain_index: index.into_sealed(),
            summary,
        }
    }

    /// Original matcher-only path for differential and custom-matcher tests.
    #[cfg(test)]
    pub(super) fn linear(n: usize) -> Self {
        Self {
            slots: (0..n)
                .map(|rule_index| CompiledRuleSlot {
                    rule_index,
                    op: RuleOp::Matcher,
                })
                .collect(),
            domain_index: None,
            summary: RulePlanSummary {
                rule_count: n,
                ..Default::default()
            },
        }
    }

    pub(super) fn domain_hit(&self, session: &Session) -> Option<usize> {
        self.domain_index
            .as_ref()?
            .search(session.destination.domain()?)
    }
}

/// An interface decorates the selected rule, never the predicate. The
/// original matcher remains the sole source of its target and explanation.
pub(super) fn predicate(mut rule: &RuleType) -> &RuleType {
    while let RuleType::WithInterface { rule: inner, .. } = rule {
        rule = inner;
    }
    rule
}

#[cfg(test)]
mod tests;
