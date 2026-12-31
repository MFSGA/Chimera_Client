//! Adapted from clash-rs 0b623aa9, app/router/mod.rs. Only adjacent rules
//! with identical lookup requirements can share a step in the local plan.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ip_network_table_deps_treebitmap::IpLookupTable;
use ipnet::IpNet;

use super::{RuleType, predicate};

const MIN_BATCH_SPAN: usize = 8;

pub(super) struct IpCidrBatch {
    v4: IpLookupTable<Ipv4Addr, usize>,
    v6: IpLookupTable<Ipv6Addr, usize>,
}

fn member(rule: &RuleType, src: bool, no_resolve_key: bool) -> Option<IpNet> {
    match predicate(rule) {
        RuleType::IpCidr {
            ipnet, no_resolve, ..
        } if !src && no_resolve_key == *no_resolve => Some(*ipnet),
        RuleType::SrcCidr { ipnet, .. } if src => Some(*ipnet),
        _ => None,
    }
}

impl IpCidrBatch {
    pub(super) fn compile(
        rules: &[RuleType],
        start: usize,
        src: bool,
        no_resolve: bool,
    ) -> Option<(Box<Self>, usize)> {
        let len = rules[start..]
            .iter()
            .take_while(|r| member(r, src, no_resolve).is_some())
            .count();
        if len < MIN_BATCH_SPAN {
            return None;
        }
        let mut v4 = IpLookupTable::new();
        let mut v6 = IpLookupTable::new();
        for (offset, rule) in rules[start + 1..start + len].iter().enumerate() {
            let rule_idx = start + 1 + offset;
            match member(rule, src, no_resolve)? {
                IpNet::V4(n) => {
                    let addr = n.trunc().addr();
                    let mask = u32::from(n.prefix_len());
                    if v4.exact_match(addr, mask).is_none() {
                        v4.insert(addr, mask, rule_idx);
                    }
                }
                IpNet::V6(n) => {
                    let addr = n.trunc().addr();
                    let mask = u32::from(n.prefix_len());
                    if v6.exact_match(addr, mask).is_none() {
                        v6.insert(addr, mask, rule_idx);
                    }
                }
            }
        }
        Some((Box::new(Self { v4, v6 }), len))
    }

    pub(super) fn first(&self, ip: IpAddr) -> Option<usize> {
        match ip {
            IpAddr::V4(addr) => self.v4.matches(addr).map(|(_, _, &idx)| idx).min(),
            IpAddr::V6(addr) => self.v6.matches(addr).map(|(_, _, &idx)| idx).min(),
        }
    }
}
