//! AnyTLS padding scheme: how the first packets of a session are split and
//! padded.

use std::{collections::HashMap, ops::RangeInclusive};

use crate::common::utils::{encode_hex, md5};
fn md5_str(bytes: &[u8]) -> String {
    encode_hex(&md5(bytes))
}

/// The scheme that anytls-go starts with. The MD5 covers these exact bytes.
pub(super) const DEFAULT_SCHEME: &str = "stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rule {
    Size(RangeInclusive<u16>),
    Check,
}

impl Rule {
    fn parse(rule: &str) -> Option<Self> {
        if rule == "c" {
            return Some(Self::Check);
        }
        let (a, b) = rule.split_once('-')?;
        let (a, b): (u16, u16) = (a.parse().ok()?, b.parse().ok()?);
        // Like anytls-go, `a-b` never gives `b`, unless both are the same.
        let (min, max) = (a.min(b), a.max(b));
        (min > 0).then(|| Self::Size(min..=min.max(max - 1)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Chunk {
    Size(u16),
    /// Stop here if the payload is already sent.
    Check,
}

#[derive(Debug)]
pub(super) struct PaddingScheme {
    md5: String,
    stop: u32,
    packets: HashMap<u32, Vec<Rule>>,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::parse(DEFAULT_SCHEME.as_bytes()).unwrap_or_else(|| Self {
            md5: md5_str(DEFAULT_SCHEME.as_bytes()),
            stop: 0,
            packets: HashMap::new(),
        })
    }
}

impl PaddingScheme {
    /// `None` without a valid `stop`. Like anytls-go, skips invalid sizes.
    pub(super) fn parse(raw: &[u8]) -> Option<Self> {
        let entries: HashMap<_, _> = std::str::from_utf8(raw)
            .ok()?
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        Some(Self {
            md5: md5_str(raw),
            stop: entries.get("stop")?.parse().ok()?,
            packets: entries
                .iter()
                .filter_map(|(packet, rules)| {
                    let rules = rules.split(',').filter_map(Rule::parse).collect();
                    Some((packet.parse().ok()?, rules))
                })
                .collect(),
        })
    }

    pub(super) fn md5(&self) -> &str {
        &self.md5
    }

    /// The length of `padding0`, which goes with the password.
    pub(super) fn auth_padding(&self) -> u16 {
        match self.chunks(0).first() {
            Some(Chunk::Size(size)) => *size,
            _ => 0,
        }
    }

    /// How to split packet number `packet`. Empty: send it as it is.
    pub(super) fn chunks(&self, packet: u32) -> Vec<Chunk> {
        if packet >= self.stop {
            return Vec::new();
        }
        self.packets
            .get(&packet)
            .into_iter()
            .flatten()
            .map(|rule| match rule {
                Rule::Size(range) => Chunk::Size(rand::random_range(range.clone())),
                Rule::Check => Chunk::Check,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scheme_follows_the_spec() {
        let scheme = PaddingScheme::default();
        assert_eq!(scheme.stop, 8);
        assert_eq!(scheme.auth_padding(), 30);
        assert!(matches!(scheme.chunks(1)[..], [Chunk::Size(100..=399)]));
        assert_eq!(scheme.chunks(2).len(), 9);
        assert_eq!(scheme.chunks(2)[1], Chunk::Check);
        assert!(scheme.chunks(8).is_empty());
    }

    #[test]
    fn parse_skips_invalid_sizes_and_needs_stop() {
        assert!(PaddingScheme::parse(b"1=1-2").is_none());
        assert!(PaddingScheme::parse(b"stop=x").is_none());
        let rules = b"stop=3\n1=0-5,70000-70001,9-9,65535-65535,c,x";
        let scheme = PaddingScheme::parse(rules);
        assert_eq!(
            scheme.map(|s| s.chunks(1)),
            Some(vec![Chunk::Size(9), Chunk::Size(65535), Chunk::Check])
        );
    }

    #[test]
    fn md5_covers_the_raw_scheme() {
        let scheme = PaddingScheme::parse(b"stop=0");
        assert_eq!(
            scheme.as_ref().map(PaddingScheme::md5),
            Some("47edb1f4ed8a99480bf416d178311f10")
        );
    }
}
