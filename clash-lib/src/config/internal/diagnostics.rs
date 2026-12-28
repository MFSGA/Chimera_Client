//! Read-only HTTPS targets. Validation happens before a runtime is published.
//! The controller can select a profile but cannot supply any part of a URL.
use std::{collections::HashSet, sync::Arc};

use crate::{Error, config::def::DiagnosticTarget};
use serde::Serialize;

/// A bounded, validated list. Callers of Config::Internal use the same
/// conversion as YAML and cannot introduce unvalidated destinations.
#[derive(Clone)]
pub struct DiagnosticTargets(pub(crate) Arc<[Service]>);

impl Serialize for DiagnosticTargets {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Service {
    pub(crate) id: String,
    pub(crate) host: String,
    pub(crate) path: String,
    expected_status: String,
    pub(crate) allow_direct: bool,
    #[serde(skip)]
    ranges: Vec<(u16, u16)>,
}

impl Service {
    pub(crate) fn accepts(&self, code: u16) -> bool {
        self.ranges
            .iter()
            .any(|&(lo, hi)| (lo..=hi).contains(&code))
    }
}

impl Default for DiagnosticTargets {
    fn default() -> Self {
        Self(Arc::new([
            Service {
                id: "generate-204".into(),
                host: "www.gstatic.com".into(),
                path: "/generate_204".into(),
                expected_status: "204".into(),
                allow_direct: true,
                ranges: vec![(204, 204)],
            },
            Service {
                id: "cloudflare".into(),
                host: "www.cloudflare.com".into(),
                path: "/".into(),
                expected_status: "200-299".into(),
                allow_direct: true,
                ranges: vec![(200, 299)],
            },
        ]))
    }
}

impl TryFrom<Option<Vec<DiagnosticTarget>>> for DiagnosticTargets {
    type Error = Error;
    fn try_from(value: Option<Vec<DiagnosticTarget>>) -> Result<Self, Error> {
        let Some(profiles) = value else {
            return Ok(Self::default());
        };
        if profiles.len() > 8 {
            return Err(Error::InvalidConfig(
                "diagnostic-targets supports at most 8 entries".into(),
            ));
        }
        let mut seen = HashSet::new();
        let mut services = Vec::with_capacity(profiles.len());
        for (index, profile) in profiles.into_iter().enumerate() {
            let error = |field: &str| {
                Error::InvalidConfig(format!(
                    "invalid diagnostic-targets[{index}].{field}"
                ))
            };
            let DiagnosticTarget {
                id,
                host,
                path,
                expected_status,
                allow_direct,
            } = profile;
            if !(1..=48).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                || !seen.insert(id.clone())
            {
                return Err(error("id"));
            }
            let host = host.to_ascii_lowercase();
            if !valid_host(&host) {
                return Err(error("host"));
            }
            if !path.starts_with('/')
                || path.len() > 192
                || path.contains("//")
                || path.split('/').any(|piece| matches!(piece, "." | ".."))
                || !path.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'/' | b'_' | b'-' | b'.' | b'~')
                })
            {
                return Err(error("path"));
            }
            let spec = expected_status.as_deref().unwrap_or("").trim();
            let spec = if spec.is_empty() { "200-299" } else { spec };
            if spec.len() > 96
                || !spec.bytes().all(|b| {
                    b.is_ascii_digit() || matches!(b, b' ' | b'-' | b',' | b'/')
                })
                || spec.split([',', '/']).any(|s| s.trim().is_empty())
            {
                return Err(error("expected-status"));
            }
            let ranges =
                parse_expected(Some(spec)).map_err(|_| error("expected-status"))?;
            if ranges.iter().any(|&(lo, hi)| lo < 200 || hi > 599) {
                return Err(error("expected-status"));
            }
            services.push(Service {
                id,
                host,
                path,
                expected_status: spec.to_owned(),
                allow_direct,
                ranges,
            });
        }
        Ok(Self(services.into()))
    }
}

fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        && rustls::pki_types::DnsName::try_from(host).is_ok()
        && matches!(url::Host::parse(host), Ok(url::Host::Domain(domain)) if domain == host)
        && ![
            "localhost",
            "local",
            "internal",
            "lan",
            "home.arpa",
            "onion",
            "invalid",
            "test",
        ]
        .iter()
        .any(|suffix| {
            host == *suffix
                || host.strip_suffix(suffix).is_some_and(|s| s.ends_with('.'))
        })
}

// parse_expected from meow-rs 058db74f, crates/meow-proxy/src/health.rs.
// This application additionally requires an explicit final HTTP status range.
// Copyright (c) 2026 Max Lv
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
fn parse_expected(spec: Option<&str>) -> Result<Vec<(u16, u16)>, String> {
    let s = spec.unwrap_or("").trim();
    if s.is_empty() {
        return Ok(vec![(200, 299)]);
    }
    if s == "*" {
        return Ok(vec![(0, u16::MAX)]);
    }
    let mut out = Vec::new();
    for piece in s.split([',', '/']) {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        if piece == "*" {
            return Err(
                "expected: `*` (any status) must stand alone — it cannot be combined \
                 in a list"
                    .into(),
            );
        }
        if let Some((lo, hi)) = piece.split_once('-') {
            let lo: u16 = lo
                .trim()
                .parse()
                .map_err(|_| format!("expected: bad range {piece:?}"))?;
            let hi: u16 = hi
                .trim()
                .parse()
                .map_err(|_| format!("expected: bad range {piece:?}"))?;
            if lo > hi {
                return Err(format!("expected: inverted range {piece:?}"));
            }
            out.push((lo, hi));
        } else {
            let code: u16 = piece
                .parse()
                .map_err(|_| format!("expected: bad code {piece:?}"))?;
            out.push((code, code));
        }
    }
    if out.is_empty() {
        return Err("expected: empty".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> DiagnosticTarget {
        DiagnosticTarget {
            id: "status".into(),
            host: "Status.Example.COM".into(),
            path: "/status/ping~v2".into(),
            allow_direct: false,
            expected_status: Some("200-204/302, 401".into()),
        }
    }

    #[test]
    fn explicit_profiles_replace_defaults_and_use_meow_ranges() {
        assert_eq!(DiagnosticTargets::try_from(None).unwrap().0.len(), 2);
        assert!(
            DiagnosticTargets::try_from(Some(vec![]))
                .unwrap()
                .0
                .is_empty()
        );
        let targets = DiagnosticTargets::try_from(Some(vec![profile()])).unwrap();
        let service = &targets.0[0];
        assert_eq!(targets.0.len(), 1);
        assert_eq!(service.host, "status.example.com");
        for code in [200, 201, 204, 302, 401] {
            assert!(service.accepts(code));
        }
        for code in [205, 301, 403, 500] {
            assert!(!service.accepts(code));
        }
        let yaml: DiagnosticTarget =
            serde_yaml::from_str("id: foo\nhost: example.com\npath: /\n").unwrap();
        let plain = DiagnosticTargets::try_from(Some(vec![yaml])).unwrap();
        assert!(!plain.0[0].allow_direct);
        assert!(plain.0[0].accepts(299));
        assert!(!plain.0[0].accepts(300));
        assert!(
            serde_yaml::from_str::<DiagnosticTarget>(
                "id: foo\nhost: example.com\npath: /\nheaders: {}"
            )
            .is_err()
        );
    }

    #[test]
    fn profiles_are_bounded_and_reject_addresses_queries_secrets_and_ambiguous_statuses()
     {
        assert!(
            DiagnosticTargets::try_from(Some(vec![profile(), profile()])).is_err()
        );
        let large = (0..9)
            .map(|i| DiagnosticTarget {
                id: format!("id{i}"),
                ..profile()
            })
            .collect();
        assert!(DiagnosticTargets::try_from(Some(large)).is_err());
        for host in [
            "127.0.0.1",
            "192.168.1.1",
            "0x7f.1",
            "[::1]",
            "secret-probe@a.com",
            "router",
            "foo.Local",
            "a.home.arpa",
            "internal.lan",
            "w.example.com.",
            "a..com",
            "a.com:443",
            "a.com\r\nB: x",
            "https://a.com",
        ] {
            let value = DiagnosticTargets::try_from(Some(vec![DiagnosticTarget {
                host: host.into(),
                ..profile()
            }]));
            let Err(err) = value else {
                panic!("accepted invalid host")
            };
            assert!(!err.to_string().contains("secret-probe"));
        }
        for path in [
            "",
            "//example.com",
            "/path?key=secret-probe",
            "/#fragment",
            "/%2f",
            "/../a",
            "/x\r\n",
            "https://example.com",
            "/a b",
        ] {
            assert!(
                DiagnosticTargets::try_from(Some(vec![DiagnosticTarget {
                    path: path.into(),
                    ..profile()
                }]))
                .is_err()
            );
        }
        for range in [
            "*", "200/", "1", "100-199", "600", "200-600", "302-201", "204,,301",
            "500/abc", "200,*",
        ] {
            assert!(
                DiagnosticTargets::try_from(Some(vec![DiagnosticTarget {
                    expected_status: Some(range.into()),
                    ..profile()
                }]))
                .is_err()
            );
        }
    }
}
