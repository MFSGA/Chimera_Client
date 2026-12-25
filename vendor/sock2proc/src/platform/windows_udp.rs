// SPDX-License-Identifier: MIT
use std::net::SocketAddr;

/// IP Helper UDP rows have no peer. Only attribute a local endpoint when
/// every compatible binding (including wildcards) has the same known owner.
pub(super) fn unique_owner(
    src: SocketAddr,
    rows: impl Iterator<Item = (SocketAddr, u32)>,
) -> Option<u32> {
    // A forwarded LAN client can share a source port with a local socket.
    // A wildcard alone only proves locality for a loopback source.
    let mut local_source = src.ip().is_loopback();
    let mut owner = None;
    for (local, pid) in rows {
        if local.port() != src.port() || local.is_ipv4() != src.is_ipv4() {
            continue;
        }
        if !local.ip().is_unspecified() && local.ip() != src.ip() {
            continue;
        }
        if let (SocketAddr::V6(a), SocketAddr::V6(b)) = (src, local) {
            if a.scope_id() != 0 && b.scope_id() != 0 && a.scope_id() != b.scope_id()
            {
                continue;
            }
        }
        if pid == 0 || owner.is_some_and(|previous| previous != pid) {
            return None;
        }
        local_source |= !local.ip().is_unspecified();
        owner = Some(pid);
    }
    owner.filter(|_| local_source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_known_owner_across_exact_and_wildcard_bindings() {
        for (exact, any) in [("127.0.0.1:53", "0.0.0.0:53"), ("[::1]:53", "[::]:53")]
        {
            let src = exact.parse().unwrap();
            let wildcard = any.parse().unwrap();
            let lookup =
                |rows: &[(SocketAddr, u32)]| unique_owner(src, rows.iter().copied());
            assert_eq!(lookup(&[(wildcard, 7)]), Some(7));
            assert_eq!(lookup(&[(src, 7), (wildcard, 7)]), Some(7));
            assert_eq!(lookup(&[(src, 7), (wildcard, 8)]), None);
            assert_eq!(lookup(&[(wildcard, 8), (src, 7)]), None);
            assert_eq!(lookup(&[(src, 7), (src, 0)]), None);
            assert_eq!(lookup(&[(src, 7), (src, 8)]), None);
        }
    }

    #[test]
    fn remote_source_cannot_claim_local_wildcard() {
        for (remote, any) in [
            ("192.0.2.1:53", "0.0.0.0:53"),
            ("[2001:db8::1]:53", "[::]:53"),
        ] {
            let src = remote.parse().unwrap();
            let wildcard = (any.parse().unwrap(), 7);
            assert_eq!(unique_owner(src, [wildcard].into_iter()), None);
            assert_eq!(unique_owner(src, [wildcard, (src, 7)].into_iter()), Some(7));
            assert_eq!(unique_owner(src, [wildcard, (src, 8)].into_iter()), None);
        }
    }

    #[test]
    fn excludes_unrelated_bindings() {
        let src = "[fe80::1%2]:53".parse().unwrap();
        let rows = ["[fe80::1%3]:53", "[::]:54", "0.0.0.0:53", "[::1]:53"];
        assert_eq!(
            unique_owner(src, rows.into_iter().map(|a| (a.parse().unwrap(), 7))),
            None
        );
    }
}
