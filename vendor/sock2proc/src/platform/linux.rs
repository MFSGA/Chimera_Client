// SPDX-License-Identifier: MIT

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{OnceLock, RwLock},
};

use netlink_packet_core::{
    DoneMessage, NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_REQUEST,
};
use netlink_packet_sock_diag::{
    constants::*,
    inet::{ExtensionFlags, InetRequest, SocketId, StateFlags},
    SockDiagMessage,
};
use netlink_sys::{protocols::NETLINK_SOCK_DIAG, Socket, SocketAddr};

use crate::{utils::pre_condition, NetworkProtocol};

type SocketOwner = (u32, u32);

const SOCKET_OWNER_CACHE_CAPACITY: usize = 4096;
const INET_DIAG_NOCOOKIE: [u8; 8] = [u8::MAX; 8];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CachedProcessOwner {
    pid: u32,
    fd: u32,
}

#[derive(Default)]
struct ProcessOwnerCache {
    owners: HashMap<SocketOwner, CachedProcessOwner>,
    insertion_order: VecDeque<SocketOwner>,
}

impl ProcessOwnerCache {
    fn get(&self, owner: SocketOwner) -> Option<CachedProcessOwner> {
        self.owners.get(&owner).copied()
    }

    fn insert(&mut self, owner: SocketOwner, process: CachedProcessOwner) {
        if !self.owners.contains_key(&owner) {
            self.insertion_order.push_back(owner);
        }
        self.owners.insert(owner, process);

        while self.owners.len() > SOCKET_OWNER_CACHE_CAPACITY {
            let Some(oldest) = self.insertion_order.pop_front() else {
                break;
            };
            self.owners.remove(&oldest);
        }
    }

    fn remove_if_matches(
        &mut self,
        owner: SocketOwner,
        process: CachedProcessOwner,
    ) {
        if self.owners.get(&owner) == Some(&process) {
            self.owners.remove(&owner);
            self.insertion_order.retain(|queued| *queued != owner);
        }
    }
}

static PROCESS_OWNER_CACHE: OnceLock<RwLock<ProcessOwnerCache>> = OnceLock::new();

fn process_owner_cache() -> &'static RwLock<ProcessOwnerCache> {
    PROCESS_OWNER_CACHE.get_or_init(|| RwLock::new(ProcessOwnerCache::default()))
}

struct SockDiagClient {
    socket: Socket,
    sequence: u32,
    send_buffer: Vec<u8>,
    receive_buffer: Vec<u8>,
}

impl SockDiagClient {
    fn new() -> Option<Self> {
        let mut socket = Socket::new(NETLINK_SOCK_DIAG).ok()?;
        socket.bind_auto().ok()?;
        socket.connect(&SocketAddr::new(0, 0)).ok()?;
        Some(Self {
            socket,
            sequence: 1,
            send_buffer: Vec::with_capacity(128),
            receive_buffer: vec![0; 4096],
        })
    }

    fn next_sequence(&mut self) -> u32 {
        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        sequence
    }
}

thread_local! {
    static SOCK_DIAG_CLIENT: RefCell<Option<SockDiagClient>> = const { RefCell::new(None) };
}

/// Dump responses are not guaranteed to be filtered by the socket-id
/// fields of an INET_DIAG request. Never attribute an arbitrary first socket.
fn socket_id_matches(
    id: &SocketId,
    src: Option<std::net::SocketAddr>,
    dst: Option<std::net::SocketAddr>,
) -> bool {
    let local_matches = socket_id_matches_source(id, src);
    let remote_matches = dst.is_none_or(|addr| {
        addr.port() == id.destination_port && addr.ip() == id.destination_address
    });
    local_matches && remote_matches
}

fn socket_id_matches_source(
    id: &SocketId,
    src: Option<std::net::SocketAddr>,
) -> bool {
    src.is_none_or(|addr| {
        addr.port() == id.source_port
            && (addr.ip() == id.source_address
                || (id.source_address.is_unspecified()
                    && addr.is_ipv4() == id.source_address.is_ipv4()))
    })
}

/// Unconnected UDP sockets have no remote endpoint in `inet_diag`.
fn is_unconnected_udp(id: &SocketId) -> bool {
    id.destination_port == 0 && id.destination_address.is_unspecified()
}

fn record_unique_socket_owner(
    candidate: &mut Option<SocketOwner>,
    ambiguous: &mut bool,
    owner: SocketOwner,
) {
    match *candidate {
        None => *candidate = Some(owner),
        Some(previous) if previous != owner => *ambiguous = true,
        Some(_) => {}
    }
}

fn unique_socket_owner(
    candidate: Option<SocketOwner>,
    ambiguous: bool,
) -> Option<SocketOwner> {
    (!ambiguous).then_some(candidate).flatten()
}

fn unique_udp_socket_owner(
    exact_owner: Option<SocketOwner>,
    exact_owner_ambiguous: bool,
    unconnected_udp_owner: Option<SocketOwner>,
    unconnected_udp_owner_ambiguous: bool,
) -> Option<SocketOwner> {
    if exact_owner_ambiguous || unconnected_udp_owner_ambiguous {
        return None;
    }

    let exact_owner = unique_socket_owner(exact_owner, false);
    let unconnected_udp_owner = unique_socket_owner(unconnected_udp_owner, false);
    match (exact_owner, unconnected_udp_owner) {
        (Some(exact), Some(unconnected)) if exact != unconnected => None,
        (Some(owner), _) | (_, Some(owner)) => Some(owner),
        (None, None) => None,
    }
}

fn dump_message_is_interrupted(header: &NetlinkHeader) -> bool {
    header.flags & NLM_F_DUMP_INTR != 0
}

fn dump_completed_successfully(header: &NetlinkHeader, done: &DoneMessage) -> bool {
    !dump_message_is_interrupted(header) && done.code == 0
}

/// Netlink frames are 4-byte aligned; the header length excludes padding.
fn aligned_message_len(len: usize) -> Option<usize> {
    len.checked_add(3).map(|len| len & !3)
}

/// Reject malformed Netlink envelopes before decoding kernel input.
fn decode_sock_diag_message(
    bytes: &[u8],
) -> Option<NetlinkMessage<SockDiagMessage>> {
    let length = u32::from_ne_bytes(bytes.get(0..4)?.try_into().ok()?) as usize;
    if length < 16 || length > bytes.len() {
        return None;
    }
    NetlinkMessage::<SockDiagMessage>::deserialize(&bytes[..length]).ok()
}

pub fn find_process_name(
    src: Option<std::net::SocketAddr>,
    dst: Option<std::net::SocketAddr>,
    proto: NetworkProtocol,
) -> Option<String> {
    if !pre_condition(src, dst) {
        return None;
    }

    let (uid, inode) = resolve_uid_inode(src, dst, proto)?;
    resolve_process_name(uid, inode)
}

fn resolve_process_name(uid: u32, inode: u32) -> Option<String> {
    let owner = (uid, inode);
    let cached_process = process_owner_cache()
        .read()
        .ok()
        .and_then(|cache| cache.get(owner));

    if let Some(process) = cached_process {
        if let Some(name) = resolve_cached_process_name(owner, process) {
            return Some(name);
        }

        if let Ok(mut cache) = process_owner_cache().write() {
            cache.remove_if_matches(owner, process);
        }
    }

    let (name, process) = resolve_process_name_by_proc_search(uid, inode).ok()?;
    if let Ok(mut cache) = process_owner_cache().write() {
        cache.insert(owner, process);
    }
    Some(name)
}

fn resolve_cached_process_name(
    owner: SocketOwner,
    process: CachedProcessOwner,
) -> Option<String> {
    let process_path = PathBuf::from("/proc").join(process.pid.to_string());
    let metadata = fs::metadata(&process_path).ok()?;
    if !metadata.is_dir() || metadata.uid() != owner.0 {
        return None;
    }

    let fd_path = process_path.join("fd").join(process.fd.to_string());
    let link = fs::read_link(fd_path).ok()?;
    let expected_socket = format!("socket:[{}]", owner.1);
    if link.as_os_str().as_bytes() != expected_socket.as_bytes() {
        return None;
    }

    read_process_name(&process_path).ok()
}

fn resolve_uid_inode(
    src: Option<std::net::SocketAddr>,
    dst: Option<std::net::SocketAddr>,
    proto: NetworkProtocol,
) -> Option<(u32, u32)> {
    SOCK_DIAG_CLIENT.with(|client_slot| {
        let mut client_slot = client_slot.borrow_mut();
        if client_slot.is_none() {
            *client_slot = Some(SockDiagClient::new()?);
        }

        let mut query_complete = false;
        let result = {
            let client = client_slot.as_mut()?;
            let sequence = client.next_sequence();
            resolve_uid_inode_with_client(
                client,
                sequence,
                src,
                dst,
                proto,
                &mut query_complete,
            )
        };

        if !query_complete {
            *client_slot = None;
        }
        result
    })
}

fn resolve_uid_inode_with_client(
    client: &mut SockDiagClient,
    sequence: u32,
    src: Option<std::net::SocketAddr>,
    dst: Option<std::net::SocketAddr>,
    proto: NetworkProtocol,
    query_complete: &mut bool,
) -> Option<(u32, u32)> {
    // A missing NETLINK_SOCK_DIAG protocol or insufficient privileges must
    // never crash a forwarding task (release builds use panic = "abort").
    let exact_tcp_query =
        proto == NetworkProtocol::TCP && src.is_some() && dst.is_some();
    let mut nl_hdr = NetlinkHeader::default();
    nl_hdr.flags = NLM_F_REQUEST | if exact_tcp_query { 0 } else { NLM_F_DUMP };
    nl_hdr.sequence_number = sequence;
    let (mut socket_id, family) = if crate::utils::is_ipv6(src, dst) {
        (SocketId::new_v6(), AF_INET6)
    } else {
        (SocketId::new_v4(), AF_INET)
    };
    if let Some(addr) = src {
        socket_id.source_address = addr.ip();
        socket_id.source_port = addr.port();
    }
    // Linux reports unconnected UDP sockets with an unspecified remote
    // endpoint. Keep the dump keyed to the local tuple, then prefer an exact
    // connected-UDP match and only fall back to a unique unconnected socket.
    if proto != NetworkProtocol::UDP {
        if let Some(addr) = dst {
            socket_id.destination_address = addr.ip();
            socket_id.destination_port = addr.port();
        }
    }
    if exact_tcp_query {
        // The kernel ignores the cookie constraint only when it is all ones.
        // SocketId::new_v4/v6 defaults to zero, which would reject a live socket.
        socket_id.cookie = INET_DIAG_NOCOOKIE;
    }

    let mut packet = NetlinkMessage::new(
        nl_hdr,
        SockDiagMessage::InetRequest(InetRequest {
            family,
            protocol: proto as _,
            extensions: ExtensionFlags::empty(),
            states: StateFlags::all(),
            socket_id,
        })
        .into(),
    );

    packet.finalize();

    client.send_buffer.resize(packet.buffer_len(), 0);
    packet.serialize(&mut client.send_buffer[..]);

    client.socket.send(&client.send_buffer, 0).ok()?;

    let mut exact_owner = None;
    let mut exact_owner_ambiguous = false;
    let mut unconnected_udp_owner = None;
    let mut unconnected_udp_owner_ambiguous = false;
    let mut first_matching_owner = None;
    while let Ok(size) = client.socket.recv(&mut &mut client.receive_buffer[..], 0) {
        if size == 0 || size > client.receive_buffer.len() {
            return None;
        }
        let mut offset = 0usize;
        while offset < size {
            let bytes = &client.receive_buffer[offset..size];
            let rx_packet = decode_sock_diag_message(bytes)?;
            if rx_packet.header.sequence_number != sequence {
                return None;
            }
            let message_len = rx_packet.header.length as usize;
            if message_len == 0 || message_len > bytes.len() {
                return None;
            }
            if dump_message_is_interrupted(&rx_packet.header) {
                return None;
            }
            match rx_packet.payload {
                NetlinkPayload::Noop => {}
                NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(
                    response,
                )) => {
                    let id = &response.header.socket_id;
                    let owner = (response.header.uid, response.header.inode);
                    if exact_tcp_query {
                        *query_complete = true;
                        return socket_id_matches(id, src, dst).then_some(owner);
                    }
                    if socket_id_matches(id, src, dst) {
                        if proto == NetworkProtocol::UDP && dst.is_some() {
                            record_unique_socket_owner(
                                &mut exact_owner,
                                &mut exact_owner_ambiguous,
                                owner,
                            );
                        } else if first_matching_owner.is_none() {
                            first_matching_owner = Some(owner);
                            if proto != NetworkProtocol::UDP || dst.is_none() {
                                // These legacy first-match paths return before
                                // the multipart dump ends. The caller discards
                                // this Netlink socket so unread replies cannot
                                // be mistaken for the next query's response.
                                return Some(owner);
                            }
                        }
                    } else if proto == NetworkProtocol::UDP
                        && src.is_some()
                        && dst.is_some()
                        && is_unconnected_udp(id)
                        && socket_id_matches_source(id, src)
                    {
                        record_unique_socket_owner(
                            &mut unconnected_udp_owner,
                            &mut unconnected_udp_owner_ambiguous,
                            owner,
                        );
                    }
                }
                NetlinkPayload::Error(_) if exact_tcp_query => {
                    *query_complete = true;
                    return None;
                }
                NetlinkPayload::Done(done) => {
                    if exact_tcp_query {
                        return None;
                    }
                    if !dump_completed_successfully(&rx_packet.header, &done) {
                        return None;
                    }
                    *query_complete = true;
                    if proto == NetworkProtocol::UDP && dst.is_some() {
                        return unique_udp_socket_owner(
                            exact_owner,
                            exact_owner_ambiguous,
                            unconnected_udp_owner,
                            unconnected_udp_owner_ambiguous,
                        );
                    }
                    return first_matching_owner;
                }
                _ => return None,
            }
            offset = offset.checked_add(aligned_message_len(message_len)?)?;
        }
    }
    None
}

fn resolve_process_name_by_proc_search(
    uid: u32,
    inode: u32,
) -> Result<(String, CachedProcessOwner), io::Error> {
    let files = fs::read_dir("/proc")?;

    let socket = format!("socket:[{}]", inode);
    tracing::trace!("expected: {socket}");

    for file in files {
        let file = match file {
            Ok(file) => file,
            Err(_) => continue, // /proc entries can disappear at any time
        };
        let file_name = file.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = file_name.parse::<u32>() else {
            continue;
        };
        let Ok(metadata) = file.metadata() else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }

        let uid_match = metadata.uid() == uid;
        if !uid_match {
            continue;
        }

        let process_path = PathBuf::from("/proc").join(pid.to_string());
        let fd_path = process_path.join("fd");

        let Ok(fds) = fs::read_dir(fd_path) else {
            continue;
        };
        for fd in fds.flatten() {
            let fd_name = fd.file_name();
            let Some(fd_name) = fd_name.to_str() else {
                continue;
            };
            let Ok(fd_number) = fd_name.parse::<u32>() else {
                continue;
            };
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            if link.as_os_str().as_bytes() == socket.as_bytes() {
                return Ok((
                    read_process_name(&process_path)?,
                    CachedProcessOwner { pid, fd: fd_number },
                ));
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("Process of uid({}), inode({}) not found", uid, inode),
    ))
}

fn read_process_name(process_path: &Path) -> Result<String, io::Error> {
    let cmdline = fs::read(process_path.join("cmdline"))?;
    let first = cmdline.split(|&b| b == 0).next().unwrap_or_default();
    Ok(String::from_utf8_lossy(first).into_owned())
}

#[cfg(test)]
mod malformed_tests {
    use super::*;

    #[test]
    fn short_and_untrusted_netlink_frames_fail_closed() {
        assert!(decode_sock_diag_message(&[]).is_none());
        assert!(decode_sock_diag_message(&[0u8; 2]).is_none());
        let mut truncated = vec![0u8; 16];
        truncated[..4].copy_from_slice(&128u32.to_ne_bytes());
        assert!(decode_sock_diag_message(&truncated).is_none());
        truncated[..4].copy_from_slice(&0u32.to_ne_bytes());
        assert!(decode_sock_diag_message(&truncated).is_none());
    }

    #[test]
    fn netlink_offsets_account_for_padding_and_overflow() {
        assert_eq!(aligned_message_len(16), Some(16));
        assert_eq!(aligned_message_len(17), Some(20));
        assert_eq!(aligned_message_len(19), Some(20));
        assert_eq!(aligned_message_len(usize::MAX), None);
    }

    #[test]
    fn socket_dump_requires_matching_source_and_destination() {
        let mut id = SocketId::new_v4();
        id.source_port = 51820;
        id.source_address = "127.0.0.1".parse().unwrap();
        id.destination_port = 53;
        id.destination_address = "127.0.0.2".parse().unwrap();
        let src = "127.0.0.1:51820".parse().unwrap();
        let dst = "127.0.0.2:53".parse().unwrap();
        assert!(socket_id_matches(&id, Some(src), Some(dst)));
        assert!(!socket_id_matches(
            &id,
            Some("127.0.0.1:51821".parse().unwrap()),
            Some(dst)
        ));
        assert!(!socket_id_matches(
            &id,
            Some(src),
            Some("127.0.0.2:54".parse().unwrap())
        ));

        id.source_address = "0.0.0.0".parse().unwrap();
        assert!(socket_id_matches(&id, Some(src), Some(dst)));
        id.source_port = 1;
        assert!(!socket_id_matches(&id, Some(src), Some(dst)));
    }

    #[test]
    fn unconnected_udp_detection_requires_an_unspecified_remote() {
        let mut id = SocketId::new_v4();
        assert!(is_unconnected_udp(&id));

        id.destination_port = 53;
        id.destination_address = "192.0.2.53".parse().unwrap();
        assert!(!is_unconnected_udp(&id));
    }

    #[test]
    fn process_attribution_fails_closed_for_ambiguous_udp_owners() {
        let mut candidate = None;
        let mut ambiguous = false;

        record_unique_socket_owner(&mut candidate, &mut ambiguous, (1000, 42));
        record_unique_socket_owner(&mut candidate, &mut ambiguous, (1000, 42));
        assert_eq!(unique_socket_owner(candidate, ambiguous), Some((1000, 42)));

        record_unique_socket_owner(&mut candidate, &mut ambiguous, (1001, 43));
        assert_eq!(unique_socket_owner(candidate, ambiguous), None);
    }

    #[test]
    fn process_attribution_fails_closed_for_mixed_udp_socket_types() {
        let connected = Some((1000, 42));
        let unconnected = Some((1001, 43));

        assert_eq!(
            unique_udp_socket_owner(connected, false, unconnected, false),
            None
        );
        assert_eq!(
            unique_udp_socket_owner(connected, false, None, false),
            connected
        );
        assert_eq!(
            unique_udp_socket_owner(None, false, unconnected, false),
            unconnected
        );
        assert_eq!(
            unique_udp_socket_owner(connected, false, connected, false),
            connected
        );
        assert_eq!(unique_udp_socket_owner(connected, true, None, false), None);
    }

    #[test]
    fn interrupted_or_failed_dump_cannot_return_a_partial_owner() {
        let mut header = NetlinkHeader::default();
        let done = DoneMessage::default();
        assert!(dump_completed_successfully(&header, &done));

        header.flags = NLM_F_DUMP_INTR;
        assert!(!dump_completed_successfully(&header, &done));

        header.flags = 0;
        let mut failed = DoneMessage::default();
        failed.code = -libc::EINTR;
        assert!(!dump_completed_successfully(&header, &failed));
    }

    #[test]
    fn cached_process_owner_is_revalidated_against_proc_fd() {
        use std::os::fd::AsRawFd;

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pid = std::process::id();
        let fd = socket.as_raw_fd() as u32;
        let fd_path = format!("/proc/{pid}/fd/{fd}");
        let link = fs::read_link(&fd_path).unwrap();
        let target = link.to_string_lossy();
        let inode = target
            .strip_prefix("socket:[")
            .unwrap()
            .strip_suffix(']')
            .unwrap()
            .parse::<u32>()
            .unwrap();
        let uid = fs::metadata(format!("/proc/{pid}")).unwrap().uid();
        let cached = CachedProcessOwner { pid, fd };

        let current_exe = std::env::current_exe().unwrap();
        assert_eq!(
            resolve_cached_process_name((uid, inode), cached).as_deref(),
            Some(current_exe.to_str().unwrap())
        );
        assert_eq!(
            resolve_cached_process_name((uid.wrapping_add(1), inode), cached),
            None
        );

        drop(socket);
        assert_eq!(resolve_cached_process_name((uid, inode), cached), None);
    }

    #[test]
    fn process_owner_cache_is_bounded_and_removes_only_matching_entries() {
        let mut cache = ProcessOwnerCache::default();
        let key = (1, 1);
        let old = CachedProcessOwner { pid: 10, fd: 11 };
        let current = CachedProcessOwner { pid: 12, fd: 13 };
        cache.insert(key, old);
        cache.insert(key, current);
        cache.remove_if_matches(key, old);
        assert_eq!(cache.get(key), Some(current));

        for inode in 2..=(SOCKET_OWNER_CACHE_CAPACITY as u32 + 1) {
            cache.insert(
                (1, inode),
                CachedProcessOwner {
                    pid: inode,
                    fd: inode,
                },
            );
        }

        assert_eq!(cache.owners.len(), SOCKET_OWNER_CACHE_CAPACITY);
        assert_eq!(cache.get(key), None);
        assert_eq!(
            cache.get((1, SOCKET_OWNER_CACHE_CAPACITY as u32 + 1)),
            Some(CachedProcessOwner {
                pid: SOCKET_OWNER_CACHE_CAPACITY as u32 + 1,
                fd: SOCKET_OWNER_CACHE_CAPACITY as u32 + 1,
            })
        );
    }
}
