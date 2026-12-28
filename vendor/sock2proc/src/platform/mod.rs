#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::find_process_name;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::find_process_name;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(any(target_os = "windows", test))]
mod windows_udp;
#[cfg(target_os = "windows")]
pub use windows::find_process_name;

#[cfg(test)]
mod tests {

    use std::net::TcpListener;

    #[test]
    #[cfg_attr(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        ignore = "cross runs ARM tests under QEMU; process ownership needs native Linux /proc"
    )]
    fn test_get_find_tcp_socket() {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let path =
            super::find_process_name(Some(addr), None, crate::NetworkProtocol::TCP);

        assert!(path.is_some());

        let current_exe = std::env::current_exe().unwrap();
        assert_eq!(path.unwrap(), current_exe.to_str().unwrap());
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        ignore = "cross runs ARM tests under QEMU; process ownership needs native Linux /proc"
    )]
    fn test_get_find_connected_tcp_socket_with_destination() {
        use std::net::TcpStream;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = listener.local_addr().unwrap();
        let sender = TcpStream::connect(destination).unwrap();
        let (_receiver, _) = listener.accept().unwrap();
        let source = sender.local_addr().unwrap();

        let current_exe = std::env::current_exe().unwrap();
        let expected = Some(current_exe.to_str().unwrap());
        assert_eq!(
            super::find_process_name(
                Some(source),
                Some(destination),
                crate::NetworkProtocol::TCP,
            )
            .as_deref(),
            expected
        );
        let other_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            super::find_process_name(
                Some(source),
                Some(other_listener.local_addr().unwrap()),
                crate::NetworkProtocol::TCP,
            ),
            None
        );
        assert_eq!(
            super::find_process_name(
                Some(source),
                Some(destination),
                crate::NetworkProtocol::TCP,
            )
            .as_deref(),
            expected
        );
    }

    #[test]
    #[cfg_attr(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        ignore = "cross runs ARM tests under QEMU; process ownership needs native Linux /proc"
    )]
    fn test_get_find_udp_socket() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let path =
            super::find_process_name(Some(addr), None, crate::NetworkProtocol::UDP);

        assert!(path.is_some());

        let current_exe = std::env::current_exe().unwrap();
        assert_eq!(path.unwrap(), current_exe.to_str().unwrap());
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[cfg_attr(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        ignore = "cross runs ARM tests under QEMU; process ownership needs native Linux /proc"
    )]
    fn forwarded_udp_source_cannot_claim_a_local_wildcard_socket() {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let loopback = ([127, 0, 0, 1], port).into();
        let forwarded = ([192, 0, 2, 1], port).into();
        let exe = std::env::current_exe().unwrap();
        for dst in [None, Some(([198, 51, 100, 1], 53).into())] {
            let lookup = |src| {
                super::find_process_name(Some(src), dst, crate::NetworkProtocol::UDP)
            };
            assert_eq!(lookup(loopback).as_deref(), exe.to_str());
            assert_eq!(lookup(forwarded), None);
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[cfg_attr(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        ignore = "cross runs ARM tests under QEMU; process ownership needs native Linux /proc"
    )]
    fn test_get_find_unconnected_udp_socket_with_destination() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let destination = receiver.local_addr().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(b"probe", destination).unwrap();
        let source = socket.local_addr().unwrap();

        let path = super::find_process_name(
            Some(source),
            Some(destination),
            crate::NetworkProtocol::UDP,
        );

        let current_exe = std::env::current_exe().unwrap();
        assert_eq!(path.as_deref(), Some(current_exe.to_str().unwrap()));

        let cached_path = super::find_process_name(
            Some(source),
            Some(destination),
            crate::NetworkProtocol::UDP,
        );
        assert_eq!(cached_path.as_deref(), Some(current_exe.to_str().unwrap()));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[cfg_attr(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        ignore = "cross runs ARM tests under QEMU; process ownership needs native Linux /proc"
    )]
    fn test_get_find_connected_udp_socket_with_destination() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let destination = receiver.local_addr().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(destination).unwrap();
        socket.send(b"probe").unwrap();
        let source = socket.local_addr().unwrap();

        let path = super::find_process_name(
            Some(source),
            Some(destination),
            crate::NetworkProtocol::UDP,
        );

        let current_exe = std::env::current_exe().unwrap();
        assert_eq!(path.as_deref(), Some(current_exe.to_str().unwrap()));

        let cached_path = super::find_process_name(
            Some(source),
            Some(destination),
            crate::NetworkProtocol::UDP,
        );
        assert_eq!(cached_path.as_deref(), Some(current_exe.to_str().unwrap()));
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        ignore = "cross runs ARM tests under QEMU; process ownership needs native Linux /proc"
    )]
    fn test_get_find_udp_socket_cache_across_threads() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let destination = receiver.local_addr().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(b"probe", destination).unwrap();
        let source = socket.local_addr().unwrap();
        let expected = std::env::current_exe().unwrap();
        let expected = expected.to_str().unwrap().to_owned();

        assert_eq!(
            super::find_process_name(
                Some(source),
                Some(destination),
                crate::NetworkProtocol::UDP,
            )
            .as_deref(),
            Some(expected.as_str())
        );

        let threads = (0..4)
            .map(|_| {
                let expected = expected.clone();
                std::thread::spawn(move || {
                    for _ in 0..16 {
                        let path = super::find_process_name(
                            Some(source),
                            Some(destination),
                            crate::NetworkProtocol::UDP,
                        );
                        assert_eq!(path.as_deref(), Some(expected.as_str()));
                    }
                })
            })
            .collect::<Vec<_>>();

        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        ignore = "cross runs ARM tests under QEMU; process ownership needs native Linux /proc"
    )]
    fn test_get_find_reuseport_udp_socket_from_multiple_processes() {
        use std::{
            io::{BufRead, BufReader},
            process::{Child, Command, Stdio},
        };

        struct ChildGuard(Child);

        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        fn spawn_child(
            address: &str,
            process_name: &str,
        ) -> (ChildGuard, std::net::SocketAddr) {
            use std::os::unix::process::CommandExt;

            let executable = std::env::current_exe().unwrap();
            let mut command = Command::new(executable);
            command.arg0(process_name);
            let mut child = command
                .args([
                    "--exact",
                    "platform::tests::reuseport_socket_child",
                    "--nocapture",
                ])
                .env("SOCK2PROC_REUSEPORT_ADDR", address)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let guard = ChildGuard(child);
            let address = BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
                .find_map(|line| {
                    line.strip_prefix("SOCKET_ADDR=")
                        .and_then(|address| address.parse().ok())
                })
                .expect("reuseport child should report its bound address");
            (guard, address)
        }

        let first_name = "reuseport-owner-first";
        let second_name = "reuseport-owner-second";
        let (first_child, source) = spawn_child("127.0.0.1:0", first_name);
        let destination = "127.0.0.1:53".parse().unwrap();
        assert_eq!(
            super::find_process_name(
                Some(source),
                Some(destination),
                crate::NetworkProtocol::UDP,
            )
            .as_deref(),
            Some(first_name),
            "the first process should be attributable before sharing the port"
        );

        let (second_child, second_source) =
            spawn_child(&source.to_string(), second_name);
        assert_eq!(second_source, source);

        let result = super::find_process_name(
            Some(source),
            Some(destination),
            crate::NetworkProtocol::UDP,
        );
        assert_eq!(result, None, "different reuseport owners are ambiguous");

        drop(second_child);
        assert_eq!(
            super::find_process_name(
                Some(source),
                Some(destination),
                crate::NetworkProtocol::UDP,
            )
            .as_deref(),
            Some(first_name),
            "the first process should be attributable after the second exits"
        );
        drop(first_child);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn reuseport_socket_child() {
        use std::{
            io,
            net::{SocketAddrV4, UdpSocket},
            os::fd::FromRawFd,
            time::Duration,
        };

        let Ok(address) = std::env::var("SOCK2PROC_REUSEPORT_ADDR") else {
            return;
        };
        let address: SocketAddrV4 = address.parse().unwrap();
        // SAFETY: the returned descriptor is checked and transferred to UdpSocket below.
        let fd = unsafe {
            libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
        };
        if fd < 0 {
            panic!("create reuseport socket: {}", io::Error::last_os_error());
        }
        // SAFETY: `enabled` is a valid int for SO_REUSEPORT and fd is open.
        let enabled: libc::c_int = 1;
        let set_reuseport = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        if set_reuseport != 0 {
            // SAFETY: ownership of fd has not been transferred yet.
            unsafe { libc::close(fd) };
            panic!("set SO_REUSEPORT: {}", io::Error::last_os_error());
        }

        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: address.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(address.ip().octets()),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: `addr` is initialized for AF_INET and fd is an open datagram socket.
        let bind_result = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_in).cast(),
                std::mem::size_of_val(&addr) as libc::socklen_t,
            )
        };
        if bind_result != 0 {
            // SAFETY: ownership of fd has not been transferred yet.
            unsafe { libc::close(fd) };
            panic!("bind reuseport socket: {}", io::Error::last_os_error());
        }

        // SAFETY: fd is a live socket and ownership is transferred exactly once.
        let socket = unsafe { UdpSocket::from_raw_fd(fd) };
        let local_addr = socket.local_addr().unwrap();
        println!("SOCKET_ADDR={local_addr}");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}
