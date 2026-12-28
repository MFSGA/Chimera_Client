#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::{SocketProtector, clear_socket_protector, set_socket_protector};
#[cfg(target_os = "android")]
pub(crate) use android::{maybe_protect_socket, must_bind_socket_on_interface};

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_vendor = "apple")]
pub(crate) use apple::must_bind_socket_on_interface;
#[cfg(any(target_os = "fuchsia", target_os = "linux", target_os = "freebsd"))]
pub(crate) mod unix;
#[cfg(any(target_os = "fuchsia", target_os = "linux", target_os = "freebsd"))]
pub(crate) use unix::must_bind_socket_on_interface;
#[cfg(windows)]
pub(crate) mod win;
#[cfg(windows)]
use win::default_socket_protector;
#[cfg(windows)]
pub(crate) use win::must_bind_socket_on_interface;

#[cfg(not(target_os = "android"))]
use std::{
    io,
    sync::{Arc, LazyLock, RwLock},
};

#[cfg(all(
    not(target_os = "android"),
    any(
        target_vendor = "apple",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "freebsd"
    )
))]
use std::os::fd::AsRawFd;
#[cfg(all(not(target_os = "android"), windows))]
use std::os::windows::io::AsRawSocket;

#[cfg(not(target_os = "android"))]
use tracing::trace;

#[cfg(not(target_os = "android"))]
static SOCKET_PROTECTOR: LazyLock<RwLock<Option<RegisteredProtector>>> =
    LazyLock::new(|| RwLock::new(None));

#[cfg(not(target_os = "android"))]
struct RegisteredProtector {
    protector: Arc<dyn SocketProtector>,
    // The built-in Windows protector would otherwise rebind an unpinned
    // loopback socket to the detected physical interface. Host hooks must
    // still see every unpinned socket, including loopback.
    physical_default: bool,
}

#[cfg(not(target_os = "android"))]
impl RegisteredProtector {
    fn for_destination(
        &self,
        endpoint: Option<std::net::SocketAddr>,
    ) -> Option<Arc<dyn SocketProtector>> {
        if self.physical_default
            && endpoint.is_some_and(|addr| addr.ip().to_canonical().is_loopback())
        {
            None
        } else {
            Some(self.protector.clone())
        }
    }
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
pub trait SocketProtector: Send + Sync {
    fn protect_socket_handle(&self, handle: usize) -> io::Result<()>;
}

#[cfg(not(target_os = "android"))]
pub fn set_socket_protector(protector: Arc<dyn SocketProtector>) {
    if let Ok(mut guard) = SOCKET_PROTECTOR.write() {
        *guard = Some(RegisteredProtector {
            protector,
            physical_default: false,
        });
    }
}

#[cfg(not(target_os = "android"))]
pub fn clear_socket_protector() {
    if let Ok(mut guard) = SOCKET_PROTECTOR.write() {
        *guard = None;
    }
}

#[cfg(not(target_os = "android"))]
pub(crate) fn maybe_protect_socket(socket: &socket2::Socket) -> io::Result<()> {
    maybe_protect_socket_for_destination(socket, None)
}

#[cfg(not(target_os = "android"))]
pub(crate) fn maybe_protect_socket_for_destination(
    socket: &socket2::Socket,
    endpoint: Option<std::net::SocketAddr>,
) -> io::Result<()> {
    let protector = SOCKET_PROTECTOR
        .read()
        .ok()
        .and_then(|guard| guard.as_ref()?.for_destination(endpoint));

    let Some(protector) = protector else {
        return Ok(());
    };

    #[cfg(windows)]
    let handle = socket.as_raw_socket() as usize;
    #[cfg(not(windows))]
    let handle = socket.as_raw_fd() as usize;

    trace!(handle, "protecting socket before connect");
    protector.protect_socket_handle(handle)?;
    Ok(())
}

#[cfg(all(not(target_os = "android"), windows))]
pub fn install_default_socket_protector() {
    if let Ok(mut guard) = SOCKET_PROTECTOR.write() {
        *guard = Some(RegisteredProtector {
            protector: default_socket_protector(),
            #[cfg(feature = "tun")]
            physical_default: crate::app::net::default_interface_is_detected(),
            #[cfg(not(feature = "tun"))]
            physical_default: false,
        });
    }
}

#[cfg(any(target_os = "android", not(windows)))]
pub fn install_default_socket_protector() {}

#[cfg(all(test, not(target_os = "android")))]
mod tests {
    use super::*;

    struct Hook;
    impl SocketProtector for Hook {
        fn protect_socket_handle(&self, _: usize) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_automatic_physical_protection_yields_to_loopback() {
        for physical_default in [true, false] {
            let entry = RegisteredProtector {
                protector: Arc::new(Hook),
                physical_default,
            };
            for address in ["127.0.0.1:53", "[::1]:53", "[::ffff:127.0.0.1]:53"] {
                assert_eq!(
                    entry
                        .for_destination(Some(address.parse().unwrap()))
                        .is_none(),
                    physical_default
                );
            }
            assert!(entry.for_destination(None).is_some());
            assert!(
                entry
                    .for_destination(Some("192.0.2.1:53".parse().unwrap()))
                    .is_some()
            );
        }
    }
}
