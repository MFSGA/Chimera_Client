#[cfg(test)]
pub mod test_utils;

pub mod socket_helpers;

#[allow(unused_imports)]
pub use platform::{
    SocketProtector, clear_socket_protector, install_default_socket_protector,
    set_socket_protector,
};
pub use socket_helpers::*;

/// 2
mod platform;

mod proxy_connector;

#[cfg(all(target_os = "linux", feature = "zero_copy", feature = "reality"))]
pub(crate) use proxy_connector::{
    is_vision_splice_candidate, vision_spliced_tcp_stream_mut,
};

pub mod provider_helper;
mod shared_handler;

pub use proxy_connector::*;

pub use shared_handler::{
    OutboundHandlerRegistry, SharedOutboundHandler, direct_only_registry,
};

#[cfg(any(feature = "tuic", feature = "shadowquic", feature = "tsubasa"))]
mod dial_cache;
#[cfg(any(feature = "tuic", feature = "shadowquic", feature = "tsubasa"))]
pub use dial_cache::DialCache;

#[cfg(feature = "shadowquic")]
pub(crate) use platform::must_bind_socket_on_interface;
