pub mod inbound;
pub mod outbound;

mod socks5;

pub use socks5::SOCKS5_VERSION;

// Preserve the public error kind and display text while distinguishing a
// server failure from a ruleset denial or the destination refusing a dial.
#[derive(Debug, thiserror::Error)]
#[error("SOCKS5 request failed with {0}")]
pub(crate) struct ServerFailure(&'static str);
