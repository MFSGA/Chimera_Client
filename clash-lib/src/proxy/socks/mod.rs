pub mod inbound;
pub mod outbound;

mod socks5;

pub use socks5::SOCKS5_VERSION;

// Preserve the public error kind and display text while distinguishing a
// server failure from a ruleset denial or the destination refusing a dial.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReplyFailure {
    #[error("SOCKS5 authentication failed")]
    Authentication,
    #[error("unsupported SOCKS5 authentication method")]
    Method,
    #[error("SOCKS5 request failed with {message}")]
    Response { code: u8, message: &'static str },
}
