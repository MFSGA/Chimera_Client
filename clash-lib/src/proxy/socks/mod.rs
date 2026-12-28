pub mod inbound;
pub mod outbound;

mod socks5;

pub use socks5::SOCKS5_VERSION;

#[derive(Debug)]
pub(crate) enum ReplyScope {
    Destination,
    UdpAssociation,
    NextProxy,
}

// Preserve the public error kind and display text while distinguishing a
// server failure from a ruleset denial or the destination refusing a dial.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReplyFailure {
    #[error("SOCKS5 authentication failed")]
    Authentication,
    #[error("unsupported SOCKS5 authentication method")]
    Method,
    #[error("SOCKS5 request failed with {message}")]
    Response {
        code: u8,
        message: &'static str,
        scope: ReplyScope,
    },
}

impl ReplyFailure {
    // A connector's CONNECT asks for the next proxy, not the user's
    // destination. Keep the original kind, response and display text.
    pub(crate) fn for_proxy_hop(mut error: std::io::Error) -> std::io::Error {
        if let Some(Self::Response { scope, .. }) = error
            .get_mut()
            .and_then(|inner| inner.downcast_mut::<Self>())
            && matches!(scope, ReplyScope::Destination)
        {
            *scope = ReplyScope::NextProxy;
        }
        error
    }
}
