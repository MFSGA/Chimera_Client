use std::net::SocketAddr;

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{common::errors::new_io_error, proxy::AnyStream, session::SocksAddr};

pub const SOCKS5_VERSION: u8 = 0x05;

const MAX_ADDR_LEN: usize = 1 + 1 + 255 + 2;
const MAX_AUTH_LEN: usize = 255;

pub(crate) mod auth_methods {
    pub const NO_AUTH: u8 = 0x00;
    pub const USER_PASS: u8 = 0x02;
    pub const NO_METHODS: u8 = 0xff;
}

pub(crate) mod socks_command {
    pub const CONNECT: u8 = 0x01;
    // pub const BIND: u8 = 0x02;
    pub const UDP_ASSOCIATE: u8 = 0x3;
}

pub(crate) mod response_code {
    pub const SUCCEEDED: u8 = 0x00;
    pub const FAILURE: u8 = 0x01;
    // pub const RULE_FAILURE: u8 = 0x02;
    // pub const NETWORK_UNREACHABLE: u8 = 0x03;
    // pub const HOST_UNREACHABLE: u8 = 0x04;
    // pub const CONNECTION_REFUSED: u8 = 0x05;
    // pub const TTL_EXPIRED: u8 = 0x06;
    pub const COMMAND_NOT_SUPPORTED: u8 = 0x07;
    // pub const ADDR_TYPE_NOT_SUPPORTED: u8 = 0x08;
}

const ERROR_CODE_LOOKUP: &[&str] = &[
    "succeeded",
    "general SOCKS server failure",
    "connection not allowed by ruleset",
    "network unreachable",
    "host unreachable",
    "connection refused",
    "TTL expired",
    "command not supported",
    "address type not supported",
];

pub(crate) async fn client_handshake(
    s: &mut AnyStream,
    addr: &SocksAddr,
    command: u8,
    username: Option<String>,
    password: Option<String>,
) -> std::io::Result<SocksAddr> {
    let mut buf = BytesMut::with_capacity(MAX_AUTH_LEN);
    buf.put_u8(SOCKS5_VERSION);
    buf.put_u8(1);
    buf.put_u8(if username.is_some() && password.is_some() {
        auth_methods::USER_PASS
    } else {
        auth_methods::NO_AUTH
    });
    s.write_all(&buf).await?;

    s.read_exact(&mut buf[..2]).await?;
    if buf[0] != SOCKS5_VERSION {
        return Err(new_io_error("unsupported SOCKS version"));
    }

    match buf[1] {
        auth_methods::NO_AUTH => {}
        auth_methods::USER_PASS => {
            let username = username
                .as_ref()
                .ok_or_else(|| new_io_error("missing username"))?;
            let password = password
                .as_ref()
                .ok_or_else(|| new_io_error("missing password"))?;

            let mut auth = BytesMut::with_capacity(MAX_AUTH_LEN);
            auth.put_u8(1);
            auth.put_u8(username.len() as u8);
            auth.put_slice(username.as_bytes());
            auth.put_u8(password.len() as u8);
            auth.put_slice(password.as_bytes());
            s.write_all(&auth).await?;

            s.read_exact(&mut auth[..2]).await?;
            if auth[1] != response_code::SUCCEEDED {
                return Err(new_io_error(super::ReplyFailure::Authentication));
            }
        }
        _ => return Err(new_io_error(super::ReplyFailure::Method)),
    }

    let mut request = BytesMut::with_capacity(MAX_ADDR_LEN);
    request.put_u8(SOCKS5_VERSION);
    request.put_u8(command);
    request.put_u8(0x00);
    if command == socks_command::UDP_ASSOCIATE {
        match addr {
            SocksAddr::Domain(..) | SocksAddr::Ip(SocketAddr::V6(_)) => {
                SocksAddr::any_ipv6().write_buf(&mut request);
            }
            SocksAddr::Ip(SocketAddr::V4(_)) => {
                SocksAddr::any_ipv4().write_buf(&mut request);
            }
        }
    } else {
        addr.write_buf(&mut request);
    }
    s.write_all(&request).await?;

    request.resize(3, 0);
    s.read_exact(&mut request).await?;
    if request[0] != SOCKS5_VERSION {
        return Err(new_io_error("unsupported SOCKS version"));
    }
    if request[1] != response_code::SUCCEEDED {
        return Err(new_io_error(super::ReplyFailure::Response {
            code: request[1],
            scope: if command == socks_command::CONNECT {
                super::ReplyScope::Destination
            } else {
                super::ReplyScope::UdpAssociation
            },
            message: ERROR_CODE_LOOKUP
                .get(usize::from(request[1]))
                .copied()
                .unwrap_or("unknown error"),
        }));
    }

    SocksAddr::read_from(s).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{app::dispatcher::attribution::Cause, proxy::OutboundType};

    // Adapted from clash-rs socks5::tests::handshake_against. Check the
    // actual request as well as the typed response on the same duplex pipe.
    async fn handshake_against(command: u8, code: u8) -> std::io::Error {
        let (client, mut server) = tokio::io::duplex(1024);
        let mut client: AnyStream = Box::new(client);
        let target = SocksAddr::Ip(([127, 0, 0, 1], 443).into());
        let serve = async {
            let mut greeting = [0; 3];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            server.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, command, 0, 1]);
            if command == socks_command::CONNECT {
                assert_eq!(&request[4..], &[127, 0, 0, 1, 1, 187]);
            } else {
                assert_eq!(&request[4..], &[0; 6]);
            }
            server.write_all(&[5, code, 0]).await.unwrap();
        };
        let (result, ()) = tokio::join!(
            client_handshake(&mut client, &target, command, None, None),
            serve
        );
        result.unwrap_err()
    }

    #[tokio::test]
    async fn only_final_connect_replies_can_blame_the_destination() {
        for code in [3, 4, 5] {
            let dial = handshake_against(socks_command::CONNECT, code).await;
            let associate =
                handshake_against(socks_command::UDP_ASSOCIATE, code).await;
            assert_eq!(dial.kind(), std::io::ErrorKind::Other);
            assert_eq!(dial.to_string(), associate.to_string());
            assert_eq!(
                Cause::dial(&dial, OutboundType::Socks5),
                if code == 5 {
                    Cause::TargetRefused
                } else {
                    Cause::TargetUnreachable
                }
            );
            assert_eq!(
                Cause::dial(&associate, OutboundType::Socks5),
                Cause::ProxyReply
            );
            let hop = super::super::ReplyFailure::for_proxy_hop(dial);
            assert_eq!(Cause::dial(&hop, OutboundType::Relay), Cause::ProxyReply);
            assert_eq!(hop.to_string(), associate.to_string());
        }
    }
}
