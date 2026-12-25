use std::{fmt::Debug, pin::Pin};

use shadowsocks::ProxyClientStream;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::proxy::AnyStream;

// shadowsocks 1.25 prepends the destination on the first write, then reports
// the full input length even when its AEAD encoder only took one record.
// Reserve the longest SOCKS address and the AEAD-2022 padding length field.
// A non-empty first payload has no further padding.
const MAX_FIRST_WRITE: usize = 0x3fff - (1 + 1 + 255 + 2) - 2;

pub struct ShadowSocksStream {
    inner: ProxyClientStream<AnyStream>,
    first_write: bool,
}

impl ShadowSocksStream {
    pub(super) fn new(inner: ProxyClientStream<AnyStream>) -> Self {
        Self {
            inner,
            first_write: true,
        }
    }
}

impl Debug for ShadowSocksStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ShadowSocksStream").finish()
    }
}

impl AsyncRead for ShadowSocksStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShadowSocksStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        let chunk = if this.first_write {
            &buf[..buf.len().min(MAX_FIRST_WRITE)]
        } else {
            buf
        };
        let result = Pin::new(&mut this.inner).poll_write(cx, chunk);
        if matches!(result, std::task::Poll::Ready(Ok(_))) {
            this.first_write = false;
        }
        result
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shadowsocks::{
        ServerConfig,
        config::ServerType,
        context::Context,
        crypto::CipherKind,
        relay::{Address, tcprelay::ProxyServerStream},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn large_initial_relay_write_survives_backpressure() -> anyhow::Result<()>
    {
        for (cipher, key) in [
            (CipherKind::AES_256_GCM, "test-only"),
            (
                CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ] {
            let config = ServerConfig::new(("127.0.0.1", 8388), key, cipher)?;
            let (tx, rx) = tokio::io::duplex(2048);
            let addr = Address::DomainNameAddress("a".repeat(255), 443);
            let mut client = ShadowSocksStream::new(ProxyClientStream::from_stream(
                Context::new_shared(ServerType::Local),
                Box::new(tx) as AnyStream,
                &config,
                addr.clone(),
            ));
            let mut server = ProxyServerStream::from_stream(
                Context::new_shared(ServerType::Server),
                rx,
                cipher,
                config.key(),
            );
            let data: Vec<u8> = (0..64 * 1024).map(|i| i as u8).collect();
            let send = async {
                client.write_all(&data).await?;
                client.write_all(b"end").await?;
                client.shutdown().await?;
                anyhow::Ok(())
            };
            let receive = async {
                assert_eq!(server.handshake().await?, addr);
                let mut received = Vec::new();
                server.read_to_end(&mut received).await?;
                assert_eq!(received.len(), data.len() + 3, "{cipher:?}");
                assert_eq!(&received[..data.len()], data.as_slice());
                assert_eq!(&received[data.len()..], b"end");
                anyhow::Ok(())
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::try_join!(send, receive)
            })
            .await??;
        }
        Ok(())
    }
}
