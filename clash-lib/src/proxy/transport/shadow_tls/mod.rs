#![allow(dead_code)]

use async_trait::async_trait;
use rustls_shadow_tls::{ProtocolVersion, RootCertStore};
use std::io;
use stream::{ProxyTlsStream, VerifiedStream};
use utils::Hmac;

mod handshake;
mod prelude;
mod stream;
mod utils;

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "ring")))]
mod tests;

use super::Transport;
use crate::{common::tls::GLOBAL_ROOT_STORE, proxy::AnyStream};

/// Shadow-tls V3 client.
///
/// Wraps an arbitrary `AnyStream` in a TLS 1.3 connection that is
/// indistinguishable from a normal TLS handshake on the wire. The actual
/// application data is XORed / authenticated with an HMAC keyed with
/// `password` and the server random — see the shadow-tls V3 spec.
#[derive(Debug)]
pub struct Shadowtls {
    host: String,
    password: String,
    strict: bool,
}

impl Shadowtls {
    pub fn new(host: String, password: String, strict: bool) -> Self {
        Self {
            host,
            password,
            strict,
        }
    }

    pub async fn wrap_shadow_tls_stream(
        &self,
        stream: AnyStream,
    ) -> std::io::Result<AnyStream> {
        let roots = RootCertStore {
            roots: GLOBAL_ROOT_STORE.roots.clone(),
        };
        self.connect(stream, roots).await
    }

    async fn connect(
        &self,
        stream: AnyStream,
        roots: RootCertStore,
    ) -> io::Result<AnyStream> {
        let mut proxy = ProxyTlsStream::new(stream, &self.password);
        let mut tls =
            handshake::connect(&mut proxy, &self.host, &self.password, roots)
                .await?;

        if self.strict
            && (!proxy.authorized()
                || proxy.state().is_none()
                || tls.protocol_version() != Some(ProtocolVersion::TLSv1_3))
        {
            tracing::warn!(
                "shadow-tls V3 strict enabled: traffic hijacked or TLS1.3 is not \
                 supported, perform fake request"
            );

            proxy.fake_request = true;
            handshake::fake_request(&mut tls, &mut proxy).await?;

            return Err(io::Error::other(
                "V3 strict enabled: traffic hijacked or TLS1.3 is not supported, \
                 fake request",
            ));
        }

        let certs = proxy
            .state()
            .as_ref()
            .ok_or_else(|| io::Error::other("missing ShadowTLS ServerHello"))?;
        let server_random = certs.server_random;
        let hmac_nop = certs.hmac.clone();
        let hmac_client =
            Hmac::new(&self.password, (&server_random, "C".as_bytes()));
        let hmac_server =
            Hmac::new(&self.password, (&server_random, "S".as_bytes()));

        // now the shadow tls stream is connected, we can use it to send data
        let verified_stream =
            VerifiedStream::new(proxy.raw, hmac_client, hmac_server, Some(hmac_nop));

        Ok(Box::new(verified_stream))
    }
}

#[async_trait]
impl Transport for Shadowtls {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        self.wrap_shadow_tls_stream(stream).await
    }
}
