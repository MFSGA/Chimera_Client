//! AnyTLS browser ClientHello support via the same rustls fork as ShadowTLS.
//! Keep the normal TLS backend for connections without a profile.
use std::{
    future::poll_fn,
    io::{self, Read, Write},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use rustls::client::danger::ServerCertVerifier as _;
use rustls_shadow_tls::{
    self as tls, ClientConfig, ClientConnection, NamedGroup, RawExtension,
    SignatureScheme,
    client::{
        ClientHelloProfile,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    TlsClient, Transport, profiled_tls_provider,
    sync_adapter::{SyncReadAdapter, SyncWriteAdapter},
};
use crate::{
    common::tls::{DefaultTlsVerifier, load_cert_and_key},
    proxy::AnyStream,
};

/// In Chrome's order. rustls does not support the last six, so the handshake
/// fails if a server picks one of them.
const CHROME_CIPHER_SUITES: [u16; 15] = [
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

const CHROME_NAMED_GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

const CHROME_SIGNATURE_SCHEMES: [SignatureScheme; 11] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
];

struct BrowserTls(TlsClient);

pub(crate) fn with_fingerprint(
    client: TlsClient,
    profile: Option<&str>,
) -> Result<Box<dyn Transport>, crate::Error> {
    match profile
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "none" => Ok(Box::new(client)),
        "chrome" | "edge" | "android" | "360" | "qq" | "random" | "randomized" => {
            Ok(Box::new(BrowserTls(client)))
        }
        _ => Err(crate::Error::InvalidConfig(
            "unsupported anytls client-fingerprint".into(),
        )),
    }
}

#[derive(Debug)]
struct Verifier {
    server: DefaultTlsVerifier,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, tls::Error> {
        self.server
            .verify_server_cert(cert, intermediates, name, ocsp, now)
            .map_err(|e| tls::Error::General(e.to_string()))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tls::Error> {
        tls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tls::Error> {
        tls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl BrowserTls {
    fn config(&self) -> io::Result<ClientConfig> {
        let client = &self.0;
        let mut base = profiled_tls_provider()?;
        base.kx_groups = CHROME_NAMED_GROUPS
            .iter()
            .filter_map(|name| {
                base.kx_groups
                    .iter()
                    .find(|group| group.name() == *name)
                    .copied()
            })
            .collect();
        let provider = Arc::new(base);
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verifier {
                server: DefaultTlsVerifier::new(
                    client.fingerprint.clone(),
                    client.skip_cert_verify,
                ),
                provider,
            }));
        let mut config = match (&client.tls_cert, &client.tls_key) {
            (Some(cert), Some(key)) => {
                let (chain, key) = load_cert_and_key(cert, key)?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(io::Error::other)?
            }
            _ => builder.with_no_client_auth(),
        };
        config.client_hello_profile = Arc::new(ClientHelloProfile {
            grease: true,
            grease_ech: true,
            cipher_suites: Some(CHROME_CIPHER_SUITES.to_vec()),
            signature_schemes: Some(CHROME_SIGNATURE_SCHEMES.to_vec()),
            extensions: vec![
                // signed_certificate_timestamp
                RawExtension::empty(0x0012),
                // application_settings, for h2
                RawExtension {
                    typ: 0x44cd,
                    payload: b"\x00\x03\x02h2".to_vec(),
                },
                // renegotiation_info
                RawExtension {
                    typ: 0xff01,
                    payload: vec![0],
                },
            ],
        });

        config.alpn_protocols = client
            .alpn
            .iter()
            .flatten()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        Ok(config)
    }
}

#[async_trait::async_trait]
impl Transport for BrowserTls {
    async fn proxy_stream(&self, io: AnyStream) -> io::Result<AnyStream> {
        let name = ServerName::try_from(self.0.sni.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut stream = BrowserStream {
            tls: ClientConnection::new(Arc::new(self.config()?), name)
                .map_err(io::Error::other)?,
            io,
            closing: false,
        };
        poll_fn(|cx| {
            loop {
                ready!(Pin::new(&mut stream).poll_flush(cx))?;
                if !stream.tls.is_handshaking() {
                    return Poll::Ready(Ok::<_, io::Error>(()));
                }
                if ready!(stream.read_record(cx))? == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
        })
        .await?;
        Ok(Box::new(stream))
    }
}

// Stock tokio-rustls uses the crates.io rustls types. Drive the fork's
// connection directly so cancellation drops the socket and all pending data.
struct BrowserStream {
    tls: ClientConnection,
    io: AnyStream,
    closing: bool,
}

impl BrowserStream {
    fn read_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut reader = SyncReadAdapter {
            io: &mut self.io,
            cx,
        };
        match self.tls.read_tls(&mut reader) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(e) => Poll::Ready(Err(e)),
            Ok(n) => {
                self.tls.process_new_packets().map_err(io::Error::other)?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut writer = SyncWriteAdapter {
            io: &mut self.io,
            cx,
        };
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut writer) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Poll::Pending;
                }
                Err(e) => return Poll::Ready(Err(e)),
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for BrowserStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // A blocked writer must not prevent the peer's data being read.
            if let Poll::Ready(result) = self.drain(cx) {
                result?;
            }
            match self.tls.reader().read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            ready!(self.read_record(cx))?;
        }
    }
}

impl AsyncWrite for BrowserStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.drain(cx))?;
        let n = self.tls.writer().write(buf)?;
        if let Poll::Ready(result) = self.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.closing {
            self.closing = true;
            self.tls.send_close_notify();
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::utils::{encode_hex, sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn profiled_tls_checks_pins_even_when_skipping_chain_validation() {
        crate::setup_default_crypto_provider();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pin = encode_hex(&sha256(cert.der().as_ref()));
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der())
                .unwrap();
        let mut server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server));
        for (fingerprint, valid) in [(pin, true), ("00".repeat(32), false)] {
            let client = TlsClient::new_with_fingerprint(
                true,
                "localhost".into(),
                Some(vec!["h2".into()]),
                None,
                Some(fingerprint),
            );
            let transport = with_fingerprint(client, Some("chrome")).unwrap();
            let (tx, rx) = tokio::io::duplex(4096);
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                let (result, peer) = tokio::join!(
                    transport.proxy_stream(Box::new(tx)),
                    acceptor.accept(rx)
                );
                if valid {
                    let mut client = result.unwrap();
                    let mut peer = peer.unwrap();
                    assert_eq!(peer.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
                    client.write_all(b"ping").await.unwrap();
                    client.flush().await.unwrap();
                    let mut buf = [0; 4];
                    peer.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"ping");
                    peer.write_all(b"pong").await.unwrap();
                    peer.flush().await.unwrap();
                    client.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"pong");
                    client.shutdown().await.unwrap();
                } else {
                    assert!(
                        result
                            .err()
                            .unwrap()
                            .to_string()
                            .contains("cert hash mismatch")
                    );
                }
            })
            .await
            .unwrap();
        }
    }
}
