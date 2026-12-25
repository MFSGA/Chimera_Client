// The ShadowTLS-specific rustls fork signs the ClientHello before rustls
// hashes it. Changing the bytes on the wire would invalidate Finished.
use rand::{RngExt, distr::Distribution};
use rustls_shadow_tls::{
    ClientConfig, ClientConnection, RootCertStore, crypto::CryptoProvider,
    pki_types::ServerName,
};
use std::{io, io::Write, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{prelude::*, stream::ProxyTlsStream, utils::Hmac};
use crate::{common::errors::map_io_error, proxy::AnyStream};

fn provider() -> io::Result<CryptoProvider> {
    #[cfg(feature = "aws-lc-rs")]
    return Ok(rustls_shadow_tls::crypto::aws_lc_rs::default_provider());
    #[cfg(all(not(feature = "aws-lc-rs"), feature = "ring"))]
    return Ok(rustls_shadow_tls::crypto::ring::default_provider());
    #[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "ShadowTLS handshake requires an aws-lc-rs or ring TLS provider",
    ))
}

pub(super) async fn connect(
    stream: &mut ProxyTlsStream<AnyStream>,
    host: &str,
    password: &str,
    roots: RootCertStore,
) -> io::Result<ClientConnection> {
    let config = ClientConfig::builder_with_provider(Arc::new(provider()?))
        .with_safe_default_protocol_versions()
        .map_err(map_io_error)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let sni = ServerName::try_from(host.to_owned()).map_err(map_io_error)?;
    let hmac = Hmac::new(password, (&[], &[]));
    let mut tls = ClientConnection::new_with_session_id_generator(
        Arc::new(config),
        sni,
        Some(|hello: &[u8]| generate_session_id(&hmac, hello)),
    )
    .map_err(map_io_error)?;

    // ProxyTlsStream returns at most one unwrapped record per read. Stop as
    // soon as the handshake finishes, leaving any subsequent records for V3.
    loop {
        flush_tls(&mut tls, stream).await?;
        if !tls.is_handshaking() {
            return Ok(tls);
        }
        if !tls.wants_read() || !receive_tls(&mut tls, stream).await? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "ShadowTLS handshake ended before Finished",
            ));
        }
    }
}

async fn flush_tls(
    tls: &mut ClientConnection,
    stream: &mut ProxyTlsStream<AnyStream>,
) -> io::Result<()> {
    let mut wire = Vec::new();
    while tls.wants_write() {
        if tls.write_tls(&mut wire)? == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
    if !wire.is_empty() {
        stream.write_all(&wire).await?;
        stream.flush().await?;
    }
    Ok(())
}

async fn receive_tls(
    tls: &mut ClientConnection,
    stream: &mut ProxyTlsStream<AnyStream>,
) -> io::Result<bool> {
    let mut buf = [0; COPY_BUF_SIZE];
    let n = stream.read(&mut buf).await?;
    let mut input = &buf[..n];
    while !input.is_empty() {
        if tls.read_tls(&mut input)? == 0 {
            return Ok(false);
        }
        let state = tls
            .process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if state.peer_has_closed() {
            return Ok(false);
        }
        // Discard the cover site's HTTP response without buffering it.
        if stream.fake_request && state.plaintext_bytes_to_read() > 0 {
            let mut data =
                io::Read::take(tls.reader(), state.plaintext_bytes_to_read() as u64);
            io::copy(&mut data, &mut io::sink())?;
        }
    }
    Ok(n != 0)
}

/// Take a slice of tls message[5..] and returns signed session id.
///
/// Only used by V3 protocol.
fn generate_session_id(hmac: &Hmac, buf: &[u8]) -> [u8; TLS_SESSION_ID_SIZE] {
    /// Note: SESSION_ID_START does not include 5 TLS_HEADER_SIZE.
    const SESSION_ID_START: usize = 1 + 3 + 2 + TLS_RANDOM_SIZE + 1;

    if buf.len() < SESSION_ID_START + TLS_SESSION_ID_SIZE {
        tracing::warn!("unexpected client hello length");
        return [0; TLS_SESSION_ID_SIZE];
    }

    let mut session_id = [0; TLS_SESSION_ID_SIZE];
    rand::fill(&mut session_id[..TLS_SESSION_ID_SIZE - HMAC_SIZE]);
    let mut hmac = hmac.to_owned();
    hmac.update(&buf[0..SESSION_ID_START]);
    hmac.update(&session_id);
    hmac.update(&buf[SESSION_ID_START + TLS_SESSION_ID_SIZE..]);
    session_id[TLS_SESSION_ID_SIZE - HMAC_SIZE..].copy_from_slice(&hmac.finalize());
    session_id
}

/// Doing fake request.
///
/// Only used by V3 protocol.
pub(super) async fn fake_request(
    tls: &mut ClientConnection,
    stream: &mut ProxyTlsStream<AnyStream>,
) -> std::io::Result<()> {
    const HEADER: &[u8; 207] = b"GET / HTTP/1.1\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36\nAccept: gzip, deflate, br\nConnection: Close\nCookie: sessionid=";
    const FAKE_REQUEST_LENGTH_RANGE: (usize, usize) = (16, 64);
    let cnt = rand::rng()
        .random_range(FAKE_REQUEST_LENGTH_RANGE.0..FAKE_REQUEST_LENGTH_RANGE.1);
    let mut buffer = Vec::with_capacity(cnt + HEADER.len() + 1);

    buffer.extend_from_slice(HEADER);
    rand::distr::Alphanumeric
        .sample_iter(rand::rng())
        .take(cnt)
        .for_each(|c| buffer.push(c));
    buffer.push(b'\n');

    tls.writer().write_all(&buffer)?;
    tls.send_close_notify();
    flush_tls(tls, stream).await?;
    stream.shutdown().await?;
    while receive_tls(tls, stream).await? {}
    Ok(())
}

#[cfg(all(test, not(any(feature = "aws-lc-rs", feature = "ring"))))]
#[test]
fn handshake_requires_crypto_provider() {
    assert_eq!(provider().unwrap_err().kind(), io::ErrorKind::Unsupported);
}
