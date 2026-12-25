use std::{io, sync::Arc, time::Duration};

use rustls::{ServerConfig, ServerConnection, pki_types::PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio_rustls::TlsAcceptor;

use super::{
    RootCertStore, Shadowtls,
    prelude::{APPLICATION_DATA, HANDSHAKE, HMAC_SIZE, TLS_HEADER_SIZE},
    utils::{Hmac, kdf, xor_slice},
};

const HOST: &str = "cover.example.org";
const PASSWORD: &str = "v3-test-only";

fn client() -> Shadowtls {
    Shadowtls::new(HOST.into(), PASSWORD.into(), true)
}

fn local_tls() -> (Arc<ServerConfig>, RootCertStore) {
    crate::setup_default_crypto_provider();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
    config.send_tls13_tickets = 0;
    (Arc::new(config), roots)
}

async fn record(io: &mut DuplexStream) -> Vec<u8> {
    let mut bytes = vec![0; TLS_HEADER_SIZE];
    io.read_exact(&mut bytes).await.unwrap();
    let len = u16::from_be_bytes([bytes[3], bytes[4]]);
    bytes.resize(TLS_HEADER_SIZE + usize::from(len), 0);
    io.read_exact(&mut bytes[TLS_HEADER_SIZE..]).await.unwrap();
    bytes
}

// Verify what arrived on the wire, independently of the client's generator.
fn check_client_hello(record: &[u8]) {
    use hmac::{KeyInit, Mac};

    assert_eq!(record[0], HANDSHAKE);
    let mut hello = record[TLS_HEADER_SIZE..].to_vec();
    assert_eq!(hello[0], 1);
    assert_eq!(hello[38], 32);
    let tag = hello[67..71].to_vec();
    hello[67..71].fill(0);
    let mut mac =
        hmac::Hmac::<sha1::Sha1>::new_from_slice(PASSWORD.as_bytes()).unwrap();
    mac.update(&hello);
    assert_eq!(tag, &mac.finalize().into_bytes()[..4]);
}

fn feed_record(server: &mut ServerConnection, mut frame: &[u8]) {
    while !frame.is_empty() {
        assert_ne!(server.read_tls(&mut frame).unwrap(), 0);
        server.process_new_packets().unwrap();
    }
}

// Use a stock rustls server to verify the signed ClientHello and Finished
// share the same transcript, adding V3 tags only to the server's TLS records.
async fn serve_v3(io: &mut DuplexStream, config: Arc<ServerConfig>) -> [u8; 32] {
    let mut server = ServerConnection::new(config).unwrap();
    let hello = record(io).await;
    check_client_hello(&hello);
    feed_record(&mut server, &hello);

    let mut output = Vec::new();
    while server.wants_write() {
        assert_ne!(server.write_tls(&mut output).unwrap(), 0);
    }
    assert_eq!(output[0], HANDSHAKE);
    let random: [u8; 32] = output[11..43].try_into().unwrap();
    let mut mac = Hmac::new(PASSWORD, (&random, &[]));
    let key = kdf(PASSWORD, &random);
    let mut wire = output.as_slice();
    while !wire.is_empty() {
        let len = u16::from_be_bytes([wire[3], wire[4]]);
        let (frame, next) = wire.split_at(TLS_HEADER_SIZE + usize::from(len));
        if frame[0] == APPLICATION_DATA {
            let mut body = frame[TLS_HEADER_SIZE..].to_vec();
            xor_slice(&mut body, &key);
            mac.update(&body);
            io.write_all(&frame[..3]).await.unwrap();
            io.write_u16(len + HMAC_SIZE as u16).await.unwrap();
            io.write_all(&mac.finalize()).await.unwrap();
            io.write_all(&body).await.unwrap();
        } else {
            io.write_all(frame).await.unwrap();
        }
        wire = next;
    }
    while server.is_handshaking() {
        let input = record(io).await;
        feed_record(&mut server, &input);
    }
    random
}

#[tokio::test]
async fn signed_v3_handshake_and_large_authenticated_write() {
    const RESPONSE: &[u8] = b"v3 server response";
    let (server, roots) = local_tls();
    let (raw, mut peer) = duplex(512);
    let client = client();
    let payload = vec![42; 32 * 1024];
    let serve = async {
        let random = serve_v3(&mut peer, server).await;
        let mut mac = Hmac::new(PASSWORD, (&random, b"C"));
        let mut received = Vec::new();
        while received.len() < payload.len() {
            let frame = record(&mut peer).await;
            assert_eq!(frame[0], APPLICATION_DATA);
            let body = &frame[TLS_HEADER_SIZE..];
            assert!(body.len() <= 16 * 1024);
            let (tag, data) = body.split_at(HMAC_SIZE);
            mac.update(data);
            assert_eq!(tag, mac.finalize());
            mac.update(tag);
            received.extend_from_slice(data);
        }
        assert_eq!(received, payload);

        let mut reply = Hmac::new(PASSWORD, (&random, b"S"));
        reply.update(RESPONSE);
        peer.write_all(&[APPLICATION_DATA, 3, 3]).await.unwrap();
        peer.write_u16((HMAC_SIZE + RESPONSE.len()) as u16)
            .await
            .unwrap();
        peer.write_all(&reply.finalize()).await.unwrap();
        peer.write_all(RESPONSE).await.unwrap();

        // Too few bytes for a V3 tag. Reject without slicing out of bounds.
        peer.write_all(&[0x17, 3, 3, 0, 1, 0]).await.unwrap();
    };
    let dial = async {
        let mut stream = client.connect(Box::new(raw), roots).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        let mut reply = [0; RESPONSE.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, RESPONSE);
        let error = stream.read_u8().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, dial)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn strict_rejects_unsigned_cover_after_fake_request() {
    let (server, roots) = local_tls();
    let (raw, peer) = duplex(8192);
    let serve = async move {
        let mut tls = TlsAcceptor::from(server).accept(peer).await.unwrap();
        let mut request = Vec::new();
        tls.read_to_end(&mut request).await.unwrap();
        assert!(request.starts_with(b"GET / HTTP/1.1"));
        tls.shutdown().await.unwrap();
    };
    let dial = async {
        let failure = client().connect(Box::new(raw), roots).await.err().unwrap();
        assert!(failure.to_string().contains("V3 strict"));
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, dial)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_untrusted_cover_certificate() {
    let (server, _) = local_tls();
    let (raw, peer) = duplex(8192);
    let dial = async {
        let failure = client()
            .wrap_shadow_tls_stream(Box::new(raw))
            .await
            .err()
            .unwrap();
        assert_eq!(failure.kind(), io::ErrorKind::InvalidData);
        assert!(failure.to_string().contains("certificate"));
    };
    let serve = async {
        assert!(TlsAcceptor::from(server).accept(peer).await.is_err());
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, dial)
    })
    .await
    .unwrap();
}
