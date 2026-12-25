use std::{
    io::IoSliceMut,
    sync::Arc,
    task::{Context, Poll},
};

use blake2::{Blake2b, Digest};
use bytes::{BufMut, Bytes, BytesMut};
use digest::consts::U32;
use futures::ready;
use quinn::{
    AsyncUdpSocket, TokioRuntime,
    udp::{RecvMeta, Transmit},
};
use rand::RngExt;

type Blake2b256 = Blake2b<U32>;
const SALT_LEN: usize = 8;

struct SalamanderObfs {
    key: Vec<u8>,
}

impl SalamanderObfs {
    fn new(key: Vec<u8>) -> Self {
        Self { key }
    }

    fn xor_with_keystream(&self, salt: &[u8], data: &mut [u8]) {
        let mut hasher = Blake2b256::new();
        hasher.update(&self.key);
        hasher.update(salt);
        let hash: [u8; 32] = hasher.finalize().into();

        for (idx, value) in data.iter_mut().enumerate() {
            *value ^= hash[idx % hash.len()];
        }
    }

    fn encrypt(&self, data: &mut [u8]) -> Bytes {
        let salt: [u8; SALT_LEN] = rand::rng().random();

        let mut output = BytesMut::with_capacity(SALT_LEN + data.len());
        output.put_slice(&salt);
        self.xor_with_keystream(&salt, data);
        output.put_slice(data);
        output.freeze()
    }

    fn decrypt(&self, data: &mut [u8]) {
        let (salt, payload) = data.split_at_mut(SALT_LEN);
        self.xor_with_keystream(salt, payload);
        data.copy_within(SALT_LEN.., 0);
    }
}

pub struct Salamander {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs: SalamanderObfs,
}

impl Salamander {
    pub fn new(socket: std::net::UdpSocket, key: Vec<u8>) -> std::io::Result<Self> {
        use quinn::Runtime;
        let inner = TokioRuntime.wrap_udp_socket(socket)?;
        Ok(Self::with_inner(inner, key))
    }

    pub(crate) fn with_inner(inner: Arc<dyn AsyncUdpSocket>, key: Vec<u8>) -> Self {
        Self {
            inner,
            obfs: SalamanderObfs::new(key),
        }
    }
}

impl std::fmt::Debug for Salamander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl AsyncUdpSocket for Salamander {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> std::io::Result<()> {
        let mut transmit = transmit.to_owned();
        let encrypted = self.obfs.encrypt(&mut transmit.contents.to_vec());
        transmit.contents = &encrypted;
        self.inner.try_send(&transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let packet_count = ready!(self.inner.poll_recv(cx, bufs, meta))?;

        // ConnectorUdpSocket delivers one datagram per buffer. Strip the salt
        // in place: Quinn reuses each IoSliceMut for subsequent receives.
        for (buf, meta) in bufs.iter_mut().zip(meta).take(packet_count) {
            if meta.len <= SALT_LEN {
                meta.len = 0;
            } else {
                self.obfs.decrypt(&mut buf[..meta.len]);
                meta.len -= SALT_LEN;
            }
            meta.stride = meta.len;
        }

        Poll::Ready(Ok(packet_count))
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use std::{future::poll_fn, time::Duration};

    use tokio::{net::UdpSocket, time::timeout};

    use super::*;
    use crate::proxy::{
        direct::datagram::OutboundDatagramImpl, transport::ConnectorUdpSocket,
        utils::test_utils::noop::NoopResolver,
    };

    #[tokio::test]
    async fn consecutive_datagrams_reuse_quinn_receive_buffer() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let datagram = OutboundDatagramImpl::new(udp, Arc::new(NoopResolver));
        let socket = Salamander::with_inner(
            ConnectorUdpSocket::new(Box::new(datagram), addr),
            b"test-key".to_vec(),
        );

        // Quinn reuses the same I/O slices while draining the socket.
        const CAPACITY: usize = 1472;
        let mut bytes = [0; CAPACITY];
        let mut bufs = [IoSliceMut::new(&mut bytes)];
        let mut meta = [RecvMeta::default()];
        let packets: [&[u8]; 5] =
            [&[1; 64], &[2; 1200], &[3; 1200], &[], &[4; CAPACITY - 8]];
        for contents in packets {
            socket
                .try_send(&Transmit {
                    destination: addr,
                    ecn: None,
                    contents,
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap();
            let count = timeout(
                Duration::from_secs(2),
                poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta)),
            )
            .await
            .expect("Salamander receive timed out")
            .expect("Salamander receive failed");
            assert_eq!(count, 1);
            assert_eq!(meta[0].addr, addr);
            assert_eq!(&bufs[0][..meta[0].len], contents);
            assert_eq!(meta[0].stride, contents.len());
            assert_eq!(bufs[0].len(), CAPACITY);
        }
    }
}
