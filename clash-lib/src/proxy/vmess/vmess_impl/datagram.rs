use std::io;

use bytes::BytesMut;
use tokio_util::codec::{Decoder, Encoder};

use super::stream::VmessCodec;
use crate::{
    common::{
        errors::ProxyError,
        io::chunked::{ChunkDecoder, ChunkEncoder, Frame},
    },
    proxy::datagram::UdpPacket,
    session::SocksAddr,
};

/// One VMess chunk per packet; every packet is to/from `peer`.
pub(crate) struct VmessPacketCodec {
    inner: VmessCodec,
    peer: SocksAddr,
    /// Body length of the chunk whose header has arrived.
    body_len: Option<usize>,
}

impl VmessPacketCodec {
    pub(super) fn new(inner: VmessCodec, peer: SocksAddr) -> Self {
        Self {
            inner,
            peer,
            body_len: None,
        }
    }
}

impl Decoder for VmessPacketCodec {
    type Error = io::Error;
    type Item = UdpPacket;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<UdpPacket>> {
        loop {
            let header_len = self.inner.header_len();
            if src.len() < header_len {
                return Ok(None);
            }
            let body_len = match self.body_len {
                Some(n) => n,
                None => *self
                    .body_len
                    .insert(self.inner.body_len(&src[..header_len])?),
            };
            let total = header_len + body_len;
            if src.len() < total {
                src.reserve(total - src.len());
                return Ok(None);
            }
            self.body_len = None;
            let mut frame = src.split_to(total);
            match self.inner.decode(&mut frame)? {
                // the response header
                Frame::Data(range) if range.is_empty() => {}
                Frame::Data(range) | Frame::Last(range) => {
                    return Ok(Some(UdpPacket {
                        data: frame[range].to_vec(),
                        src_addr: self.peer.clone(),
                        dst_addr: SocksAddr::any_ipv4(),
                        inbound_user: None,
                    }));
                }
                Frame::Eof => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ended by the server",
                    ));
                }
            }
        }
    }
}

impl Encoder<UdpPacket> for VmessPacketCodec {
    type Error = io::Error;

    fn encode(&mut self, item: UdpPacket, dst: &mut BytesMut) -> io::Result<()> {
        if item.dst_addr != self.peer {
            return Err(ProxyError::Unsupported(format!(
                "sending to {} on the vmess udp session to {}",
                item.dst_addr, self.peer
            ))
            .into());
        }
        // An empty chunk ends the stream, and a split one is two packets.
        if item.data.is_empty() || item.data.len() > self.inner.max_packet() {
            return Err(ProxyError::Unsupported(format!(
                "a vmess udp packet of {} bytes",
                item.data.len()
            ))
            .into());
        }
        self.inner.encode(&item.data, dst)
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::{
        super::{
            CHUNK_SIZE,
            stream::tests::{Sec, cipher, codec, encode, header_codec, resp_header},
        },
        *,
    };
    use crate::proxy::datagram::FramedDatagram;

    fn peer() -> SocksAddr {
        SocksAddr::Ip(([8, 8, 8, 8], 53).into())
    }

    /// A client and a server end that share `sec`.
    fn pair(sec: Sec, room: usize) -> [FramedDatagram<VmessPacketCodec>; 2] {
        let (client, server) = tokio::io::duplex(room);
        [client, server].map(|io| {
            let codec = codec(cipher(sec), cipher(sec));
            FramedDatagram::new(
                Box::new(io),
                VmessPacketCodec::new(codec, peer()),
                "vmess",
            )
        })
    }

    fn packet(len: usize) -> UdpPacket {
        let data = (0..len).map(|i| i as u8).collect();
        UdpPacket::new(data, peer(), peer())
    }

    /// Packets keep their boundaries whatever the sizes of the reads. One that
    /// is empty or does not fit a chunk is refused, and later ones still go.
    #[tokio::test]
    async fn packets_arrive_whole() -> anyhow::Result<()> {
        for (sec, tag) in [(Sec::None, 0), (Sec::Aes, 16), (Sec::ChaCha, 16)] {
            let max = CHUNK_SIZE - tag;
            for room in [7, 64 * 1024] {
                let [mut client, mut server] = pair(sec, room);
                let send = async {
                    for len in [1, 5000, 0, max, max + 1, 65507, 3] {
                        let sent = client.send(packet(len)).await;
                        assert_eq!(sent.is_ok(), (1..=max).contains(&len), "{len}");
                    }
                    client.close().await
                };
                let receive = async {
                    let mut lens = Vec::new();
                    while let Some(p) = server.next().await {
                        assert_eq!(p.data, packet(p.data.len()).data);
                        lens.push(p.data.len());
                    }
                    lens
                };
                let (sent, lens) = tokio::join!(send, receive);
                sent?;
                assert_eq!(lens, [1, 5000, max, 3]);
            }
        }
        Ok(())
    }

    #[test]
    fn header_packets_and_end_arrive_byte_by_byte() {
        for aead in [true, false] {
            let mut wire = resp_header(aead, 42);
            wire.extend(encode(Sec::Aes, &[b"hello", b"world", b"", b"ignored"]));
            let mut codec = VmessPacketCodec::new(header_codec(aead), peer());
            let (mut buf, mut packets, mut end) = (BytesMut::new(), vec![], None);
            for byte in wire {
                buf.extend_from_slice(&[byte]);
                match codec.decode(&mut buf) {
                    Ok(packet) => packets.extend(packet.map(|p| p.data)),
                    Err(e) => {
                        end = Some(e.kind());
                        break;
                    }
                }
            }
            assert_eq!(packets, [b"hello", b"world"]);
            assert_eq!(end, Some(io::ErrorKind::UnexpectedEof));
        }
    }

    #[tokio::test]
    async fn another_destination_is_rejected() -> anyhow::Result<()> {
        let [mut client, mut server] = pair(Sec::Aes, 1024);
        let mut other = packet(1);
        other.dst_addr = SocksAddr::any_ipv4();
        assert!(client.send(other).await.is_err());

        client.send(packet(2)).await?;
        let received = server.next().await.map(|p| p.data);
        assert_eq!(received, Some(packet(2).data));
        Ok(())
    }
}
