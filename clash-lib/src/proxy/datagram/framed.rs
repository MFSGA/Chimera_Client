//! UDP-over-stream datagrams: a codec frames `UdpPacket`s onto a byte stream.

use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::BytesMut;
use futures::{Sink, Stream, StreamExt};
use tokio_util::codec::{Decoder, Encoder, FramedRead};
use tracing::debug;

use crate::proxy::{
    AnyStream,
    datagram::{StreamSendState, UdpPacket},
};

const READ_RESERVE: usize = 4096;

/// A `Sink`/`Stream` of `UdpPacket`s over a byte stream, framed by `C`.
///
/// Reads go through `FramedRead`, so a frame split across reads is
/// reassembled. Writes go through `StreamSendState` for its sticky-error
/// semantics. An encoder drops a packet by writing nothing. Any read or
/// decode error ends the stream for good.
pub(crate) struct FramedDatagram<C> {
    framed: FramedRead<AnyStream, C>,
    send: StreamSendState,
    read_done: bool,
    name: &'static str,
}

impl<C> FramedDatagram<C> {
    pub(crate) fn new(inner: AnyStream, codec: C, name: &'static str) -> Self {
        Self {
            framed: FramedRead::new(inner, codec),
            send: StreamSendState::Idle,
            read_done: false,
            name,
        }
    }
}

impl<C> fmt::Debug for FramedDatagram<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedDatagram")
            .field("name", &self.name)
            .finish()
    }
}

impl<C> Sink<UdpPacket> for FramedDatagram<C>
where
    C: Encoder<UdpPacket, Error = io::Error> + Unpin,
{
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.send.poll_send(Pin::new(this.framed.get_mut()), cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        // Refuse before encoding, so a dropped packet can't hide a broken sink.
        this.send.check_idle()?;
        let mut frame = BytesMut::new();
        this.framed.decoder_mut().encode(item, &mut frame)?;
        if frame.is_empty() {
            return Ok(());
        }
        this.send.start(frame)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.send.poll_send(Pin::new(this.framed.get_mut()), cx)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.send.poll_close(Pin::new(this.framed.get_mut()), cx)
    }
}

impl<C> Stream for FramedDatagram<C>
where
    C: Decoder<Item = UdpPacket, Error = io::Error> + Unpin,
{
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.read_done {
            return Poll::Ready(None);
        }
        // FramedRead only reserves one byte; reclaim the drained buffer (no
        // copy when empty) so reads aren't cut short at its tail.
        let buf = this.framed.read_buffer_mut();
        if buf.is_empty() {
            buf.reserve(READ_RESERVE);
        }
        match ready!(this.framed.poll_next_unpin(cx)) {
            Some(Ok(pkt)) => Poll::Ready(Some(pkt)),
            Some(Err(e)) => {
                debug!("{} udp stream read failed: {}", this.name, e);
                this.read_done = true;
                Poll::Ready(None)
            }
            None => {
                this.read_done = true;
                Poll::Ready(None)
            }
        }
    }
}
