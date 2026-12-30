use std::sync::Arc;

use super::CachedEngine;
use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;
use wind_core::udp::{UdpPacket as WindPacket, UdpStream};

use crate::{
    common::errors::ProxyError,
    proxy::{datagram::ChannelDatagram, wind::udp_reply},
    session::{Session, SocksAddr},
};

pub(super) fn new_datagram(
    engine: Arc<CachedEngine>,
    sess: &Session,
    deadline: tokio::time::Instant,
) -> ChannelDatagram<WindPacket, WindPacket> {
    let (tx, send_rx) = mpsc::channel(32);
    let (recv_tx, rx) = mpsc::channel(32);
    let task = AbortOnDropHandle::new(tokio::spawn(async move {
        let udp = UdpStream {
            tx: recv_tx.clone(),
            rx: send_rx,
        };
        if let Err(error) = engine
            .outbound
            .handle_udp_with_deadline(udp, Some(deadline))
            .await
        {
            engine.dial_failed();
            tracing::debug!("Naive UDP session ended: {error}");
        }
        // Publish any failure before the caller sees the receive channel
        // close.
        drop(recv_tx);
    }));
    let local_addr: SocksAddr = sess.source.into();
    ChannelDatagram::with_codec(
        tx,
        rx,
        |packet| {
            if packet.data.len() > u16::MAX as usize
                || packet
                    .dst_addr
                    .domain()
                    .is_some_and(|name| name.len() > u8::MAX as usize)
            {
                return Err(ProxyError::Unsupported(
                    "a Naive UoT packet over the framing limits".into(),
                )
                .into());
            }
            Ok(packet.into())
        },
        move |packet| Some(udp_reply(packet, local_addr.clone())),
    )
    .with_guard(task)
}
