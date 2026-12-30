use std::{net::IpAddr, sync::Arc};

use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::datagram::{ChannelDatagram, UdpPacket},
    session::SocksAddr,
};

pub fn new_datagram(
    socket: ::tailscale::netstack::UdpSocket,
    device: Arc<::tailscale::Device>,
    resolver: ThreadSafeDNSResolver,
) -> ChannelDatagram {
    let socket = Arc::new(socket);
    let (send_tx, mut send_rx) = tokio::sync::mpsc::channel::<UdpPacket>(32);
    let (recv_tx, recv_rx) = tokio::sync::mpsc::channel::<UdpPacket>(32);
    let cancel = CancellationToken::new();

    let recv_task = spawn_recv(socket.clone(), recv_tx.clone(), cancel.clone());

    let send_task = {
        let resolver = resolver.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            // A socket only sends to its own family. The other one is bound
            // when a destination needs it.
            let mut other_family = None;
            loop {
                let pkt = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    pkt = send_rx.recv() => match pkt {
                        Some(p) => p,
                        None => break,
                    },
                };

                let dst = match pkt.dst_addr {
                    SocksAddr::Ip(addr) => addr,
                    SocksAddr::Domain(domain, port) => {
                        // Tailnet peers first, then v4 with v6 fallback.
                        let peer_ip = super::resolve_peer(&device, &domain).await;
                        let ip = match peer_ip {
                            Some(ip) => ip,
                            None => {
                                match resolver.resolve_v4(&domain, false).await {
                                    Ok(Some(ip)) => IpAddr::V4(ip),
                                    _ => match resolver
                                        .resolve_v6(&domain, false)
                                        .await
                                    {
                                        Ok(Some(ip)) => IpAddr::V6(ip),
                                        Ok(None) => {
                                            tracing::warn!(
                                                "tailscale udp resolve returned no \
                                                 result for {domain}"
                                            );
                                            continue;
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                "tailscale udp resolve failed for \
                                                 {domain}: {err}"
                                            );
                                            continue;
                                        }
                                    },
                                }
                            }
                        };
                        (ip, port).into()
                    }
                };

                let socket = if dst.is_ipv6() == socket.local_addr().is_ipv6() {
                    &socket
                } else {
                    if other_family.is_none() {
                        match super::bind_udp(&device, dst.is_ipv6()).await {
                            Ok(other) => {
                                let other = Arc::new(other);
                                let recv = spawn_recv(
                                    other.clone(),
                                    recv_tx.clone(),
                                    cancel.clone(),
                                );
                                other_family = Some((other, recv));
                            }
                            Err(err) => tracing::warn!(
                                "no tailscale udp socket for {dst}: {err}"
                            ),
                        }
                    }
                    let Some((other, _)) = &other_family else {
                        continue;
                    };
                    other
                };
                if let Err(err) = socket.send_to(dst, &pkt.data).await {
                    tracing::warn!("tailscale udp send_to failed for {dst}: {err}");
                    continue;
                }
            }
        })
    };

    ChannelDatagram::new(send_tx, recv_rx).with_guard((
        cancel.drop_guard(),
        AbortOnDropHandle::new(send_task),
        recv_task,
    ))
}

fn spawn_recv(
    socket: Arc<::tailscale::netstack::UdpSocket>,
    recv_tx: tokio::sync::mpsc::Sender<UdpPacket>,
    cancel: CancellationToken,
) -> AbortOnDropHandle<()> {
    let local_addr: SocksAddr = socket.local_addr().into();
    AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let recv = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = socket.recv_from_bytes() => r,
            };
            let (remote, data) = match recv {
                Ok(recv) => recv,
                Err(err) => {
                    tracing::warn!("tailscale udp recv_from failed: {err}");
                    break;
                }
            };

            if recv_tx
                .send(UdpPacket {
                    data: data.into(),
                    src_addr: remote.into(),
                    dst_addr: local_addr.clone(),
                    inbound_user: None,
                })
                .await
                .is_err()
            {
                break;
            }
        }
        // The send task holds a sender too, so it has to end as well.
        cancel.cancel();
    }))
}
