use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tsubasa_wire::{
    profiles::{CLIENT_SCHEMA, ClientObject},
    transport::{Flow as IncomingFlow, Listener, User},
};

use super::*;
use crate::proxy::utils::test_utils::noop::NoopResolver;

const EXAMPLE: &str = include_str!("../../../../examples/tsubasa.yaml");

fn profile() -> Proxy {
    let doc: serde_json::Value = serde_yaml::from_str(EXAMPLE).unwrap();
    let ClientObject::Tsubasa(proxy) =
        serde_json::from_value(doc["proxies"][0].clone()).unwrap();
    proxy
}

#[test]
fn example_and_schema_track_the_transport() {
    assert_eq!(
        include_str!("../../../../schemas/tsubasa-client.schema.json"),
        CLIENT_SCHEMA,
    );
    crate::Config::Str(EXAMPLE.into()).try_parse().unwrap();
    let handler = Handler::new(profile()).unwrap();
    assert!(!format!("{handler:?}").contains("replace-this-local-example"));
    assert_eq!(handler.info().password, Some(true));
    assert!(handler.single_udp_destination());
}

#[tokio::test]
async fn udp_disabled_fails_before_dial() {
    let mut proxy = profile();
    proxy.udp = false;
    let handler = Handler::new(proxy).unwrap();
    assert!(!handler.support_udp().await);
    let err = handler
        .connect_datagram(&Session::default(), Arc::new(NoopResolver))
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(handler.key.get().is_none());
}

#[tokio::test]
async fn tcp_and_udp_share_one_binding_and_redial_after_reset() {
    timeout(Duration::from_secs(15), async {
        let mut proxy = profile();
        let user = User {
            name: "local".into(),
            key: proxy.key().await.unwrap(),
        };
        let mut listener = Listener::bind(
            "127.0.0.1:0".parse().unwrap(),
            vec![user],
            Default::default(),
        )
        .unwrap();
        proxy.port = listener.local_addr().port();
        let handler = Handler::new(proxy).unwrap();
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let tcp = Session {
            source: "127.0.0.1:50001".parse().unwrap(),
            destination: "example.test:443".parse().unwrap(),
            ..Default::default()
        };
        let udp = Session {
            source: "127.0.0.1:50002".parse().unwrap(),
            destination: "[::1]:53".parse().unwrap(),
            ..Default::default()
        };
        let (stream, packets) = tokio::join!(
            handler.connect_stream(&tcp, resolver.clone()),
            handler.connect_datagram(&udp, resolver.clone()),
        );
        let mut stream = stream.unwrap();
        let mut packets = packets.unwrap();
        stream.write_all(b"request").await.unwrap();
        stream.shutdown().await.unwrap();
        packets
            .send(UdpPacket::new(
                vec![0x40; 4096],
                SocksAddr::Ip(udp.source),
                udp.destination.clone(),
            ))
            .await
            .unwrap();
        packets
            .send(UdpPacket::new(
                b"query".to_vec(),
                SocksAddr::Ip(udp.source),
                udp.destination.clone(),
            ))
            .await
            .unwrap();

        let mut first_source = None;
        for _ in 0..2 {
            let incoming = listener.accept().await.unwrap();
            assert_eq!(incoming.user.as_ref(), "local");
            assert_eq!(
                *first_source.get_or_insert(incoming.source),
                incoming.source
            );
            match incoming.flow {
                IncomingFlow::Tcp(mut server) => {
                    assert_eq!(incoming.target, "example.test:443");
                    let mut data = vec![];
                    server.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, b"request");
                    server.write_all(b"reply").await.unwrap();
                    server.shutdown().await.unwrap();
                }
                IncomingFlow::Udp(mut server) => {
                    assert_eq!(incoming.target, "[::1]:53");
                    assert_eq!(server.recv().await.unwrap(), b"query");
                    server.send(b"answer").unwrap();
                }
            }
        }
        let mut data = vec![];
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"reply");
        let answer = packets.next().await.unwrap();
        assert_eq!(answer.src_addr, udp.destination);
        assert_eq!(answer.dst_addr, SocksAddr::Ip(udp.source));
        assert_eq!(answer.data, b"answer");
        let wrong = UdpPacket::new(
            vec![0],
            SocksAddr::Ip(udp.source),
            tcp.destination.clone(),
        );
        assert_eq!(
            packets.send(wrong).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(handler.reset_connection_pool().await.unwrap(), 1);
        assert_eq!(handler.reset_connection_pool().await.unwrap(), 0);

        let mut next = handler.connect_stream(&tcp, resolver).await.unwrap();
        next.write_all(b"new").await.unwrap();
        let incoming = listener.accept().await.unwrap();
        assert_eq!(incoming.target, "example.test:443");
        let IncomingFlow::Tcp(mut server) = incoming.flow else {
            panic!("expected TCP")
        };
        let mut buf = [0; 3];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"new");
        assert_eq!(handler.reset_connection_pool().await.unwrap(), 1);
    })
    .await
    .expect("loopback Tsubasa timed out");
}
