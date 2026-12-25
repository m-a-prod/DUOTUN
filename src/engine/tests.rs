//! Exercise the real stack and forwarding boundary without root or a TUN.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use etherparse::PacketBuilder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::{Engine, Event, Stack};
use crate::socks5::Socks5;
use crate::{Routes, packet, tcp};

#[test]
fn mixed_keeps_kernel_tcp() {
    assert!(Stack::default().system_tcp());
    assert!(Stack::Mixed.system_tcp());
    assert!(!Stack::Gvisor.system_tcp());
}

#[tokio::test]
async fn udp_preserves_app_dns_and_ipv6_tuples() {
    for mode in [Stack::Gvisor, Stack::Mixed] {
        let mut engine = Engine::new(mode, 9000).unwrap();
        for (src, dst) in [
            ("192.0.2.1:49821", "192.0.2.2:53"),
            ("[2001:db8::1]:49121", "[2001:db8::2]:443"),
        ] {
            let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
            let data = b"forward datagram";
            engine.push(&packet::build_udp(src, dst, data).unwrap());
            let Event::Udp(flow, payload) = timeout(Duration::from_secs(3), engine.next())
                .await
                .unwrap()
                .unwrap()
            else {
                panic!("expected UDP event from {mode:?}");
            };
            assert_eq!((flow.src, flow.dst), (src, dst));
            assert_eq!(payload, data);
        }
    }
}

async fn tcp_echo(half_close: bool) {
    // All DNS-over-TCP flows must reach the configured upstream via SOCKS.
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = Socks5 {
        server: server.local_addr().unwrap(),
        auth: None,
    };
    let mock = tokio::spawn(async move {
        let (mut peer, _) = server.accept().await.unwrap();
        let mut hello = [0; 3];
        peer.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [5, 1, 0]);
        peer.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [5, 1, 0, 1, 203, 0, 113, 5, 0, 53]);
        peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
            .await
            .unwrap();
        let mut buf = [0; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        let reply = if half_close {
            // Wait for the client's FIN before sending more than one relay buffer.
            assert_eq!(peer.read(&mut buf).await.unwrap(), 0);
            (0..251u8).cycle().take(128 * 1024 + 17).collect()
        } else {
            b"pong".to_vec()
        };
        peer.write_all(&reply).await.unwrap();
        peer.shutdown().await.unwrap();
        reply
    });

    let mut engine = Engine::new(Stack::Gvisor, 9000).unwrap();
    let src: SocketAddr = "192.0.2.1:50000".parse().unwrap();
    let dst: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let make = |seq| {
        PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64).tcp(
            src.port(),
            dst.port(),
            seq,
            32768,
        )
    };
    let mut syn = vec![];
    make(123).syn().write(&mut syn, &[]).unwrap();
    engine.push(&syn);
    let routes = Arc::new(Routes::new(Arc::new(socks), None, None));
    let cancel = CancellationToken::new();
    let mut relay = None;
    let mut received = Vec::new();
    let mut next_seq = 0;
    loop {
        match engine.next().await.unwrap() {
            Event::Packet(pkt) => {
                let p = packet::parse(&pkt).unwrap();
                assert_eq!((p.src, p.dst), (dst, src));
                let tcp = &pkt[p.l4..p.end];
                let data = &tcp[usize::from(tcp[12] >> 4) * 4..];
                let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
                let fin = tcp[13] & packet::TCP_FIN != 0;
                assert_eq!(tcp[13] & packet::TCP_RST, 0, "unexpected TCP reset");
                if tcp[13] & 2 != 0 {
                    assert_eq!(tcp[13] & 0x12, 0x12);
                    next_seq = seq.wrapping_add(1);
                    let mut request = make(124).ack(next_seq);
                    if half_close {
                        request = request.fin();
                    }
                    let mut ack = vec![];
                    request.write(&mut ack, b"ping").unwrap();
                    engine.push(&ack);
                } else if !data.is_empty() || fin {
                    assert!(relay.is_some());
                    assert_eq!(seq, next_seq);
                    next_seq = seq.wrapping_add(data.len() as u32 + u32::from(fin));
                    received.extend_from_slice(data);
                    let mut ack = vec![];
                    make(124 + 4 + u32::from(half_close))
                        .ack(next_seq)
                        .write(&mut ack, &[])
                        .unwrap();
                    engine.push(&ack);
                    if fin {
                        break;
                    }
                }
            }
            Event::Tcp(flow, stream) => {
                assert!(relay.is_none());
                assert_eq!((flow.src, flow.dst), (src, dst));
                relay = Some(tokio::spawn(tcp::relay(
                    stream,
                    flow,
                    routes.clone(),
                    Some("203.0.113.5:53".parse().unwrap()),
                    cancel.clone(),
                )));
            }
            Event::Udp(..) => panic!("unexpected UDP"),
        }
    }
    if !half_close {
        cancel.cancel();
    }
    relay.unwrap().await.unwrap();
    assert_eq!(received, mock.await.unwrap());
}

#[tokio::test]
async fn gvisor_tcp_roundtrip() {
    timeout(Duration::from_secs(5), tcp_echo(false))
        .await
        .unwrap();
}

#[tokio::test]
async fn gvisor_tcp_receives_large_reply_after_half_close() {
    timeout(Duration::from_secs(10), tcp_echo(true))
        .await
        .unwrap();
}
