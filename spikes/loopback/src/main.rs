//! Offline, in-process transport baseline. No app authentication or IP traffic.
#![forbid(unsafe_code)]
use iroh::{Endpoint, EndpointAddr, endpoint::presets};
use std::time::{Duration, Instant};

const PROTOCOL: &[u8] = b"connect/test-loop/0";
async fn local() -> Endpoint {
    let ep = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .clear_address_lookup()
        .clear_relay_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .alpns(vec![PROTOCOL.to_vec()])
        .bind()
        .await
        .unwrap();
    assert!(
        ep.bound_sockets()
            .iter()
            .all(|addr| addr.ip().is_loopback())
    );
    ep
}

async fn exchange(host: &Endpoint, guest: &Endpoint, round: usize) {
    let dst = EndpointAddr::new(host.id()).with_ip_addr(host.bound_sockets()[0]);
    let server = async {
        let c = host.accept().await.unwrap().await.unwrap();
        assert_eq!(c.remote_id(), guest.id());
        let (mut send, mut recv) = c.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(8).await.unwrap(), b"ping");
        send.write_all(b"pong").await.unwrap();
        send.finish().unwrap();
        let payload = c.read_datagram().await.unwrap();
        assert_eq!(&payload[..], b"probe");
        c.send_datagram(payload).unwrap();
        c.closed().await;
    };
    let client = async {
        let start = Instant::now();
        let c = guest.connect(dst, PROTOCOL).await.unwrap();
        let connected = start.elapsed();
        assert_eq!(c.remote_id(), host.id());
        let t = Instant::now();
        let (mut send, mut recv) = c.open_bi().await.unwrap();
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(8).await.unwrap(), b"pong");
        let stream = t.elapsed();
        let max = c.max_datagram_size().unwrap();
        let t = Instant::now();
        c.send_datagram(b"probe".to_vec().into()).unwrap();
        assert_eq!(&c.read_datagram().await.unwrap()[..], b"probe");
        println!(
            "round={round} connect_us={} stream_us={} datagram_us={} max_datagram={max}",
            connected.as_micros(),
            stream.as_micros(),
            t.elapsed().as_micros()
        );
        c.close(0u32.into(), b"done");
    };
    tokio::join!(server, client);
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = local().await;
        let guest = local().await;
        exchange(&host, &guest, 1).await;
        exchange(&host, &guest, 2).await;
        let fresh = local().await;
        assert_ne!(guest.id(), fresh.id());
        exchange(&host, &fresh, 3).await;
        tokio::join!(host.close(), guest.close(), fresh.close());
    })
    .await
    .expect("loopback timeout");
}
