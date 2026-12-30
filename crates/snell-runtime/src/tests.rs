use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use asyncband::semaphore::Semaphore;
use snell_protocol::socks5;
use snell_protocol::{
    Address, AddressRef, Error, MAX_PACKET_SIZE, ProtocolFlavor, ProtocolSelection, Psk,
    RecordEncoder, RecordSize, V4Decoder, V4Encoder,
};
use snell_testkit::oracle::{
    socks5_connect, socks5_echo_roundtrip, socks5_udp_associate, socks5_udp_echo_roundtrip,
    socks5_udp_packet, spawn_udp_echo,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::client::Connection;
use crate::codec::Codec;
use crate::error::SessionError;
use crate::kdf::KdfLimiter;
use crate::replay::ReplayCache;
use crate::server::handle_server;
use crate::session::SnellConn;
use crate::{
    ClientConfig, Outbound, ReusePool, ServerConfig, UdpOptions, serve_client, serve_server,
};

const PSK: &[u8] = b"0123456789abcdef";

struct Pair {
    socks: SocketAddr,
    _stop_client: oneshot::Sender<()>,
    _stop_server: oneshot::Sender<()>,
}

async fn start_pair(version: ProtocolFlavor, outbound: Outbound) -> Pair {
    start_pair_with(version, outbound, None, None).await
}

async fn start_pair_with(
    version: ProtocolFlavor,
    outbound: Outbound,
    pool: Option<ReusePool>,
    tcp_brutal: Option<crate::TcpBrutal>,
) -> Pair {
    let psk = Psk::new(PSK.to_vec()).unwrap();
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = client_listener.local_addr().unwrap();

    let (stop_server, server_rx) = oneshot::channel();
    let (stop_client, client_rx) = oneshot::channel();

    let server_cfg = ServerConfig {
        listen: server_addr,
        psk: psk.clone(),
        selection: ProtocolSelection::Exact(version),
        outbound,
        udp: UdpOptions::default(),
        tcp_brutal,
    };
    tokio::spawn(async move {
        let _ = serve_server(server_listener, server_cfg, async {
            let _ = server_rx.await;
        })
        .await;
    });

    let client_cfg = ClientConfig {
        listen: socks,
        server: server_addr,
        psk,
        version,
        pool,
        udp: UdpOptions::default(),
    };
    tokio::spawn(async move {
        let _ = serve_client(client_listener, client_cfg, async {
            let _ = client_rx.await;
        })
        .await;
    });

    Pair {
        socks,
        _stop_client: stop_client,
        _stop_server: stop_server,
    }
}

async fn socks5_echo(socks: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    timeout(
        Duration::from_secs(5),
        socks5_echo_roundtrip(socks, payload),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "echo timed out"))?
}

/// A SOCKS5 CONNECT to `target` must be refused within `within`.
async fn assert_connect_refused(socks: SocketAddr, target: SocketAddr, within: Duration) {
    let error = timeout(within, socks5_connect(socks, target))
        .await
        .expect("the SOCKS5 failure reply must arrive in time")
        .expect_err("CONNECT must be refused");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
}

#[tokio::test]
async fn large_stream_echo() {
    let pair = start_pair(ProtocolFlavor::V4, Outbound::Direct).await;
    let payload = vec![0x5a; 256 * 1024];
    let echoed = socks5_echo(pair.socks, &payload).await.unwrap();
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn socks5_outbound_echo() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = proxy.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = socks5_proxy_once(&mut stream).await;
            });
        }
    });
    let pair = start_pair(ProtocolFlavor::V4, Outbound::Socks5 { server: proxy_addr }).await;
    let payload = b"via-socks5-outbound";
    let echoed = socks5_echo(pair.socks, payload).await.unwrap();
    assert_eq!(echoed, payload);
}

async fn socks5_proxy_once(stream: &mut TcpStream) -> io::Result<()> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    let mut methods = vec![0u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    let mut dest = [0u8; 6];
    stream.read_exact(&mut dest).await?;
    let ip = std::net::Ipv4Addr::new(dest[0], dest[1], dest[2], dest[3]);
    let port = u16::from_be_bytes([dest[4], dest[5]]);
    let mut remote = TcpStream::connect((ip, port)).await?;
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    tokio::io::copy_bidirectional(stream, &mut remote).await?;
    Ok(())
}

#[tokio::test]
async fn handshake_timeout() {
    let psk = Psk::new(PSK.to_vec()).unwrap();
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let (stop_server, server_rx) = oneshot::channel::<()>();
    let cfg = ServerConfig {
        listen: server_addr,
        psk,
        selection: ProtocolSelection::Exact(ProtocolFlavor::V4),
        outbound: Outbound::Direct,
        udp: UdpOptions::default(),
        tcp_brutal: None,
    };
    tokio::spawn(async move {
        let _ = serve_server(server_listener, cfg, async {
            let _ = server_rx.await;
        })
        .await;
    });
    let mut idle = TcpStream::connect(server_addr).await.unwrap();
    let started = Instant::now();
    let result = timeout(Duration::from_secs(16), idle.read_u8()).await;
    drop(stop_server);
    assert!(
        matches!(result, Ok(Err(_))),
        "peer must close around 15s; test timeout is not success: {result:?}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(14),
        "closed too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "must be well under 20s: {elapsed:?}"
    );
}

#[tokio::test]
async fn socks5_reply_when_snell_closes_after_dial() {
    let snell_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let snell_addr = snell_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = snell_listener.accept().await else {
                break;
            };
            drop(stream);
        }
    });

    let psk = Psk::new(PSK.to_vec()).unwrap();
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = client_listener.local_addr().unwrap();
    let (stop_client, client_rx) = oneshot::channel::<()>();
    let cfg = ClientConfig {
        listen: socks,
        server: snell_addr,
        psk,
        version: ProtocolFlavor::V4,
        pool: None,
        udp: UdpOptions::default(),
    };
    tokio::spawn(async move {
        let _ = serve_client(client_listener, cfg, async {
            let _ = client_rx.await;
        })
        .await;
    });

    // The reply must arrive before the local handshake timeout.
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    assert_connect_refused(socks, target, Duration::from_secs(2)).await;
    drop(stop_client);
}

struct Counted {
    socks: SocketAddr,
    accepts: Arc<AtomicUsize>,
    _stop_client: oneshot::Sender<()>,
}

async fn start_counted(
    version: ProtocolFlavor,
    selection: ProtocolSelection,
    pool: Option<ReusePool>,
) -> Counted {
    let psk = Psk::new(PSK.to_vec()).unwrap();
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = client_listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let (stop_client, client_rx) = oneshot::channel();

    let server_cfg = ServerConfig {
        listen: server_addr,
        psk: psk.clone(),
        selection,
        outbound: Outbound::Direct,
        udp: UdpOptions::default(),
        tcp_brutal: None,
    };
    let server_cfg = Arc::new(server_cfg);
    let kdf = Arc::new(KdfLimiter::new());
    let replay = Arc::new(ReplayCache::new());
    let accepts_server = accepts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = server_listener.accept().await else {
                break;
            };
            accepts_server.fetch_add(1, Ordering::SeqCst);
            let (server_cfg, kdf, replay) = (server_cfg.clone(), kdf.clone(), replay.clone());
            tokio::spawn(async move {
                let permit = Arc::new(Semaphore::new(1)).try_acquire_owned(1).unwrap();
                let _ = handle_server(stream, &server_cfg, &kdf, &replay, permit).await;
            });
        }
    });

    let client_cfg = ClientConfig {
        listen: socks,
        server: server_addr,
        psk,
        version,
        pool,
        udp: UdpOptions::default(),
    };
    tokio::spawn(async move {
        let _ = serve_client(client_listener, client_cfg, async {
            let _ = client_rx.await;
        })
        .await;
    });

    Counted {
        socks,
        accepts,
        _stop_client: stop_client,
    }
}

async fn reuse_two_echoes(version: ProtocolFlavor) {
    let counted = start_counted(
        version,
        ProtocolSelection::Exact(version),
        Some(ReusePool::new()),
    )
    .await;
    for i in 0..2 {
        let payload = format!("reuse-{version:?}-{i}").into_bytes();
        let echoed = socks5_echo(counted.socks, &payload).await.unwrap();
        assert_eq!(echoed, payload);
    }
    assert_eq!(counted.accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reuse_two_echoes_one_snell_conn_all_versions() {
    for flavor in [
        ProtocolFlavor::V4,
        ProtocolFlavor::V5,
        ProtocolFlavor::V6Shaped,
        ProtocolFlavor::V6Unshaped,
    ] {
        reuse_two_echoes(flavor).await;
    }
}

#[tokio::test]
async fn reuse_false_opens_two_snell_conns() {
    let counted = start_counted(
        ProtocolFlavor::V4,
        ProtocolSelection::Exact(ProtocolFlavor::V4),
        None,
    )
    .await;
    for i in 0..2 {
        let payload = format!("oneshot-{i}").into_bytes();
        let echoed = socks5_echo(counted.socks, &payload).await.unwrap();
        assert_eq!(echoed, payload);
    }
    assert_eq!(counted.accepts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stale_pool_retries_once() {
    let pool = ReusePool::new();
    let dummy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dummy_addr = dummy.local_addr().unwrap();
    let stream = TcpStream::connect(dummy_addr).await.unwrap();
    let mut peer = dummy.accept().await.unwrap().0;
    let psk = Psk::new(PSK.to_vec()).unwrap();
    let encoder = V4Encoder::os(&psk).unwrap();
    let decoder = V4Decoder::new(psk);
    assert!(pool.put(Connection {
        stream,
        codec: Codec::V4 { encoder, decoder },
    }));
    // Close only after checkout and the attempted CONNECT. A preclosed socket
    // is rejected by put/take and never reaches the retry path.
    let attempted = tokio::spawn(async move {
        let mut byte = [0];
        peer.read_exact(&mut byte).await.unwrap();
    });

    let counted = start_counted(
        ProtocolFlavor::V4,
        ProtocolSelection::Exact(ProtocolFlavor::V4),
        Some(pool),
    )
    .await;
    let payload = b"stale-retry";
    let echoed = socks5_echo(counted.socks, payload).await.unwrap();
    assert_eq!(echoed, payload);
    timeout(Duration::from_secs(2), attempted)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(counted.accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn error_connections_are_not_returned_to_pool() {
    let pool = ReusePool::new();
    let pair = start_pair_with(
        ProtocolFlavor::V4,
        Outbound::Direct,
        Some(pool.clone()),
        None,
    )
    .await;
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    assert_connect_refused(pair.socks, target, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(pool.len(), 0);
}

#[tokio::test]
async fn auto_server_accepts_v4_and_v6_shaped() {
    for (flavor, payload) in [
        (ProtocolFlavor::V4, b"auto-v4".as_slice()),
        (ProtocolFlavor::V6Shaped, b"auto-v6-shaped".as_slice()),
    ] {
        let counted = start_counted(flavor, ProtocolSelection::Auto, None).await;
        let echoed = socks5_echo(counted.socks, payload).await.unwrap();
        assert_eq!(echoed, payload);
    }
}

#[tokio::test]
async fn exact_modes_reject_other_wire_flavor() {
    for (client, server) in [
        (ProtocolFlavor::V6Shaped, ProtocolFlavor::V4),
        (ProtocolFlavor::V4, ProtocolFlavor::V6Shaped),
    ] {
        let counted = start_counted(client, ProtocolSelection::Exact(server), None).await;
        // socks5_echo creates a real listening destination. Port 9 would fail
        // even if the server wrongly auto-detected and accepted the protocol.
        let error = socks5_echo(counted.socks, b"must reject mismatched protocol")
            .await
            .unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::PermissionDenied,
            "must receive a rejection, not time out"
        );
    }
}

#[tokio::test]
async fn early_payload_over_64kib_is_rejected() {
    use snell_protocol::{
        Address, Buffer, MAX_CONNECT_REQUEST_LEN, SERVER_EARLY_PAYLOAD_MAX, encode_connect_request,
    };

    let psk = Psk::new(PSK.to_vec()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = ServerConfig {
        listen: addr,
        psk: psk.clone(),
        selection: ProtocolSelection::Exact(ProtocolFlavor::V4),
        outbound: Outbound::Direct,
        udp: UdpOptions::default(),
        tcp_brutal: None,
    };
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (kdf, replay) = (KdfLimiter::new(), ReplayCache::new());
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned(1).unwrap();
        handle_server(stream, &cfg, &kdf, &replay, permit).await
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut encoder = V4Encoder::os(&psk).unwrap();
    let mut encode = Buffer::new(256 * 1024);
    let dest = Address::from("127.0.0.1:9".parse::<SocketAddr>().unwrap());
    let mut req = [0u8; MAX_CONNECT_REQUEST_LEN];
    let n = encode_connect_request(&mut req, dest.as_view(), false).unwrap();
    let mut plain = req[..n].to_vec();
    plain.extend(std::iter::repeat_n(b'x', SERVER_EARLY_PAYLOAD_MAX + 1));
    let mut offset = 0;
    while offset < plain.len() {
        let mut reservation = encoder
            .reserve(&mut encode, &[], RecordSize::Stream(plain.len() - offset))
            .unwrap();
        let take = reservation.capacity().min(plain.len() - offset);
        reservation.payload_mut()[..take].copy_from_slice(&plain[offset..offset + take]);
        reservation.seal(take).unwrap();
        offset += take;
    }
    tokio::io::AsyncWriteExt::write_all(&mut client, encode.filled())
        .await
        .unwrap();

    let result = timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(result, Err(crate::SessionError::EarlyPayloadTooLarge)),
        "{result:?}"
    );
}

struct UdpPair {
    socks: SocketAddr,
    client_udp: UdpOptions,
    server_udp: UdpOptions,
    _stop_client: oneshot::Sender<()>,
    _stop_server: oneshot::Sender<()>,
}

async fn start_pair_udp(
    version: ProtocolFlavor,
    outbound: Outbound,
    client_udp: UdpOptions,
    server_udp: UdpOptions,
) -> UdpPair {
    let psk = Psk::new(PSK.to_vec()).unwrap();
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = client_listener.local_addr().unwrap();
    let (stop_server, server_rx) = oneshot::channel();
    let (stop_client, client_rx) = oneshot::channel();
    let server_cfg = ServerConfig {
        listen: server_addr,
        psk: psk.clone(),
        selection: ProtocolSelection::Exact(version),
        outbound,
        udp: server_udp.clone(),
        tcp_brutal: None,
    };
    tokio::spawn(async move {
        let _ = serve_server(server_listener, server_cfg, async {
            let _ = server_rx.await;
        })
        .await;
    });
    let client_cfg = ClientConfig {
        listen: socks,
        server: server_addr,
        psk,
        version,
        pool: None,
        udp: client_udp.clone(),
    };
    tokio::spawn(async move {
        let _ = serve_client(client_listener, client_cfg, async {
            let _ = client_rx.await;
        })
        .await;
    });
    UdpPair {
        socks,
        client_udp,
        server_udp,
        _stop_client: stop_client,
        _stop_server: stop_server,
    }
}

#[tokio::test]
async fn udp_echo_all_versions() {
    // Stay below macOS's default UDP socket limit; codec tests cover full 65,535-byte frames.
    let payload = vec![0x5a; 8_000];
    for version in [
        ProtocolFlavor::V4,
        ProtocolFlavor::V5,
        ProtocolFlavor::V6Shaped,
        ProtocolFlavor::V6Unshaped,
    ] {
        let pair = start_pair_udp(
            version,
            Outbound::Direct,
            UdpOptions::default(),
            UdpOptions::default(),
        )
        .await;
        let got = socks5_udp_echo_roundtrip(pair.socks, &payload)
            .await
            .unwrap_or_else(|error| panic!("{version:?}: {error}"));
        assert_eq!(got, payload, "{version:?}");
    }
}

#[tokio::test]
async fn udp_burst_all_datagrams_roundtrip() {
    let pair = start_pair_udp(
        ProtocolFlavor::V4,
        Outbound::Direct,
        UdpOptions::default(),
        UdpOptions::default(),
    )
    .await;
    let echo = spawn_udp_echo().await.unwrap();
    let (_tcp, relay, client) = socks5_udp_associate(pair.socks).await.unwrap();
    let count = 8usize;
    for i in 0..count {
        let payload = format!("burst-{i}");
        let packet = socks5_udp_packet(echo, 0, payload.as_bytes());
        client.send_to(&packet, relay).await.unwrap();
    }
    let mut seen = std::collections::HashSet::new();
    let mut buf = vec![0u8; 2048];
    while seen.len() < count {
        let (n, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("burst response timed out")
            .unwrap();
        let parsed = socks5::parse_udp_packet(&buf[..n]).unwrap();
        assert_eq!(parsed.frag, 0);
        seen.insert(parsed.payload.to_vec());
    }
    for i in 0..count {
        let payload = format!("burst-{i}");
        assert!(
            seen.contains(payload.as_bytes()),
            "missing burst payload {payload}"
        );
    }
}

/// Fake SOCKS5 upstream that maps UDP reply sources back to domains, as
/// sing-box does by default. Each datagram gets two domain-typed replies,
/// then one IP-typed reply; each destination it receives is sent on `seen`.
async fn spawn_domain_unmapping_socks5(seen: tokio::sync::mpsc::Sender<Address>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut control, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                // Greeting, then UDP ASSOCIATE for 0.0.0.0:0 (fixed 10 bytes).
                control.read_exact(&mut [0; 3]).await.unwrap();
                control
                    .write_all(&[socks5::VERSION, socks5::METHOD_NO_AUTH])
                    .await
                    .unwrap();
                control.read_exact(&mut [0; 10]).await.unwrap();
                let mut reply = [0; socks5::MAX_REQUEST_LEN];
                let bind = AddressRef::Domain {
                    host: "localhost",
                    port: relay.local_addr().unwrap().port(),
                };
                let n = socks5::encode_reply(&mut reply, socks5::Reply::Succeeded, bind).unwrap();
                control.write_all(&reply[..n]).await.unwrap();
                let mut buf = [0; 2048];
                loop {
                    let (n, from) = relay.recv_from(&mut buf).await.unwrap();
                    let packet = socks5::parse_udp_packet(&buf[..n]).unwrap();
                    let ip_source = match packet.destination {
                        AddressRef::Ip(ip) => ip,
                        AddressRef::Domain { port, .. } => (Ipv4Addr::LOCALHOST, port).into(),
                    };
                    seen.send(packet.destination.into_owned()).await.unwrap();
                    let port = ip_source.port();
                    for source in [
                        AddressRef::Domain {
                            host: "example.com",
                            port,
                        },
                        AddressRef::Domain {
                            host: "example.net",
                            port,
                        },
                        AddressRef::Ip(ip_source),
                    ] {
                        let mut out = [0; 2048];
                        let n =
                            socks5::encode_udp_packet(&mut out, 0, source, packet.payload).unwrap();
                        relay.send_to(&out[..n], from).await.unwrap();
                    }
                }
            });
        }
    });
    addr
}

/// Counts WARN events from the server's UDP outbound.
#[derive(Clone, Default)]
struct OutboundWarnings(Arc<AtomicUsize>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for OutboundWarnings {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() == tracing::Level::WARN
            && meta.target() == "snell_runtime::server::outbound"
        {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Send one datagram and return the source of the first reply. Domain-typed
/// replies precede the IP-typed one, so a leaked one would be returned here.
async fn udp_exchange(client: &UdpSocket, relay: SocketAddr, dest: AddressRef<'_>) -> Address {
    let mut buf = [0; 2048];
    let n = socks5::encode_udp_packet(&mut buf, 0, dest, b"ping").unwrap();
    client.send_to(&buf[..n], relay).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buf))
        .await
        .expect("IP-typed reply must arrive")
        .unwrap();
    let parsed = socks5::parse_udp_packet(&buf[..n]).unwrap();
    assert_eq!(parsed.payload, b"ping");
    parsed.destination.into_owned()
}

#[tokio::test]
async fn udp_direct_resolves_localhost_and_preserves_each_port() {
    let pair = start_pair_udp(
        ProtocolFlavor::V4,
        Outbound::Direct,
        UdpOptions::default(),
        UdpOptions::default(),
    )
    .await;
    let (_control, relay, client) = socks5_udp_associate(pair.socks).await.unwrap();
    for _ in 0..2 {
        let echo = spawn_udp_echo().await.unwrap();
        let dest = AddressRef::Domain {
            host: "localhost",
            port: echo.port(),
        };
        assert_eq!(udp_exchange(&client, relay, dest).await, Address::Ip(echo));
    }
}

/// Domain-typed UDP replies are dropped and counted, with one warning per
/// association; IP replies and domain requests keep working.
#[tokio::test]
async fn socks5_outbound_drops_domain_typed_udp_replies() {
    use tracing_subscriber::layer::SubscriberExt;

    for version in [ProtocolFlavor::V4, ProtocolFlavor::V5] {
        let warnings = OutboundWarnings::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(warnings.clone()));
        let (seen_tx, mut seen) = tokio::sync::mpsc::channel(8);
        let upstream = Outbound::Socks5 {
            server: spawn_domain_unmapping_socks5(seen_tx).await,
        };
        let pair = start_pair_udp(
            version,
            upstream,
            UdpOptions::default(),
            UdpOptions::default(),
        )
        .await;
        let mut check = async |client: &UdpSocket, relay, dest: AddressRef<'_>, expected| {
            let source = udp_exchange(client, relay, dest).await;
            assert_eq!(source, Address::Ip(expected), "{version:?}");
            assert_eq!(seen.recv().await.unwrap(), dest.into_owned(), "{version:?}");
            let dropped = &pair.server_udp.metrics.domain_reply_dropped;
            (
                dropped.load(Ordering::Relaxed),
                warnings.0.load(Ordering::Relaxed),
            )
        };

        let v4: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::5]:5353".parse().unwrap();
        let domain = AddressRef::Domain {
            host: "example.org",
            port: 53,
        };
        let (_control, relay, client) = socks5_udp_associate(pair.socks).await.unwrap();
        assert_eq!(check(&client, relay, AddressRef::Ip(v4), v4).await, (2, 1));
        assert_eq!(check(&client, relay, AddressRef::Ip(v6), v6).await, (4, 1));
        let localhost_53 = (Ipv4Addr::LOCALHOST, 53).into();
        assert_eq!(check(&client, relay, domain, localhost_53).await, (6, 1));

        let (_control, relay, client) = socks5_udp_associate(pair.socks).await.unwrap();
        assert_eq!(check(&client, relay, AddressRef::Ip(v4), v4).await, (8, 2));
    }
}

#[tokio::test]
async fn write_udp_request_rejects_payload_that_misses_v4_slot() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let psk = Psk::new(PSK.to_vec()).unwrap();
    let mut conn = SnellConn::new(
        client,
        Codec::V4 {
            encoder: V4Encoder::os(&psk).unwrap(),
            decoder: V4Decoder::new(psk),
        },
        snell_protocol::Buffer::empty(snell_protocol::V6_WIRE_CAP),
    );
    conn.write_udp_setup().await.unwrap();
    conn.write_tunnel_reply().await.unwrap();
    let dest = Address::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)));
    let payload = vec![0xab; MAX_PACKET_SIZE];
    let error = conn
        .split()
        .1
        .write_udp_request(dest.as_view(), &payload)
        .await
        .unwrap_err();
    assert!(
        matches!(error, SessionError::Protocol(Error::PayloadTooLarge)),
        "expected PayloadTooLarge, got {error:?}"
    );
}

#[tokio::test]
async fn udp_frag_nonzero_is_dropped() {
    let pair = start_pair_udp(
        ProtocolFlavor::V4,
        Outbound::Direct,
        UdpOptions::default(),
        UdpOptions::default(),
    )
    .await;
    let echo = spawn_udp_echo().await.unwrap();
    let (_tcp, relay, client) = socks5_udp_associate(pair.socks).await.unwrap();
    let packet = socks5_udp_packet(echo, 1, b"frag");
    client.send_to(&packet, relay).await.unwrap();
    let mut buf = [0u8; 64];
    let result = timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await;
    assert!(result.is_err(), "FRAG != 0 must not be forwarded");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(pair.client_udp.metrics.frag_dropped.load(Ordering::Relaxed) >= 1);
}

#[tokio::test]
async fn udp_idle_expires_association() {
    let mut client_udp = UdpOptions::default();
    client_udp.limits.idle = Duration::from_millis(80);
    let pair = start_pair_udp(
        ProtocolFlavor::V4,
        Outbound::Direct,
        client_udp,
        UdpOptions::default(),
    )
    .await;
    let echo = spawn_udp_echo().await.unwrap();
    let (_tcp, relay, client) = socks5_udp_associate(pair.socks).await.unwrap();
    let packet = socks5_udp_packet(echo, 0, b"idle");
    client.send_to(&packet, relay).await.unwrap();
    let mut buf = [0u8; 65535];
    let (n, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let parsed = socks5::parse_udp_packet(&buf[..n]).unwrap();
    assert_eq!(parsed.payload, b"idle");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(pair.client_udp.metrics.idle_expired.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        pair.client_udp.metrics.associations.load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn udp_sessions_stay_capped() {
    let mut client_udp = UdpOptions::default();
    client_udp.limits.max_associations = 4;
    let pair = start_pair_udp(
        ProtocolFlavor::V4,
        Outbound::Direct,
        client_udp,
        UdpOptions::default(),
    )
    .await;
    let echo = spawn_udp_echo().await.unwrap();
    let packet = socks5_udp_packet(echo, 0, b"cap");
    let mut associations = Vec::new();
    for _ in 0..8 {
        let (control, relay, client) = socks5_udp_associate(pair.socks).await.unwrap();
        client.send_to(&packet, relay).await.unwrap();
        associations.push((control, client));
    }
    let metrics = &pair.client_udp.metrics;
    timeout(Duration::from_secs(5), async {
        while metrics.map_full.load(Ordering::Relaxed) < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sessions beyond the cap are refused");
    assert_eq!(metrics.associations.load(Ordering::Relaxed), 4);
}

/// Counterexample 4A: when a client sends `CONNECT_V2 + early_payload + ZeroChunk`
/// back-to-back before the server finishes reading CONNECT, `drain_early_payload`
/// must preserve the `ZeroChunk` half-close to the upstream AND preserve the
/// reuse framing boundary for subsequent `CONNECT_V2` streams.
#[tokio::test]
async fn early_payload_zero_chunk_preserves_half_close_and_reuse_boundary() {
    use snell_protocol::{
        Buffer, DecodeStatus, RecordDecoder, V6_WIRE_CAP, V6UnshapedDecoder, V6UnshapedEncoder,
        encode_connect_request,
    };

    // Upstream server that reads until client EOF before echoing back; if
    // `drain_early_payload` drops `ZeroChunk`, this hangs until timeout.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut body = Vec::new();
            sock.read_to_end(&mut body).await.unwrap();
            sock.write_all(&body).await.unwrap();
            sock.shutdown().await.unwrap();
        }
    });

    let psk = Psk::new(PSK.to_vec()).unwrap();
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let server_config = Arc::new(ServerConfig {
        listen: server_addr,
        psk: psk.clone(),
        selection: ProtocolSelection::Exact(ProtocolFlavor::V6Unshaped),
        outbound: Outbound::Direct,
        tcp_brutal: None,
        udp: UdpOptions::default(),
    });
    let server_task = tokio::spawn(async move {
        let (stream, _) = server_listener.accept().await.unwrap();
        let kdf = Arc::new(KdfLimiter::new());
        let replay = Arc::new(ReplayCache::new());
        let handshakes = Arc::new(Semaphore::new(8));
        let permit = handshakes.acquire_owned(1).await;
        handle_server(stream, &server_config, &kdf, &replay, permit).await
    });

    let mut client = TcpStream::connect(server_addr).await.unwrap();
    let mut enc = V6UnshapedEncoder::with_salt(&psk, [7; snell_protocol::SALT_LEN]).unwrap();
    let mut dec = V6UnshapedDecoder::new(psk.clone());
    let mut enc_buf = Buffer::new(V6_WIRE_CAP);
    let mut dec_buf = Buffer::new(V6_WIRE_CAP);

    let seal_to_vec = |enc: &mut V6UnshapedEncoder, buf: &mut Buffer, plain: &[u8]| -> Vec<u8> {
        let mut rec = enc
            .reserve(buf, &[], RecordSize::Stream(plain.len()))
            .unwrap();
        if !plain.is_empty() {
            rec.payload_mut()[..plain.len()].copy_from_slice(plain);
        }
        let split = rec.seal(plain.len()).unwrap();
        let filled = buf.filled();
        let mut out = Vec::with_capacity(filled.len());
        out.extend_from_slice(&filled[split..]);
        out.extend_from_slice(&filled[..split]);
        buf.consume(filled.len()).unwrap();
        out
    };

    for expected in [b"stream-one".as_slice(), b"stream-two".as_slice()] {
        let mut req = [0u8; 64];
        let req_len =
            encode_connect_request(&mut req, AddressRef::Ip(upstream_addr), true).unwrap();
        let mut first = Vec::with_capacity(req_len + expected.len());
        first.extend_from_slice(&req[..req_len]);
        first.extend_from_slice(expected);

        // Send CONNECT_V2 + early payload AND ZeroChunk together in one TCP write.
        let mut wire = seal_to_vec(&mut enc, &mut enc_buf, &first);
        wire.extend_from_slice(&seal_to_vec(&mut enc, &mut enc_buf, &[]));
        client.write_all(&wire).await.unwrap();

        // Read server reply (0x00 tunnel) + echoed payload + ZeroChunk.
        let mut received = Vec::new();
        let mut saw_zero = false;
        while !saw_zero {
            let mut tmp = [0u8; 1024];
            let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
                .await
                .expect("stream timed out: ZeroChunk or reuse boundary was lost")
                .unwrap();
            assert!(n > 0, "unexpected EOF before ZeroChunk");
            dec_buf.extend_from_slice(&tmp[..n]).unwrap();
            loop {
                match dec.decode(&mut dec_buf).unwrap() {
                    DecodeStatus::NeedMore { .. } => break,
                    DecodeStatus::Record(rec) => {
                        if rec.kind == snell_protocol::RecordKind::ZeroChunk {
                            dec.consume(&mut dec_buf, &rec).unwrap();
                            saw_zero = true;
                            break;
                        }
                        received.extend_from_slice(rec.plaintext(dec_buf.filled()));
                        dec.consume(&mut dec_buf, &rec).unwrap();
                    }
                }
            }
        }
        assert_eq!(received[0], snell_protocol::COMMAND_TUNNEL);
        assert_eq!(&received[1..], expected);
    }

    drop(client);
    upstream_task.await.unwrap();
    let _ = timeout(Duration::from_secs(2), server_task).await.unwrap();
}

/// Counterexample 5F: a malformed UDP datagram from another port on the same IP
/// before the real client sends does not hijack/pin the association port.
#[tokio::test]
async fn malformed_first_datagram_does_not_hijack_udp_association() {
    let pair = start_pair(ProtocolFlavor::V4, Outbound::Direct).await;
    let echo_addr = spawn_udp_echo().await.unwrap();
    let (_ctrl, relay_addr, client_udp) = socks5_udp_associate(pair.socks).await.unwrap();

    // Attacker on another local port sends a malformed datagram first.
    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    rogue.send_to(b"\x00\x00", relay_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Legitimate client on its own port still succeeds cleanly.
    let pkt = socks5_udp_packet(echo_addr, 0, b"legit");
    client_udp.send_to(&pkt, relay_addr).await.unwrap();
    let mut buf = [0u8; 256];
    let (n, _) = timeout(Duration::from_secs(2), client_udp.recv_from(&mut buf))
        .await
        .expect("association should not be hijacked by malformed packet")
        .unwrap();
    let parsed = socks5::parse_udp_packet(&buf[..n]).unwrap();
    assert_eq!(parsed.payload, b"legit");
}

mod properties {
    use super::*;
    use crate::server::outbound::UdpFlow;
    use crate::udp::UdpMetrics;
    use proptest::prelude::*;
    use snell_protocol::SALT_LEN;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Counterexample 2A & 2B: `ReplayCache` never exceeds `cap`, rejects
        /// duplicate live salts, and accepts evicted salts cleanly.
        #[test]
        fn replay_cache_preserves_cap_and_duplicate_semantics(
            cap in 0usize..=16,
            salts in prop::collection::vec(0u8..24, 1..=64),
        ) {
            let cache = ReplayCache::with_limits(cap, Duration::from_secs(60));
            let mut model: std::collections::VecDeque<[u8; SALT_LEN]> =
                std::collections::VecDeque::new();

            for s in salts {
                let salt = [s; SALT_LEN];
                let got = cache.insert(salt);
                if cap == 0 {
                    prop_assert!(got.is_ok());
                    prop_assert_eq!(cache.len(), 0);
                    continue;
                }
                if model.contains(&salt) {
                    prop_assert!(matches!(got, Err(SessionError::ReplayDuplicate)));
                } else {
                    prop_assert!(got.is_ok());
                    if model.len() == cap {
                        model.pop_front();
                    }
                    model.push_back(salt);
                }
                prop_assert_eq!(cache.len(), model.len());
                prop_assert!(cache.len() <= cap);
            }
        }

        /// Bug #10 (`7d6ccc7`): `UdpMetrics::admit` enforces `0 <= associations <= max`
        /// and exact `map_full` accounting under arbitrary acquire/release sequences.
        #[test]
        fn udp_admit_enforces_association_cap(
            max in 0usize..=12,
            ops in prop::collection::vec(any::<bool>(), 1..=64),
        ) {
            let metrics = UdpMetrics::default();
            let mut slots = Vec::new();
            let mut rejected = 0u64;

            for acquire in ops {
                if acquire {
                    match metrics.admit(max) {
                        Some(slot) => slots.push(slot),
                        None => rejected += 1,
                    }
                } else {
                    slots.pop();
                }
                let live = metrics.associations.load(Ordering::Relaxed);
                prop_assert_eq!(live, slots.len() as u64);
                prop_assert!(live <= max as u64);
                prop_assert_eq!(metrics.map_full.load(Ordering::Relaxed), rejected);
            }

            drop(slots);
            prop_assert_eq!(metrics.associations.load(Ordering::Relaxed), 0);
        }
    }

    /// Bug #7 (`a7aecfb`) + Counterexample 5E: `UdpFlow::Socks5::recv` drops
    /// domain-typed replies, fragmented replies, malformed packets, and packets
    /// from spoofed sources while delivering genuine IP replies in order and
    /// logging at most one warning per association.
    #[test]
    fn socks5_udp_flow_filters_domain_frag_malformed_and_spoofed() {
        use tracing_subscriber::layer::SubscriberExt;

        #[derive(Clone, Debug)]
        enum UpstreamFrame {
            ValidIp { port: u16, payload: Vec<u8> },
            DomainReply { port: u16, payload: Vec<u8> },
            Fragmented,
            Malformed,
            SpoofedValid { port: u16, payload: Vec<u8> },
        }

        let frame_strategy = prop_oneof![
            (1u16..=65535, prop::collection::vec(any::<u8>(), 1..=64))
                .prop_map(|(port, payload)| UpstreamFrame::ValidIp { port, payload }),
            (1u16..=65535, prop::collection::vec(any::<u8>(), 1..=32))
                .prop_map(|(port, payload)| UpstreamFrame::DomainReply { port, payload }),
            Just(UpstreamFrame::Fragmented),
            Just(UpstreamFrame::Malformed),
            (1u16..=65535, prop::collection::vec(any::<u8>(), 1..=32))
                .prop_map(|(port, payload)| UpstreamFrame::SpoofedValid { port, payload }),
        ];

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        proptest!(ProptestConfig::with_cases(16), |(mut frames in prop::collection::vec(frame_strategy, 1..=12))| {
            // Always terminate with one valid IP frame so `recv` returns.
            frames.push(UpstreamFrame::ValidIp {
                port: 5353,
                payload: b"end".to_vec(),
            });

            let warnings = OutboundWarnings::default();
            let _guard = tracing::subscriber::set_default(
                tracing_subscriber::registry().with(warnings.clone()),
            );

            rt.block_on(async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let proxy_addr = listener.local_addr().unwrap();
                let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let relay_addr = relay_sock.local_addr().unwrap();
                let spoofer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

                let server = tokio::spawn(async move {
                    let (mut ctrl, _) = listener.accept().await.unwrap();
                    let mut buf = [0u8; 64];
                    ctrl.read_exact(&mut buf[..3]).await.unwrap();
                    ctrl.write_all(&[0x05, 0x00]).await.unwrap();
                    ctrl.read_exact(&mut buf[..10]).await.unwrap();
                    let SocketAddr::V4(v4) = relay_addr else {
                        unreachable!();
                    };
                    let mut reply = vec![0x05, 0x00, 0x00, 0x01];
                    reply.extend_from_slice(&v4.ip().octets());
                    reply.extend_from_slice(&v4.port().to_be_bytes());
                    ctrl.write_all(&reply).await.unwrap();
                    ctrl
                });

                let dns = crate::dns::DnsResolver::new(1);
                let mut flow = UdpFlow::open(Outbound::Socks5 { server: proxy_addr }, &dns)
                    .await
                    .unwrap();
                let _ctrl = server.await.unwrap();

                // Trigger one send so `relay_sock` learns `flow`'s local UDP port.
                flow.send(
                    AddressRef::Ip("127.0.0.1:9".parse().unwrap()),
                    b"init",
                    &dns,
                )
                .await
                .unwrap();
                let mut probe = [0u8; 128];
                let (_, flow_local) = relay_sock.recv_from(&mut probe).await.unwrap();

                let mut expected_valid = Vec::new();
                let mut expected_domain = 0u64;
                let mut expected_frag = 0u64;
                let mut expected_invalid = 0u64;

                for frame in frames {
                    let mut wire = [0u8; 256];
                    match frame {
                        UpstreamFrame::ValidIp { port, payload } => {
                            let src: SocketAddr = (Ipv4Addr::new(203, 0, 113, 7), port).into();
                            let n = socks5::encode_udp_packet(
                                &mut wire,
                                0,
                                AddressRef::Ip(src),
                                &payload,
                            )
                            .unwrap();
                            relay_sock.send_to(&wire[..n], flow_local).await.unwrap();
                            expected_valid.push((src, payload));
                        }
                        UpstreamFrame::DomainReply { port, payload } => {
                            let n = socks5::encode_udp_packet(
                                &mut wire,
                                0,
                                AddressRef::domain("example.com", port).unwrap(),
                                &payload,
                            )
                            .unwrap();
                            relay_sock.send_to(&wire[..n], flow_local).await.unwrap();
                            expected_domain += 1;
                        }
                        UpstreamFrame::Fragmented => {
                            let src: SocketAddr = (Ipv4Addr::new(203, 0, 113, 7), 53).into();
                            let n = socks5::encode_udp_packet(
                                &mut wire,
                                1,
                                AddressRef::Ip(src),
                                b"frag",
                            )
                            .unwrap();
                            relay_sock.send_to(&wire[..n], flow_local).await.unwrap();
                            expected_frag += 1;
                        }
                        UpstreamFrame::Malformed => {
                            relay_sock.send_to(b"\x00\x00", flow_local).await.unwrap();
                            expected_invalid += 1;
                        }
                        UpstreamFrame::SpoofedValid { port, payload } => {
                            let src: SocketAddr = (Ipv4Addr::new(198, 51, 100, 1), port).into();
                            let n = socks5::encode_udp_packet(
                                &mut wire,
                                0,
                                AddressRef::Ip(src),
                                &payload,
                            )
                            .unwrap();
                            spoofer.send_to(&wire[..n], flow_local).await.unwrap();
                            expected_invalid += 1;
                        }
                    }
                }

                let metrics = UdpMetrics::default();
                let mut got = Vec::new();
                for _ in 0..expected_valid.len() {
                    let recv = timeout(Duration::from_secs(2), flow.recv(&metrics))
                        .await
                        .unwrap()
                        .unwrap();
                    got.push((recv.addr, recv.payload().to_vec()));
                }
                assert_eq!(got, expected_valid);
                assert_eq!(
                    metrics.domain_reply_dropped.load(Ordering::Relaxed),
                    expected_domain
                );
                assert_eq!(
                    metrics.frag_dropped.load(Ordering::Relaxed),
                    expected_frag
                );
                assert_eq!(metrics.invalid.load(Ordering::Relaxed), expected_invalid);
                assert_eq!(
                    warnings.0.load(Ordering::Relaxed),
                    usize::from(expected_domain > 0)
                );
            });
        });
    }

    /// Bug #12 (`3da2586`): arbitrary valid `TcpBrutal` settings allow the
    /// server to start and relay TCP traffic even when the host lacks brutal.
    #[test]
    fn tcp_brutal_settings_never_block_server_relay() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        proptest!(ProptestConfig::with_cases(4), |(
            send_mbps in 1u32..=100_000,
            cwnd_gain in 5u32..=80,
            payload in prop::collection::vec(any::<u8>(), 1..=256),
        )| {
            rt.block_on(async {
                let brutal = crate::TcpBrutal {
                    send_mbps,
                    cwnd_gain,
                };
                let pair = start_pair_with(
                    ProtocolFlavor::V4,
                    Outbound::Direct,
                    None,
                    Some(brutal),
                )
                .await;
                let got = socks5_echo_roundtrip(pair.socks, &payload)
                    .await
                    .unwrap();
                assert_eq!(got, payload);
            });
        });
    }

    /// Bug #8 (`35697f0`): `UdpFlow::Direct` routes arbitrary interleaved IPv4
    /// and IPv6 datagrams through one association, creating the IPv6 socket
    /// lazily only when an IPv6 destination is sent.
    #[test]
    fn direct_udp_flow_routes_interleaved_ipv4_and_ipv6() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let ipv6_ok = rt.block_on(async { UdpSocket::bind("[::1]:0").await.is_ok() });

        proptest!(ProptestConfig::with_cases(16), |(
            seq in prop::collection::vec((any::<bool>(), prop::collection::vec(any::<u8>(), 1..=64)), 1..=8),
        )| {
            rt.block_on(async {
                let echo_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr_v4 = echo_v4.local_addr().unwrap();
                let task_v4 = tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok((n, peer)) = echo_v4.recv_from(&mut buf).await {
                        let _ = echo_v4.send_to(&buf[..n], peer).await;
                    }
                });

                let (addr_v6, task_v6) = if ipv6_ok {
                    let echo_v6 = UdpSocket::bind("[::1]:0").await.unwrap();
                    let addr = echo_v6.local_addr().unwrap();
                    let task = tokio::spawn(async move {
                        let mut buf = [0u8; 256];
                        while let Ok((n, peer)) = echo_v6.recv_from(&mut buf).await {
                            let _ = echo_v6.send_to(&buf[..n], peer).await;
                        }
                    });
                    (Some(addr), Some(task))
                } else {
                    (None, None)
                };

                let dns = crate::dns::DnsResolver::new(1);
                let metrics = UdpMetrics::default();
                let mut flow = UdpFlow::open(Outbound::Direct, &dns).await.unwrap();

                for (use_v6, payload) in seq {
                    let dest = match (use_v6, addr_v6) {
                        (true, Some(v6)) => v6,
                        _ => addr_v4,
                    };
                    flow.send(AddressRef::Ip(dest), &payload, &dns).await.unwrap();
                    let reply = timeout(Duration::from_secs(2), flow.recv(&metrics))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(reply.addr, dest);
                    assert_eq!(reply.payload(), payload.as_slice());
                }
                task_v4.abort();
                if let Some(task) = task_v6 {
                    task.abort();
                }
            });
        });
    }
}
