use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;

use snell_testkit::oracle::{socks5_echo_roundtrip, socks5_udp_echo_roundtrip};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const BIN: &str = env!("CARGO_BIN_EXE_snell-rs");
const PSK: &str = "0123456789abcdef";

async fn start(workers: Option<&str>, args: &[&str]) -> (Child, SocketAddr, JoinHandle<usize>) {
    let mut command = Command::new(BIN);
    if let Some(count) = workers {
        command.args(["--workers", count]);
    }
    let mut child = command
        .args(args)
        .env("RUST_LOG", "info")
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let address = loop {
        let line = lines.next_line().await.unwrap().expect("startup log");
        if let Some(i) = line.find("127.0.0.1:") {
            let expected = match workers {
                Some(count) => format!("workers={count}"),
                None => {
                    let available = std::thread::available_parallelism().map_or(1, |n| n.get());
                    format!("workers={}", available.min(64))
                }
            };
            assert!(
                line.split_whitespace().any(|field| field == expected),
                "{line}"
            );
            break line[i..]
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap();
        }
    };
    let reused = tokio::spawn(async move {
        let mut count = 0;
        while let Some(line) = lines.next_line().await.unwrap() {
            count += usize::from(line.contains("reused=true"));
        }
        count
    });
    (child, address, reused)
}

#[tokio::test]
async fn defaults_to_available_parallelism() {
    let (mut server, addr, _) = start(None, &["server", "127.0.0.1:0", PSK]).await;
    let (mut client, socks, _) = start(
        None,
        &["client", "127.0.0.1:0", &addr.to_string(), PSK, "v4"],
    )
    .await;
    assert_eq!(
        socks5_echo_roundtrip(socks, b"ping").await.unwrap(),
        b"ping"
    );
    client.kill().await.unwrap();
    server.kill().await.unwrap();
}

#[tokio::test]
async fn worker_pairs_relay_tcp_reuse_and_udp() {
    timeout(Duration::from_secs(30), async {
        for (workers, version, selection) in [
            (Some("1"), "v4", &[][..]),
            (Some("2"), "v5", &["5"]),
            (Some("2"), "v6-default", &[]),
            (Some("1"), "v6-unshaped", &["6", "unshaped"]),
        ] {
            let mut args = vec!["server", "127.0.0.1:0", PSK];
            args.extend_from_slice(selection);
            let (mut server, addr, _) = start(workers, &args).await;
            let (mut client, socks, reused) = start(
                workers,
                &[
                    "client",
                    "127.0.0.1:0",
                    &addr.to_string(),
                    PSK,
                    version,
                    "--reuse",
                ],
            )
            .await;
            for i in 0..8u8 {
                let payload = [i; 1024];
                assert_eq!(
                    socks5_echo_roundtrip(socks, &payload).await.unwrap(),
                    payload
                );
            }
            assert_eq!(
                socks5_udp_echo_roundtrip(socks, b"datagram").await.unwrap(),
                b"datagram"
            );
            client.kill().await.unwrap();
            assert!(
                reused.await.unwrap() > 0,
                "{version} did not reuse a tunnel"
            );
            server.kill().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[test]
fn rejects_invalid_worker_count() {
    for workers in ["0", "65"] {
        let output = std::process::Command::new(BIN)
            .args(["--workers", workers, "version"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("invalid value"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn shutdown_drains_open_tunnels() {
    use snell_testkit::oracle::socks5_connect;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    timeout(Duration::from_secs(15), async {
        let (mut server, addr, _) = start(Some("2"), &["server", "127.0.0.1:0", PSK, "v4"]).await;
        let (mut client, socks, _) = start(
            Some("2"),
            &["client", "127.0.0.1:0", &addr.to_string(), PSK, "v4"],
        )
        .await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut tunnels = Vec::new();
        for _ in 0..16 {
            let stream = socks5_connect(socks, target.local_addr().unwrap())
                .await
                .unwrap();
            let (peer, _) = target.accept().await.unwrap();
            tunnels.push((stream, peer));
        }
        let status = Command::new("kill")
            .args(["-INT", &server.id().unwrap().to_string()])
            .status()
            .await
            .unwrap();
        assert!(status.success());
        timeout(Duration::from_secs(2), async {
            while TcpStream::connect(addr).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        for (mut stream, mut peer) in tunnels {
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut buf = [0; 2];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ok");
            assert_eq!(peer.read(&mut buf).await.unwrap(), 0);
            peer.write_all(b"done").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"done");
            assert_eq!(stream.read(&mut reply).await.unwrap(), 0);
        }
        assert!(server.wait().await.unwrap().success());
        client.kill().await.unwrap();
    })
    .await
    .unwrap();
}
