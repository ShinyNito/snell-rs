//! Server: accepts Snell connections, authenticates and replay-checks them,
//! and relays CONNECT and UDP through the configured outbound.

mod auto;
#[cfg(not(test))]
mod outbound;
#[cfg(test)]
pub(crate) mod outbound;
mod udp;

use std::future::Future;
use std::net::SocketAddr;

use asyncband::semaphore::OwnedSemaphorePermit;
use snell_protocol::{
    Address, Buffer, ProtocolFlavor, ProtocolSelection, Psk, V4Decoder, V4Encoder, V6_WIRE_CAP,
    V6ShapedDecoder, V6ShapedEncoder, V6UnshapedDecoder, V6UnshapedEncoder,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

use crate::codec::Codec;
use crate::error::SessionError;
use crate::kdf::KdfLimiter;
use crate::platform::{self, TcpBrutal, prepare_session_stream};
use crate::replay::ReplayCache;
use crate::session::{ServerFirst, SnellConn, read_request, with_handshake_timeout};
use crate::udp::UdpOptions;
use crate::worker::{Endpoint, serve_on};
use auto::detect_protocol;
pub use outbound::Outbound;
use udp::run_server_udp;

// Admission applies only until the first request has authenticated.
pub(crate) const SERVER_MAX_HANDSHAKES: usize = 512;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub psk: Psk,
    pub selection: ProtocolSelection,
    pub outbound: Outbound,
    pub udp: UdpOptions,
    pub tcp_brutal: Option<TcpBrutal>,
}

pub async fn serve_server(
    listener: TcpListener,
    config: ServerConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), SessionError> {
    serve_on(listener, Endpoint::Server(config), shutdown).await
}

pub(crate) async fn handle_server(
    snell: TcpStream,
    config: &ServerConfig,
    kdf: &KdfLimiter,
    replay: &ReplayCache,
    handshake: OwnedSemaphorePermit,
) -> Result<(), SessionError> {
    prepare_session_stream(&snell)?;
    if let Some(params) = config.tcp_brutal
        && let Err(error) = platform::apply_tcp_brutal(&snell, params)
    {
        warn!(error = %error, "tcp_brutal unavailable; continuing without it");
    }
    // Detection and key derivation are transient and larger than relay state.
    let (mut conn, first) = Box::pin(authenticate(snell, config, kdf, replay)).await?;
    drop(handshake);
    server_session(&mut conn, config, kdf, first).await
}

async fn authenticate(
    mut stream: TcpStream,
    config: &ServerConfig,
    kdf: &KdfLimiter,
    replay: &ReplayCache,
) -> Result<(SnellConn, ServerFirst), SessionError> {
    let psk = &config.psk;
    let ProtocolSelection::Exact(flavor) = config.selection else {
        return detect_protocol(stream, psk, kdf, replay).await;
    };
    let mut recv = Buffer::empty(V6_WIRE_CAP);
    // Defer response key derivation until the peer authenticates.
    macro_rules! exact {
        ($variant:ident, $decoder:ty, $encoder:ty, $cache:expr) => {{
            let mut decoder = <$decoder>::new(psk.clone());
            let first =
                read_request(&mut decoder, &mut recv, &mut stream, kdf, psk, $cache).await?;
            let encoder = kdf.derive(psk, <$encoder>::os).await?;
            (Codec::$variant { encoder, decoder }, first)
        }};
    }
    with_handshake_timeout(async {
        let (codec, first) = match flavor {
            ProtocolFlavor::V4 | ProtocolFlavor::V5 => exact!(V4, V4Decoder, V4Encoder, None),
            ProtocolFlavor::V6Shaped => {
                exact!(V6Shaped, V6ShapedDecoder, V6ShapedEncoder, Some(replay))
            }
            ProtocolFlavor::V6Unshaped => exact!(
                V6Unshaped,
                V6UnshapedDecoder,
                V6UnshapedEncoder,
                Some(replay)
            ),
        };
        Ok((SnellConn::new(stream, codec, recv), first))
    })
    .await
}

async fn server_session(
    snell: &mut SnellConn,
    config: &ServerConfig,
    kdf: &KdfLimiter,
    mut command: ServerFirst,
) -> Result<(), SessionError> {
    let mut reused = false;
    loop {
        let (request, leftover, early_eof) = match command {
            ServerFirst::Connect {
                request,
                leftover,
                early_eof,
            } => (request, leftover, early_eof),
            ServerFirst::Udp => {
                // Boxed: only UDP sessions pay for UDP relay state.
                let udp = run_server_udp(snell, config);
                return Box::pin(udp).await;
            }
        };
        let reuse = request.reuse;
        // Boxed: dialing, the reply, the destination, and the early payload
        // are dead once the tunnel is open, so the relay does not reserve
        // their space.
        let open = open_remote(
            snell,
            config,
            request.destination,
            leftover,
            early_eof,
            reused,
        );
        let mut remote = Box::pin(open).await?;
        snell.relay_with(&mut remote, reuse, early_eof).await?;
        if !reuse || !snell.wait_reuse_idle().await? {
            return Ok(());
        }
        let next = snell.read_server_connect(kdf, &config.psk);
        command = Box::pin(with_handshake_timeout(next)).await?;
        reused = true;
    }
}

/// Dial `destination` and answer the client, then pass on the stream bytes
/// that arrived with the request.
async fn open_remote(
    snell: &mut SnellConn,
    config: &ServerConfig,
    destination: Address,
    early_payload: Vec<u8>,
    early_eof: bool,
    reused: bool,
) -> Result<TcpStream, SessionError> {
    let open = with_handshake_timeout(async {
        let remote = config.outbound.connect(&destination).await?;
        snell.write_tunnel_reply().await?;
        Ok(remote)
    });
    let mut remote = match open.await {
        Ok(remote) => remote,
        Err(error) => {
            let _ = snell.write_reject(&error.to_string()).await;
            return Err(error);
        }
    };
    info!(
        target = %destination,
        reused,
        "handshake completed, tunnel established"
    );
    if !early_payload.is_empty() {
        remote.write_all(&early_payload).await?;
    }
    if early_eof {
        remote.shutdown().await?;
    }
    Ok(remote)
}

#[cfg(test)]
mod tests {
    use super::*;
    use asyncband::semaphore::Semaphore;
    use std::sync::Arc;
    use std::task::{Context, Waker};

    #[tokio::test]
    async fn silent_peer_does_not_queue_response_kdf() {
        for selection in [
            ProtocolSelection::Exact(ProtocolFlavor::V4),
            ProtocolSelection::Exact(ProtocolFlavor::V6Shaped),
            ProtocolSelection::Exact(ProtocolFlavor::V6Unshaped),
            ProtocolSelection::Auto,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let _peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let kdf = Arc::new(KdfLimiter::new());
            let _blocked = kdf.block_for_test();
            let config = ServerConfig {
                listen: listener.local_addr().unwrap(),
                psk: Psk::new(b"0123456789abcdef").unwrap(),
                selection,
                outbound: Outbound::Direct,
                udp: UdpOptions::default(),
                tcp_brutal: None,
            };
            let handshakes = Arc::new(Semaphore::new(1));
            let replay = ReplayCache::new();
            let mut session = Box::pin(handle_server(
                stream,
                &config,
                &kdf,
                &replay,
                handshakes.clone().try_acquire_owned(1).unwrap(),
            ));
            assert!(
                session
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert_eq!(
                kdf.queued_for_test(),
                0,
                "{selection:?}: no response KDF before request"
            );
            assert_eq!(handshakes.available_permits(), 0);
            drop(session);
            assert_eq!(handshakes.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn authenticated_relay_releases_handshake_permit() {
        for selection in [
            ProtocolSelection::Exact(ProtocolFlavor::V4),
            ProtocolSelection::Auto,
        ] {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let psk = Psk::new(b"0123456789abcdef").unwrap();
            let handshakes = Arc::new(Semaphore::new(1));
            let config = ServerConfig {
                listen: listener.local_addr().unwrap(),
                psk: psk.clone(),
                selection,
                outbound: Outbound::Direct,
                udp: UdpOptions::default(),
                tcp_brutal: None,
            };
            let handshake = handshakes.clone().try_acquire_owned(1).unwrap();
            let task = tokio::spawn(async move {
                let (kdf, replay) = (KdfLimiter::new(), ReplayCache::new());
                handle_server(stream, &config, &kdf, &replay, handshake).await
            });
            let mut conn = SnellConn::new(
                peer,
                Codec::V4 {
                    encoder: V4Encoder::os(&psk).unwrap(),
                    decoder: V4Decoder::new(psk.clone()),
                },
                Buffer::empty(V6_WIRE_CAP),
            );
            let target = snell_protocol::Address::from(upstream.local_addr().unwrap());
            conn.write_connect(target.as_view(), false).await.unwrap();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                conn.read_server_reply(&KdfLimiter::new(), &psk),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(!task.is_finished(), "relay must still be alive");
            assert_eq!(handshakes.available_permits(), 1);
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
    }
}
