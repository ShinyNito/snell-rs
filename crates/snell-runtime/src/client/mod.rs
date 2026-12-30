//! Client: a local SOCKS5 proxy that tunnels CONNECT and UDP ASSOCIATE
//! through Snell, reusing pooled connections when enabled.

mod pool;
mod socks;
mod udp;

use std::future::Future;
use std::net::SocketAddr;

use asyncband::semaphore::Semaphore;
use snell_protocol::socks5::Reply;
use snell_protocol::{
    Address, Buffer, ProtocolFlavor, Psk, V4Decoder, V4Encoder, V6_WIRE_CAP, V6ShapedDecoder,
    V6ShapedEncoder, V6UnshapedDecoder, V6UnshapedEncoder,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info};

use crate::codec::Codec;
use crate::connect_tcp;
use crate::error::SessionError;
use crate::kdf::KdfLimiter;
use crate::platform::prepare_session_stream;
use crate::session::{SnellConn, with_handshake_timeout};
use crate::udp::UdpOptions;
use crate::worker::{Endpoint, serve_on};
pub(crate) use pool::Connection;
pub use pool::ReusePool;
use socks::{Socks5Command, accept_socks5, socks5_reply_from_error, write_socks5_reply};

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub listen: SocketAddr,
    pub server: SocketAddr,
    pub psk: Psk,
    pub version: ProtocolFlavor,
    /// CONNECT_V2 reuse through this pool; `None` opens one-shot sessions.
    pub pool: Option<ReusePool>,
    pub udp: UdpOptions,
}

pub async fn serve_client(
    listener: TcpListener,
    config: ClientConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), SessionError> {
    serve_on(listener, Endpoint::Client(config), shutdown).await
}

pub(crate) async fn handle_client(
    mut local: TcpStream,
    config: &ClientConfig,
    kdf: &KdfLimiter,
    udp_controls: &Semaphore,
) -> Result<(), SessionError> {
    prepare_session_stream(&local)?;
    // Boxed: SOCKS5 negotiation state is larger than a relay's and dead
    // once the request is parsed.
    match Box::pin(with_handshake_timeout(accept_socks5(&mut local))).await? {
        Socks5Command::Connect(destination) => {
            // Boxed: dialing, CONNECT, and the destination itself are dead once
            // the tunnel is open, so the relay does not reserve their space.
            let mut tunnel = Box::pin(open(&mut local, config, destination, kdf)).await?;
            tunnel
                .relay_with(&mut local, config.pool.is_some(), false)
                .await?;
            if let Some(pool) = &config.pool
                && let Some(conn) = tunnel.into_connection()
                && pool.put(conn)
            {
                debug!(pool_len = pool.len(), "returned connection to reuse pool");
            }
            Ok(())
        }
        // Boxed: only UDP associations pay for UDP relay state.
        Socks5Command::UdpAssociate => {
            Box::pin(udp::associate(local, config, kdf, udp_controls)).await
        }
    }
}

/// Open a tunnel to `destination` over a pooled or freshly dialed Snell
/// connection, answer the SOCKS5 client, and pass on stream bytes that
/// arrived with the server's reply.
async fn open(
    local: &mut TcpStream,
    config: &ClientConfig,
    destination: Address,
    kdf: &KdfLimiter,
) -> Result<SnellConn, SessionError> {
    let Established {
        tunnel,
        leftover,
        reused,
    } = match establish(config, &destination, kdf).await {
        Ok(established) => established,
        Err(error) => return Err(write_socks5_fail(local, error).await),
    };
    write_socks5_reply(local, Reply::Succeeded).await?;
    info!(
        target = %destination,
        version = ?config.version,
        reused,
        "handshake completed, tunnel established"
    );
    if !leftover.is_empty() {
        local.write_all(&leftover).await?;
    }
    Ok(tunnel)
}

/// A tunnel just established, with the stream bytes that arrived with the
/// server's reply and whether its connection came from the pool.
struct Established {
    tunnel: SnellConn,
    leftover: Vec<u8>,
    reused: bool,
}

/// Open a tunnel over a pooled connection, or over a fresh one when none is
/// idle or the pooled one turns out stale. Each attempt owns its connection
/// in its own scope, so the future holds at most one.
async fn establish(
    config: &ClientConfig,
    destination: &Address,
    kdf: &KdfLimiter,
) -> Result<Established, SessionError> {
    let reuse = config.pool.is_some();
    if let Some(Connection { stream, codec }) = config.pool.as_ref().and_then(ReusePool::take) {
        let mut conn = SnellConn::new(stream, codec, Buffer::empty(V6_WIRE_CAP));
        match open_tunnel(&mut conn, destination, reuse, config, kdf).await {
            Ok(leftover) => {
                return Ok(Established {
                    tunnel: conn,
                    leftover,
                    reused: true,
                });
            }
            Err(error) if error.is_stale_pool_error() => {}
            Err(error) => return Err(error),
        }
    }
    let mut conn = dial(config, kdf).await?;
    let leftover = open_tunnel(&mut conn, destination, reuse, config, kdf).await?;
    Ok(Established {
        tunnel: conn,
        leftover,
        reused: false,
    })
}

/// Dial the server and set up the configured codec. The response encoder's
/// key derivation runs on the bounded KDF pool.
pub(crate) async fn dial(
    config: &ClientConfig,
    kdf: &KdfLimiter,
) -> Result<SnellConn, SessionError> {
    let stream = connect_tcp(config.server).await?;
    let psk = &config.psk;
    let codec = match config.version {
        ProtocolFlavor::V4 | ProtocolFlavor::V5 => Codec::V4 {
            encoder: kdf.derive(psk, V4Encoder::os).await?,
            decoder: V4Decoder::new(psk.clone()),
        },
        ProtocolFlavor::V6Shaped => Codec::V6Shaped {
            encoder: kdf.derive(psk, V6ShapedEncoder::os).await?,
            decoder: V6ShapedDecoder::new(psk.clone()),
        },
        ProtocolFlavor::V6Unshaped => Codec::V6Unshaped {
            encoder: kdf.derive(psk, V6UnshapedEncoder::os).await?,
            decoder: V6UnshapedDecoder::new(psk.clone()),
        },
    };
    Ok(SnellConn::new(stream, codec, Buffer::empty(V6_WIRE_CAP)))
}

/// Send CONNECT and wait for the server's Tunnel reply; returns any stream
/// bytes that arrived with it.
async fn open_tunnel(
    conn: &mut SnellConn,
    destination: &Address,
    reuse: bool,
    config: &ClientConfig,
    kdf: &KdfLimiter,
) -> Result<Vec<u8>, SessionError> {
    with_handshake_timeout(async {
        conn.write_connect(destination.as_view(), reuse).await?;
        conn.read_server_reply(kdf, &config.psk).await
    })
    .await
}

async fn write_socks5_fail(local: &mut TcpStream, error: impl Into<SessionError>) -> SessionError {
    let error = error.into();
    let _ = write_socks5_reply(local, socks5_reply_from_error(&error)).await;
    error
}
