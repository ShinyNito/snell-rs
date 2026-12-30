//! Server side of Snell UDP: one association per Snell connection, relayed
//! through the configured outbound.

use std::sync::atomic::Ordering;

use snell_protocol::{Error, decode_udp_request};
use tokio::time::Instant;

use super::outbound::UdpFlow;
use crate::ServerConfig;
use crate::error::SessionError;
use crate::session::{RecordEvent, SnellConn, with_handshake_timeout};

/// Relay one Snell UDP association through the server's outbound.
pub(crate) async fn run_server_udp(
    snell: &mut SnellConn,
    config: &ServerConfig,
) -> Result<(), SessionError> {
    let udp = &config.udp;
    let Some(_slot) = udp.metrics.admit(udp.limits.max_associations) else {
        let _ = snell.write_reject("udp association limit").await;
        return Err(SessionError::UdpLimit);
    };

    let mut flow = match with_handshake_timeout(async {
        let flow = UdpFlow::open(config.outbound, &udp.dns).await?;
        snell.write_tunnel_reply().await?;
        Ok(flow)
    })
    .await
    {
        Ok(flow) => flow,
        Err(error) => {
            let _ = snell.write_reject(&error.to_string()).await;
            return Err(error);
        }
    };
    // `peer` comes from the enclosing `session` span.
    tracing::info!(outbound = ?config.outbound, "udp association established");

    let (mut snell_r, mut snell_w) = snell.split();
    let sleep = tokio::time::sleep(udp.limits.idle);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            _ = &mut sleep => {
                udp.metrics.idle_expired.fetch_add(1, Ordering::Relaxed);
                tracing::debug!("udp association expired after idle timeout");
                return Ok(());
            }
            record = snell_r.decode_once() => {
                sleep.as_mut().reset(Instant::now() + udp.limits.idle);
                let RecordEvent::Data(record) = record? else {
                    return Ok(());
                };
                let sent = match decode_udp_request(snell_r.plaintext(&record)) {
                    Ok(packet) => {
                        let dest = packet.address;
                        tracing::trace!(%dest, len = packet.payload.len(), "udp send");
                        flow.send(dest, packet.payload, &udp.dns)
                            .await
                            .inspect_err(|error| tracing::debug!(%dest, %error, "udp send failed"))
                    }
                    Err(error) => {
                        tracing::debug!(%error, "malformed udp request");
                        Err(error.into())
                    }
                };
                if sent.is_err() {
                    udp.metrics.invalid.fetch_add(1, Ordering::Relaxed);
                }
                snell_r.consume(&record)?;
            }
            reply = flow.recv(&udp.metrics) => {
                sleep.as_mut().reset(Instant::now() + udp.limits.idle);
                let reply = reply?;
                match snell_w.write_udp_response(reply.addr, reply.payload())
                    .await
                {
                    Err(SessionError::Protocol(Error::PayloadTooLarge)) => {
                        udp.metrics.oversize.fetch_add(1, Ordering::Relaxed);
                    }
                    result => result?,
                }
            }
        }
    }
}
