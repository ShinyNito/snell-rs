//! UDP limits, metrics, and resolver shared by the client's SOCKS5 UDP
//! associations and the server's Snell UDP sessions.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::BufMut;
use snell_protocol::{UDP_ASSOCIATION_IDLE_SECS, UDP_DATAGRAM_MAX};
use tokio::net::UdpSocket;

use crate::dns::DnsResolver;

const UDP_ASSOCIATION_MAX: usize = 256;
const UDP_CONTROL_MAX: usize = 256;

#[derive(Clone, Copy, Debug)]
pub struct UdpLimits {
    /// Live Snell UDP sessions, on the server and on the client.
    pub max_associations: usize,
    /// Open SOCKS5 UDP ASSOCIATE control connections on the client.
    pub max_controls: usize,
    /// A session that relays nothing for this long is closed.
    pub idle: Duration,
}

impl Default for UdpLimits {
    fn default() -> Self {
        Self {
            max_associations: UDP_ASSOCIATION_MAX,
            max_controls: UDP_CONTROL_MAX,
            idle: Duration::from_secs(UDP_ASSOCIATION_IDLE_SECS),
        }
    }
}

/// Relaxed counters; `Debug` prints their current values.
#[derive(Debug, Default)]
pub struct UdpMetrics {
    pub frag_dropped: AtomicU64,
    /// Upstream replies with a domain source; Snell replies must carry an IP.
    pub domain_reply_dropped: AtomicU64,
    pub oversize: AtomicU64,
    pub map_full: AtomicU64,
    pub invalid: AtomicU64,
    pub idle_expired: AtomicU64,
    pub associations: AtomicU64,
}

impl UdpMetrics {
    /// Count one more live session if fewer than `max` are live; the slot
    /// counts it out when dropped. A refusal is counted in `map_full`.
    pub(crate) fn admit(&self, max: usize) -> Option<SessionSlot<'_>> {
        let max = max as u64;
        let admitted = self
            .associations
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |live| {
                (live < max).then_some(live + 1)
            });
        if admitted.is_err() {
            self.map_full.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(SessionSlot(self))
    }
}

/// One live session counted in [`UdpMetrics::associations`].
pub(crate) struct SessionSlot<'a>(&'a UdpMetrics);

impl Drop for SessionSlot<'_> {
    fn drop(&mut self) {
        self.0.associations.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug)]
pub struct UdpOptions {
    pub limits: UdpLimits,
    pub metrics: Arc<UdpMetrics>,
    pub dns: DnsResolver,
}

impl Default for UdpOptions {
    fn default() -> Self {
        let limits = UdpLimits::default();
        Self {
            dns: DnsResolver::new(limits.max_associations),
            metrics: Arc::new(UdpMetrics::default()),
            limits,
        }
    }
}

pub(crate) async fn recv_datagram(socket: &UdpSocket) -> std::io::Result<(Vec<u8>, SocketAddr)> {
    loop {
        socket.readable().await?;
        let mut buf = Vec::with_capacity(UDP_DATAGRAM_MAX);
        match socket.try_recv_buf_from(&mut (&mut buf).limit(UDP_DATAGRAM_MAX)) {
            Ok((_, addr)) => return Ok((buf, addr)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}
