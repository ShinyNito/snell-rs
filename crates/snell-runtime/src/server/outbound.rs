use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use snell_protocol::socks5::{self, Command, METHOD_NO_AUTH, Reply};
use snell_protocol::{
    Address, AddressRef, Error, MAX_UDP_PACKET_ADDR_LEN, ParseState, TCP_CONNECT_TIMEOUT_SECS,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::connect_tcp;
use crate::dns::DnsResolver;
use crate::error::SessionError;
use crate::platform::{prepare_session_stream, send_udp_parts};
use crate::udp::{UdpMetrics, recv_datagram};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outbound {
    Direct,
    Socks5 { server: SocketAddr },
}

impl Outbound {
    pub async fn connect(self, destination: &Address) -> Result<TcpStream, SessionError> {
        match self {
            Self::Direct => connect_direct(destination).await,
            Self::Socks5 { server } => connect_socks5(server, destination).await,
        }
    }
}

pub(crate) struct UdpRecv {
    /// Snell replies carry only IP sources, so this is never a domain.
    pub addr: SocketAddr,
    buffer: Vec<u8>,
    header_len: usize,
}

impl UdpRecv {
    pub(crate) fn payload(&self) -> &[u8] {
        &self.buffer[self.header_len..]
    }
}

pub(crate) enum UdpFlow {
    Direct {
        ipv4: UdpSocket,
        ipv6: Option<UdpSocket>,
    },
    Socks5 {
        socket: UdpSocket,
        relay: SocketAddr,
        /// Keeps the SOCKS5 association alive.
        _control: TcpStream,
        /// The domain-source warning fires once per association.
        domain_source_warned: bool,
    },
}

impl UdpFlow {
    pub(crate) async fn open(outbound: Outbound, dns: &DnsResolver) -> Result<Self, SessionError> {
        let server = match outbound {
            Outbound::Direct => {
                return Ok(Self::Direct {
                    ipv4: UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?,
                    ipv6: None,
                });
            }
            Outbound::Socks5 { server } => server,
        };
        let mut control = connect_tcp(server).await?;
        let bind = socks5_udp_associate(&mut control, dns).await?;
        let relay = rewrite_unspecified(bind, server);
        let local = if relay.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(local).await?;
        Ok(Self::Socks5 {
            socket,
            relay,
            _control: control,
            domain_source_warned: false,
        })
    }

    pub(crate) async fn send(
        &mut self,
        dest: AddressRef<'_>,
        payload: &[u8],
        dns: &DnsResolver,
    ) -> Result<(), SessionError> {
        match self {
            Self::Direct { ipv4, ipv6 } => {
                let addr = match dest {
                    AddressRef::Ip(addr) => addr,
                    AddressRef::Domain { host, port } => dns.resolve(host, port).await?,
                };
                let socket = if addr.is_ipv4() {
                    ipv4
                } else {
                    match ipv6 {
                        Some(socket) => socket,
                        // IPv4-only associations need neither IPv6 support nor a second socket.
                        None => ipv6.insert(
                            UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).await?,
                        ),
                    }
                };
                socket.send_to(payload, addr).await?;
            }
            Self::Socks5 { socket, relay, .. } => {
                // Header and borrowed payload leave as one vectored datagram;
                // the kernel rejects one that exceeds the UDP limit.
                let mut hdr = [0u8; 3 + MAX_UDP_PACKET_ADDR_LEN];
                let hdr_len = socks5::encode_udp_header(&mut hdr, 0, dest)?;
                send_udp_parts(socket, *relay, &hdr[..hdr_len], payload).await?;
            }
        }
        Ok(())
    }

    /// Receive the next datagram, skipping (and counting) relay datagrams
    /// that are malformed, fragmented, or carry a domain source.
    pub(crate) async fn recv(&mut self, metrics: &UdpMetrics) -> Result<UdpRecv, SessionError> {
        let (socket, relay, domain_source_warned) = match self {
            Self::Direct { ipv4, ipv6 } => {
                let (buffer, addr) = match ipv6 {
                    Some(ipv6) => tokio::select! {
                        packet = recv_datagram(ipv4) => packet,
                        packet = recv_datagram(ipv6) => packet,
                    },
                    None => recv_datagram(ipv4).await,
                }?;
                return Ok(UdpRecv {
                    addr,
                    buffer,
                    header_len: 0,
                });
            }
            Self::Socks5 {
                socket,
                relay,
                domain_source_warned,
                ..
            } => (socket, *relay, domain_source_warned),
        };
        loop {
            let (buffer, from) = recv_datagram(socket).await?;
            if from.ip().to_canonical() != relay.ip().to_canonical() || from.port() != relay.port()
            {
                metrics.invalid.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Ok(packet) = socks5::parse_udp_packet(&buffer) else {
                metrics.invalid.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if packet.frag != 0 {
                metrics.frag_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let header_len = packet.header_len;
            let source = match packet.destination {
                AddressRef::Ip(addr) => addr,
                // An upstream that maps reply sources back to domains (sing-box
                // by default) leaves no real IP to recover, and Snell clients
                // such as Surge drop domain-typed replies. Drop it here rather
                // than invent an address.
                AddressRef::Domain { .. } => {
                    metrics.domain_reply_dropped.fetch_add(1, Ordering::Relaxed);
                    if !*domain_source_warned {
                        *domain_source_warned = true;
                        tracing::warn!(
                            source = %packet.destination,
                            "dropping udp reply with a domain source address; Snell clients \
                             such as Surge only accept IP sources. Disable domain unmapping \
                             on the upstream SOCKS5 inbound \
                             (sing-box: udp_disable_domain_unmapping: true)"
                        );
                    }
                    continue;
                }
            };
            return Ok(UdpRecv {
                addr: source,
                buffer,
                header_len,
            });
        }
    }
}

fn rewrite_unspecified(bind: SocketAddr, server: SocketAddr) -> SocketAddr {
    if bind.ip().is_unspecified() {
        SocketAddr::new(server.ip(), bind.port())
    } else {
        bind
    }
}

/// Greeting, no-auth method selection, one request, and a succeeded reply.
/// Returns the reply's bind address.
async fn socks5_request(
    stream: &mut TcpStream,
    command: Command,
    destination: AddressRef<'_>,
) -> Result<Address, SessionError> {
    let mut buf = [0u8; socks5::MAX_REQUEST_LEN];
    let n = socks5::encode_greeting(&mut buf, &[METHOD_NO_AUTH])?;
    stream.write_all(&buf[..n]).await?;
    stream.read_exact(&mut buf[..2]).await?;
    match socks5::method_selection_need(&buf[..2])? {
        ParseState::Done(METHOD_NO_AUTH) => {}
        ParseState::Done(_) => return Err(SessionError::NoAcceptableMethod),
        ParseState::Need(_) => return Err(SessionError::eof("socks5 method selection")),
    }

    let n = socks5::encode_request(&mut buf, command, destination)?;
    stream.write_all(&buf[..n]).await?;

    let mut filled = 0;
    loop {
        match socks5::reply_need(&buf[..filled])? {
            ParseState::Need(total) => {
                let missing = buf
                    .get_mut(filled..total)
                    .ok_or(Error::Malformed("oversized socks5 reply"))?;
                stream.read_exact(missing).await?;
                filled = total;
            }
            ParseState::Done(reply) if reply.reply == Reply::Succeeded => {
                return Ok(reply.bind.into_owned());
            }
            ParseState::Done(reply) => {
                let action = match command {
                    Command::UdpAssociate => "udp associate",
                    _ => "connect",
                };
                return Err(SessionError::Io(std::io::Error::other(format!(
                    "socks5 outbound {action} failed: {:?}",
                    reply.reply
                ))));
            }
        }
    }
}

async fn socks5_udp_associate(
    stream: &mut TcpStream,
    dns: &DnsResolver,
) -> Result<SocketAddr, SessionError> {
    let unspecified = AddressRef::Ip(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    match socks5_request(stream, Command::UdpAssociate, unspecified).await? {
        Address::Ip(addr) => Ok(addr),
        Address::Domain { host, port } => dns.resolve(&host, port).await,
    }
}

async fn connect_direct(destination: &Address) -> Result<TcpStream, SessionError> {
    match destination {
        Address::Ip(addr) => connect_tcp(*addr).await,
        Address::Domain { host, port } => {
            let connect = TcpStream::connect((host.as_str(), *port));
            let stream = timeout(Duration::from_secs(TCP_CONNECT_TIMEOUT_SECS), connect)
                .await
                .map_err(|_| SessionError::ConnectTimeout)??;
            prepare_session_stream(&stream)?;
            Ok(stream)
        }
    }
}

async fn connect_socks5(
    server: SocketAddr,
    destination: &Address,
) -> Result<TcpStream, SessionError> {
    let mut stream = connect_tcp(server).await?;
    socks5_request(&mut stream, Command::Connect, destination.as_view()).await?;
    Ok(stream)
}
