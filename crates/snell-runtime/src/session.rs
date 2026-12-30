use std::future::{Future, poll_fn};
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::task::Poll;
use std::time::Duration;

use bytes::Buf;
use snell_protocol::{
    AddressRef, Buffer, COMMAND_UDP, ConnectRequest, DecodeStatus, DecodedRecord, Error,
    MAX_CONNECT_REQUEST_LEN, MAX_PACKET_SIZE_V6, ParseState, PlainStream, Psk,
    REUSE_IDLE_TIMEOUT_SECS, RecordDecoder, RecordEncoder, RecordKind, RecordSize,
    SERVER_EARLY_PAYLOAD_MAX, ServerReply, TCP_HANDSHAKE_TIMEOUT_SECS, V6_WIRE_CAP, aead_key,
    encode_connect_request, encode_reject, encode_tunnel_reply, encode_udp_request,
    encode_udp_response, encode_udp_setup, udp_request_len, udp_response_len,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::time::timeout;

use crate::client::Connection;
use crate::codec::{Codec, Decoder, Encoder, with_half};
use crate::error::SessionError;
use crate::kdf::KdfLimiter;
use crate::replay::ReplayCache;

pub(crate) const HANDSHAKE_PLAIN_MAX: usize = MAX_CONNECT_REQUEST_LEN + MAX_PACKET_SIZE_V6;

/// Bound `fut` by `secs`, reporting expiry as `expired`.
pub(crate) async fn with_timeout<T>(
    secs: u64,
    expired: SessionError,
    fut: impl Future<Output = Result<T, SessionError>>,
) -> Result<T, SessionError> {
    timeout(Duration::from_secs(secs), fut)
        .await
        .unwrap_or(Err(expired))
}

pub(crate) async fn with_handshake_timeout<T>(
    fut: impl Future<Output = Result<T, SessionError>>,
) -> Result<T, SessionError> {
    with_timeout(
        TCP_HANDSHAKE_TIMEOUT_SECS,
        SessionError::HandshakeTimeout,
        fut,
    )
    .await
}

pub(crate) struct SnellConn<S = TcpStream> {
    stream: S,
    codec: Codec,
    recv: Buffer,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SnellConn<S> {
    pub(crate) fn new(stream: S, codec: Codec, recv: Buffer) -> Self {
        Self {
            stream,
            codec,
            recv,
        }
    }

    fn has_pending_plaintext(&mut self) -> bool {
        with_half!(self.codec.split().0, |decoder| {
            decoder.has_unconsumed_plaintext()
        })
    }

    pub(crate) async fn write_connect(
        &mut self,
        destination: AddressRef<'_>,
        reuse: bool,
    ) -> Result<(), SessionError> {
        let mut buf = [0; MAX_CONNECT_REQUEST_LEN];
        let n = encode_connect_request(&mut buf, destination, reuse)?;
        self.write_plain(&buf[..n]).await
    }

    pub(crate) async fn write_tunnel_reply(&mut self) -> Result<(), SessionError> {
        let mut buf = [0; 1];
        let n = encode_tunnel_reply(&mut buf)?;
        self.write_plain(&buf[..n]).await
    }

    pub(crate) async fn write_reject(&mut self, message: &str) -> Result<(), SessionError> {
        let mut buf = [0; 3 + 255];
        let n = encode_reject(&mut buf, message)?;
        self.write_plain(&buf[..n]).await
    }

    pub(crate) async fn write_udp_setup(&mut self) -> Result<(), SessionError> {
        let mut buf = [0; 3];
        let n = encode_udp_setup(&mut buf)?;
        self.write_plain(&buf[..n]).await
    }

    async fn write_plain(&mut self, mut src: &[u8]) -> Result<(), SessionError> {
        let mut encode = Buffer::empty(V6_WIRE_CAP);
        while !src.is_empty() {
            let (n, split) = with_half!(self.codec.split().1, |encoder| {
                encode_record(
                    encoder,
                    &mut encode,
                    RecordSize::Stream(src.len()),
                    |slot| {
                        let n = src.len().min(slot.len());
                        if n == 0 {
                            return Err(Error::PayloadTooLarge);
                        }
                        slot[..n].copy_from_slice(&src[..n]);
                        Ok(n)
                    },
                )?
            });
            write_encoded(&mut self.stream, &encode, split).await?;
            encode.consume(encode.len())?;
            src = &src[n..];
        }
        Ok(())
    }

    pub(crate) async fn read_server_tunnel(
        &mut self,
        kdf: &KdfLimiter,
        psk: &Psk,
    ) -> Result<(), SessionError> {
        if !self.read_server_reply(kdf, psk).await?.is_empty() {
            return Err(Error::Malformed("udp tunnel leftover").into());
        }
        Ok(())
    }

    pub(crate) async fn read_server_reply(
        &mut self,
        kdf: &KdfLimiter,
        psk: &Psk,
    ) -> Result<Vec<u8>, SessionError> {
        let mut plain = PlainStream::new(HANDSHAKE_PLAIN_MAX);
        loop {
            let RecordEvent::Data(record) = self.decode_once(kdf, psk).await? else {
                return Err(SessionError::eof("zero chunk before tunnel"));
            };
            plain.push(self.plaintext(&record))?;
            self.consume(&record)?;
            match plain.server_reply()? {
                ParseState::Need(_) => {}
                ParseState::Done((ServerReply::Tunnel, n)) => {
                    return Ok(plain.filled()[n..].to_vec());
                }
                ParseState::Done((ServerReply::Error { code, .. }, _)) => {
                    return Err(SessionError::ServerReject { code });
                }
            }
        }
    }

    pub(crate) async fn read_server_connect(
        &mut self,
        kdf: &KdfLimiter,
        psk: &Psk,
    ) -> Result<ServerFirst, SessionError> {
        with_half!(self.codec.split().0, |decoder| {
            read_request(decoder, &mut self.recv, &mut self.stream, kdf, psk, None).await
        })
    }

    pub(crate) async fn decode_once(
        &mut self,
        kdf: &KdfLimiter,
        psk: &Psk,
    ) -> Result<RecordEvent, SessionError> {
        with_half!(self.codec.split().0, |decoder| {
            decode_once(decoder, &mut self.recv, &mut self.stream, kdf, psk).await
        })
    }

    pub(crate) fn plaintext(&self, record: &DecodedRecord) -> &[u8] {
        record.plaintext(self.recv.filled())
    }

    pub(crate) fn consume(&mut self, record: &DecodedRecord) -> Result<(), SessionError> {
        with_half!(self.codec.split().0, |decoder| {
            decoder.consume(&mut self.recv, record)?
        });
        Ok(())
    }
}

impl SnellConn {
    pub(crate) fn into_connection(mut self) -> Option<Connection> {
        if !self.recv.is_empty() || self.has_pending_plaintext() {
            return None;
        }
        Some(Connection {
            stream: self.stream,
            codec: self.codec,
        })
    }

    pub(crate) async fn wait_reuse_idle(&mut self) -> Result<bool, SessionError> {
        if self.has_pending_plaintext() {
            return Ok(false);
        }
        if !self.recv.is_empty() {
            return Ok(true);
        }
        drop(self.recv.take_empty_storage());
        let n = timeout(
            Duration::from_secs(REUSE_IDLE_TIMEOUT_SECS),
            read_ready(&self.stream, &mut self.recv, 1),
        )
        .await
        .map_err(|_| SessionError::ReuseIdleTimeout)??;
        Ok(n != 0)
    }

    pub(crate) fn split(&mut self) -> (SnellReader<'_>, SnellWriter<'_, WriteHalf<'_>>) {
        let (stream_r, stream_w) = self.stream.split();
        let (decoder, encoder) = self.codec.split();
        (
            SnellReader {
                stream: stream_r,
                decoder,
                recv: &mut self.recv,
            },
            SnellWriter {
                stream: stream_w,
                encoder,
            },
        )
    }

    pub(crate) async fn relay_with(
        &mut self,
        plain: &mut TcpStream,
        keep_snell_open: bool,
        early_eof: bool,
    ) -> Result<(), SessionError> {
        if early_eof {
            drop(self.recv.take_empty_storage());
        }
        let (reader, writer) = self.split();
        let (plain_r, plain_w) = plain.split();
        let send = writer.relay_from(plain_r, keep_snell_open);
        if early_eof {
            return send.await;
        }
        tokio::try_join!(send, reader.relay_to(plain_w))?;
        Ok(())
    }
}

pub(crate) struct SnellReader<'a> {
    stream: ReadHalf<'a>,
    decoder: Decoder<'a>,
    recv: &'a mut Buffer,
}

pub(crate) struct SnellWriter<'a, W> {
    stream: W,
    encoder: Encoder<'a>,
}

const _: () = assert!(V6_WIRE_CAP <= u32::MAX as usize);
const ENCODE_BATCH: usize = 32;
const DECODE_BATCH: usize = 16;

enum PlainRead {
    Full,
    WouldBlock,
    Eof,
}

enum WireRead {
    Flush,
    NeedMore(usize),
    ZeroChunk,
}

impl<W: AsyncWrite + Unpin> SnellWriter<'_, W> {
    pub(crate) async fn write_udp_request(
        &mut self,
        address: AddressRef<'_>,
        payload: &[u8],
    ) -> Result<(), SessionError> {
        let len = udp_request_len(address, payload.len())?;
        self.write_udp(len, |dst| encode_udp_request(dst, address, payload))
            .await
    }

    pub(crate) async fn write_udp_response(
        &mut self,
        source: SocketAddr,
        payload: &[u8],
    ) -> Result<(), SessionError> {
        let len = udp_response_len(source, payload.len());
        self.write_udp(len, |dst| encode_udp_response(dst, source, payload))
            .await
    }

    async fn write_udp(
        &mut self,
        len: usize,
        fill: impl FnOnce(&mut [u8]) -> snell_protocol::Result<usize>,
    ) -> Result<(), SessionError> {
        let mut encode = Buffer::empty(V6_WIRE_CAP);
        let (_, split) = with_half!(&mut self.encoder, |encoder| {
            encode_record(*encoder, &mut encode, RecordSize::Datagram(len), fill)?
        });
        Ok(write_encoded(&mut self.stream, &encode, split).await?)
    }

    async fn relay_from(
        mut self,
        reader: ReadHalf<'_>,
        keep_snell_open: bool,
    ) -> Result<(), SessionError> {
        let mut encode = Buffer::empty(V6_WIRE_CAP);
        loop {
            if encode.capacity() == 0 {
                reader.readable().await?;
                encode.grow(V6_WIRE_CAP)?;
            }
            let mut layout = WireLayout::default();
            let stop = with_half!(&mut self.encoder, |encoder| {
                Self::read_plain(*encoder, &reader, &mut encode, &mut layout)
            });
            write_chunks(&mut self.stream, layout.wire_buf(encode.filled())).await?;
            encode.consume(encode.len())?;
            match stop? {
                PlainRead::Full => continue,
                PlainRead::WouldBlock => drop(encode.take_empty_storage()),
                PlainRead::Eof => break,
            }
        }
        if !keep_snell_open {
            self.stream.shutdown().await?;
        }
        Ok(())
    }

    fn read_plain(
        encoder: &mut impl RecordEncoder,
        reader: &ReadHalf<'_>,
        encode: &mut Buffer,
        layout: &mut WireLayout,
    ) -> Result<PlainRead, SessionError> {
        for _ in 0..ENCODE_BATCH {
            let size = RecordSize::Stream(MAX_PACKET_SIZE_V6);
            let start = encode.len();
            let mut slot = match encoder.reserve(encode, &[], size) {
                Ok(slot) => slot,
                Err(Error::PayloadTooLarge) if start != 0 => return Ok(PlainRead::Full),
                Err(error) => return Err(error.into()),
            };
            let n = match reader.try_read_buf(&mut slot.writable()) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(PlainRead::WouldBlock);
                }
                other => other?,
            };
            let split = slot.seal(n)?;
            layout.push(encode.len() - start, split);
            if n == 0 {
                return Ok(PlainRead::Eof);
            }
        }
        Ok(PlainRead::Full)
    }
}

impl SnellReader<'_> {
    pub(crate) async fn decode_once(&mut self) -> Result<RecordEvent, SessionError> {
        loop {
            match with_half!(&mut self.decoder, |decoder| decoder.decode(self.recv)?) {
                DecodeStatus::NeedMore { minimum } => {
                    if read_ready(self.stream.as_ref(), self.recv, minimum).await? == 0 {
                        return Err(SessionError::eof("eof during udp session"));
                    }
                }
                DecodeStatus::Record(record) if record.kind == RecordKind::ZeroChunk => {
                    self.consume(&record)?;
                    return Ok(RecordEvent::Zero);
                }
                DecodeStatus::Record(record) => return Ok(RecordEvent::Data(record)),
            }
        }
    }

    pub(crate) fn plaintext(&self, record: &DecodedRecord) -> &[u8] {
        record.plaintext(self.recv.filled())
    }

    pub(crate) fn consume(&mut self, record: &DecodedRecord) -> Result<(), SessionError> {
        with_half!(&mut self.decoder, |decoder| decoder
            .consume(self.recv, record)?);
        Ok(())
    }

    async fn relay_to(mut self, mut writer: impl AsyncWrite + Unpin) -> Result<(), SessionError> {
        loop {
            let mut records = [const { None }; DECODE_BATCH];
            let mut plain_len = 0;
            let stop = with_half!(&mut self.decoder, |decoder| Self::decode_ready(
                *decoder,
                self.recv,
                &mut records,
                &mut plain_len
            ));
            // Deliver the authenticated prefix before propagating a later decode error.
            if records[0].is_some() {
                self.write_plain(&mut writer, &records, plain_len).await?;
            }
            let minimum = match stop? {
                WireRead::Flush => continue,
                WireRead::ZeroChunk => break,
                WireRead::NeedMore(minimum) => minimum,
            };
            if read_window(self.stream.as_ref(), self.recv, minimum, V6_WIRE_CAP).await? > 0 {
                continue;
            }
            if !self.recv.is_empty() {
                return Err(SessionError::eof("eof mid-record"));
            }
            break;
        }
        drop(self.recv.take_empty_storage());
        writer.shutdown().await?;
        Ok(())
    }

    fn decode_ready(
        decoder: &mut impl RecordDecoder,
        recv: &mut Buffer,
        records: &mut [Option<DecodedRecord>; DECODE_BATCH],
        plain_len: &mut usize,
    ) -> snell_protocol::Result<WireRead> {
        for (index, entry) in records.iter_mut().enumerate() {
            let record = match decoder.decode(recv)? {
                DecodeStatus::NeedMore { minimum } if index == 0 => {
                    return Ok(WireRead::NeedMore(minimum));
                }
                DecodeStatus::NeedMore { .. } => return Ok(WireRead::Flush),
                DecodeStatus::Record(record) => record,
            };
            let zero = record.kind == RecordKind::ZeroChunk;
            *plain_len += record.plaintext.len();
            *entry = Some(record);
            if zero {
                return Ok(WireRead::ZeroChunk);
            }
        }
        Ok(WireRead::Flush)
    }

    async fn write_plain(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        records: &[Option<DecodedRecord>; DECODE_BATCH],
        plain_len: usize,
    ) -> Result<(), SessionError> {
        let data = self.recv.filled();
        let chunks = records
            .iter()
            .map_while(Option::as_ref)
            .map(|r| r.plaintext(data));
        write_chunks(writer, slices_buf(chunks, plain_len)).await?;
        for record in records.iter().map_while(Option::as_ref) {
            self.consume(record)?;
        }
        Ok(())
    }
}

// Let the codec report the exact required capacity. This keeps protocol
// overhead calculations out of the runtime, including shaped padding.
fn encode_record<E: RecordEncoder>(
    encoder: &mut E,
    encode: &mut Buffer,
    size: RecordSize,
    fill: impl FnOnce(&mut [u8]) -> snell_protocol::Result<usize>,
) -> Result<(usize, usize), SessionError> {
    loop {
        let needed = match encoder.reserve(encode, &[], size) {
            Err(Error::BufferTooSmall { needed, .. }) => needed,
            Err(error) => return Err(error.into()),
            Ok(mut reservation) => {
                let n = fill(reservation.payload_mut())?;
                let split = reservation.seal(n)?;
                return Ok((n, split));
            }
        };
        encode.grow(needed)?;
    }
}

async fn write_encoded(
    writer: &mut (impl AsyncWrite + Unpin),
    encode: &Buffer,
    split: usize,
) -> io::Result<()> {
    let (head, tail) = encode.filled().split_at(split);
    write_chunks(writer, Buf::chain(tail, head)).await
}

async fn write_chunks(writer: &mut (impl AsyncWrite + Unpin), mut buf: impl Buf) -> io::Result<()> {
    let chunk = buf.chunk();
    if chunk.len() == buf.remaining() {
        return writer.write_all(chunk).await;
    }
    writer.write_all_buf(&mut buf).await
}

#[derive(Default)]
struct WireLayout {
    spans: [(u32, u32); ENCODE_BATCH],
    used: usize,
}

impl WireLayout {
    fn push(&mut self, len: usize, split: usize) {
        if split == 0
            && let Some((prev, 0)) = self.spans[..self.used].last_mut()
        {
            *prev += len as u32;
            return;
        }
        self.spans[self.used] = (len as u32, split as u32);
        self.used += 1;
    }

    fn wire_buf<'a>(&'a self, mut data: &'a [u8]) -> impl Buf + 'a {
        let chunks = self.spans[..self.used]
            .iter()
            .flat_map(move |&(len, split)| {
                let (record, rest) = data.split_at(len as usize);
                data = rest;
                let (head, tail) = record.split_at(split as usize);
                [tail, head]
            });
        slices_buf(chunks, data.len())
    }
}

struct SliceBuf<'a, I> {
    current: &'a [u8],
    rest: I,
    remaining: usize,
}

fn slices_buf<'a>(
    chunks: impl Iterator<Item = &'a [u8]> + Clone + 'a,
    remaining: usize,
) -> impl Buf + 'a {
    let mut rest = chunks.filter(|s| !s.is_empty());
    SliceBuf {
        current: rest.next().unwrap_or_default(),
        rest,
        remaining,
    }
}

impl<'a, I: Iterator<Item = &'a [u8]> + Clone> Buf for SliceBuf<'a, I> {
    fn remaining(&self) -> usize {
        self.remaining
    }

    fn chunk(&self) -> &[u8] {
        self.current
    }

    fn advance(&mut self, mut n: usize) {
        assert!(n <= self.remaining);
        self.remaining -= n;
        if self.remaining == 0 {
            self.current = &[];
            return;
        }
        while n > 0 {
            let take = n.min(self.current.len());
            self.current.advance(take);
            n -= take;
            if self.current.is_empty() {
                self.current = self.rest.next().expect("missing buffered bytes");
            }
        }
    }

    fn chunks_vectored<'b>(&'b self, dst: &mut [IoSlice<'b>]) -> usize {
        if self.current.is_empty() {
            return 0;
        }
        let chunks = std::iter::once(self.current).chain(self.rest.clone());
        let mut count = 0;
        for (slot, bytes) in dst.iter_mut().zip(chunks) {
            *slot = IoSlice::new(bytes);
            count += 1;
        }
        count
    }
}

const INITIAL_WINDOW: usize = 4096;

fn prepare_read(
    recv: &mut Buffer,
    minimum: usize,
    window: usize,
) -> Result<impl bytes::BufMut + '_, SessionError> {
    let needed = minimum.max(recv.len() + 1);
    let target = needed.max(window.min(recv.max()));
    if target > recv.capacity() {
        recv.grow(target.max(recv.capacity().saturating_mul(2).min(recv.max())))?;
    }
    Ok(recv.writable(needed - recv.len())?)
}

pub(crate) async fn read_ready(
    reader: &TcpStream,
    recv: &mut Buffer,
    minimum: usize,
) -> Result<usize, SessionError> {
    read_window(reader, recv, minimum, INITIAL_WINDOW).await
}

async fn read_window(
    reader: &TcpStream,
    recv: &mut Buffer,
    minimum: usize,
    window: usize,
) -> Result<usize, SessionError> {
    if recv.capacity() == 0 {
        reader.readable().await?;
    }
    loop {
        let result = reader.try_read_buf(&mut prepare_read(recv, minimum, window)?);
        match result {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                drop(recv.take_empty_storage());
                reader.readable().await?;
            }
            other => return Ok(other?),
        }
    }
}

async fn read_into_recv(
    reader: &mut (impl AsyncRead + Unpin),
    recv: &mut Buffer,
    minimum: usize,
) -> Result<usize, SessionError> {
    Ok(reader
        .read_buf(&mut prepare_read(recv, minimum, INITIAL_WINDOW)?)
        .await?)
}

/// An authenticated first request. `leftover` is early payload after CONNECT,
/// and `early_eof` records whether a `ZeroChunk` already terminated the
/// client's send side behind it.
pub(crate) enum ServerFirst {
    Connect {
        request: ConnectRequest,
        leftover: Vec<u8>,
        early_eof: bool,
    },
    Udp,
}

/// A complete first request in handshake plaintext. `Connect` carries the
/// length of the CONNECT header; any bytes after it are early payload.
pub(crate) enum FirstRequest {
    Connect(ConnectRequest, usize),
    Udp,
}

pub(crate) fn parse_first_request(
    plain: &PlainStream,
) -> Result<ParseState<FirstRequest>, SessionError> {
    match plain.connect() {
        Ok(ParseState::Need(n)) => Ok(ParseState::Need(n)),
        Ok(ParseState::Done((request, n))) => {
            Ok(ParseState::Done(FirstRequest::Connect(request, n)))
        }
        Err(Error::UnknownCommand(COMMAND_UDP)) => match plain.udp_setup()? {
            ParseState::Need(n) => Ok(ParseState::Need(n)),
            ParseState::Done(n) if plain.filled().len() == n => {
                Ok(ParseState::Done(FirstRequest::Udp))
            }
            ParseState::Done(_) => {
                Err(Error::Malformed("udp setup must occupy the whole record").into())
            }
        },
        Err(error) => Err(error.into()),
    }
}

pub(crate) async fn read_request<D: RecordDecoder, R: AsyncRead + Unpin>(
    decoder: &mut D,
    recv: &mut Buffer,
    reader: &mut R,
    kdf: &KdfLimiter,
    psk: &Psk,
    replay: Option<&ReplayCache>,
) -> Result<ServerFirst, SessionError> {
    let mut plain = PlainStream::new(HANDSHAKE_PLAIN_MAX);
    let mut replay_checked = replay.is_none();
    loop {
        match decode_once(decoder, recv, reader, kdf, psk).await? {
            RecordEvent::Zero => return Err(SessionError::eof("zero chunk before CONNECT")),
            RecordEvent::Data(record) => {
                if !replay_checked {
                    replay_checked = true;
                    if let (Some(cache), Some(id)) = (replay, decoder.replay_identity()) {
                        cache.insert(id)?;
                    }
                }
                plain.push(record.plaintext(recv.filled()))?;
                decoder.consume(recv, &record)?;
                match parse_first_request(&plain)? {
                    ParseState::Need(_) => {}
                    ParseState::Done(FirstRequest::Connect(request, n)) => {
                        let mut leftover = plain.filled()[n..].to_vec();
                        let early_eof =
                            drain_early_payload(decoder, recv, reader, kdf, psk, &mut leftover)
                                .await?;
                        return Ok(ServerFirst::Connect {
                            request,
                            leftover,
                            early_eof,
                        });
                    }
                    ParseState::Done(FirstRequest::Udp) => return Ok(ServerFirst::Udp),
                }
            }
        }
    }
}

/// One decoded record. `Data` borrows from the receive buffer: the caller
/// processes `record.plaintext(recv.filled())` and then calls
/// `decoder.consume(recv, &record)` exactly once before the next decode.
/// `Zero` is already consumed. No owned copy in steady state.
pub(crate) enum RecordEvent {
    Zero,
    Data(DecodedRecord),
}

async fn drain_early_payload<D: RecordDecoder, R: AsyncRead + Unpin>(
    decoder: &mut D,
    recv: &mut Buffer,
    reader: &mut R,
    kdf: &KdfLimiter,
    psk: &Psk,
    leftover: &mut Vec<u8>,
) -> Result<bool, SessionError> {
    if leftover.len() > SERVER_EARLY_PAYLOAD_MAX {
        return Err(SessionError::EarlyPayloadTooLarge);
    }
    loop {
        maybe_install_kdf(decoder, recv, kdf, psk).await?;
        match decoder.decode(recv) {
            Ok(DecodeStatus::NeedMore { minimum }) => {
                // Drain only currently ready input: never wait for more early
                // payload before opening the upstream connection.
                let read = read_into_recv(reader, recv, minimum);
                tokio::pin!(read);
                let read = poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await;
                match read {
                    Poll::Pending | Poll::Ready(Ok(0)) => return Ok(false),
                    Poll::Ready(Ok(_)) => continue,
                    Poll::Ready(Err(e)) => return Err(e),
                }
            }
            Ok(DecodeStatus::Record(record)) => {
                if record.kind == RecordKind::ZeroChunk {
                    decoder.consume(recv, &record)?;
                    return Ok(true);
                }
                let bytes = record.plaintext(recv.filled());
                if bytes.len() > SERVER_EARLY_PAYLOAD_MAX - leftover.len() {
                    return Err(SessionError::EarlyPayloadTooLarge);
                }
                leftover.extend_from_slice(bytes);
                decoder.consume(recv, &record)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

async fn decode_once<D: RecordDecoder, R: AsyncRead + Unpin>(
    decoder: &mut D,
    recv: &mut Buffer,
    reader: &mut R,
    kdf: &KdfLimiter,
    psk: &Psk,
) -> Result<RecordEvent, SessionError> {
    loop {
        maybe_install_kdf(decoder, recv, kdf, psk).await?;
        match decoder.decode(recv)? {
            DecodeStatus::NeedMore { minimum } => {
                fill_until(reader, recv, minimum).await?;
            }
            DecodeStatus::Record(record) => {
                if record.kind == RecordKind::ZeroChunk {
                    decoder.consume(recv, &record)?;
                    return Ok(RecordEvent::Zero);
                }
                return Ok(RecordEvent::Data(record));
            }
        }
    }
}

pub(crate) async fn maybe_install_kdf<D: RecordDecoder>(
    decoder: &mut D,
    recv: &Buffer,
    kdf: &KdfLimiter,
    psk: &Psk,
) -> Result<(), SessionError> {
    let need = decoder.kdf_need();
    if need == 0 || recv.len() < need {
        return Ok(());
    }
    let salt = decoder.kdf_salt(recv)?;
    let key = kdf.derive(psk, move |psk| aead_key(psk, &salt)).await?;
    decoder.install_aead(salt, key)?;
    Ok(())
}

async fn fill_until<R: AsyncRead + Unpin>(
    reader: &mut R,
    recv: &mut Buffer,
    minimum: usize,
) -> Result<(), SessionError> {
    while recv.len() < minimum {
        let n = read_into_recv(reader, recv, minimum).await?;
        if n == 0 {
            return Err(SessionError::eof("eof during handshake"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Buf, BufMut};
    use snell_protocol::{
        V4Decoder, V4Encoder, V6ShapedDecoder, V6ShapedEncoder, V6UnshapedDecoder,
        V6UnshapedEncoder,
    };
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    fn v4(psk: &Psk) -> Codec {
        Codec::V4 {
            encoder: V4Encoder::os(psk).unwrap(),
            decoder: V4Decoder::new(psk.clone()),
        }
    }

    #[tokio::test]
    async fn incremental_prefix_read_grows_past_handshake_window() {
        let mut recv = Buffer::empty(8192);
        recv.grow(4096).unwrap();
        recv.extend_from_slice(&[0x55; 4096]).unwrap();
        let mut input = &b"next"[..];
        assert_eq!(read_into_recv(&mut input, &mut recv, 1).await.unwrap(), 4);
        assert_eq!(&recv.filled()[4096..], b"next");
        assert!(recv.filled()[..4096].iter().all(|&b| b == 0x55));
    }

    #[tokio::test]
    async fn partial_record_survives_cancelled_read_and_resumes() {
        let psk = Psk::new(b"0123456789abcdef").unwrap();
        let (mut peer, socket) = pair().await;
        let mut conn = SnellConn::new(socket, v4(&psk), Buffer::empty(V6_WIRE_CAP));
        let mut encoder = V4Encoder::os(&psk).unwrap();
        let mut wire = Buffer::new(V6_WIRE_CAP);
        for byte in [1, 2, 3] {
            let mut r = encoder
                .reserve(&mut wire, &[], RecordSize::Stream(128))
                .unwrap();
            r.writable().put_slice(&[byte; 128]);
            r.seal(128).unwrap();
        }
        encoder
            .reserve(&mut wire, &[], RecordSize::Stream(0))
            .unwrap()
            .seal(0)
            .unwrap();
        let (mut reader, _) = conn.split();
        peer.write_all(&wire.filled()[..40]).await.unwrap();
        reader.stream.readable().await.unwrap();
        tokio::select! {
            biased;
            _ = reader.decode_once() => panic!("incomplete record"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(reader.recv.len(), 40);
        peer.write_all(&wire.filled()[40..]).await.unwrap();
        for byte in [1, 2, 3] {
            let RecordEvent::Data(record) = reader.decode_once().await.unwrap() else {
                panic!("early EOF")
            };
            assert_eq!(reader.plaintext(&record), &[byte; 128]);
            reader.consume(&record).unwrap();
        }
        assert!(matches!(
            reader.decode_once().await.unwrap(),
            RecordEvent::Zero
        ));
        assert!(reader.recv.is_empty());
    }

    #[tokio::test]
    async fn pending_udp_read_releases_empty_storage() {
        let psk = Psk::new(b"0123456789abcdef").unwrap();
        let (_peer, socket) = pair().await;
        let mut conn = SnellConn::new(socket, v4(&psk), Buffer::new(V6_WIRE_CAP));
        let (mut reader, _) = conn.split();
        tokio::select! {
            biased;
            _ = reader.decode_once() => panic!("unexpected data"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(reader.recv.capacity(), 0);
    }

    #[tokio::test]
    async fn reuse_idle_releases_empty_storage_and_preserves_next_request() {
        let psk = Psk::new(b"0123456789abcdef").unwrap();
        let (mut peer, socket) = pair().await;
        let mut conn = SnellConn::new(socket, v4(&psk), Buffer::new(V6_WIRE_CAP));
        tokio::select! {
            biased;
            _ = conn.wait_reuse_idle() => panic!("unexpected data"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(conn.recv.capacity(), 0);
        peer.write_all(b"next").await.unwrap();
        assert!(conn.wait_reuse_idle().await.unwrap());
        assert!(conn.wait_reuse_idle().await.unwrap());
        assert_eq!(conn.recv.filled(), b"next");
        assert!(conn.into_connection().is_none());
    }

    #[tokio::test]
    async fn relay_uses_full_window_only_while_reading_records() {
        let psk = Psk::new(b"0123456789abcdef").unwrap();
        let (mut peer, socket) = pair().await;
        let mut conn = SnellConn::new(socket, v4(&psk), Buffer::empty(V6_WIRE_CAP));
        peer.write_all(b"a").await.unwrap();
        assert!(conn.wait_reuse_idle().await.unwrap());
        assert!(conn.recv.capacity() < V6_WIRE_CAP);
        let (reader, _) = conn.split();
        let sink = tokio::io::sink();
        tokio::select! {
            biased;
            _ = reader.relay_to(sink) => panic!("incomplete record"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(conn.recv.filled(), b"a");
        assert!(conn.recv.capacity() >= V6_WIRE_CAP);
    }

    #[tokio::test]
    async fn relay_drains_complete_records_before_zero_or_decode_error() {
        let psk = Psk::new(b"0123456789abcdef").unwrap();
        for corrupt in [false, true] {
            let (_peer, mut socket) = pair().await;
            let mut encoder = V4Encoder::os(&psk).unwrap();
            let mut decoder = V4Decoder::new(psk.clone());
            let mut recv = Buffer::new(V6_WIRE_CAP);
            let mut expected = Vec::new();
            for byte in 0..35 {
                let mut slot = encoder
                    .reserve(&mut recv, &[], RecordSize::Stream(73))
                    .unwrap();
                slot.writable().put_slice(&[byte; 73]);
                slot.seal(73).unwrap();
                expected.extend_from_slice(&[byte; 73]);
            }
            encoder
                .reserve(&mut recv, &[], RecordSize::Stream(0))
                .unwrap()
                .seal(0)
                .unwrap();
            if corrupt {
                *recv.filled_mut().last_mut().unwrap() ^= 1;
            }
            recv.extend_from_slice(b"next").unwrap();
            let (writer, mut reader) = tokio::io::duplex(13);
            let snell = SnellReader {
                stream: socket.split().0,
                decoder: Decoder::V4(&mut decoder),
                recv: &mut recv,
            };
            let relay = snell.relay_to(writer);
            let mut actual = Vec::new();
            let (result, read) = tokio::join!(relay, reader.read_to_end(&mut actual));
            read.unwrap();
            assert_eq!(actual, expected);
            assert!(!decoder.has_unconsumed_plaintext());
            if corrupt {
                assert!(matches!(result, Err(SessionError::Aead)));
            } else {
                result.unwrap();
                assert_eq!(recv.filled(), b"next");
            }
        }
    }

    #[tokio::test]
    async fn relay_flushes_ready_data_before_next_read_and_keeps_reuse_open() {
        let psk = Psk::new(b"0123456789abcdef").unwrap();
        let (sender, receiver) = pair().await;
        let mut source = SnellConn::new(sender, v4(&psk), Buffer::empty(V6_WIRE_CAP));
        let mut sink = SnellConn::new(receiver, v4(&psk), Buffer::empty(V6_WIRE_CAP));
        let (mut peer, mut plain) = pair().await;
        let (_, writer) = source.split();
        let (mut reader, _) = sink.split();
        let echo = async {
            for payload in [b"a", b"b"] {
                peer.write_all(payload).await.unwrap();
                let RecordEvent::Data(record) = reader.decode_once().await.unwrap() else {
                    panic!("premature zero chunk")
                };
                assert_eq!(reader.plaintext(&record), payload);
                reader.consume(&record).unwrap();
            }
            peer.shutdown().await.unwrap();
            assert!(matches!(
                reader.decode_once().await.unwrap(),
                RecordEvent::Zero
            ));
        };
        timeout(Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(writer.relay_from(plain.split().0, true), echo);
            result.unwrap();
        })
        .await
        .unwrap();
        source.write_tunnel_reply().await.unwrap();
        let RecordEvent::Data(record) = timeout(Duration::from_secs(5), reader.decode_once())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("missing next reply")
        };
        reader.consume(&record).unwrap();
    }

    #[test]
    fn mixed_records_preserve_wire_order() {
        let data = b"abcdefghijklmn";
        let mut layout = WireLayout::default();
        for (len, split) in [(1, 0), (1, 0), (4, 1), (2, 0), (4, 2), (2, 0)] {
            layout.push(len, split);
        }
        let expected = b"abdefcghklijmn";
        assert_eq!(layout.wire_buf(data).chunk(), b"ab");
        for offset in 0..=data.len() {
            let mut buf = layout.wire_buf(data);
            buf.advance(offset);
            assert_eq!(buf.remaining(), data.len() - offset);
            let mut parts = [IoSlice::new(&[]); ENCODE_BATCH * 2];
            let n = buf.chunks_vectored(&mut parts);
            let vectored = parts[..n].iter().flat_map(|part| part.iter().copied());
            assert!(vectored.eq(expected[offset..].iter().copied()));
            let mut out = [0; 14];
            buf.copy_to_slice(&mut out[offset..]);
            assert_eq!(&out[offset..], &expected[offset..]);
        }
    }

    #[test]
    fn slices_buf_leaves_later_chunks_unread_until_needed() {
        let visited = std::cell::Cell::new(0);
        let chunks = b"abcdef"
            .chunks(2)
            .inspect(|_| visited.set(visited.get() + 1));
        let mut buf = slices_buf(chunks, 6);
        assert_eq!(buf.remaining(), 6);
        assert_eq!(visited.get(), 1);
        buf.advance(2);
        assert_eq!(buf.chunk(), b"cd");
        assert_eq!(visited.get(), 2);
    }

    #[test]
    fn full_shaped_batch_and_unsplit_suffix() {
        let data = std::array::from_fn::<_, { ENCODE_BATCH * 2 }, _>(|i| i as u8);
        let mut layout = WireLayout::default();
        for _ in 0..ENCODE_BATCH {
            layout.push(2, 1);
        }
        let mut buf = layout.wire_buf(&data);
        let mut parts = [IoSlice::new(&[]); ENCODE_BATCH * 2];
        assert_eq!(buf.chunks_vectored(&mut parts), data.len());
        for (i, part) in parts.iter().enumerate() {
            assert_eq!(&**part, &[data[i ^ 1]]);
        }
        let mut sent = [0; ENCODE_BATCH * 2];
        buf.copy_to_slice(&mut sent);
        assert!(!buf.has_remaining());
        assert_eq!(
            sent.as_slice(),
            data.as_chunks::<2>()
                .0
                .iter()
                .flat_map(|p| [p[1], p[0]])
                .collect::<Vec<_>>()
        );
        let mut plain = WireLayout::default();
        for _ in 0..ENCODE_BATCH {
            plain.push(2, 0);
        }
        let mut buf = plain.wire_buf(&data);
        assert_eq!(buf.chunk(), &data);
        buf.advance(data.len());
        assert_eq!(buf.chunks_vectored(&mut []), 0);
        assert!(!WireLayout::default().wire_buf(&[]).has_remaining());
    }

    #[test]
    fn batch_cursor_preserves_wire_order_at_every_offset() {
        let data = b"abcdefghijk";
        let mut layout = WireLayout::default();
        layout.push(5, 3);
        layout.push(5, 2);
        layout.push(1, 0);
        let expected = b"deabchijfgk";
        for offset in 0..=expected.len() {
            let mut buf = layout.wire_buf(data);
            buf.advance(offset);
            assert_eq!(buf.remaining(), expected.len() - offset);
            assert_eq!(buf.chunks_vectored(&mut []), 0);
            let mut out = Vec::new();
            while buf.has_remaining() {
                let mut parts = [IoSlice::new(&[]); 2];
                let n = buf.chunks_vectored(&mut parts);
                assert_ne!(n, 0);
                assert_eq!(&*parts[0], buf.chunk());
                out.push(parts[0][0]);
                buf.advance(1);
            }
            assert_eq!(out, expected[offset..]);
            assert!(buf.chunk().is_empty());
        }
    }

    #[tokio::test]
    async fn write_chunks_handles_empty_and_single_slices_under_backpressure() {
        let (mut tx, mut rx) = tokio::io::duplex(2);
        write_chunks(&mut tx, &[][..]).await.unwrap();
        let buf = slices_buf([&b""[..], b"abcdef", b""].into_iter(), 6);
        let mut out = [0; 6];
        let (written, read) = tokio::join!(write_chunks(&mut tx, buf), rx.read_exact(&mut out));
        written.unwrap();
        read.unwrap();
        assert_eq!(&out, b"abcdef");
    }

    #[tokio::test]
    async fn write_chunks_resumes_in_the_middle_of_a_split() {
        let mut layout = WireLayout::default();
        layout.push(5, 3);
        layout.push(5, 2);
        layout.push(1, 0);
        let buf = layout.wire_buf(b"abcdefghijk");
        let (mut tx, mut rx) = tokio::io::duplex(2);
        let mut out = [0; 11];
        let (written, read) = tokio::join!(write_chunks(&mut tx, buf), rx.read_exact(&mut out));
        written.unwrap();
        read.unwrap();
        assert_eq!(&out, b"deabchijfgk");
    }

    #[tokio::test]
    async fn shaped_records_survive_partial_vectored_writes_and_half_close() {
        let psk = Psk::new(b"0123456789abcdef").unwrap();
        for size in [0, 73, 73 * 16, 73 * 32, 20_000] {
            let payload: Vec<_> = (0..size).map(|i| i as u8).collect();
            let (mut peer, mut plain) = pair().await;
            let (reader, _) = plain.split();
            let (stream, mut wire) = tokio::io::duplex(37);
            let mut encoder = V6ShapedEncoder::os(&psk).unwrap();
            let writer = SnellWriter {
                stream,
                encoder: Encoder::Shaped(&mut encoder),
            };
            let send = async {
                for chunk in payload.chunks(73) {
                    peer.write_all(chunk).await.unwrap();
                }
                peer.shutdown().await.unwrap();
            };
            let mut output = Vec::new();
            let (_, result, count) = tokio::join!(
                send,
                writer.relay_from(reader, false),
                wire.read_to_end(&mut output)
            );
            result.unwrap();
            count.unwrap();
            let mut decoder = V6ShapedDecoder::new(psk.clone());
            let mut recv = Buffer::new(output.len());
            recv.extend_from_slice(&output).unwrap();
            let mut actual = Vec::new();
            loop {
                let DecodeStatus::Record(record) = decoder.decode(&mut recv).unwrap() else {
                    panic!("truncated record")
                };
                actual.extend_from_slice(record.plaintext(recv.filled()));
                decoder.consume(&mut recv, &record).unwrap();
                if record.kind == RecordKind::ZeroChunk {
                    break;
                }
            }
            assert_eq!(actual, payload);
            assert!(recv.is_empty());
        }
    }

    #[tokio::test]
    async fn v6_udp_frame_boundaries() {
        let psk = Psk::new(b"0123456789abcdef").unwrap();
        for shaped in [true, false] {
            let make = || {
                if shaped {
                    Codec::V6Shaped {
                        encoder: V6ShapedEncoder::os(&psk).unwrap(),
                        decoder: V6ShapedDecoder::new(psk.clone()),
                    }
                } else {
                    Codec::V6Unshaped {
                        encoder: V6UnshapedEncoder::os(&psk).unwrap(),
                        decoder: V6UnshapedDecoder::new(psk.clone()),
                    }
                }
            };
            let (a, b) = pair().await;
            let mut source = SnellConn::new(a, make(), Buffer::empty(V6_WIRE_CAP));
            let mut sink = SnellConn::new(b, make(), Buffer::empty(V6_WIRE_CAP));
            let (_, mut writer) = source.split();
            let (mut reader, _) = sink.split();
            for addr in [
                AddressRef::Ip("127.0.0.1:53".parse().unwrap()),
                AddressRef::Ip("[::1]:53".parse().unwrap()),
                AddressRef::Domain {
                    host: "example.com",
                    port: 53,
                },
            ] {
                for response in [false, true] {
                    let header = match (response, addr) {
                        (true, AddressRef::Ip(ip)) => udp_response_len(ip, 0),
                        (true, _) => continue,
                        (false, _) => udp_request_len(addr, 0).unwrap(),
                    };
                    for len in [
                        20_000,
                        MAX_PACKET_SIZE_V6 - header,
                        MAX_PACKET_SIZE_V6 - header + 1,
                        1,
                    ] {
                        let payload = vec![0x5a; len];
                        let send = async {
                            match (response, addr) {
                                (true, AddressRef::Ip(ip)) => {
                                    writer.write_udp_response(ip, &payload).await
                                }
                                _ => writer.write_udp_request(addr, &payload).await,
                            }
                        };
                        if len + header > MAX_PACKET_SIZE_V6 {
                            assert!(matches!(
                                send.await,
                                Err(SessionError::Protocol(Error::PayloadTooLarge))
                            ));
                            continue;
                        }
                        let (sent, received) = tokio::join!(send, reader.decode_once());
                        sent.unwrap();
                        let RecordEvent::Data(record) = received.unwrap() else {
                            panic!("expected datagram")
                        };
                        let plain = reader.plaintext(&record);
                        let packet = if response {
                            snell_protocol::decode_udp_response(plain)
                        } else {
                            snell_protocol::decode_udp_request(plain)
                        }
                        .unwrap();
                        assert_eq!(packet.address, addr);
                        assert_eq!(packet.payload, payload);
                        reader.consume(&record).unwrap();
                    }
                }
            }
        }
    }
}
