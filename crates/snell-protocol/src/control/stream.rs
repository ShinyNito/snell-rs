use crate::control::{
    ConnectRequest, ServerReply, decode_connect_request_prefix, decode_server_reply,
    decode_udp_setup_prefix,
};
use crate::{Buffer, Error, ParseState, Result};

/// Handshake-only assembler: concatenates record plaintext across records.
///
/// Bulk TCP after Tunnel/CONNECT must not go through this type.
pub struct PlainStream {
    buf: Buffer,
}

impl PlainStream {
    pub fn new(max: usize) -> Self {
        Self {
            buf: Buffer::empty(max),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        self.buf.grow(self.buf.len().saturating_add(bytes.len()))?;
        self.buf.extend_from_slice(bytes)
    }

    pub fn filled(&self) -> &[u8] {
        self.buf.filled()
    }

    pub fn consume(&mut self, n: usize) -> Result<()> {
        self.buf.consume(n)
    }

    pub fn connect(&self) -> Result<ParseState<(ConnectRequest, usize)>> {
        self.need_more_on_truncated(decode_connect_request_prefix(self.buf.filled()))
    }

    pub fn udp_setup(&self) -> Result<ParseState<usize>> {
        self.need_more_on_truncated(decode_udp_setup_prefix(self.buf.filled()))
    }

    pub fn server_reply(&self) -> Result<ParseState<(ServerReply<'_>, usize)>> {
        decode_server_reply(self.buf.filled())
    }

    /// Control prefixes are variable length: a truncated parse needs one more byte.
    fn need_more_on_truncated<T>(&self, parsed: Result<T>) -> Result<ParseState<T>> {
        match parsed {
            Err(Error::Truncated) => Ok(ParseState::Need(self.buf.len().saturating_add(1))),
            other => other.map(ParseState::Done),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_spans_pushes() {
        let mut stream = PlainStream::new(64);
        stream.push(b"\x01\x01\x00").unwrap();
        assert!(matches!(stream.connect().unwrap(), ParseState::Need(_)));
        stream.push(b"\x0bexample.com\x01\xbbhello").unwrap();
        match stream.connect().unwrap() {
            ParseState::Done((request, n)) => {
                assert!(!request.reuse);
                assert_eq!(&stream.filled()[n..], b"hello");
            }
            other => panic!("{other:?}"),
        }
    }
}
