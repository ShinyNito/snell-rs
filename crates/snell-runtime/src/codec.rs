use snell_protocol::{
    V4Decoder, V4Encoder, V6ShapedDecoder, V6ShapedEncoder, V6UnshapedDecoder, V6UnshapedEncoder,
};

/// One session's record codec pair, chosen per connection.
pub(crate) enum Codec {
    V4 {
        encoder: V4Encoder,
        decoder: V4Decoder,
    },
    V6Shaped {
        encoder: V6ShapedEncoder,
        decoder: V6ShapedDecoder,
    },
    V6Unshaped {
        encoder: V6UnshapedEncoder,
        decoder: V6UnshapedDecoder,
    },
}

pub(crate) enum Half<A, B, C> {
    V4(A),
    Shaped(B),
    Unshaped(C),
}

pub(crate) type Encoder<'a> =
    Half<&'a mut V4Encoder, &'a mut V6ShapedEncoder, &'a mut V6UnshapedEncoder>;
pub(crate) type Decoder<'a> =
    Half<&'a mut V4Decoder, &'a mut V6ShapedDecoder, &'a mut V6UnshapedDecoder>;

impl Codec {
    pub(crate) fn split(&mut self) -> (Decoder<'_>, Encoder<'_>) {
        match self {
            Self::V4 { encoder, decoder } => (Half::V4(decoder), Half::V4(encoder)),
            Self::V6Shaped { encoder, decoder } => (Half::Shaped(decoder), Half::Shaped(encoder)),
            Self::V6Unshaped { encoder, decoder } => {
                (Half::Unshaped(decoder), Half::Unshaped(encoder))
            }
        }
    }
}

macro_rules! with_half {
    ($half:expr, |$name:ident| $body:expr) => {
        match $half {
            $crate::codec::Half::V4($name) => $body,
            $crate::codec::Half::Shaped($name) => $body,
            $crate::codec::Half::Unshaped($name) => $body,
        }
    };
}
pub(crate) use with_half;
