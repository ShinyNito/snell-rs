//! Property-based regression tests for every fixed protocol bug and
//! discovered invariant counterexample.

use bytes::BufMut;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use proptest::prelude::*;
use snell_protocol::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, AddressRef, Buffer, Clock, DecodeStatus, Error, FixedClock,
    MAX_PACKET_SIZE, MAX_PACKET_SIZE_V6, ParseState, Psk, RecordDecoder, RecordEncoder, RecordSize,
    RepeatEntropy, SALT_LEN, V4Decoder, V4Encoder, V6_WIRE_CAP, V6ShapedDecoder, V6ShapedEncoder,
    V6UnshapedDecoder, V6UnshapedEncoder, connect_request_len, decode_connect_request_prefix,
    decode_server_reply, decode_udp_request, decode_udp_response, encode_connect_request,
    encode_udp_request, encode_udp_response, socks5, udp_request_len, udp_response_len,
};
use snell_testkit::seal_records;

const TEST_PSK: &[u8] = b"0123456789abcdef";

#[derive(Clone)]
struct StepClock(Arc<AtomicU64>);

impl StepClock {
    fn new(secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(secs)))
    }

    fn advance(&self, delta: u64) {
        self.0.fetch_add(delta, Ordering::Relaxed);
    }
}

impl Clock for StepClock {
    fn monotonic_secs(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn arb_socket_addr() -> impl Strategy<Value = SocketAddr> {
    prop_oneof![
        (any::<[u8; 4]>(), any::<u16>())
            .prop_map(|(ip, port)| SocketAddr::from((Ipv4Addr::from(ip), port))),
        (any::<[u8; 16]>(), any::<u16>())
            .prop_map(|(ip, port)| SocketAddr::from((Ipv6Addr::from(ip), port))),
    ]
}

fn arb_valid_domain() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select((b'a'..=b'z').collect::<Vec<_>>()),
        1..=63,
    )
    .prop_map(|bytes| String::from_utf8(bytes).unwrap())
}

fn round_trip_single<E: RecordEncoder, D: RecordDecoder>(
    encoder: &mut E,
    decoder: &mut D,
    size: RecordSize,
    payload: &[u8],
) -> Vec<u8> {
    let mut enc_buf = Buffer::new(V6_WIRE_CAP);
    let mut rec = encoder.reserve(&mut enc_buf, &[], size).unwrap();
    rec.payload_mut()[..payload.len()].copy_from_slice(payload);
    let split = rec.seal(payload.len()).unwrap();
    let mut wire = Vec::with_capacity(enc_buf.len());
    let filled = enc_buf.filled();
    wire.extend_from_slice(&filled[split..]);
    wire.extend_from_slice(&filled[..split]);

    let mut dec_buf = Buffer::new(V6_WIRE_CAP);
    dec_buf.extend_from_slice(&wire).unwrap();
    match decoder.decode(&mut dec_buf).unwrap() {
        DecodeStatus::Record(decoded) => {
            let out = decoded.plaintext(dec_buf.filled()).to_vec();
            decoder.consume(&mut dec_buf, &decoded).unwrap();
            assert!(dec_buf.is_empty());
            out
        }
        DecodeStatus::NeedMore { .. } => panic!("complete record requested more bytes"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Bug #1 (`a7aecfb`): UDP responses encode only IPv4/IPv6 sources, match
    /// `udp_response_len`, and round-trip losslessly.
    #[test]
    fn udp_response_ip_round_trip(
        source in arb_socket_addr(),
        payload in prop::collection::vec(any::<u8>(), 0..=1500),
    ) {
        let expected_len = udp_response_len(source, payload.len());
        let mut wire = vec![0u8; expected_len];
        let written = encode_udp_response(&mut wire, source, &payload).unwrap();
        prop_assert_eq!(written, expected_len);
        let expected_atyp = if source.is_ipv4() { ATYP_IPV4 } else { ATYP_IPV6 };
        prop_assert_eq!(wire[0], expected_atyp);

        let decoded = decode_udp_response(&wire[..written]).unwrap();
        prop_assert_eq!(decoded.address, AddressRef::Ip(source));
        prop_assert_eq!(decoded.payload, payload.as_slice());
    }

    /// Bug #1 (`a7aecfb`): any domain-typed or non-IP UDP response is rejected
    /// with `InvalidAddressType`, and arbitrary wire input never panics.
    #[test]
    fn udp_response_rejects_domain_and_non_ip(
        atyp in any::<u8>().prop_filter("non-ip atyp", |&b| b != ATYP_IPV4 && b != ATYP_IPV6),
        tail in prop::collection::vec(any::<u8>(), 0..=128),
    ) {
        let mut wire = Vec::with_capacity(1 + tail.len());
        wire.push(atyp);
        wire.extend_from_slice(&tail);
        prop_assert_eq!(decode_udp_response(&wire), Err(Error::InvalidAddressType(atyp)));
    }

    /// Bug #1 (`a7aecfb`): explicit domain-typed UDP responses always fail with
    /// `InvalidAddressType(ATYP_DOMAIN)`.
    #[test]
    fn udp_response_explicit_domain_rejected(
        host in arb_valid_domain(),
        port in any::<u16>(),
        payload in prop::collection::vec(any::<u8>(), 0..=128),
    ) {
        let mut wire = Vec::with_capacity(4 + host.len() + payload.len());
        wire.push(ATYP_DOMAIN);
        wire.push(host.len() as u8);
        wire.extend_from_slice(host.as_bytes());
        wire.extend_from_slice(&port.to_be_bytes());
        wire.extend_from_slice(&payload);
        prop_assert_eq!(
            decode_udp_response(&wire),
            Err(Error::InvalidAddressType(ATYP_DOMAIN))
        );
    }

    /// Bug #5 (`12a7672`): a failed `Buffer::writable` leaves live
    /// bytes, length, and pointer completely unchanged (no premature compact).
    #[test]
    fn buffer_failed_spare_never_moves_live_bytes(
        max in 8usize..=256,
        cap_ratio in 1usize..=8,
        ops in prop::collection::vec((0u8..3, 0usize..64), 1..=32),
        probe in 1usize..=512,
    ) {
        let cap = (max * cap_ratio / 8).clamp(1, max);
        let mut buf = Buffer::empty(max);
        buf.grow(cap).unwrap();

        for (op, arg) in ops {
            match op {
                0 => {
                    let data = vec![0xab; arg];
                    let _ = buf.extend_from_slice(&data);
                }
                1 => {
                    if !buf.is_empty() {
                        let take = arg % (buf.len() + 1);
                        buf.consume(take).unwrap();
                    }
                }
                _ => {
                    let _ = buf.reserve_zeroed(arg);
                }
            }
        }

        let before = buf.filled().to_vec();
        let before_ptr = buf.filled().as_ptr();
        if buf.writable(probe).is_err() {
            prop_assert_eq!(buf.filled(), before.as_slice());
            prop_assert_eq!(buf.filled().as_ptr(), before_ptr);
        }
    }

    /// Counterexample #2: `socks5::encode_greeting` rejects method lists > 255
    /// instead of silently truncating `methods.len() as u8`.
    #[test]
    fn socks5_greeting_never_truncates_len(
        methods in prop::collection::vec(any::<u8>(), 0..=320),
    ) {
        let mut dst = vec![0u8; methods.len() + 4];
        match socks5::encode_greeting(&mut dst, &methods) {
            Ok(n) => {
                prop_assert!((1..=255).contains(&methods.len()));
                prop_assert_eq!(n, 2 + methods.len());
                let ParseState::Done(parsed) = socks5::greeting_need(&dst[..n]).unwrap() else {
                    prop_assert!(false, "complete greeting returned Need");
                    unreachable!();
                };
                prop_assert_eq!(parsed.methods, methods.as_slice());
            }
            Err(_) => {
                prop_assert!(methods.is_empty() || methods.len() > 255);
            }
        }
    }

    /// Counterexample #3: `udp_request_len` and `udp_response_len` never wrap
    /// or panic near `usize::MAX`.
    #[test]
    fn udp_length_helpers_never_overflow(
        addr in arb_socket_addr(),
        delta in 0usize..=64,
    ) {
        let huge = usize::MAX - delta;
        let req_hdr = udp_request_len(AddressRef::Ip(addr), 0).unwrap();
        let expected = req_hdr.checked_add(huge).ok_or(Error::PayloadTooLarge);
        prop_assert_eq!(udp_request_len(AddressRef::Ip(addr), huge), expected);
        let resp_hdr = udp_response_len(addr, 0);
        prop_assert_eq!(udp_response_len(addr, huge), resp_hdr.saturating_add(huge));
    }

    /// Counterexample #9: domain names with NUL bytes or empty hosts fail
    /// consistently across SOCKS5 and Snell control codecs.
    #[test]
    fn domain_nul_and_empty_consistently_rejected(
        prefix in prop::collection::vec(prop::sample::select((b'a'..=b'z').collect::<Vec<_>>()), 0..=20),
        suffix in prop::collection::vec(prop::sample::select((b'a'..=b'z').collect::<Vec<_>>()), 0..=20),
        port in any::<u16>(),
    ) {
        let mut host_bytes = prefix;
        host_bytes.push(0);
        host_bytes.extend_from_slice(&suffix);
        let host = String::from_utf8(host_bytes).unwrap();
        let addr = AddressRef::Domain { host: &host, port };
        let mut dst = [0u8; 512];

        prop_assert_eq!(connect_request_len(addr), Err(Error::HostContainsNul));
        prop_assert_eq!(
            encode_connect_request(&mut dst, addr, true),
            Err(Error::HostContainsNul)
        );
        prop_assert_eq!(
            encode_udp_request(&mut dst, addr, b"x"),
            Err(Error::HostContainsNul)
        );
        prop_assert_eq!(
            socks5::encode_request(&mut dst, socks5::Command::Connect, addr),
            Err(Error::HostContainsNul)
        );
        prop_assert_eq!(
            socks5::encode_udp_packet(&mut dst, 0, addr, b"x"),
            Err(Error::HostContainsNul)
        );

        let mut raw_udp = vec![0, 0, 0, ATYP_DOMAIN, host.len() as u8];
        raw_udp.extend_from_slice(host.as_bytes());
        raw_udp.extend_from_slice(&port.to_be_bytes());
        raw_udp.push(b'x');
        prop_assert_eq!(socks5::parse_udp_packet(&raw_udp), Err(Error::HostContainsNul));

        let empty = AddressRef::Domain { host: "", port };
        prop_assert_eq!(connect_request_len(empty), Err(Error::EmptyHost));
        prop_assert_eq!(encode_connect_request(&mut dst, empty, false), Err(Error::EmptyHost));
    }

    /// No-panic invariant: arbitrary peer-controlled byte streams never panic
    /// in SOCKS5 or Snell control parsers.
    #[test]
    fn parsers_never_panic_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..=512)) {
        let _ = socks5::greeting_need(&data);
        let _ = socks5::method_selection_need(&data);
        let _ = socks5::request_need(&data);
        let _ = socks5::reply_need(&data);
        let _ = socks5::parse_udp_packet(&data);
        let _ = decode_connect_request_prefix(&data);
        let _ = decode_server_reply(&data);
        let _ = decode_udp_request(&data);
        let _ = decode_udp_response(&data);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Bug #2 & #3 (`35697f0`): `RecordSize::Datagram` preserves complete
    /// datagrams up to 16,383 B (v4) and 65,535 B (v6-shaped & v6-unshaped)
    /// across arbitrary clock jumps and prior stream history; oversized
    /// datagrams fail cleanly without corrupting encoder state.
    #[test]
    fn datagram_reservation_preserves_full_frames(
        v4_len in prop_oneof![0usize..=1600, 1400usize..=MAX_PACKET_SIZE],
        v6_len in prop_oneof![0usize..=1600, (MAX_PACKET_SIZE + 1)..=MAX_PACKET_SIZE_V6],
        clock_jump in 0u64..=600,
    ) {
        let psk = Psk::new(TEST_PSK).unwrap();

        // v4
        let clock = StepClock::new(0);
        let mut v4_enc = V4Encoder::with_salt(
            &psk,
            [7; SALT_LEN],
            32,
            RepeatEntropy { byte: 0x3c },
            clock.clone(),
        )
        .unwrap();
        let mut v4_dec = V4Decoder::new(psk.clone());
        clock.advance(clock_jump);
        let v4_payload: Vec<u8> = (0..v4_len).map(|i| (i & 0xff) as u8).collect();
        let got = round_trip_single(
            &mut v4_enc,
            &mut v4_dec,
            RecordSize::Datagram(v4_len),
            &v4_payload,
        );
        prop_assert_eq!(got, v4_payload);

        let mut buf = Buffer::new(V6_WIRE_CAP);
        prop_assert!(matches!(
            v4_enc.reserve(&mut buf, &[], RecordSize::Datagram(MAX_PACKET_SIZE + 1)),
            Err(Error::PayloadTooLarge)
        ));
        prop_assert!(buf.is_empty());
        let after = round_trip_single(&mut v4_enc, &mut v4_dec, RecordSize::Datagram(3), b"ok!");
        prop_assert_eq!(after, b"ok!");

        // v6-unshaped (including > 16,383 up to 65,535)
        let mut u_enc = V6UnshapedEncoder::with_salt(&psk, [8; SALT_LEN]).unwrap();
        let mut u_dec = V6UnshapedDecoder::new(psk.clone());
        let v6_payload: Vec<u8> = (0..v6_len).map(|i| ((i * 3) & 0xff) as u8).collect();
        let got = round_trip_single(
            &mut u_enc,
            &mut u_dec,
            RecordSize::Datagram(v6_len),
            &v6_payload,
        );
        prop_assert_eq!(got, v6_payload.as_slice());
        prop_assert!(matches!(
            u_enc.reserve(&mut buf, &[], RecordSize::Datagram(MAX_PACKET_SIZE_V6 + 1)),
            Err(Error::PayloadTooLarge)
        ));
        prop_assert!(buf.is_empty());

        // v6-shaped (including > 16,383 up to 65,535, independent of first_record_cap/idle)
        let s_clock = StepClock::new(0);
        let mut s_enc = V6ShapedEncoder::with_salt(&psk, [9; SALT_LEN], s_clock.clone()).unwrap();
        let mut s_dec = V6ShapedDecoder::new(psk.clone());
        s_clock.advance(clock_jump);
        let got = round_trip_single(
            &mut s_enc,
            &mut s_dec,
            RecordSize::Datagram(v6_len),
            &v6_payload,
        );
        prop_assert_eq!(got, v6_payload.as_slice());
        prop_assert!(matches!(
            s_enc.reserve(&mut buf, &[], RecordSize::Datagram(MAX_PACKET_SIZE_V6 + 1)),
            Err(Error::PayloadTooLarge)
        ));
        prop_assert!(buf.is_empty());
    }

    /// Bug #4 (`fd0c742`): sealing without writing returns `PendingWire` and
    /// cancels the record cleanly; `seal` and `writable` produce identical wire
    /// bytes for arbitrary prefix + payload.
    #[test]
    fn seal_requires_written_payload_and_matches_writable(
        prefix in prop::collection::vec(any::<u8>(), 0..=32),
        payload in prop::collection::vec(any::<u8>(), 1..=256),
    ) {
        let psk = Psk::new(TEST_PSK).unwrap();

        macro_rules! check_codec {
            ($make:expr) => {{
                let mut e1 = $make(&psk);
                let mut e2 = $make(&psk);
                let mut b1 = Buffer::new(V6_WIRE_CAP);
                let mut b2 = Buffer::new(V6_WIRE_CAP);

                let unwritten = e1
                    .reserve(&mut b1, &prefix, RecordSize::Stream(payload.len()))
                    .unwrap();
                prop_assert_eq!(unwritten.seal(payload.len()), Err(Error::PendingWire));
                prop_assert!(b1.is_empty());

                let mut r1 = e1
                    .reserve(&mut b1, &prefix, RecordSize::Stream(payload.len()))
                    .unwrap();
                let n = r1.capacity().min(payload.len());
                r1.payload_mut()[..n].copy_from_slice(&payload[..n]);
                let s1 = r1.seal(n).unwrap();

                let mut r2 = e2
                    .reserve(&mut b2, &prefix, RecordSize::Stream(payload.len()))
                    .unwrap();
                r2.writable().put_slice(&payload[..n]);
                let s2 = r2.seal(n).unwrap();

                prop_assert_eq!(s1, s2);
                prop_assert_eq!(b1.filled(), b2.filled());
            }};
        }

        check_codec!(|p: &Psk| {
            V4Encoder::with_salt(
                p,
                [7; SALT_LEN],
                16,
                RepeatEntropy { byte: 0x3c },
                FixedClock::new(0),
            )
            .unwrap()
        });
        check_codec!(|p: &Psk| V6UnshapedEncoder::with_salt(p, [7; SALT_LEN]).unwrap());
        check_codec!(|p: &Psk| V6ShapedEncoder::with_salt(p, [7; SALT_LEN], FixedClock::new(0)).unwrap());
    }

    /// Counterexample #1: `V4Encoder` with degenerate `RepeatEntropy { byte: 0xff }`
    /// terminates (no infinite loop in `BitRng::pick`) and round-trips cleanly.
    #[test]
    fn v4_padding_terminates_with_0xff_entropy(
        payload in prop::collection::vec(any::<u8>(), 1..=256),
        padding_len in 1usize..=128,
    ) {
        let psk = Psk::new(TEST_PSK).unwrap();
        let mut enc = V4Encoder::with_salt(
            &psk,
            [7; SALT_LEN],
            padding_len,
            RepeatEntropy { byte: 0xff },
            FixedClock::new(0),
        )
        .unwrap();
        let mut dec = V4Decoder::new(psk.clone());
        let got = round_trip_single(
            &mut enc,
            &mut dec,
            RecordSize::Stream(payload.len()),
            &payload,
        );
        prop_assert_eq!(got, payload);
    }

    /// Counterexample #5: cancelled or failed `V6ShapedEncoder::reserve` does
    /// not mutate `chunk_size`; subsequent sealed records stay byte-identical
    /// to an untouched encoder.
    #[test]
    fn v6_shaped_cancelled_reserve_preserves_state(
        payload in prop::collection::vec(any::<u8>(), 1..=256),
        idle_jump in 0u64..=120,
    ) {
        let psk = Psk::new(TEST_PSK).unwrap();
        let clock_a = StepClock::new(0);
        let clock_b = StepClock::new(0);
        let mut enc_a = V6ShapedEncoder::with_salt(&psk, [7; SALT_LEN], clock_a.clone()).unwrap();
        let mut enc_b = V6ShapedEncoder::with_salt(&psk, [7; SALT_LEN], clock_b.clone()).unwrap();

        let mut buf_a = Buffer::new(V6_WIRE_CAP);
        // Cancelled Stream reservation before first seal
        drop(enc_a.reserve(&mut buf_a, &[], RecordSize::Stream(16)).unwrap());
        prop_assert!(buf_a.is_empty());

        // Failed reservation on tiny buffer
        let mut tiny = Buffer::new(8);
        prop_assert!(enc_a.reserve(&mut tiny, &[], RecordSize::Stream(16)).is_err());

        // Seal a Datagram on both encoders, then advance clock and fail another
        // Stream reservation on `enc_a`, then seal a Stream record on both.
        let mut dec_a = V6ShapedDecoder::new(psk.clone());
        let mut dec_b = V6ShapedDecoder::new(psk.clone());
        let wire_a1 = seal_records(&mut enc_a, &[&payload]);
        let wire_b1 = seal_records(&mut enc_b, &[&payload]);
        prop_assert_eq!(&wire_a1, &wire_b1);

        clock_a.advance(idle_jump);
        clock_b.advance(idle_jump);
        drop(enc_a.reserve(&mut buf_a, &[], RecordSize::Stream(32)).unwrap());
        prop_assert!(enc_a.reserve(&mut tiny, &[], RecordSize::Stream(32)).is_err());

        let wire_a2 = seal_records(&mut enc_a, &[&payload]);
        let wire_b2 = seal_records(&mut enc_b, &[&payload]);
        prop_assert_eq!(&wire_a2, &wire_b2);

        // Verify both streams decode back cleanly.
        for (dec, w1, w2) in [(&mut dec_a, wire_a1, wire_a2), (&mut dec_b, wire_b1, wire_b2)] {
            let mut db = Buffer::new(V6_WIRE_CAP);
            db.extend_from_slice(&w1).unwrap();
            let DecodeStatus::Record(r) = dec.decode(&mut db).unwrap() else {
                prop_assert!(false);
                unreachable!();
            };
            prop_assert_eq!(r.plaintext(db.filled()), payload.as_slice());
            dec.consume(&mut db, &r).unwrap();
            db.extend_from_slice(&w2).unwrap();
            let DecodeStatus::Record(r) = dec.decode(&mut db).unwrap() else {
                prop_assert!(false);
                unreachable!();
            };
            prop_assert_eq!(r.plaintext(db.filled()), payload.as_slice());
            dec.consume(&mut db, &r).unwrap();
        }
    }

    /// Counterexample #6: failing `decoder.consume` against a mismatched buffer
    /// preserves `has_unconsumed_plaintext()` so the real buffer can still be
    /// drained cleanly.
    #[test]
    fn pending_consume_is_atomic_on_buffer_error(
        payload in prop::collection::vec(any::<u8>(), 1..=128),
    ) {
        let psk = Psk::new(TEST_PSK).unwrap();
        let mut enc = V6UnshapedEncoder::with_salt(&psk, [7; SALT_LEN]).unwrap();
        let mut dec = V6UnshapedDecoder::new(psk.clone());
        let wire = seal_records(&mut enc, &[&payload]);

        let mut real_buf = Buffer::new(V6_WIRE_CAP);
        real_buf.extend_from_slice(&wire).unwrap();
        let DecodeStatus::Record(rec) = dec.decode(&mut real_buf).unwrap() else {
            prop_assert!(false);
            unreachable!();
        };
        prop_assert!(dec.has_unconsumed_plaintext());

        let mut wrong_buf = Buffer::new(V6_WIRE_CAP);
        prop_assert!(dec.consume(&mut wrong_buf, &rec).is_err());
        prop_assert!(dec.has_unconsumed_plaintext());

        dec.consume(&mut real_buf, &rec).unwrap();
        prop_assert!(!dec.has_unconsumed_plaintext());
        prop_assert!(real_buf.is_empty());
    }

    /// No-panic invariant: arbitrary bytes fed to all AEAD record decoders
    /// never panic.
    #[test]
    fn record_decoders_never_panic_on_arbitrary_bytes(
        data in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        let psk = Psk::new(TEST_PSK).unwrap();
        let mut b1 = Buffer::new(V6_WIRE_CAP);
        b1.extend_from_slice(&data).unwrap();
        let _ = V4Decoder::new(psk.clone()).decode(&mut b1);

        let mut b2 = Buffer::new(V6_WIRE_CAP);
        b2.extend_from_slice(&data).unwrap();
        let _ = V6UnshapedDecoder::new(psk.clone()).decode(&mut b2);

        let mut b3 = Buffer::new(V6_WIRE_CAP);
        b3.extend_from_slice(&data).unwrap();
        let _ = V6ShapedDecoder::new(psk).decode(&mut b3);
    }
}
