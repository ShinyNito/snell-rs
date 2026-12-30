use crate::socks5::{self, Command};
use crate::{
    Address, AddressRef, ParseState, decode_connect_request_prefix, encode_connect_request,
};

#[test]
fn socks5_request_byte_at_a_time() {
    let mut buf = [0u8; 64];
    let n = socks5::encode_request(
        &mut buf,
        Command::Connect,
        AddressRef::Domain {
            host: "example.com",
            port: 443,
        },
    )
    .unwrap();
    let full = &buf[..n];
    for filled in 1..=n {
        match socks5::request_need(&full[..filled]).unwrap() {
            ParseState::Need(_) => assert!(filled < n),
            ParseState::Done(req) => {
                assert_eq!(req.header_len, n);
                assert_eq!(filled, n);
            }
        }
    }
}

#[test]
fn connect_prefix_survives_cuts() {
    let address = Address::domain("example.com", 443).unwrap();
    let mut buf = [0u8; 32];
    let n = encode_connect_request(&mut buf, address.as_view(), true).unwrap();
    for cut in 1..n {
        assert!(decode_connect_request_prefix(&buf[..cut]).is_err());
    }
    let (request, consumed) = decode_connect_request_prefix(&buf[..n]).unwrap();
    assert!(request.reuse);
    assert_eq!(consumed, n);
}
