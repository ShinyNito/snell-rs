use snell_testkit::oracle::{
    ClientOptions, ProcessPair, ServerOptions, SnellBinary, socks5_echo_roundtrip,
};

const PSK: &str = "0123456789abcdef";

/// Echo `rounds` payloads through a fresh process pair. With `reuse`, every
/// round after the first rides the pooled Snell connection.
async fn process_echo(server: ServerOptions, client: ClientOptions, rounds: usize) {
    let binary =
        SnellBinary::from_path(env!("CARGO_BIN_EXE_snell-rs")).expect("workspace snell-rs binary");
    let pair = ProcessPair::spawn(&binary, PSK, server, client)
        .await
        .expect("pair");
    for round in 0..rounds {
        let payload = format!("{server:?} {client:?} round {round}").into_bytes();
        let echoed = socks5_echo_roundtrip(pair.socks, &payload)
            .await
            .unwrap_or_else(|error| panic!("echo {round}: {error}"));
        assert_eq!(echoed, payload);
    }
}

#[tokio::test]
async fn v6_shaped_reuse_process_echoes() {
    process_echo(
        ServerOptions {
            version: Some("6"),
            mode: None,
        },
        ClientOptions {
            version: "v6-default",
            reuse: true,
        },
        2,
    )
    .await;
}
