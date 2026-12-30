use std::io::IsTerminal;
use std::net::SocketAddr;
use std::num::NonZeroU8;
use std::path::PathBuf;

use clap::builder::TypedValueParser;
use clap::{ArgGroup, Args, Parser, Subcommand};
use snell_config::{ClientConfig as FileClientConfig, ServerConfig as FileServerConfig};
use snell_runtime::{
    ClientConfig, Endpoint, Outbound, ReusePool, ServerConfig, UdpOptions, run_workers,
};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Proxying is allocation-heavy across many threads; mimalloc's per-thread
/// heaps cut contention the system allocator hits on the buffer pool paths.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const MAX_WORKERS: u8 = 64;

fn default_workers() -> NonZeroU8 {
    let available = std::thread::available_parallelism().map_or(1, |n| n.get());
    NonZeroU8::new(available.min(usize::from(MAX_WORKERS)) as u8).unwrap()
}

#[derive(Parser)]
#[command(name = "snell-rs", version, about = "Snell client/server")]
struct Cli {
    /// Log filter (`info`, `debug`, `snell_runtime=debug`). `RUST_LOG` wins if set.
    #[arg(long = "log-level", global = true, value_name = "FILTER")]
    log_level: Option<String>,
    #[arg(
        long,
        global = true,
        default_value_t = default_workers(),
        value_parser = clap::value_parser!(u8).range(..=i64::from(MAX_WORKERS)).try_map(NonZeroU8::try_from),
        help = "Network workers (1–64, defaults to available CPU parallelism, capped at 64)"
    )]
    workers: NonZeroU8,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the snell-rs version.
    Version,
    /// SOCKS5 inbound that proxies through a Snell server.
    Client(ClientArgs),
    /// Snell server.
    Server(ServerArgs),
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("client_src")
        .required(true)
        .args(["config", "listen"]),
))]
struct ClientArgs {
    /// Path to an INI config file.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["listen", "server", "psk", "version", "reuse"])]
    config: Option<PathBuf>,
    /// SOCKS5 listen address.
    #[arg(requires_all = ["server", "psk", "version"])]
    listen: Option<SocketAddr>,
    server: Option<SocketAddr>,
    psk: Option<String>,
    version: Option<String>,
    /// Enable CONNECT_V2 client reuse.
    #[arg(long)]
    reuse: bool,
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("server_src")
        .required(true)
        .args(["config", "listen"]),
))]
struct ServerArgs {
    /// Path to an INI config file.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["listen", "psk", "version", "mode", "socks5_outbound"])]
    config: Option<PathBuf>,
    /// Snell listen address.
    #[arg(requires = "psk")]
    listen: Option<SocketAddr>,
    psk: Option<String>,
    version: Option<String>,
    mode: Option<String>,
    #[arg(long = "socks5-outbound", value_name = "ADDR")]
    socks5_outbound: Option<SocketAddr>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let endpoint = match cli.command {
        Command::Version => {
            println!("snell-rs {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Command::Client(args) => Endpoint::Client(client_config(args)?),
        Command::Server(args) => Endpoint::Server(server_config(args)?),
    };
    init_logging(cli.log_level.as_deref());
    run_workers(endpoint, cli.workers)?;
    Ok(())
}

fn init_logging(log_level: Option<&str>) {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(log_level.unwrap_or("info")));
    tracing_subscriber::registry()
        .with(env_filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(std::io::stderr().is_terminal())
                .with_timer(tracing_subscriber::fmt::time::UtcTime::rfc_3339())
                .with_target(false)
                .compact(),
        )
        .init();
}

fn client_config(args: ClientArgs) -> anyhow::Result<ClientConfig> {
    let file = match args.config {
        Some(path) => FileClientConfig::load(path)?,
        None => FileClientConfig {
            listen: args.listen.expect("required by clap"),
            server: args.server.expect("required by clap"),
            psk: snell_config::parse_psk_str(&args.psk.expect("required by clap"))?,
            version: snell_config::parse_client_version(&args.version.expect("required by clap"))?,
            reuse: args.reuse,
        },
    };
    Ok(ClientConfig {
        listen: file.listen,
        server: file.server,
        psk: file.psk,
        version: file.version,
        pool: file.reuse.then(ReusePool::new),
        udp: UdpOptions::default(),
    })
}

fn server_config(args: ServerArgs) -> anyhow::Result<ServerConfig> {
    let file = match args.config {
        Some(path) => FileServerConfig::load(path)?,
        None => FileServerConfig {
            listen: args.listen.expect("required by clap"),
            psk: snell_config::parse_psk_str(&args.psk.expect("required by clap"))?,
            selection: snell_config::parse_server_selection(
                args.version.as_deref(),
                args.mode.as_deref(),
            )?,
            outbound: args
                .socks5_outbound
                .map_or(Outbound::Direct, |server| Outbound::Socks5 { server }),
            tcp_brutal: None,
        },
    };
    Ok(ServerConfig {
        listen: file.listen,
        psk: file.psk,
        selection: file.selection,
        outbound: file.outbound,
        udp: UdpOptions::default(),
        tcp_brutal: file.tcp_brutal,
    })
}
