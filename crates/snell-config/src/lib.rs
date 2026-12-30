//! Two-stage configuration: raw text → validated config.
//!
//! Unimplemented unsafe-raw and missing required fields fail closed.
//! `tcp_brutal` is parsed and fail-closed if requested with invalid parameters.
//! `reuse = true` is allowed. Omitting server `version` selects auto-detect.
//! PSK is stored as [`Psk`] so `Debug` does not print the secret. UDP ASSOCIATE
//! is handled in `snell-runtime`.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use snell_protocol::{PSK_MAX_LEN, PSK_MIN_LEN, Psk};

pub use snell_protocol::{ProtocolFlavor, ProtocolSelection};
pub use snell_runtime::{Outbound, TcpBrutal};

const CLIENT_SECTION: &str = "snell-client";
const SERVER_SECTION: &str = "snell-server";
const TCP_BRUTAL_CWND_GAIN_MIN: u32 = 5;
const TCP_BRUTAL_CWND_GAIN_MAX: u32 = 80;
const TCP_BRUTAL_SEND_MBPS_MAX: u32 = 100_000;
const UNSAFE_RAW_DISABLED: ConfigError =
    ConfigError::Unsupported("v6-unsafe-raw is not enabled in this phase");

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid INI: {0}")]
    Ini(&'static str),
    #[error("missing [{0}] section")]
    MissingSection(&'static str),
    #[error("missing {section}.{key}")]
    MissingKey {
        section: &'static str,
        key: &'static str,
    },
    #[error("invalid {section}.{key}: {msg}")]
    Invalid {
        section: &'static str,
        key: &'static str,
        msg: String,
    },
    #[error("{0}")]
    Unsupported(&'static str),
}

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub listen: SocketAddr,
    pub server: SocketAddr,
    pub psk: Psk,
    pub version: ProtocolFlavor,
    pub reuse: bool,
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub psk: Psk,
    pub selection: ProtocolSelection,
    pub outbound: Outbound,
    pub tcp_brutal: Option<TcpBrutal>,
}

fn read_config(path: &Path) -> Result<String, ConfigError> {
    fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })
}

impl ClientConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::parse(&read_config(path.as_ref())?)
    }

    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let file = IniFile::parse(raw)?;
        let section = file
            .section(CLIENT_SECTION)
            .ok_or(ConfigError::MissingSection(CLIENT_SECTION))?;
        let reuse = optional_bool(CLIENT_SECTION, section, "reuse")?.unwrap_or(false);
        let version = parse_client_version(required(CLIENT_SECTION, section, "version")?)?;
        Ok(Self {
            listen: parse_socket(
                CLIENT_SECTION,
                "listen",
                required(CLIENT_SECTION, section, "listen")?,
            )?,
            server: parse_socket(
                CLIENT_SECTION,
                "server",
                required(CLIENT_SECTION, section, "server")?,
            )?,
            psk: parse_psk(CLIENT_SECTION, required(CLIENT_SECTION, section, "psk")?)?,
            version,
            reuse,
        })
    }
}

impl ServerConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::parse(&read_config(path.as_ref())?)
    }

    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let file = IniFile::parse(raw)?;
        let section = file
            .section(SERVER_SECTION)
            .ok_or(ConfigError::MissingSection(SERVER_SECTION))?;
        let tcp_brutal = parse_tcp_brutal(section)?;

        let selection = parse_server_selection(section.get("version"), section.get("mode"))?;
        let outbound = match section.get("upstream_socks5") {
            None => Outbound::Direct,
            Some(value) => Outbound::Socks5 {
                server: parse_socket(SERVER_SECTION, "upstream_socks5", value)?,
            },
        };

        Ok(Self {
            listen: parse_socket(
                SERVER_SECTION,
                "listen",
                required(SERVER_SECTION, section, "listen")?,
            )?,
            psk: parse_psk(SERVER_SECTION, required(SERVER_SECTION, section, "psk")?)?,
            selection,
            outbound,
            tcp_brutal,
        })
    }
}

fn parse_tcp_brutal(section: &Section) -> Result<Option<TcpBrutal>, ConfigError> {
    if !optional_bool(SERVER_SECTION, section, "tcp_brutal")?.unwrap_or(false) {
        return Ok(None);
    }
    let send_mbps = parse_u32_range(
        section,
        "tcp_brutal_send_mbps",
        1..=TCP_BRUTAL_SEND_MBPS_MAX,
    )?;
    let cwnd_gain = parse_u32_range(
        section,
        "tcp_brutal_cwnd_gain",
        TCP_BRUTAL_CWND_GAIN_MIN..=TCP_BRUTAL_CWND_GAIN_MAX,
    )?;
    Ok(Some(TcpBrutal {
        send_mbps,
        cwnd_gain,
    }))
}

fn parse_u32_range(
    section: &Section,
    key: &'static str,
    range: std::ops::RangeInclusive<u32>,
) -> Result<u32, ConfigError> {
    let raw = required(SERVER_SECTION, section, key)?;
    let val: u32 = raw.parse().map_err(|_| ConfigError::Invalid {
        section: SERVER_SECTION,
        key,
        msg: format!("expected a u32, got `{raw}`"),
    })?;
    if !range.contains(&val) {
        return Err(ConfigError::Invalid {
            section: SERVER_SECTION,
            key,
            msg: format!("expected {}..={}, got `{val}`", range.start(), range.end()),
        });
    }
    Ok(val)
}

pub fn parse_client_version(value: &str) -> Result<ProtocolFlavor, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "v4" => Ok(ProtocolFlavor::V4),
        "v5" => Ok(ProtocolFlavor::V5),
        "v6-default" => Ok(ProtocolFlavor::V6Shaped),
        "v6-unshaped" => Ok(ProtocolFlavor::V6Unshaped),
        "v6-unsafe-raw" => Err(UNSAFE_RAW_DISABLED),
        _ => Err(ConfigError::Invalid {
            section: CLIENT_SECTION,
            key: "version",
            msg: format!("unknown protocol version `{value}`"),
        }),
    }
}

/// Server protocol from optional `version` and `mode`. No version selects
/// auto-detect; `mode` refines `version = 6` only.
pub fn parse_server_selection(
    version: Option<&str>,
    mode: Option<&str>,
) -> Result<ProtocolSelection, ConfigError> {
    match version {
        Some(version) => parse_server_version(version, mode).map(ProtocolSelection::Exact),
        None if mode.is_some() => Err(mode_requires_v6()),
        None => Ok(ProtocolSelection::Auto),
    }
}

fn mode_requires_v6() -> ConfigError {
    ConfigError::Invalid {
        section: SERVER_SECTION,
        key: "mode",
        msg: "mode is only valid when version = 6".to_owned(),
    }
}

pub fn parse_server_version(
    version: &str,
    mode: Option<&str>,
) -> Result<ProtocolFlavor, ConfigError> {
    let version = version.trim();
    let lowered = version.to_ascii_lowercase();
    if let Some(mode) = mode {
        if lowered != "6" {
            return Err(mode_requires_v6());
        }
        let raw_mode = mode.trim();
        let mode = raw_mode.to_ascii_lowercase();
        return match mode.as_str() {
            "default" => Ok(ProtocolFlavor::V6Shaped),
            "unshaped" => Ok(ProtocolFlavor::V6Unshaped),
            "unsafe-raw" => Err(UNSAFE_RAW_DISABLED),
            _ => Err(ConfigError::Invalid {
                section: SERVER_SECTION,
                key: "mode",
                msg: format!("expected default or unshaped, got `{raw_mode}`"),
            }),
        };
    }
    match lowered.as_str() {
        "4" | "v4" => Ok(ProtocolFlavor::V4),
        "5" | "v5" => Ok(ProtocolFlavor::V5),
        "6" | "v6-default" => Ok(ProtocolFlavor::V6Shaped),
        "v6-unshaped" => Ok(ProtocolFlavor::V6Unshaped),
        "v6-unsafe-raw" => Err(UNSAFE_RAW_DISABLED),
        _ => Err(ConfigError::Invalid {
            section: SERVER_SECTION,
            key: "version",
            msg: format!("expected 4, 5, or 6, got `{version}`"),
        }),
    }
}

pub fn parse_psk_str(value: &str) -> Result<Psk, ConfigError> {
    parse_psk("cli", value)
}

fn parse_psk(section: &'static str, value: &str) -> Result<Psk, ConfigError> {
    Psk::new(value.as_bytes()).map_err(|_| ConfigError::Invalid {
        section,
        key: "psk",
        msg: format!(
            "psk length {} is out of range ({}..={})",
            value.len(),
            PSK_MIN_LEN,
            PSK_MAX_LEN
        ),
    })
}

fn parse_socket(
    section: &'static str,
    key: &'static str,
    value: &str,
) -> Result<SocketAddr, ConfigError> {
    value.parse().map_err(|_| ConfigError::Invalid {
        section,
        key,
        msg: format!("invalid socket address `{value}`"),
    })
}

fn required<'a>(
    section: &'static str,
    keys: &'a Section,
    key: &'static str,
) -> Result<&'a str, ConfigError> {
    keys.get(key)
        .ok_or(ConfigError::MissingKey { section, key })
}

fn optional_bool(
    section: &'static str,
    keys: &Section,
    key: &'static str,
) -> Result<Option<bool>, ConfigError> {
    let Some(value) = keys.get(key) else {
        return Ok(None);
    };
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Ok(Some(true)),
        "false" | "no" | "0" | "off" => Ok(Some(false)),
        _ => Err(ConfigError::Invalid {
            section,
            key,
            msg: format!("expected a boolean, got `{value}`"),
        }),
    }
}

struct IniFile {
    sections: Vec<(String, Section)>,
}

struct Section {
    pairs: Vec<(String, String)>,
}

impl Section {
    fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

impl IniFile {
    fn parse(raw: &str) -> Result<Self, ConfigError> {
        let mut file = Self {
            sections: Vec::new(),
        };
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[') {
                let name = name
                    .strip_suffix(']')
                    .ok_or(ConfigError::Ini("unclosed section header"))?
                    .trim();
                if name.is_empty() {
                    return Err(ConfigError::Ini("empty section name"));
                }
                if file.section(name).is_some() {
                    return Err(ConfigError::Ini("duplicate section"));
                }
                file.sections
                    .push((name.to_owned(), Section { pairs: Vec::new() }));
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(ConfigError::Ini("expected key = value"));
            };
            let key = key.trim();
            let value = value.trim();
            if key.is_empty() {
                return Err(ConfigError::Ini("empty key"));
            }
            let Some((_, section)) = file.sections.last_mut() else {
                return Err(ConfigError::Ini("key outside section"));
            };
            if section.get(key).is_some() {
                return Err(ConfigError::Ini("duplicate key"));
            }
            section.pairs.push((key.to_owned(), value.to_owned()));
        }
        Ok(file)
    }

    fn section(&self, name: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, s)| s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK: &str = "0123456789abcdef";

    #[test]
    fn client_ini_parses_exact_v4() {
        for reuse in [false, true] {
            let cfg = ClientConfig::parse(&format!(
                "[snell-client]\nlisten = 127.0.0.1:1080\nserver = 127.0.0.1:8388\npsk = {PSK}\nversion = v4\nreuse = {reuse}\n"
            ))
            .unwrap();
            assert_eq!(cfg.listen, "127.0.0.1:1080".parse().unwrap());
            assert_eq!(cfg.version, ProtocolFlavor::V4);
            assert_eq!(cfg.reuse, reuse);
            assert_eq!(format!("{:?}", cfg.psk), "Psk(redacted)");
        }
    }

    #[test]
    fn client_unsafe_raw_fails_closed() {
        let err = ClientConfig::parse(&format!(
            "[snell-client]\nlisten = 127.0.0.1:1080\nserver = 127.0.0.1:8388\npsk = {PSK}\nversion = v6-unsafe-raw\n"
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::Unsupported(_)));
    }

    #[test]
    fn server_missing_version_is_auto() {
        let cfg = ServerConfig::parse(&format!(
            "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\n"
        ))
        .unwrap();
        assert_eq!(cfg.selection, ProtocolSelection::Auto);
    }

    #[test]
    fn server_v6_mode_is_ascii_case_insensitive() {
        for (mode, flavor) in [
            ("unshaped", ProtocolFlavor::V6Unshaped),
            ("Unshaped", ProtocolFlavor::V6Unshaped),
            ("DEFAULT", ProtocolFlavor::V6Shaped),
        ] {
            let cfg = ServerConfig::parse(&format!(
                "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\nversion = 6\nmode = {mode}\n"
            ))
            .unwrap();
            assert_eq!(cfg.selection, ProtocolSelection::Exact(flavor));
            assert_eq!(cfg.outbound, Outbound::Direct);
        }
    }

    #[test]
    fn server_socks5_outbound() {
        let cfg = ServerConfig::parse(&format!(
            "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\nversion = 4\nupstream_socks5 = 127.0.0.1:1081\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.outbound,
            Outbound::Socks5 {
                server: "127.0.0.1:1081".parse().unwrap()
            }
        );
    }

    #[test]
    fn server_tcp_brutal_fails_closed() {
        let err = ServerConfig::parse(&format!(
            "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\nversion = 4\ntcp_brutal = true\n"
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::MissingKey {
                key: "tcp_brutal_send_mbps",
                ..
            }
        ));
    }

    #[test]
    fn server_tcp_brutal_parses_when_complete() {
        let cfg = ServerConfig::parse(&format!(
            "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\nversion = 4\ntcp_brutal = true\ntcp_brutal_send_mbps = 100\ntcp_brutal_cwnd_gain = 15\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.tcp_brutal,
            Some(TcpBrutal {
                send_mbps: 100,
                cwnd_gain: 15
            })
        );
    }

    #[test]
    fn server_tcp_brutal_params_without_enable_are_ignored() {
        let cfg = ServerConfig::parse(&format!(
            "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\nversion = 4\ntcp_brutal_send_mbps = 100\n"
        ))
        .unwrap();
        assert_eq!(cfg.tcp_brutal, None);
    }

    #[test]
    fn server_tcp_brutal_gain_out_of_range_fails() {
        let err = ServerConfig::parse(&format!(
            "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\nversion = 4\ntcp_brutal = true\ntcp_brutal_send_mbps = 100\ntcp_brutal_cwnd_gain = 4\n"
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                key: "tcp_brutal_cwnd_gain",
                ..
            }
        ));
    }

    #[test]
    fn workspace_examples_parse() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        ClientConfig::load(root.join("client.ini")).unwrap();
        ClientConfig::load(root.join("client-reuse.ini")).unwrap();
        ServerConfig::load(root.join("server.ini")).unwrap();
        ServerConfig::load(root.join("server-socks5.ini")).unwrap();
        ServerConfig::load(root.join("server-tcp-brutal.ini")).unwrap();
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn arb_unknown_key() -> impl Strategy<Value = String> {
            prop::collection::vec(
                prop::sample::select((b'a'..=b'z').collect::<Vec<_>>()),
                1..=16,
            )
            .prop_map(|bytes| format!("extra_{}", String::from_utf8(bytes).unwrap()))
        }

        fn arb_ini_value() -> impl Strategy<Value = String> {
            prop::collection::vec(
                prop::sample::select(b"abcdefghijklmnopqrstuvwxyz0123456789-_.:/".to_vec()),
                1..=24,
            )
            .prop_map(|bytes| String::from_utf8(bytes).unwrap())
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(128))]

            /// Bug #6 (`3da2586`): arbitrary extra unknown keys in client/server
            /// INI files are ignored without altering the parsed configuration.
            #[test]
            fn extra_unknown_keys_do_not_change_parsed_config(
                extras in prop::collection::btree_map(arb_unknown_key(), arb_ini_value(), 1..=8),
            ) {
                let base_client = format!(
                    "[snell-client]\nlisten = 127.0.0.1:1080\nserver = 127.0.0.1:8388\npsk = {PSK}\nversion = v4\n"
                );
                let mut extra_client = base_client.clone();
                for (k, v) in &extras {
                    extra_client.push_str(&format!("{k} = {v}\n"));
                }
                let parsed_extra = ClientConfig::parse(&extra_client).unwrap();
                let parsed_base = ClientConfig::parse(&base_client).unwrap();
                prop_assert_eq!(parsed_extra.listen, parsed_base.listen);
                prop_assert_eq!(parsed_extra.server, parsed_base.server);
                prop_assert_eq!(parsed_extra.psk.as_bytes(), parsed_base.psk.as_bytes());
                prop_assert_eq!(parsed_extra.version, parsed_base.version);
                prop_assert_eq!(parsed_extra.reuse, parsed_base.reuse);

                let base_server = format!(
                    "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\nversion = 6\n"
                );
                let mut extra_server = base_server.clone();
                for (k, v) in &extras {
                    extra_server.push_str(&format!("{k} = {v}\n"));
                }
                let parsed_extra = ServerConfig::parse(&extra_server).unwrap();
                let parsed_base = ServerConfig::parse(&base_server).unwrap();
                prop_assert_eq!(parsed_extra.listen, parsed_base.listen);
                prop_assert_eq!(parsed_extra.psk.as_bytes(), parsed_base.psk.as_bytes());
                prop_assert_eq!(parsed_extra.selection, parsed_base.selection);
                prop_assert_eq!(parsed_extra.outbound, parsed_base.outbound);
                prop_assert_eq!(parsed_extra.tcp_brutal, parsed_base.tcp_brutal);
            }

            /// Bug #6 (`3da2586`): disabled `tcp_brutal` ignores arbitrary brutal
            /// parameters; enabled `tcp_brutal` enforces exact numeric bounds.
            #[test]
            fn tcp_brutal_config_bounds_and_disabled_ignore(
                send_mbps in prop_oneof![1u32..=100_000, any::<u32>()],
                cwnd_gain in prop_oneof![5u32..=80, any::<u32>()],
                disabled_val in arb_ini_value(),
            ) {
                let disabled = format!(
                    "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\ntcp_brutal = false\ntcp_brutal_send_mbps = {disabled_val}\ntcp_brutal_cwnd_gain = {disabled_val}\n"
                );
                prop_assert_eq!(ServerConfig::parse(&disabled).unwrap().tcp_brutal, None);

                let enabled = format!(
                    "[snell-server]\nlisten = 127.0.0.1:8388\npsk = {PSK}\ntcp_brutal = true\ntcp_brutal_send_mbps = {send_mbps}\ntcp_brutal_cwnd_gain = {cwnd_gain}\n"
                );
                let valid = (1..=100_000).contains(&send_mbps) && (5..=80).contains(&cwnd_gain);
                match ServerConfig::parse(&enabled) {
                    Ok(cfg) => {
                        prop_assert!(valid);
                        prop_assert_eq!(cfg.tcp_brutal, Some(TcpBrutal { send_mbps, cwnd_gain }));
                    }
                    Err(_) => prop_assert!(!valid),
                }
            }
        }
    }
}
